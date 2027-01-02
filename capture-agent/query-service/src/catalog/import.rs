//! KAN-327: imports one verified, preflighted capture file into
//! `packets.db`, in batches, each its own transaction that also records how
//! far the import got. A restart resumes after the last committed frame;
//! frames are keyed by `(recording_id, frame_ordinal)` and inserted with
//! `OR IGNORE`, so replaying a batch never duplicates a frame.
//!
//! Resuming rescans the file from its start (cheap: no rows are written for
//! frames already committed) rather than restoring mid-file reader state,
//! which would need its own validation.

use super::preflight::{check_block, Preflight, Refusal};
use netmon_packet::headers::frame_headers;
use netmon_packet::pcapng::{BlockScanner, ScannedKind, ScannedPacket};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;

/// Interface names are cut to this many bytes.
pub const MAX_INTERFACE_NAME_BYTES: usize = 256;
/// A flow-ID cache past this many entries is cleared (the database holds
/// the truth; the cache only saves lookups).
const FLOW_CACHE_ENTRIES: usize = 65_536;
/// A rough upper bound on what one indexed frame adds to `packets.db`,
/// row and indexes, for the cap check before each batch (measured: about
/// 110 bytes on 1 million mixed frames).
pub const EST_BYTES_PER_FRAME: u64 = 160;
/// A batch briefly needs room for its pages twice, in the WAL and in the
/// database (an automatic checkpoint copies them while the WAL stays
/// allocated), plus index pages it rewrites. One 5,000-frame batch peaks
/// at roughly 2x to 3x its rows' final size; reserve 4x.
pub const WAL_FACTOR: u64 = 4;

/// The room one batch must find under the cap before it starts.
pub fn batch_reservation(limits: &Limits) -> u64 {
    limits
        .batch_frames
        .saturating_mul(EST_BYTES_PER_FRAME)
        .saturating_mul(WAL_FACTOR)
}

/// Copies the WAL into the database and shrinks it to nothing, so a
/// finished batch's WAL pages stop counting against the cap.
fn truncate_wal(conn: &Connection) -> rusqlite::Result<()> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Frames per batch (one transaction).
    pub batch_frames: u64,
    /// Block bytes per batch.
    pub batch_bytes: u64,
    /// Frames indexed per recording; the rest are counted, not indexed.
    pub max_frames: u64,
    /// Tests only: stop, as if killed, after this many committed batches.
    pub stop_after_batches: Option<u32>,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            batch_frames: 5_000,
            batch_bytes: 32 * 1024 * 1024,
            max_frames: 5_000_000,
            stop_after_batches: None,
        }
    }
}

/// How an import call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every frame indexed.
    Indexed { frames: u64 },
    /// Indexed up to the frame limit.
    Partial { indexed: u64, total: u64 },
    /// Paused at a committed batch because the cap would be exceeded.
    PausedCap { indexed: u64 },
    /// The file no longer passes its block checks (changed since preflight).
    Refused(Refusal),
    /// `Limits::stop_after_batches` was reached (tests).
    Stopped { indexed: u64 },
    /// The recording is being removed; stopped at a committed batch.
    Cancelled { indexed: u64 },
}

#[derive(Debug)]
pub enum ImportError {
    Sqlite(rusqlite::Error),
    /// Reading the copy failed in a way that isn't a format problem.
    Io(String),
}

impl From<rusqlite::Error> for ImportError {
    fn from(e: rusqlite::Error) -> Self {
        ImportError::Sqlite(e)
    }
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::Sqlite(e) => write!(f, "packets.db: {e}"),
            ImportError::Io(kind) => write!(f, "reading the inbox copy: {kind}"),
        }
    }
}

impl std::error::Error for ImportError {}

/// Where a recording's import stands, from its catalog row.
struct Progress {
    rec: i64,
    frames_indexed: u64,
    first_ts_ns: Option<i64>,
    last_ts_ns: Option<i64>,
    next_flow_id: i64,
}

fn progress(conn: &Connection, id: &str) -> rusqlite::Result<Progress> {
    let (rec, frames_indexed, first_ts_ns, last_ts_ns): (i64, i64, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT rec, checkpoint_frame, first_ts_ns, last_ts_ns FROM recordings \
             WHERE recording_id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let max_flow: Option<i64> = conn
        .query_row(
            "SELECT max(flow_id) FROM flows WHERE rec = ?1",
            params![rec],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(Progress {
        rec,
        frames_indexed: frames_indexed as u64,
        first_ts_ns,
        last_ts_ns,
        next_flow_id: max_flow.map_or(0, |m| m + 1),
    })
}

fn addr_bytes(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

type FlowKey = (u8, u8, Vec<u8>, Option<u16>, Vec<u8>, Option<u16>);

struct Flows {
    cache: HashMap<FlowKey, i64>,
    next_id: i64,
}

impl Flows {
    /// The flow a frame belongs to and its direction (0: source is a).
    fn id(
        &mut self,
        tx: &Transaction,
        rec: i64,
        version: u8,
        protocol: u8,
        src: (Vec<u8>, Option<u16>),
        dst: (Vec<u8>, Option<u16>),
    ) -> rusqlite::Result<(i64, u8)> {
        let (a, b, dir) = if src <= dst {
            (src, dst, 0)
        } else {
            (dst, src, 1)
        };
        let key: FlowKey = (version, protocol, a.0, a.1, b.0, b.1);
        if let Some(flow) = self.cache.get(&key) {
            return Ok((*flow, dir));
        }
        let existing: Option<i64> = tx
            .query_row(
                "SELECT flow_id FROM flows WHERE rec = ?1 AND ip_version = ?2 \
                 AND ip_protocol = ?3 AND a_addr = ?4 AND a_port IS ?5 AND b_addr = ?6 \
                 AND b_port IS ?7",
                params![rec, key.0, key.1, key.2, key.3, key.4, key.5],
                |r| r.get(0),
            )
            .optional()?;
        let flow = match existing {
            Some(flow) => flow,
            None => {
                let flow = self.next_id;
                self.next_id += 1;
                tx.execute(
                    "INSERT INTO flows VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![rec, flow, key.0, key.1, key.2, key.3, key.4, key.5],
                )?;
                flow
            }
        };
        if self.cache.len() >= FLOW_CACHE_ENTRIES {
            self.cache.clear();
        }
        self.cache.insert(key, flow);
        Ok((flow, dir))
    }
}

fn truncate_name(name: Option<String>) -> Option<String> {
    name.map(|mut n| {
        if n.len() > MAX_INTERFACE_NAME_BYTES {
            let mut cut = MAX_INTERFACE_NAME_BYTES;
            while !n.is_char_boundary(cut) {
                cut -= 1;
            }
            n.truncate(cut);
        }
        n
    })
}

#[allow(clippy::too_many_arguments)]
fn insert_frame(
    tx: &Transaction,
    flows: &mut Flows,
    rec: i64,
    ordinal: u64,
    section: u32,
    offset: u64,
    len: u32,
    packet: &ScannedPacket,
) -> rusqlite::Result<()> {
    // Preflight refused any interface with an unparseable link type.
    let Some(link_type) = packet.link_type else {
        return Ok(());
    };
    let h = frame_headers(&packet.data, link_type);
    let link_raw: u16 = match link_type {
        netmon_packet::parse::LinkType::Ethernet => 1,
        netmon_packet::parse::LinkType::NullLoopback => 0,
        netmon_packet::parse::LinkType::Raw => 101,
    };
    let src = h.src.map(addr_bytes);
    let dst = h.dst.map(addr_bytes);
    let flow = match (h.ip_version, h.ip_protocol, &src, &dst) {
        (Some(v), Some(p), Some(s), Some(d)) => Some(flows.id(
            tx,
            rec,
            v,
            p,
            (s.clone(), h.src_port),
            (d.clone(), h.dst_port),
        )?),
        _ => None,
    };
    tx.execute(
        "INSERT OR IGNORE INTO frames VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, \
         ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
        params![
            rec,
            ordinal as i64,
            packet.timestamp_ns as i64,
            packet.data.len() as i64,
            packet.original_len,
            section,
            packet.interface,
            offset as i64,
            len,
            link_raw,
            h.ether_type,
            h.vlan[0],
            h.vlan[1],
            h.ip_version,
            src,
            dst,
            h.ip_protocol,
            h.ttl,
            h.fragment,
            h.src_port,
            h.dst_port,
            h.tcp_flags,
            h.tcp_seq,
            h.tcp_ack,
            h.icmp_type,
            h.icmp_code,
            flow.map(|f| f.0),
            flow.map(|f| f.1),
        ],
    )?;
    Ok(())
}

fn commit_batch(
    tx: Transaction,
    id: &str,
    frame: u64,
    offset: u64,
    first: Option<i64>,
    last: Option<i64>,
    now_ms: u64,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE recordings SET frames_indexed = ?2, checkpoint_frame = ?2, \
         checkpoint_offset = ?3, first_ts_ns = ?4, last_ts_ns = ?5, updated_at_ms = ?6 \
         WHERE recording_id = ?1",
        params![id, frame as i64, offset as i64, first, last, now_ms as i64],
    )?;
    tx.commit()
}

/// Imports `input`, the recording's verified inbox copy, from its start.
/// `preflight` is its preflight result (for the frame total). `room` says
/// how many more bytes the shared cap allows right now.
pub fn import(
    conn: &Connection,
    id: &str,
    input: impl Read,
    preflight: &Preflight,
    limits: &Limits,
    room: impl FnMut() -> u64,
    now_ms: impl Fn() -> u64,
) -> Result<Outcome, ImportError> {
    import_cancellable(conn, id, input, preflight, limits, room, now_ms, || false)
}

/// `import`, also stopping before any batch once `cancelled` says so (the
/// recording is being removed).
#[allow(clippy::too_many_arguments)]
pub fn import_cancellable(
    conn: &Connection,
    id: &str,
    input: impl Read,
    preflight: &Preflight,
    limits: &Limits,
    mut room: impl FnMut() -> u64,
    now_ms: impl Fn() -> u64,
    mut cancelled: impl FnMut() -> bool,
) -> Result<Outcome, ImportError> {
    let start = progress(conn, id)?;
    let mut flows = Flows {
        cache: HashMap::new(),
        next_id: start.next_flow_id,
    };
    let mut first = start.first_ts_ns;
    let mut last = start.last_ts_ns;
    let mut frame: u64 = 0;
    let mut section: u32 = 0;
    let mut checked = Preflight::default();
    let mut scanner = BlockScanner::new(input);
    let mut batches: u32 = 0;

    let batch_estimate = batch_reservation(limits);
    let mut tx: Option<Transaction> = None;
    let mut in_batch_frames: u64 = 0;
    let mut in_batch_bytes: u64 = 0;

    loop {
        let block = match scanner.next_block() {
            Ok(Some(block)) => block,
            Ok(None) => break,
            Err(e) => {
                drop(tx);
                return Ok(Outcome::Refused(e.into()));
            }
        };
        if let Err(refusal) = check_block(block.offset, &block.kind, &mut checked) {
            drop(tx);
            return Ok(Outcome::Refused(refusal));
        }
        // Past the frame limit nothing more is written; stop reading.
        if frame >= limits.max_frames {
            break;
        }
        let resuming = frame < start.frames_indexed;
        if tx.is_none() && !resuming {
            if cancelled() {
                truncate_wal(conn)?;
                return Ok(Outcome::Cancelled { indexed: frame });
            }
            // The cap is read before the previous batch's WAL is
            // truncated, so it sees that batch at its largest.
            if room() < batch_estimate {
                truncate_wal(conn)?;
                return Ok(Outcome::PausedCap { indexed: frame });
            }
            truncate_wal(conn)?;
            tx = Some(conn.unchecked_transaction()?);
        }
        match &block.kind {
            ScannedKind::Section { ordinal, .. } => {
                section = *ordinal;
                if let Some(tx) = &tx {
                    tx.execute(
                        "INSERT OR IGNORE INTO sections VALUES (?1, ?2, ?3)",
                        params![start.rec, section, block.offset as i64],
                    )?;
                }
            }
            ScannedKind::Interface {
                ordinal,
                link_type_raw,
                snaplen,
                name,
                ..
            } => {
                if let Some(tx) = &tx {
                    tx.execute(
                        "INSERT OR IGNORE INTO interfaces VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            start.rec,
                            section,
                            ordinal,
                            link_type_raw,
                            snaplen,
                            truncate_name(name.clone())
                        ],
                    )?;
                }
            }
            ScannedKind::Packet(packet) => {
                if !resuming {
                    let tx = tx.as_ref().expect("a batch is open");
                    insert_frame(
                        tx,
                        &mut flows,
                        start.rec,
                        frame,
                        section,
                        block.offset,
                        block.len,
                        packet,
                    )?;
                    let ts = packet.timestamp_ns as i64;
                    first = Some(first.map_or(ts, |f| f.min(ts)));
                    last = Some(last.map_or(ts, |l| l.max(ts)));
                    in_batch_frames += 1;
                    in_batch_bytes += u64::from(block.len);
                }
                frame += 1;
            }
            ScannedKind::InterfaceStatistics | ScannedKind::Other { .. } => {}
        }
        if in_batch_frames >= limits.batch_frames || in_batch_bytes >= limits.batch_bytes {
            let done = tx.take().expect("a batch is open");
            commit_batch(done, id, frame, scanner.offset(), first, last, now_ms())?;
            in_batch_frames = 0;
            in_batch_bytes = 0;
            batches += 1;
            if limits.stop_after_batches == Some(batches) {
                return Ok(Outcome::Stopped { indexed: frame });
            }
            std::thread::yield_now();
        }
    }

    let indexed = frame.min(limits.max_frames);
    let total = preflight.packets;
    let (state, reason) = if total > indexed {
        ("partial", Some("frame_limit"))
    } else {
        ("indexed", None)
    };
    let tx = match tx.take() {
        Some(tx) => tx,
        None => conn.unchecked_transaction()?,
    };
    tx.execute(
        "UPDATE recordings SET state = ?2, reason = ?3, frames_total = ?4, frames_indexed = ?5, \
         checkpoint_frame = ?5, checkpoint_offset = ?6, first_ts_ns = ?7, last_ts_ns = ?8, \
         updated_at_ms = ?9 WHERE recording_id = ?1",
        params![
            id,
            state,
            reason,
            total as i64,
            indexed as i64,
            scanner.offset() as i64,
            first,
            last,
            now_ms() as i64
        ],
    )?;
    tx.commit()?;
    truncate_wal(conn)?;
    Ok(if state == "partial" {
        Outcome::Partial { indexed, total }
    } else {
        Outcome::Indexed { frames: indexed }
    })
}

/// Deletes every indexed row of a recording (not its catalog row), in
/// batches, for a file that failed part way.
pub fn delete_rows(conn: &Connection, id: &str) -> rusqlite::Result<()> {
    let rec: Option<i64> = conn
        .query_row(
            "SELECT rec FROM recordings WHERE recording_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(rec) = rec else {
        return Ok(());
    };
    loop {
        let n = conn.execute(
            "DELETE FROM frames WHERE rec = ?1 AND frame_ordinal IN \
             (SELECT frame_ordinal FROM frames WHERE rec = ?1 LIMIT 10000)",
            params![rec],
        )?;
        if n == 0 {
            break;
        }
    }
    for table in ["flows", "interfaces", "sections"] {
        conn.execute(&format!("DELETE FROM {table} WHERE rec = ?1"), params![rec])?;
    }
    Ok(())
}

/// Reads all of `input` and returns its length and SHA-256 (lowercase hex).
pub fn hash(mut input: impl Read) -> std::io::Result<(u64, String)> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total += n as u64;
    }
    let digest = ctx.finish();
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok((total, hex))
}
