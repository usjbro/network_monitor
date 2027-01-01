//! KAN-327: the inbox scan and the catalog thread.
//!
//! Nothing in `inbox/` is trusted. A file is considered only if its name
//! parses as a recording name; it's opened without following symlinks and
//! must be a regular file. It's imported only if this process's own feed
//! announced that recording as finalized and the copy's size and SHA-256
//! match that announcement, and only after it passes preflight.
//!
//! A copy can reach the inbox before the finalized event reaches this
//! process (the relay and this process read the agent separately), so a
//! copy with no event waits `NO_EVENT_GRACE_MS` before it's refused.

use super::expected::{self, Expected};
use super::import::{self, delete_rows, Limits, Outcome};
use super::names::{inbox_name, parse_inbox_name};
use super::preflight::preflight;
use crate::wire::FinalizedFile;
use rusqlite::{params, Connection, OptionalExtension};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::Duration;

/// How long a copy with no matching finalized event waits before it's
/// refused and deleted.
pub const NO_EVENT_GRACE_MS: u64 = 10 * 60 * 1000;
/// An imported recording is kept this long (stage 4 enforces the expiry).
pub const RETENTION_MS: u64 = 72 * 60 * 60 * 1000;
/// How often the inbox is scanned when no event arrives.
pub const SCAN_INTERVAL: Duration = Duration::from_secs(2);
/// At most this many inbox entries are looked at per scan.
pub const MAX_SCAN_ENTRIES: usize = 64;
/// Finalized events waiting for the catalog thread.
pub const EVENT_QUEUE: usize = 256;

/// Where the catalog works, and how it measures the shared cap.
pub struct Paths {
    pub inbox: PathBuf,
    /// Files counted against the cap besides the inbox copies
    /// (`summaries.db`, `packets.db` and their WAL and SHM files).
    pub counted: Vec<PathBuf>,
    pub cap_bytes: u64,
}

fn file_len(path: &Path) -> u64 {
    std::fs::symlink_metadata(path).map_or(0, |m| m.len())
}

/// Bytes used under the shared cap right now.
pub fn usage_bytes(paths: &Paths) -> u64 {
    let mut total: u64 = paths.counted.iter().map(|p| file_len(p)).sum();
    if let Ok(entries) = std::fs::read_dir(&paths.inbox) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.file_type().is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

/// What happened to one inbox file in one scan (for logs and tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    /// Already imported (or refused); nothing to do.
    Done,
    /// No finalized event yet; still inside the grace period.
    Waiting,
    Refused {
        reason: String,
    },
    Imported(Outcome),
}

fn open_copy(path: &Path) -> std::io::Result<File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn state(conn: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT state FROM recordings WHERE recording_id = ?1",
        params![id],
        |r| r.get(0),
    )
    .optional()
}

/// Records a refusal: the copy is deleted, its rows too, and the catalog
/// keeps a `failed` row saying why.
fn refuse(
    conn: &Connection,
    path: &Path,
    id: &str,
    known: Option<&Expected>,
    reason: &str,
    now_ms: u64,
) -> rusqlite::Result<Handled> {
    let _ = std::fs::remove_file(path);
    delete_rows(conn, id)?;
    let (run_id, segment, sha, bytes) = match known {
        Some(e) => (
            e.run_id.as_str(),
            e.segment,
            e.sha256.as_str(),
            e.bytes as i64,
        ),
        None => {
            let (run, seg) = super::names::parse_recording_id(id).unwrap_or(("", 0));
            (run, seg, "", 0)
        }
    };
    conn.execute(
        "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, reason, \
         imported_at_ms, expires_at_ms, updated_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'failed', ?6, ?7, ?8, ?7) \
         ON CONFLICT (recording_id) DO UPDATE SET state = 'failed', reason = excluded.reason, \
         updated_at_ms = excluded.updated_at_ms",
        params![
            id,
            run_id,
            segment,
            sha,
            bytes,
            reason,
            now_ms as i64,
            (now_ms + RETENTION_MS) as i64
        ],
    )?;
    expected::remove(conn, id)?;
    eprintln!("netmon-query: capture {id} refused: {reason}");
    Ok(Handled::Refused {
        reason: reason.to_string(),
    })
}

/// Handles one inbox file: verify, preflight and import a new copy, or
/// resume one already under way.
pub fn handle(
    conn: &mut Connection,
    paths: &Paths,
    id: &str,
    limits: &Limits,
    now_ms: &dyn Fn() -> u64,
) -> rusqlite::Result<Handled> {
    let path = paths.inbox.join(inbox_name(id));
    let now = now_ms();
    let current = state(conn, id)?;
    match current.as_deref() {
        Some("indexed" | "partial") => return Ok(Handled::Done),
        Some("failed") => {
            // A refused name's copy is never imported; a new copy is removed.
            let _ = std::fs::remove_file(&path);
            return Ok(Handled::Done);
        }
        _ => {}
    }

    // A paused import stays paused, without re-reading its copy, until
    // the cap has room for a batch.
    if current.as_deref() == Some("paused") {
        let room = paths.cap_bytes.saturating_sub(usage_bytes(paths));
        if room < limits.batch_frames * import::EST_BYTES_PER_FRAME {
            let indexed: i64 = conn.query_row(
                "SELECT frames_indexed FROM recordings WHERE recording_id = ?1",
                params![id],
                |r| r.get(0),
            )?;
            return Ok(Handled::Imported(Outcome::PausedCap {
                indexed: indexed as u64,
            }));
        }
    }

    let mut file = match open_copy(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Handled::Done),
        Err(_) => return refuse(conn, &path, id, None, "not_a_regular_file", now),
    };

    let resuming = matches!(
        current.as_deref(),
        Some("importing" | "paused" | "reindexing")
    );
    let identity: Expected = if resuming {
        let (run_id, segment, sha256, bytes): (String, u32, String, i64) = conn.query_row(
            "SELECT run_id, segment, sha256, bytes FROM recordings WHERE recording_id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        Expected {
            recording_id: id.to_string(),
            run_id,
            segment,
            sha256,
            bytes: bytes as u64,
            packets: 0,
            seen_at_ms: now,
        }
    } else {
        match expected::lookup(conn, id)? {
            Some(e) => e,
            None => {
                let age = file
                    .metadata()
                    .map(|m| now.saturating_sub((m.mtime().max(0) as u64).saturating_mul(1000)))
                    .unwrap_or(u64::MAX);
                if age < NO_EVENT_GRACE_MS {
                    return Ok(Handled::Waiting);
                }
                return refuse(conn, &path, id, None, "no_finalized_event", now);
            }
        }
    };

    // The copy must be exactly what the agent finalized.
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    if size != identity.bytes {
        return refuse(conn, &path, id, Some(&identity), "source_mismatch", now);
    }
    let digest = match import::hash(&mut file) {
        Ok((n, digest)) if n == identity.bytes => digest,
        _ => return refuse(conn, &path, id, Some(&identity), "source_mismatch", now),
    };
    if digest != identity.sha256 {
        return refuse(conn, &path, id, Some(&identity), "source_mismatch", now);
    }

    if file.seek(SeekFrom::Start(0)).is_err() {
        return Ok(Handled::Waiting);
    }
    let report = match preflight(std::io::BufReader::new(&mut file)) {
        Ok(report) => report,
        Err(refusal) => {
            return refuse(conn, &path, id, Some(&identity), &refusal.to_string(), now);
        }
    };

    if !resuming {
        conn.execute(
            "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
             frames_total, imported_at_ms, expires_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'importing', ?6, ?7, ?8, ?7)",
            params![
                id,
                identity.run_id,
                identity.segment,
                identity.sha256,
                identity.bytes as i64,
                report.packets as i64,
                now as i64,
                (now + RETENTION_MS) as i64
            ],
        )?;
        expected::remove(conn, id)?;
    } else {
        conn.execute(
            "UPDATE recordings SET state = 'importing', reason = NULL, frames_total = ?2 \
             WHERE recording_id = ?1",
            params![id, report.packets as i64],
        )?;
    }

    if file.seek(SeekFrom::Start(0)).is_err() {
        return Ok(Handled::Waiting);
    }
    let cap = paths.cap_bytes;
    let outcome = import::import(
        conn,
        id,
        std::io::BufReader::new(&mut file),
        &report,
        limits,
        || cap.saturating_sub(usage_bytes(paths)),
        now_ms,
    );
    match outcome {
        Ok(Outcome::Refused(refusal)) => {
            refuse(conn, &path, id, Some(&identity), &refusal.to_string(), now)
        }
        Ok(Outcome::PausedCap { indexed }) => {
            conn.execute(
                "UPDATE recordings SET state = 'paused', reason = 'cap', updated_at_ms = ?2 \
                 WHERE recording_id = ?1",
                params![id, now as i64],
            )?;
            Ok(Handled::Imported(Outcome::PausedCap { indexed }))
        }
        Ok(outcome) => Ok(Handled::Imported(outcome)),
        Err(import::ImportError::Sqlite(e)) => Err(e),
        Err(import::ImportError::Io(kind)) => refuse(
            conn,
            &path,
            id,
            Some(&identity),
            &format!("io_error {kind}"),
            now,
        ),
    }
}

/// One pass over the inbox.
pub fn scan(
    conn: &mut Connection,
    paths: &Paths,
    limits: &Limits,
    now_ms: &dyn Fn() -> u64,
) -> rusqlite::Result<Vec<(String, Handled)>> {
    let mut ids: Vec<String> = match std::fs::read_dir(&paths.inbox) {
        Ok(entries) => entries
            .flatten()
            .take(MAX_SCAN_ENTRIES * 4)
            .filter_map(|e| e.file_name().to_str().and_then(parse_inbox_name))
            .collect(),
        Err(_) => Vec::new(),
    };
    ids.sort();
    ids.truncate(MAX_SCAN_ENTRIES);
    // Recordings whose import stopped part way are picked up even if
    // their copy sorted past the limit.
    let mut stmt = conn.prepare(
        "SELECT recording_id FROM recordings WHERE state IN ('importing', 'reindexing', 'paused')",
    )?;
    let pending: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);
    for id in pending {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let mut handled = Vec::new();
    for id in ids {
        let outcome = handle(conn, paths, &id, limits, now_ms)?;
        handled.push((id, outcome));
    }
    Ok(handled)
}

/// Resolves a recording that is mid-import but whose copy is gone.
fn forget_missing(conn: &Connection, paths: &Paths, now_ms: u64) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(
        "SELECT recording_id FROM recordings WHERE state IN ('importing', 'reindexing', 'paused')",
    )?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);
    for id in ids {
        let path = paths.inbox.join(inbox_name(&id));
        if std::fs::symlink_metadata(&path).is_err() {
            delete_rows(conn, &id)?;
            conn.execute(
                "UPDATE recordings SET state = 'failed', reason = 'copy_missing', \
                 updated_at_ms = ?2 WHERE recording_id = ?1",
                params![id, now_ms as i64],
            )?;
        }
    }
    Ok(())
}

/// A handle for sending finalized events to the catalog thread. Sending
/// never blocks the feed: a full queue drops the event (its copy then
/// waits out the grace period and is refused).
#[derive(Clone)]
pub struct Catalog {
    events: SyncSender<FinalizedFile>,
}

impl Catalog {
    pub fn offer(&self, event: FinalizedFile) -> bool {
        self.events.try_send(event).is_ok()
    }
}

/// Starts the catalog thread. It owns `conn` and runs until the process
/// ends; a database error is logged and the thread waits a scan interval
/// before trying again.
pub fn spawn(
    mut conn: Connection,
    paths: Paths,
    limits: Limits,
    now_ms: fn() -> u64,
) -> std::io::Result<Catalog> {
    let (tx, rx) = std::sync::mpsc::sync_channel(EVENT_QUEUE);
    std::thread::Builder::new()
        .name("catalog".into())
        .spawn(move || run(&mut conn, &paths, &limits, now_ms, rx))?;
    Ok(Catalog { events: tx })
}

fn run(
    conn: &mut Connection,
    paths: &Paths,
    limits: &Limits,
    now_ms: fn() -> u64,
    rx: Receiver<FinalizedFile>,
) {
    if let Err(e) = forget_missing(conn, paths, now_ms()) {
        eprintln!("netmon-query: catalog start-up: {e}");
    }
    loop {
        match rx.recv_timeout(SCAN_INTERVAL) {
            Ok(event) => {
                if let Err(e) = expected::record(conn, &event, now_ms()) {
                    eprintln!("netmon-query: catalog: recording a finalized file: {e}");
                }
                // Drain what else arrived before scanning.
                while let Ok(event) = rx.try_recv() {
                    let _ = expected::record(conn, &event, now_ms());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let _ = expected::prune(conn, now_ms());
        if let Err(e) = scan(conn, paths, limits, &now_ms) {
            eprintln!("netmon-query: catalog scan: {e}");
        }
    }
}
