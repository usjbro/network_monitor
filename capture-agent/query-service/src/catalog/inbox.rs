//! KAN-327: the inbox scan and the catalog thread.
//!
//! Nothing in `inbox/` is trusted, and nothing there is read twice. A file
//! is considered only if its name parses as a recording name and this
//! process's own feed announced that recording as finalized. It's opened
//! without following symlinks, must be a regular file of the announced
//! size, and is copied, while hashing, into a file only this account can
//! write: `query/captures/<name>.pcapng` (0600). Only if the bytes written
//! there hash to the announced SHA-256 is the inbox copy deleted and the
//! private copy preflighted and imported. So the verified bytes are the
//! imported bytes, and no other account can change them afterwards; the
//! index's block offsets point into that private copy.
//!
//! A copy can reach the inbox before the finalized event reaches this
//! process (the relay and this process read the agent separately), so a
//! copy with no event waits `NO_EVENT_GRACE_MS` from when this process first
//! saw it (not the file's own, settable, time), and is then deleted without
//! a catalog row: an unannounced file can't mark a name as failed.

use super::delete::{self, Removals, Step};
use super::expected::{self, Expected};
use super::import::{self, delete_rows, Limits, Outcome};
use super::names::{inbox_name, parse_inbox_name};
use super::preflight::preflight;
use crate::wire::FinalizedFile;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::time::Duration;

/// How long a copy with no matching finalized event waits, from when this
/// process first saw it, before it's deleted.
pub const NO_EVENT_GRACE_MS: u64 = 10 * 60 * 1000;
/// An imported recording is kept this long, then deleted (`delete.rs`).
pub const RETENTION_MS: u64 = 72 * 60 * 60 * 1000;
/// How often the inbox is scanned when no event arrives.
pub const SCAN_INTERVAL: Duration = Duration::from_secs(2);
/// At most this many directory entries are read per scan.
pub const MAX_DIR_ENTRIES: usize = 4096;
/// At most this many announced inbox copies are taken per scan.
pub const MAX_NEW_PER_SCAN: usize = 16;
/// Finalized events waiting for the catalog thread.
pub const EVENT_QUEUE: usize = 256;
/// How soon the catalog thread comes back while a deletion has more to do.
pub const DELETE_TICK: Duration = Duration::from_millis(20);

/// Where the catalog works, and how it measures the shared cap.
#[derive(Debug, Clone)]
pub struct Paths {
    pub inbox: PathBuf,
    /// The service's own copies (`query/captures/`).
    pub captures: PathBuf,
    /// Files counted against the cap besides the copies (`summaries.db`,
    /// `packets.db` and their WAL and SHM files).
    pub counted: Vec<PathBuf>,
    pub cap_bytes: u64,
}

fn file_len(path: &Path) -> u64 {
    std::fs::symlink_metadata(path).map_or(0, |m| m.len())
}

/// The bytes of the regular files in `dir`. A folder with more than
/// `MAX_DIR_ENTRIES` entries counts as full (fails closed), so filling the
/// inbox with entries can't hide bytes from the cap.
fn dir_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for (seen, entry) in entries.flatten().enumerate() {
        if seen >= MAX_DIR_ENTRIES {
            return u64::MAX;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.file_type().is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Bytes used under the shared cap right now.
pub fn usage_bytes(paths: &Paths) -> u64 {
    paths
        .counted
        .iter()
        .map(|p| file_len(p))
        .sum::<u64>()
        .saturating_add(dir_bytes(&paths.inbox))
        .saturating_add(dir_bytes(&paths.captures))
}

fn room(paths: &Paths) -> u64 {
    paths.cap_bytes.saturating_sub(usage_bytes(paths))
}

/// What happened to one recording in one scan (for logs and tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    /// Already imported (or refused for good); nothing to do.
    Done,
    /// No finalized event yet; still inside the grace period.
    Waiting,
    /// No finalized event within the grace period; the copy was deleted.
    Discarded,
    /// No room (or a write error) to take the copy yet; it stays put.
    NoRoom,
    Refused {
        reason: String,
    },
    Imported(Outcome),
}

/// The private copy's path for a recording.
pub fn capture_path(paths: &Paths, id: &str) -> PathBuf {
    paths.captures.join(inbox_name(id))
}

fn open_no_follow(path: &Path) -> std::io::Result<File> {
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

/// Whether a later copy may try again after a refusal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Retry {
    /// The copy didn't match the announcement: a later, correct copy of the
    /// same announced recording may still be imported.
    Allowed,
    /// The announced file itself can't be indexed: the name is done.
    Never,
}

/// Records a refusal of an announced recording: its copies and rows are
/// deleted and the catalog keeps a `failed` row saying why.
fn refuse(
    conn: &Connection,
    paths: &Paths,
    known: &Expected,
    reason: &str,
    retry: Retry,
    now_ms: u64,
) -> rusqlite::Result<Handled> {
    let id = known.recording_id.as_str();
    let _ = std::fs::remove_file(paths.inbox.join(inbox_name(id)));
    let _ = std::fs::remove_file(capture_path(paths, id));
    delete_rows(conn, id)?;
    conn.execute(
        "INSERT OR REPLACE INTO recordings (recording_id, run_id, segment, sha256, bytes, \
         state, reason, imported_at_ms, expires_at_ms, updated_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'failed', ?6, ?7, ?8, ?7)",
        params![
            id,
            known.run_id,
            known.segment,
            known.sha256,
            known.bytes as i64,
            reason,
            now_ms as i64,
            (now_ms + RETENTION_MS) as i64
        ],
    )?;
    if retry == Retry::Never {
        expected::remove(conn, id)?;
    }
    eprintln!("netmon-query: capture {id} refused: {reason}");
    Ok(Handled::Refused {
        reason: reason.to_string(),
    })
}

/// Why taking a copy failed.
enum TakeError {
    /// The inbox copy isn't a regular file (or vanished mid-way).
    NotRegular,
    /// Its size or SHA-256 isn't what the agent announced.
    Mismatch,
    /// Writing the private copy failed (disk, permissions).
    Io(std::io::ErrorKind),
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Copies `input` to `out`, hashing what it writes, reading at most one
/// byte more than `expected_len`. True if exactly the announced bytes
/// were written.
fn copy_hashing(input: &mut File, out: &mut File, known: &Expected) -> Result<bool, TakeError> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    let mut limited = input.take(known.bytes + 1);
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| TakeError::Io(e.kind()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > known.bytes {
            return Ok(false);
        }
        out.write_all(&buf[..n])
            .map_err(|e| TakeError::Io(e.kind()))?;
        ctx.update(&buf[..n]);
    }
    out.sync_all().map_err(|e| TakeError::Io(e.kind()))?;
    Ok(total == known.bytes && hex(ctx.finish().as_ref()) == known.sha256)
}

/// True if our own private copy has the announced size and SHA-256.
fn private_matches(path: &Path, known: &Expected) -> bool {
    let Ok(mut file) = open_no_follow(path) else {
        return false;
    };
    matches!(import::hash(&mut file), Ok((len, digest)) if len == known.bytes && digest == known.sha256)
}

/// Copies the inbox file into the private copy while hashing what it
/// writes. On success the private copy holds exactly the announced bytes
/// and the inbox copy is deleted.
fn take_copy(paths: &Paths, known: &Expected) -> Result<(), TakeError> {
    let id = known.recording_id.as_str();
    let source = paths.inbox.join(inbox_name(id));
    let mut input = open_no_follow(&source).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == std::io::ErrorKind::InvalidInput {
            TakeError::NotRegular
        } else {
            TakeError::Io(e.kind())
        }
    })?;
    let size = input.metadata().map_err(|e| TakeError::Io(e.kind()))?.len();
    if size != known.bytes {
        return Err(TakeError::Mismatch);
    }
    let final_path = capture_path(paths, id);
    let mut part = final_path.clone().into_os_string();
    part.push(".part");
    let part = PathBuf::from(part);
    let _ = std::fs::remove_file(&part);
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&part)
        .map_err(|e| TakeError::Io(e.kind()))?;
    match copy_hashing(&mut input, &mut out, known) {
        Ok(true) => {}
        Ok(false) => {
            let _ = std::fs::remove_file(&part);
            return Err(TakeError::Mismatch);
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    }
    std::fs::rename(&part, &final_path).map_err(|e| TakeError::Io(e.kind()))?;
    let _ = std::fs::remove_file(&source);
    Ok(())
}

/// The catalog's inbox worker. It remembers when it first saw each copy
/// that has no finalized event yet (at most one entry per inbox name).
pub struct Inbox {
    pub paths: Paths,
    pub limits: Limits,
    first_seen: HashMap<String, u64>,
    removals: Removals,
}

impl Inbox {
    pub fn new(paths: Paths, limits: Limits) -> std::io::Result<Inbox> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&paths.captures)?;
        let meta = std::fs::symlink_metadata(&paths.captures)?;
        if !meta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "query/captures is not a directory",
            ));
        }
        Ok(Inbox {
            paths,
            limits,
            first_seen: HashMap::new(),
            removals: Removals::default(),
        })
    }

    /// The removal requests this inbox's importer heeds; the query socket
    /// queues into it.
    pub fn removals(&self) -> Removals {
        self.removals.clone()
    }

    fn inbox_copy(&self, id: &str) -> PathBuf {
        self.paths.inbox.join(inbox_name(id))
    }

    /// Handles one recording: take a newly delivered copy, or import one
    /// already taken (new, interrupted, paused or being reindexed).
    pub fn handle(
        &mut self,
        conn: &Connection,
        id: &str,
        now_ms: &dyn Fn() -> u64,
    ) -> rusqlite::Result<Handled> {
        let now = now_ms();
        let current = state(conn, id)?;
        // Being removed (or about to be): the deletion owns its files.
        if current.as_deref() == Some("deleting") || self.removals.is_requested(id) {
            self.first_seen.remove(id);
            return Ok(Handled::Done);
        }
        let announced = expected::lookup(conn, id)?;
        let in_inbox = std::fs::symlink_metadata(self.inbox_copy(id)).is_ok();

        // Done, or failed for good: a later copy under the name is dropped.
        // A failed name that still has a live announcement may retry.
        if matches!(
            (current.as_deref(), &announced),
            (Some("indexed" | "partial"), _) | (Some("failed"), None)
        ) {
            if in_inbox {
                let _ = std::fs::remove_file(self.inbox_copy(id));
            }
            if announced.is_some() {
                expected::remove(conn, id)?;
            }
            self.first_seen.remove(id);
            return Ok(Handled::Done);
        }

        let resuming = matches!(
            current.as_deref(),
            Some("importing" | "paused" | "reindexing")
        );
        if !resuming {
            let Some(known) = announced else {
                return Ok(self.unannounced(id, in_inbox, now));
            };
            self.first_seen.remove(id);
            let private = capture_path(&self.paths, id);
            if !in_inbox {
                // A crash after taking the copy but before its row: the
                // private copy is ours (0600), so re-hash it and adopt it,
                // or delete it if it doesn't match.
                if std::fs::symlink_metadata(&private).is_err() {
                    return Ok(Handled::Done);
                }
                if !private_matches(&private, &known) {
                    let _ = std::fs::remove_file(&private);
                    return Ok(Handled::Done);
                }
                self.start(conn, &known, now)?;
                return self.import(conn, id, now_ms);
            }
            // Taking the copy briefly needs its size twice under the cap.
            if room(&self.paths) < known.bytes {
                return Ok(Handled::NoRoom);
            }
            let refused = match take_copy(&self.paths, &known) {
                Ok(()) => None,
                Err(TakeError::NotRegular) => Some("not_a_regular_file"),
                Err(TakeError::Mismatch) => Some("source_mismatch"),
                Err(TakeError::Io(kind)) => {
                    eprintln!("netmon-query: capture {id}: taking the copy failed: {kind}");
                    return Ok(Handled::NoRoom);
                }
            };
            if let Some(reason) = refused {
                return refuse(conn, &self.paths, &known, reason, Retry::Allowed, now);
            }
            self.start(conn, &known, now)?;
        }
        self.import(conn, id, now_ms)
    }

    /// Writes the `importing` row for a taken copy and drops its
    /// announcement.
    fn start(&self, conn: &Connection, known: &Expected, now: u64) -> rusqlite::Result<()> {
        let id = known.recording_id.as_str();
        delete_rows(conn, id)?;
        {
            conn.execute(
                "INSERT OR REPLACE INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
                 imported_at_ms, expires_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'importing', ?6, ?7, ?6)",
                params![
                    id,
                    known.run_id,
                    known.segment,
                    known.sha256,
                    known.bytes as i64,
                    now as i64,
                    (now + RETENTION_MS) as i64
                ],
            )?;
            expected::remove(conn, id)?;
        }
        Ok(())
    }

    /// A copy nobody announced: wait out the grace period from first
    /// sight, then delete it. No catalog row either way.
    fn unannounced(&mut self, id: &str, in_inbox: bool, now: u64) -> Handled {
        if !in_inbox {
            self.first_seen.remove(id);
            return Handled::Done;
        }
        let first = *self.first_seen.entry(id.to_string()).or_insert(now);
        if now.saturating_sub(first) < NO_EVENT_GRACE_MS {
            return Handled::Waiting;
        }
        self.first_seen.remove(id);
        let _ = std::fs::remove_file(self.inbox_copy(id));
        eprintln!("netmon-query: capture {id} discarded: no_finalized_event");
        Handled::Discarded
    }

    /// Preflights and imports the private copy of a recording whose row
    /// is `importing`, `paused` or `reindexing`.
    fn import(
        &mut self,
        conn: &Connection,
        id: &str,
        now_ms: &dyn Fn() -> u64,
    ) -> rusqlite::Result<Handled> {
        let now = now_ms();
        let (known, paused, indexed): (Expected, bool, i64) = conn.query_row(
            "SELECT run_id, segment, sha256, bytes, state, frames_indexed FROM recordings \
             WHERE recording_id = ?1",
            params![id],
            |r| {
                Ok((
                    Expected {
                        recording_id: id.to_string(),
                        run_id: r.get(0)?,
                        segment: r.get(1)?,
                        sha256: r.get(2)?,
                        bytes: r.get::<_, i64>(3)? as u64,
                        packets: 0,
                        seen_at_ms: now,
                    },
                    r.get::<_, String>(4)? == "paused",
                    r.get(5)?,
                ))
            },
        )?;
        let batch = import::batch_reservation(&self.limits);
        if paused && room(&self.paths) < batch {
            return Ok(Handled::Imported(Outcome::PausedCap {
                indexed: indexed as u64,
            }));
        }
        let path = capture_path(&self.paths, id);
        let report = match open_no_follow(&path) {
            Ok(file) => match preflight(std::io::BufReader::new(file)) {
                Ok(report) => report,
                Err(refusal) => {
                    let reason = refusal.to_string();
                    return refuse(conn, &self.paths, &known, &reason, Retry::Never, now);
                }
            },
            Err(_) => {
                return refuse(conn, &self.paths, &known, "copy_missing", Retry::Never, now);
            }
        };
        conn.execute(
            "UPDATE recordings SET state = 'importing', reason = NULL, frames_total = ?2 \
             WHERE recording_id = ?1",
            params![id, report.packets as i64],
        )?;
        let Ok(file) = open_no_follow(&path) else {
            return refuse(conn, &self.paths, &known, "copy_missing", Retry::Never, now);
        };
        let paths = &self.paths;
        let removals = &self.removals;
        let outcome = import::import_cancellable(
            conn,
            id,
            std::io::BufReader::new(file),
            &report,
            &self.limits,
            || room(paths),
            now_ms,
            || removals.is_requested(id),
        );
        let reason = match outcome {
            Ok(Outcome::Refused(refusal)) => refusal.to_string(),
            Ok(Outcome::PausedCap { indexed }) => {
                conn.execute(
                    "UPDATE recordings SET state = 'paused', reason = 'cap', updated_at_ms = ?2 \
                     WHERE recording_id = ?1",
                    params![id, now as i64],
                )?;
                return Ok(Handled::Imported(Outcome::PausedCap { indexed }));
            }
            Ok(outcome) => return Ok(Handled::Imported(outcome)),
            Err(import::ImportError::Sqlite(e)) => return Err(e),
            Err(import::ImportError::Io(kind)) => format!("io_error {kind}"),
        };
        refuse(conn, &self.paths, &known, &reason, Retry::Never, now)
    }

    /// One pass: recordings already taken first (interrupted, paused,
    /// reindexing), then announced copies, then the rest (which only wait
    /// or go).
    pub fn scan(
        &mut self,
        conn: &Connection,
        now_ms: &dyn Fn() -> u64,
    ) -> rusqlite::Result<Vec<(String, Handled)>> {
        let mut stmt = conn.prepare(
            "SELECT recording_id FROM recordings \
             WHERE state IN ('importing', 'reindexing', 'paused') ORDER BY recording_id",
        )?;
        let mut ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        // Announced recordings come from the expected table (at most
        // MAX_EXPECTED rows), so directory order can't crowd them out.
        let mut stmt = conn.prepare(
            "SELECT e.recording_id FROM expected e \
             LEFT JOIN recordings r ON r.recording_id = e.recording_id \
             ORDER BY (r.state IN ('indexed', 'partial')) DESC, e.seen_at_ms, e.recording_id",
        )?;
        let announced: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .filter_map(Result::ok)
            // (3) Only a regular file (or our own copy left by a crash) is
            // work; a directory or other entry under the name is skipped
            // until it's replaced, so it can't hold a slot.
            .filter(|id: &String| {
                std::fs::symlink_metadata(self.paths.inbox.join(inbox_name(id)))
                    .is_ok_and(|m| m.file_type().is_file())
                    || std::fs::symlink_metadata(capture_path(&self.paths, id)).is_ok()
            })
            .take(MAX_NEW_PER_SCAN)
            .collect();
        drop(stmt);
        for id in announced {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        // Unannounced copies (which only wait or go), from the directory.
        if let Ok(entries) = std::fs::read_dir(&self.paths.inbox) {
            for (seen, entry) in entries.flatten().enumerate() {
                if seen >= MAX_DIR_ENTRIES {
                    eprintln!(
                        "netmon-query: inbox holds over {MAX_DIR_ENTRIES} entries; \
                         scanning the first"
                    );
                    break;
                }
                if let Some(name) = entry.file_name().to_str().and_then(parse_inbox_name) {
                    if !ids.contains(&name) && expected::lookup(conn, &name)?.is_none() {
                        ids.push(name);
                    }
                }
            }
        }
        self.first_seen.retain(|id, _| ids.contains(id));

        let mut handled = Vec::new();
        for id in ids {
            match self.handle(conn, &id, now_ms) {
                Ok(outcome) => handled.push((id, outcome)),
                Err(e) => eprintln!("netmon-query: capture {id}: {e}; retrying next scan"),
            }
        }
        if let Err(e) = self.sweep_captures(conn) {
            eprintln!("netmon-query: catalog sweep: {e}");
        }
        Ok(handled)
    }

    /// Deletes what in `captures/` nothing accounts for: `.part` files
    /// (an interrupted take) and copies with neither a catalog row nor an
    /// announcement.
    fn sweep_captures(&self, conn: &Connection) -> rusqlite::Result<()> {
        let Ok(entries) = std::fs::read_dir(&self.paths.captures) else {
            return Ok(());
        };
        for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                let _ = std::fs::remove_file(entry.path());
                continue;
            };
            let owned = match parse_inbox_name(name) {
                Some(id) => {
                    state(conn, &id)?.is_some_and(|s| s != "failed")
                        || expected::lookup(conn, &id)?.is_some()
                }
                // Anything else, a .part included, is left over: a take
                // runs only on this thread, never during a sweep.
                None => false,
            };
            if !owned {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        Ok(())
    }
}

/// A handle for sending finalized events to the catalog thread. Sending
/// never blocks the feed: a full queue drops the event (its copy then
/// waits out the grace period and is discarded).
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
/// ends; a database error is logged and retried at the next scan.
pub fn spawn(conn: Connection, inbox: Inbox, now_ms: fn() -> u64) -> std::io::Result<Catalog> {
    let (tx, rx) = std::sync::mpsc::sync_channel(EVENT_QUEUE);
    std::thread::Builder::new()
        .name("catalog".into())
        .spawn(move || run(conn, inbox, now_ms, rx))?;
    Ok(Catalog { events: tx })
}

/// One pass of removal work: queued removals start, expired recordings
/// start, and every deletion moves on within its budget. True while a
/// deletion has more to do.
pub fn remove_pass(conn: &Connection, inbox: &Inbox, now_ms: u64) -> rusqlite::Result<bool> {
    // Each request stays queued (so the importer keeps heeding it) until
    // its tombstone is committed; an error leaves the rest for next pass.
    let mut removed_by_operator = false;
    for id in inbox.removals.snapshot() {
        if delete::begin(conn, &id, now_ms)? {
            eprintln!("netmon-query: capture {id} removal requested; deleting");
            removed_by_operator = true;
        }
        inbox.removals.done(&id);
    }
    // Expiry starts first, so an expiring recording counts as a removal
    // under way below.
    delete::expire(conn, now_ms)?;
    // While any removal is under way (a restart included, since the
    // tombstone persists) set-aside databases go too; otherwise they go at
    // 72 hours.
    let removing = removed_by_operator
        || conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM recordings WHERE state = 'deleting')",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(false);
    delete::expire_aside(&inbox.paths, now_ms, removing);
    let steps = delete::run_pending(conn, &inbox.paths, now_ms)?;
    // Free pages are returned whether or not a tombstone is left, so a
    // vacuum interrupted by a crash or an error is finished next pass.
    delete::reclaim(conn)?;
    Ok(steps.iter().any(|(_, step)| *step == Step::More))
}

fn run(conn: Connection, mut inbox: Inbox, now_ms: fn() -> u64, rx: Receiver<FinalizedFile>) {
    let mut more_to_delete = false;
    let mut last_scan: Option<std::time::Instant> = None;
    loop {
        let wait = if more_to_delete {
            DELETE_TICK
        } else {
            SCAN_INTERVAL
        };
        let mut event_arrived = false;
        match rx.recv_timeout(wait) {
            Ok(event) => {
                event_arrived = true;
                if let Err(e) = expected::record(&conn, &event, now_ms()) {
                    eprintln!("netmon-query: catalog: recording a finalized file: {e}");
                }
                while let Ok(event) = rx.try_recv() {
                    let _ = expected::record(&conn, &event, now_ms());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        more_to_delete = match remove_pass(&conn, &inbox, now_ms()) {
            Ok(more) => more,
            Err(e) => {
                eprintln!("netmon-query: catalog removal: {e}; retrying next pass");
                false
            }
        };
        let due = last_scan.is_none_or(|t| t.elapsed() >= SCAN_INTERVAL);
        if !(event_arrived || due) {
            continue;
        }
        last_scan = Some(std::time::Instant::now());
        let _ = expected::prune(&conn, now_ms());
        if let Err(e) = inbox.scan(&conn, &now_ms) {
            eprintln!("netmon-query: catalog scan: {e}");
        }
    }
}
