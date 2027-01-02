//! KAN-327 stage 4: removing a recording, when the operator asks or 72
//! hours after import.
//!
//! Deletion is paired and tombstoned (spec section 5). The catalog row is
//! first marked `deleting`, so queries stop treating it as data; then its
//! frames go in bounded batches, then its other rows, then its private copy
//! and any inbox copy under its name, and only then the catalog row. Each
//! step is committed on its own, so a crash anywhere leaves a `deleting`
//! row that the catalog thread finishes after the restart. Freed pages are
//! returned to the disk (`packets.db` is `auto_vacuum=INCREMENTAL`), so the
//! shared cap sees the room.
//!
//! Deleting rows doesn't securely erase them from an SSD; the docs say so.

use super::expected;
use super::inbox::{capture_path, Paths, RETENTION_MS};
use super::names::inbox_name;
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Removal requests waiting for the catalog thread.
pub const MAX_PENDING_REMOVALS: usize = 16;
/// At most this many expired recordings start deleting per pass.
pub const MAX_EXPIRED_PER_PASS: usize = 16;
/// Frames deleted per statement.
pub const FRAME_BATCH: i64 = 10_000;
/// Deletion work per pass, so an import or a scan still gets its turn.
pub const PASS_BUDGET: Duration = Duration::from_millis(250);

/// Removal requests from the query socket to the catalog thread. The
/// importer also reads it, so a removal stops an import at its next batch.
#[derive(Clone, Default)]
pub struct Removals {
    pending: Arc<Mutex<Vec<String>>>,
}

impl Removals {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Queues a removal. False when `MAX_PENDING_REMOVALS` are already
    /// waiting (asking again for one already queued is always true).
    pub fn request(&self, id: &str) -> bool {
        let mut pending = self.lock();
        if pending.iter().any(|p| p == id) {
            return true;
        }
        if pending.len() >= MAX_PENDING_REMOVALS {
            return false;
        }
        pending.push(id.to_string());
        true
    }

    pub fn is_requested(&self, id: &str) -> bool {
        self.lock().iter().any(|p| p == id)
    }

    /// Takes every waiting request.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.lock())
    }

    /// The waiting requests, left queued until `done`.
    pub fn snapshot(&self) -> Vec<String> {
        self.lock().clone()
    }

    /// Drops one request once its tombstone is committed.
    pub fn done(&self, id: &str) {
        self.lock().retain(|p| p != id);
    }
}

const ASIDE_PREFIX: &str = "packets.db.unknown-";

/// Deletes the unreadable databases a rebuild moved aside
/// (`packets.db.unknown-<ms>` and their WAL and SHM files): once they're
/// `RETENTION_MS` old, or all of them when `all` (a removal is under way,
/// and an unreadable file can't be purged per recording). They hold
/// index rows only, never payload. Returns how many files went.
pub fn expire_aside(paths: &Paths, now_ms: u64, all: bool) -> usize {
    let Some(dir) = paths
        .counted
        .iter()
        .find(|p| p.file_name().is_some_and(|n| n == "packets.db"))
        .and_then(|p| p.parent())
    else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(ASIDE_PREFIX)) else {
            continue;
        };
        let stamp = rest
            .strip_suffix("-wal")
            .or_else(|| rest.strip_suffix("-shm"))
            .unwrap_or(rest);
        // An unparseable stamp isn't one this process wrote: leave it.
        let Ok(moved_at) = stamp.parse::<u64>() else {
            continue;
        };
        let due = all || now_ms >= moved_at.saturating_add(RETENTION_MS);
        if due && remove_file(&entry.path()).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        eprintln!("netmon-query: {removed} set-aside packets.db file(s) deleted");
    }
    removed
}

/// Marks a recording `deleting` and drops its announcement, so the same
/// file can't be handed over again. False if there's no such row.
pub fn begin(conn: &Connection, id: &str, now_ms: u64) -> rusqlite::Result<bool> {
    // One transaction: a crash can't leave the tombstone without the
    // announcement dropped (which would let the file be handed over again).
    let tx = conn.unchecked_transaction()?;
    let marked = tx.execute(
        "UPDATE recordings SET state = 'deleting', reason = NULL, updated_at_ms = ?2 \
         WHERE recording_id = ?1 AND state != 'deleting'",
        params![id, now_ms as i64],
    )?;
    expected::remove(&tx, id)?;
    tx.commit()?;
    let exists = marked > 0
        || conn
            .query_row(
                "SELECT 1 FROM recordings WHERE recording_id = ?1",
                params![id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
    Ok(exists)
}

/// Starts deleting recordings whose expiry has passed, oldest first.
pub fn expire(conn: &Connection, now_ms: u64) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT recording_id FROM recordings \
         WHERE expires_at_ms <= ?1 AND state != 'deleting' \
         ORDER BY expires_at_ms, recording_id LIMIT ?2",
    )?;
    let ids: Vec<String> = stmt
        .query_map(params![now_ms as i64, MAX_EXPIRED_PER_PASS as i64], |r| {
            r.get(0)
        })?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);
    for id in &ids {
        begin(conn, id, now_ms)?;
        eprintln!("netmon-query: capture {id} expired; deleting");
    }
    Ok(ids)
}

/// How far one deletion got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The budget ran out; more next pass.
    More,
    /// Every row and file is gone.
    Removed,
    /// A file couldn't be deleted; the row stays `deleting` with reason
    /// `copy_not_removed`, retried next pass.
    Stuck,
}

fn remove_file(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Returns any free pages to the disk (a no-op when there are none).
pub fn reclaim(conn: &Connection) -> rusqlite::Result<()> {
    let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    if free > 0 {
        vacuum(conn)?;
    }
    Ok(())
}

/// Returns free pages to the disk and empties the WAL.
fn vacuum(conn: &Connection) -> rusqlite::Result<()> {
    {
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    }
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
}

/// Carries one `deleting` recording as far as `deadline` allows.
pub fn step(
    conn: &Connection,
    paths: &Paths,
    id: &str,
    deadline: Instant,
    now_ms: u64,
) -> rusqlite::Result<Step> {
    let row: Option<(i64, Option<String>)> = conn
        .query_row(
            "SELECT rec, reason FROM recordings WHERE recording_id = ?1 AND state = 'deleting'",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((rec, reason)) = row else {
        return Ok(Step::Removed);
    };
    loop {
        let n = conn.execute(
            "DELETE FROM frames WHERE rec = ?1 AND frame_ordinal IN \
             (SELECT frame_ordinal FROM frames WHERE rec = ?1 LIMIT ?2)",
            params![rec, FRAME_BATCH],
        )?;
        if n == 0 {
            break;
        }
        if Instant::now() >= deadline {
            return Ok(Step::More);
        }
    }
    {
        let tx = conn.unchecked_transaction()?;
        for table in ["flows", "interfaces", "sections"] {
            tx.execute(&format!("DELETE FROM {table} WHERE rec = ?1"), params![rec])?;
        }
        tx.commit()?;
    }
    for path in [capture_path(paths, id), paths.inbox.join(inbox_name(id))] {
        if let Err(e) = remove_file(&path) {
            if reason.is_none() {
                eprintln!(
                    "netmon-query: capture {id}: copy not removed ({:?}); retrying",
                    e.kind()
                );
            }
            conn.execute(
                "UPDATE recordings SET reason = 'copy_not_removed', updated_at_ms = ?2 \
                 WHERE rec = ?1",
                params![rec, now_ms as i64],
            )?;
            return Ok(Step::Stuck);
        }
    }
    {
        // The announcement again, with the row: nothing may outlive the
        // tombstone that could let the same file be imported again.
        let tx = conn.unchecked_transaction()?;
        expected::remove(&tx, id)?;
        tx.execute("DELETE FROM recordings WHERE rec = ?1", params![rec])?;
        tx.commit()?;
    }
    vacuum(conn)?;
    eprintln!("netmon-query: capture {id} removed");
    Ok(Step::Removed)
}

/// One pass over every `deleting` recording, within `PASS_BUDGET`.
pub fn run_pending(
    conn: &Connection,
    paths: &Paths,
    now_ms: u64,
) -> rusqlite::Result<Vec<(String, Step)>> {
    let deadline = Instant::now() + PASS_BUDGET;
    let mut stmt = conn.prepare(
        "SELECT recording_id FROM recordings WHERE state = 'deleting' \
         ORDER BY updated_at_ms, recording_id",
    )?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);
    let mut steps = Vec::new();
    for id in ids {
        if Instant::now() >= deadline {
            steps.push((id, Step::More));
            continue;
        }
        let step = step(conn, paths, &id, deadline, now_ms)?;
        steps.push((id, step));
    }
    Ok(steps)
}
