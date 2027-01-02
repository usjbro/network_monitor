//! KAN-327: capture files the agent announced as finalized on this
//! process's own feed, waiting for their copy to reach the inbox. These
//! rows, not anything in the inbox, say what size and SHA-256 a copy must
//! have. Persisted, so a restart between the event and the copy loses
//! nothing; bounded by count and age.

use super::names::recording_id;
use crate::wire::FinalizedFile;
use rusqlite::{params, Connection, OptionalExtension};

/// At most this many expected files are kept; the oldest go first.
pub const MAX_EXPECTED: i64 = 256;
/// An expected file older than this is forgotten (the import window).
pub const MAX_EXPECTED_AGE_MS: u64 = 72 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub recording_id: String,
    pub run_id: String,
    pub segment: u32,
    pub sha256: String,
    pub bytes: u64,
    pub packets: u64,
    pub seen_at_ms: u64,
}

/// Records a finalized event. An event whose `runId` isn't a canonical
/// UUID is ignored (returns `Ok(None)`). A later event for the same name
/// replaces the earlier one.
pub fn record(
    conn: &Connection,
    event: &FinalizedFile,
    now_ms: u64,
) -> rusqlite::Result<Option<String>> {
    let Some(id) = recording_id(&event.run_id, event.segment) else {
        return Ok(None);
    };
    let (Ok(bytes), Ok(packets)) = (i64::try_from(event.bytes), i64::try_from(event.packets))
    else {
        return Ok(None);
    };
    conn.execute(
        "INSERT INTO expected (recording_id, run_id, segment, sha256, bytes, packets, seen_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT (recording_id) DO UPDATE SET sha256 = excluded.sha256, \
         bytes = excluded.bytes, packets = excluded.packets, seen_at_ms = excluded.seen_at_ms",
        params![
            id,
            event.run_id,
            event.segment,
            event.sha256,
            bytes,
            packets,
            now_ms as i64
        ],
    )?;
    prune(conn, now_ms)?;
    Ok(Some(id))
}

/// Drops expected files past the age limit, then the oldest past the count.
pub fn prune(conn: &Connection, now_ms: u64) -> rusqlite::Result<()> {
    let cutoff = now_ms.saturating_sub(MAX_EXPECTED_AGE_MS) as i64;
    conn.execute(
        "DELETE FROM expected WHERE seen_at_ms < ?1",
        params![cutoff],
    )?;
    conn.execute(
        "DELETE FROM expected WHERE recording_id IN (SELECT recording_id FROM expected \
         ORDER BY seen_at_ms DESC, recording_id DESC LIMIT -1 OFFSET ?1)",
        params![MAX_EXPECTED],
    )?;
    Ok(())
}

pub fn lookup(conn: &Connection, id: &str) -> rusqlite::Result<Option<Expected>> {
    conn.query_row(
        "SELECT recording_id, run_id, segment, sha256, bytes, packets, seen_at_ms \
         FROM expected WHERE recording_id = ?1",
        params![id],
        |r| {
            Ok(Expected {
                recording_id: r.get(0)?,
                run_id: r.get(1)?,
                segment: r.get(2)?,
                sha256: r.get(3)?,
                bytes: r.get::<_, i64>(4)? as u64,
                packets: r.get::<_, i64>(5)? as u64,
                seen_at_ms: r.get::<_, i64>(6)? as u64,
            })
        },
    )
    .optional()
}

pub fn remove(conn: &Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM expected WHERE recording_id = ?1", params![id])?;
    Ok(())
}
