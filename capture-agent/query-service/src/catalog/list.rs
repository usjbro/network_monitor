//! KAN-327 stage 3: the read-only `recordings` answer. The catalog thread
//! keeps the one writer on `packets.db`; this reads through its own
//! read-only connection (WAL lets it read while the import writes).
//!
//! The answer carries what the Recordings panel and the relay's cap check
//! need: each catalog row (never a path, a hash or a packet field) plus the
//! shared cap and the bytes used under it.

use crate::catalog::inbox::{usage_bytes, Paths};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;

/// At most this many recordings are listed, newest first.
pub const MAX_LISTED: usize = 256;
/// Integers above this lose precision in JavaScript.
const MAX_SAFE: u64 = 1 << 53;

pub struct Reader {
    conn: Mutex<Connection>,
    paths: Paths,
}

/// One answer: rows newest first, the cap and the bytes used under it.
#[derive(Debug, Clone, PartialEq)]
pub struct Listing {
    pub recordings: Vec<Value>,
    pub cap_bytes: u64,
    pub used_bytes: u64,
    /// For one recording: whether this process still holds its finalized
    /// event, without which a copy is never imported.
    pub announced: Option<bool>,
}

const COLUMNS: &str = "SELECT recording_id, run_id, segment, state, reason, bytes, \
     frames_total, frames_indexed, first_ts_ns, last_ts_ns, imported_at_ms, expires_at_ms \
     FROM recordings";

fn ns_to_ms(ns: Option<i64>) -> Value {
    ns.map_or(Value::Null, |ns| json!(ns.div_euclid(1_000_000)))
}

impl Reader {
    pub fn open(db: &Path, paths: Paths) -> rusqlite::Result<Reader> {
        let conn = Connection::open_with_flags(
            db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = 1; PRAGMA cache_size = -2048;")?;
        conn.busy_timeout(std::time::Duration::from_secs(1))?;
        Ok(Reader {
            conn: Mutex::new(conn),
            paths,
        })
    }

    /// The newest `MAX_LISTED` recordings, or with `id` only that one.
    pub fn list(&self, id: Option<&str>) -> rusqlite::Result<Listing> {
        let conn = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        let (sql, param): (String, rusqlite::types::Value) = match id {
            Some(id) => (
                format!("{COLUMNS} WHERE recording_id = ?1"),
                id.to_string().into(),
            ),
            None => (
                format!("{COLUMNS} ORDER BY imported_at_ms DESC, rec DESC LIMIT ?1"),
                (MAX_LISTED as i64).into(),
            ),
        };
        let mut stmt = conn.prepare_cached(&sql)?;
        let rows = stmt.query_map([param], |r| {
            Ok(json!({
                "recordingId": r.get::<_, String>(0)?,
                "runId": r.get::<_, String>(1)?,
                "segment": r.get::<_, i64>(2)?,
                "state": r.get::<_, String>(3)?,
                "reason": r.get::<_, Option<String>>(4)?,
                "bytes": r.get::<_, i64>(5)?,
                "framesTotal": r.get::<_, Option<i64>>(6)?,
                "framesIndexed": r.get::<_, i64>(7)?,
                "firstMs": ns_to_ms(r.get(8)?),
                "lastMs": ns_to_ms(r.get(9)?),
                "importedAtMs": r.get::<_, i64>(10)?,
                "expiresAtMs": r.get::<_, i64>(11)?,
            }))
        })?;
        let recordings = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        let announced = match id {
            Some(id) => Some(conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM expected WHERE recording_id = ?1)",
                [id],
                |r| r.get::<_, bool>(0),
            )?),
            None => None,
        };
        Ok(Listing {
            announced,
            recordings,
            cap_bytes: self.paths.cap_bytes.min(MAX_SAFE),
            // A folder too full to count reads as u64::MAX (the cap fails
            // closed); it still has to fit a JavaScript number.
            used_bytes: usage_bytes(&self.paths).min(MAX_SAFE),
        })
    }
}
