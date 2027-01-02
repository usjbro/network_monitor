//! KAN-327: `QUERY_ROOT/query/packets.db`, the packet index.
//!
//! Unlike `summaries.db`, this is derived data: every row comes from an
//! inbox copy. So a file with a schema version this build doesn't know, or
//! one SQLite can't read, is never migrated or trusted: it's moved aside
//! (with its WAL and SHM files) and a fresh one made. The verified identity
//! of each recording (name, hash, size), and the finalized events still
//! waiting for their file, are carried over when the old file still yields
//! them, so inbox copies re-import instead of being refused.

use rusqlite::{params, Connection, OpenFlags};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: u32 = 1;

const SCHEMA_V1: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- One row per capture file the agent announced as finalized, until its
-- copy is imported or it ages out (at most MAX_EXPECTED rows).
CREATE TABLE expected (
    recording_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL, segment INTEGER NOT NULL,
    sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, packets INTEGER NOT NULL,
    seen_at_ms INTEGER NOT NULL
);

-- The catalog. state: importing, indexed, partial, paused, failed,
-- reindexing. reason: why a state isn't indexed (frame_limit, cap, a
-- preflight refusal code, source_mismatch).
-- rec: a small number for the recording, the key of every row derived
-- from it (the text name would be repeated in every frame and index).
CREATE TABLE recordings (
    rec INTEGER PRIMARY KEY AUTOINCREMENT,
    recording_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL, segment INTEGER NOT NULL,
    sha256 TEXT NOT NULL, bytes INTEGER NOT NULL,
    state TEXT NOT NULL, reason TEXT,
    frames_total INTEGER, frames_indexed INTEGER NOT NULL DEFAULT 0,
    checkpoint_offset INTEGER NOT NULL DEFAULT 0,
    checkpoint_frame INTEGER NOT NULL DEFAULT 0,
    checkpoint_sections INTEGER NOT NULL DEFAULT 0,
    first_ts_ns INTEGER, last_ts_ns INTEGER,
    imported_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE sections (
    rec INTEGER NOT NULL, section_ordinal INTEGER NOT NULL,
    block_offset INTEGER NOT NULL,
    PRIMARY KEY (rec, section_ordinal)
) WITHOUT ROWID;

CREATE TABLE interfaces (
    rec INTEGER NOT NULL, section_ordinal INTEGER NOT NULL,
    interface_ordinal INTEGER NOT NULL,
    link_type INTEGER NOT NULL, snaplen INTEGER NOT NULL, name TEXT,
    PRIMARY KEY (rec, section_ordinal, interface_ordinal)
) WITHOUT ROWID;

-- A flow: the recording, IP version and protocol, and its two endpoints
-- in a fixed order (a <= b by address, then port). A host's frames are
-- found through its flows (flows_a, flows_b), then frames_flow.
CREATE TABLE flows (
    rec INTEGER NOT NULL, flow_id INTEGER NOT NULL,
    ip_version INTEGER NOT NULL, ip_protocol INTEGER NOT NULL,
    a_addr BLOB NOT NULL, a_port INTEGER, b_addr BLOB NOT NULL, b_port INTEGER,
    PRIMARY KEY (rec, flow_id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX flows_key ON flows
    (rec, ip_version, ip_protocol, a_addr, a_port, b_addr, b_port);
CREATE INDEX flows_a ON flows (rec, a_addr);
CREATE INDEX flows_b ON flows (rec, b_addr);

-- The stored-field allowlist (spec section 4), minus the decoder label
-- (KAN-618). Addresses are 4 or 16 raw bytes. flow_dir: 0 when this
-- frame's source is the flow's a endpoint, 1 when it's b.
CREATE TABLE frames (
    rec INTEGER NOT NULL, frame_ordinal INTEGER NOT NULL,
    ts_ns INTEGER NOT NULL, captured_len INTEGER NOT NULL,
    original_len INTEGER NOT NULL,
    section_ordinal INTEGER NOT NULL, interface_ordinal INTEGER NOT NULL,
    block_offset INTEGER NOT NULL, block_len INTEGER NOT NULL,
    link_type INTEGER NOT NULL, ether_type INTEGER,
    vlan_outer INTEGER, vlan_inner INTEGER,
    ip_version INTEGER, src_addr BLOB, dst_addr BLOB, ip_protocol INTEGER,
    ttl INTEGER, fragment INTEGER NOT NULL,
    src_port INTEGER, dst_port INTEGER,
    tcp_flags INTEGER, tcp_seq INTEGER, tcp_ack INTEGER,
    icmp_type INTEGER, icmp_code INTEGER,
    flow_id INTEGER, flow_dir INTEGER,
    PRIMARY KEY (rec, frame_ordinal)
) WITHOUT ROWID;
CREATE INDEX frames_time ON frames (rec, ts_ns);
CREATE INDEX frames_flow ON frames (rec, flow_id);
";

/// How `open` found the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// There was no file; a fresh one was made.
    Fresh,
    /// A current file, opened as it was.
    Existing,
    /// An unknown or unreadable file, moved to `aside`; a fresh one was
    /// made, with `carried` recording identities marked `reindexing`.
    Rebuilt { aside: PathBuf, carried: usize },
}

/// Identities carried from a file being rebuilt.
struct Carried {
    expected: Vec<(String, String, i64, String, i64, i64, i64)>,
    recordings: Vec<(String, String, i64, String, i64, i64, i64)>,
    /// Recordings that were being removed: carried as `deleting`, so the
    /// removal finishes (their copies included) instead of re-importing.
    deleting: Vec<(String, String, i64, String, i64, i64, i64)>,
}

fn version(conn: &Connection) -> Option<u32> {
    conn.query_row(
        "SELECT value FROM meta WHERE key = 'schemaVersion'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|v| v.parse().ok())
}

/// Reads what it can of the old file's identities, by explicit column
/// names; anything that fails carries nothing.
fn carry(path: &Path) -> Carried {
    let mut carried = Carried {
        expected: Vec::new(),
        recordings: Vec::new(),
        deleting: Vec::new(),
    };
    let Ok(conn) = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return carried;
    };
    let rows = |sql: &str| -> Vec<(String, String, i64, String, i64, i64, i64)> {
        let Ok(mut stmt) = conn.prepare(sql) else {
            return Vec::new();
        };
        stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default()
    };
    carried.expected = rows(
        "SELECT recording_id, run_id, segment, sha256, bytes, packets, seen_at_ms FROM expected",
    );
    carried.recordings = rows(
        "SELECT recording_id, run_id, segment, sha256, bytes, imported_at_ms, expires_at_ms \
         FROM recordings WHERE state NOT IN ('failed', 'deleting')",
    );
    carried.deleting = rows(
        "SELECT recording_id, run_id, segment, sha256, bytes, imported_at_ms, expires_at_ms \
         FROM recordings WHERE state = 'deleting'",
    );
    carried
}

fn sidecars(path: &Path) -> [PathBuf; 2] {
    let with = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    [with("-wal"), with("-shm")]
}

/// Moves the file and its WAL and SHM aside under one timestamped name.
fn move_aside(path: &Path, now_ms: u64) -> std::io::Result<PathBuf> {
    let aside = path.with_file_name(format!("packets.db.unknown-{now_ms}"));
    std::fs::rename(path, &aside)?;
    let [wal, shm] = sidecars(path);
    let [aside_wal, aside_shm] = sidecars(&aside);
    for (from, to) in [(wal, aside_wal), (shm, aside_shm)] {
        match std::fs::rename(&from, &to) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(aside)
}

fn create(path: &Path, carried: Option<&Carried>, now_ms: u64) -> rusqlite::Result<Connection> {
    let mut conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
    conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
    conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
    let tx = conn.transaction()?;
    tx.execute_batch(SCHEMA_V1)?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('schemaVersion', ?1)",
        params![SCHEMA_VERSION.to_string()],
    )?;
    if let Some(carried) = carried {
        for (id, run, seg, sha, bytes, packets, seen) in &carried.expected {
            tx.execute(
                "INSERT OR IGNORE INTO expected VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![id, run, seg, sha, bytes, packets, seen],
            )?;
        }
        for (id, run, seg, sha, bytes, imported, expires) in &carried.recordings {
            tx.execute(
                "INSERT OR IGNORE INTO recordings (recording_id, run_id, segment, sha256, bytes, \
                 state, imported_at_ms, expires_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'reindexing', ?6, ?7, ?8)",
                params![id, run, seg, sha, bytes, imported, expires, now_ms as i64],
            )?;
        }
        for (id, run, seg, sha, bytes, imported, expires) in &carried.deleting {
            tx.execute(
                "INSERT OR IGNORE INTO recordings (recording_id, run_id, segment, sha256, bytes, \
                 state, imported_at_ms, expires_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'deleting', ?6, ?7, ?8)",
                params![id, run, seg, sha, bytes, imported, expires, now_ms as i64],
            )?;
        }
    }
    tx.commit()?;
    Ok(conn)
}

fn owner_only(path: &Path) -> std::io::Result<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    if perms.mode() & 0o777 != 0o600 {
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[derive(Debug)]
pub enum OpenError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Sqlite(e) => write!(f, "packets.db: {e}"),
            OpenError::Io(e) => write!(f, "packets.db: {}", e.kind()),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<rusqlite::Error> for OpenError {
    fn from(e: rusqlite::Error) -> Self {
        OpenError::Sqlite(e)
    }
}

impl From<std::io::Error> for OpenError {
    fn from(e: std::io::Error) -> Self {
        OpenError::Io(e)
    }
}

/// A fresh in-memory packet index, for fuzzing and tests.
pub fn open_in_memory() -> rusqlite::Result<Connection> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(SCHEMA_V1)?;
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('schemaVersion', ?1)",
        params![SCHEMA_VERSION.to_string()],
    )?;
    Ok(conn)
}

/// Opens `packets.db`, making it if missing and rebuilding it if its
/// schema is unknown or SQLite can't read it.
pub fn open(path: &Path, now_ms: u64) -> Result<(Connection, Opened), OpenError> {
    if !path.exists() {
        let conn = create(path, None, now_ms)?;
        owner_only(path)?;
        return Ok((conn, Opened::Fresh));
    }
    let current = Connection::open(path)
        .ok()
        .filter(|conn| {
            conn.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
                .is_ok_and(|ok| ok == "ok")
        })
        .filter(|conn| version(conn) == Some(SCHEMA_VERSION));
    if let Some(conn) = current {
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        owner_only(path)?;
        return Ok((conn, Opened::Existing));
    }
    let carried = carry(path);
    let aside = move_aside(path, now_ms)?;
    let conn = create(path, Some(&carried), now_ms)?;
    owner_only(path)?;
    Ok((
        conn,
        Opened::Rebuilt {
            aside,
            carried: carried.recordings.len(),
        },
    ))
}
