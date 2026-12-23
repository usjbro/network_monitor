//! `QUERY_ROOT/query/summaries.db`: the summary history (baseline, "What is
//! indexed"; spec, "Storage").
//!
//! Summary history is authoritative: the agent keeps only its latest tick,
//! so past minutes can't be rebuilt. A database from a newer build is never
//! opened for writing, and history is never deleted to recover.

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: u32 = 1;

/// Forward migrations, in order. Empty in v1.
pub const MIGRATIONS: &[Migration] = &[];

const SCHEMA_V1: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE rollup (
    kind TEXT NOT NULL, key TEXT NOT NULL, first_seen_ms INTEGER NOT NULL,
    minute_ms INTEGER NOT NULL, agent_start_ms INTEGER NOT NULL,
    interface_epoch INTEGER NOT NULL, config_epoch INTEGER,
    rx_bytes INTEGER NOT NULL, tx_bytes INTEGER NOT NULL,
    rx_packets INTEGER NOT NULL, tx_packets INTEGER NOT NULL,
    rx_bytes_total INTEGER NOT NULL, tx_bytes_total INTEGER NOT NULL,
    rx_packets_total INTEGER NOT NULL, tx_packets_total INTEGER NOT NULL,
    flow_count INTEGER NOT NULL, partial INTEGER NOT NULL,
    series_start INTEGER NOT NULL, spans_gap_ms INTEGER, inconsistent INTEGER NOT NULL,
    provenance TEXT, source TEXT NOT NULL, schema_version INTEGER NOT NULL,
    PRIMARY KEY (kind, key, first_seen_ms, agent_start_ms, interface_epoch, minute_ms)
) WITHOUT ROWID;
CREATE INDEX rollup_minute ON rollup (minute_ms);
CREATE TABLE rollup_bounds (
    kind TEXT NOT NULL, minute_ms INTEGER NOT NULL, agent_start_ms INTEGER NOT NULL,
    interface_epoch INTEGER NOT NULL, cap INTEGER NOT NULL, top_n INTEGER NOT NULL,
    tracked INTEGER NOT NULL, evictions INTEGER NOT NULL, unkeyed INTEGER NOT NULL,
    totals_rx_bytes INTEGER NOT NULL, totals_tx_bytes INTEGER NOT NULL,
    totals_rx_packets INTEGER NOT NULL, totals_tx_packets INTEGER NOT NULL,
    evicted_rx_bytes INTEGER NOT NULL, evicted_tx_bytes INTEGER NOT NULL,
    evicted_rx_packets INTEGER NOT NULL, evicted_tx_packets INTEGER NOT NULL,
    partial INTEGER NOT NULL, provenance TEXT, source TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    PRIMARY KEY (kind, minute_ms, agent_start_ms)
);
CREATE TABLE hierarchy (
    minute_ms INTEGER NOT NULL, agent_start_ms INTEGER NOT NULL,
    interface_epoch INTEGER NOT NULL, path TEXT NOT NULL,
    bytes INTEGER NOT NULL, packets INTEGER NOT NULL, partial INTEGER NOT NULL,
    provenance TEXT, source TEXT NOT NULL, schema_version INTEGER NOT NULL,
    PRIMARY KEY (minute_ms, agent_start_ms, path)
);
CREATE TABLE service_time (
    minute_ms INTEGER NOT NULL, agent_start_ms INTEGER NOT NULL,
    interface_epoch INTEGER NOT NULL, protocol TEXT NOT NULL,
    answered INTEGER NOT NULL, unanswered INTEGER NOT NULL, untracked INTEGER NOT NULL,
    min_us INTEGER, max_us INTEGER, sample_count INTEGER NOT NULL,
    median_us INTEGER, p95_us INTEGER, partial INTEGER NOT NULL,
    provenance TEXT, source TEXT NOT NULL, schema_version INTEGER NOT NULL,
    PRIMARY KEY (minute_ms, agent_start_ms, protocol)
);
CREATE TABLE finding (
    id TEXT NOT NULL, capture_ms INTEGER, minute_ms INTEGER NOT NULL,
    time_source TEXT NOT NULL, severity TEXT NOT NULL, code TEXT NOT NULL,
    frame_id TEXT, flow_id TEXT, agent_start_ms INTEGER NOT NULL,
    interface_epoch INTEGER NOT NULL, partial INTEGER NOT NULL, provenance TEXT,
    source TEXT NOT NULL, schema_version INTEGER NOT NULL,
    UNIQUE (agent_start_ms, id)
);
CREATE INDEX finding_minute ON finding (minute_ms);
CREATE TABLE minute_health (
    minute_ms INTEGER NOT NULL, agent_start_ms INTEGER NOT NULL,
    interface_epoch INTEGER NOT NULL, config_epoch INTEGER,
    ticks_seen INTEGER NOT NULL, ticks_skipped INTEGER NOT NULL,
    stream_dropped INTEGER NOT NULL, lossy INTEGER NOT NULL,
    capturing INTEGER, mode TEXT, interface TEXT,
    received INTEGER, dropped INTEGER, if_dropped INTEGER,
    relay_lagged_events INTEGER, unparseable_frames INTEGER,
    capacity_evictions INTEGER, idle_evictions INTEGER, observed_name_evictions INTEGER,
    direction_attribution_unavailable INTEGER, partial INTEGER NOT NULL,
    provenance TEXT, source TEXT NOT NULL, schema_version INTEGER NOT NULL,
    PRIMARY KEY (minute_ms, agent_start_ms)
);
CREATE TABLE config_epoch (
    agent_start_ms INTEGER NOT NULL, from_ms INTEGER NOT NULL,
    filter TEXT, snaplen INTEGER NOT NULL,
    source TEXT NOT NULL, schema_version INTEGER NOT NULL,
    PRIMARY KEY (agent_start_ms, from_ms)
);
CREATE TABLE gap (
    from_ms INTEGER NOT NULL, to_ms INTEGER, reason TEXT NOT NULL,
    agent_start_ms INTEGER,
    UNIQUE (from_ms, reason)
);
CREATE INDEX gap_from ON gap (from_ms);
CREATE TABLE note (at_ms INTEGER NOT NULL, text TEXT NOT NULL);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

impl Totals {
    /// `self - before`, or None if any counter went down.
    pub fn checked_sub(&self, before: &Totals) -> Option<Totals> {
        Some(Totals {
            rx_bytes: self.rx_bytes.checked_sub(before.rx_bytes)?,
            tx_bytes: self.tx_bytes.checked_sub(before.tx_bytes)?,
            rx_packets: self.rx_packets.checked_sub(before.rx_packets)?,
            tx_packets: self.tx_packets.checked_sub(before.tx_packets)?,
        })
    }
}

/// `config_epoch` columns hold the epoch's `from_ms` (with the row's
/// `agent_start_ms`, the epoch's key); NULL means unknown.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RollupRow {
    pub kind: &'static str,
    pub key: String,
    pub first_seen_ms: u64,
    pub minute_ms: u64,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
    pub config_epoch: Option<u64>,
    pub delta: Totals,
    pub totals: Totals,
    pub flow_count: u64,
    pub partial: bool,
    pub series_start: bool,
    pub spans_gap_ms: Option<u64>,
    pub inconsistent: bool,
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct BoundsRow {
    pub kind: &'static str,
    pub minute_ms: u64,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
    pub cap: u64,
    pub top_n: u64,
    pub tracked: u64,
    pub evictions: u64,
    pub unkeyed: u64,
    pub totals: Totals,
    pub evicted: Totals,
    pub partial: bool,
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HierarchyRow {
    pub minute_ms: u64,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
    pub path: String,
    pub bytes: u64,
    pub packets: u64,
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServiceTimeRow {
    pub minute_ms: u64,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
    pub protocol: String,
    pub answered: u64,
    pub unanswered: u64,
    pub untracked: u64,
    pub min_us: Option<u64>,
    pub max_us: Option<u64>,
    pub sample_count: u64,
    pub median_us: Option<u64>,
    pub p95_us: Option<u64>,
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FindingRow {
    pub id: String,
    pub capture_ms: Option<u64>,
    pub minute_ms: u64,
    /// `capture` (its own timestamp) or `tick` (the latest tick's minute).
    pub time_source: &'static str,
    pub severity: String,
    pub code: String,
    pub frame_id: Option<String>,
    pub flow_id: Option<String>,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HealthRow {
    pub minute_ms: u64,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
    pub config_epoch: Option<u64>,
    pub ticks_seen: u64,
    pub ticks_skipped: u64,
    pub stream_dropped: u64,
    pub lossy: bool,
    pub capturing: Option<bool>,
    pub mode: Option<String>,
    pub interface: Option<String>,
    pub received: Option<u64>,
    pub dropped: Option<u64>,
    pub if_dropped: Option<u64>,
    pub relay_lagged_events: Option<u64>,
    pub unparseable_frames: Option<u64>,
    pub capacity_evictions: Option<u64>,
    pub idle_evictions: Option<u64>,
    pub observed_name_evictions: Option<u64>,
    pub direction_attribution_unavailable: Option<bool>,
    pub partial: bool,
    pub provenance: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConfigEpochRow {
    pub agent_start_ms: u64,
    pub from_ms: u64,
    pub filter: Option<String>,
    pub snaplen: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GapRow {
    pub from_ms: u64,
    pub to_ms: Option<u64>,
    pub reason: &'static str,
    pub agent_start_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct NoteRow {
    pub at_ms: u64,
    pub text: String,
}

/// Rows ready to write, one transaction.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Batch {
    pub rollups: Vec<RollupRow>,
    pub bounds: Vec<BoundsRow>,
    pub hierarchy: Vec<HierarchyRow>,
    pub service_times: Vec<ServiceTimeRow>,
    pub findings: Vec<FindingRow>,
    pub health: Vec<HealthRow>,
    pub config_epochs: Vec<ConfigEpochRow>,
    pub gaps: Vec<GapRow>,
    pub notes: Vec<NoteRow>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.rollups.is_empty()
            && self.bounds.is_empty()
            && self.hierarchy.is_empty()
            && self.service_times.is_empty()
            && self.findings.is_empty()
            && self.health.is_empty()
            && self.config_epochs.is_empty()
            && self.gaps.is_empty()
            && self.notes.is_empty()
    }

    pub fn append(&mut self, mut other: Batch) {
        self.rollups.append(&mut other.rollups);
        self.bounds.append(&mut other.bounds);
        self.hierarchy.append(&mut other.hierarchy);
        self.service_times.append(&mut other.service_times);
        self.findings.append(&mut other.findings);
        self.health.append(&mut other.health);
        self.config_epochs.append(&mut other.config_epochs);
        self.gaps.append(&mut other.gaps);
        self.notes.append(&mut other.notes);
    }
}

/// One rollup series: a key plus the agent's `firstSeenMs` for it, within
/// one agent start and interface epoch (baseline, "Rollup deltas").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SeriesKey {
    pub kind: &'static str,
    pub key: String,
    pub first_seen_ms: u64,
    pub agent_start_ms: u64,
    pub interface_epoch: u64,
}

/// The series' latest stored minute and its cumulative totals.
pub trait SeriesLookup {
    /// An error is reported, never read as "no earlier row": that would
    /// start a new series and count its whole total again.
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>>;
}

#[derive(Debug)]
pub enum OpenError {
    NewerSchema {
        found: u32,
        known: u32,
    },
    /// The file has tables but no `meta` version: not a summaries database.
    NotSummaries,
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::NewerSchema { found, known } => write!(
                f,
                "summaries.db is schema v{found}; this build knows v{known}; not opened"
            ),
            OpenError::NotSummaries => {
                write!(f, "summaries.db is not a summaries database; not opened")
            }
            OpenError::Sqlite(e) => write!(f, "summaries.db: {e}"),
            OpenError::Io(e) => write!(f, "summaries.db: {:?}", e.kind()),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<rusqlite::Error> for OpenError {
    fn from(e: rusqlite::Error) -> OpenError {
        OpenError::Sqlite(e)
    }
}

impl From<std::io::Error> for OpenError {
    fn from(e: std::io::Error) -> OpenError {
        OpenError::Io(e)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub to: u32,
    pub sql: &'static str,
}

pub struct Store {
    conn: Connection,
    path: PathBuf,
}

/// `Some(version)`, `None` for a file with no tables at all (new), or
/// NotSummaries. Opened immutable and read-only, so nothing is written:
/// not even a `-shm` or `-wal` file.
fn existing_version(path: &Path) -> Result<Option<u32>, OpenError> {
    if !path.exists() {
        return Ok(None);
    }
    let uri = format!("file:{}?immutable=1", path.display());
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let tables: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    if tables == 0 {
        return Ok(None);
    }
    let version: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schemaVersion'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| OpenError::NotSummaries)?;
    version
        .and_then(|v| v.parse().ok())
        .map(Some)
        .ok_or(OpenError::NotSummaries)
}

/// Backs the database up to `<file>.bak-v<from>`, then applies every step
/// past `from` in one transaction. A failed step rolls the whole run back.
pub fn migrate(
    path: &Path,
    conn: &mut Connection,
    from: u32,
    migrations: &[Migration],
) -> rusqlite::Result<()> {
    let steps: Vec<&Migration> = migrations.iter().filter(|m| m.to > from).collect();
    if steps.is_empty() {
        return Ok(());
    }
    let mut backup = PathBuf::from(format!("{}.bak-v{from}", path.display()));
    if backup.exists() {
        // Keep an earlier backup of the same version; never overwrite it.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        backup = PathBuf::from(format!("{}.bak-v{from}-{now}", path.display()));
    }
    conn.execute(
        "VACUUM INTO ?1",
        params![backup.to_string_lossy().into_owned()],
    )?;
    let tx = conn.transaction()?;
    for step in steps {
        tx.execute_batch(step.sql)?;
        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'schemaVersion'",
            params![step.to.to_string()],
        )?;
    }
    tx.commit()
}

fn n(v: u64) -> i64 {
    // Counters and times are far below 2^63; saturate rather than wrap.
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn on(v: Option<u64>) -> Option<i64> {
    v.map(n)
}

fn version_through_wal(path: &Path) -> rusqlite::Result<Option<u32>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schemaVersion'",
            [],
            |r| r.get(0),
        )
        .ok();
    Ok(value.and_then(|v| v.parse().ok()))
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, OpenError> {
        let found = existing_version(path)?;
        if let Some(found) = found {
            if found > SCHEMA_VERSION {
                return Err(OpenError::NewerSchema {
                    found,
                    known: SCHEMA_VERSION,
                });
            }
        }
        // The immutable check reads only the main file; a newer build killed
        // before a checkpoint leaves its version bump in the WAL. A read-only
        // connection sees the WAL and, unlike a writer, never checkpoints it
        // into the main file when it closes.
        // Also when the main file looks empty: a database killed before its
        // first checkpoint has its whole schema in the WAL.
        let through_wal = if path.exists() {
            version_through_wal(path)?
        } else {
            None
        };
        if let Some(wal) = through_wal {
            if wal > SCHEMA_VERSION {
                return Err(OpenError::NewerSchema {
                    found: wal,
                    known: SCHEMA_VERSION,
                });
            }
        }
        let found = through_wal.or(found);
        let mut conn = Connection::open(path)?;
        if found.is_none() {
            // Deleted rows give pages back to the file, so the cap prune can
            // shrink it (only settable before the first table).
            conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
        }
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        match found {
            None => {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES ('schemaVersion', ?1)",
                    params![SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(found) if found < SCHEMA_VERSION => migrate(path, &mut conn, found, MIGRATIONS)?,
            Some(_) => {}
        }
        // Owner-only, whatever the umask was when the file was made.
        let mut perms = std::fs::metadata(path)?.permissions();
        if perms.mode() & 0o777 != 0o600 {
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms)?;
        }
        Ok(Store {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a batch in one transaction. Rows for the same key replace
    /// earlier ones; a finding already stored for this agent run is kept.
    pub fn write(&mut self, b: &Batch) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        let v = SCHEMA_VERSION;
        {
            let mut s = tx.prepare_cached(
                // A minute written again (reopened after its close, e.g. the
                // agent clock stepped back) adds its traffic to the stored
                // row instead of replacing it, and the row is marked partial.
                "INSERT INTO rollup VALUES
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)
                 ON CONFLICT (kind, key, first_seen_ms, agent_start_ms, interface_epoch, minute_ms)
                 DO UPDATE SET
                   config_epoch = excluded.config_epoch,
                   rx_bytes = rx_bytes + excluded.rx_bytes,
                   tx_bytes = tx_bytes + excluded.tx_bytes,
                   rx_packets = rx_packets + excluded.rx_packets,
                   tx_packets = tx_packets + excluded.tx_packets,
                   rx_bytes_total = excluded.rx_bytes_total,
                   tx_bytes_total = excluded.tx_bytes_total,
                   rx_packets_total = excluded.rx_packets_total,
                   tx_packets_total = excluded.tx_packets_total,
                   flow_count = excluded.flow_count,
                   partial = 1,
                   inconsistent = max(inconsistent, excluded.inconsistent),
                   provenance = excluded.provenance",
            )?;
            for r in &b.rollups {
                let source = if r.kind == "endpoint" {
                    "endpoint_rollup"
                } else {
                    "conversation_rollup"
                };
                s.execute(params![
                    r.kind,
                    r.key,
                    n(r.first_seen_ms),
                    n(r.minute_ms),
                    n(r.agent_start_ms),
                    n(r.interface_epoch),
                    on(r.config_epoch),
                    n(r.delta.rx_bytes),
                    n(r.delta.tx_bytes),
                    n(r.delta.rx_packets),
                    n(r.delta.tx_packets),
                    n(r.totals.rx_bytes),
                    n(r.totals.tx_bytes),
                    n(r.totals.rx_packets),
                    n(r.totals.tx_packets),
                    n(r.flow_count),
                    r.partial,
                    r.series_start,
                    on(r.spans_gap_ms),
                    r.inconsistent,
                    r.provenance,
                    source,
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT OR REPLACE INTO rollup_bounds VALUES
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
            )?;
            for r in &b.bounds {
                let source = if r.kind == "endpoint" {
                    "endpoint_rollup"
                } else {
                    "conversation_rollup"
                };
                s.execute(params![
                    r.kind,
                    n(r.minute_ms),
                    n(r.agent_start_ms),
                    n(r.interface_epoch),
                    n(r.cap),
                    n(r.top_n),
                    n(r.tracked),
                    n(r.evictions),
                    n(r.unkeyed),
                    n(r.totals.rx_bytes),
                    n(r.totals.tx_bytes),
                    n(r.totals.rx_packets),
                    n(r.totals.tx_packets),
                    n(r.evicted.rx_bytes),
                    n(r.evicted.tx_bytes),
                    n(r.evicted.rx_packets),
                    n(r.evicted.tx_packets),
                    r.partial,
                    r.provenance,
                    source,
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT OR REPLACE INTO hierarchy VALUES (?1,?2,?3,?4,?5,?6,0,?7,'protocol_hierarchy_update',?8)",
            )?;
            for r in &b.hierarchy {
                s.execute(params![
                    n(r.minute_ms),
                    n(r.agent_start_ms),
                    n(r.interface_epoch),
                    r.path,
                    n(r.bytes),
                    n(r.packets),
                    r.provenance,
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT OR REPLACE INTO service_time VALUES
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,?13,'service_time_update',?14)",
            )?;
            for r in &b.service_times {
                s.execute(params![
                    n(r.minute_ms),
                    n(r.agent_start_ms),
                    n(r.interface_epoch),
                    r.protocol,
                    n(r.answered),
                    n(r.unanswered),
                    n(r.untracked),
                    on(r.min_us),
                    on(r.max_us),
                    n(r.sample_count),
                    on(r.median_us),
                    on(r.p95_us),
                    r.provenance,
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT OR IGNORE INTO finding VALUES
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,0,?11,'finding',?12)",
            )?;
            for r in &b.findings {
                s.execute(params![
                    r.id,
                    on(r.capture_ms),
                    n(r.minute_ms),
                    r.time_source,
                    r.severity,
                    r.code,
                    r.frame_id,
                    r.flow_id,
                    n(r.agent_start_ms),
                    n(r.interface_epoch),
                    r.provenance,
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT INTO minute_health VALUES
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,'capture_stats',?23)
                 ON CONFLICT (minute_ms, agent_start_ms) DO UPDATE SET
                   interface_epoch = excluded.interface_epoch,
                   config_epoch = CASE WHEN config_epoch IS excluded.config_epoch
                                  THEN config_epoch ELSE NULL END,
                   ticks_seen = ticks_seen + excluded.ticks_seen,
                   ticks_skipped = ticks_skipped + excluded.ticks_skipped,
                   stream_dropped = stream_dropped + excluded.stream_dropped,
                   lossy = max(lossy, excluded.lossy),
                   capturing = excluded.capturing, mode = excluded.mode,
                   interface = excluded.interface, received = excluded.received,
                   dropped = excluded.dropped, if_dropped = excluded.if_dropped,
                   relay_lagged_events = excluded.relay_lagged_events,
                   unparseable_frames = excluded.unparseable_frames,
                   capacity_evictions = excluded.capacity_evictions,
                   idle_evictions = excluded.idle_evictions,
                   observed_name_evictions = excluded.observed_name_evictions,
                   direction_attribution_unavailable = excluded.direction_attribution_unavailable,
                   partial = 1,
                   provenance = excluded.provenance",
            )?;
            for r in &b.health {
                s.execute(params![
                    n(r.minute_ms),
                    n(r.agent_start_ms),
                    n(r.interface_epoch),
                    on(r.config_epoch),
                    n(r.ticks_seen),
                    n(r.ticks_skipped),
                    n(r.stream_dropped),
                    r.lossy,
                    r.capturing,
                    r.mode,
                    r.interface,
                    on(r.received),
                    on(r.dropped),
                    on(r.if_dropped),
                    on(r.relay_lagged_events),
                    on(r.unparseable_frames),
                    on(r.capacity_evictions),
                    on(r.idle_evictions),
                    on(r.observed_name_evictions),
                    r.direction_attribution_unavailable,
                    r.partial,
                    r.provenance,
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT OR REPLACE INTO config_epoch VALUES (?1,?2,?3,?4,'capture_config',?5)",
            )?;
            for r in &b.config_epochs {
                s.execute(params![
                    n(r.agent_start_ms),
                    n(r.from_ms),
                    r.filter,
                    n(r.snaplen),
                    v
                ])?;
            }
            let mut s = tx.prepare_cached(
                "INSERT INTO gap VALUES (?1,?2,?3,?4)
                 ON CONFLICT (from_ms, reason) DO UPDATE SET to_ms = excluded.to_ms",
            )?;
            for r in &b.gaps {
                s.execute(params![
                    n(r.from_ms),
                    on(r.to_ms),
                    r.reason,
                    on(r.agent_start_ms)
                ])?;
            }
            let mut s = tx.prepare_cached("INSERT INTO note VALUES (?1,?2)")?;
            for r in &b.notes {
                s.execute(params![n(r.at_ms), r.text])?;
            }
        }
        tx.commit()
    }
}

/// Tables with a `minute_ms` column, pruned a whole minute at a time.
const MINUTE_TABLES: [&str; 6] = [
    "rollup",
    "rollup_bounds",
    "hierarchy",
    "service_time",
    "finding",
    "minute_health",
];

/// Summary history is kept this long (baseline): 72 hours.
pub const RETAIN_MS: u64 = 72 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub aged_rows: u64,
    /// When the cap deleted history: everything before this minute is gone.
    pub capped_before_ms: Option<u64>,
}

impl Store {
    /// Deletes minutes older than 72 h, then, while the history is over
    /// `cap_bytes`, the oldest minute (never the newest), noting the cap
    /// deletion once; then truncates the WAL and returns freed pages.
    /// Each minute is its own short transaction.
    pub fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport> {
        let mut report = PruneReport::default();
        let cutoff = now_ms.saturating_sub(RETAIN_MS);
        while let Some(minute) = self.oldest_minute()? {
            if minute >= cutoff {
                break;
            }
            report.aged_rows += self.delete_minute(minute)?;
        }
        self.conn.execute(
            "DELETE FROM gap WHERE coalesce(to_ms, from_ms) < ?1",
            params![n(cutoff)],
        )?;
        self.conn
            .execute("DELETE FROM note WHERE at_ms < ?1", params![n(cutoff)])?;
        // An epoch older than the cutoff stays while it is the one in force.
        self.conn.execute(
            "DELETE FROM config_epoch AS e WHERE from_ms < ?1 AND EXISTS (
                SELECT 1 FROM config_epoch AS later WHERE later.agent_start_ms = e.agent_start_ms
                AND later.from_ms > e.from_ms AND later.from_ms <= ?1)",
            params![n(cutoff)],
        )?;

        // The cap counts the database plus its WAL: fold the WAL in first,
        // then measure the pages in use. (Inside the loop the WAL holds only
        // the loop's own deletes, so it isn't counted again.)
        self.checkpoint()?;
        let newest = self.newest_minute()?;
        while self.used_bytes()? > cap_bytes {
            let Some(oldest) = self.oldest_minute()? else {
                break;
            };
            if Some(oldest) == newest {
                break;
            }
            self.delete_minute(oldest)?;
            report.capped_before_ms = Some(oldest + 60_000);
        }
        if let Some(before) = report.capped_before_ms {
            self.conn.execute(
                "INSERT INTO note VALUES (?1, ?2)",
                params![n(now_ms), format!("history before {before} removed: cap")],
            )?;
        }
        // Each step of incremental_vacuum frees one page; run it to the end.
        {
            let mut vacuum = self.conn.prepare("PRAGMA incremental_vacuum")?;
            let mut rows = vacuum.query([])?;
            while rows.next()?.is_some() {}
        }
        self.checkpoint()?;
        Ok(report)
    }

    fn checkpoint(&self) -> rusqlite::Result<()> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
    }

    /// Bytes in pages in use (the WAL's committed pages included).
    pub fn used_bytes(&self) -> rusqlite::Result<u64> {
        let pragma = |name: &str| -> rusqlite::Result<u64> {
            self.conn
                .query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0))
                .map(|v| v.max(0) as u64)
        };
        let pages = pragma("page_count")?.saturating_sub(pragma("freelist_count")?);
        Ok(pages * pragma("page_size")?)
    }

    fn minute_bound(&self, order: &str) -> rusqlite::Result<Option<u64>> {
        let union: Vec<String> = MINUTE_TABLES
            .iter()
            .map(|t| format!("SELECT {order}(minute_ms) AS m FROM {t}"))
            .collect();
        let sql = format!("SELECT {order}(m) FROM ({})", union.join(" UNION ALL "));
        let value: Option<i64> = self.conn.query_row(&sql, [], |r| r.get(0))?;
        Ok(value.map(|v| v.max(0) as u64))
    }

    fn oldest_minute(&self) -> rusqlite::Result<Option<u64>> {
        self.minute_bound("min")
    }

    fn newest_minute(&self) -> rusqlite::Result<Option<u64>> {
        self.minute_bound("max")
    }

    fn delete_minute(&mut self, minute: u64) -> rusqlite::Result<u64> {
        let tx = self.conn.transaction()?;
        let mut deleted = 0;
        for table in MINUTE_TABLES {
            deleted += tx.execute(
                &format!("DELETE FROM {table} WHERE minute_ms = ?1"),
                params![n(minute)],
            )? as u64;
        }
        tx.commit()?;
        Ok(deleted)
    }
}

impl SeriesLookup for Store {
    fn last(&mut self, k: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
        let mut s = self.conn.prepare_cached(
            "SELECT minute_ms, rx_bytes_total, tx_bytes_total, rx_packets_total, tx_packets_total
                 FROM rollup WHERE kind = ?1 AND key = ?2 AND first_seen_ms = ?3
                 AND agent_start_ms = ?4 AND interface_epoch = ?5
                 ORDER BY minute_ms DESC LIMIT 1",
        )?;
        s.query_row(
            params![
                k.kind,
                k.key,
                n(k.first_seen_ms),
                n(k.agent_start_ms),
                n(k.interface_epoch)
            ],
            |r| {
                let g = |i| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
                Ok((
                    g(0)?,
                    Totals {
                        rx_bytes: g(1)?,
                        tx_bytes: g(2)?,
                        rx_packets: g(3)?,
                        tx_packets: g(4)?,
                    },
                ))
            },
        )
        .optional()
    }
}
