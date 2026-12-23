mod common;

use common::TempDir;
use netmon_query::root::set_umask_077;
use netmon_query::store::{
    migrate, Batch, FindingRow, Migration, OpenError, RollupRow, SeriesKey, SeriesLookup, Store,
    Totals, SCHEMA_VERSION,
};
use rusqlite::Connection;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn version(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE key = 'schemaVersion'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn fresh_store_is_v1_wal_and_0600() {
    set_umask_077();
    let dir = TempDir::new("store");
    let path = dir.path().join("summaries.db");
    let store = Store::open(&path).unwrap();
    assert_eq!(SCHEMA_VERSION, 1);
    let mode: String = store
        .connection()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    drop(store);
    assert_eq!(version(&path), "1");
    let perms = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(perms & 0o777, 0o600);
}

#[test]
fn newer_schema_is_refused_and_untouched() {
    let dir = TempDir::new("store");
    let path = dir.path().join("summaries.db");
    {
        let conn = Connection::open(&path).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('schemaVersion', '2');
             CREATE TABLE future (x);",
        )
        .unwrap();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }
    // Closing the last connection removes the WAL and SHM files.
    let _ = std::fs::remove_file(dir.path().join("summaries.db-wal"));
    let _ = std::fs::remove_file(dir.path().join("summaries.db-shm"));
    let bytes = std::fs::read(&path).unwrap();
    let before = listing(dir.path());

    let err = Store::open(&path).err().expect("refused");
    assert!(matches!(err, OpenError::NewerSchema { found: 2, known: 1 }));
    let message = err.to_string();
    assert!(
        message.contains("v2") && message.contains("v1"),
        "{message}"
    );

    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(listing(dir.path()), before);
}

#[test]
fn migration_backs_up_then_applies_in_one_transaction() {
    let dir = TempDir::new("store");
    let path = dir.path().join("summaries.db");
    drop(Store::open(&path).unwrap());

    let mut conn = Connection::open(&path).unwrap();
    migrate(
        &path,
        &mut conn,
        1,
        &[Migration {
            to: 2,
            sql: "ALTER TABLE note ADD COLUMN x",
        }],
    )
    .unwrap();
    drop(conn);
    assert_eq!(version(&path), "2");
    let backup = dir.path().join("summaries.db.bak-v1");
    assert_eq!(version(&backup), "1");

    let mut conn = Connection::open(&path).unwrap();
    assert!(migrate(
        &path,
        &mut conn,
        2,
        &[Migration {
            to: 3,
            sql: "ALTER TABLE no_such_table ADD COLUMN y",
        }],
    )
    .is_err());
    drop(conn);
    assert_eq!(version(&path), "2");
}

fn row(minute_ms: u64, first_seen_ms: u64, total: u64) -> RollupRow {
    RollupRow {
        kind: "endpoint",
        key: "203.0.113.5".into(),
        first_seen_ms,
        minute_ms,
        agent_start_ms: 1,
        interface_epoch: 0,
        delta: Totals {
            rx_bytes: total,
            ..Totals::default()
        },
        totals: Totals {
            rx_bytes: total,
            tx_bytes: total + 1,
            rx_packets: total + 2,
            tx_packets: total + 3,
        },
        ..RollupRow::default()
    }
}

#[test]
fn write_and_lookup_last_totals() {
    let dir = TempDir::new("store");
    let mut store = Store::open(&dir.path().join("summaries.db")).unwrap();
    store
        .write(&Batch {
            rollups: vec![row(0, 5, 100), row(60_000, 5, 250)],
            ..Batch::default()
        })
        .unwrap();
    let mut key = SeriesKey {
        kind: "endpoint",
        key: "203.0.113.5".into(),
        first_seen_ms: 5,
        agent_start_ms: 1,
        interface_epoch: 0,
    };
    let (minute, totals) = store.last(&key).unwrap();
    assert_eq!(minute, 60_000);
    assert_eq!(
        totals,
        Totals {
            rx_bytes: 250,
            tx_bytes: 251,
            rx_packets: 252,
            tx_packets: 253
        }
    );
    key.first_seen_ms = 6;
    assert!(store.last(&key).is_none());
}

#[test]
fn duplicate_finding_id_in_same_run_is_ignored() {
    let dir = TempDir::new("store");
    let mut store = Store::open(&dir.path().join("summaries.db")).unwrap();
    let finding = FindingRow {
        id: "f1".into(),
        capture_ms: Some(10),
        minute_ms: 0,
        time_source: "capture",
        severity: "note".into(),
        code: "retransmission".into(),
        agent_start_ms: 1,
        ..FindingRow::default()
    };
    let batch = Batch {
        findings: vec![finding],
        ..Batch::default()
    };
    store.write(&batch).unwrap();
    store.write(&batch).unwrap();
    let count: i64 = store
        .connection()
        .query_row("SELECT count(*) FROM finding", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn newer_schema_only_in_the_wal_is_refused() {
    let dir = TempDir::new("store");
    let path = dir.path().join("summaries.db");
    // A v1 file as this build makes it.
    drop(Store::open(&path).unwrap());
    let copy = TempDir::new("store");
    let copied = copy.path().join("summaries.db");
    {
        // A newer build bumps the version and is killed before a
        // checkpoint: the bump exists only in the WAL. Copy the files while
        // the connection is still open, as a crash would leave them.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA wal_autocheckpoint=0;
             UPDATE meta SET value = '2' WHERE key = 'schemaVersion';",
        )
        .unwrap();
        std::fs::copy(&path, &copied).unwrap();
        std::fs::copy(
            dir.path().join("summaries.db-wal"),
            copy.path().join("summaries.db-wal"),
        )
        .unwrap();
    }
    let main_bytes = std::fs::read(&copied).unwrap();
    let err = Store::open(&copied).err().expect("refused");
    assert!(
        matches!(err, OpenError::NewerSchema { found: 2, known: 1 }),
        "{err}"
    );
    assert_eq!(std::fs::read(&copied).unwrap(), main_bytes);
}
