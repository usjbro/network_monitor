//! KAN-327: packets.db is derived, so an unknown or unreadable file is
//! moved aside and rebuilt, never migrated, keeping verified identities.

mod common;

use netmon_query::catalog::schema::{open, Opened, SCHEMA_VERSION};
use std::os::unix::fs::PermissionsExt;

fn count(conn: &rusqlite::Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn a_missing_file_is_made_owner_only_at_the_current_version() {
    let dir = common::TempDir::new("packets-fresh");
    let path = dir.path().join("packets.db");
    let (conn, opened) = open(&path, 1).unwrap();
    assert_eq!(opened, Opened::Fresh);
    let version: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schemaVersion'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION.to_string());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(conn);
    let (_, again) = open(&path, 2).unwrap();
    assert_eq!(again, Opened::Existing);
}

#[test]
fn an_unknown_version_is_moved_aside_and_identities_carried_over() {
    let dir = common::TempDir::new("packets-newer");
    let path = dir.path().join("packets.db");
    {
        let (conn, _) = open(&path, 1).unwrap();
        conn.execute(
            "INSERT INTO expected VALUES ('r-0', 'r', 0, 'aa', 10, 1, 5)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
             frames_indexed, imported_at_ms, expires_at_ms, updated_at_ms) \
             VALUES ('s-3', 's', 3, 'bb', 20, 'indexed', 7, 100, 200, 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO frames (rec, frame_ordinal, ts_ns, captured_len, original_len, \
             section_ordinal, interface_ordinal, block_offset, block_len, link_type, fragment) \
             VALUES ((SELECT rec FROM recordings WHERE recording_id = 's-3'), \
             0, 1, 1, 1, 0, 0, 0, 32, 1, 0)",
            [],
        )
        .unwrap();
        // A retryable refusal: no private copy, announcement kept.
        conn.execute(
            "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
             reason, imported_at_ms, expires_at_ms, updated_at_ms) \
             VALUES ('r-0', 'r', 0, 'aa', 10, 'failed', 'source_mismatch', 100, 200, 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE meta SET value = '99' WHERE key = 'schemaVersion'",
            [],
        )
        .unwrap();
    }
    let (conn, opened) = open(&path, 1234).unwrap();
    let Opened::Rebuilt { aside, carried } = opened else {
        panic!("rebuilt: {opened:?}");
    };
    assert_eq!(carried, 1);
    assert!(aside.ends_with("packets.db.unknown-1234"));
    assert!(aside.exists());
    assert_eq!(count(&conn, "frames"), 0, "no derived row survives");
    assert_eq!(count(&conn, "expected"), 1);
    // A failed recording isn't carried over as reindexing (it has no copy
    // to reindex); its announcement is, so a corrected copy still imports.
    assert_eq!(count(&conn, "recordings"), 1);
    let (state, sha, frames): (String, String, i64) = conn
        .query_row(
            "SELECT state, sha256, frames_indexed FROM recordings WHERE recording_id = 's-3'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (state.as_str(), sha.as_str(), frames),
        ("reindexing", "bb", 0)
    );
}

#[test]
fn an_unreadable_file_is_rebuilt_empty() {
    let dir = common::TempDir::new("packets-garbage");
    let path = dir.path().join("packets.db");
    std::fs::write(&path, vec![0x5a; 8192]).unwrap();
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::write(&wal, b"stale").unwrap();
    let (conn, opened) = open(&path, 9).unwrap();
    assert!(
        matches!(opened, Opened::Rebuilt { carried: 0, .. }),
        "{opened:?}"
    );
    assert_eq!(count(&conn, "recordings"), 0);
    // Whether SQLite discarded the invalid WAL while probing or it moved
    // aside, it must not sit beside the new file.
    let beside = std::fs::read(&wal).unwrap_or_default();
    assert!(
        !beside.starts_with(b"stale"),
        "the stale WAL isn't paired with the new file"
    );
}
