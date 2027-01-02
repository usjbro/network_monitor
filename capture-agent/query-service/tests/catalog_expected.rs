//! KAN-327: finalized events from the feed, persisted and bounded.

mod common;

use netmon_query::catalog::expected::{lookup, record, MAX_EXPECTED, MAX_EXPECTED_AGE_MS};
use netmon_query::catalog::schema::open;
use netmon_query::wire::FinalizedFile;

const RUN: &str = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0";

fn event(run_id: &str, segment: u32, sha: char) -> FinalizedFile {
    FinalizedFile {
        run_id: run_id.to_string(),
        segment,
        bytes: 1000,
        sha256: sha.to_string().repeat(64),
        packets: 10,
        first_ts_ns: Some(1),
        last_ts_ns: Some(2),
        backpressure_drops: 0,
        reason: "stopped".to_string(),
    }
}

fn db(label: &str) -> (common::TempDir, rusqlite::Connection) {
    let dir = common::TempDir::new(label);
    let (conn, _) = open(&dir.path().join("packets.db"), 0).unwrap();
    (dir, conn)
}

#[test]
fn an_event_is_recorded_under_its_recording_name_and_survives_reopening() {
    let (dir, conn) = db("expected-record");
    let id = record(&conn, &event(RUN, 2, 'a'), 50).unwrap().unwrap();
    assert_eq!(id, format!("{RUN}-2"));
    drop(conn);
    let (conn, _) = open(&dir.path().join("packets.db"), 60).unwrap();
    let got = lookup(&conn, &id).unwrap().unwrap();
    assert_eq!(got.sha256, "a".repeat(64));
    assert_eq!(
        (got.bytes, got.packets, got.segment, got.seen_at_ms),
        (1000, 10, 2, 50)
    );
}

#[test]
fn a_later_event_for_the_same_name_replaces_the_earlier() {
    let (_dir, conn) = db("expected-replace");
    record(&conn, &event(RUN, 0, 'a'), 1).unwrap();
    record(&conn, &event(RUN, 0, 'b'), 2).unwrap();
    let got = lookup(&conn, &format!("{RUN}-0")).unwrap().unwrap();
    assert_eq!(got.sha256, "b".repeat(64));
}

#[test]
fn a_run_id_that_is_not_a_canonical_uuid_is_ignored() {
    let (_dir, conn) = db("expected-badrun");
    for bad in ["../../etc", "ABCDEFAB-4b5a-4968-8776-a5b4c3d2e1f0", ""] {
        assert_eq!(
            record(&conn, &event(bad, 0, 'a'), 1).unwrap(),
            None,
            "{bad:?}"
        );
    }
    let n: i64 = conn
        .query_row("SELECT count(*) FROM expected", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn expected_files_are_bounded_by_count_and_age() {
    let (_dir, conn) = db("expected-bound");
    for segment in 0..(MAX_EXPECTED as u32 + 10) {
        record(&conn, &event(RUN, segment, 'c'), 1_000 + u64::from(segment)).unwrap();
    }
    let n: i64 = conn
        .query_row("SELECT count(*) FROM expected", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, MAX_EXPECTED);
    assert!(
        lookup(&conn, &format!("{RUN}-0")).unwrap().is_none(),
        "oldest went first"
    );
    assert!(lookup(&conn, &format!("{RUN}-265")).unwrap().is_some());

    let later = 2_000 + MAX_EXPECTED_AGE_MS;
    record(&conn, &event(RUN, 9999, 'd'), later).unwrap();
    let n: i64 = conn
        .query_row("SELECT count(*) FROM expected", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1, "everything older than 72 hours is forgotten");
}
