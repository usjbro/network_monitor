//! KAN-327 stage 3: the read-only `recordings` answer, from the reader and
//! through the query handler.

mod common;

use common::TempDir;
use netmon_query::catalog::inbox::Paths;
use netmon_query::catalog::list::{Reader, MAX_LISTED};
use netmon_query::catalog::schema::open;
use netmon_query::query::handler::{Backend, QueryHandler};
use netmon_query::query::limits::Limits;
use netmon_query::query::server::{Cancel, Handler};
use serde_json::Value;
use std::sync::Arc;

const RUN: &str = "0b7e6a8c-3f0e-4c1a-9d2b-5e6f7a8b9c0d";

fn paths(dir: &TempDir, cap_bytes: u64) -> Paths {
    let inbox = dir.path().join("inbox");
    let captures = dir.path().join("captures");
    std::fs::create_dir_all(&inbox).unwrap();
    std::fs::create_dir_all(&captures).unwrap();
    Paths {
        inbox,
        captures,
        counted: vec![dir.path().join("packets.db")],
        cap_bytes,
    }
}

fn insert(conn: &rusqlite::Connection, segment: i64, state: &str, reason: Option<&str>, at: i64) {
    conn.execute(
        "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, reason, \
         frames_total, frames_indexed, first_ts_ns, last_ts_ns, imported_at_ms, expires_at_ms, \
         updated_at_ms) VALUES (?1, ?2, ?3, ?4, 1000, ?5, ?6, 10, 4, 1767225600123456789, \
         1767225660999999999, ?7, ?8, ?7)",
        rusqlite::params![
            format!("{RUN}-{segment}"),
            RUN,
            segment,
            "ab".repeat(32),
            state,
            reason,
            at,
            at + 72 * 3_600_000
        ],
    )
    .unwrap();
}

#[test]
fn lists_rows_newest_first_with_the_cap_and_no_paths_or_hashes() {
    let dir = TempDir::new("list-rows");
    let db = dir.path().join("packets.db");
    let (conn, _) = open(&db, 1).unwrap();
    insert(&conn, 0, "indexed", None, 100);
    insert(&conn, 1, "paused", Some("cap"), 200);
    let paths = paths(&dir, 10_000_000);
    std::fs::write(paths.inbox.join("x"), vec![0u8; 500]).unwrap();
    let reader = Reader::open(&db, paths).unwrap();
    let listing = reader.list(None).unwrap();

    assert_eq!(listing.recordings.len(), 2);
    let newest = &listing.recordings[0];
    assert_eq!(newest["recordingId"], format!("{RUN}-1"));
    assert_eq!(newest["state"], "paused");
    assert_eq!(newest["reason"], "cap");
    assert_eq!(newest["framesIndexed"], 4);
    assert_eq!(newest["framesTotal"], 10);
    // Nanoseconds don't fit a JavaScript number; the answer is in ms.
    assert_eq!(newest["firstMs"], 1_767_225_600_123u64);
    assert_eq!(newest["lastMs"], 1_767_225_660_999u64);
    assert_eq!(listing.recordings[1]["reason"], Value::Null);
    let keys: Vec<_> = newest.as_object().unwrap().keys().cloned().collect();
    for banned in ["sha256", "path", "checkpointOffset"] {
        assert!(!keys.iter().any(|k| k == banned), "{banned} in {keys:?}");
    }

    assert_eq!(listing.cap_bytes, 10_000_000);
    assert!(listing.used_bytes >= 500, "{}", listing.used_bytes);
}

#[test]
fn lists_at_most_max_listed() {
    let dir = TempDir::new("list-max");
    let db = dir.path().join("packets.db");
    let (conn, _) = open(&db, 1).unwrap();
    for segment in 0..(MAX_LISTED as i64 + 5) {
        insert(&conn, segment, "indexed", None, segment);
    }
    let reader = Reader::open(&db, paths(&dir, 1)).unwrap();
    let listing = reader.list(None).unwrap();
    assert_eq!(listing.recordings.len(), MAX_LISTED);
    assert_eq!(
        listing.recordings[0]["segment"],
        MAX_LISTED as i64 + 4,
        "newest first"
    );
}

#[test]
fn an_uncountable_inbox_reports_a_javascript_safe_usage() {
    let dir = TempDir::new("list-full");
    let db = dir.path().join("packets.db");
    let _ = open(&db, 1).unwrap();
    let paths = paths(&dir, u64::MAX);
    for i in 0..=netmon_query::catalog::inbox::MAX_DIR_ENTRIES {
        std::fs::write(paths.inbox.join(i.to_string()), b"").unwrap();
    }
    let listing = Reader::open(&db, paths).unwrap().list(None).unwrap();
    assert_eq!(listing.used_bytes, 1 << 53);
    assert_eq!(listing.cap_bytes, 1 << 53);
}

fn ask(handler: &QueryHandler, line: &str) -> Value {
    let answer = handler.handle(
        line.as_bytes(),
        &Cancel::default(),
        std::time::Instant::now(),
    );
    assert_eq!(answer.last(), Some(&b'\n'));
    serde_json::from_slice(&answer).unwrap()
}

const RECORDINGS: &str = r#"{"requestId":"r-1","caller":"session","query":{"kind":"recordings"}}"#;

#[test]
fn the_handler_answers_recordings_from_the_catalog() {
    let dir = TempDir::new("list-handler");
    let db = dir.path().join("packets.db");
    let (conn, _) = open(&db, 1).unwrap();
    insert(&conn, 3, "importing", None, 5);
    let reader = Arc::new(Reader::open(&db, paths(&dir, 4096)).unwrap());
    let handler = QueryHandler::new(
        Backend::Unavailable("summaries off".into()),
        Limits::default(),
    )
    .with_catalog(Some(reader));
    let answer = ask(&handler, RECORDINGS);
    assert_eq!(answer["requestId"], "r-1");
    assert_eq!(answer["status"], "complete");
    assert_eq!(answer["capBytes"], 4096);
    assert_eq!(answer["recordings"][0]["state"], "importing");
    assert!(answer["usedBytes"].is_u64());
}

#[test]
fn without_a_catalog_recordings_is_unavailable() {
    let handler = QueryHandler::new(
        Backend::Unavailable("summaries off".into()),
        Limits::default(),
    );
    let answer = ask(&handler, RECORDINGS);
    assert_eq!(answer["status"], "unavailable");
    assert_eq!(answer["reason"], "capture catalog off");
}

#[test]
fn a_disabled_caller_gets_no_recordings() {
    let dir = TempDir::new("list-disabled");
    let db = dir.path().join("packets.db");
    let _ = open(&db, 1).unwrap();
    let reader = Arc::new(Reader::open(&db, paths(&dir, 4096)).unwrap());
    let handler = QueryHandler::new(Backend::Unavailable("x".into()), Limits::default())
        .with_catalog(Some(reader));
    let answer = ask(
        &handler,
        r#"{"requestId":"r-2","caller":"disabled","query":{"kind":"recordings"}}"#,
    );
    assert_eq!(answer["status"], "unavailable");
    assert_eq!(answer["reason"], "sign-in required");
    assert!(answer.get("recordings").is_none());
}

#[test]
fn one_recording_is_looked_up_by_name_past_the_list_limit_with_its_announcement() {
    let dir = TempDir::new("list-one");
    let db = dir.path().join("packets.db");
    let (conn, _) = open(&db, 1).unwrap();
    insert(&conn, 0, "failed", Some("source_mismatch"), 0);
    for segment in 1..=(MAX_LISTED as i64 + 1) {
        insert(&conn, segment, "indexed", None, segment);
    }
    let reader = Reader::open(&db, paths(&dir, 1)).unwrap();
    // The oldest row is past the list's 256 ...
    assert!(!reader
        .list(None)
        .unwrap()
        .recordings
        .iter()
        .any(|r| r["segment"] == 0));
    assert_eq!(reader.list(None).unwrap().announced, None);
    // ... but a lookup by name finds it.
    let one = reader.list(Some(&format!("{RUN}-0"))).unwrap();
    assert_eq!(one.recordings.len(), 1);
    assert_eq!(one.recordings[0]["state"], "failed");
    assert_eq!(one.announced, Some(false));
    conn.execute(
        "INSERT INTO expected (recording_id, run_id, segment, sha256, bytes, packets, seen_at_ms) \
         VALUES (?1, ?2, 0, ?3, 1000, 1, 1)",
        rusqlite::params![format!("{RUN}-0"), RUN, "ab".repeat(32)],
    )
    .unwrap();
    assert_eq!(
        reader.list(Some(&format!("{RUN}-0"))).unwrap().announced,
        Some(true)
    );
    // A name with no row.
    let none = reader.list(Some(&format!("{RUN}-999"))).unwrap();
    assert!(none.recordings.is_empty());
    assert_eq!(none.announced, Some(false));
}

#[test]
fn the_handler_answers_one_recording_with_announced() {
    let dir = TempDir::new("list-handler-one");
    let db = dir.path().join("packets.db");
    let (conn, _) = open(&db, 1).unwrap();
    insert(&conn, 3, "indexed", None, 5);
    let reader = Arc::new(Reader::open(&db, paths(&dir, 4096)).unwrap());
    let handler = QueryHandler::new(Backend::Unavailable("x".into()), Limits::default())
        .with_catalog(Some(reader));
    let line = format!(
        r#"{{"requestId":"r-3","caller":"session","query":{{"kind":"recordings","recordingId":"{RUN}-3"}}}}"#
    );
    let answer = ask(&handler, &line);
    assert_eq!(answer["status"], "complete");
    assert_eq!(answer["recordings"][0]["state"], "indexed");
    assert_eq!(answer["announced"], false);
    // The list form carries no announced field.
    assert!(ask(&handler, RECORDINGS).get("announced").is_none());
}
