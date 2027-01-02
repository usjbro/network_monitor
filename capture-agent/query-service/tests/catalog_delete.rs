//! KAN-327 stage 4: removing a recording (the operator's Remove and the
//! 72-hour expiry). Deletion is paired (rows, the private copy and any
//! inbox copy together), tombstoned (`deleting` first), bounded per pass,
//! finishes after a crash, and gives the space back to the shared cap.

mod common;

use common::capture::Capture;
use netmon_query::catalog::delete::{self, Removals, Step, MAX_PENDING_REMOVALS};
use netmon_query::catalog::expected;
use netmon_query::catalog::import::{hash, import_cancellable, Limits, Outcome};
use netmon_query::catalog::inbox::{
    capture_path, remove_pass, Handled, Inbox, Paths, RETENTION_MS,
};
use netmon_query::catalog::list::Reader;
use netmon_query::catalog::preflight::preflight;
use netmon_query::catalog::schema::{open, open_in_memory};
use netmon_query::wire::FinalizedFile;
use rusqlite::Connection;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::Instant;

const RUN: &str = "5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b1a";

struct Env {
    dir: common::TempDir,
    conn: Connection,
    inbox: Inbox,
}

fn paths(dir: &common::TempDir) -> Paths {
    let db = dir.path().join("packets.db");
    let mut wal = db.clone().into_os_string();
    wal.push("-wal");
    Paths {
        inbox: dir.path().join("inbox"),
        captures: dir.path().join("captures"),
        counted: vec![db, wal.into()],
        cap_bytes: 2 * 1024 * 1024 * 1024,
    }
}

fn env(label: &str) -> Env {
    let dir = common::TempDir::new(label);
    std::fs::create_dir(dir.path().join("inbox")).unwrap();
    let (conn, _) = open(&dir.path().join("packets.db"), 1).unwrap();
    let inbox = Inbox::new(paths(&dir), Limits::default()).unwrap();
    Env { dir, conn, inbox }
}

/// Reopens the database and the inbox, as a restart after a crash would.
fn restart(env: Env) -> Env {
    let Env { dir, conn, inbox } = env;
    drop(inbox);
    drop(conn);
    let (conn, _) = open(&dir.path().join("packets.db"), 1).unwrap();
    let inbox = Inbox::new(paths(&dir), Limits::default()).unwrap();
    Env { dir, conn, inbox }
}

fn id(segment: u32) -> String {
    format!("{RUN}-{segment}")
}

/// An Ethernet/IPv4/UDP frame; the port varies, so flows vary.
fn frame(i: u64) -> Vec<u8> {
    let mut f = vec![0u8; 12];
    f.extend_from_slice(&[0x08, 0x00]);
    let mut ip = vec![
        0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    ip.extend_from_slice(&(1024 + (i % 200) as u16).to_be_bytes());
    ip.extend_from_slice(&53u16.to_be_bytes());
    ip.extend_from_slice(&[0, 16, 0, 0]);
    ip.extend_from_slice(b"payload!");
    f.extend_from_slice(&ip);
    f
}

fn capture(n: u64) -> Vec<u8> {
    let mut c = Capture::new().section().interface(1);
    for i in 0..n {
        c = c.packet(0, 1_767_225_600_000_000_000 + i * 1_000, &frame(i));
    }
    c.finish()
}

fn announce(env: &Env, segment: u32, bytes: &[u8], packets: u64) {
    let (len, sha256) = hash(bytes).unwrap();
    expected::record(
        &env.conn,
        &FinalizedFile {
            run_id: RUN.into(),
            segment,
            bytes: len,
            sha256,
            packets,
            first_ts_ns: None,
            last_ts_ns: None,
            backpressure_drops: 0,
            reason: "stopped".into(),
        },
        1,
    )
    .unwrap();
}

fn inbox_copy(env: &Env, segment: u32) -> PathBuf {
    env.inbox
        .paths
        .inbox
        .join(format!("{}.pcapng", id(segment)))
}

/// Imports `n` frames as recording `segment`, at time `at_ms`.
fn imported(env: &mut Env, segment: u32, n: u64, at_ms: u64) {
    let bytes = capture(n);
    announce(env, segment, &bytes, n);
    std::fs::write(inbox_copy(env, segment), &bytes).unwrap();
    let handled = env
        .inbox
        .handle(&env.conn, &id(segment), &move || at_ms)
        .unwrap();
    assert_eq!(handled, Handled::Imported(Outcome::Indexed { frames: n }));
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn state(conn: &Connection, segment: u32) -> Option<(String, Option<String>)> {
    conn.query_row(
        "SELECT state, reason FROM recordings WHERE recording_id = ?1",
        [id(segment)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .ok()
}

/// Runs removal passes until nothing has more to do.
fn settle(env: &Env, now_ms: u64) -> usize {
    let mut passes = 1;
    while remove_pass(&env.conn, &env.inbox, now_ms).unwrap() {
        passes += 1;
        assert!(passes < 10_000, "deletion never settled");
    }
    passes
}

fn rows_left(conn: &Connection) -> i64 {
    ["frames", "flows", "interfaces", "sections"]
        .iter()
        .map(|t| count(conn, &format!("SELECT count(*) FROM {t}")))
        .sum()
}

fn disk_bytes(env: &Env) -> u64 {
    env.inbox
        .paths
        .counted
        .iter()
        .map(|p| std::fs::metadata(p).map_or(0, |m| m.len()))
        .sum()
}

#[test]
fn remove_deletes_the_rows_and_both_copies_together() {
    let mut env = env("delete-remove");
    imported(&mut env, 0, 25_000, 1_000);
    imported(&mut env, 1, 100, 1_000);
    let private = capture_path(&env.inbox.paths, &id(0));
    assert!(private.exists());
    // Something also sits in the inbox under the name.
    std::fs::write(inbox_copy(&env, 0), b"left over").unwrap();

    assert!(env.inbox.removals().request(&id(0)));
    settle(&env, 2_000);

    assert_eq!(state(&env.conn, 0), None);
    assert!(!private.exists());
    assert!(!inbox_copy(&env, 0).exists());
    // The other recording is untouched.
    assert_eq!(state(&env.conn, 1), Some(("indexed".into(), None)));
    assert_eq!(count(&env.conn, "SELECT count(*) FROM frames"), 100);
    assert!(capture_path(&env.inbox.paths, &id(1)).exists());
}

#[test]
fn a_removed_recording_cannot_be_handed_over_again() {
    let mut env = env("delete-no-readd");
    imported(&mut env, 0, 50, 1_000);
    env.inbox.removals().request(&id(0));
    settle(&env, 2_000);
    // The same file delivered again: no announcement is left for it, so it
    // waits out the grace period and is dropped, never re-imported.
    std::fs::write(inbox_copy(&env, 0), capture(50)).unwrap();
    let handled = env.inbox.handle(&env.conn, &id(0), &|| 3_000).unwrap();
    assert_eq!(handled, Handled::Waiting);
    assert_eq!(state(&env.conn, 0), None);
}

#[test]
fn a_recording_expires_72_hours_after_import() {
    let mut env = env("delete-expiry");
    imported(&mut env, 0, 50, 1_000);
    settle(&env, 1_000 + RETENTION_MS - 1);
    assert_eq!(state(&env.conn, 0), Some(("indexed".into(), None)));
    settle(&env, 1_000 + RETENTION_MS);
    assert_eq!(state(&env.conn, 0), None);
    assert_eq!(rows_left(&env.conn), 0);
    assert!(!capture_path(&env.inbox.paths, &id(0)).exists());
}

#[test]
fn a_failed_recording_also_expires() {
    let mut env = env("delete-failed-expiry");
    let bytes = b"not a capture".to_vec();
    announce(&env, 0, &bytes, 0);
    std::fs::write(inbox_copy(&env, 0), &bytes).unwrap();
    let handled = env.inbox.handle(&env.conn, &id(0), &|| 1_000).unwrap();
    assert!(matches!(handled, Handled::Refused { .. }), "{handled:?}");
    settle(&env, 1_000 + RETENTION_MS);
    assert_eq!(state(&env.conn, 0), None);
}

#[test]
fn deletion_is_bounded_and_finishes_after_a_crash() {
    let mut env = env("delete-crash");
    imported(&mut env, 0, 35_000, 1_000);
    assert!(delete::begin(&env.conn, &id(0), 2_000).unwrap());
    // A deadline already past: one frame batch, then it stops.
    let step = delete::step(&env.conn, &env.inbox.paths, &id(0), Instant::now(), 2_000).unwrap();
    assert_eq!(step, Step::More);
    let left = count(&env.conn, "SELECT count(*) FROM frames");
    assert_eq!(left, 25_000);
    assert_eq!(state(&env.conn, 0), Some(("deleting".into(), None)));

    // Killed here; on restart the deletion carries on by itself.
    let env = restart(env);
    settle(&env, 3_000);
    assert_eq!(state(&env.conn, 0), None);
    assert_eq!(rows_left(&env.conn), 0);
    assert!(!capture_path(&env.inbox.paths, &id(0)).exists());
}

#[test]
fn queries_see_deleting_until_the_row_is_gone() {
    let mut env = env("delete-visible");
    imported(&mut env, 0, 15_000, 1_000);
    let reader = Reader::open(&env.dir.path().join("packets.db"), paths(&env.dir)).unwrap();
    delete::begin(&env.conn, &id(0), 2_000).unwrap();
    let listing = reader.list(Some(&id(0))).unwrap();
    assert_eq!(listing.recordings[0]["state"], "deleting");
    settle(&env, 3_000);
    assert!(reader.list(Some(&id(0))).unwrap().recordings.is_empty());
}

#[test]
fn removing_gives_the_space_back_to_the_cap() {
    let mut env = env("delete-vacuum");
    imported(&mut env, 0, 60_000, 1_000);
    let before = disk_bytes(&env);
    env.inbox.removals().request(&id(0));
    settle(&env, 2_000);
    let after = disk_bytes(&env);
    assert!(
        after * 4 < before,
        "packets.db and its WAL: {before} bytes before, {after} after"
    );
}

#[test]
fn a_copy_that_cannot_be_deleted_is_reported_and_retried() {
    let mut env = env("delete-stuck");
    imported(&mut env, 0, 50, 1_000);
    // A directory under the copy's name can't be removed as a file.
    let private = capture_path(&env.inbox.paths, &id(0));
    std::fs::remove_file(&private).unwrap();
    std::fs::create_dir(&private).unwrap();
    env.inbox.removals().request(&id(0));
    settle(&env, 2_000);
    assert_eq!(
        state(&env.conn, 0),
        Some(("deleting".into(), Some("copy_not_removed".into())))
    );
    assert_eq!(rows_left(&env.conn), 0, "the rows still went");
    // Once it can be deleted, the next pass finishes.
    std::fs::remove_dir(&private).unwrap();
    settle(&env, 3_000);
    assert_eq!(state(&env.conn, 0), None);
}

#[test]
fn an_interrupted_import_that_is_removed_never_resumes() {
    let mut env = env("delete-interrupted");
    let bytes = capture(20_000);
    announce(&env, 0, &bytes, 20_000);
    std::fs::write(inbox_copy(&env, 0), &bytes).unwrap();
    env.inbox.limits = Limits {
        stop_after_batches: Some(1),
        ..Limits::default()
    };
    let handled = env.inbox.handle(&env.conn, &id(0), &|| 1_000).unwrap();
    assert_eq!(
        handled,
        Handled::Imported(Outcome::Stopped { indexed: 5_000 })
    );
    env.inbox.limits = Limits::default();

    env.inbox.removals().request(&id(0));
    // A scan before the removal pass leaves it alone.
    let handled = env.inbox.handle(&env.conn, &id(0), &|| 2_000).unwrap();
    assert_eq!(handled, Handled::Done);
    assert_eq!(count(&env.conn, "SELECT count(*) FROM frames"), 5_000);
    settle(&env, 2_000);
    assert_eq!(state(&env.conn, 0), None);
    let scanned = env.inbox.scan(&env.conn, &|| 3_000).unwrap();
    assert!(scanned.is_empty(), "{scanned:?}");
}

#[test]
fn an_import_stops_at_a_batch_boundary_once_cancelled() {
    let bytes = capture(12_000);
    let report = preflight(Cursor::new(&bytes)).unwrap();
    let conn = open_in_memory().unwrap();
    conn.execute(
        "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
         imported_at_ms, expires_at_ms, updated_at_ms) \
         VALUES ('r-0', 'r', 0, '', 0, 'importing', 0, 0, 0)",
        [],
    )
    .unwrap();
    let mut asked = 0;
    let outcome = import_cancellable(
        &conn,
        "r-0",
        Cursor::new(&bytes),
        &report,
        &Limits::default(),
        || u64::MAX,
        || 0,
        || {
            asked += 1;
            asked > 2
        },
    )
    .unwrap();
    assert_eq!(outcome, Outcome::Cancelled { indexed: 10_000 });
    assert_eq!(count(&conn, "SELECT count(*) FROM frames"), 10_000);
}

#[test]
fn removal_requests_are_bounded_and_deduplicated() {
    let removals = Removals::default();
    for i in 0..MAX_PENDING_REMOVALS {
        assert!(removals.request(&id(i as u32)));
    }
    assert!(removals.request(&id(0)), "asking again is fine");
    assert!(!removals.request(&id(999)), "full");
    assert_eq!(removals.take().len(), MAX_PENDING_REMOVALS);
    assert!(removals.request(&id(999)));
}

// The `remove` command: decoded beside `query`, never as one; queued by
// the handler for the catalog thread.

use netmon_query::query::handler::{Backend, QueryHandler};
use netmon_query::query::limits::Limits as QueryLimits;
use netmon_query::query::request::{decode, decode_line, Caller, Command, Line};
use netmon_query::query::server::{Cancel, Handler};
use serde_json::Value;
use std::sync::Arc;

fn remove_line(caller: &str, recording_id: &str) -> String {
    format!(
        r#"{{"requestId":"c-1","caller":"{caller}","command":{{"kind":"remove","recordingId":"{recording_id}"}}}}"#
    )
}

#[test]
fn a_remove_command_decodes_beside_query_and_never_as_one() {
    let line = remove_line("session", &id(3));
    match decode_line(line.as_bytes()).unwrap() {
        Line::Command(c) => {
            assert_eq!(c.request_id, "c-1");
            assert_eq!(c.caller, Caller::Session);
            assert_eq!(
                c.command,
                Command::Remove {
                    recording_id: id(3)
                }
            );
        }
        other => panic!("{other:?}"),
    }
    // The query decoder refuses it, with the request id kept.
    let invalid = decode(line.as_bytes()).unwrap_err();
    assert_eq!(invalid.request_id.as_deref(), Some("c-1"));
}

#[test]
fn a_bad_command_names_every_bad_field() {
    for (line, expected) in [
        (
            r#"{"requestId":"c-1","caller":"session","command":{"kind":"drop"}}"#,
            vec!["command.kind: remove"],
        ),
        (
            r#"{"requestId":"c-1","caller":"x","command":{"kind":"remove","recordingId":"../etc","path":"/"}}"#,
            vec![
                "caller: one of relay-token, session, proxy, disabled",
                "command.path: unknown",
                "command.recordingId: <runId>-<segment>, a lowercase UUID and a whole number",
            ],
        ),
        (
            r#"{"requestId":"c-1","caller":"session","command":"remove"}"#,
            vec!["command: not an object"],
        ),
        (
            r#"{"requestId":"c-1","caller":"session","query":{"kind":"recordings"},"command":{"kind":"remove","recordingId":"5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b1a-0"}}"#,
            vec!["request.query: unknown"],
        ),
    ] {
        let mut errors = decode_line(line.as_bytes()).unwrap_err().errors;
        errors.sort();
        assert_eq!(errors, expected, "{line}");
    }
}

fn ask(handler: &QueryHandler, line: &str) -> Value {
    let answer = handler.handle(line.as_bytes(), &Cancel::default(), Instant::now());
    serde_json::from_slice(&answer).unwrap()
}

fn handler_for(env: &Env) -> QueryHandler {
    let reader = Reader::open(&env.dir.path().join("packets.db"), paths(&env.dir)).unwrap();
    QueryHandler::new(Backend::Unavailable("x".into()), QueryLimits::default())
        .with_catalog(Some(Arc::new(reader)))
        .with_removals(Some(env.inbox.removals()))
}

#[test]
fn the_handler_queues_a_removal_and_the_catalog_thread_deletes_it() {
    let mut env = env("delete-handler");
    imported(&mut env, 0, 50, 1_000);
    let handler = handler_for(&env);
    let answer = ask(&handler, &remove_line("session", &id(0)));
    assert_eq!(answer["status"], "accepted", "{answer}");
    assert_eq!(answer["requestId"], "c-1");
    assert_eq!(answer["recordingId"], id(0));
    assert!(env.inbox.removals().is_requested(&id(0)));
    settle(&env, 2_000);
    assert_eq!(state(&env.conn, 0), None);
    // Gone now: a second remove says so.
    let answer = ask(&handler, &remove_line("session", &id(0)));
    assert_eq!(answer["status"], "unavailable");
    assert_eq!(answer["reason"], "not found");
}

#[test]
fn the_handler_refuses_a_disabled_caller_an_unknown_name_and_a_full_queue() {
    let mut env = env("delete-handler-refuse");
    imported(&mut env, 0, 50, 1_000);
    let handler = handler_for(&env);

    let answer = ask(&handler, &remove_line("disabled", &id(0)));
    assert_eq!(answer["reason"], "sign-in required");
    assert!(!env.inbox.removals().is_requested(&id(0)));

    let answer = ask(&handler, &remove_line("session", &id(9)));
    assert_eq!(answer["reason"], "not found");

    let removals = env.inbox.removals();
    for i in 0..MAX_PENDING_REMOVALS {
        removals.request(&format!("{RUN}-{}", 100 + i));
    }
    let answer = ask(&handler, &remove_line("session", &id(0)));
    assert_eq!(answer["status"], "busy");
}

#[test]
fn without_a_catalog_remove_is_unavailable() {
    let handler = QueryHandler::new(Backend::Unavailable("x".into()), QueryLimits::default());
    let answer = ask(&handler, &remove_line("session", &id(0)));
    assert_eq!(answer["status"], "unavailable");
    assert_eq!(answer["reason"], "capture catalog off");
}

#[test]
fn a_rebuild_keeps_a_removal_going_instead_of_reindexing() {
    let mut env = env("delete-rebuild");
    imported(&mut env, 0, 50, 1_000);
    imported(&mut env, 1, 50, 1_000);
    delete::begin(&env.conn, &id(0), 2_000).unwrap();
    // A schema this build doesn't know: the next open moves it aside and
    // rebuilds, carrying identities over.
    env.conn
        .execute(
            "UPDATE meta SET value = '999' WHERE key = 'schemaVersion'",
            [],
        )
        .unwrap();
    let env = restart(env);
    assert_eq!(state(&env.conn, 0), Some(("deleting".into(), None)));
    assert_eq!(state(&env.conn, 1), Some(("reindexing".into(), None)));
    settle(&env, 3_000);
    assert_eq!(state(&env.conn, 0), None);
    assert!(!capture_path(&env.inbox.paths, &id(0)).exists());
    assert!(capture_path(&env.inbox.paths, &id(1)).exists());
}

#[test]
fn set_aside_databases_expire_and_go_during_a_removal() {
    let env = env("delete-aside");
    let dir = env.dir.path();
    let day = 24 * 3_600_000;
    for name in [
        format!("packets.db.unknown-{}", 1_000),
        format!("packets.db.unknown-{}-wal", 1_000),
        format!("packets.db.unknown-{}", 1_000 + 2 * day),
        "packets.db.unknown-notastamp".to_string(),
    ] {
        std::fs::write(dir.join(name), b"old index").unwrap();
    }
    let left = || {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("packets.db.unknown-"))
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        delete::expire_aside(&env.inbox.paths, 1_000 + RETENTION_MS, false),
        2
    );
    assert_eq!(
        left(),
        vec![
            format!("packets.db.unknown-{}", 1_000 + 2 * day),
            "packets.db.unknown-notastamp".to_string()
        ]
    );
    assert_eq!(delete::expire_aside(&env.inbox.paths, 1_000, true), 1);
    assert_eq!(left(), vec!["packets.db.unknown-notastamp".to_string()]);
}

#[test]
fn a_removal_request_stays_queued_until_its_tombstone_is_committed() {
    let mut env = env("delete-queue");
    imported(&mut env, 0, 50, 1_000);
    let removals = env.inbox.removals();
    removals.request(&id(0));
    assert_eq!(removals.snapshot(), vec![id(0)]);
    assert!(removals.is_requested(&id(0)), "snapshot doesn't dequeue");
    remove_pass(&env.conn, &env.inbox, 2_000).unwrap();
    assert!(!removals.is_requested(&id(0)));
    assert!(state(&env.conn, 0).is_none_or(|(s, _)| s == "deleting"));
}

#[test]
fn a_removal_carried_over_a_restart_still_purges_set_aside_databases() {
    let mut env = env("delete-aside-restart");
    imported(&mut env, 0, 50, 1_000);
    std::fs::write(env.dir.path().join("packets.db.unknown-500"), b"old").unwrap();
    // The tombstone committed, then the process stopped before its pass.
    delete::begin(&env.conn, &id(0), 2_000).unwrap();
    let env = restart(env);
    remove_pass(&env.conn, &env.inbox, 2_000).unwrap();
    assert!(!env.dir.path().join("packets.db.unknown-500").exists());
}

#[test]
fn a_tombstone_left_with_its_announcement_still_cannot_be_imported_again() {
    let mut env = env("delete-announcement");
    imported(&mut env, 0, 50, 1_000);
    // As if a build without the single transaction stopped between the
    // tombstone and dropping the announcement.
    env.conn
        .execute(
            "UPDATE recordings SET state = 'deleting' WHERE recording_id = ?1",
            [id(0)],
        )
        .unwrap();
    announce(&env, 0, &capture(50), 50);
    let env = restart(env);
    settle(&env, 2_000);
    assert_eq!(state(&env.conn, 0), None);
    assert!(expected::lookup(&env.conn, &id(0)).unwrap().is_none());
    let mut env = env;
    std::fs::write(inbox_copy(&env, 0), capture(50)).unwrap();
    let handled = env.inbox.handle(&env.conn, &id(0), &|| 3_000).unwrap();
    assert_eq!(handled, Handled::Waiting, "never imported again");
}

#[test]
fn an_expiring_recording_also_purges_set_aside_databases() {
    let mut env = env("delete-aside-expiry");
    imported(&mut env, 0, 50, 1_000);
    // Set aside by a rebuild after the import: not 72 hours old yet.
    std::fs::write(env.dir.path().join("packets.db.unknown-2000"), b"old").unwrap();
    settle(&env, 1_000 + RETENTION_MS);
    assert_eq!(state(&env.conn, 0), None);
    assert!(!env.dir.path().join("packets.db.unknown-2000").exists());
}

#[test]
fn free_pages_left_by_an_interrupted_vacuum_are_returned_next_pass() {
    let mut env = env("delete-reclaim");
    imported(&mut env, 0, 60_000, 1_000);
    // The rows and the catalog row went, but the process stopped before
    // its vacuum: no tombstone is left to finish it.
    env.conn
        .execute_batch(
            "DELETE FROM frames; DELETE FROM flows; DELETE FROM interfaces; \
             DELETE FROM sections; DELETE FROM recordings; \
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    let free: i64 = count(&env.conn, "PRAGMA freelist_count");
    assert!(free > 0);
    let before = disk_bytes(&env);
    let env = restart(env);
    remove_pass(&env.conn, &env.inbox, 2_000).unwrap();
    assert_eq!(count(&env.conn, "PRAGMA freelist_count"), 0);
    assert!(disk_bytes(&env) * 4 < before);
}
