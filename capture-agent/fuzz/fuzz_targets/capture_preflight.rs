#![no_main]
//! KAN-327: arbitrary bytes through the capture catalog's preflight and,
//! when they pass, a real import into an in-memory packet index. Neither
//! may panic, and an import of a file that passed preflight must index
//! exactly the frames preflight counted (or refuse it, never more).
use libfuzzer_sys::fuzz_target;
use netmon_query::catalog::import::{import, Limits, Outcome};
use netmon_query::catalog::preflight::preflight;
use netmon_query::catalog::schema::open_in_memory;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let Ok(report) = preflight(Cursor::new(data)) else {
        return;
    };
    let conn = open_in_memory().expect("in-memory database");
    conn.execute(
        "INSERT INTO recordings (recording_id, run_id, segment, sha256, bytes, state, \
         imported_at_ms, expires_at_ms, updated_at_ms) \
         VALUES ('fuzz-0', 'fuzz', 0, '', 0, 'importing', 0, 0, 0)",
        [],
    )
    .expect("catalog row");
    let limits = Limits {
        batch_frames: 7,
        ..Limits::default()
    };
    match import(
        &conn,
        "fuzz-0",
        Cursor::new(data),
        &report,
        &limits,
        || u64::MAX,
        || 0,
    ) {
        Ok(Outcome::Indexed { frames }) => {
            assert_eq!(frames, report.packets);
            let stored: i64 = conn
                .query_row("SELECT count(*) FROM frames", [], |r| r.get(0))
                .unwrap();
            assert_eq!(stored as u64, report.packets);
        }
        Ok(other) => panic!("a preflighted file imported as {other:?}"),
        Err(e) => panic!("import failed: {e}"),
    }
});
