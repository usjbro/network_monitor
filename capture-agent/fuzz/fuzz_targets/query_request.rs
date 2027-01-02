#![no_main]
//! KAN-447 stage 3: the query request decoder on arbitrary bytes. Requests
//! come from the relay, which validates first, but the query process must
//! not trust that.
//!
//! Properties under test: no panic; a decoded request stays within the
//! closed set's bounds (range span, bucket count, top limit, key length);
//! and re-encoding its `requestId` gives a valid id again. KAN-327 stage 4:
//! a command line never decodes as a query, and a decoded `remove` names a
//! valid recording.
use libfuzzer_sys::fuzz_target;
use netmon_query::query::request::{
    decode, decode_line, request_id, Command, Line, Query, Select, BUCKETS_MS, MAX_BUCKETS,
    MAX_SPAN_MS, MAX_TOP,
};

fuzz_target!(|data: &[u8]| {
    let line = decode_line(data);
    if let Ok(Line::Command(command)) = &line {
        assert!(decode(data).is_err(), "a command decoded as a query");
        let Command::Remove { recording_id } = &command.command;
        assert!(netmon_query::catalog::names::parse_recording_id(recording_id).is_some());
        return;
    }
    let Ok(request) = decode(data) else {
        assert!(line.is_err(), "decode_line took a query decode refused");
        return;
    };
    assert!(matches!(line, Ok(Line::Query(ref q)) if *q == request));
    assert_eq!(
        request_id(data).as_deref(),
        Some(request.request_id.as_str())
    );
    // KAN-327: only `recordings` has no range; its one optional name is a
    // recording name.
    let Some(range) = request.query.range() else {
        let Query::Recordings { recording_id } = &request.query else {
            panic!("only recordings has no range");
        };
        if let Some(id) = recording_id {
            assert!(netmon_query::catalog::names::parse_recording_id(id).is_some());
        }
        return;
    };
    assert!(range.from_ms < range.to_ms && range.to_ms - range.from_ms <= MAX_SPAN_MS);
    match &request.query {
        Query::Series {
            select, bucket_ms, ..
        } => {
            assert!(BUCKETS_MS.contains(bucket_ms));
            assert!((range.to_ms - range.from_ms).div_ceil(*bucket_ms) <= MAX_BUCKETS);
            match select {
                Some(Select::Top(n)) => assert!((1..=MAX_TOP).contains(n)),
                Some(Select::Key(k)) => assert!(!k.is_empty() && k.len() <= 300),
                None => {}
            }
        }
        Query::Top { limit, .. } => assert!((1..=MAX_TOP).contains(limit)),
        Query::Findings { cursor, .. } => {
            if let Some(c) = cursor {
                assert!(!c.id.is_empty() && c.id.len() <= 300);
            }
        }
        Query::Coverage { .. } | Query::Recordings { .. } => {}
    }
});
