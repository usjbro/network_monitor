use netmon_query::wire::{parse_line, FeedEvent, EVENT_TYPES};

#[test]
fn event_types_are_the_thirteen() {
    let mut names = EVENT_TYPES.to_vec();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 13);
    assert!(names.contains(&"tick_begin") && names.contains(&"capture_config"));
}

#[test]
fn unknown_type_is_an_error() {
    use netmon_query::wire::ParseError;
    assert!(matches!(
        parse_line(r#"{"type":"packet","packet":{}}"#),
        Err(ParseError::UnknownType)
    ));
    assert!(matches!(parse_line("not json"), Err(ParseError::Json(_))));
    // A known type with a bad body is malformed, not unknown.
    assert!(matches!(
        parse_line(r#"{"type":"tick_end","tick":"x"}"#),
        Err(ParseError::Json(_))
    ));
}

#[test]
fn extra_fields_are_ignored() {
    let line = r#"{"type":"endpoint_rollup","endpoints":[{"host":"203.0.113.5","historyComplete":true,"rxBytesTotal":10,"txBytesTotal":20,"rxPacketsTotal":1,"txPacketsTotal":2,"rxSpeed":0.5,"txSpeed":0.5,"flowCount":3,"firstSeenMs":7,"lastSeenMs":9,"processName":"curl","pid":44,"observedName":"example.test","somethingNew":1}],"bounds":{"cap":50000,"topN":200,"tracked":1,"evictions":0,"unkeyed":0,"sinceMs":7,"horizonMs":null,"totals":{"rxBytes":10,"txBytes":20,"rxPackets":1,"txPackets":2},"evicted":{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0}}}"#;
    let FeedEvent::EndpointRollup { endpoints, bounds } = parse_line(line).unwrap() else {
        panic!("wrong variant");
    };
    assert_eq!(endpoints[0].host, "203.0.113.5");
    assert_eq!(endpoints[0].first_seen_ms, 7);
    assert_eq!(endpoints[0].tx_bytes_total, 20);
    assert_eq!(bounds.top_n, 200);
    // The read type has no field for the name, process or pid: none is kept.
    let debug = format!("{:?}", endpoints[0]);
    assert!(!debug.contains("example.test") && !debug.contains("curl"));
}

#[test]
fn finding_capture_ms_parses_decimal() {
    let line = |ts: &str| {
        format!(
            r#"{{"type":"finding","finding":{{"id":"f1","timestamp":"{ts}","severity":"warning","code":"retransmission","summary":"TCP retransmission"}}}}"#
        )
    };
    let FeedEvent::Finding { finding } = parse_line(&line("1734900000123")).unwrap() else {
        panic!("wrong variant");
    };
    assert_eq!(finding.capture_ms(), Some(1_734_900_000_123));
    let FeedEvent::Finding { finding } = parse_line(&line("x")).unwrap() else {
        panic!("wrong variant");
    };
    assert_eq!(finding.capture_ms(), None);
}

#[test]
fn deep_hierarchy_is_refused() {
    let mut node = r#"{"name":"leaf","bytes":1,"packets":1,"children":[]}"#.to_string();
    for depth in 0..33 {
        node = format!(r#"{{"name":"n{depth}","bytes":1,"packets":1,"children":[{node}]}}"#);
    }
    let line = format!(r#"{{"type":"protocol_hierarchy_update","hierarchy":{node}}}"#);
    assert!(parse_line(&line).is_err());
}

#[test]
fn finalized_file_refuses_a_malformed_hash_or_timestamp() {
    let line = |sha: &str, first: &str| {
        format!(
            r#"{{"type":"capture_file_finalized","runId":"r","segment":0,"bytes":1,"sha256":"{sha}","packets":1,"firstTsNs":{first},"backpressureDrops":0,"reason":"stopped"}}"#
        )
    };
    let good = "0".repeat(64);
    let FeedEvent::CaptureFileFinalized(file) =
        parse_line(&line(&good, "\"18446744073709551615\"")).unwrap()
    else {
        panic!("not finalized");
    };
    assert_eq!(file.first_ts_ns, Some(u64::MAX));
    assert_eq!(file.last_ts_ns, None, "absent for a file with no packets");
    for (sha, first) in [
        (&"A".repeat(64), "\"1\""),
        (&"0".repeat(63), "\"1\""),
        (&good, "\"18446744073709551616\""),
        (&good, "\"-1\""),
        (&good, "\"\""),
        (&good, "1"),
    ] {
        assert!(parse_line(&line(sha, first)).is_err(), "{sha} {first}");
    }
}
