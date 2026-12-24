use netmon_query::query::request::{decode, Caller, Query, MAX_REQUEST_BYTES};
use serde_json::Value;

fn fixture() -> Vec<Value> {
    let text = include_str!("fixtures/query-requests.json");
    serde_json::from_str(text).unwrap()
}

#[test]
fn fixture_cases_decode_as_marked() {
    let mut wrong = Vec::new();
    for case in fixture() {
        let line = serde_json::to_vec(&case["request"]).unwrap();
        let result = decode(&line);
        if result.is_ok() != case["valid"].as_bool().unwrap() {
            wrong.push(format!(
                "{}: {:?}",
                case["name"],
                result.err().map(|e| e.errors)
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn errors_name_every_bad_field() {
    let line = br#"{"requestId":"","caller":"session","query":{"kind":"series","source":"endpoint","key":"a","range":{"fromMs":0,"toMs":60000},"bucketMs":7}}"#;
    let invalid = decode(line).unwrap_err();
    assert_eq!(invalid.request_id, None);
    assert_eq!(invalid.errors.len(), 2, "{:?}", invalid.errors);
    assert!(invalid.errors.iter().any(|e| e.contains("requestId")));
    assert!(invalid.errors.iter().any(|e| e.contains("bucketMs")));
}

#[test]
fn a_valid_request_id_is_echoed_on_other_errors() {
    let line = br#"{"requestId":"abc-1","caller":"session","query":{"kind":"nope"}}"#;
    assert_eq!(
        decode(line).unwrap_err().request_id.as_deref(),
        Some("abc-1")
    );
}

#[test]
fn oversized_line_is_invalid_without_request_id() {
    let mut line = br#"{"requestId":"abc","caller":"session","query":{"kind":"coverage","range":{"fromMs":0,"toMs":60000}},"pad":""#.to_vec();
    line.resize(MAX_REQUEST_BYTES + 1, b'a');
    let invalid = decode(&line).unwrap_err();
    assert_eq!(invalid.request_id, None);
    assert!(invalid.errors[0].contains("64 KiB"), "{:?}", invalid.errors);
}

#[test]
fn decoded_values_are_typed() {
    let line = br#"{"requestId":"r","caller":"relay-token","query":{"kind":"coverage","range":{"fromMs":5,"toMs":60005}}}"#;
    let request = decode(line).unwrap();
    assert_eq!(request.request_id, "r");
    assert_eq!(request.caller, Caller::RelayToken);
    match request.query {
        Query::Coverage { range } => assert_eq!((range.from_ms, range.to_ms), (5, 60_005)),
        other => panic!("{other:?}"),
    }
}
