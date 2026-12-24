mod common;

use common::TempDir;
use netmon_query::query::exec::execute;
use netmon_query::query::limits::{Limit, Limits};
use netmon_query::query::request::{decode, Query};
use netmon_query::query::response::{encode, Status};
use netmon_query::store::{Batch, FindingRow, HealthRow, HierarchyRow, RollupRow, Store, Totals};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const MIN: u64 = 60_000;
const T0: u64 = 1_766_000_000_000 / (60 * MIN) * (60 * MIN);

fn rollup(key: &str, minute: u64, rx: u64) -> RollupRow {
    RollupRow {
        kind: "endpoint",
        key: key.into(),
        first_seen_ms: 1,
        minute_ms: T0 + minute * MIN,
        agent_start_ms: 1,
        delta: Totals {
            rx_bytes: rx,
            tx_bytes: 0,
            rx_packets: rx / 100,
            tx_packets: 0,
        },
        ..RollupRow::default()
    }
}

fn finding(n: u64, code: &str, severity: &str) -> FindingRow {
    FindingRow {
        id: format!("finding-{n:05}"),
        capture_ms: Some(T0 + n * 10),
        minute_ms: T0 + n * 10 / MIN * MIN,
        time_source: "capture",
        severity: severity.into(),
        code: code.into(),
        agent_start_ms: 1,
        ..FindingRow::default()
    }
}

fn health(minutes: u64) -> Vec<HealthRow> {
    (0..minutes)
        .map(|m| HealthRow {
            minute_ms: T0 + m * MIN,
            agent_start_ms: 1,
            ticks_seen: 60,
            ..HealthRow::default()
        })
        .collect()
}

fn store(dir: &TempDir, batch: Batch) -> Store {
    let mut store = Store::open(&dir.path().join("summaries.db")).unwrap();
    store.write(&batch).unwrap();
    store
}

fn query(q: Value) -> Query {
    let line = serde_json::to_vec(&json!({"requestId":"r","caller":"session","query":q})).unwrap();
    decode(&line).expect("valid").query
}

fn range(minutes: u64) -> Value {
    json!({"fromMs": T0, "toMs": T0 + minutes * MIN})
}

/// Runs a query and returns the encoded answer as JSON.
fn run(store: &Store, q: Value, limits: &Limits) -> Value {
    let mut guard = netmon_query::query::limits::Guard::new(limits, Instant::now());
    let (status, coverage, body) = execute(store.connection(), &query(q), &mut guard);
    let line = encode(Some("r"), &status, coverage.as_ref(), body.as_ref());
    assert_eq!(line.last(), Some(&b'\n'));
    serde_json::from_slice(&line).unwrap()
}

fn rows(answer: &Value) -> &Vec<Value> {
    answer["rows"].as_array().unwrap()
}

#[test]
fn series_sums_deltas_per_bucket() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            rollups: (0..3).map(|m| rollup("203.0.113.5", m, 100)).collect(),
            health: health(5),
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"endpoint","key":"203.0.113.5","range":range(5),"bucketMs":300000}),
        &Limits::default(),
    );
    assert_eq!(a["requestId"], "r");
    assert_eq!(a["status"], "complete");
    assert_eq!(a["coverage"]["minutes"], 5);
    assert_eq!(rows(&a).len(), 1);
    assert_eq!(rows(&a)[0]["bucketMs"], T0);
    assert_eq!(rows(&a)[0]["rxBytes"], 300);
    assert_eq!(rows(&a)[0]["key"], "203.0.113.5");
}

#[test]
fn series_flags_partial_and_spans_gap_from_any_row() {
    let dir = TempDir::new("exec");
    let mut rs: Vec<RollupRow> = (0..3).map(|m| rollup("a", m, 1)).collect();
    rs[1].partial = true;
    rs[2].spans_gap_ms = Some(120_000);
    let s = store(
        &dir,
        Batch {
            rollups: rs,
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"endpoint","key":"a","range":range(5),"bucketMs":300000}),
        &Limits::default(),
    );
    let r = &rows(&a)[0];
    assert_eq!(
        (
            r["partial"].clone(),
            r["spansGap"].clone(),
            r["inconsistent"].clone()
        ),
        (json!(true), json!(true), json!(false))
    );
}

#[test]
fn series_top_ranks_then_returns_series() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            rollups: vec![rollup("a", 0, 10), rollup("b", 0, 30), rollup("c", 0, 20)],
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"endpoint","top":2,"range":range(1),"bucketMs":60000}),
        &Limits::default(),
    );
    let mut keys: Vec<&str> = rows(&a)
        .iter()
        .map(|r| r["key"].as_str().unwrap())
        .collect();
    keys.sort();
    assert_eq!(keys, ["b", "c"]);
}

#[test]
fn protocol_series_returns_last_snapshot() {
    let dir = TempDir::new("exec");
    let hierarchy = [10, 20, 35]
        .iter()
        .enumerate()
        .map(|(m, &bytes)| HierarchyRow {
            minute_ms: T0 + m as u64 * MIN,
            agent_start_ms: 1,
            path: "Ethernet/IPv4".into(),
            bytes,
            packets: bytes / 5,
            ..HierarchyRow::default()
        })
        .collect();
    let s = store(
        &dir,
        Batch {
            hierarchy,
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"protocol","key":"Ethernet/IPv4","range":range(5),"bucketMs":300000}),
        &Limits::default(),
    );
    assert_eq!(rows(&a)[0]["bytes"], 35);
    assert_eq!(rows(&a)[0]["packets"], 7);
}

#[test]
fn capture_health_series_sums_ticks() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            health: health(5),
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"captureHealth","range":range(5),"bucketMs":300000}),
        &Limits::default(),
    );
    assert_eq!(rows(&a)[0]["ticksSeen"], 300);
}

#[test]
fn top_orders_by_metric_then_key() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            rollups: vec![
                rollup("b", 0, 500),
                rollup("a", 0, 500),
                rollup("c", 0, 900),
            ],
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"top","source":"endpoint","metric":"bytes","range":range(1),"limit":3}),
        &Limits::default(),
    );
    let keys: Vec<&str> = rows(&a)
        .iter()
        .map(|r| r["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["c", "a", "b"]);
    assert_eq!(rows(&a)[0]["rxBytes"], 900);
}

fn page(s: &Store, extra: Value, limits: &Limits) -> Value {
    let mut q = json!({"kind":"findings","range":range(60)});
    for (k, v) in extra.as_object().unwrap() {
        q[k] = v.clone();
    }
    run(s, q, limits)
}

#[test]
fn findings_page_newest_first_with_stable_cursor() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            findings: (0..25)
                .map(|n| finding(n, "retransmission", "warning"))
                .collect(),
            ..Batch::default()
        },
    );
    let limits = Limits {
        max_rows: 10,
        ..Limits::default()
    };
    let mut seen = Vec::new();
    let mut cursor = Value::Null;
    for expected in [10, 10, 5] {
        let extra = if cursor.is_null() {
            json!({})
        } else {
            json!({"cursor": cursor})
        };
        let a = page(&s, extra, &limits);
        assert_eq!(rows(&a).len(), expected);
        seen.extend(
            rows(&a)
                .iter()
                .map(|r| r["id"].as_str().unwrap().to_string()),
        );
        cursor = a.get("nextCursor").cloned().unwrap_or(Value::Null);
        if expected == 10 {
            assert_eq!(a["status"], "partial");
            assert_eq!(a["limit"], "rows");
        } else {
            assert_eq!(a["status"], "complete");
            assert!(cursor.is_null());
        }
    }
    let expected: Vec<String> = (0..25).rev().map(|n| format!("finding-{n:05}")).collect();
    assert_eq!(seen, expected);
}

#[test]
fn findings_filter_by_code_and_severity() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            findings: vec![
                finding(1, "retransmission", "warning"),
                finding(2, "connection-reset", "warning"),
                finding(3, "retransmission", "note"),
            ],
            ..Batch::default()
        },
    );
    let a = page(
        &s,
        json!({"code":"retransmission","severity":"warning"}),
        &Limits::default(),
    );
    assert_eq!(rows(&a).len(), 1);
    assert_eq!(rows(&a)[0]["id"], "finding-00001");
}

#[test]
fn foreign_cursor_pages_within_new_filters() {
    let dir = TempDir::new("exec");
    let findings = (0..20)
        .map(|n| {
            finding(
                n,
                if n % 2 == 0 {
                    "retransmission"
                } else {
                    "connection-reset"
                },
                "warning",
            )
        })
        .collect();
    let s = store(
        &dir,
        Batch {
            findings,
            ..Batch::default()
        },
    );
    let limits = Limits {
        max_rows: 5,
        ..Limits::default()
    };
    let first = page(&s, json!({}), &limits);
    let cursor = first["nextCursor"].clone();
    let a = page(
        &s,
        json!({"cursor": cursor, "code": "retransmission"}),
        &Limits::default(),
    );
    let ids: Vec<&str> = rows(&a).iter().map(|r| r["id"].as_str().unwrap()).collect();
    // The first page ended at finding 15; retransmissions older than it.
    assert_eq!(
        ids,
        [
            "finding-00014",
            "finding-00012",
            "finding-00010",
            "finding-00008",
            "finding-00006",
            "finding-00004",
            "finding-00002",
            "finding-00000"
        ]
    );
}

#[test]
fn rows_limit_and_limit_plus_one() {
    let dir = TempDir::new("exec");
    let limits = Limits {
        max_rows: 100,
        ..Limits::default()
    };
    let s = store(
        &dir,
        Batch {
            findings: (0..100)
                .map(|n| finding(n, "retransmission", "warning"))
                .collect(),
            ..Batch::default()
        },
    );
    let a = page(&s, json!({}), &limits);
    assert_eq!(
        (a["status"].clone(), rows(&a).len()),
        (json!("complete"), 100)
    );
    assert!(a.get("nextCursor").is_none());
    let dir2 = TempDir::new("exec");
    let s2 = store(
        &dir2,
        Batch {
            findings: (0..101)
                .map(|n| finding(n, "retransmission", "warning"))
                .collect(),
            ..Batch::default()
        },
    );
    let b = page(&s2, json!({}), &limits);
    assert_eq!(
        (b["status"].clone(), b["limit"].clone(), rows(&b).len()),
        (json!("partial"), json!("rows"), 100)
    );
    assert!(b["nextCursor"].is_object());
}

#[test]
fn default_rows_limit_is_10000() {
    assert_eq!(Limits::default().max_rows, 10_000);
}

#[test]
fn memory_limit_and_limit_plus_one() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            rollups: (0..4).map(|m| rollup("k", m, 1)).collect(),
            ..Batch::default()
        },
    );
    let q =
        json!({"kind":"series","source":"endpoint","key":"k","range":range(3),"bucketMs":60000});
    // Find the bytes three rows cost, then allow exactly that.
    let big = run(&s, q.clone(), &Limits::default());
    assert_eq!(rows(&big).len(), 3);
    let cost = netmon_query::query::exec::row_cost(&rows(&big)[0]);
    let exact = Limits {
        max_bytes: 3 * cost,
        ..Limits::default()
    };
    assert_eq!(run(&s, q.clone(), &exact)["status"], "complete");
    let q4 =
        json!({"kind":"series","source":"endpoint","key":"k","range":range(4),"bucketMs":60000});
    let a = run(&s, q4, &exact);
    assert_eq!(
        (a["status"].clone(), a["limit"].clone()),
        (json!("partial"), json!("memory"))
    );
    assert_eq!(rows(&a).len(), 3);
}

#[test]
fn deadline_returns_partial() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            rollups: (0..3).map(|m| rollup("k", m, 1)).collect(),
            health: health(3),
            ..Batch::default()
        },
    );
    let limits = Limits {
        deadline: Duration::ZERO,
        ..Limits::default()
    };
    let a = run(
        &s,
        json!({"kind":"series","source":"endpoint","key":"k","range":range(3),"bucketMs":60000}),
        &limits,
    );
    assert_eq!(
        (a["status"].clone(), a["limit"].clone()),
        (json!("partial"), json!("deadline"))
    );
}

#[test]
fn injection_shaped_keys_are_bound_not_parsed() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            rollups: vec![rollup("a|b", 0, 7), rollup("a", 0, 1), rollup("b", 0, 1)],
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"endpoint","key":"a|b","range":range(1),"bucketMs":60000}),
        &Limits::default(),
    );
    assert_eq!(rows(&a).len(), 1);
    assert_eq!(rows(&a)[0]["rxBytes"], 7);
}

#[test]
fn encode_statuses() {
    let line = |s: Status| -> Value {
        serde_json::from_slice(&encode(Some("x"), &s, None, None)).unwrap()
    };
    assert_eq!(line(Status::Busy), json!({"requestId":"x","status":"busy"}));
    assert_eq!(line(Status::Partial(Limit::Rows))["limit"], "rows");
    assert_eq!(
        line(Status::Unavailable("not ready".into()))["reason"],
        "not ready"
    );
    assert_eq!(
        line(Status::Invalid(vec!["a: b".into()]))["errors"],
        json!(["a: b"])
    );
    let none: Value = serde_json::from_slice(&encode(None, &Status::Busy, None, None)).unwrap();
    assert_eq!(none["requestId"], Value::Null);
}

#[test]
fn snapshot_series_by_top_and_service_time_by_key() {
    use netmon_query::store::ServiceTimeRow;
    let dir = TempDir::new("exec");
    let hierarchy = [("A", 0, 10), ("A", 1, 15), ("B", 0, 10), ("B", 1, 90)]
        .iter()
        .map(|&(path, m, bytes)| HierarchyRow {
            minute_ms: T0 + m * MIN,
            agent_start_ms: 1,
            path: path.into(),
            bytes,
            ..HierarchyRow::default()
        })
        .collect();
    let service_times = vec![ServiceTimeRow {
        minute_ms: T0,
        agent_start_ms: 1,
        protocol: "DNS".into(),
        answered: 4,
        median_us: Some(900),
        ..ServiceTimeRow::default()
    }];
    let s = store(
        &dir,
        Batch {
            hierarchy,
            service_times,
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"protocol","top":1,"range":range(2),"bucketMs":60000}),
        &Limits::default(),
    );
    assert_eq!(a["status"], "complete", "{a}");
    assert!(rows(&a).iter().all(|r| r["key"] == "B"), "{a}");
    let t = run(
        &s,
        json!({"kind":"series","source":"serviceTime","key":"DNS","range":range(2),"bucketMs":60000}),
        &Limits::default(),
    );
    assert_eq!(rows(&t)[0]["answered"], 4);
    assert_eq!(rows(&t)[0]["medianUsLast1024"], 900);
    let st = run(
        &s,
        json!({"kind":"series","source":"serviceTime","top":3,"range":range(2),"bucketMs":60000}),
        &Limits::default(),
    );
    assert_eq!(rows(&st).len(), 1, "{st}");
}

#[test]
fn a_findings_page_cut_by_memory_carries_a_cursor_that_continues() {
    let dir = TempDir::new("exec");
    let s = store(
        &dir,
        Batch {
            findings: (0..20)
                .map(|n| finding(n, "retransmission", "warning"))
                .collect(),
            ..Batch::default()
        },
    );
    let all = rows(&page(&s, json!({}), &Limits::default())).clone();
    assert_eq!(all.len(), 20);
    // The smallest budget that cuts the page by memory after some rows.
    let (cut, limits) = (1..4096)
        .map(|i| Limits {
            max_bytes: i * 64,
            ..Limits::default()
        })
        .map(|l| (page(&s, json!({}), &l), l))
        .find(|(a, _)| a["limit"] == "memory" && !rows(a).is_empty())
        .expect("some budget cuts the page by memory");
    let got = rows(&cut).len();
    assert!(got < 20);
    let cursor = cut["nextCursor"].clone();
    assert!(
        cursor.is_object(),
        "no nextCursor on a memory-cut page: {cut}"
    );
    let next = page(&s, json!({"cursor": cursor}), &limits);
    assert_eq!(
        rows(&next)[0],
        all[got],
        "the next page starts where the cut one stopped"
    );
}

#[test]
fn snapshot_top_ranks_growth_within_each_agent_run() {
    // A: 1000 -> 1001, then a restart and 0 -> 1 (grew 2).
    // B: 0 -> 100 in each run (grew 200). max - min across runs says A.
    let dir = TempDir::new("exec");
    let hierarchy = [
        ("A", 0, 1, 1000),
        ("A", 1, 1, 1001),
        ("A", 2, 2, 0),
        ("A", 3, 2, 1),
        ("B", 0, 1, 0),
        ("B", 1, 1, 100),
        ("B", 2, 2, 0),
        ("B", 3, 2, 100),
    ]
    .iter()
    .map(|&(path, m, run, bytes)| HierarchyRow {
        minute_ms: T0 + m * MIN,
        agent_start_ms: run,
        path: path.into(),
        bytes,
        ..HierarchyRow::default()
    })
    .collect();
    let s = store(
        &dir,
        Batch {
            hierarchy,
            ..Batch::default()
        },
    );
    let a = run(
        &s,
        json!({"kind":"series","source":"protocol","top":1,"range":range(4),"bucketMs":60000}),
        &Limits::default(),
    );
    assert!(!rows(&a).is_empty(), "{a}");
    assert!(rows(&a).iter().all(|r| r["key"] == "B"), "{a}");
}
