//! KAN-447 stage 3: each tier's query-time and memory targets (baseline,
//! "Limits by tier"), on 72 hours of synthetic history. Ignored by default:
//! CI runs it in its own step, in release mode (a debug build compiles the
//! bundled SQLite without optimization):
//!
//! cargo test --release --locked -p netmon-query --test tier_targets -- --ignored --test-threads=1 --nocapture

mod common;

use common::TempDir;
use netmon_query::root::{effective_uid, set_umask_077};
use netmon_query::store::{Batch, FindingRow, HealthRow, RollupRow, Store, Totals};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIN: u64 = 60_000;
const MINUTES: u64 = 72 * 60;

struct Tier {
    name: &'static str,
    endpoints_per_minute: usize,
    endpoint_pool: usize,
    conversations_per_minute: usize,
    conversation_pool: usize,
    p95_ms: u128,
    rss_mib: u64,
}

const TIERS: [Tier; 3] = [
    Tier {
        name: "home",
        endpoints_per_minute: 200,
        endpoint_pool: 1_000,
        conversations_per_minute: 200,
        conversation_pool: 1_000,
        p95_ms: 500,
        rss_mib: 256,
    },
    Tier {
        name: "office",
        endpoints_per_minute: 200,
        endpoint_pool: 1_000,
        conversations_per_minute: 1_000,
        conversation_pool: 20_000,
        p95_ms: 1_000,
        rss_mib: 512,
    },
    Tier {
        name: "datacenter",
        endpoints_per_minute: 1_000,
        endpoint_pool: 60_000,
        conversations_per_minute: 1_000,
        conversation_pool: 60_000,
        p95_ms: 2_000,
        rss_mib: 1_024,
    },
];

fn endpoint_key(i: usize) -> String {
    format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255)
}

fn conversation_key(i: usize) -> String {
    format!(
        "{}:{}|203.0.113.{}:443",
        endpoint_key(i),
        40_000 + i % 20_000,
        i % 250
    )
}

/// A cheap deterministic mixer, so runs are repeatable.
fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x
}

fn rollups(
    kind: &'static str,
    per_minute: usize,
    pool: usize,
    minute: u64,
    minute_ms: u64,
) -> Vec<RollupRow> {
    // A rotating window over the pool, so keys come and go like a top-N.
    let offset = (minute as usize * per_minute / 7) % pool;
    (0..per_minute)
        .map(|j| {
            let i = (offset + j) % pool;
            let key = if kind == "endpoint" {
                endpoint_key(i)
            } else {
                conversation_key(i)
            };
            let bytes = 1_000 + mix(minute * 1_000_003 + i as u64) % 1_000_000;
            RollupRow {
                kind,
                key,
                first_seen_ms: 1,
                minute_ms,
                agent_start_ms: 1,
                delta: Totals {
                    rx_bytes: bytes,
                    tx_bytes: bytes / 3,
                    rx_packets: bytes / 900,
                    tx_packets: bytes / 2_700,
                },
                totals: Totals {
                    rx_bytes: bytes * (minute + 1),
                    tx_bytes: bytes * (minute + 1) / 3,
                    rx_packets: bytes * (minute + 1) / 900,
                    tx_packets: bytes * (minute + 1) / 2_700,
                },
                flow_count: 1,
                ..RollupRow::default()
            }
        })
        .collect()
}

fn build(dir: &TempDir, tier: &Tier, first_minute_ms: u64) -> Duration {
    let started = Instant::now();
    let mut store = Store::open(&dir.path().join("query").join("summaries.db")).unwrap();
    for hour in 0..MINUTES / 60 {
        let mut batch = Batch::default();
        for m in hour * 60..(hour + 1) * 60 {
            let minute_ms = first_minute_ms + m * MIN;
            batch.rollups.extend(rollups(
                "endpoint",
                tier.endpoints_per_minute,
                tier.endpoint_pool,
                m,
                minute_ms,
            ));
            batch.rollups.extend(rollups(
                "conversation",
                tier.conversations_per_minute,
                tier.conversation_pool,
                m,
                minute_ms,
            ));
            batch.health.push(HealthRow {
                minute_ms,
                agent_start_ms: 1,
                config_epoch: Some(first_minute_ms),
                ticks_seen: 60,
                ticks_skipped: u64::from(m % 100 == 0),
                received: Some(m * 100_000),
                dropped: Some(0),
                if_dropped: Some(0),
                ..HealthRow::default()
            });
        }
        for f in 0..50 {
            let capture_ms = first_minute_ms + hour * 60 * MIN + f * 72_000;
            batch.findings.push(FindingRow {
                id: format!("finding-{hour}-{f}"),
                capture_ms: Some(capture_ms),
                minute_ms: capture_ms / MIN * MIN,
                time_source: "capture",
                severity: "warning".into(),
                code: "retransmission".into(),
                agent_start_ms: 1,
                ..FindingRow::default()
            });
        }
        store.write(&batch).unwrap();
    }
    store
        .connection()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    started.elapsed()
}

fn rss_kib(pid: u32) -> Option<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

fn ask(socket: &std::path::Path, line: &str) -> (Duration, serde_json::Value) {
    let started = Instant::now();
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(line.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).unwrap();
    (started.elapsed(), serde_json::from_str(&answer).unwrap())
}

fn run_tier(tier: &Tier) -> (u128, u64) {
    set_umask_077();
    let dir = TempDir::short(tier.name);
    let query = dir.path().join("query");
    std::fs::create_dir(&query).unwrap();
    std::fs::set_permissions(&query, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(dir.path().join("feed")).unwrap();
    // A cap the synthetic history fits under, so the startup prune keeps it.
    std::fs::write(
        query.join("config.json"),
        format!(
            r#"{{"relayUid":{},"capBytes":17179869184}}"#,
            effective_uid()
        ),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let last_minute = now / MIN * MIN;
    let first = last_minute - (MINUTES - 1) * MIN;
    let built = build(&dir, tier, first);
    let db_bytes = std::fs::metadata(query.join("summaries.db")).unwrap().len();

    let mut child = Command::new(env!("CARGO_BIN_EXE_netmon-query"))
        .env("NETMON_QUERY_ROOT", dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let socket = dir.path().join("run").join("query.sock");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "no socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid = child.id();
    let peak = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak, done) = (peak.clone(), done.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                if let Some(kib) = rss_kib(pid) {
                    peak.fetch_max(kib, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
    };

    let full = format!(r#"{{"fromMs":{first},"toMs":{}}}"#, last_minute + MIN);
    let day = format!(
        r#"{{"fromMs":{},"toMs":{}}}"#,
        last_minute + MIN - 24 * 60 * MIN,
        last_minute + MIN
    );
    let hot =
        endpoint_key((MINUTES as usize - 1) * tier.endpoints_per_minute / 7 % tier.endpoint_pool);
    let mut mix_lines = Vec::new();
    for i in 0..10 {
        let source = if i % 2 == 0 {
            "endpoint"
        } else {
            "conversation"
        };
        mix_lines.push(("series top 10, 72 h, 1 h", format!(
            r#"{{"requestId":"s{i}","caller":"session","query":{{"kind":"series","source":"{source}","top":10,"range":{full},"bucketMs":3600000}}}}"#
        )));
        mix_lines.push(("series key, 24 h, 5 min", format!(
            r#"{{"requestId":"k{i}","caller":"session","query":{{"kind":"series","source":"endpoint","key":"{hot}","range":{day},"bucketMs":300000}}}}"#
        )));
        mix_lines.push(("top 100, 72 h", format!(
            r#"{{"requestId":"t{i}","caller":"session","query":{{"kind":"top","source":"{source}","metric":"bytes","range":{full},"limit":100}}}}"#
        )));
        mix_lines.push(("findings, 72 h", format!(
            r#"{{"requestId":"f{i}","caller":"session","query":{{"kind":"findings","range":{full}}}}}"#
        )));
        mix_lines.push(("coverage, 72 h", format!(
            r#"{{"requestId":"c{i}","caller":"session","query":{{"kind":"coverage","range":{full}}}}}"#
        )));
    }
    let mut times = Vec::new();
    let mut slowest: std::collections::BTreeMap<&str, u128> = Default::default();
    for (label, line) in &mix_lines {
        let (took, answer) = ask(&socket, line);
        assert!(
            answer["status"] == "complete" || answer["status"] == "partial",
            "{label}: {answer}"
        );
        assert_ne!(answer["limit"], "deadline", "{label} hit the deadline");
        let ms = took.as_millis();
        times.push(ms);
        let e = slowest.entry(label).or_default();
        *e = (*e).max(ms);
    }
    done.store(true, Ordering::Relaxed);
    sampler.join().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    times.sort_unstable();
    let p95 = times[(times.len() * 95).div_ceil(100) - 1];
    let rss_mib = peak.load(Ordering::Relaxed).div_ceil(1024);
    println!(
        "tier {}: built in {:.1} s, db {} MiB; p95 {} ms (target < {} ms); peak RSS {} MiB (target <= {} MiB)",
        tier.name,
        built.as_secs_f64(),
        db_bytes / (1024 * 1024),
        p95,
        tier.p95_ms,
        rss_mib,
        tier.rss_mib
    );
    for (label, ms) in &slowest {
        println!("  slowest {label}: {ms} ms");
    }
    (p95, rss_mib)
}

fn check(tier: &Tier) {
    let (p95, rss) = run_tier(tier);
    assert!(p95 < tier.p95_ms, "{}: p95 {p95} ms", tier.name);
    assert!(rss <= tier.rss_mib, "{}: RSS {rss} MiB", tier.name);
}

#[test]
#[ignore = "builds 72 h of history per tier; run in release (see the file comment)"]
fn home_tier_meets_its_targets() {
    check(&TIERS[0]);
}

#[test]
#[ignore = "builds 72 h of history per tier; run in release (see the file comment)"]
fn office_tier_meets_its_targets() {
    check(&TIERS[1]);
}

#[test]
#[ignore = "builds 72 h of history per tier; run in release (see the file comment)"]
fn datacenter_tier_meets_its_targets() {
    check(&TIERS[2]);
}
