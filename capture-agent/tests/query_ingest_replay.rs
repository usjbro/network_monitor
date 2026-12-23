//! KAN-447 stage 2: the real agent's feed, read by the query crate's own
//! client, assembler, aggregator and store.
//!
//! #[ignore]d because each needs exclusive 127.0.0.1:9990; CI runs them
//! explicitly, like `rollup_replay`.

#[path = "fixtures/agent_auth.rs"]
mod agent_auth;
#[path = "fixtures/replay_agent.rs"]
#[allow(dead_code)]
mod replay_agent;

use netmon_query::aggregate::Aggregator;
use netmon_query::feed::{authenticate, read_line, read_token, Connection, MAX_LINE_BYTES};
use netmon_query::store::{Store, Totals};
use netmon_query::ticks::{Assembler, Item};
use netmon_query::wire::{parse_line, FeedEvent};
use replay_agent::{classic_pcap, write_temp, Agent, AGENT_LOCK};
use std::collections::HashMap;
use std::io::{BufRead, BufReader as StdBufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::BufReader;
use tokio::net::TcpStream;

/// A query root with `feed/` (2750, the test's own group) and `query/`.
struct Root(PathBuf);

impl Root {
    fn new() -> Root {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "query-ingest-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        let feed = path.join("feed");
        std::fs::create_dir(&feed).unwrap();
        std::os::unix::fs::chown(&feed, None, Some(egid())).unwrap();
        std::fs::set_permissions(&feed, std::fs::Permissions::from_mode(0o2750)).unwrap();
        Root(path.canonicalize().unwrap())
    }

    fn token(&self) -> PathBuf {
        self.0.join("feed").join("agent-feed-token")
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn egid() -> u32 {
    // SAFETY: getegid has no preconditions.
    unsafe { libc::getegid() }
}

fn own_group_name() -> String {
    // SAFETY: getgrgid returns static storage, read at once.
    unsafe {
        let entry = libc::getgrgid(egid());
        assert!(!entry.is_null());
        std::ffi::CStr::from_ptr((*entry).gr_name)
            .to_string_lossy()
            .into_owned()
    }
}

/// A UDP frame from 192.0.2.1 to `remote` (or back), `payload` bytes.
fn frame(remote: [u8; 4], outbound: bool, port: u16, payload: usize) -> Vec<u8> {
    let (src, dst) = if outbound {
        ([192, 0, 2, 1], remote)
    } else {
        (remote, [192, 0, 2, 1])
    };
    let mut frame = Vec::new();
    etherparse::PacketBuilder::ethernet2([0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11])
        .ipv4(src, dst, 64)
        .udp(port, 4000)
        .write(&mut frame, &vec![0u8; payload])
        .unwrap();
    frame
}

/// Starts the agent with the feed credential and returns it with a flag
/// set when it reports the replay finished.
fn spawn_agent(
    control_token: &Path,
    replay: &Path,
    root: &Root,
    env: &[(&str, &str)],
) -> (Agent, Arc<AtomicBool>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_capture-agent"));
    for name in [
        "CAPTURE_INTERFACE",
        "FOLLOW_STREAM",
        "FRONT_DOOR_PORT",
        "MAX_ENDPOINTS",
        "MAX_CONVERSATIONS",
        "ROLLUP_TOP_N",
        "RELAY_PORT",
        "REPLAY_WAIT_FOR_IO_SERIES",
    ] {
        command.env_remove(name);
    }
    command
        .env("AGENT_TOKEN_FILE", control_token)
        .env("REPLAY_FILE", replay)
        .env("REPLAY_LOCAL_ADDRS", "192.0.2.1")
        .env("AGENT_FEED_CREDENTIAL", "1")
        .env("NETMON_QUERY_ROOT", &root.0)
        .env("NETMON_QUERY_GROUP", own_group_name());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut agent = Agent(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let finished = Arc::new(AtomicBool::new(false));
    let flag = finished.clone();
    let stdout = agent.0.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in StdBufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("replay finished") {
                flag.store(true, Ordering::SeqCst);
            }
        }
    });
    (agent, finished)
}

/// Waits for the feed token, connects and authenticates like `netmon-query`.
async fn feed(root: &Root) -> (BufReader<TcpStream>, u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(token) = read_token(&root.token()) {
            if let Ok(stream) = TcpStream::connect("127.0.0.1:9990").await {
                let mut stream = BufReader::new(stream);
                let start = authenticate(&mut stream, &token).await.expect("feed ack");
                return (stream, start);
            }
        }
        assert!(Instant::now() < deadline, "agent feed not reachable");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    AGENT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// The port lock is held across awaits on purpose: it serialises every
// test that needs 127.0.0.1:9990, for the whole test.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs exclusive 127.0.0.1:9990"]
async fn replayed_capture_gives_exact_deltas() {
    let _guard = lock();
    // 20 hosts, one packet each per second for 75 s of capture time,
    // replayed in real time, so the traffic spans at least two minutes.
    let frames: Vec<(u64, Vec<u8>)> = (0..75u64)
        .flat_map(|second| {
            (1..=20u8).map(move |h| {
                let micros = 100_000_000_000_000 + second * 1_000_000 + u64::from(h) * 1_000;
                (
                    micros,
                    frame(
                        [203, 0, 113, h],
                        second % 3 != 0,
                        40_000,
                        10 + usize::from(h),
                    ),
                )
            })
        })
        .collect();
    let replay = write_temp("query-ingest", "exact", &classic_pcap(&frames));
    let auth = agent_auth::AuthFixture::new();
    let root = Root::new();
    let (_agent, finished) = spawn_agent(
        &auth.token_path(),
        &replay.0,
        &root,
        &[("REPLAY_SPEED", "realtime")],
    );
    let (mut stream, agent_start) = feed(&root).await;

    let db = root.0.join("summaries.db");
    let mut store = Store::open(&db).unwrap();
    let mut assembler = Assembler::new();
    let mut aggregator = Aggregator::new();
    let mut last: HashMap<(&'static str, String, u64), Totals> = HashMap::new();
    let mut last_hosts: Vec<String> = Vec::new();
    let mut ticks_after_finish = 0;
    let mut buf = Vec::new();
    let apply = |item: Item, store: &mut Store, aggregator: &mut Aggregator| {
        let batch = aggregator.apply(item, Instant::now(), store);
        store.write(&batch).unwrap();
    };
    apply(
        Item::Connected {
            agent_start_ms: agent_start,
        },
        &mut store,
        &mut aggregator,
    );
    let deadline = Instant::now() + Duration::from_secs(150);
    while ticks_after_finish < 3 {
        assert!(Instant::now() < deadline, "replay didn't finish");
        assert!(
            read_line(&mut stream, &mut buf).await.unwrap(),
            "feed closed"
        );
        let event = parse_line(std::str::from_utf8(&buf).unwrap()).unwrap();
        for item in assembler.push(Connection::Event(event, buf.len() + 1)) {
            if let Item::Tick(tick) = &item {
                for state in &tick.state {
                    if let FeedEvent::EndpointRollup { endpoints, .. } = state {
                        last_hosts = endpoints.iter().map(|e| e.host.clone()).collect();
                        for e in endpoints {
                            last.insert(
                                ("endpoint", e.host.clone(), e.first_seen_ms),
                                Totals {
                                    rx_bytes: e.rx_bytes_total,
                                    tx_bytes: e.tx_bytes_total,
                                    rx_packets: e.rx_packets_total,
                                    tx_packets: e.tx_packets_total,
                                },
                            );
                        }
                    }
                    if let FeedEvent::ConversationRollup { conversations, .. } = state {
                        for c in conversations {
                            last.insert(
                                (
                                    "conversation",
                                    format!("{}|{}", c.local_addr, c.remote_addr),
                                    c.first_seen_ms,
                                ),
                                Totals {
                                    rx_bytes: c.rx_bytes_total,
                                    tx_bytes: c.tx_bytes_total,
                                    rx_packets: c.rx_packets_total,
                                    tx_packets: c.tx_packets_total,
                                },
                            );
                        }
                    }
                }
                if finished.load(Ordering::SeqCst) {
                    ticks_after_finish += 1;
                }
            }
            apply(item, &mut store, &mut aggregator);
        }
    }
    let batch = aggregator.poll(Instant::now() + Duration::from_secs(100), &mut store);
    store.write(&batch).unwrap();

    let mut rows = store
        .connection()
        .prepare(
            "SELECT kind, key, first_seen_ms, sum(rx_bytes), sum(tx_bytes), sum(rx_packets),
                    sum(tx_packets), min(min(rx_bytes, tx_bytes, rx_packets, tx_packets)),
                    count(DISTINCT minute_ms)
             FROM rollup GROUP BY kind, key, first_seen_ms, agent_start_ms, interface_epoch",
        )
        .unwrap();
    let mut series = 0;
    let mut multi_minute = 0;
    let found = rows
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                [
                    r.get::<_, i64>(3)? as u64,
                    r.get::<_, i64>(4)? as u64,
                    r.get::<_, i64>(5)? as u64,
                    r.get::<_, i64>(6)? as u64,
                ],
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })
        .unwrap();
    for row in found {
        let (kind, key, first_seen, sums, min_delta, minutes) = row.unwrap();
        let kind: &'static str = if kind == "endpoint" {
            "endpoint"
        } else {
            "conversation"
        };
        let expected = last
            .get(&(kind, key.clone(), first_seen))
            .unwrap_or_else(|| panic!("{kind} {key} never sent"));
        assert_eq!(
            sums,
            [
                expected.rx_bytes,
                expected.tx_bytes,
                expected.rx_packets,
                expected.tx_packets
            ],
            "{kind} {key}: deltas don't add up to the last total"
        );
        assert!(min_delta >= 0);
        series += 1;
        if minutes > 1 {
            multi_minute += 1;
        }
    }
    assert!(series >= 20, "only {series} series stored");
    assert!(multi_minute > 0, "no series spans two minutes");
    let mut stored_hosts: Vec<String> = store
        .connection()
        .prepare("SELECT DISTINCT key FROM rollup WHERE kind = 'endpoint' ORDER BY key")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    stored_hosts.sort();
    last_hosts.sort();
    assert_eq!(stored_hosts, last_hosts);
}

/// The largest feed line the agent sends under a load of `keys` distinct
/// remote hosts with the given limits.
/// A tier: its name, distinct hosts, and agent environment.
type Tier = (&'static str, u32, Vec<(&'static str, &'static str)>);

async fn largest_line(keys: u32, env: &[(&str, &str)]) -> (usize, String) {
    let frames: Vec<(u64, Vec<u8>)> = (0..keys)
        .map(|i| {
            let remote = [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
            let micros = 100_000_000_000_000 + u64::from(i) * 10;
            (micros, frame(remote, true, 40_000 + (i % 1000) as u16, 32))
        })
        .collect();
    let replay = write_temp("query-ingest", "tier", &classic_pcap(&frames));
    let auth = agent_auth::AuthFixture::new();
    let root = Root::new();
    let mut all_env = vec![("REPLAY_SPEED", "fast")];
    all_env.extend_from_slice(env);
    let (_agent, finished) = spawn_agent(&auth.token_path(), &replay.0, &root, &all_env);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !finished.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "replay didn't finish");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (mut stream, _) = feed(&root).await;
    let mut largest = (0, String::new());
    let mut buf = Vec::new();
    let mut ticks = 0;
    while ticks < 3 {
        assert!(read_line(&mut stream, &mut buf).await.unwrap());
        let line = std::str::from_utf8(&buf).unwrap();
        if buf.len() + 1 > largest.0 {
            let kind = line.split('"').nth(3).unwrap_or("").to_string();
            largest = (buf.len() + 1, kind);
        }
        if line.starts_with("{\"type\":\"tick_end\"") {
            ticks += 1;
        }
    }
    largest
}

// The port lock is held across awaits on purpose: it serialises every
// test that needs 127.0.0.1:9990, for the whole test.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs exclusive 127.0.0.1:9990"]
async fn largest_line_per_tier_is_under_half_the_limit() {
    let _guard = lock();
    let tiers: [Tier; 3] = [
        ("home", 1_000, vec![]),
        ("office", 20_000, vec![("ROLLUP_TOP_N", "1000")]),
        ("datacenter", 60_000, vec![("ROLLUP_TOP_N", "1000")]),
    ];
    for (tier, keys, env) in tiers {
        let (bytes, kind) = largest_line(keys, &env).await;
        eprintln!("largest feed line, {tier} ({keys} hosts): {bytes} bytes ({kind})");
        assert!(
            bytes < MAX_LINE_BYTES / 2,
            "{tier}: {bytes} bytes is within 2x of the {MAX_LINE_BYTES}-byte limit: stop and report"
        );
    }
}

fn synthetic_tick(tick: u64, at: u64, n: u32) -> netmon_query::ticks::Tick {
    let bounds = r#""bounds":{"cap":50000,"topN":1000,"tracked":60000,"evictions":0,"unkeyed":0,"sinceMs":0,"horizonMs":null,"totals":{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0},"evicted":{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0}}"#;
    let total = tick * 1_000;
    let endpoints: Vec<String> = (0..n)
        .map(|i| format!(
            r#"{{"host":"10.{}.{}.{}","historyComplete":true,"rxBytesTotal":{total},"txBytesTotal":{total},"rxPacketsTotal":{tick},"txPacketsTotal":{tick},"rxSpeed":0,"txSpeed":0,"flowCount":1,"firstSeenMs":1,"lastSeenMs":0,"processName":"","pid":0}}"#,
            i >> 16, (i >> 8) & 255, i & 255
        ))
        .collect();
    let conversations: Vec<String> = (0..n)
        .map(|i| format!(
            r#"{{"localAddr":"192.0.2.1:{}","remoteAddr":"10.{}.{}.{}:443","historyComplete":true,"rxBytesTotal":{total},"txBytesTotal":{total},"rxPacketsTotal":{tick},"txPacketsTotal":{tick},"rxSpeed":0,"txSpeed":0,"flowCount":1,"firstSeenMs":1,"lastSeenMs":0,"processName":"","pid":0}}"#,
            40_000 + i % 20_000, i >> 16, (i >> 8) & 255, i & 255
        ))
        .collect();
    let lines = [
        format!(
            r#"{{"type":"endpoint_rollup","endpoints":[{}],{bounds}}}"#,
            endpoints.join(",")
        ),
        format!(
            r#"{{"type":"conversation_rollup","conversations":[{}],{bounds}}}"#,
            conversations.join(",")
        ),
    ];
    netmon_query::ticks::Tick {
        agent_start_ms: 1,
        tick,
        interface_epoch: 0,
        agent_time_ms: at,
        state: lines.iter().map(|l| parse_line(l).unwrap()).collect(),
    }
}

/// Writes `minutes` closed minutes of `n` endpoints and `n` conversations;
/// returns the slowest minute write and the db bytes added per minute.
fn measure_minutes(n: u32, minutes: u64) -> (Duration, u64) {
    let root = Root::new();
    let db = root.0.join("summaries.db");
    let mut store = Store::open(&db).unwrap();
    let mut aggregator = Aggregator::new();
    let now = Instant::now();
    aggregator.apply(Item::Connected { agent_start_ms: 1 }, now, &mut store);
    let t0 = 1_734_900_000_000u64 / 60_000 * 60_000;
    let mut slowest = Duration::ZERO;
    let mut tick = 0;
    for minute in 0..=minutes {
        // Every tick's rollup is parsed and applied; the minute's rows are
        // written once, when the next minute's first tick closes it.
        for second in 0..60 {
            tick += 1;
            let at = t0 + minute * 60_000 + second * 1_000;
            let batch = aggregator.apply(Item::Tick(synthetic_tick(tick, at, n)), now, &mut store);
            if !batch.is_empty() {
                let started = Instant::now();
                store.write(&batch).unwrap();
                slowest = slowest.max(started.elapsed());
            }
        }
    }
    let conn = store.connection();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let bytes = std::fs::metadata(&db).unwrap().len();
    (slowest, bytes / minutes)
}

#[test]
#[ignore = "measurement; run with the other ignored ingest tests"]
fn datacenter_minute_writes_under_one_second() {
    for (tier, n) in [("home", 200), ("office/datacenter", 1_000)] {
        let (slowest, per_minute) = measure_minutes(n, 5);
        let per_hour = per_minute * 60;
        eprintln!(
            "{tier} (top {n}): slowest minute write {slowest:?}, {per_minute} bytes/minute, \
             {per_hour} bytes/hour, {} MiB at 72 h",
            per_hour * 72 / (1024 * 1024)
        );
        assert!(slowest < Duration::from_secs(1), "{tier}: {slowest:?}");
    }
}
