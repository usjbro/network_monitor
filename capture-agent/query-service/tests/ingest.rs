mod common;

use common::TempDir;
use netmon_query::ingest::{spawn, Ingest, Sink, QUEUE, RETAIN_MS};
use netmon_query::root::set_umask_077;
use netmon_query::store::{
    Batch, HealthRow, PruneReport, RollupRow, SeriesKey, SeriesLookup, Store, Totals,
};
use netmon_query::ticks::{Item, Tick};
use netmon_query::wire::parse_line;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;

/// A store that takes 300 ms per write.
struct Slow(Store);

impl SeriesLookup for Slow {
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
        self.0.last(key)
    }
}

impl Sink for Slow {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()> {
        std::thread::sleep(Duration::from_millis(300));
        self.0.write(batch)
    }

    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport> {
        self.0.prune(now_ms, cap_bytes)
    }

    fn used_bytes(&mut self) -> rusqlite::Result<u64> {
        self.0.used_bytes()
    }
}

fn tick(n: u64, at: u64) -> Item {
    let rollup = format!(
        r#"{{"type":"endpoint_rollup","endpoints":[{{"host":"203.0.113.5","historyComplete":true,"rxBytesTotal":{n},"txBytesTotal":0,"rxPacketsTotal":0,"txPacketsTotal":0,"rxSpeed":0,"txSpeed":0,"flowCount":1,"firstSeenMs":1,"lastSeenMs":0,"processName":"","pid":0}}],"bounds":{{"cap":1,"topN":1,"tracked":1,"evictions":0,"unkeyed":0,"sinceMs":0,"horizonMs":null,"totals":{{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0}},"evicted":{{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0}}}}}}"#
    );
    Item::Tick(Tick {
        agent_start_ms: 1,
        tick: n,
        interface_epoch: 0,
        agent_time_ms: at,
        state: vec![parse_line(&rollup).unwrap()],
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[test]
fn forced_slow_client_records_skipped_ticks_as_gaps() {
    let dir = TempDir::new("ingest");
    let path = dir.path().join("summaries.db");
    let store = Store::open(&path).unwrap();
    let mut ingest: Ingest = spawn(Slow(store), u64::MAX, now_ms);
    assert_eq!(QUEUE, 2);
    let t0 = now_ms() / MIN * MIN;
    assert!(ingest.offer(Item::Connected { agent_start_ms: 1 }));
    let mut refused = 0;
    for n in 1..=40 {
        // Each tick starts a new minute, so every one closes a minute and
        // makes a slow write.
        if !ingest.offer(tick(n, t0 + n * 30_000)) {
            refused += 1;
        }
    }
    // Give the thread time to drain, then close the last gap with a tick.
    std::thread::sleep(Duration::from_secs(2));
    while !ingest.offer(tick(41, t0 + 41 * 30_000)) {
        std::thread::sleep(Duration::from_millis(100));
    }
    ingest.finish();
    assert!(refused > 0, "the queue never filled");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let gaps: i64 = conn
        .query_row(
            "SELECT count(*) FROM gap WHERE reason = 'ingest_behind' AND to_ms IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(gaps >= 1, "no ingest_behind gap recorded");
}

fn health(minute_ms: u64) -> HealthRow {
    HealthRow {
        minute_ms,
        agent_start_ms: 1,
        ticks_seen: 1,
        ..HealthRow::default()
    }
}

/// A minute with rows big enough to fill the cap quickly.
fn heavy_minute(minute_ms: u64) -> Batch {
    let rollups = (0..40)
        .map(|i| RollupRow {
            kind: "endpoint",
            key: format!("{i:04}-{}", "x".repeat(900)),
            first_seen_ms: 1,
            minute_ms,
            agent_start_ms: 1,
            ..RollupRow::default()
        })
        .collect();
    Batch {
        rollups,
        health: vec![health(minute_ms)],
        ..Batch::default()
    }
}

fn minutes(store: &Store) -> Vec<u64> {
    let mut s = store
        .connection()
        .prepare("SELECT minute_ms FROM minute_health ORDER BY minute_ms")
        .unwrap();
    s.query_map([], |r| r.get::<_, i64>(0))
        .unwrap()
        .map(|m| m.unwrap() as u64)
        .collect()
}

#[test]
fn aged_rows_are_pruned_at_72h() {
    let dir = TempDir::new("ingest");
    let mut store = Store::open(&dir.path().join("summaries.db")).unwrap();
    let now = now_ms() / MIN * MIN;
    assert_eq!(RETAIN_MS, 72 * HOUR);
    store
        .write(&Batch {
            health: vec![health(now - 73 * HOUR), health(now - 71 * HOUR)],
            ..Batch::default()
        })
        .unwrap();
    let report = store.prune(now, u64::MAX).unwrap();
    assert!(report.aged_rows >= 1);
    assert_eq!(minutes(&store), [now - 71 * HOUR]);
}

#[test]
fn cap_prune_counts_wal_and_truncates_it() {
    let dir = TempDir::new("ingest");
    let path = dir.path().join("summaries.db");
    let mut store = Store::open(&path).unwrap();
    store
        .connection()
        .execute_batch("PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    let now = now_ms() / MIN * MIN;
    for m in 0..80 {
        store.write(&heavy_minute(now - (80 - m) * MIN)).unwrap();
    }
    let wal = dir.path().join("summaries.db-wal");
    assert!(std::fs::metadata(&wal).unwrap().len() > 2 * 1024 * 1024);
    let report = store.prune(now, 1024 * 1024).unwrap();
    assert!(report.capped_before_ms.is_some());
    let kept = minutes(&store);
    assert!(!kept.contains(&(now - 80 * MIN)), "oldest minute kept");
    assert!(kept.contains(&(now - MIN)), "newest minute lost");
    // About 40 KB a minute against a 1 MiB cap: well over one minute stays.
    assert!(
        kept.len() > 5,
        "pruned too far: {} minutes kept",
        kept.len()
    );
    let note: String = store
        .connection()
        .query_row("SELECT text FROM note", [], |r| r.get(0))
        .unwrap();
    assert!(note.contains("history before"), "{note}");
    assert_eq!(std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0), 0);
    assert!(std::fs::metadata(&path).unwrap().len() <= 1024 * 1024);
}

#[test]
fn cap_prune_never_deletes_the_newest_minute() {
    let dir = TempDir::new("ingest");
    let mut store = Store::open(&dir.path().join("summaries.db")).unwrap();
    let now = now_ms() / MIN * MIN;
    store.write(&heavy_minute(now - 2 * MIN)).unwrap();
    store.write(&heavy_minute(now - MIN)).unwrap();
    store.prune(now, 1).unwrap();
    assert_eq!(minutes(&store), [now - MIN]);
    let notes: i64 = store
        .connection()
        .query_row("SELECT count(*) FROM note", [], |r| r.get(0))
        .unwrap();
    assert_eq!(notes, 1);
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn root_with_token(dir: &TempDir, query_mode: u32) {
    let query = dir.path().join("query");
    std::fs::create_dir(&query).unwrap();
    std::fs::set_permissions(&query, std::fs::Permissions::from_mode(query_mode)).unwrap();
    let feed = dir.path().join("feed");
    std::fs::create_dir(&feed).unwrap();
    std::fs::write(feed.join("agent-feed-token"), format!("{TOKEN}\n")).unwrap();
}

#[test]
fn binary_refuses_open_query_dir_and_never_prints_token() {
    let dir = TempDir::new("bin");
    root_with_token(&dir, 0o755);
    let mut child = Command::new(env!("CARGO_BIN_EXE_netmon-query"))
        .env("NETMON_QUERY_ROOT", dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "still running");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.contains("query"), "{stderr}");
    assert!(!stderr.contains(TOKEN));
}

#[test]
fn binary_idles_on_newer_schema() {
    set_umask_077();
    let dir = TempDir::new("bin");
    root_with_token(&dir, 0o700);
    let db = dir.path().join("query").join("summaries.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('schemaVersion', '2');",
        )
        .unwrap();
    }
    let bytes = std::fs::read(&db).unwrap();
    let stderr_lines = Arc::new(Mutex::new(String::new()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_netmon-query"))
        .env("NETMON_QUERY_ROOT", dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let sink = stderr_lines.clone();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        *sink.lock().unwrap() = text;
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(child.try_wait().unwrap().is_none(), "exited");
    child.kill().unwrap();
    child.wait().unwrap();
    reader.join().unwrap();
    let text = stderr_lines.lock().unwrap().clone();
    // The refusal, and (with no relayUid) that no socket is served.
    assert!(text.contains("schema v2"), "{text}");
    assert!(
        text.lines()
            .all(|l| l.contains("schema v2") || l.contains("relayUid not configured")),
        "{text}"
    );
    assert_eq!(std::fs::read(&db).unwrap(), bytes);
}

/// A store whose first prune waits until the test opens the gate, so the
/// queue fills deterministically; `fail_writes` makes that many writes fail.
struct Gated {
    store: Store,
    gate: Arc<(Mutex<bool>, Condvar)>,
    fail_writes: usize,
}

impl SeriesLookup for Gated {
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
        self.store.last(key)
    }
}

impl Sink for Gated {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()> {
        if self.fail_writes > 0 {
            self.fail_writes -= 1;
            return Err(rusqlite::Error::InvalidQuery);
        }
        self.store.write(batch)
    }

    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport> {
        let (open, wake) = &*self.gate;
        let mut open = open.lock().unwrap();
        while !*open {
            open = wake.wait(open).unwrap();
        }
        self.store.prune(now_ms, cap_bytes)
    }

    fn used_bytes(&mut self) -> rusqlite::Result<u64> {
        self.store.used_bytes()
    }
}

fn gated(
    dir: &TempDir,
    fail_writes: usize,
) -> (Gated, Arc<(Mutex<bool>, Condvar)>, std::path::PathBuf) {
    let path = dir.path().join("summaries.db");
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let sink = Gated {
        store: Store::open(&path).unwrap(),
        gate: gate.clone(),
        fail_writes,
    };
    (sink, gate, path)
}

fn open_gate(gate: &Arc<(Mutex<bool>, Condvar)>) {
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
}

fn stream(at: u64, line: &str) -> Item {
    Item::Stream {
        agent_start_ms: 1,
        at_ms: at,
        event: parse_line(line).unwrap(),
    }
}

fn delivery(dropped: u64) -> String {
    format!(
        r#"{{"type":"delivery_status","stateTicksSkipped":0,"streamEventsDropped":{dropped},"sinceMs":0}}"#
    )
}

fn offer_until_taken(ingest: &mut Ingest, item: impl Fn() -> Item) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ingest.offer(item()) {
        assert!(Instant::now() < deadline, "never taken");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn refused_connected_is_delivered_before_later_items() {
    let dir = TempDir::new("ingest");
    let (sink, gate, path) = gated(&dir, 0);
    let mut ingest = spawn(sink, u64::MAX, now_ms);
    let t0 = now_ms() / MIN * MIN;
    assert!(ingest.offer(Item::Connected { agent_start_ms: 1 }));
    std::thread::sleep(Duration::from_millis(200)); // the thread is in prune
    assert!(ingest.offer(tick(1, t0 + 1_000)));
    assert!(ingest.offer(stream(t0 + 2_000, &delivery(10))));
    // The queue is full: the reconnect is refused, but must not be lost.
    assert!(!ingest.offer(Item::Connected { agent_start_ms: 1 }));
    open_gate(&gate);
    offer_until_taken(&mut ingest, || tick(2, t0 + MIN + 1_000));
    offer_until_taken(&mut ingest, || stream(t0 + MIN + 2_000, &delivery(2)));
    offer_until_taken(&mut ingest, || tick(3, t0 + 2 * MIN + 1_000));
    ingest.finish();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let dropped: i64 = conn
        .query_row(
            "SELECT stream_dropped FROM minute_health WHERE minute_ms = ?1",
            [(t0 + MIN) as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dropped, 2, "the reconnect's counter reset was lost");
}

#[test]
fn failed_write_is_retried() {
    let dir = TempDir::new("ingest");
    let (sink, gate, path) = gated(&dir, 2);
    open_gate(&gate);
    let mut ingest = spawn(sink, u64::MAX, now_ms);
    let t0 = now_ms() / MIN * MIN;
    offer_until_taken(&mut ingest, || Item::Connected { agent_start_ms: 1 });
    offer_until_taken(&mut ingest, || tick(1, t0 + 1_000));
    offer_until_taken(&mut ingest, || tick(2, t0 + MIN + 1_000));
    std::thread::sleep(Duration::from_millis(2_500));
    offer_until_taken(&mut ingest, || tick(3, t0 + 2 * MIN + 1_000));
    ingest.finish();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let minutes: i64 = conn
        .query_row("SELECT count(*) FROM minute_health", [], |r| r.get(0))
        .unwrap();
    assert_eq!(minutes, 2, "a minute whose write failed was dropped");
}

#[test]
fn writes_failing_past_retry_limit_leave_a_write_failed_gap() {
    let dir = TempDir::new("ingest");
    let (sink, gate, path) = gated(&dir, 2);
    open_gate(&gate);
    let mut ingest = spawn(sink, u64::MAX, now_ms);
    let t0 = now_ms() / MIN * MIN;
    offer_until_taken(&mut ingest, || Item::Connected { agent_start_ms: 1 });
    for n in 0..10 {
        offer_until_taken(&mut ingest, || tick(n + 1, t0 + n * MIN + 1_000));
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(2_500));
    // Writes work again: the next minutes close and are written.
    offer_until_taken(&mut ingest, || tick(11, t0 + 11 * MIN + 1_000));
    offer_until_taken(&mut ingest, || tick(12, t0 + 12 * MIN + 1_000));
    std::thread::sleep(Duration::from_millis(500));
    ingest.finish();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let (from, to): (i64, i64) = conn
        .query_row(
            "SELECT from_ms, to_ms FROM gap WHERE reason = 'write_failed'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(from as u64, t0);
    assert!(to as u64 > t0 + 5 * MIN);
    let kept: i64 = conn
        .query_row(
            "SELECT count(*) FROM minute_health WHERE minute_ms >= ?1",
            [to],
            |r| r.get(0),
        )
        .unwrap();
    assert!(kept >= 1, "later minutes not written");
}

#[test]
fn write_failed_keeps_config_epochs_and_covers_dropped_findings() {
    let dir = TempDir::new("ingest");
    let (sink, gate, path) = gated(&dir, 2);
    open_gate(&gate);
    let mut ingest = spawn(sink, u64::MAX, now_ms);
    let t0 = now_ms() / MIN * MIN;
    offer_until_taken(&mut ingest, || Item::Connected { agent_start_ms: 1 });
    offer_until_taken(&mut ingest, || {
        stream(
            t0,
            r#"{"type":"capture_config","config":{"filter":"tcp","snaplen":65535}}"#,
        )
    });
    // A finding whose capture minute is just before the first tick's.
    offer_until_taken(&mut ingest, || {
        stream(
            t0 + 1_000,
            &format!(
                r#"{{"type":"finding","finding":{{"id":"f1","timestamp":"{}","severity":"warning","code":"x","summary":"x"}}}}"#,
                t0 - 30_000
            ),
        )
    });
    for n in 0..10 {
        offer_until_taken(&mut ingest, || tick(n + 1, t0 + n * MIN + 1_000));
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(2_500));
    ingest.finish();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let epochs: i64 = conn
        .query_row("SELECT count(*) FROM config_epoch", [], |r| r.get(0))
        .unwrap();
    assert_eq!(epochs, 1, "the configuration epoch was dropped");
    let from: i64 = conn
        .query_row(
            "SELECT from_ms FROM gap WHERE reason = 'write_failed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        from as u64 <= t0 - MIN,
        "gap starts after a dropped finding's minute"
    );
}

#[test]
fn refused_capture_config_is_delivered_later() {
    let dir = TempDir::new("ingest");
    let (sink, gate, path) = gated(&dir, 0);
    let mut ingest = spawn(sink, u64::MAX, now_ms);
    let t0 = now_ms() / MIN * MIN;
    assert!(ingest.offer(Item::Connected { agent_start_ms: 1 }));
    std::thread::sleep(Duration::from_millis(200)); // the thread is in prune
    assert!(ingest.offer(tick(1, t0 + 1_000)));
    assert!(ingest.offer(tick(2, t0 + 2_000)));
    let config = || {
        stream(
            t0 + 2_500,
            r#"{"type":"capture_config","config":{"filter":"udp","snaplen":65535}}"#,
        )
    };
    assert!(!ingest.offer(config()), "the queue should be full");
    open_gate(&gate);
    offer_until_taken(&mut ingest, || tick(3, t0 + MIN + 1_000));
    offer_until_taken(&mut ingest, || tick(4, t0 + 2 * MIN + 1_000));
    ingest.finish();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let filter: String = conn
        .query_row("SELECT filter FROM config_epoch", [], |r| r.get(0))
        .unwrap();
    assert_eq!(filter, "udp");
}

#[test]
fn capture_config_refused_behind_a_pending_gap_is_kept() {
    let dir = TempDir::new("ingest");
    let (sink, gate, path) = gated(&dir, 0);
    let mut ingest = spawn(sink, u64::MAX, now_ms);
    let t0 = now_ms() / MIN * MIN;
    assert!(ingest.offer(Item::Connected { agent_start_ms: 1 }));
    std::thread::sleep(Duration::from_millis(200)); // the thread is in prune
    assert!(ingest.offer(tick(1, t0 + 1_000)));
    assert!(ingest.offer(tick(2, t0 + 2_000)));
    // A tick is refused (opening a gap), then a capture_config while the
    // queue is still full: the gap can't be sent, and the config must
    // still be kept.
    assert!(!ingest.offer(tick(3, t0 + 3_000)));
    assert!(!ingest.offer(stream(
        t0 + 3_500,
        r#"{"type":"capture_config","config":{"filter":"udp","snaplen":65535}}"#,
    )));
    open_gate(&gate);
    offer_until_taken(&mut ingest, || tick(4, t0 + MIN + 1_000));
    offer_until_taken(&mut ingest, || tick(5, t0 + 2 * MIN + 1_000));
    ingest.finish();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let filter: String = conn
        .query_row("SELECT filter FROM config_epoch", [], |r| r.get(0))
        .unwrap();
    assert_eq!(filter, "udp");
}

struct Panics(Store);

impl SeriesLookup for Panics {
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
        self.0.last(key)
    }
}

impl Sink for Panics {
    fn write(&mut self, _: &Batch) -> rusqlite::Result<()> {
        panic!("store write panicked (test)");
    }

    fn prune(&mut self, _: u64, _: u64) -> rusqlite::Result<PruneReport> {
        Ok(PruneReport::default())
    }

    fn used_bytes(&mut self) -> rusqlite::Result<u64> {
        Ok(0)
    }
}

#[test]
fn a_dead_ingest_thread_is_reported() {
    let dir = TempDir::new("ingest");
    let mut ingest = spawn(
        Panics(Store::open(&dir.path().join("summaries.db")).unwrap()),
        u64::MAX,
        now_ms,
    );
    let t0 = now_ms() / MIN * MIN;
    assert!(ingest.is_alive());
    offer_until_taken(&mut ingest, || Item::Connected { agent_start_ms: 1 });
    offer_until_taken(&mut ingest, || tick(1, t0 + 1_000));
    offer_until_taken(&mut ingest, || tick(2, t0 + MIN + 1_000));
    std::thread::sleep(Duration::from_millis(1_500));
    assert!(!ingest.is_alive());
}

#[test]
fn lookup_sees_rows_waiting_for_retry() {
    struct Old;
    impl SeriesLookup for Old {
        fn last(&mut self, _: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
            Ok(Some((
                0,
                Totals {
                    rx_bytes: 100,
                    ..Totals::default()
                },
            )))
        }
    }
    let key = SeriesKey {
        kind: "endpoint",
        key: "203.0.113.5".into(),
        first_seen_ms: 1,
        agent_start_ms: 1,
        interface_epoch: 0,
    };
    let pending = Batch {
        rollups: vec![RollupRow {
            kind: "endpoint",
            key: "203.0.113.5".into(),
            first_seen_ms: 1,
            minute_ms: MIN,
            agent_start_ms: 1,
            totals: Totals {
                rx_bytes: 250,
                ..Totals::default()
            },
            ..RollupRow::default()
        }],
        ..Batch::default()
    };
    let found = netmon_query::ingest::lookup_with_pending(&pending, &mut Old, &key).unwrap();
    assert_eq!(found.map(|(m, t)| (m, t.rx_bytes)), Some((MIN, 250)));
}

/// Counts prunes; reports a fixed size.
struct Sized {
    store: Store,
    used: u64,
    prunes: Arc<Mutex<usize>>,
}

impl SeriesLookup for Sized {
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
        self.store.last(key)
    }
}

impl Sink for Sized {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()> {
        self.store.write(batch)
    }

    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport> {
        *self.prunes.lock().unwrap() += 1;
        self.store.prune(now_ms, cap_bytes)
    }

    fn used_bytes(&mut self) -> rusqlite::Result<u64> {
        Ok(self.used)
    }
}

fn prunes_after_two_minutes(used: u64, cap: u64) -> usize {
    let dir = TempDir::new("ingest");
    let prunes = Arc::new(Mutex::new(0));
    let sink = Sized {
        store: Store::open(&dir.path().join("summaries.db")).unwrap(),
        used,
        prunes: prunes.clone(),
    };
    let mut ingest = spawn(sink, cap, now_ms);
    let t0 = now_ms() / MIN * MIN;
    offer_until_taken(&mut ingest, || Item::Connected { agent_start_ms: 1 });
    // Three minutes: two close, each written as it closes.
    for n in 1..=3 {
        offer_until_taken(&mut ingest, || tick(n, t0 + n * MIN));
        std::thread::sleep(Duration::from_millis(200));
    }
    let count = *prunes.lock().unwrap();
    ingest.finish();
    count
}

#[test]
fn cap_is_enforced_as_minutes_are_written() {
    // Only the startup prune while under the cap; over it, a prune per
    // closed minute, without waiting for the hourly one.
    assert_eq!(prunes_after_two_minutes(100, 1_000), 1);
    assert!(prunes_after_two_minutes(2_000, 1_000) >= 3);
}
