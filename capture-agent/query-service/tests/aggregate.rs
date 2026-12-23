use netmon_query::aggregate::{Aggregator, CLOSE_AFTER, FINDING_SKEW_MS};
use netmon_query::feed::GapReason;
use netmon_query::store::{Batch, RollupRow, SeriesKey, SeriesLookup, Totals};
use netmon_query::ticks::{Item, Tick};
use netmon_query::wire::parse_line;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const MIN: u64 = 60_000;
const T0: u64 = 1_734_900_000_000 / MIN * MIN;

#[derive(Default)]
struct Lookup(HashMap<SeriesKey, (u64, Totals)>, bool);

impl SeriesLookup for Lookup {
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, Totals)>> {
        if self.1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(self.0.get(key).copied())
    }
}

/// Drives an aggregator, collecting every batch, with a fake clock.
struct Run {
    agg: Aggregator,
    lookup: Lookup,
    now: Instant,
    out: Batch,
    start: u64,
    tick: u64,
}

impl Run {
    fn new(start: u64) -> Run {
        let mut run = Run {
            agg: Aggregator::new(),
            lookup: Lookup::default(),
            now: Instant::now(),
            out: Batch::default(),
            start,
            tick: 0,
        };
        run.item(Item::Connected {
            agent_start_ms: start,
        });
        run
    }

    fn item(&mut self, item: Item) {
        let batch = self.agg.apply(item, self.now, &mut self.lookup);
        self.out.append(batch);
    }

    fn reconnect(&mut self, start: u64) {
        self.start = start;
        self.item(Item::Connected {
            agent_start_ms: start,
        });
    }

    fn tick_at(&mut self, at: u64, epoch: u64, state: &[String]) {
        self.tick += 1;
        self.tick_numbered(self.tick, at, epoch, state);
    }

    fn tick_numbered(&mut self, tick: u64, at: u64, epoch: u64, state: &[String]) {
        self.tick = tick;
        self.now += Duration::from_secs(1);
        let state = state.iter().map(|l| parse_line(l).unwrap()).collect();
        self.item(Item::Tick(Tick {
            agent_start_ms: self.start,
            tick,
            interface_epoch: epoch,
            agent_time_ms: at,
            state,
        }));
    }

    fn stream(&mut self, at: u64, line: &str) {
        self.item(Item::Stream {
            agent_start_ms: self.start,
            at_ms: at,
            event: parse_line(line).unwrap(),
        });
    }

    fn poll_after(&mut self, wait: Duration) {
        self.now += wait;
        let batch = self.agg.poll(self.now, &mut self.lookup);
        self.out.append(batch);
    }

    fn rows(&self, key: &str) -> Vec<&RollupRow> {
        let mut rows: Vec<&RollupRow> = self.out.rollups.iter().filter(|r| r.key == key).collect();
        rows.sort_by_key(|r| (r.minute_ms, r.first_seen_ms));
        rows
    }
}

fn endpoints(hosts: &[(&str, u64, u64, bool)]) -> String {
    let list: Vec<String> = hosts
        .iter()
        .map(|(host, first_seen, total, complete)| {
            format!(
                r#"{{"host":"{host}","historyComplete":{complete},"rxBytesTotal":{total},"txBytesTotal":{t2},"rxPacketsTotal":{p},"txPacketsTotal":{p},"rxSpeed":0,"txSpeed":0,"flowCount":1,"firstSeenMs":{first_seen},"lastSeenMs":0,"processName":"","pid":0}}"#,
                t2 = total * 2,
                p = total / 10
            )
        })
        .collect();
    format!(
        r#"{{"type":"endpoint_rollup","endpoints":[{}],"bounds":{{"cap":50000,"topN":200,"tracked":{},"evictions":0,"unkeyed":0,"sinceMs":0,"horizonMs":null,"totals":{{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0}},"evicted":{{"rxBytes":0,"txBytes":0,"rxPackets":0,"txPackets":0}}}}}}"#,
        list.join(","),
        hosts.len()
    )
}

fn host(first_seen: u64, total: u64) -> String {
    endpoints(&[("203.0.113.5", first_seen, total, true)])
}

fn hierarchy(bytes: u64) -> String {
    format!(
        r#"{{"type":"protocol_hierarchy_update","hierarchy":{{"name":"eth","bytes":{bytes},"packets":1,"children":[{{"name":"ipv4","bytes":{bytes},"packets":1,"children":[]}}]}}}}"#
    )
}

fn capture_config(filter: &str) -> String {
    format!(r#"{{"type":"capture_config","config":{{"filter":"{filter}","snaplen":65535}}}}"#)
}

fn delivery(skipped: u64, dropped: u64) -> String {
    format!(
        r#"{{"type":"delivery_status","stateTicksSkipped":{skipped},"streamEventsDropped":{dropped},"sinceMs":0}}"#
    )
}

fn finding(id: &str, ts: u64) -> String {
    format!(
        r#"{{"type":"finding","finding":{{"id":"{id}","timestamp":"{ts}","severity":"warning","code":"retransmission","summary":"TCP retransmission"}}}}"#
    )
}

#[test]
fn three_minutes_give_exact_deltas() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 250)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[host(T0 + 1, 400)]);
    run.tick_at(T0 + 3 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    let deltas: Vec<u64> = rows.iter().map(|r| r.delta.rx_bytes).collect();
    assert_eq!(deltas, [100, 150, 150]);
    assert!(rows[0].series_start && !rows[1].series_start);
    assert_eq!(deltas.iter().sum::<u64>(), 400);
    assert_eq!(rows[2].totals.tx_bytes, 800);
    assert_eq!(rows[2].delta.tx_bytes, 300);
}

#[test]
fn evicted_and_reinserted_key_starts_new_series() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + MIN + 2, 900)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].first_seen_ms, T0 + MIN + 2);
    assert!(rows[1].series_start);
    assert_eq!(
        rows[1].delta.rx_bytes, 900,
        "nothing subtracted across series"
    );
}

#[test]
fn same_series_returning_after_gap_flags_spans_gap() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.tick_at(T0 + MIN + 5_000, 0, &[]);
    run.tick_at(T0 + 3 * MIN + 5_000, 0, &[host(T0 + 1, 700)]);
    run.tick_at(T0 + 4 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].minute_ms, T0 + 3 * MIN);
    assert_eq!(rows[1].spans_gap_ms, Some(2 * MIN));
    assert_eq!(rows[1].delta.rx_bytes, 600);
}

#[test]
fn lower_total_is_inconsistent_never_negative() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 500)]);
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 300)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[host(T0 + 1, 350)]);
    run.tick_at(T0 + 3 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert!(rows[1].inconsistent);
    assert_eq!(rows[1].delta, Totals::default());
    assert_eq!(
        rows[2].delta.rx_bytes, 50,
        "new baseline from the lower total"
    );
    assert!(!rows[2].inconsistent);
}

#[test]
fn agent_restart_starts_new_series_without_negative_delta() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 500), hierarchy(500)]);
    run.reconnect(2);
    // Same host and the same firstSeenMs by coincidence, a lower total.
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 40), hierarchy(40)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].agent_start_ms, rows[1].agent_start_ms), (1, 2));
    assert!(rows[1].series_start && !rows[1].inconsistent);
    assert_eq!(rows[1].delta.rx_bytes, 40);
    let snapshots: Vec<(u64, u64)> = run
        .out
        .hierarchy
        .iter()
        .filter(|h| h.path == "eth")
        .map(|h| (h.agent_start_ms, h.bytes))
        .collect();
    assert_eq!(snapshots, [(1, 500), (2, 40)]);
}

#[test]
fn interface_switch_by_tick_epoch_starts_new_series() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 1, &[host(T0 + 1, 500), hierarchy(500)]);
    run.tick_at(T0 + MIN + 5_000, 2, &[host(T0 + 1, 20), hierarchy(520)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 2, &[]);
    let rows = run.rows("203.0.113.5");
    assert_eq!((rows[0].interface_epoch, rows[1].interface_epoch), (1, 2));
    assert!(rows[1].series_start && !rows[1].inconsistent);
    assert_eq!(rows[1].delta.rx_bytes, 20);
    let eth: Vec<(u64, u64)> = run
        .out
        .hierarchy
        .iter()
        .filter(|h| h.path == "eth")
        .map(|h| (h.interface_epoch, h.bytes))
        .collect();
    assert_eq!(eth, [(1, 500), (2, 520)]);
    assert!(run.out.hierarchy.iter().any(|h| h.path == "eth/ipv4"));
}

#[test]
fn key_missing_from_some_ticks_is_partial() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.tick_at(T0 + 6_000, 0, &[]);
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 200)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert!(rows[0].partial);
    assert!(!rows[1].partial);
    let incomplete = endpoints(&[("203.0.113.9", T0, 5, false)]);
    run.tick_at(T0 + 3 * MIN + 1, 0, &[incomplete]);
    run.tick_at(T0 + 4 * MIN + 1, 0, &[]);
    assert!(run.rows("203.0.113.9")[0].partial);
}

#[test]
fn cache_miss_uses_lookup() {
    let mut run = Run::new(1);
    run.lookup.0.insert(
        SeriesKey {
            kind: "endpoint",
            key: "203.0.113.5".into(),
            first_seen_ms: T0 + 1,
            agent_start_ms: 1,
            interface_epoch: 0,
        },
        (
            T0,
            Totals {
                rx_bytes: 100,
                tx_bytes: 200,
                rx_packets: 10,
                tx_packets: 10,
            },
        ),
    );
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 130)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert!(!rows[0].series_start);
    assert_eq!(rows[0].delta.rx_bytes, 30);
}

#[test]
fn minute_closes_on_later_tick_and_after_90s() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.poll_after(CLOSE_AFTER - Duration::from_secs(1));
    assert!(run.out.rollups.is_empty());
    run.poll_after(Duration::from_secs(1));
    assert_eq!(run.rows("203.0.113.5").len(), 1);
    assert_eq!(run.out.health.len(), 1);
}

#[test]
fn filter_change_mid_range_opens_new_config_epoch() {
    let mut run = Run::new(1);
    run.stream(T0, &capture_config("tcp"));
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.stream(T0 + MIN + 1_000, &capture_config("udp"));
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 200)]);
    run.stream(T0 + MIN + 6_000, &capture_config("udp"));
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let epochs: Vec<(u64, Option<&str>)> = run
        .out
        .config_epochs
        .iter()
        .map(|e| (e.from_ms, e.filter.as_deref()))
        .collect();
    assert_eq!(epochs, [(T0, Some("tcp")), (T0 + MIN + 1_000, Some("udp"))]);
    let rows = run.rows("203.0.113.5");
    assert_eq!(rows[0].config_epoch, Some(T0));
    assert_eq!(rows[1].config_epoch, Some(T0 + MIN + 1_000));
}

#[test]
fn agent_drop_keeps_config_known() {
    // The agent re-sends capture_config the moment its queue lags, before
    // the raised drop count goes out in delivery_status: a drop it reports
    // never loses the configuration.
    let mut run = Run::new(1);
    run.stream(T0, &capture_config("tcp"));
    run.tick_at(T0 + 5_000, 0, &[]);
    run.stream(T0 + MIN + 1_000, &capture_config("tcp"));
    run.stream(T0 + MIN + 1_000, &delivery(0, 3));
    run.tick_at(T0 + MIN + 5_000, 0, &[]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let mut health = run.out.health.clone();
    health.sort_by_key(|h| h.minute_ms);
    let epochs: Vec<Option<u64>> = health.iter().map(|h| h.config_epoch).collect();
    assert_eq!(epochs, [Some(T0), Some(T0)]);
    assert!(health[1].lossy && health[1].stream_dropped == 3);
}

#[test]
fn config_change_inside_a_minute_makes_it_unknown() {
    let mut run = Run::new(1);
    run.stream(T0, &capture_config("tcp"));
    run.tick_at(T0 + 5_000, 0, &[]);
    run.stream(T0 + 20_000, &capture_config("udp"));
    run.tick_at(T0 + 30_000, 0, &[]);
    run.tick_at(T0 + MIN + 5_000, 0, &[]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let mut health = run.out.health.clone();
    health.sort_by_key(|h| h.minute_ms);
    let epochs: Vec<Option<u64>> = health.iter().map(|h| h.config_epoch).collect();
    assert_eq!(
        epochs,
        [None, Some(T0 + 20_000)],
        "the minute ran under two filters"
    );
}

#[test]
fn lookup_error_marks_row_inconsistent_not_series_start() {
    let mut run = Run::new(1);
    run.lookup.1 = true;
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.tick_at(T0 + MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert!(rows[0].inconsistent && !rows[0].series_start);
    assert_eq!(rows[0].delta, Totals::default());
}

#[test]
fn delivery_counters_reset_per_connection() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[]);
    run.stream(T0 + 6_000, &delivery(0, 10));
    run.reconnect(1);
    run.tick_at(T0 + MIN + 5_000, 0, &[]);
    run.stream(T0 + MIN + 6_000, &delivery(0, 2));
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let mut health = run.out.health.clone();
    health.sort_by_key(|h| h.minute_ms);
    let dropped: Vec<u64> = health.iter().map(|h| h.stream_dropped).collect();
    assert_eq!(dropped, [10, 2]);
}

#[test]
fn skipped_ticks_count_in_minute_health() {
    let mut run = Run::new(1);
    run.tick_numbered(1, T0 + 1_000, 0, &[]);
    run.tick_numbered(2, T0 + 2_000, 0, &[]);
    run.tick_numbered(5, T0 + 5_000, 0, &[]);
    run.tick_numbered(6, T0 + MIN + 1_000, 0, &[]);
    let health = &run.out.health[0];
    assert_eq!(health.ticks_seen, 3);
    assert_eq!(health.ticks_skipped, 2);
}

#[test]
fn finding_uses_capture_minute_unless_skewed() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    run.stream(T0 + 2 * MIN + 6_000, &finding("live", T0 + MIN + 30_000));
    let replayed = T0 - 3 * 24 * 60 * MIN;
    run.stream(T0 + 2 * MIN + 6_000, &finding("replay", replayed));
    assert_eq!(FINDING_SKEW_MS, 300_000);
    let live = run.out.findings.iter().find(|f| f.id == "live").unwrap();
    assert_eq!((live.minute_ms, live.time_source), (T0 + MIN, "capture"));
    let old = run.out.findings.iter().find(|f| f.id == "replay").unwrap();
    assert_eq!((old.minute_ms, old.time_source), (T0 + 2 * MIN, "tick"));
    assert_eq!(old.capture_ms, Some(replayed));
}

#[test]
fn gap_is_closed_by_next_tick() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[]);
    run.item(Item::Gap {
        reason: GapReason::Disconnected,
        from_ms: T0 + 5_000,
        to_ms: None,
    });
    run.poll_after(Duration::from_secs(1));
    assert_eq!(run.out.gaps.len(), 1);
    assert_eq!(run.out.gaps[0].to_ms, None);
    run.reconnect(1);
    run.tick_at(T0 + 4 * MIN, 0, &[]);
    let closed = run.out.gaps.last().unwrap();
    assert_eq!(
        (closed.from_ms, closed.to_ms, closed.reason),
        (T0 + 5_000, Some(T0 + 4 * MIN), "disconnected")
    );
}

#[test]
fn tick_from_new_agent_start_resets_without_connected() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 500)]);
    // The Connected for the restarted agent was lost; its ticks carry 2.
    run.start = 2;
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 40)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    assert_eq!((rows[0].agent_start_ms, rows[1].agent_start_ms), (1, 2));
    assert!(rows[1].series_start && !rows[1].inconsistent);
    assert_eq!(rows[1].delta.rx_bytes, 40);
}

#[test]
fn config_stays_known_after_ingest_behind() {
    // Ingest re-delivers a refused capture_config, so a dropped tick says
    // nothing about the configuration.
    let mut run = Run::new(1);
    run.stream(T0, &capture_config("tcp"));
    run.tick_at(T0 + 5_000, 0, &[]);
    run.item(Item::Gap {
        reason: GapReason::IngestBehind,
        from_ms: T0 + MIN + 1_000,
        to_ms: None,
    });
    run.tick_at(T0 + MIN + 5_000, 0, &[]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    run.tick_at(T0 + 3 * MIN + 5_000, 0, &[]);
    let mut health = run.out.health.clone();
    health.sort_by_key(|h| h.minute_ms);
    let epochs: Vec<Option<u64>> = health.iter().map(|h| h.config_epoch).collect();
    assert_eq!(epochs, [Some(T0), Some(T0), Some(T0)]);
}

#[test]
fn same_run_reconnect_within_a_minute_keeps_the_whole_minute() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[host(T0 + 1, 100)]);
    run.tick_at(T0 + MIN + 5_000, 0, &[host(T0 + 1, 250)]);
    run.reconnect(1);
    run.tick_at(T0 + MIN + 9_000, 0, &[host(T0 + 1, 300)]);
    run.tick_at(T0 + MIN + 10_000, 0, &[host(T0 + 1, 400)]);
    run.tick_at(T0 + 2 * MIN + 5_000, 0, &[]);
    let rows = run.rows("203.0.113.5");
    let minute1: Vec<u64> = rows
        .iter()
        .filter(|r| r.minute_ms == T0 + MIN)
        .map(|r| r.delta.rx_bytes)
        .collect();
    assert_eq!(
        minute1,
        [300],
        "one row for the minute, with all its traffic"
    );
    let health: Vec<u64> = run
        .out
        .health
        .iter()
        .filter(|h| h.minute_ms == T0 + MIN)
        .map(|h| h.ticks_seen)
        .collect();
    assert_eq!(health, [3]);
}

#[test]
fn finding_after_interface_changed_takes_the_new_epoch() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 0, &[]);
    run.stream(
        T0 + 6_000,
        r#"{"type":"interface_changed","interface":{"name":"en1","ipAddress":"192.0.2.1"},"interfaceEpoch":1}"#,
    );
    // Before the next tick: found on the new interface.
    run.stream(T0 + 6_500, &finding("after", T0 + 6_400));
    let after = run.out.findings.iter().find(|f| f.id == "after").unwrap();
    assert_eq!(after.interface_epoch, 1);
}

#[test]
fn a_new_agent_run_counts_interface_epochs_from_zero() {
    let mut run = Run::new(1);
    run.tick_at(T0 + 5_000, 3, &[]);
    run.reconnect(2);
    run.stream(
        T0 + 8_000,
        r#"{"type":"interface_changed","interface":{"name":"en1","ipAddress":"192.0.2.1"},"interfaceEpoch":1}"#,
    );
    run.stream(T0 + 8_500, &finding("new-run", T0 + 8_400));
    let f = run.out.findings.iter().find(|f| f.id == "new-run").unwrap();
    assert_eq!((f.agent_start_ms, f.interface_epoch), (2, 1));
}
