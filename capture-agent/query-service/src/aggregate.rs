//! Minute aggregation (baseline, "What is indexed" and "Rollup deltas";
//! spec, "Minute assignment" and "Stream events and loss").
//!
//! A minute is `floor(agentTimeMs / 60_000)`. It closes when anything for a
//! later minute arrives, or 90 s after its last tick, and its rows go out in
//! the next batch. Findings, configuration epochs and gaps go out at once.

use crate::store::{
    Batch, BoundsRow, ConfigEpochRow, FindingRow, GapRow, HealthRow, HierarchyRow, RollupRow,
    SeriesKey, SeriesLookup, ServiceTimeRow, Totals,
};
use crate::ticks::{Item, Tick};
use crate::wire::{AgentStatus, Bounds, CaptureStats, FeedEvent, ProtocolNode, ServiceTime};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const MINUTE_MS: u64 = 60_000;
pub const CLOSE_AFTER: Duration = Duration::from_secs(90);
/// Series remembered in memory, per kind. Older ones are looked up in the
/// store, so evicting from here never changes a delta.
pub const SERIES_CACHE: usize = 50_000;
/// A finding further than this from the latest tick's time (replay, or a
/// clock jump) goes in the tick's minute instead of its own.
pub const FINDING_SKEW_MS: u64 = 300_000;

const ENDPOINT: &str = "endpoint";
const CONVERSATION: &str = "conversation";

fn minute_of(ms: u64) -> u64 {
    ms / MINUTE_MS * MINUTE_MS
}

fn provenance(value: &Option<Value>) -> Option<String> {
    value.as_ref().map(Value::to_string)
}

#[derive(Debug, Clone, PartialEq)]
enum ConfigState {
    Unknown,
    Known {
        from_ms: u64,
        filter: Option<String>,
        snaplen: u64,
    },
}

impl ConfigState {
    fn epoch(&self) -> Option<u64> {
        match self {
            ConfigState::Unknown => None,
            ConfigState::Known { from_ms, .. } => Some(*from_ms),
        }
    }
}

/// One series' last appearance within the open minute.
struct KeyMinute {
    totals: Totals,
    flow_count: u64,
    history_complete: bool,
    ticks_present: u64,
    provenance: Option<String>,
}

struct OpenMinute {
    minute_ms: u64,
    agent_start_ms: u64,
    interface_epoch: u64,
    last_activity: Instant,
    ticks_seen: u64,
    ticks_skipped: u64,
    stream_dropped: u64,
    config_unknown_during: bool,
    series: HashMap<SeriesKey, KeyMinute>,
    bounds: HashMap<&'static str, Bounds>,
    hierarchy: Option<ProtocolNode>,
    service: Option<Vec<ServiceTime>>,
    status: Option<AgentStatus>,
    stats: Option<CaptureStats>,
}

struct PendingGap {
    row: GapRow,
    written_open: bool,
}

pub struct Aggregator {
    agent_start_ms: u64,
    interface_epoch: u64,
    config: ConfigState,
    /// The last `delivery_status` counters on this connection.
    delivery: (u64, u64),
    last_tick: Option<u64>,
    open: Option<OpenMinute>,
    cache: HashMap<&'static str, HashMap<SeriesKey, (u64, Totals)>>,
    gaps: Vec<PendingGap>,
}

impl Default for Aggregator {
    fn default() -> Aggregator {
        Aggregator::new()
    }
}

impl Aggregator {
    pub fn new() -> Aggregator {
        Aggregator {
            agent_start_ms: 0,
            interface_epoch: 0,
            config: ConfigState::Unknown,
            delivery: (0, 0),
            last_tick: None,
            open: None,
            cache: HashMap::new(),
            gaps: Vec::new(),
        }
    }

    pub fn apply(&mut self, item: Item, now: Instant, lookup: &mut dyn SeriesLookup) -> Batch {
        let mut batch = Batch::default();
        match item {
            Item::Connected { agent_start_ms } => {
                self.reset(agent_start_ms, lookup, &mut batch);
            }
            Item::Gap {
                reason,
                from_ms,
                to_ms,
            } => {
                let row = GapRow {
                    from_ms,
                    to_ms,
                    reason: reason.as_str(),
                    agent_start_ms: Some(self.agent_start_ms),
                };
                if to_ms.is_some() {
                    batch.gaps.push(row);
                } else {
                    self.gaps.push(PendingGap {
                        row,
                        written_open: false,
                    });
                }
            }
            Item::Stream {
                agent_start_ms,
                at_ms,
                event,
            } => {
                if agent_start_ms != self.agent_start_ms {
                    self.reset(agent_start_ms, lookup, &mut batch);
                }
                self.stream(at_ms, event, now, lookup, &mut batch)
            }
            Item::Tick(tick) => {
                // Every item names its agent start, so a lost Connected
                // still starts new series.
                if tick.agent_start_ms != self.agent_start_ms {
                    self.reset(tick.agent_start_ms, lookup, &mut batch);
                }
                self.tick(tick, now, lookup, &mut batch)
            }
        }
        batch
    }

    /// A new connection, or a new agent start seen on an item: closes the
    /// open minute and forgets the per-connection state.
    fn reset(&mut self, agent_start_ms: u64, lookup: &mut dyn SeriesLookup, batch: &mut Batch) {
        // The same agent run keeps its minute open: closing it here and
        // reopening it at the next tick would write the minute twice, and
        // the second row would replace the first (losing its traffic).
        if agent_start_ms != self.agent_start_ms {
            self.close(lookup, batch);
            self.cache.clear();
            // A new agent run: its capture_config comes first on connect.
            self.config = ConfigState::Unknown;
            // A restarted agent counts interface switches from 0 again.
            self.interface_epoch = 0;
        }
        self.agent_start_ms = agent_start_ms;
        self.delivery = (0, 0);
        self.last_tick = None;
        // The same run keeps its configuration: the agent re-sends it on
        // connect, and a change shows as a new epoch.
    }

    /// Closes the open minute 90 s after its last activity, and writes any
    /// gap still open (to be closed later by the same key).
    pub fn poll(&mut self, now: Instant, lookup: &mut dyn SeriesLookup) -> Batch {
        let mut batch = Batch::default();
        if self
            .open
            .as_ref()
            .is_some_and(|open| now.duration_since(open.last_activity) >= CLOSE_AFTER)
        {
            self.close(lookup, &mut batch);
        }
        for gap in self.gaps.iter_mut().filter(|g| !g.written_open) {
            gap.written_open = true;
            batch.gaps.push(gap.row.clone());
        }
        batch
    }

    /// The open minute for `minute_ms`, closing an earlier one first.
    fn minute(
        &mut self,
        minute_ms: u64,
        now: Instant,
        lookup: &mut dyn SeriesLookup,
        batch: &mut Batch,
    ) -> &mut OpenMinute {
        if self
            .open
            .as_ref()
            .is_some_and(|o| o.minute_ms != minute_ms || o.agent_start_ms != self.agent_start_ms)
        {
            self.close(lookup, batch);
        }
        let unknown = self.config == ConfigState::Unknown;
        let open = self.open.get_or_insert_with(|| OpenMinute {
            minute_ms,
            agent_start_ms: self.agent_start_ms,
            interface_epoch: self.interface_epoch,
            last_activity: now,
            ticks_seen: 0,
            ticks_skipped: 0,
            stream_dropped: 0,
            config_unknown_during: unknown,
            series: HashMap::new(),
            bounds: HashMap::new(),
            hierarchy: None,
            service: None,
            status: None,
            stats: None,
        });
        open.last_activity = now;
        open
    }

    fn stream(
        &mut self,
        at_ms: u64,
        event: FeedEvent,
        now: Instant,
        lookup: &mut dyn SeriesLookup,
        batch: &mut Batch,
    ) {
        match event {
            FeedEvent::Finding { finding } => {
                let capture_ms = finding.capture_ms();
                let (minute_ms, time_source) = match capture_ms {
                    Some(ms) if ms.abs_diff(at_ms) <= FINDING_SKEW_MS => (minute_of(ms), "capture"),
                    _ => (minute_of(at_ms), "tick"),
                };
                batch.findings.push(FindingRow {
                    id: finding.id,
                    capture_ms,
                    minute_ms,
                    time_source,
                    severity: finding.severity,
                    code: finding.code,
                    frame_id: finding.frame_id,
                    flow_id: finding.flow_id,
                    agent_start_ms: self.agent_start_ms,
                    interface_epoch: self.interface_epoch,
                    provenance: provenance(&finding.field_provenance),
                });
            }
            FeedEvent::DeliveryStatus {
                state_ticks_skipped,
                stream_events_dropped,
                ..
            } => {
                // Counters are per connection; a smaller value can't follow a
                // larger one on the same connection, so saturate.
                let dropped = stream_events_dropped.saturating_sub(self.delivery.1);
                self.delivery = (state_ticks_skipped, stream_events_dropped);
                if dropped > 0 {
                    // The minute is lossy for findings. The configuration
                    // stays known: the agent re-sends capture_config the
                    // moment its queue lags, before this count goes out.
                    let open = self.minute(minute_of(at_ms), now, lookup, batch);
                    open.stream_dropped += dropped;
                }
            }
            FeedEvent::CaptureConfig { config } => {
                let unchanged = matches!(
                    &self.config,
                    ConfigState::Known { filter, snaplen, .. }
                        if *filter == config.filter && *snaplen == config.snaplen
                );
                if !unchanged {
                    let was_known = self.config != ConfigState::Unknown;
                    // Close an earlier minute under the old configuration;
                    // the next minute opens under the new one.
                    if self
                        .open
                        .as_ref()
                        .is_some_and(|o| o.minute_ms != minute_of(at_ms))
                    {
                        self.close(lookup, batch);
                    }
                    // A minute still open ran under both: unknown.
                    if was_known {
                        if let Some(open) = &mut self.open {
                            open.config_unknown_during = true;
                        }
                    }
                    batch.config_epochs.push(ConfigEpochRow {
                        agent_start_ms: self.agent_start_ms,
                        from_ms: at_ms,
                        filter: config.filter.clone(),
                        snaplen: config.snaplen,
                    });
                    self.config = ConfigState::Known {
                        from_ms: at_ms,
                        filter: config.filter,
                        snaplen: config.snaplen,
                    };
                }
            }
            // Findings after a switch come from the new interface, before
            // the next tick says so. (The ticks layer drops older ticks, so
            // a tick never moves the epoch back.) The interface's name comes
            // from the next tick's agent_status.
            FeedEvent::InterfaceChanged {
                interface_epoch, ..
            } => {
                self.interface_epoch = self.interface_epoch.max(interface_epoch);
            }
            _ => {}
        }
    }

    fn tick(&mut self, tick: Tick, now: Instant, lookup: &mut dyn SeriesLookup, batch: &mut Batch) {
        for mut gap in self.gaps.drain(..) {
            gap.row.to_ms = Some(tick.agent_time_ms);
            batch.gaps.push(gap.row);
        }
        let skipped = self
            .last_tick
            .map_or(0, |last| tick.tick.saturating_sub(last + 1));
        self.last_tick = Some(tick.tick);
        // A higher epoch on a tick is a switch, seen or not.
        self.interface_epoch = tick.interface_epoch;
        let (agent_start_ms, interface_epoch) = (self.agent_start_ms, self.interface_epoch);
        let open = self.minute(minute_of(tick.agent_time_ms), now, lookup, batch);
        open.interface_epoch = interface_epoch;
        open.ticks_seen += 1;
        open.ticks_skipped += skipped;
        for event in tick.state {
            match event {
                FeedEvent::EndpointRollup { endpoints, bounds } => {
                    for e in endpoints {
                        let key = SeriesKey {
                            kind: ENDPOINT,
                            key: e.host,
                            first_seen_ms: e.first_seen_ms,
                            agent_start_ms,
                            interface_epoch,
                        };
                        let totals = Totals {
                            rx_bytes: e.rx_bytes_total,
                            tx_bytes: e.tx_bytes_total,
                            rx_packets: e.rx_packets_total,
                            tx_packets: e.tx_packets_total,
                        };
                        record(
                            open,
                            key,
                            totals,
                            e.flow_count,
                            e.history_complete,
                            &e.field_provenance,
                        );
                    }
                    open.bounds.insert(ENDPOINT, bounds);
                }
                FeedEvent::ConversationRollup {
                    conversations,
                    bounds,
                } => {
                    for c in conversations {
                        let key = SeriesKey {
                            kind: CONVERSATION,
                            key: format!("{}|{}", c.local_addr, c.remote_addr),
                            first_seen_ms: c.first_seen_ms,
                            agent_start_ms,
                            interface_epoch,
                        };
                        let totals = Totals {
                            rx_bytes: c.rx_bytes_total,
                            tx_bytes: c.tx_bytes_total,
                            rx_packets: c.rx_packets_total,
                            tx_packets: c.tx_packets_total,
                        };
                        record(
                            open,
                            key,
                            totals,
                            c.flow_count,
                            c.history_complete,
                            &c.field_provenance,
                        );
                    }
                    open.bounds.insert(CONVERSATION, bounds);
                }
                FeedEvent::ProtocolHierarchyUpdate { hierarchy } => {
                    open.hierarchy = Some(hierarchy)
                }
                FeedEvent::ServiceTimeUpdate { summaries } => open.service = Some(summaries),
                FeedEvent::AgentStatus { status } => open.status = Some(status),
                FeedEvent::CaptureStats { stats } => open.stats = Some(stats),
                _ => {}
            }
        }
    }

    fn close(&mut self, lookup: &mut dyn SeriesLookup, batch: &mut Batch) {
        let Some(open) = self.open.take() else {
            return;
        };
        let config_epoch = if open.config_unknown_during {
            None
        } else {
            self.config.epoch()
        };
        let (minute_ms, agent_start_ms, interface_epoch) =
            (open.minute_ms, open.agent_start_ms, open.interface_epoch);

        let mut series: Vec<(SeriesKey, KeyMinute)> = open.series.into_iter().collect();
        series.sort_by(|a, b| (a.0.kind, &a.0.key).cmp(&(b.0.kind, &b.0.key)));
        for (key, km) in series {
            let cache = self.cache.entry(key.kind).or_default();
            let previous = match cache.get(&key) {
                Some(hit) => Ok(Some(*hit)),
                None => lookup.last(&key),
            };
            let mut row = RollupRow {
                kind: key.kind,
                key: key.key.clone(),
                first_seen_ms: key.first_seen_ms,
                minute_ms,
                agent_start_ms: key.agent_start_ms,
                interface_epoch: key.interface_epoch,
                config_epoch,
                totals: km.totals,
                flow_count: km.flow_count,
                partial: !km.history_complete || km.ticks_present < open.ticks_seen,
                provenance: km.provenance,
                ..RollupRow::default()
            };
            match previous {
                // The earlier row couldn't be read: no delta can be trusted,
                // and these totals are the new baseline.
                Err(_) => row.inconsistent = true,
                Ok(None) => {
                    row.delta = km.totals;
                    row.series_start = true;
                }
                Ok(Some((previous_minute, previous_totals))) => {
                    match km.totals.checked_sub(&previous_totals) {
                        Some(delta) => row.delta = delta,
                        // Never a negative delta: mark it and take these
                        // totals as the new baseline.
                        None => row.inconsistent = true,
                    }
                    if minute_ms > previous_minute + MINUTE_MS {
                        row.spans_gap_ms = Some(minute_ms - previous_minute - MINUTE_MS);
                    }
                }
            }
            cache.insert(key, (minute_ms, km.totals));
            if cache.len() > SERIES_CACHE {
                evict_oldest(cache);
            }
            batch.rollups.push(row);
        }

        let mut kinds: Vec<(&'static str, Bounds)> = open.bounds.into_iter().collect();
        kinds.sort_by_key(|(kind, _)| *kind);
        for (kind, b) in kinds {
            batch.bounds.push(BoundsRow {
                kind,
                minute_ms,
                agent_start_ms,
                interface_epoch,
                cap: b.cap,
                top_n: b.top_n,
                tracked: b.tracked,
                evictions: b.evictions,
                unkeyed: b.unkeyed,
                totals: traffic(&b.totals),
                evicted: traffic(&b.evicted),
                partial: b.tracked > b.top_n,
                provenance: provenance(&b.field_provenance),
            });
        }
        if let Some(root) = &open.hierarchy {
            flatten(root, "", &mut |path, node| {
                batch.hierarchy.push(HierarchyRow {
                    minute_ms,
                    agent_start_ms,
                    interface_epoch,
                    path,
                    bytes: node.bytes,
                    packets: node.packets,
                    provenance: provenance(&node.field_provenance),
                });
            });
        }
        for s in open.service.into_iter().flatten() {
            batch.service_times.push(ServiceTimeRow {
                minute_ms,
                agent_start_ms,
                interface_epoch,
                protocol: s.protocol,
                answered: s.answered,
                unanswered: s.unanswered,
                untracked: s.untracked,
                min_us: s.min_us,
                max_us: s.max_us,
                sample_count: s.sample_count,
                median_us: s.median_us,
                p95_us: s.p95_us,
                provenance: provenance(&s.field_provenance),
            });
        }
        let stats = open.stats.as_ref();
        let status = open.status.as_ref();
        batch.health.push(HealthRow {
            minute_ms,
            agent_start_ms,
            interface_epoch,
            config_epoch,
            ticks_seen: open.ticks_seen,
            ticks_skipped: open.ticks_skipped,
            stream_dropped: open.stream_dropped,
            lossy: open.stream_dropped > 0,
            capturing: status.map(|s| s.capturing),
            mode: status.map(|s| s.mode.clone()),
            interface: status.map(|s| s.interface.clone()),
            received: stats.map(|s| s.received),
            dropped: stats.map(|s| s.dropped),
            if_dropped: stats.map(|s| s.if_dropped),
            relay_lagged_events: stats.map(|s| s.relay_lagged_events),
            unparseable_frames: stats.map(|s| s.unparseable_frames),
            capacity_evictions: stats.map(|s| s.capacity_evictions),
            idle_evictions: stats.map(|s| s.idle_evictions),
            observed_name_evictions: stats.map(|s| s.observed_name_evictions),
            direction_attribution_unavailable: status.map(|s| s.direction_attribution_unavailable),
            partial: open.ticks_skipped > 0 || open.stream_dropped > 0,
            provenance: stats.and_then(|s| provenance(&s.field_provenance)),
        });
    }
}

fn record(
    open: &mut OpenMinute,
    key: SeriesKey,
    totals: Totals,
    flow_count: u64,
    history_complete: bool,
    field_provenance: &Option<Value>,
) {
    let entry = open.series.entry(key).or_insert(KeyMinute {
        totals,
        flow_count,
        history_complete,
        ticks_present: 0,
        provenance: None,
    });
    entry.totals = totals;
    entry.flow_count = flow_count;
    entry.history_complete = history_complete;
    entry.ticks_present += 1;
    entry.provenance = provenance(field_provenance);
}

fn traffic(t: &crate::wire::Traffic) -> Totals {
    Totals {
        rx_bytes: t.rx_bytes,
        tx_bytes: t.tx_bytes,
        rx_packets: t.rx_packets,
        tx_packets: t.tx_packets,
    }
}

fn flatten(node: &ProtocolNode, parent: &str, emit: &mut dyn FnMut(String, &ProtocolNode)) {
    let path = if parent.is_empty() {
        node.name.clone()
    } else {
        format!("{parent}/{}", node.name)
    };
    emit(path.clone(), node);
    for child in &node.children {
        flatten(child, &path, emit);
    }
}

/// Drops the tenth of the cache with the oldest minutes.
fn evict_oldest(cache: &mut HashMap<SeriesKey, (u64, Totals)>) {
    let mut minutes: Vec<u64> = cache.values().map(|(minute, _)| *minute).collect();
    let cut = minutes.len() / 10;
    let (_, threshold, _) = minutes.select_nth_unstable(cut);
    let threshold = *threshold;
    cache.retain(|_, (minute, _)| *minute > threshold);
}
