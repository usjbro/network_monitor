//! The ingest thread: owns the store, aggregates items into minutes, writes
//! batches and prunes (baseline, "The ingest side is bounded too").
//!
//! The feed task hands items over a queue of `QUEUE` places and never waits:
//! an item that finds the queue full is dropped, and the stretch it covered
//! is recorded as an `ingest_behind` gap. Nothing buffers without limit.

use crate::aggregate::Aggregator;
use crate::feed::GapReason;
use crate::store::{Batch, GapRow, PruneReport, SeriesKey, SeriesLookup, Store};
use crate::ticks::Item;
use crate::wire::FeedEvent;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub use crate::store::RETAIN_MS;

pub const QUEUE: usize = 2;
/// Findings and gaps reach the store at least this often.
pub const FLUSH_EVERY: Duration = Duration::from_secs(1);
pub const PRUNE_EVERY: Duration = Duration::from_secs(60 * 60);
/// Closed minutes kept for retry while summaries.db refuses writes; past
/// this they are dropped and a `write_failed` gap stands for them.
pub const RETRY_MINUTES: usize = 5;
/// Rows of any kind kept for retry; past this the batch collapses too.
pub const RETRY_ROWS: usize = 500_000;

/// Where batches go: the store, or a test wrapper around it.
pub trait Sink: SeriesLookup {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()>;
    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport>;
    /// Bytes the history uses now, compared with the cap after each write.
    fn used_bytes(&mut self) -> rusqlite::Result<u64>;
}

impl Sink for Store {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()> {
        Store::write(self, batch)
    }

    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport> {
        Store::prune(self, now_ms, cap_bytes)
    }

    fn used_bytes(&mut self) -> rusqlite::Result<u64> {
        Store::used_bytes(self)
    }
}

pub struct Ingest {
    tx: Option<SyncSender<Item>>,
    /// The start of a stretch dropped because the queue was full.
    behind_since: Option<u64>,
    /// A Connected the queue refused. It is never dropped: it goes before
    /// anything else, since it resets per-connection state.
    connected: Option<Item>,
    /// A capture_config the queue refused: delivered later like Connected,
    /// so a dropped item never leaves the configuration unknown.
    config: Option<Item>,
    thread: Option<JoinHandle<()>>,
}

fn item_time(item: &Item) -> Option<u64> {
    match item {
        Item::Tick(tick) => Some(tick.agent_time_ms),
        Item::Stream { at_ms, .. } => Some(*at_ms),
        Item::Gap { from_ms, .. } => Some(*from_ms),
        Item::Connected { .. } => None,
    }
}

impl Ingest {
    /// Hands `item` to the ingest thread without waiting. False when the
    /// queue was full: the item is dropped and a gap recorded.
    pub fn offer(&mut self, item: Item) -> bool {
        let Some(tx) = &self.tx else {
            return false;
        };
        if let Some(connected) = self.connected.take() {
            match tx.try_send(connected) {
                Ok(()) => {}
                Err(TrySendError::Full(c) | TrySendError::Disconnected(c)) => {
                    self.connected = Some(c);
                    return self.refuse(item);
                }
            }
        }
        if let Some(config) = self.config.take() {
            match tx.try_send(config) {
                Ok(()) => {}
                Err(TrySendError::Full(c) | TrySendError::Disconnected(c)) => {
                    self.config = Some(c);
                    return self.refuse(item);
                }
            }
        }
        if let Some(from_ms) = self.behind_since {
            let gap = Item::Gap {
                reason: GapReason::IngestBehind,
                from_ms,
                to_ms: None,
            };
            match tx.try_send(gap) {
                Ok(()) => self.behind_since = None,
                // The item is refused too: a Connected or capture_config is
                // kept, anything else falls inside the open gap.
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                    return self.refuse(item)
                }
            }
        }
        match tx.try_send(item) {
            Ok(()) => true,
            Err(TrySendError::Full(item) | TrySendError::Disconnected(item)) => self.refuse(item),
        }
    }

    /// Keeps a refused Connected (a newer one replaces it); anything else
    /// is dropped and opens, or extends, one `ingest_behind` gap.
    fn refuse(&mut self, item: Item) -> bool {
        if matches!(item, Item::Connected { .. }) {
            // The agent re-sends capture_config on every connect.
            self.config = None;
            self.connected = Some(item);
        } else if matches!(
            item,
            Item::Stream {
                event: FeedEvent::CaptureConfig { .. },
                ..
            }
        ) {
            self.config = Some(item);
        } else if self.behind_since.is_none() {
            self.behind_since = item_time(&item);
        }
        false
    }

    /// False once the ingest thread has ended (a panic): nothing offered
    /// after that is stored, so the process should stop rather than run on.
    pub fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Closes the queue and waits for the thread to write what it holds.
    pub fn finish(mut self) {
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn rows(b: &Batch) -> usize {
    b.rollups.len()
        + b.bounds.len()
        + b.hierarchy.len()
        + b.service_times.len()
        + b.findings.len()
        + b.health.len()
        + b.config_epochs.len()
        + b.gaps.len()
}

/// What stays of a batch that could not be written: its gaps and
/// configuration epochs (few and small; later rows refer to the epochs),
/// plus one gap over every minute it held, findings' minutes included.
fn write_failed(pending: &Batch) -> Batch {
    let minutes = pending
        .health
        .iter()
        .map(|h| h.minute_ms)
        .chain(pending.findings.iter().map(|f| f.minute_ms))
        .chain(pending.rollups.iter().map(|r| r.minute_ms));
    let (from_ms, to_ms) = (minutes.clone().min(), minutes.max());
    let mut kept = Batch {
        gaps: pending.gaps.clone(),
        config_epochs: pending.config_epochs.clone(),
        ..Batch::default()
    };
    if let (Some(from_ms), Some(to_ms)) = (from_ms, to_ms) {
        kept.gaps.push(GapRow {
            from_ms,
            to_ms: Some(to_ms + 60_000),
            reason: GapReason::WriteFailed.as_str(),
            agent_start_ms: pending
                .health
                .first()
                .map(|h| h.agent_start_ms)
                .or_else(|| pending.findings.first().map(|f| f.agent_start_ms)),
        });
    }
    kept
}

/// The series' latest row, from rows still waiting to be written (after a
/// failed write) before the store: the store alone would give an older
/// baseline and count that traffic twice.
pub fn lookup_with_pending(
    pending: &Batch,
    sink: &mut dyn SeriesLookup,
    key: &SeriesKey,
) -> rusqlite::Result<Option<(u64, crate::store::Totals)>> {
    let waiting = pending
        .rollups
        .iter()
        .filter(|r| {
            r.kind == key.kind
                && r.key == key.key
                && r.first_seen_ms == key.first_seen_ms
                && r.agent_start_ms == key.agent_start_ms
                && r.interface_epoch == key.interface_epoch
        })
        .max_by_key(|r| r.minute_ms)
        .map(|r| (r.minute_ms, r.totals));
    match waiting {
        Some(found) => Ok(Some(found)),
        None => sink.last(key),
    }
}

/// The store as the aggregator's lookup, with the rows still pending.
struct Overlay<'a, S> {
    pending: &'a Batch,
    sink: &'a mut S,
}

impl<S: SeriesLookup> SeriesLookup for Overlay<'_, S> {
    fn last(&mut self, key: &SeriesKey) -> rusqlite::Result<Option<(u64, crate::store::Totals)>> {
        lookup_with_pending(self.pending, self.sink, key)
    }
}

/// Starts the ingest thread.
pub fn spawn<S: Sink + Send + 'static>(sink: S, cap_bytes: u64, now_ms: fn() -> u64) -> Ingest {
    let (tx, rx) = sync_channel::<Item>(QUEUE);
    let thread = std::thread::Builder::new()
        .name("netmon-query-ingest".into())
        .spawn(move || {
            let mut sink = sink;
            let mut aggregator = Aggregator::new();
            let mut pending = Batch::default();
            let mut last_write = Instant::now();
            let mut last_failed = false;
            let mut last_prune: Option<Instant> = None;
            loop {
                let open = match rx.recv_timeout(FLUSH_EVERY) {
                    Ok(item) => {
                        let mut lookup = Overlay {
                            pending: &pending,
                            sink: &mut sink,
                        };
                        let batch = aggregator.apply(item, Instant::now(), &mut lookup);
                        pending.append(batch);
                        true
                    }
                    Err(RecvTimeoutError::Timeout) => true,
                    Err(RecvTimeoutError::Disconnected) => false,
                };
                let mut lookup = Overlay {
                    pending: &pending,
                    sink: &mut sink,
                };
                let polled = aggregator.poll(Instant::now(), &mut lookup);
                pending.append(polled);
                let minute_closed = !pending.health.is_empty();
                let due = last_write.elapsed() >= FLUSH_EVERY;
                // After a failure, wait FLUSH_EVERY before trying again; on
                // shutdown, always make a last attempt.
                if !pending.is_empty() && (!open || due || (!last_failed && minute_closed)) {
                    match sink.write(&pending) {
                        Ok(()) => {
                            pending = Batch::default();
                            last_failed = false;
                            // The cap holds between hourly runs: check it as
                            // each closed minute lands.
                            if minute_closed && sink.used_bytes().is_ok_and(|b| b > cap_bytes) {
                                last_prune = None;
                            }
                        }
                        Err(e) => {
                            // rusqlite's message names the failure, not row data.
                            eprintln!("netmon-query: summaries.db write failed: {e}");
                            last_failed = true;
                            if pending.health.len() > RETRY_MINUTES || rows(&pending) > RETRY_ROWS {
                                pending = write_failed(&pending);
                            }
                        }
                    }
                    last_write = Instant::now();
                }
                if last_prune.is_none_or(|at| at.elapsed() >= PRUNE_EVERY) {
                    if let Err(e) = sink.prune(now_ms(), cap_bytes) {
                        eprintln!("netmon-query: summaries.db prune failed: {e}");
                    }
                    last_prune = Some(Instant::now());
                }
                if !open {
                    return;
                }
            }
        })
        .expect("spawn the ingest thread");
    Ingest {
        tx: Some(tx),
        behind_since: None,
        connected: None,
        config: None,
        thread: Some(thread),
    }
}
