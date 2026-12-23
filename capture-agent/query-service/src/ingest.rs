//! The ingest thread: owns the store, aggregates items into minutes, writes
//! batches and prunes (baseline, "The ingest side is bounded too").
//!
//! The feed task hands items over a queue of `QUEUE` places and never waits:
//! an item that finds the queue full is dropped, and the stretch it covered
//! is recorded as an `ingest_behind` gap. Nothing buffers without limit.

use crate::aggregate::Aggregator;
use crate::feed::GapReason;
use crate::store::{Batch, GapRow, PruneReport, SeriesLookup, Store};
use crate::ticks::Item;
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

/// Where batches go: the store, or a test wrapper around it.
pub trait Sink: SeriesLookup {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()>;
    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport>;
}

impl Sink for Store {
    fn write(&mut self, batch: &Batch) -> rusqlite::Result<()> {
        Store::write(self, batch)
    }

    fn prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport> {
        Store::prune(self, now_ms, cap_bytes)
    }
}

pub struct Ingest {
    tx: Option<SyncSender<Item>>,
    /// The start of a stretch dropped because the queue was full.
    behind_since: Option<u64>,
    /// A Connected the queue refused. It is never dropped: it goes before
    /// anything else, since it resets per-connection state.
    connected: Option<Item>,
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
        if let Some(from_ms) = self.behind_since {
            let gap = Item::Gap {
                reason: GapReason::IngestBehind,
                from_ms,
                to_ms: None,
            };
            match tx.try_send(gap) {
                Ok(()) => self.behind_since = None,
                Err(TrySendError::Full(_)) => return false,
                Err(TrySendError::Disconnected(_)) => return false,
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
            self.connected = Some(item);
        } else if self.behind_since.is_none() {
            self.behind_since = item_time(&item);
        }
        false
    }

    /// Closes the queue and waits for the thread to write what it holds.
    pub fn finish(mut self) {
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What stays of a batch that could not be written: one gap over its
/// minutes, plus its own gaps.
fn write_failed(pending: &Batch) -> Batch {
    let minutes = pending.health.iter().map(|h| h.minute_ms);
    let (from_ms, to_ms) = (minutes.clone().min(), minutes.max());
    let mut kept = Batch {
        gaps: pending.gaps.clone(),
        ..Batch::default()
    };
    if let (Some(from_ms), Some(to_ms)) = (from_ms, to_ms) {
        kept.gaps.push(GapRow {
            from_ms,
            to_ms: Some(to_ms + 60_000),
            reason: GapReason::WriteFailed.as_str(),
            agent_start_ms: pending.health.first().map(|h| h.agent_start_ms),
        });
    }
    kept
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
            let mut last_prune: Option<Instant> = None;
            loop {
                let open = match rx.recv_timeout(FLUSH_EVERY) {
                    Ok(item) => {
                        let batch = aggregator.apply(item, Instant::now(), &mut sink);
                        pending.append(batch);
                        true
                    }
                    Err(RecvTimeoutError::Timeout) => true,
                    Err(RecvTimeoutError::Disconnected) => false,
                };
                pending.append(aggregator.poll(Instant::now(), &mut sink));
                let minute_closed = !pending.health.is_empty();
                if !pending.is_empty()
                    && (minute_closed || !open || last_write.elapsed() >= FLUSH_EVERY)
                {
                    match sink.write(&pending) {
                        Ok(()) => pending = Batch::default(),
                        Err(e) => {
                            // rusqlite's message names the failure, not row data.
                            eprintln!("netmon-query: summaries.db write failed: {e}");
                            if pending.health.len() > RETRY_MINUTES {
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
        thread: Some(thread),
    }
}
