//! The ingest thread: owns the store, aggregates items into minutes, writes
//! batches and prunes (baseline, "The ingest side is bounded too").
//!
//! The feed task hands items over a queue of `QUEUE` places and never waits:
//! an item that finds the queue full is dropped, and the stretch it covered
//! is recorded as an `ingest_behind` gap. Nothing buffers without limit.

use crate::aggregate::Aggregator;
use crate::feed::GapReason;
use crate::store::{Batch, PruneReport, SeriesLookup, Store};
use crate::ticks::Item;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub use crate::store::RETAIN_MS;

pub const QUEUE: usize = 2;
/// Findings and gaps reach the store at least this often.
pub const FLUSH_EVERY: Duration = Duration::from_secs(1);
pub const PRUNE_EVERY: Duration = Duration::from_secs(60 * 60);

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
        let time = item_time(&item);
        match tx.try_send(item) {
            Ok(()) => true,
            Err(_) => {
                // Consecutive drops are one gap, from the first.
                if self.behind_since.is_none() {
                    self.behind_since = time;
                }
                false
            }
        }
    }

    /// Closes the queue and waits for the thread to write what it holds.
    pub fn finish(mut self) {
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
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
                    if let Err(e) = sink.write(&pending) {
                        // rusqlite's message names the failure, not row data.
                        eprintln!("netmon-query: summaries.db write failed: {e}");
                    }
                    pending = Batch::default();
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
        thread: Some(thread),
    }
}
