//! Tick assembly, with the browser's rules (`lib/datalayer/feed.ts`): a
//! tick is applied only when complete, a tick from an interface epoch older
//! than the last `interface_changed` is ignored, and reconnecting resets
//! what is known about epochs. Stream events take effect as they arrive,
//! even between a tick's state lines (KAN-314).

use crate::feed::{Connection, GapReason};
use crate::wire::FeedEvent;

/// A tick's lines over this many bytes in total are dropped as a gap.
pub const MAX_TICK_BYTES: usize = 8 * 1024 * 1024;
/// Stream events held before a connection's first tick.
pub const MAX_EARLY_STREAM: usize = 1_024;

/// One complete tick: its framing and its state events.
#[derive(Debug, Clone, PartialEq)]
pub struct Tick {
    pub agent_start_ms: u64,
    pub tick: u64,
    pub interface_epoch: u64,
    pub agent_time_ms: u64,
    pub state: Vec<FeedEvent>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Tick(Tick),
    /// `finding`, `delivery_status`, `interface_changed`, `capture_config`.
    /// `at_ms` is the latest `agentTimeMs` seen on this connection.
    Stream {
        agent_start_ms: u64,
        at_ms: u64,
        event: FeedEvent,
    },
    Connected {
        agent_start_ms: u64,
    },
    /// Missing history from `from_ms`; the aggregator closes it at the next
    /// tick's time.
    Gap {
        reason: GapReason,
        from_ms: u64,
        to_ms: Option<u64>,
    },
}

struct Open {
    tick: u64,
    interface_epoch: u64,
    agent_time_ms: u64,
    state: Vec<FeedEvent>,
    bytes: usize,
    too_large: bool,
}

#[derive(Default)]
pub struct Assembler {
    agent_start_ms: u64,
    /// None until the process sees its first tick: a gap needs a start.
    last_agent_time_ms: Option<u64>,
    /// Stream events before this connection's first tick, which have no
    /// time yet; they take the first `tick_begin`'s.
    early: Option<Vec<(FeedEvent, usize)>>,
    early_bytes: usize,
    max_changed_epoch: Option<u64>,
    open: Option<Open>,
}

impl Assembler {
    pub fn new() -> Assembler {
        Assembler::default()
    }

    pub fn push(&mut self, connection: Connection) -> Vec<Item> {
        match connection {
            Connection::Connected { agent_start_ms } => {
                self.agent_start_ms = agent_start_ms;
                self.max_changed_epoch = None;
                self.open = None;
                self.early = Some(Vec::new());
                self.early_bytes = 0;
                vec![Item::Connected { agent_start_ms }]
            }
            Connection::Disconnected { reason } => {
                self.open = None;
                self.last_agent_time_ms
                    .map(|at| self.gap(reason, at))
                    .into_iter()
                    .collect()
            }
            Connection::Skipped(bytes) => {
                if let Some(open) = self.open.as_mut() {
                    open.bytes += bytes;
                    open.too_large = true;
                    open.state = Vec::new();
                }
                Vec::new()
            }
            Connection::Event(event, bytes) => self.event(event, bytes),
            // Reported by the binary; nothing to apply.
            Connection::Unavailable { .. } => Vec::new(),
        }
    }

    fn gap(&self, reason: GapReason, from_ms: u64) -> Item {
        Item::Gap {
            reason,
            from_ms,
            to_ms: None,
        }
    }

    fn event(&mut self, event: FeedEvent, bytes: usize) -> Vec<Item> {
        match event {
            FeedEvent::TickBegin {
                tick,
                interface_epoch,
                agent_time_ms,
            } => {
                let dropped = self
                    .open
                    .take()
                    .map(|open| self.gap(GapReason::IncompleteTick, open.agent_time_ms));
                self.last_agent_time_ms = Some(agent_time_ms);
                self.early_bytes = 0;
                let early: Vec<Item> = self
                    .early
                    .take()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(event, _)| Item::Stream {
                        agent_start_ms: self.agent_start_ms,
                        at_ms: agent_time_ms,
                        event,
                    })
                    .collect();
                self.open = Some(Open {
                    tick,
                    interface_epoch,
                    agent_time_ms,
                    state: Vec::new(),
                    bytes,
                    too_large: bytes > MAX_TICK_BYTES,
                });
                dropped.into_iter().chain(early).collect()
            }
            FeedEvent::TickEnd { tick } => match self.open.take() {
                Some(open) if open.tick == tick => {
                    if open.too_large || open.bytes + bytes > MAX_TICK_BYTES {
                        return vec![self.gap(GapReason::TickTooLarge, open.agent_time_ms)];
                    }
                    if self
                        .max_changed_epoch
                        .is_some_and(|epoch| open.interface_epoch < epoch)
                    {
                        // A tick from before the interface switch: the browser
                        // ignores it the same way. Not a gap.
                        return Vec::new();
                    }
                    vec![Item::Tick(Tick {
                        agent_start_ms: self.agent_start_ms,
                        tick: open.tick,
                        interface_epoch: open.interface_epoch,
                        agent_time_ms: open.agent_time_ms,
                        state: open.state,
                    })]
                }
                Some(open) => vec![self.gap(GapReason::IncompleteTick, open.agent_time_ms)],
                None => self
                    .last_agent_time_ms
                    .map(|at| self.gap(GapReason::IncompleteTick, at))
                    .into_iter()
                    .collect(),
            },
            FeedEvent::Finding { .. }
            | FeedEvent::DeliveryStatus { .. }
            | FeedEvent::InterfaceChanged { .. }
            | FeedEvent::CaptureConfig { .. }
            | FeedEvent::CaptureFileFinalized(_) => {
                if let FeedEvent::InterfaceChanged {
                    interface_epoch, ..
                } = &event
                {
                    self.max_changed_epoch = Some(
                        self.max_changed_epoch
                            .map_or(*interface_epoch, |e| e.max(*interface_epoch)),
                    );
                }
                if let Some(early) = &mut self.early {
                    // Bounded by count and by bytes (MAX_TICK_BYTES): past
                    // either the oldest is dropped, as the agent's own stream
                    // queue does.
                    early.push((event, bytes));
                    self.early_bytes += bytes;
                    while early.len() > MAX_EARLY_STREAM
                        || (self.early_bytes > MAX_TICK_BYTES && early.len() > 1)
                    {
                        let (_, dropped) = early.remove(0);
                        self.early_bytes -= dropped;
                    }
                    return Vec::new();
                }
                vec![Item::Stream {
                    agent_start_ms: self.agent_start_ms,
                    at_ms: self.last_agent_time_ms.unwrap_or_default(),
                    event,
                }]
            }
            state => {
                // The agent sends state lines only inside a tick; one outside
                // has nothing to apply to.
                if let Some(open) = self.open.as_mut() {
                    open.bytes += bytes;
                    if open.bytes > MAX_TICK_BYTES {
                        open.too_large = true;
                        open.state = Vec::new();
                    } else if !open.too_large {
                        open.state.push(state);
                    }
                }
                Vec::new()
            }
        }
    }
}
