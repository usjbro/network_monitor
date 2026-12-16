//! KAN-402: scan workers for one agent connection. `start_scan` can block
//! (a hostname target is resolved during authorization, at most 16 per
//! request), so scan controls run here, on the blocking pool, and never
//! stall the connection's own loop. Starts and the other scan controls have
//! separate lanes, so a cancel never waits behind a lookup. Each lane's
//! queue is bounded; a full one is answered at once.

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;

use super::dispatch::{queue_full, Resolver, Scanner, StartLimiter};
use crate::wire::{AgentEvent, ControlMessage};

/// Scan controls one lane may have waiting.
pub const QUEUE: usize = 16;

/// What a connection needs to serve scan controls.
#[derive(Clone)]
pub struct ScanContext {
    pub scanner: Arc<Scanner>,
    pub resolver: Arc<dyn Resolver + Send + Sync>,
}

/// One connection's two scan lanes: `start_scan` (which may block on a
/// hostname lookup) and everything else (`cancel_scan`,
/// `reload_scan_policy`), so a slow lookup never holds up a cancel. Each
/// runs its controls in order on the blocking pool, with its own budget.
pub struct ScanLanes {
    starts: mpsc::Sender<ControlMessage>,
    controls: mpsc::Sender<ControlMessage>,
}

impl ScanLanes {
    /// Queues `message` on its lane. Returns the reply to send at once
    /// instead when the lane is full or has stopped.
    pub fn queue(&self, message: ControlMessage) -> Option<AgentEvent> {
        let lane = match message {
            ControlMessage::StartScan(_) => &self.starts,
            _ => &self.controls,
        };
        match lane.try_send(message) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(message))
            | Err(mpsc::error::TrySendError::Closed(message)) => queue_full(&message),
        }
    }
}

/// Starts both lanes for one connection. Replies go to `replies`; the lanes
/// stop when the returned value is dropped. `now_ms` is wall-clock time for
/// audit records.
pub fn spawn(
    ctx: ScanContext,
    replies: mpsc::Sender<AgentEvent>,
    now_ms: fn() -> u64,
) -> ScanLanes {
    ScanLanes {
        starts: lane(ctx.clone(), replies.clone(), now_ms),
        controls: lane(ctx, replies, now_ms),
    }
}

fn lane(
    ctx: ScanContext,
    replies: mpsc::Sender<AgentEvent>,
    now_ms: fn() -> u64,
) -> mpsc::Sender<ControlMessage> {
    let (tx, mut rx) = mpsc::channel::<ControlMessage>(QUEUE);
    tokio::spawn(async move {
        let mut limiter = StartLimiter::new();
        while let Some(message) = rx.recv().await {
            let ctx = ctx.clone();
            let mut moved = std::mem::take(&mut limiter);
            let Ok((back, reply)) = tokio::task::spawn_blocking(move || {
                let reply = ctx.scanner.handle(
                    &mut moved,
                    message,
                    &*ctx.resolver,
                    Instant::now(),
                    now_ms(),
                );
                (moved, reply)
            })
            .await
            else {
                break;
            };
            limiter = back;
            if let Some(reply) = reply {
                if replies.send(reply).await.is_err() {
                    break;
                }
            }
        }
    });
    tx
}
