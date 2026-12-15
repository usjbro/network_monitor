//! KAN-402: one scan worker per agent connection. Scan controls can block
//! (a hostname target is resolved during authorization), so they run here,
//! in order, on the blocking pool, and never stall the connection's own
//! loop. The queue is bounded; a full one is answered at once.

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;

use super::dispatch::{Resolver, Scanner, StartLimiter};
use crate::wire::{AgentEvent, ControlMessage};

/// Scan controls one connection may have waiting.
pub const QUEUE: usize = 16;

/// What a connection needs to serve scan controls.
#[derive(Clone)]
pub struct ScanContext {
    pub scanner: Arc<Scanner>,
    pub resolver: Arc<dyn Resolver + Send + Sync>,
}

/// Starts a worker for one connection. Its replies go to `replies`; it
/// stops when the returned sender is dropped. `now_ms` is wall-clock time
/// for audit records.
pub fn spawn(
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
