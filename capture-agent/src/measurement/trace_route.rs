//! KAN-226 (spec "Traceroute during the switch"): the `trace_route` control
//! when the agent runs with `MEASUREMENTS=1`. The trace is a traceroute
//! session, started through the runner (validation, queue, limits), and
//! `traceroute_hop` events are built from that session's samples, so the
//! old and new events can't disagree. Without the flag, `main.rs` keeps
//! today's path; both encode hops with `traceroute_hop_line`.

use std::time::Instant;

use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use super::dispatch::{error, Dispatcher, StartLimiter, StartRequest};
use super::runner::{Measurement, RunnerEvent};
use super::SessionId;
use crate::traceroute::{HopResult, TracerouteKind, PER_HOP_RETRIES};
use crate::wire::{self, AgentEvent, MeasurementErrorReason, TracerouteHopJson};

/// One `traceroute_hop` line. `session_id` is `None` on the flag-off path,
/// which keeps that path's output byte for byte as before.
pub fn traceroute_hop_line(target_ip: &str, hop: HopResult, session_id: Option<String>) -> String {
    wire::encode_event(&AgentEvent::TracerouteHop {
        hop: Box::new(TracerouteHopJson {
            target_ip: target_ip.to_string(),
            hop_number: hop.hop_number,
            hop_ip: hop.hop_ip,
            rtt_ms: hop.rtt_ms,
            session_id,
        }),
    })
}

/// Starts `trace_route` as a traceroute session. It spends one of this
/// connection's starts; over the limit the reply (for this connection only)
/// is `measurement_error` `rate_limited` and no session is made. Otherwise
/// returns the session ID and the task that sends `traceroute_hop` to
/// `out` as the session's hops finish; it ends with the session. A refused
/// session (bad target) reports through `measurement_state` and sends no
/// hop.
pub fn start(
    dispatcher: &Dispatcher,
    limiter: &mut StartLimiter,
    target_ip: String,
    now: Instant,
    out: broadcast::Sender<String>,
) -> Result<(SessionId, JoinHandle<()>), Box<AgentEvent>> {
    if !limiter.admit(now) {
        return Err(Box::new(error(
            "trace_route",
            MeasurementErrorReason::RateLimited,
            "too many measurement starts on this connection; at most 8 per second",
            None,
        )));
    }
    // Subscribed before the start, so even a refusal decided inside
    // `start_kind` is seen.
    let mut events = dispatcher.runner().subscribe();
    let request = StartRequest {
        target: target_ip.clone(),
        params: serde_json::json!({}),
        deadline: None,
        requested_by: None,
        client_ref: None,
    };
    let Some(id) = dispatcher.start_kind(TracerouteKind::KIND, request) else {
        return Err(Box::new(error(
            "trace_route",
            MeasurementErrorReason::Invalid,
            "this build has no traceroute measurement",
            None,
        )));
    };
    let session = id.clone();
    let forwarding = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(RunnerEvent::Sample { id, sample }) if id == session => {
                    if let Some(hop) = finished_hop(&sample.value) {
                        let _ = out.send(traceroute_hop_line(&target_ip, hop, Some(id.0)));
                    }
                }
                Ok(RunnerEvent::State { id, state, .. })
                    if id == session && state.is_terminal() =>
                {
                    return;
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    });
    Ok((id, forwarding))
}

/// The hop a traceroute sample finishes, if any: its answering attempt, or
/// its last attempt unanswered.
fn finished_hop(sample: &serde_json::Value) -> Option<HopResult> {
    let hop_number = u8::try_from(sample["hop"].as_u64()?).ok()?;
    let attempt = sample["attempt"].as_u64()?;
    match sample["address"].as_str() {
        Some(address) => Some(HopResult {
            hop_number,
            hop_ip: Some(address.to_string()),
            rtt_ms: sample["rttUs"].as_u64().map(|us| us as f64 / 1000.0),
        }),
        None if attempt + 1 == u64::from(PER_HOP_RETRIES) => Some(HopResult {
            hop_number,
            hop_ip: None,
            rtt_ms: None,
        }),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::dispatch::{Dispatcher, StartLimiter};
    use crate::measurement::runner::{Runner, RunnerEvent};
    use crate::measurement::store::Store;
    use crate::measurement::{FailureReason, Session, SessionId, State};
    use crate::traceroute::run_traceroute_loop;
    use crate::traceroute::scripted::{kind, Scripted};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::broadcast;

    const TARGET: &str = "198.51.100.9";

    /// Hop 1 answers first time, hop 2 never, the target answers hop 3 on
    /// its second attempt.
    fn three_hops() -> Scripted {
        Scripted {
            answers: HashMap::from([(1, (0, "192.0.2.1", 1.5)), (3, (1, TARGET, 3.25))]),
            ..Default::default()
        }
    }

    struct Harness {
        dispatcher: Dispatcher,
        out: broadcast::Sender<String>,
        out_rx: broadcast::Receiver<String>,
        events: broadcast::Receiver<RunnerEvent>,
        capture: Arc<Mutex<(String, u64)>>,
    }

    fn harness(prober: Scripted) -> Harness {
        let (events_tx, events) = broadcast::channel(4096);
        let capture = Arc::new(Mutex::new(("en0".to_string(), 1)));
        let read = capture.clone();
        let runner = Runner::new(Arc::new(Mutex::new(Store::default_limits())), events_tx, 0)
            .with_capture_interface(move || Some(read.lock().unwrap().clone()));
        let (out, out_rx) = broadcast::channel(256);
        Harness {
            dispatcher: Dispatcher::new(runner).with_kind(kind(prober)),
            out,
            out_rx,
            events,
            capture,
        }
    }

    fn session(h: &Harness, id: &SessionId) -> Session {
        h.dispatcher
            .runner()
            .store()
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .unwrap()
    }

    fn hop_events(rx: &mut broadcast::Receiver<String>) -> Vec<serde_json::Value> {
        let mut hops = Vec::new();
        while let Ok(line) = rx.try_recv() {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["type"] == "traceroute_hop" {
                hops.push(v["hop"].clone());
            }
        }
        hops
    }

    #[tokio::test(start_paused = true)]
    async fn flag_off_traceroute_hop_is_byte_identical() {
        // Today's lines for this scripted trace, byte for byte.
        let golden = [
            "{\"type\":\"traceroute_hop\",\"hop\":{\"targetIp\":\"198.51.100.9\",\"hopNumber\":1,\"hopIp\":\"192.0.2.1\",\"rttMs\":1.5}}\n",
            "{\"type\":\"traceroute_hop\",\"hop\":{\"targetIp\":\"198.51.100.9\",\"hopNumber\":2}}\n",
            "{\"type\":\"traceroute_hop\",\"hop\":{\"targetIp\":\"198.51.100.9\",\"hopNumber\":3,\"hopIp\":\"198.51.100.9\",\"rttMs\":3.25}}\n",
        ];
        let mut lines = Vec::new();
        run_traceroute_loop(
            TARGET,
            Duration::from_secs(1),
            Duration::from_secs(45),
            |hop: HopResult| lines.push(traceroute_hop_line(TARGET, hop, None)),
            three_hops(),
        )
        .await;
        assert_eq!(lines, golden);
    }

    #[tokio::test(start_paused = true)]
    async fn flag_on_hop_events_agree_with_samples() {
        let mut h = harness(three_hops());
        let (id, forwarding) = start(
            &h.dispatcher,
            &mut StartLimiter::new(),
            TARGET.to_string(),
            std::time::Instant::now(),
            h.out.clone(),
        )
        .unwrap_or_else(|_| panic!("trace starts"));
        forwarding.await.unwrap();
        let s = session(&h, &id);
        assert_eq!(s.state, State::Completed);
        let hops = hop_events(&mut h.out_rx);
        assert_eq!(hops.len(), 3);
        for hop in &hops {
            assert_eq!(hop["sessionId"], id.0.as_str());
            assert_eq!(hop["targetIp"], TARGET);
            let n = hop["hopNumber"].as_u64().unwrap();
            let answered = s
                .samples
                .iter()
                .find(|x| x.value["hop"] == n && !x.value["address"].is_null());
            match answered {
                Some(sample) => {
                    assert_eq!(hop["hopIp"], sample.value["address"]);
                    let rtt_us = sample.value["rttUs"].as_u64().unwrap();
                    assert_eq!(hop["rttMs"].as_f64().unwrap(), rtt_us as f64 / 1000.0);
                }
                None => {
                    assert!(hop.get("hopIp").is_none());
                    assert!(hop.get("rttMs").is_none());
                }
            }
        }
        assert_eq!(hops[1]["hopNumber"], 2, "a silent hop still gets its event");
    }

    #[tokio::test(start_paused = true)]
    async fn flag_on_refusal_reports_and_emits_no_hops() {
        let mut h = harness(three_hops());
        let (id, forwarding) = start(
            &h.dispatcher,
            &mut StartLimiter::new(),
            "224.0.0.1".to_string(),
            std::time::Instant::now(),
            h.out.clone(),
        )
        .unwrap_or_else(|_| panic!("trace starts"));
        forwarding.await.unwrap();
        let mut failed = None;
        while let Ok(e) = h.events.try_recv() {
            if let RunnerEvent::State {
                id: got,
                state: State::Failed,
                failure,
                ..
            } = e
            {
                if got == id {
                    failed = failure;
                }
            }
        }
        assert_eq!(failed.unwrap().reason, FailureReason::InvalidConfig);
        assert!(hop_events(&mut h.out_rx).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn interface_switch_mid_run_keeps_start_epoch() {
        let h = harness(three_hops());
        let (id, forwarding) = start(
            &h.dispatcher,
            &mut StartLimiter::new(),
            TARGET.to_string(),
            std::time::Instant::now(),
            h.out.clone(),
        )
        .unwrap_or_else(|_| panic!("trace starts"));
        // Hop 2's first attempt is still waiting out its 1 s timeout.
        tokio::time::sleep(Duration::from_millis(500)).await;
        *h.capture.lock().unwrap() = ("en1".to_string(), 2);
        forwarding.await.unwrap();
        let s = session(&h, &id);
        assert_eq!(s.capture_interface, Some(("en0".to_string(), 1)));
        assert_eq!(s.state, State::Completed);
    }

    #[tokio::test(start_paused = true)]
    async fn the_ninth_trace_in_a_second_is_rate_limited() {
        let h = harness(three_hops());
        let mut limiter = StartLimiter::new();
        let now = std::time::Instant::now();
        for _ in 0..8 {
            assert!(start(
                &h.dispatcher,
                &mut limiter,
                TARGET.to_string(),
                now,
                h.out.clone()
            )
            .is_ok());
        }
        let refused = start(
            &h.dispatcher,
            &mut limiter,
            TARGET.to_string(),
            now,
            h.out.clone(),
        )
        .expect_err("the ninth start is refused");
        let line = crate::wire::encode_event(&refused);
        assert!(line.contains("\"type\":\"measurement_error\""));
        assert!(line.contains("\"request\":\"trace_route\""));
        assert!(line.contains("\"reason\":\"rate_limited\""));
    }
}
