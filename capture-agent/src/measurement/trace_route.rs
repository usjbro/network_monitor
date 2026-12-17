//! KAN-226 (spec "Traceroute during the switch"): the `trace_route` control
//! when the agent runs with `MEASUREMENTS=1`. The trace is a traceroute
//! session, started through the runner (validation, queue, limits), and
//! `traceroute_hop` events are built from that session's samples, so the
//! old and new events can't disagree. Without the flag, `main.rs` keeps
//! today's path; both encode hops with `traceroute_hop_line`.

use std::time::Instant;

use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use std::collections::BTreeSet;

use super::dispatch::{
    error, Dispatcher, StartLimiter, StartRequest, MAX_CLIENT_REF_BYTES, RATE_LIMITED_DETAIL,
};
use super::runner::{Measurement, RunnerEvent};
use super::{Sample, SessionId};
use crate::model::{FieldProvenance, Label, ProvenanceEntry};
use crate::traceroute::{HopResult, TracerouteKind, PER_HOP_RETRIES};
use crate::wire::{self, AgentEvent, MeasurementErrorReason, TracerouteHopJson};

/// One `traceroute_hop` line. `session_id` is `None` on the flag-off path,
/// which keeps that path's output byte for byte as before. With
/// `provenance` (KAN-215, `PROVENANCE=1`) the hop carries `fieldProvenance`:
/// `hopIp` and `rttMs` are measured, and labelled only when present, since
/// absent means no reply.
pub fn traceroute_hop_line(
    target_ip: &str,
    hop: HopResult,
    session_id: Option<String>,
    provenance: bool,
) -> String {
    let field_provenance = provenance
        .then(|| {
            let mut m = FieldProvenance::new();
            let measured = || ProvenanceEntry::new(Label::Measured, TracerouteKind::SOURCE);
            if hop.hop_ip.is_some() {
                m.insert("hopIp", measured());
            }
            if hop.rtt_ms.is_some() {
                m.insert("rttMs", measured());
            }
            m
        })
        .filter(|m| !m.is_empty());
    wire::encode_event(&AgentEvent::TracerouteHop {
        hop: Box::new(TracerouteHopJson {
            target_ip: target_ip.to_string(),
            hop_number: hop.hop_number,
            hop_ip: hop.hop_ip,
            rtt_ms: hop.rtt_ms,
            session_id,
            field_provenance,
        }),
    })
}

/// KAN-215: `traceroute_hop` fields that name things.
pub const TRACEROUTE_HOP_STRUCTURAL: &[&str] = &["type", "targetIp", "hopNumber", "sessionId"];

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
            RATE_LIMITED_DETAIL,
            trace_ref(&target_ip),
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
        client_ref: trace_ref(&target_ip),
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
    let provenance = dispatcher.provenance();
    let store = dispatcher.runner().store().clone();
    let forwarding = tokio::spawn(async move {
        let mut sent = BTreeSet::new();
        let send = |hop: HopResult, sent: &mut BTreeSet<u8>| {
            if sent.insert(hop.hop_number) {
                let _ = out.send(traceroute_hop_line(
                    &target_ip,
                    hop,
                    Some(session.0.clone()),
                    provenance,
                ));
            }
        };
        loop {
            match events.recv().await {
                Ok(RunnerEvent::Sample { id, sample, .. }) if id == session => {
                    if let Some(hop) = finished_hop(&sample.value) {
                        send(hop, &mut sent);
                    }
                }
                Ok(RunnerEvent::State { id, state, .. })
                    if id == session && state.is_terminal() =>
                {
                    return;
                }
                Ok(_) => {}
                // Events were dropped: catch up from the stored session,
                // which may also show it has already ended.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let Some(stored) = store.lock().unwrap().get(&session).cloned() else {
                        return; // evicted: nothing more will come
                    };
                    for hop in missed_hops(&stored.samples, &sent) {
                        send(hop, &mut sent);
                    }
                    if stored.state.is_terminal() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    });
    Ok((id, forwarding))
}

/// The finished hops in `samples` whose `traceroute_hop` isn't in `sent`,
/// in hop order: what a forwarding task that lagged still owes.
fn missed_hops(samples: &[Sample], sent: &BTreeSet<u8>) -> Vec<HopResult> {
    let mut missed: Vec<HopResult> = samples
        .iter()
        .filter_map(|s| finished_hop(&s.value))
        .filter(|hop| !sent.contains(&hop.hop_number))
        .collect();
    missed.sort_by_key(|hop| hop.hop_number);
    missed.dedup_by_key(|hop| hop.hop_number);
    missed
}

/// The `clientRef` on a `trace_route` session's events, so the UI, which
/// knows a trace only by its target, can tell when one ends without a final
/// hop. Left out if it would pass the 64-byte limit (such a target is not
/// an IP address, and the session is refused anyway).
fn trace_ref(target_ip: &str) -> Option<String> {
    let tag = format!("trace_route:{target_ip}");
    (tag.len() <= MAX_CLIENT_REF_BYTES).then_some(tag)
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
        events_tx: broadcast::Sender<RunnerEvent>,
        capture: Arc<Mutex<(String, u64)>>,
    }

    fn harness(prober: Scripted) -> Harness {
        let (events_tx, events) = broadcast::channel(4096);
        let capture = Arc::new(Mutex::new(("en0".to_string(), 1)));
        let read = capture.clone();
        let runner = Runner::new(
            Arc::new(Mutex::new(Store::default_limits())),
            events_tx.clone(),
            0,
        )
        .with_capture_interface(move || Some(read.lock().unwrap().clone()));
        let (out, out_rx) = broadcast::channel(256);
        Harness {
            dispatcher: Dispatcher::new(runner).with_kind(kind(prober)),
            out,
            out_rx,
            events,
            events_tx,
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
            |hop: HopResult| lines.push(traceroute_hop_line(TARGET, hop, None, false)),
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
        assert!(line.contains("\"clientRef\":\"trace_route:198.51.100.9\""));
    }

    #[tokio::test(start_paused = true)]
    async fn a_trace_sessions_state_is_tagged_for_the_ui() {
        // The UI knows a trace by its target; clientRef carries it, so a
        // trace that ends without a final hop can still clear "tracing".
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
        let mut tags = Vec::new();
        while let Ok(e) = h.events.try_recv() {
            if let RunnerEvent::State {
                id: got,
                client_ref,
                ..
            } = e
            {
                if got == id {
                    tags.push(client_ref);
                }
            }
        }
        assert_eq!(tags.len(), 2, "queued, then failed");
        assert!(tags
            .iter()
            .all(|t| t.as_deref() == Some("trace_route:224.0.0.1")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lag_past_the_end_still_ends_forwarding() {
        let h = harness(three_hops());
        let (_id, forwarding) = start(
            &h.dispatcher,
            &mut StartLimiter::new(),
            "224.0.0.1".to_string(),
            std::time::Instant::now(),
            h.out.clone(),
        )
        .unwrap_or_else(|_| panic!("trace starts"));
        // The refusal's events are already queued for the task; push them
        // out of its 4,096-event window before it first runs.
        for _ in 0..5_000 {
            let _ = h.events_tx.send(RunnerEvent::Summary {
                id: SessionId("ms-0-999".to_string()),
                kind: "traceroute",
                summary: serde_json::Value::Null,
            });
        }
        tokio::time::timeout(Duration::from_secs(5), forwarding)
            .await
            .expect("forwarding ends although it lagged past the end")
            .unwrap();
    }

    #[test]
    fn missed_hops_are_the_finished_ones_not_yet_sent() {
        let sample = |seq: u32, value: serde_json::Value| crate::measurement::Sample {
            seq,
            at_ms: 0,
            value,
        };
        let samples = [
            sample(
                0,
                serde_json::json!({ "hop": 1, "attempt": 0, "address": "192.0.2.1", "rttUs": 1500 }),
            ),
            sample(
                1,
                serde_json::json!({ "hop": 2, "attempt": 0, "address": null, "rttUs": null }),
            ),
            sample(
                2,
                serde_json::json!({ "hop": 2, "attempt": 1, "address": null, "rttUs": null }),
            ),
            sample(
                3,
                serde_json::json!({ "hop": 2, "attempt": 2, "address": null, "rttUs": null }),
            ),
            sample(
                4,
                serde_json::json!({ "hop": 3, "attempt": 0, "address": null, "rttUs": null }),
            ),
        ];
        let sent = std::collections::BTreeSet::from([1u8]);
        let missed = missed_hops(&samples, &sent);
        assert_eq!(missed.len(), 1, "hop 1 was sent; hop 3 isn't finished");
        assert_eq!(missed[0].hop_number, 2);
        assert_eq!(missed[0].hop_ip, None);
    }
}
