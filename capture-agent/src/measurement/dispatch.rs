//! KAN-226 (spec "Wire"): turns the four measurement controls into runner
//! calls and replies, and runner events into wire events. Kept out of
//! `main.rs` so it can be tested without a capture.
//!
//! Replies (`measurement_session`, `measurement_list`, `measurement_error`)
//! go only to the connection that asked. Runner events (`measurement_state`,
//! `_sample`, `_summary`) go to every client through the agent's broadcast.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use super::labels::{KindLabels, Labels};
use super::runner::{CancelOutcome, Measurement, Runner, RunnerEvent};
use super::store::MAX_LIST;
use super::SessionId;
use crate::wire::{
    AgentEvent, ControlMessage, MeasurementErrorJson, MeasurementErrorReason,
    MeasurementListEntryJson,
};

/// `clientRef` is an opaque caller string of at most this many bytes.
pub const MAX_CLIENT_REF_BYTES: usize = 64;
/// New sessions one connection may start in any one-second window.
pub const STARTS_PER_SECOND: usize = 8;
/// The `detail` of every `rate_limited` refusal, whichever control hit it.
pub const RATE_LIMITED_DETAIL: &str = "more than 8 starts in one second";

/// What `start_measurement` hands a kind's start function.
pub struct StartRequest {
    pub target: String,
    pub params: serde_json::Value,
    pub deadline: Option<Duration>,
    pub requested_by: Option<String>,
    pub client_ref: Option<String>,
}

type StartFn = Box<dyn Fn(&Runner, StartRequest) -> SessionId + Send + Sync>;

/// The runner plus the kinds this build can start, by wire name.
pub struct Dispatcher {
    runner: Runner,
    kinds: HashMap<&'static str, StartFn>,
    /// KAN-215: each kind's labellers, used only when `provenance` is on.
    labels: Labels,
    provenance: bool,
}

impl Dispatcher {
    pub fn new(runner: Runner) -> Dispatcher {
        Dispatcher {
            runner,
            kinds: HashMap::new(),
            labels: Labels::default(),
            provenance: false,
        }
    }

    /// Registers `kind` under `K::KIND`.
    pub fn with_kind<K: Measurement + Clone>(mut self, kind: K) -> Dispatcher {
        let start: StartFn = Box::new(move |runner: &Runner, req: StartRequest| {
            runner.start(
                kind.clone(),
                &req.target,
                req.params,
                req.deadline,
                req.requested_by,
                req.client_ref,
            )
        });
        self.kinds.insert(K::KIND, start);
        self.labels.insert(
            K::KIND,
            KindLabels {
                sample: K::label_sample,
                summary: K::label_summary,
            },
        );
        self
    }

    /// KAN-215: labels this dispatcher's events with `fieldProvenance`
    /// when `on` (`PROVENANCE=1`).
    pub fn with_provenance(mut self, on: bool) -> Dispatcher {
        self.provenance = on;
        self
    }

    pub fn provenance(&self) -> bool {
        self.provenance
    }

    /// The labels to apply, or `None` with the flag off.
    pub fn labels(&self) -> Option<Labels> {
        self.provenance.then(|| self.labels.clone())
    }

    pub fn runner(&self) -> &Runner {
        &self.runner
    }

    /// Starts a session of the registered kind `kind`; `None` if this build
    /// has no such kind.
    pub fn start_kind(&self, kind: &str, req: StartRequest) -> Option<SessionId> {
        self.kinds.get(kind).map(|start| start(&self.runner, req))
    }
}

/// At most `STARTS_PER_SECOND` admitted starts in any rolling second.
#[derive(Default)]
pub struct StartLimiter {
    admitted: VecDeque<Instant>,
}

impl StartLimiter {
    pub fn new() -> StartLimiter {
        StartLimiter::default()
    }

    pub fn admit(&mut self, now: Instant) -> bool {
        while let Some(first) = self.admitted.front() {
            if now.saturating_duration_since(*first) >= Duration::from_secs(1) {
                self.admitted.pop_front();
            } else {
                break;
            }
        }
        if self.admitted.len() < STARTS_PER_SECOND {
            self.admitted.push_back(now);
            true
        } else {
            false
        }
    }
}

/// Handles one measurement control. Returns the reply for this connection
/// only, if any; state changes reach every client as runner events. Any
/// other control returns `None`. `dispatcher` is `None` when the agent
/// started without `MEASUREMENTS=1`.
pub fn handle(
    dispatcher: Option<&Dispatcher>,
    limiter: &mut StartLimiter,
    message: ControlMessage,
    now: Instant,
) -> Option<AgentEvent> {
    let request = match &message {
        ControlMessage::StartMeasurement { .. } => "start_measurement",
        ControlMessage::CancelMeasurement { .. } => "cancel_measurement",
        ControlMessage::ListMeasurements { .. } => "list_measurements",
        ControlMessage::GetMeasurement { .. } => "get_measurement",
        _ => return None,
    };
    let Some(d) = dispatcher else {
        let client_ref = match message {
            ControlMessage::StartMeasurement { client_ref, .. } => client_ref,
            _ => None,
        };
        return Some(error(
            request,
            MeasurementErrorReason::MeasurementDisabled,
            "the agent was started without MEASUREMENTS=1",
            client_ref,
        ));
    };
    match message {
        ControlMessage::StartMeasurement {
            kind,
            target,
            params,
            deadline_ms,
            client_ref,
        } => {
            if client_ref
                .as_ref()
                .is_some_and(|r| r.len() > MAX_CLIENT_REF_BYTES)
            {
                // Not echoed: it is the refused value.
                return Some(error(
                    request,
                    MeasurementErrorReason::Invalid,
                    "clientRef is over 64 bytes",
                    None,
                ));
            }
            let Some(start) = d.kinds.get(kind.as_str()) else {
                return Some(error(
                    request,
                    MeasurementErrorReason::Invalid,
                    "unknown kind",
                    client_ref,
                ));
            };
            if !limiter.admit(now) {
                return Some(error(
                    request,
                    MeasurementErrorReason::RateLimited,
                    RATE_LIMITED_DETAIL,
                    client_ref,
                ));
            }
            start(
                &d.runner,
                StartRequest {
                    target,
                    params,
                    deadline: deadline_ms.map(Duration::from_millis),
                    requested_by: None,
                    client_ref,
                },
            );
            None
        }
        ControlMessage::CancelMeasurement { id } => {
            let id = SessionId(id);
            match d.runner.cancel(&id) {
                CancelOutcome::Cancelled => None,
                CancelOutcome::AlreadyFinished(_) => {
                    let store = d.runner.store().lock().unwrap();
                    // Evicted since `cancel` looked: say so rather than
                    // leave the cancel unanswered.
                    let Some(session) = store.get(&id) else {
                        return Some(not_found(request));
                    };
                    Some(AgentEvent::MeasurementState {
                        id: session.id.clone(),
                        kind: session.kind,
                        state: session.state,
                        failure: session.failure.clone(),
                        client_ref: None,
                    })
                }
                CancelOutcome::NotFound => Some(not_found(request)),
            }
        }
        ControlMessage::ListMeasurements { since, limit } => {
            let limit = limit.map_or(MAX_LIST, |l| (l as usize).min(MAX_LIST));
            let store = d.runner.store().lock().unwrap();
            Some(AgentEvent::MeasurementList {
                sessions: store
                    .list(since, limit)
                    .into_iter()
                    .map(MeasurementListEntryJson::from)
                    .collect(),
                store_stats: store.stats(),
            })
        }
        ControlMessage::GetMeasurement { id } => {
            let store = d.runner.store().lock().unwrap();
            match store.get(&SessionId(id)) {
                Some(session) => Some(AgentEvent::MeasurementSession {
                    samples_truncated: session.samples_dropped > 0,
                    session: Box::new(session.clone()),
                }),
                None => Some(not_found(request)),
            }
        }
        _ => None,
    }
}

pub(crate) fn error(
    request: &str,
    reason: MeasurementErrorReason,
    detail: &str,
    client_ref: Option<String>,
) -> AgentEvent {
    AgentEvent::MeasurementError {
        error: MeasurementErrorJson {
            request: request.into(),
            reason,
            detail: detail.into(),
            client_ref,
        },
    }
}

fn not_found(request: &str) -> AgentEvent {
    error(
        request,
        MeasurementErrorReason::NotFound,
        "no session with that id; it may have been evicted",
        None,
    )
}

/// The wire event for one runner event.
pub fn to_wire(event: RunnerEvent) -> AgentEvent {
    match event {
        RunnerEvent::State {
            id,
            kind,
            state,
            failure,
            client_ref,
        } => AgentEvent::MeasurementState {
            id,
            kind,
            state,
            failure,
            client_ref,
        },
        RunnerEvent::Sample { id, sample, .. } => AgentEvent::MeasurementSample { id, sample },
        RunnerEvent::Summary { id, summary, .. } => AgentEvent::MeasurementSummary { id, summary },
    }
}

/// One runner event's line, labelled when `labels` is given (KAN-215).
pub fn encode_runner_event(labels: Option<&Labels>, event: RunnerEvent) -> String {
    let kind = match &event {
        RunnerEvent::State { kind, .. }
        | RunnerEvent::Sample { kind, .. }
        | RunnerEvent::Summary { kind, .. } => *kind,
    };
    Labels::encode(labels, &to_wire(event), Some(kind))
}

/// A reply's line, labelled when the dispatcher has provenance on.
pub fn encode_reply(dispatcher: Option<&Dispatcher>, reply: &AgentEvent) -> String {
    let labels = dispatcher.and_then(Dispatcher::labels);
    Labels::encode(labels.as_ref(), reply, None)
}

/// Forwards runner events to the agent's client broadcast, as encoded
/// lines, until the runner side closes. A lagging receiver skips what it
/// missed: clients recover state with `get_measurement`.
pub async fn forward(events: broadcast::Receiver<RunnerEvent>, out: broadcast::Sender<String>) {
    forward_labelled(events, out, None).await
}

/// `forward`, labelling each line when `labels` is given (KAN-215).
pub async fn forward_labelled(
    mut events: broadcast::Receiver<RunnerEvent>,
    out: broadcast::Sender<String>,
    labels: Option<Labels>,
) {
    loop {
        match events.recv().await {
            Ok(event) => {
                // No subscriber (no client connected) is not an error.
                let _ = out.send(encode_runner_event(labels.as_ref(), event));
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::runner::{CancelToken, SampleSink};
    use crate::measurement::store::Store;
    use crate::measurement::{Failure, State};
    use serde_json::{json, Value};
    use std::future::Future;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    /// Pushes `samples` samples, then returns a summary.
    #[derive(Clone)]
    struct Fake {
        samples: usize,
    }

    impl Measurement for Fake {
        const KIND: &'static str = "fake";
        const VERSION: u16 = 1;
        const MAX_DEADLINE: Duration = Duration::from_secs(45);

        fn label_sample(_value: &mut serde_json::Value) {}

        fn label_summary(_summary: &mut serde_json::Value) {}

        fn validate(&self, _t: IpAddr, params: &Value) -> Result<Value, Failure> {
            Ok(params.clone())
        }

        fn run(
            &self,
            _t: IpAddr,
            _e: Value,
            sink: SampleSink,
            _c: CancelToken,
        ) -> impl Future<Output = Result<Value, Failure>> + Send + 'static {
            let n = self.samples;
            async move {
                for i in 0..n {
                    sink.push(json!({ "i": i }));
                }
                Ok(json!({ "done": true }))
            }
        }
    }

    fn dispatcher() -> (Dispatcher, broadcast::Receiver<RunnerEvent>) {
        let (tx, rx) = broadcast::channel(4096);
        let runner = Runner::new(Arc::new(Mutex::new(Store::default_limits())), tx, 0);
        (Dispatcher::new(runner).with_kind(Fake { samples: 2 }), rx)
    }

    fn start(kind: &str, client_ref: Option<&str>) -> ControlMessage {
        ControlMessage::StartMeasurement {
            kind: kind.into(),
            target: "127.0.0.1".into(),
            params: json!({}),
            deadline_ms: None,
            client_ref: client_ref.map(String::from),
        }
    }

    fn reply(event: Option<AgentEvent>) -> Value {
        serde_json::to_value(event.expect("a reply")).unwrap()
    }

    async fn wire_events_until_terminal(rx: &mut broadcast::Receiver<RunnerEvent>) -> Vec<Value> {
        let mut out = Vec::new();
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("an event in time")
                .unwrap();
            let v = serde_json::to_value(to_wire(ev)).unwrap();
            let done = v["type"] == "measurement_state"
                && !matches!(v["state"].as_str(), Some("queued" | "running"));
            out.push(v);
            if done {
                return out;
            }
        }
    }

    #[tokio::test]
    async fn flag_off_refuses_with_measurement_disabled() {
        let mut limiter = StartLimiter::new();
        for (message, request) in [
            (start("fake", Some("r")), "start_measurement"),
            (
                ControlMessage::CancelMeasurement {
                    id: "ms-0-0".into(),
                },
                "cancel_measurement",
            ),
            (
                ControlMessage::ListMeasurements {
                    since: None,
                    limit: None,
                },
                "list_measurements",
            ),
            (
                ControlMessage::GetMeasurement {
                    id: "ms-0-0".into(),
                },
                "get_measurement",
            ),
        ] {
            let v = reply(handle(None, &mut limiter, message, Instant::now()));
            assert_eq!(v["type"], "measurement_error");
            assert_eq!(v["reason"], "measurement_disabled");
            assert_eq!(v["request"], request);
        }
    }

    #[tokio::test]
    async fn start_emits_state_sample_summary_in_order() {
        let (d, mut rx) = dispatcher();
        let mut limiter = StartLimiter::new();
        assert!(handle(
            Some(&d),
            &mut limiter,
            start("fake", Some("ui-1")),
            Instant::now()
        )
        .is_none());
        let events = wire_events_until_terminal(&mut rx).await;
        let shape: Vec<String> = events
            .iter()
            .map(|v| match v["type"].as_str().unwrap() {
                "measurement_state" => v["state"].as_str().unwrap().to_string(),
                t => t.to_string(),
            })
            .collect();
        assert_eq!(
            shape,
            [
                "queued",
                "running",
                "measurement_sample",
                "measurement_sample",
                "measurement_summary",
                "completed"
            ]
        );
        let id = events[0]["id"].clone();
        assert!(id.as_str().unwrap().starts_with("ms-"));
        for v in &events {
            assert_eq!(v["id"], id);
            if v["type"] == "measurement_state" {
                assert_eq!(v["clientRef"], "ui-1");
                assert_eq!(v["kind"], "fake");
            }
        }
    }

    #[tokio::test]
    async fn unknown_id_is_not_found() {
        let (d, _rx) = dispatcher();
        let mut limiter = StartLimiter::new();
        for (message, request) in [
            (
                ControlMessage::CancelMeasurement {
                    id: "ms-0-999".into(),
                },
                "cancel_measurement",
            ),
            (
                ControlMessage::GetMeasurement {
                    id: "ms-0-999".into(),
                },
                "get_measurement",
            ),
        ] {
            let v = reply(handle(Some(&d), &mut limiter, message, Instant::now()));
            assert_eq!(v["type"], "measurement_error");
            assert_eq!(v["reason"], "not_found");
            assert_eq!(v["request"], request);
        }
    }

    #[tokio::test]
    async fn unknown_kind_or_long_client_ref_is_invalid_and_creates_nothing() {
        let (d, _rx) = dispatcher();
        let mut limiter = StartLimiter::new();
        let long = "x".repeat(MAX_CLIENT_REF_BYTES + 1);
        for message in [start("nope", Some("r")), start("fake", Some(&long))] {
            let v = reply(handle(Some(&d), &mut limiter, message, Instant::now()));
            assert_eq!(v["type"], "measurement_error");
            assert_eq!(v["reason"], "invalid");
            assert_eq!(v["request"], "start_measurement");
        }
        // Exactly 64 bytes is accepted.
        let edge = "x".repeat(MAX_CLIENT_REF_BYTES);
        assert!(handle(
            Some(&d),
            &mut limiter,
            start("fake", Some(&edge)),
            Instant::now()
        )
        .is_none());
        assert_eq!(d.runner().store().lock().unwrap().stats().sessions, 1);
    }

    #[tokio::test]
    async fn ninth_start_in_a_second_is_rate_limited() {
        let (d, _rx) = dispatcher();
        let mut limiter = StartLimiter::new();
        let t0 = Instant::now();
        for i in 0..STARTS_PER_SECOND {
            let at = t0 + Duration::from_millis(i as u64 * 10);
            assert!(
                handle(Some(&d), &mut limiter, start("fake", None), at).is_none(),
                "{i}"
            );
        }
        let v = reply(handle(
            Some(&d),
            &mut limiter,
            start("fake", Some("ninth")),
            t0 + Duration::from_millis(500),
        ));
        assert_eq!(v["reason"], "rate_limited");
        assert_eq!(v["clientRef"], "ninth");
        assert_eq!(
            d.runner().store().lock().unwrap().stats().sessions,
            STARTS_PER_SECOND
        );
        // A second after the first start, one slot is free again.
        assert!(handle(
            Some(&d),
            &mut limiter,
            start("fake", None),
            t0 + Duration::from_millis(1_000)
        )
        .is_none());
        // Another connection has its own budget.
        let mut other = StartLimiter::new();
        assert!(handle(
            Some(&d),
            &mut other,
            start("fake", None),
            t0 + Duration::from_millis(500)
        )
        .is_none());
    }

    #[tokio::test]
    async fn list_and_get_return_store_contents() {
        let (d, mut rx) = dispatcher();
        let mut limiter = StartLimiter::new();
        handle(Some(&d), &mut limiter, start("fake", None), Instant::now());
        let events = wire_events_until_terminal(&mut rx).await;
        let id = events[0]["id"].as_str().unwrap().to_string();

        let v = reply(handle(
            Some(&d),
            &mut limiter,
            ControlMessage::ListMeasurements {
                since: None,
                limit: Some(500),
            },
            Instant::now(),
        ));
        assert_eq!(v["type"], "measurement_list");
        let sessions = v["sessions"].as_array().unwrap();
        assert!(sessions.len() <= MAX_LIST);
        assert_eq!(sessions[0]["id"], id.as_str());
        assert_eq!(sessions[0]["state"], "completed");
        assert!(sessions[0].get("samples").is_none());
        assert_eq!(v["storeStats"]["sessions"], 1);

        // Review Focus 5: a `since` in the future is an empty list.
        let v = reply(handle(
            Some(&d),
            &mut limiter,
            ControlMessage::ListMeasurements {
                since: Some(u64::MAX),
                limit: None,
            },
            Instant::now(),
        ));
        assert_eq!(v["sessions"], json!([]));

        let v = reply(handle(
            Some(&d),
            &mut limiter,
            ControlMessage::GetMeasurement { id: id.clone() },
            Instant::now(),
        ));
        assert_eq!(v["type"], "measurement_session");
        assert_eq!(v["samplesTruncated"], false);
        assert_eq!(v["session"]["id"], id.as_str());
        assert_eq!(v["session"]["samples"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn list_limit_over_100_is_clamped() {
        let (tx, _rx) = broadcast::channel(8192);
        let runner = Runner::new(Arc::new(Mutex::new(Store::default_limits())), tx, 0);
        // Refused starts (a hostname target) are stored without running,
        // so 120 of them fill the store quickly.
        for _ in 0..120 {
            runner.start(
                Fake { samples: 0 },
                "example.com",
                json!({}),
                None,
                None,
                None,
            );
        }
        let d = Dispatcher::new(runner).with_kind(Fake { samples: 0 });
        let v = reply(handle(
            Some(&d),
            &mut StartLimiter::new(),
            ControlMessage::ListMeasurements {
                since: None,
                limit: Some(500),
            },
            Instant::now(),
        ));
        assert_eq!(v["sessions"].as_array().unwrap().len(), MAX_LIST);
        assert_eq!(v["storeStats"]["sessions"], 120);
    }

    #[tokio::test]
    async fn cancel_of_a_finished_session_replies_with_its_state() {
        // Review Focus 1: a no-op that reports the current state.
        let (d, mut rx) = dispatcher();
        let mut limiter = StartLimiter::new();
        handle(
            Some(&d),
            &mut limiter,
            start("fake", Some("c")),
            Instant::now(),
        );
        let events = wire_events_until_terminal(&mut rx).await;
        let id = events[0]["id"].as_str().unwrap().to_string();
        for _ in 0..2 {
            let v = reply(handle(
                Some(&d),
                &mut limiter,
                ControlMessage::CancelMeasurement { id: id.clone() },
                Instant::now(),
            ));
            assert_eq!(v["type"], "measurement_state");
            assert_eq!(v["id"], id.as_str());
            assert_eq!(v["state"], "completed");
        }
        assert_eq!(
            d.runner()
                .store()
                .lock()
                .unwrap()
                .get(&SessionId(id))
                .unwrap()
                .state,
            State::Completed
        );
    }

    #[tokio::test]
    async fn forward_writes_encoded_lines_to_every_client() {
        let (events_tx, events_rx) = broadcast::channel(16);
        let (out_tx, mut a) = broadcast::channel::<String>(16);
        let mut b = out_tx.subscribe();
        tokio::spawn(forward(events_rx, out_tx));
        events_tx
            .send(RunnerEvent::Summary {
                id: SessionId("ms-1-0".into()),
                kind: "fake",
                summary: json!({"done": true}),
            })
            .unwrap();
        for rx in [&mut a, &mut b] {
            let line = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(line.ends_with('\n'));
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                v,
                json!({"type":"measurement_summary","id":"ms-1-0","summary":{"done":true}})
            );
        }
    }
}
