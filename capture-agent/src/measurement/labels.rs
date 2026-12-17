//! KAN-215: per-field provenance on measurement events, behind
//! `PROVENANCE=1`. Labels are attached to the encoded JSON, so the session
//! and its store are unchanged and the flag-off output is byte-identical.
//! Each kind labels its own sample values and summaries
//! (`Measurement::label_sample` / `label_summary`).

use std::collections::HashMap;

use serde_json::Value;

use crate::model::provenance::MAP_KEY;
use crate::model::{FieldProvenance, Label, ProvenanceEntry as E};
use crate::wire::{self, AgentEvent};

/// Labels one kind's sample value or summary in place.
pub type LabelFn = fn(&mut Value);

#[derive(Clone, Copy)]
pub struct KindLabels {
    pub sample: LabelFn,
    pub summary: LabelFn,
}

/// Measurement fields that name things rather than report evidence
/// (`docs/data-model.md` "Provenance").
pub const MEASUREMENT_STRUCTURAL: &[&str] = &[
    "type",
    "id",
    "kind",
    "kindVersion",
    "clientRef",
    "seq",
    "hop",
    "attempt",
    "requested",
    "params",
    "provenance",
];

/// Each registered kind's labellers.
#[derive(Clone, Default)]
pub struct Labels(HashMap<&'static str, KindLabels>);

impl Labels {
    pub fn insert(&mut self, kind: &'static str, labels: KindLabels) {
        self.0.insert(kind, labels);
    }

    /// Labels a measurement event's JSON. `kind` names the session kind
    /// when the event itself doesn't (`measurement_sample`/`summary`).
    /// Other events are left alone.
    pub fn label_event(&self, v: &mut Value, kind: Option<&str>) {
        let kind = kind.map(str::to_owned).or_else(|| {
            v.get("kind")
                .or_else(|| v.get("session").and_then(|s| s.get("kind")))
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        let k = kind.as_deref().and_then(|k| self.0.get(k)).copied();
        match v.get("type").and_then(Value::as_str) {
            Some("measurement_state") => label_state(v),
            Some("measurement_sample") => {
                if let Some(s) = v.get_mut("sample") {
                    label_sample_row(s, k);
                }
            }
            Some("measurement_summary") => {
                if let (Some(s), Some(k)) = (v.get_mut("summary"), k) {
                    (k.summary)(s);
                }
            }
            Some("measurement_session") => {
                let mut m = FieldProvenance::new();
                m.insert("samplesTruncated", E::calculated("truncated/1", &[]));
                put(v, m);
                if let Some(s) = v.get_mut("session") {
                    label_session(s, k);
                }
            }
            _ => {}
        }
    }

    /// One encoded line, labelled when `labels` is given.
    pub fn encode(labels: Option<&Labels>, event: &AgentEvent, kind: Option<&str>) -> String {
        let Some(labels) = labels else {
            return wire::encode_event(event);
        };
        let mut v = serde_json::to_value(event).expect("agent events serialize");
        labels.label_event(&mut v, kind);
        let mut line = serde_json::to_string(&v).expect("json values serialize");
        line.push('\n');
        line
    }
}

/// Sets `fieldProvenance` on an object, keeping only fields it has.
pub fn put(obj: &mut Value, mut map: FieldProvenance) {
    let Some(o) = obj.as_object_mut() else {
        return;
    };
    map.retain(|k, _| o.contains_key(*k));
    if map.is_empty() {
        return;
    }
    o.insert(
        MAP_KEY.into(),
        serde_json::to_value(&map).expect("provenance serializes"),
    );
}

/// `label` from `source`, or `unknown` when the value is null: no reply,
/// no value.
pub fn or_unknown(v: Option<&Value>, label: Label, source: &str) -> E {
    match v {
        Some(Value::Null) | None => E::unknown(),
        Some(_) => E::new(label, source),
    }
}

fn agent(v: Option<&Value>) -> E {
    or_unknown(v, Label::Observed, "agent")
}

fn label_failure(v: &mut Value) {
    if let Some(f) = v.get_mut("failure") {
        let mut m = FieldProvenance::new();
        m.insert("reason", agent(f.get("reason")));
        m.insert("detail", agent(f.get("detail")));
        put(f, m);
    }
}

fn label_state(v: &mut Value) {
    let mut m = FieldProvenance::new();
    m.insert("state", agent(v.get("state")));
    put(v, m);
    label_failure(v);
}

fn label_sample_row(s: &mut Value, k: Option<KindLabels>) {
    let mut m = FieldProvenance::new();
    m.insert("atMs", agent(s.get("atMs")));
    match (s.get_mut("value"), k) {
        (Some(value @ Value::Object(_)), Some(k)) => (k.sample)(value),
        _ => {
            m.insert("value", E::unknown());
        }
    }
    put(s, m);
}

fn label_session(s: &mut Value, k: Option<KindLabels>) {
    let mut m = FieldProvenance::new();
    // A target is an IP literal (no DNS), so `resolved` is parsed, not looked up.
    let resolved = match s.get("target").and_then(|t| t.get("resolved")) {
        Some(Value::Null) | None => E::unknown(),
        Some(_) => E::calculated("ip_literal/1", &[]),
    };
    m.insert(
        "addressFamily",
        match s.get("addressFamily") {
            Some(Value::Null) | None => E::unknown(),
            Some(_) => E::calculated("family/1", &[("resolved", &resolved)]),
        },
    );
    if let Some(t) = s.get_mut("target") {
        let mut tm = FieldProvenance::new();
        tm.insert("resolved", resolved);
        put(t, tm);
    }
    m.insert("interface", agent(s.get("interface")));
    match s.get_mut("captureInterface") {
        Some(ci @ Value::Object(_)) => {
            let mut cm = FieldProvenance::new();
            cm.insert("name", agent(ci.get("name")));
            cm.insert("epoch", agent(ci.get("epoch")));
            put(ci, cm);
        }
        _ => {
            m.insert("captureInterface", E::unknown());
        }
    }
    for f in [
        "queuedAtMs",
        "startedAtMs",
        "endedAtMs",
        "state",
        "samplesDropped",
    ] {
        m.insert(f, agent(s.get(f)));
    }
    m.insert(
        "deadlineAtMs",
        match s.get("deadlineAtMs") {
            Some(Value::Null) | None => E::unknown(),
            Some(_) => E::calculated("deadline/1", &[]),
        },
    );
    label_failure(s);
    match s.get_mut("samples") {
        Some(Value::Array(rows)) if !rows.is_empty() => {
            for row in rows {
                label_sample_row(row, k);
            }
        }
        // No samples is itself what the agent recorded.
        _ => {
            m.insert("samples", E::new(Label::Observed, "agent"));
        }
    }
    match (s.get_mut("summary"), k) {
        (Some(summary @ Value::Object(_)), Some(k)) => (k.summary)(summary),
        _ => {
            m.insert("summary", E::unknown());
        }
    }
    put(s, m);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::dispatch::{encode_reply, encode_runner_event, Dispatcher};
    use crate::measurement::runner::{Runner, RunnerEvent};
    use crate::measurement::session::{AddressFamily, InterfaceUse, Provenance};
    use crate::measurement::store::Store;
    use crate::measurement::trace_route::{traceroute_hop_line, TRACEROUTE_HOP_STRUCTURAL};
    use crate::measurement::{Failure, FailureReason, Sample, Session, SessionId, State};
    use crate::model::provenance::uncovered;
    use crate::traceroute::{HopResult, TracerouteKind};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    macro_rules! fixture {
        ($name:literal) => {
            serde_json::from_str::<Value>(include_str!(concat!(
                "../../tests/fixtures/provenance/",
                $name
            )))
            .unwrap()
        };
    }

    fn dispatcher(on: bool) -> Dispatcher {
        let (tx, _rx) = tokio::sync::broadcast::channel(4);
        let runner = Runner::new(Arc::new(Mutex::new(Store::default_limits())), tx, 0);
        Dispatcher::new(runner)
            .with_kind(TracerouteKind::new())
            .with_provenance(on)
    }

    fn id() -> SessionId {
        SessionId("ms-1765700000000-0".into())
    }

    fn line(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    /// The fixture with every `fieldProvenance` removed: the flag-off line.
    fn strip(v: &Value) -> Value {
        match v {
            Value::Object(o) => Value::Object(
                o.iter()
                    .filter(|(k, _)| k.as_str() != MAP_KEY)
                    .map(|(k, v)| (k.clone(), strip(v)))
                    .collect(),
            ),
            Value::Array(a) => Value::Array(a.iter().map(strip).collect()),
            other => other.clone(),
        }
    }

    /// Labelled lines equal the fixture, flag-off lines equal it without
    /// its maps, and every field is labelled.
    fn check(fixture: Value, on: Vec<Value>, off: Vec<Value>, structural: &[&str]) {
        let expected: Vec<Value> = fixture.as_array().unwrap().clone();
        assert_eq!(on, expected);
        assert_eq!(off, expected.iter().map(strip).collect::<Vec<_>>());
        for e in &expected {
            assert_eq!(uncovered(e, structural), Vec::<String>::new(), "{e}");
        }
    }

    fn samples() -> [Sample; 2] {
        [
            Sample {
                seq: 0,
                at_ms: 1_765_700_000_100,
                value: json!({"hop":1,"attempt":1,"address":"192.0.2.1","rttUs":1500}),
            },
            Sample {
                seq: 1,
                at_ms: 1_765_700_000_200,
                value: json!({"hop":2,"attempt":1,"address":null,"rttUs":null}),
            },
        ]
    }

    fn summary() -> Value {
        json!({"reachedTarget":false,"hops":2,"perHop":[
            {"hop":1,"address":"192.0.2.1","observedRttUs":1500,"unansweredAttempts":0},
            {"hop":2,"address":null,"observedRttUs":null,"unansweredAttempts":3}]})
    }

    fn sessions() -> Vec<AgentEvent> {
        let mut done = Session::new(
            "traceroute",
            1,
            "192.0.2.7",
            json!({}),
            1_765_700_000_000,
            Provenance::new(1_765_699_000_000, None),
        );
        done.id = id();
        done.target_resolved = Some("192.0.2.7".parse().unwrap());
        done.address_family = Some(AddressFamily::Ipv4);
        done.interface = InterfaceUse::OsRouted;
        done.capture_interface = Some(("en0".into(), 3));
        done.params_effective = Some(json!({"maxHops":30}));
        done.started_at_ms = Some(1_765_700_000_001);
        done.deadline_at_ms = Some(1_765_700_045_001);
        done.ended_at_ms = Some(1_765_700_002_000);
        done.state = State::Completed;
        done.samples = samples().to_vec();
        done.summary = Some(summary());
        // Refused before it ran: nothing resolved, no samples, no summary.
        let mut failed = Session::new(
            "traceroute",
            1,
            "example.com",
            json!({}),
            1_765_700_000_000,
            Provenance::new(1_765_699_000_000, None),
        );
        failed.id = SessionId("ms-1765700000000-1".into());
        failed.state = State::Failed;
        failed.failure = Some(Failure::new(
            FailureReason::InvalidConfig,
            "hostnames are not accepted",
        ));
        failed.ended_at_ms = Some(1_765_700_000_001);
        [done, failed]
            .into_iter()
            .map(|s| AgentEvent::MeasurementSession {
                session: Box::new(s),
                samples_truncated: false,
            })
            .collect()
    }

    /// The agent version is the build's; the fixture pins a stand-in.
    fn pin_version(mut v: Value) -> Value {
        if let Some(p) = v.pointer_mut("/session/provenance/agentVersion") {
            *p = json!("0.0.0-fixture");
        }
        v
    }

    #[test]
    fn measurement_session_fixture() {
        let lines = |on| {
            let d = dispatcher(on);
            sessions()
                .iter()
                .map(|e| pin_version(line(&encode_reply(Some(&d), e))))
                .collect()
        };
        check(
            fixture!("measurement_session.json"),
            lines(true),
            lines(false),
            MEASUREMENT_STRUCTURAL,
        );
    }

    fn runner_lines(on: bool, events: Vec<RunnerEvent>) -> Vec<Value> {
        let labels = dispatcher(on).labels();
        events
            .into_iter()
            .map(|e| line(&encode_runner_event(labels.as_ref(), e)))
            .collect()
    }

    #[test]
    fn measurement_state_fixture() {
        let events = || {
            vec![
                RunnerEvent::State {
                    id: id(),
                    kind: "traceroute",
                    state: State::Running,
                    failure: None,
                    client_ref: Some("ui-1".into()),
                },
                RunnerEvent::State {
                    id: id(),
                    kind: "traceroute",
                    state: State::Failed,
                    failure: Some(Failure::new(FailureReason::LocalError, "queue full")),
                    client_ref: None,
                },
            ]
        };
        check(
            fixture!("measurement_state.json"),
            runner_lines(true, events()),
            runner_lines(false, events()),
            MEASUREMENT_STRUCTURAL,
        );
    }

    #[test]
    fn measurement_sample_fixture() {
        let events = || {
            samples()
                .into_iter()
                .map(|sample| RunnerEvent::Sample {
                    id: id(),
                    kind: "traceroute",
                    sample,
                })
                .collect()
        };
        check(
            fixture!("measurement_sample.json"),
            runner_lines(true, events()),
            runner_lines(false, events()),
            MEASUREMENT_STRUCTURAL,
        );
    }

    #[test]
    fn measurement_summary_fixture() {
        let events = || {
            vec![
                RunnerEvent::Summary {
                    id: id(),
                    kind: "traceroute",
                    summary: summary(),
                },
                RunnerEvent::Summary {
                    id: id(),
                    kind: "traceroute",
                    summary: json!({"reachedTarget":false,"hops":0,"perHop":[]}),
                },
            ]
        };
        check(
            fixture!("measurement_summary.json"),
            runner_lines(true, events()),
            runner_lines(false, events()),
            MEASUREMENT_STRUCTURAL,
        );
    }

    #[test]
    fn traceroute_hop_fixture() {
        let lines = |on| {
            [
                HopResult {
                    hop_number: 1,
                    hop_ip: Some("192.0.2.1".into()),
                    rtt_ms: Some(1.5),
                },
                HopResult {
                    hop_number: 2,
                    hop_ip: None,
                    rtt_ms: None,
                },
            ]
            .into_iter()
            .map(|h| line(&traceroute_hop_line("192.0.2.7", h, Some(id().0), on)))
            .collect()
        };
        check(
            fixture!("traceroute_hop.json"),
            lines(true),
            lines(false),
            TRACEROUTE_HOP_STRUCTURAL,
        );
    }
}
