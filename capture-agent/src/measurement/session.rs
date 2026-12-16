//! KAN-226 (spec "Session", "Lifecycle", "Samples"): the measurement
//! session, its lifecycle, samples and target validation.

use serde::{Deserialize, Serialize, Serializer};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Most samples one session keeps, the same as `get_measurement`'s page.
/// Later samples are counted in `samples_dropped`, never silently lost, so
/// one session can't grow past the store's memory cap.
pub const MAX_SAMPLES: usize = 1_024;

/// `ms-<epoch_ms>-<seq>`; `seq` is process-wide, so IDs are unique within
/// one agent run.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn next(now_ms: u64) -> SessionId {
        let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
        SessionId(format!("ms-{now_ms}-{seq}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Queued,
    Running,
    Completed,
    Partial,
    Cancelled,
    TimedOut,
    Failed,
}

impl State {
    pub fn is_terminal(self) -> bool {
        !matches!(self, State::Queued | State::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    Unsupported,
    InvalidConfig,
    LocalError,
    RemoteError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub reason: FailureReason,
    pub detail: String,
}

impl Failure {
    pub fn new(reason: FailureReason, detail: impl Into<String>) -> Failure {
        Failure {
            reason,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub seq: u32,
    pub at_ms: u64,
    pub value: serde_json::Value,
}

/// Which interface probes leave by. A kind with an unbound socket records
/// `OsRouted`; it is never left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceUse {
    Bound(String),
    OsRouted,
}

impl Serialize for InterfaceUse {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            InterfaceUse::Bound(name) => s.serialize_str(name),
            InterfaceUse::OsRouted => s.serialize_str("os_routed"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub agent_start_ms: u64,
    pub agent_version: &'static str,
    pub requested_by: Option<String>,
}

impl Provenance {
    pub fn new(agent_start_ms: u64, requested_by: Option<String>) -> Provenance {
        Provenance {
            agent_start_ms,
            agent_version: env!("CARGO_PKG_VERSION"),
            requested_by,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub id: SessionId,
    pub kind: &'static str,
    pub kind_version: u16,
    pub target_requested: String,
    pub target_resolved: Option<IpAddr>,
    pub address_family: Option<AddressFamily>,
    pub interface: InterfaceUse,
    /// Capture interface name and its `interfaceEpoch` at start, for
    /// correlation only: probes may leave by another route.
    pub capture_interface: Option<(String, u64)>,
    pub params_requested: serde_json::Value,
    pub params_effective: Option<serde_json::Value>,
    pub queued_at_ms: u64,
    pub started_at_ms: Option<u64>,
    pub deadline_at_ms: Option<u64>,
    pub ended_at_ms: Option<u64>,
    pub state: State,
    pub failure: Option<Failure>,
    pub samples: Vec<Sample>,
    pub samples_dropped: u64,
    pub summary: Option<serde_json::Value>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionError {
    pub from: State,
    pub to: State,
    pub why: &'static str,
}

impl Session {
    pub fn new(
        kind: &'static str,
        kind_version: u16,
        target_requested: &str,
        params_requested: serde_json::Value,
        now_ms: u64,
        provenance: Provenance,
    ) -> Session {
        Session {
            id: SessionId::next(now_ms),
            kind,
            kind_version,
            target_requested: target_requested.to_string(),
            target_resolved: None,
            address_family: None,
            interface: InterfaceUse::OsRouted,
            capture_interface: None,
            params_requested,
            params_effective: None,
            queued_at_ms: now_ms,
            started_at_ms: None,
            deadline_at_ms: None,
            ended_at_ms: None,
            state: State::Queued,
            failure: None,
            samples: Vec::new(),
            samples_dropped: 0,
            summary: None,
            provenance,
        }
    }

    /// Moves to `to` if the spec's lifecycle allows it. A terminal state is
    /// final; `Failed` requires a failure and every other state forbids one.
    pub fn transition(
        &mut self,
        to: State,
        failure: Option<Failure>,
        now_ms: u64,
    ) -> Result<(), TransitionError> {
        use State::*;
        let err = |why| {
            Err(TransitionError {
                from: self.state,
                to,
                why,
            })
        };
        let allowed = matches!(
            (self.state, to),
            (Queued, Running | Cancelled | Failed)
                | (Running, Completed | Partial | Cancelled | TimedOut | Failed)
        );
        if !allowed {
            return err("transition not allowed");
        }
        match (to, failure.is_some()) {
            (Failed, false) => return err("failed requires a failure"),
            (Failed, true) => {}
            (_, true) => return err("only failed carries a failure"),
            (_, false) => {}
        }
        self.state = to;
        self.failure = failure;
        if to == Running {
            self.started_at_ms = Some(now_ms);
        }
        if to.is_terminal() {
            self.ended_at_ms = Some(now_ms);
        }
        Ok(())
    }

    /// Appends a sample as measured; samples are never rewritten. Past
    /// `MAX_SAMPLES` the sample is counted in `samples_dropped` and `None`
    /// is returned.
    pub fn push_sample(&mut self, value: serde_json::Value, now_ms: u64) -> Option<u32> {
        if self.samples.len() >= MAX_SAMPLES {
            self.samples_dropped += 1;
            return None;
        }
        let seq = self.samples.len() as u32;
        self.samples.push(Sample {
            seq,
            at_ms: now_ms,
            value,
        });
        Some(seq)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CorrelationView<'a> {
    session_id: &'a SessionId,
    target_resolved: Option<IpAddr>,
    interface_epoch: Option<u64>,
    started_at_ms: Option<u64>,
    ended_at_ms: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProvenanceView<'a> {
    agent_start_ms: u64,
    agent_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_by: Option<&'a str>,
    correlation: CorrelationView<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CaptureInterfaceView<'a> {
    name: &'a str,
    epoch: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TargetView<'a> {
    requested: &'a str,
    resolved: Option<IpAddr>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ParamsView<'a> {
    requested: &'a serde_json::Value,
    effective: Option<&'a serde_json::Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionView<'a> {
    id: &'a SessionId,
    kind: &'static str,
    kind_version: u16,
    target: TargetView<'a>,
    address_family: Option<AddressFamily>,
    interface: &'a InterfaceUse,
    capture_interface: Option<CaptureInterfaceView<'a>>,
    params: ParamsView<'a>,
    queued_at_ms: u64,
    started_at_ms: Option<u64>,
    deadline_at_ms: Option<u64>,
    ended_at_ms: Option<u64>,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<&'a Failure>,
    samples: &'a [Sample],
    samples_dropped: u64,
    summary: Option<&'a serde_json::Value>,
    provenance: ProvenanceView<'a>,
}

impl Serialize for Session {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        SessionView {
            id: &self.id,
            kind: self.kind,
            kind_version: self.kind_version,
            target: TargetView {
                requested: &self.target_requested,
                resolved: self.target_resolved,
            },
            address_family: self.address_family,
            interface: &self.interface,
            capture_interface: self.capture_interface.as_ref().map(|(name, epoch)| {
                CaptureInterfaceView {
                    name,
                    epoch: *epoch,
                }
            }),
            params: ParamsView {
                requested: &self.params_requested,
                effective: self.params_effective.as_ref(),
            },
            queued_at_ms: self.queued_at_ms,
            started_at_ms: self.started_at_ms,
            deadline_at_ms: self.deadline_at_ms,
            ended_at_ms: self.ended_at_ms,
            state: self.state,
            failure: self.failure.as_ref(),
            samples: &self.samples,
            samples_dropped: self.samples_dropped,
            summary: self.summary.as_ref(),
            provenance: ProvenanceView {
                agent_start_ms: self.provenance.agent_start_ms,
                agent_version: self.provenance.agent_version,
                requested_by: self.provenance.requested_by.as_deref(),
                correlation: CorrelationView {
                    session_id: &self.id,
                    target_resolved: self.target_resolved,
                    interface_epoch: self.capture_interface.as_ref().map(|(_, e)| *e),
                    started_at_ms: self.started_at_ms,
                    ended_at_ms: self.ended_at_ms,
                },
            },
        }
        .serialize(s)
    }
}

/// Spec "Limits": an IP literal only (no DNS behind the caller's back);
/// unspecified, multicast and broadcast are refused; loopback is allowed.
pub fn validate_target(raw: &str) -> Result<IpAddr, Failure> {
    let refuse = |why: &str| {
        Err(Failure::new(
            FailureReason::InvalidConfig,
            format!("target {raw:?}: {why}"),
        ))
    };
    let Ok(parsed) = raw.trim().parse::<IpAddr>() else {
        return refuse("not an IP address (hostnames are not accepted)");
    };
    // Check an IPv4-mapped IPv6 address (::ffff:a.b.c.d) as the IPv4 address
    // it reaches, so the checks below can't be sidestepped by notation.
    let ip = match parsed {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if ip.is_unspecified() {
        return refuse("unspecified address");
    }
    if ip.is_multicast() {
        return refuse("multicast address");
    }
    if let IpAddr::V4(v4) = ip {
        if v4.is_broadcast() {
            return refuse("broadcast address");
        }
        // 240.0.0.0/4 is reserved (RFC 1112 section 4); nothing legitimate answers there.
        if v4.octets()[0] >= 240 {
            return refuse("reserved address (240.0.0.0/4)");
        }
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session::new(
            "test",
            1,
            "127.0.0.1",
            serde_json::json!({}),
            1_000,
            Provenance::new(0, None),
        )
    }

    #[test]
    fn transitions_follow_the_spec() {
        use State::*;
        for to in [Completed, Partial, Cancelled, TimedOut] {
            let mut s = session();
            s.transition(Running, None, 2_000).unwrap();
            assert_eq!(s.started_at_ms, Some(2_000));
            s.transition(to, None, 3_000).unwrap();
            assert_eq!(s.ended_at_ms, Some(3_000));
        }
        let mut s = session();
        s.transition(Running, None, 2_000).unwrap();
        s.transition(
            Failed,
            Some(Failure::new(FailureReason::LocalError, "x")),
            3_000,
        )
        .unwrap();
        let mut s = session();
        s.transition(Cancelled, None, 2_000).unwrap();
        let mut s = session();
        s.transition(
            Failed,
            Some(Failure::new(FailureReason::InvalidConfig, "x")),
            2_000,
        )
        .unwrap();
        assert!(session().transition(Completed, None, 2_000).is_err());
        assert!(session().transition(Partial, None, 2_000).is_err());
    }

    #[test]
    fn failed_requires_a_failure_and_others_forbid_one() {
        let mut s = session();
        s.transition(State::Running, None, 2).unwrap();
        assert!(s.transition(State::Failed, None, 3).is_err());
        assert!(s
            .transition(
                State::Completed,
                Some(Failure::new(FailureReason::LocalError, "x")),
                3
            )
            .is_err());
        assert_eq!(s.state, State::Running);
    }

    #[test]
    fn cancel_after_terminal_is_rejected_without_change() {
        let mut s = session();
        s.transition(State::Running, None, 2).unwrap();
        s.transition(State::Completed, None, 3).unwrap();
        assert!(s.transition(State::Cancelled, None, 4).is_err());
        assert_eq!(s.state, State::Completed);
        assert_eq!(s.ended_at_ms, Some(3));
    }

    #[test]
    fn samples_are_append_only_and_numbered() {
        let mut s = session();
        assert_eq!(s.push_sample(serde_json::json!({"a": 1}), 10), Some(0));
        assert_eq!(s.push_sample(serde_json::json!({"a": 2}), 11), Some(1));
        assert_eq!(s.samples[0].at_ms, 10);
        assert_eq!(s.samples[0].value, serde_json::json!({"a": 1}));
        assert_eq!(s.samples[1].seq, 1);
    }

    #[test]
    fn validate_target_refuses_what_the_spec_refuses() {
        for bad in [
            "example.com",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            let err = validate_target(bad).unwrap_err();
            assert_eq!(err.reason, FailureReason::InvalidConfig, "{bad}");
        }
        for good in ["127.0.0.1", "::1", "93.184.216.34"] {
            assert!(validate_target(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn ipv4_mapped_addresses_are_checked_as_ipv4() {
        for bad in [
            "::ffff:255.255.255.255",
            "::ffff:224.0.0.1",
            "::ffff:0.0.0.0",
            "240.0.0.1",
            "::ffff:240.0.0.1",
        ] {
            let err = validate_target(bad).unwrap_err();
            assert_eq!(err.reason, FailureReason::InvalidConfig, "{bad}");
        }
        assert_eq!(
            validate_target("::ffff:127.0.0.1").unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn samples_are_capped_and_drops_counted() {
        let mut s = session();
        for i in 0..MAX_SAMPLES + 5 {
            s.push_sample(serde_json::json!(i), 1);
        }
        assert_eq!(s.samples.len(), MAX_SAMPLES);
        assert_eq!(s.samples_dropped, 5);
        assert_eq!(serde_json::to_value(&s).unwrap()["samplesDropped"], 5);
    }

    #[test]
    fn ids_are_unique_and_prefixed() {
        let a = SessionId::next(5);
        let b = SessionId::next(5);
        assert_ne!(a, b);
        assert!(a.0.starts_with("ms-5-") && b.0.starts_with("ms-5-"));
    }

    #[test]
    fn correlation_is_built_from_session_fields() {
        let mut s = session();
        s.target_resolved = Some("127.0.0.1".parse().unwrap());
        s.capture_interface = Some(("en0".to_string(), 3));
        s.transition(State::Running, None, 2_000).unwrap();
        s.transition(State::Completed, None, 3_000).unwrap();
        let v = serde_json::to_value(&s).unwrap();
        let c = &v["provenance"]["correlation"];
        assert_eq!(c["sessionId"], serde_json::json!(s.id.0));
        assert_eq!(c["targetResolved"], "127.0.0.1");
        assert_eq!(c["interfaceEpoch"], 3);
        assert_eq!(c["startedAtMs"], 2_000);
        assert_eq!(c["endedAtMs"], 3_000);
        assert_eq!(v["state"], "completed");
        assert_eq!(v["interface"], "os_routed");
    }
}
