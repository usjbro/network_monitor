//! KAN-414: security findings behind `SECURITY_FINDINGS=1`. The producer
//! API ([`SecurityFindings::record`]), the four controls, the drop count
//! for `delivery_status` and the hourly prune. Replies go to the asking
//! connection; `security_finding` goes to every client through `events`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use tokio::sync::broadcast;

use super::findings::{FindingSet, Recorded, StateChange, MAX_FINDINGS};
use super::model::{ChangedBy, FindingDraft, FindingJson, FindingState, CODES};
use super::store::{FindingStore, RETENTION_DAYS};
pub use crate::measurement::dispatch::StartLimiter;
use crate::scan_policy::Rejection;
use crate::wire::{
    encode_event, AgentEvent, ControlMessage, SecurityErrorJson, SecurityErrorReason,
};

const DAY_MS: u64 = 86_400_000;

fn error(request: &str, reason: SecurityErrorReason, detail: impl Into<String>) -> AgentEvent {
    AgentEvent::SecurityError(SecurityErrorJson {
        request: request.to_string(),
        reason,
        detail: detail.into(),
    })
}

fn request_name(message: &ControlMessage) -> Option<&'static str> {
    match message {
        ControlMessage::AckSecurityFinding { .. } => Some("ack_security_finding"),
        ControlMessage::ResolveSecurityFinding { .. } => Some("resolve_security_finding"),
        ControlMessage::ListSecurityFindings { .. } => Some("list_security_findings"),
        ControlMessage::GetSecurityFinding { .. } => Some("get_security_finding"),
        _ => None,
    }
}

/// The reply to a security control when the agent started without
/// `SECURITY_FINDINGS=1`; `None` for any other control.
pub fn handle_disabled(message: &ControlMessage) -> Option<AgentEvent> {
    let request = request_name(message)?;
    Some(error(
        request,
        SecurityErrorReason::FindingsDisabled,
        "the agent was started without SECURITY_FINDINGS=1",
    ))
}

fn cutoff(now_ms: u64) -> u64 {
    now_ms.saturating_sub(u64::from(RETENTION_DAYS) * DAY_MS)
}

pub struct SecurityFindings {
    set: Mutex<FindingSet>,
    store: Result<FindingStore, Rejection>,
    caller_auth: bool,
    events: broadcast::Sender<String>,
    /// Findings not broadcast since the agent started (rate limit, full
    /// store, memory cap). Each connection reports its increase.
    dropped: AtomicU64,
    registry: &'static [&'static str],
    /// Set while store writes fail (other than a full store), so the
    /// failure is logged once rather than on every finding.
    write_failing: std::sync::atomic::AtomicBool,
    /// KAN-215: `PROVENANCE=1`; labels go only on what is sent.
    provenance: bool,
    /// Makes every new finding's store write fail with this rule (tests
    /// only).
    #[cfg(test)]
    fail_new: Mutex<Option<&'static str>>,
}

impl SecurityFindings {
    /// Reloads findings seen within retention from the store.
    pub fn new(
        store: Result<FindingStore, Rejection>,
        caller_auth: bool,
        agent_start_ms: u64,
        events: broadcast::Sender<String>,
        now_ms: u64,
    ) -> SecurityFindings {
        let mut set = FindingSet::new(agent_start_ms);
        if let Ok(store) = &store {
            let mut loaded = store.load(MAX_FINDINGS, cutoff(now_ms));
            // Oldest first, as the set keeps them.
            loaded.reverse();
            for finding in loaded {
                if finding.last_seen >= cutoff(now_ms) {
                    set.insert_loaded(finding);
                }
            }
        }
        SecurityFindings {
            set: Mutex::new(set),
            store,
            caller_auth,
            events,
            dropped: AtomicU64::new(0),
            registry: CODES,
            write_failing: std::sync::atomic::AtomicBool::new(false),
            provenance: false,
            #[cfg(test)]
            fail_new: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_new_writes_for_test(&self, rule: &'static str) {
        *self.fail_new.lock().unwrap() = Some(rule);
    }

    #[cfg(test)]
    pub(crate) fn set_registry_for_test(&mut self, registry: &'static [&'static str]) {
        self.registry = registry;
    }

    /// Replaces the code registry. For the agent binary's own tests, which
    /// can't see `cfg(test)` items here; production code never calls it.
    #[doc(hidden)]
    pub fn with_registry(mut self, registry: &'static [&'static str]) -> SecurityFindings {
        self.registry = registry;
        self
    }

    /// KAN-215: labels every finding this sends, broadcast or reply.
    pub fn with_provenance(mut self, on: bool) -> SecurityFindings {
        self.provenance = on;
        self
    }

    fn sent(&self, finding: FindingJson) -> FindingJson {
        if self.provenance {
            finding.labelled()
        } else {
            finding
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FindingSet> {
        self.set.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }

    fn drop_one(&self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }

    /// To every client, but only when the agent itself requires relay
    /// caller authentication: findings are as sensitive as the controls,
    /// which need it.
    fn broadcast(&self, finding: &FindingJson) {
        if !self.caller_auth {
            return;
        }
        let _ = self.events.send(encode_event(&AgentEvent::SecurityFinding {
            finding: self.sent(finding.clone()),
        }));
    }

    /// The producer API (security spec 2 onwards). Checks and grades the
    /// draft, applies it, stores it, then broadcasts it if the detector is
    /// within its rate limit. `Err` is a detector bug (an unregistered
    /// code, a malformed draft). A new finding the store refuses is
    /// dropped and counted; a dropped broadcast is counted, and the
    /// finding is still held and stored. Blocks on file I/O.
    pub fn record(&self, draft: FindingDraft, now_ms: u64) -> Result<(), Rejection> {
        let detector = draft.detector_id;
        let mut set = self.lock();
        let finding = match set.record(draft, self.registry, now_ms)? {
            Recorded::Dropped(_) => {
                self.drop_one();
                return Ok(());
            }
            Recorded::New(f) => {
                if let Ok(store) = &self.store {
                    #[cfg(test)]
                    let injected = *self.fail_new.lock().unwrap();
                    #[cfg(test)]
                    let written = match injected {
                        Some(rule) => Err(Rejection::new(rule, "injected")),
                        None => store.write_new(&f, now_ms),
                    };
                    #[cfg(not(test))]
                    let written = store.write_new(&f, now_ms);
                    match written {
                        // Full (James: drop new findings, never what's
                        // held): it isn't kept, and a finding evicted to
                        // make room for it goes back.
                        Err(e) if e.rule == "security.full" => {
                            set.remove(&f.id);
                            set.restore_evicted();
                            self.drop_one();
                            return Ok(());
                        }
                        // Failing (a write error): kept in memory, as with
                        // a store unavailable at startup.
                        Err(e) => self.write_failed(&e),
                        Ok(()) => {
                            self.write_failing.store(false, Ordering::SeqCst);
                            set.due_for_store(&f.id, true, now_ms);
                        }
                    }
                }
                f
            }
            Recorded::Updated(f, material) => {
                if let Ok(store) = &self.store {
                    if set.due_for_store(&f.id, material, now_ms) {
                        self.write_update(store, &f, now_ms);
                    }
                }
                f
            }
        };
        // Without caller auth nothing is sent (see `broadcast`), so nothing
        // is dropped either.
        if !self.caller_auth {
            return Ok(());
        }
        if set.admit(detector, now_ms) {
            self.broadcast(&finding);
        } else {
            self.drop_one();
        }
        Ok(())
    }

    /// Handles one security control. Returns the reply for this
    /// connection only; a lifecycle change reaches every client through
    /// `events`. Any other control returns `None`. Blocks on file I/O.
    pub fn handle(
        &self,
        limiter: &mut StartLimiter,
        message: ControlMessage,
        now: Instant,
        now_ms: u64,
    ) -> Option<AgentEvent> {
        let request = request_name(&message)?;
        if !self.caller_auth {
            return Some(error(
                request,
                SecurityErrorReason::CallerAuthRequired,
                "the agent was started without RELAY_CALLER_AUTH=1",
            ));
        }
        if !limiter.admit(now) {
            return Some(error(
                request,
                SecurityErrorReason::RateLimited,
                "too many security controls on this connection",
            ));
        }
        match message {
            ControlMessage::AckSecurityFinding { id, requested_by } => self.change(
                request,
                &id,
                FindingState::Acknowledged,
                requested_by,
                now_ms,
            ),
            ControlMessage::ResolveSecurityFinding { id, requested_by } => {
                self.change(request, &id, FindingState::Resolved, requested_by, now_ms)
            }
            ControlMessage::ListSecurityFindings {
                since,
                limit,
                state,
            } => {
                let findings = self.lock().list(since, limit, state);
                Some(AgentEvent::SecurityFindingList {
                    findings: findings.into_iter().map(|f| self.sent(f)).collect(),
                })
            }
            ControlMessage::GetSecurityFinding { id } => Some(match self.lock().get(&id) {
                Some(finding) => AgentEvent::SecurityFindingDetail {
                    finding: self.sent(finding),
                },
                None => not_found(request, &id),
            }),
            _ => None,
        }
    }

    fn change(
        &self,
        request: &str,
        id: &str,
        to: FindingState,
        requested_by: Option<crate::wire::RequestedByJson>,
        now_ms: u64,
    ) -> Option<AgentEvent> {
        let by = match crate::scan::dispatch::requester(requested_by) {
            Ok(r) => ChangedBy {
                via: r.via,
                subject: r.subject,
                field_provenance: None,
            },
            Err(detail) => return Some(error(request, SecurityErrorReason::Invalid, detail)),
        };
        let mut set = self.lock();
        match set.set_state(id, to, by, now_ms) {
            StateChange::NotFound => Some(not_found(request, id)),
            StateChange::Unchanged(finding) => Some(AgentEvent::SecurityFindingDetail {
                finding: self.sent(finding),
            }),
            StateChange::Changed(finding) => {
                if let Ok(store) = &self.store {
                    set.due_for_store(&finding.id, true, now_ms);
                    self.write_update(store, &finding, now_ms);
                }
                // Broadcast under the lock, so concurrent changes go out in
                // the order they were made.
                self.broadcast(&finding);
                drop(set);
                None
            }
        }
    }

    /// Writes a repeat or a change. A failure is logged once until a write
    /// succeeds again; the finding stays as it is in memory.
    fn write_update(&self, store: &FindingStore, finding: &FindingJson, now_ms: u64) {
        match store.write_update(finding, now_ms) {
            Ok(()) => self.write_failing.store(false, Ordering::SeqCst),
            Err(e) => self.write_failed(&e),
        }
    }

    /// Logs a store write failure once until a write succeeds again.
    fn write_failed(&self, e: &Rejection) {
        if !self.write_failing.swap(true, Ordering::SeqCst) {
            eprintln!("capture-agent: security findings not stored: {e}");
        }
    }

    /// The hourly prune: findings not seen for [`RETENTION_DAYS`] are
    /// marked `expired`, broadcast once and dropped; then the store is
    /// pruned. Blocks on file I/O.
    pub fn prune(&self, now_ms: u64) {
        let expired = self.lock().expire_before(cutoff(now_ms));
        for finding in &expired {
            self.broadcast(finding);
        }
        if let Ok(store) = &self.store {
            if let Err(e) = store.prune_now(now_ms) {
                eprintln!("capture-agent: security findings store not pruned: {e}");
            }
        }
    }
}

fn not_found(request: &str, id: &str) -> AgentEvent {
    error(
        request,
        SecurityErrorReason::NotFound,
        format!("no security finding {id}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::model::{
        Confidence, ConfidenceLevel, EvidenceKind, EvidenceRef, Grade, Subject,
    };
    use crate::security::store::FINDINGS_FILE;
    use crate::wire::RequestedByJson;
    use serde_json::Value;
    use std::fs;
    use std::path::PathBuf;

    const START: u64 = 1_765_600_000_000;
    const NOW: u64 = 1_765_700_000_000;
    const DAY_MS: u64 = 86_400_000;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("security-dispatch-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn store_dir(&self) -> PathBuf {
            self.0.join("security")
        }
        fn lines(&self) -> Vec<Value> {
            fs::read_to_string(self.store_dir().join(FINDINGS_FILE))
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct H {
        dir: Dir,
        sec: SecurityFindings,
        rx: broadcast::Receiver<String>,
    }

    fn open(dir: Dir, caller_auth: bool, cap: Option<u64>, now: u64) -> H {
        let store = match cap {
            Some(cap) => FindingStore::open_with_cap(&dir.store_dir(), now, cap),
            None => FindingStore::open(&dir.store_dir(), now),
        };
        let (tx, rx) = broadcast::channel(256);
        let mut sec = SecurityFindings::new(store, caller_auth, START, tx, now);
        sec.set_registry_for_test(&["test-code"]);
        H { dir, sec, rx }
    }

    fn h(name: &str) -> H {
        open(Dir::new(name), true, None, NOW)
    }

    impl H {
        fn broadcasts(&mut self) -> Vec<Value> {
            let mut out = Vec::new();
            while let Ok(line) = self.rx.try_recv() {
                out.push(serde_json::from_str(&line).unwrap());
            }
            out
        }
        fn send(&self, message: ControlMessage) -> Option<Value> {
            self.sec
                .handle(&mut StartLimiter::new(), message, Instant::now(), NOW + 1)
                .map(|e| serde_json::to_value(&e).unwrap())
        }
        fn record(&self, ip: &str, now: u64) {
            self.sec.record(draft(ip), now).unwrap();
        }
        fn only_id(&self) -> String {
            let list = self.send(list()).unwrap();
            list["findings"][0]["id"].as_str().unwrap().to_string()
        }
    }

    fn draft(ip: &str) -> FindingDraft {
        FindingDraft {
            code: "test-code",
            grade: Grade::ObservedWeakness,
            detector_id: "det-a",
            detector_version: "1",
            subjects: vec![Subject::Device {
                ip: Some(ip.into()),
                mac: None,
            }],
            evidence: vec![EvidenceRef {
                kind: EvidenceKind::Frame,
                id: "pkt-1".into(),
                source: None,
                expired: false,
            }],
            confidence: Confidence {
                level: ConfidenceLevel::High,
                reason: "seen".into(),
                field_provenance: None,
            },
            visibility_gaps: vec![],
            summary: "observed".into(),
            basis: None,
            version_only: false,
        }
    }

    fn by() -> Option<RequestedByJson> {
        Some(RequestedByJson {
            via: "proxy".into(),
            subject: Some("CN=ops".into()),
        })
    }

    fn list() -> ControlMessage {
        ControlMessage::ListSecurityFindings {
            since: None,
            limit: None,
            state: None,
        }
    }

    fn reason(reply: &Option<Value>) -> &str {
        reply.as_ref().expect("a reply")["reason"].as_str().unwrap()
    }

    #[test]
    fn ack_and_resolve_and_reads_need_caller_auth() {
        let hh = open(Dir::new("no-auth"), false, None, NOW);
        hh.record("10.0.0.1", NOW);
        for message in [
            ControlMessage::AckSecurityFinding {
                id: "sf-x".into(),
                requested_by: by(),
            },
            ControlMessage::ResolveSecurityFinding {
                id: "sf-x".into(),
                requested_by: by(),
            },
            list(),
            ControlMessage::GetSecurityFinding { id: "sf-x".into() },
        ] {
            assert_eq!(reason(&hh.send(message)), "caller_auth_required");
        }
    }

    #[test]
    fn ack_broadcasts_and_records_who() {
        let mut hh = h("ack");
        hh.record("10.0.0.1", NOW);
        let id = hh.only_id();
        assert_eq!(hh.broadcasts().len(), 1, "the new finding");
        assert!(hh
            .send(ControlMessage::AckSecurityFinding {
                id: id.clone(),
                requested_by: by(),
            })
            .is_none());
        let got = hh.broadcasts();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["type"], "security_finding");
        assert_eq!(got[0]["finding"]["state"], "acknowledged");
        assert_eq!(got[0]["finding"]["stateChangedBy"]["subject"], "CN=ops");
        assert_eq!(
            hh.dir.lines().last().unwrap()["finding"]["state"],
            "acknowledged"
        );
        // A repeat ack changes nothing and answers the asker only.
        let again = hh
            .send(ControlMessage::AckSecurityFinding {
                id,
                requested_by: by(),
            })
            .unwrap();
        assert_eq!(again["type"], "security_finding_detail");
        assert!(hh.broadcasts().is_empty());
    }

    #[test]
    fn lifecycle_controls_need_a_valid_requester() {
        let hh = h("requester");
        hh.record("10.0.0.1", NOW);
        let id = hh.only_id();
        for requested_by in [
            None,
            Some(RequestedByJson {
                via: "nobody".into(),
                subject: None,
            }),
        ] {
            assert_eq!(
                reason(&hh.send(ControlMessage::ResolveSecurityFinding {
                    id: id.clone(),
                    requested_by,
                })),
                "invalid"
            );
        }
    }

    #[test]
    fn list_and_get_replies() {
        let hh = h("list-get");
        hh.record("10.0.0.1", NOW);
        hh.record("10.0.0.2", NOW + 5);
        let reply = hh.send(list()).unwrap();
        assert_eq!(reply["type"], "security_finding_list");
        assert_eq!(reply["findings"].as_array().unwrap().len(), 2);
        let id = reply["findings"][0]["id"].as_str().unwrap().to_string();
        let got = hh
            .send(ControlMessage::GetSecurityFinding { id: id.clone() })
            .unwrap();
        assert_eq!(got["type"], "security_finding_detail");
        assert_eq!(got["finding"]["id"], id.as_str());
    }

    #[test]
    fn unknown_id_is_not_found() {
        let hh = h("not-found");
        for message in [
            ControlMessage::GetSecurityFinding {
                id: "sf-1-9".into(),
            },
            ControlMessage::AckSecurityFinding {
                id: "sf-1-9".into(),
                requested_by: by(),
            },
        ] {
            let reply = hh.send(message);
            assert_eq!(reason(&reply), "not_found");
        }
    }

    #[test]
    fn a_rate_limited_finding_is_counted_and_still_listed() {
        let mut hh = h("rate");
        for n in 0..21 {
            hh.record(&format!("10.0.0.{n}"), NOW);
        }
        assert_eq!(hh.broadcasts().len(), 20);
        assert_eq!(hh.sec.dropped(), 1);
        assert_eq!(
            hh.send(ControlMessage::ListSecurityFindings {
                since: None,
                limit: Some(100),
                state: None,
            })
            .unwrap()["findings"]
                .as_array()
                .unwrap()
                .len(),
            21
        );
        assert_eq!(hh.dir.lines().len(), 21, "still stored");
    }

    #[test]
    fn a_full_store_drops_new_findings_and_counts_them() {
        let mut hh = open(Dir::new("full"), true, Some(16), NOW);
        hh.record("10.0.0.1", NOW);
        assert_eq!(hh.sec.dropped(), 1);
        assert!(hh.broadcasts().is_empty());
        assert!(hh.send(list()).unwrap()["findings"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn findings_survive_a_restart() {
        let hh = h("restart");
        hh.record("10.0.0.1", NOW);
        let id = hh.only_id();
        hh.send(ControlMessage::ResolveSecurityFinding {
            id: id.clone(),
            requested_by: by(),
        });
        let again = open(Dir(hh.dir.0.clone()), true, None, NOW + 10);
        std::mem::forget(hh.dir);
        let got = again
            .send(ControlMessage::GetSecurityFinding { id: id.clone() })
            .unwrap();
        assert_eq!(got["finding"]["state"], "resolved");
        // A new finding after the restart gets a fresh id.
        again.record("10.0.0.2", NOW + 20);
        let ids: Vec<String> = again.send(list()).unwrap()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn findings_past_retention_are_not_reloaded() {
        let hh = h("reload-old");
        hh.record("10.0.0.1", NOW - 4 * DAY_MS);
        // Acknowledged now: its line is recent, its last sighting is not.
        let id = hh.only_id();
        hh.send(ControlMessage::AckSecurityFinding {
            id,
            requested_by: by(),
        });
        let again = open(Dir(hh.dir.0.clone()), true, None, NOW + 10);
        std::mem::forget(hh.dir);
        assert!(again.send(list()).unwrap()["findings"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn prune_expires_and_broadcasts_once() {
        let mut hh = h("prune");
        hh.record("10.0.0.1", NOW - 4 * DAY_MS);
        hh.record("10.0.0.2", NOW);
        hh.broadcasts();
        hh.sec.prune(NOW);
        let got = hh.broadcasts();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["finding"]["state"], "expired");
        hh.sec.prune(NOW + 1);
        assert!(hh.broadcasts().is_empty());
        assert_eq!(
            hh.send(list()).unwrap()["findings"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(hh
            .dir
            .lines()
            .iter()
            .all(|l| l["at"].as_u64().unwrap() >= NOW - 3 * DAY_MS));
    }

    #[test]
    fn disabled_covers_every_security_control() {
        for (message, request) in [
            (
                ControlMessage::AckSecurityFinding {
                    id: "x".into(),
                    requested_by: None,
                },
                "ack_security_finding",
            ),
            (
                ControlMessage::ResolveSecurityFinding {
                    id: "x".into(),
                    requested_by: None,
                },
                "resolve_security_finding",
            ),
            (list(), "list_security_findings"),
            (
                ControlMessage::GetSecurityFinding { id: "x".into() },
                "get_security_finding",
            ),
        ] {
            let reply = handle_disabled(&message).map(|e| serde_json::to_value(&e).unwrap());
            assert_eq!(reason(&reply), "findings_disabled");
            assert_eq!(reply.unwrap()["request"], request);
        }
        assert!(handle_disabled(&ControlMessage::Pause).is_none());
    }

    #[test]
    fn without_caller_auth_findings_are_kept_but_not_sent() {
        let mut hh = open(Dir::new("no-auth-push"), false, None, NOW);
        hh.record("10.0.0.1", NOW);
        assert!(hh.broadcasts().is_empty(), "only to authenticated callers");
        assert_eq!(hh.dir.lines().len(), 1, "still stored");
        assert_eq!(hh.sec.dropped(), 0, "not a drop");
    }

    #[test]
    fn a_refused_store_write_puts_back_the_evicted_finding() {
        let mut hh = h("evict-restore");
        // Fill memory with low-grade findings, then stop the store taking
        // new ones.
        for n in 0..crate::security::findings::MAX_FINDINGS {
            hh.sec.record(draft(&format!("f{n}")), NOW).unwrap();
        }
        hh.broadcasts();
        hh.sec.fail_new_writes_for_test("security.full");
        let mut high = draft("10.9.9.9");
        high.grade = Grade::SuspectedExploitation;
        high.evidence.push(EvidenceRef {
            kind: EvidenceKind::Frame,
            id: "pkt-2".into(),
            source: Some("det-b".into()),
            expired: false,
        });
        hh.sec.record(high, NOW + 1).unwrap();
        let all = hh.sec.lock().list(None, Some(100), None).len();
        assert_eq!(all, 100);
        assert_eq!(
            hh.sec.lock().len(),
            crate::security::findings::MAX_FINDINGS,
            "the evicted finding is back"
        );
        assert!(hh
            .sec
            .lock()
            .list(None, Some(100), None)
            .iter()
            .all(|f| f.grade == Grade::ObservedWeakness));
    }

    #[test]
    fn repeats_are_stored_at_most_every_ten_minutes_unless_something_changed() {
        let hh = h("coalesce");
        for n in 0..100 {
            hh.record("10.0.0.1", NOW + n * 100);
        }
        assert_eq!(hh.dir.lines().len(), 1, "only the new finding");
        hh.record("10.0.0.1", NOW + 600_000);
        assert_eq!(hh.dir.lines().len(), 2, "refreshed after ten minutes");
        let mut gap = draft("10.0.0.1");
        gap.visibility_gaps = vec![crate::security::model::VisibilityGap::CaptureDrops];
        hh.sec.record(gap, NOW + 600_001).unwrap();
        assert_eq!(
            hh.dir.lines().len(),
            3,
            "a material change is written at once"
        );
        let last = hh.dir.lines().last().unwrap().clone();
        assert_eq!(last["finding"]["occurrences"], 102);
    }

    #[test]
    fn a_store_write_error_keeps_new_findings_in_memory() {
        let mut hh = h("write-error");
        hh.sec.fail_new_writes_for_test("security.write");
        hh.record("10.0.0.1", NOW);
        hh.record("10.0.0.2", NOW);
        assert_eq!(hh.sec.dropped(), 0, "a write error is not a full store");
        assert_eq!(hh.broadcasts().len(), 2, "still sent");
        assert_eq!(
            hh.send(list()).unwrap()["findings"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn expired_findings_do_not_use_up_the_reload_limit() {
        let hh = h("reload-limit");
        hh.record("10.0.0.1", NOW - 4 * DAY_MS);
        let old = hh.only_id();
        // Acknowledged now: its line is recent though it is long expired.
        hh.send(ControlMessage::AckSecurityFinding {
            id: old,
            requested_by: by(),
        });
        hh.record("10.0.0.2", NOW);
        let store = FindingStore::open(&hh.dir.store_dir(), NOW + 10).unwrap();
        let loaded = store.load(1, NOW + 10 - 3 * DAY_MS);
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded[0].subjects,
            vec![Subject::Device {
                ip: Some("10.0.0.2".into()),
                mac: None
            }]
        );
    }

    // KAN-215 phase 4: labels go on what is sent, never on what is stored.
    fn labelled(name: &str) -> H {
        let mut hh = h(name);
        hh.sec = hh.sec.with_provenance(true);
        hh
    }

    fn ack(id: &str) -> ControlMessage {
        ControlMessage::AckSecurityFinding {
            id: id.into(),
            requested_by: by(),
        }
    }

    #[test]
    fn a_finding_is_broadcast_labelled_when_the_flag_is_on() {
        let mut hh = labelled("prov-on");
        hh.record("10.0.0.1", NOW);
        let got = hh.broadcasts();
        assert_eq!(got.len(), 1);
        let f = &got[0]["finding"];
        assert_eq!(f["fieldProvenance"]["grade"]["method"], "grade_ladder/1");
        assert_eq!(
            f["confidence"]["fieldProvenance"]["level"]["source"],
            "detector"
        );
    }

    #[test]
    fn a_finding_is_broadcast_unlabelled_when_the_flag_is_off() {
        let mut hh = h("prov-off");
        hh.record("10.0.0.1", NOW);
        let id = hh.only_id();
        assert_eq!(hh.send(ack(&id)), None);
        for b in hh.broadcasts() {
            assert!(!b.to_string().contains("fieldProvenance"), "{b}");
        }
        assert!(!hh
            .send(list())
            .unwrap()
            .to_string()
            .contains("fieldProvenance"));
    }

    #[test]
    fn list_and_detail_replies_label_their_findings() {
        let first = h("prov-replies");
        first.record("10.0.0.1", NOW);
        let id = first.only_id();
        assert_eq!(first.send(ack(&id)), None);
        // Reloaded from the store by a labelled agent.
        let mut hh = open(Dir(first.dir.0.clone()), true, None, NOW);
        std::mem::forget(first.dir);
        hh.sec = hh.sec.with_provenance(true);
        let list = hh.send(list()).unwrap();
        let f = &list["findings"][0];
        assert_eq!(f["id"], id.as_str());
        assert_eq!(
            f["stateChangedBy"]["fieldProvenance"]["via"]["source"],
            "relay"
        );
        let detail = hh
            .send(ControlMessage::GetSecurityFinding { id: id.clone() })
            .unwrap();
        assert_eq!(
            detail["finding"]["fieldProvenance"]["state"]["source"],
            "agent"
        );
        // An ack that changes nothing answers with the finding as it is.
        let unchanged = hh.send(ack(&id)).unwrap();
        assert_eq!(unchanged["type"], "security_finding_detail");
        assert_eq!(
            unchanged["finding"]["fieldProvenance"]["state"]["source"],
            "agent"
        );
    }

    #[test]
    fn the_prune_expired_broadcast_is_labelled() {
        let mut hh = labelled("prov-prune");
        hh.record("10.0.0.1", NOW - 4 * DAY_MS);
        hh.broadcasts();
        hh.sec.prune(NOW);
        let got = hh.broadcasts();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["finding"]["state"], "expired");
        assert_eq!(
            got[0]["finding"]["fieldProvenance"]["state"]["source"],
            "agent"
        );
    }

    #[test]
    fn an_ack_with_the_flag_on_writes_an_unlabelled_store_line() {
        let hh = labelled("prov-store");
        hh.record("10.0.0.1", NOW);
        let id = hh.only_id();
        assert_eq!(hh.send(ack(&id)), None);
        let lines = hh.dir.lines();
        assert!(lines.len() >= 2, "{lines:?}");
        assert!(lines
            .iter()
            .any(|l| l["finding"]["state"] == "acknowledged"));
        for l in &lines {
            assert!(!l.to_string().contains("fieldProvenance"), "{l}");
        }
    }

    #[test]
    fn a_store_line_with_a_map_reads_without_it() {
        let first = h("prov-read");
        first.record("10.0.0.1", NOW);
        let path = first.dir.store_dir().join(FINDINGS_FILE);
        let mut v: Value =
            serde_json::from_str(fs::read_to_string(&path).unwrap().lines().next().unwrap())
                .unwrap();
        v["finding"]["fieldProvenance"] = serde_json::json!({"state": "observed"});
        v["finding"]["confidence"]["fieldProvenance"] = serde_json::json!({"level": "observed"});
        fs::write(&path, format!("{v}\n")).unwrap();
        let hh = open(Dir(first.dir.0.clone()), true, None, NOW);
        std::mem::forget(first.dir);
        let list = hh.send(list()).unwrap();
        assert_eq!(list["findings"].as_array().unwrap().len(), 1);
        assert!(!list.to_string().contains("fieldProvenance"), "{list}");
    }
}
