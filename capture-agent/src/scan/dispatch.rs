//! KAN-402/403: turns the scan controls into replies, broadcasts, audit
//! records and store records. Kept out of `main.rs` so it can be tested without a
//! capture, as `measurement/dispatch.rs`.
//!
//! Replies (`scan_error`) go only to the connection that asked; `scan_job`
//! and `scan_policy_status` go to every client through `events`.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use tokio::sync::broadcast;

use super::audit::{
    AuditFailure, AuditLog, AuditRates, AuditRecord, AuditRequester, AuditSource, RecordKind,
    END_RECORD_SLACK, MAX_REFUSED_DETAIL_BYTES, MAX_REFUSED_TARGETS,
};
use super::jobs::{Job, JobRegistry, MAX_JOBS};
use super::policy_state::{PolicyState, PolicyStatusView};
use super::store::ScanStore;
pub use crate::measurement::dispatch::StartLimiter;
use crate::measurement::State;
pub use crate::scan_policy::authorize::Resolver;
use crate::scan_policy::authorize::{authorize, ScanRequest};
use crate::scan_policy::schema::Policy;
use crate::scan_policy::Rejection;
use crate::wire::{
    encode_event, AgentEvent, ControlMessage, RequestedByJson, ScanAvailability, ScanErrorJson,
    ScanErrorReason, ScanFailureJson, ScanFailureReason, ScanJobDetailJson, ScanJobJson,
    ScanJobListJson, ScanPolicyStatusJson, ScanRatesJson, ScanResultJson, ScanRuleJson,
    StartScanJson,
};

/// Every method a `start_scan` may name (spec phases 2 and 3).
pub const METHODS: [&str; 4] = ["discovery", "liveness", "tcp_connect", "udp"];
/// The methods this build can run. Empty until KAN-404.
pub const RUNNABLE: [&str; 0] = [];
pub const MAX_CLIENT_REF_BYTES: usize = 64;
pub const MAX_SUBJECT_BYTES: usize = 512;
/// Each text field of a `job_refused` record (scope, port set, profile,
/// ticket and each kept target) is cut to this many bytes: a refused
/// request's fields haven't been checked against anything.
pub const MAX_AUDIT_FIELD_BYTES: usize = 255;
const VIAS: [&str; 3] = ["session", "relay-token", "proxy"];
/// `list_scan_jobs` returns at most this many jobs.
pub const MAX_LIST: usize = 100;
/// `get_scan_job` returns at most this many results.
pub const MAX_DETAIL_RESULTS: usize = 1000;
/// Retention when no policy is loaded (the policy's own ceiling).
const DEFAULT_RETENTION_DAYS: u32 = 3;

fn error(
    request: &str,
    reason: ScanErrorReason,
    rule: Option<String>,
    detail: impl Into<String>,
    client_ref: Option<String>,
) -> AgentEvent {
    AgentEvent::ScanError(ScanErrorJson {
        request: request.to_string(),
        reason,
        rule,
        detail: detail.into(),
        client_ref,
    })
}

fn request_name(message: &ControlMessage) -> Option<&'static str> {
    match message {
        ControlMessage::StartScan(_) => Some("start_scan"),
        ControlMessage::CancelScan { .. } => Some("cancel_scan"),
        ControlMessage::ReloadScanPolicy => Some("reload_scan_policy"),
        ControlMessage::ListScanJobs { .. } => Some("list_scan_jobs"),
        ControlMessage::GetScanJob { .. } => Some("get_scan_job"),
        _ => None,
    }
}

/// The reply to a scan control when the agent started without
/// `ACTIVE_SCAN=1`; `None` for any other control.
pub fn handle_disabled(message: &ControlMessage) -> Option<AgentEvent> {
    let request = request_name(message)?;
    let client_ref = match message {
        ControlMessage::StartScan(start) => start.client_ref.clone(),
        _ => None,
    };
    Some(error(
        request,
        ScanErrorReason::ScanDisabled,
        None,
        "the agent was started without ACTIVE_SCAN=1",
        client_ref,
    ))
}

/// The `detail` of a scan control refused because this connection already
/// has `worker::QUEUE` scan controls waiting.
pub const QUEUE_FULL_DETAIL: &str = "too many scan controls waiting on this connection";

/// The reply to a scan control that found this connection's scan queue
/// full; `None` for any other control.
pub fn queue_full(message: &ControlMessage) -> Option<AgentEvent> {
    let request = request_name(message)?;
    let client_ref = match message {
        ControlMessage::StartScan(start) => start.client_ref.clone(),
        _ => None,
    };
    Some(error(
        request,
        ScanErrorReason::RateLimited,
        None,
        QUEUE_FULL_DETAIL,
        client_ref,
    ))
}

/// At most `max` bytes of `text`, cut on a character boundary.
fn truncate(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn state_name(state: State) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Checks `requestedBy`: a known `via`, and a subject only with `proxy`,
/// at most 512 bytes with no control characters.
pub(crate) fn requester(requested_by: Option<RequestedByJson>) -> Result<AuditRequester, String> {
    let Some(by) = requested_by else {
        return Err("requestedBy is required".into());
    };
    if !VIAS.contains(&by.via.as_str()) {
        return Err(format!("unknown requestedBy.via {:?}", by.via));
    }
    if let Some(subject) = &by.subject {
        if by.via != "proxy" {
            return Err("requestedBy.subject is only for via proxy".into());
        }
        if subject.len() > MAX_SUBJECT_BYTES || subject.chars().any(char::is_control) {
            return Err(format!(
                "requestedBy.subject is at most {MAX_SUBJECT_BYTES} bytes with no control characters"
            ));
        }
    }
    Ok(AuditRequester {
        via: by.via,
        subject: by.subject,
    })
}

fn source(policy: &Policy, scope: &str) -> AuditSource {
    AuditSource {
        interface: policy.scope(scope).and_then(|s| s.interface.clone()),
        announced: policy
            .announce()
            .map(|a| a.source_addresses.iter().map(|ip| ip.to_string()).collect())
            .unwrap_or_default(),
    }
}

struct StartFields {
    method: String,
    request: ScanRequest,
    client_ref: Option<String>,
    requester: AuditRequester,
}

/// The policy, audit log, store and jobs behind `ACTIVE_SCAN=1`.
pub struct Scanner {
    policy: PolicyState,
    audit: Result<AuditLog, Rejection>,
    store: Result<ScanStore, Rejection>,
    /// The retention of the last policy that loaded, for prunes while no
    /// policy is loaded: a broken reload must not lengthen it.
    retention_days: AtomicU32,
    agent_start_ms: u64,
    jobs: Mutex<JobRegistry>,
    events: broadcast::Sender<String>,
    /// KAN-215: `PROVENANCE=1`; labels go only on what is sent.
    provenance: bool,
}

impl Scanner {
    /// Loads the newest [`MAX_JOBS`] ended jobs from the store, so jobs
    /// survive a restart.
    pub fn new(
        policy: PolicyState,
        audit: Result<AuditLog, Rejection>,
        store: Result<ScanStore, Rejection>,
        agent_start_ms: u64,
        events: broadcast::Sender<String>,
    ) -> Scanner {
        let mut jobs = JobRegistry::default();
        if let Ok(store) = &store {
            // The store holds only ended jobs; anything else (a hand-edited
            // line) would look cancellable and is left out.
            for json in store.load_jobs(MAX_JOBS) {
                if json.state.is_terminal() && jobs.get(&json.id).is_none() {
                    jobs.insert(Job {
                        audit: AuditRecord {
                            job_id: Some(json.id.clone()),
                            ..AuditRecord::default()
                        },
                        json,
                        reserve: 0,
                        store_reserve: 0,
                    });
                }
            }
        }
        let retention_days = AtomicU32::new(match policy.current() {
            PolicyStatusView::Available { policy, .. } => policy.retention_days(),
            PolicyStatusView::Unavailable(_) => DEFAULT_RETENTION_DAYS,
        });
        Scanner {
            policy,
            audit,
            store,
            retention_days,
            agent_start_ms,
            jobs: Mutex::new(jobs),
            events,
            provenance: false,
        }
    }

    /// KAN-215: labels every job and result this scanner sends.
    pub fn with_provenance(mut self, on: bool) -> Scanner {
        self.provenance = on;
        self
    }

    fn sent_job(&self, job: ScanJobJson) -> ScanJobJson {
        if self.provenance {
            job.labelled()
        } else {
            job
        }
    }

    /// Handles one scan control. Returns the reply for this connection
    /// only; job transitions and policy status reach every client through
    /// `events`. Any other control returns `None`. `resolver` blocks on a
    /// hostname target: call this off the async runtime.
    pub fn handle(
        &self,
        limiter: &mut StartLimiter,
        message: ControlMessage,
        resolver: &dyn Resolver,
        now: Instant,
        now_ms: u64,
    ) -> Option<AgentEvent> {
        let request = request_name(&message)?;
        match message {
            ControlMessage::StartScan(start) => {
                let StartScanJson {
                    method,
                    scope,
                    targets,
                    port_set,
                    profile,
                    ticket,
                    client_ref,
                    requested_by,
                } = *start;
                let invalid = |detail: String, client_ref: Option<String>| {
                    Some(error(
                        request,
                        ScanErrorReason::Invalid,
                        None,
                        detail,
                        client_ref,
                    ))
                };
                if client_ref
                    .as_ref()
                    .is_some_and(|c| c.len() > MAX_CLIENT_REF_BYTES)
                {
                    return invalid(
                        format!("clientRef is at most {MAX_CLIENT_REF_BYTES} bytes"),
                        None,
                    );
                }
                if !METHODS.contains(&method.as_str()) {
                    return invalid(format!("unknown method {method:?}"), client_ref);
                }
                let requester = match requester(requested_by) {
                    Ok(r) => r,
                    Err(detail) => return invalid(detail, client_ref),
                };
                let fields = StartFields {
                    method,
                    request: ScanRequest {
                        scope,
                        targets,
                        port_set,
                        profile,
                        ticket,
                    },
                    client_ref,
                    requester,
                };
                self.start(limiter, fields, resolver, now, now_ms)
            }
            ControlMessage::CancelScan { id } => {
                if let Some(refused) = self.refuse_without_caller_auth(request, None) {
                    return Some(refused);
                }
                self.cancel(&id, now_ms)
            }
            ControlMessage::ReloadScanPolicy => {
                if let Some(refused) = self.refuse_without_caller_auth(request, None) {
                    return Some(refused);
                }
                // A reload writes an audit line, so it shares the start budget.
                if !limiter.admit(now) {
                    return Some(rate_limited(request, None));
                }
                self.reload(now_ms);
                None
            }
            ControlMessage::ListScanJobs { since, limit } => {
                if let Some(refused) = self.refuse_without_caller_auth(request, None) {
                    return Some(refused);
                }
                if !limiter.admit(now) {
                    return Some(rate_limited(request, None));
                }
                Some(self.list(since, limit))
            }
            ControlMessage::GetScanJob { id } => {
                if let Some(refused) = self.refuse_without_caller_auth(request, None) {
                    return Some(refused);
                }
                // It reads the store file: share the budget.
                if !limiter.admit(now) {
                    return Some(rate_limited(request, None));
                }
                Some(self.get(&id))
            }
            _ => None,
        }
    }

    /// Jobs queued at or after `since`, newest first, at most
    /// [`MAX_LIST`]: the reloaded and live jobs in the registry.
    fn list(&self, since: Option<u64>, limit: Option<u32>) -> AgentEvent {
        let limit = limit.map_or(MAX_LIST, |l| (l as usize).min(MAX_LIST));
        let since = since.unwrap_or(0);
        let mut jobs: Vec<ScanJobJson> = self
            .lock_jobs()
            .iter()
            .filter(|j| j.json.queued_at_ms >= since)
            .map(|j| self.sent_job(j.json.clone()))
            .collect();
        // Registry order is insertion order; sort so a reloaded job and a
        // new one compare by when they were queued. Stable, so equal times
        // keep insertion order, newest last before the reverse.
        jobs.sort_by_key(|j| j.queued_at_ms);
        jobs.reverse();
        jobs.truncate(limit);
        AgentEvent::ScanJobList(ScanJobListJson { jobs })
    }

    /// One job and at most [`MAX_DETAIL_RESULTS`] of its stored results.
    fn get(&self, id: &str) -> AgentEvent {
        let Some(job) = self.lock_jobs().get(id).map(|j| j.json.clone()) else {
            return error(
                "get_scan_job",
                ScanErrorReason::NotFound,
                None,
                format!("no scan job {id}"),
                None,
            );
        };
        // A job in the registry means the store opened (starts need it, and
        // reloaded jobs come from it).
        let (results, results_truncated) = match &self.store {
            Ok(store) => store
                .results_for(id, MAX_DETAIL_RESULTS)
                .unwrap_or_else(|e| {
                    eprintln!("capture-agent: scan store not read for {id}: {e}");
                    (Vec::new(), true)
                }),
            // Not expected (starts need the store), but say results may be
            // missing rather than that there are none.
            Err(_) => (Vec::new(), true),
        };
        let results = if self.provenance {
            results.iter().map(ScanResultJson::labelled).collect()
        } else {
            results
        };
        AgentEvent::ScanJobDetail(ScanJobDetailJson {
            job: self.sent_job(job),
            results,
            results_truncated,
        })
    }

    /// The hourly prune: drops store and audit lines, and ended jobs held in
    /// memory, past the retention of the policy in force now. With no policy
    /// loaded it keeps the last loaded policy's retention, or
    /// [`DEFAULT_RETENTION_DAYS`] if none ever loaded. Blocks on file I/O:
    /// call it off the async runtime.
    pub fn prune(&self, now_ms: u64) {
        let retention_days = match self.policy.current() {
            PolicyStatusView::Available { policy, .. } => {
                self.retention_days
                    .store(policy.retention_days(), Ordering::SeqCst);
                policy.retention_days()
            }
            PolicyStatusView::Unavailable(_) => self.retention_days.load(Ordering::SeqCst),
        };
        let cutoff = now_ms.saturating_sub(u64::from(retention_days) * 86_400_000);
        self.lock_jobs().drop_ended_before(cutoff);
        if let Ok(store) = &self.store {
            if let Err(e) = store.prune_now(now_ms, retention_days) {
                eprintln!("capture-agent: scan store not pruned: {e}");
            }
        }
        if let Ok(audit) = &self.audit {
            if let Err(e) = audit.prune_now(now_ms, retention_days) {
                eprintln!("capture-agent: scan audit log not pruned: {e}");
            }
        }
    }

    /// `scan_policy_status` for the policy as it stands.
    pub fn status_event(&self) -> AgentEvent {
        AgentEvent::ScanPolicyStatus(status_json(&self.policy.current()))
    }

    fn refuse_without_caller_auth(
        &self,
        request: &str,
        client_ref: Option<String>,
    ) -> Option<AgentEvent> {
        (!self.policy.caller_auth()).then(|| {
            error(
                request,
                ScanErrorReason::CallerAuthRequired,
                None,
                "the agent was started without RELAY_CALLER_AUTH=1",
                client_ref,
            )
        })
    }

    fn start(
        &self,
        limiter: &mut StartLimiter,
        fields: StartFields,
        resolver: &dyn Resolver,
        now: Instant,
        now_ms: u64,
    ) -> Option<AgentEvent> {
        const REQUEST: &str = "start_scan";
        let client_ref = fields.client_ref.clone();
        // Before anything that writes an audit line, so refusals can't
        // flood the log.
        if !limiter.admit(now) {
            return Some(rate_limited(REQUEST, client_ref));
        }
        if let Some(refused) = self.refuse_without_caller_auth(REQUEST, client_ref.clone()) {
            return Some(refused);
        }
        let (policy, sha256) = match self.policy.current() {
            PolicyStatusView::Available { policy, sha256 } => (policy, sha256),
            PolicyStatusView::Unavailable(r) => {
                return Some(error(
                    REQUEST,
                    ScanErrorReason::PolicyUnavailable,
                    Some(r.rule),
                    r.detail,
                    client_ref,
                ))
            }
        };
        let audit = match &self.audit {
            Ok(audit) if !audit.is_broken() => audit,
            Ok(_) => {
                return Some(audit_unavailable(
                    REQUEST,
                    "an earlier audit write failed; restart the agent",
                    client_ref,
                ))
            }
            Err(r) => return Some(audit_unavailable(REQUEST, r.to_string(), client_ref)),
        };
        let req = &fields.request;
        let base = AuditRecord {
            at: now_ms,
            record: RecordKind::JobStart,
            method: Some(fields.method.clone()),
            scope: Some(req.scope.clone()),
            requested: Some(req.targets.clone()),
            port_set: Some(req.port_set.clone()),
            profile: req.profile.clone(),
            ticket: req.ticket.clone(),
            requested_by: Some(fields.requester.clone()),
            source: Some(source(&policy, &req.scope)),
            policy_sha256: Some(hex(&sha256)),
            ..AuditRecord::default()
        };
        let job = match authorize(&policy, req, resolver) {
            Ok(job) => job,
            Err(r) => {
                // Bounded, and below the soft limit, so a flood of refusals
                // can't leave a real job without room for its records.
                let field = |text: &str| truncate(text, MAX_AUDIT_FIELD_BYTES);
                let refused = AuditRecord {
                    record: RecordKind::JobRefused,
                    scope: Some(field(&req.scope)),
                    port_set: Some(field(&req.port_set)),
                    profile: req.profile.as_deref().map(field),
                    ticket: req.ticket.as_deref().map(field),
                    requested: Some(
                        req.targets
                            .iter()
                            .take(MAX_REFUSED_TARGETS)
                            .map(|t| field(t))
                            .collect(),
                    ),
                    requested_count: (req.targets.len() > MAX_REFUSED_TARGETS)
                        .then_some(req.targets.len()),
                    rule: Some(r.rule.clone()),
                    detail: Some(truncate(&r.detail, MAX_REFUSED_DETAIL_BYTES)),
                    ..base
                };
                if let Err(e) = audit.append_soft(&refused) {
                    eprintln!("capture-agent: scan audit job_refused not written: {e}");
                }
                return Some(error(
                    REQUEST,
                    ScanErrorReason::Rejected,
                    Some(r.rule),
                    r.detail,
                    client_ref,
                ));
            }
        };
        let rates = policy.rates();
        if !self.lock_jobs().has_room() {
            return Some(error(
                REQUEST,
                ScanErrorReason::RateLimited,
                None,
                format!(
                    "{} scan jobs are still queued or running",
                    super::jobs::MAX_JOBS
                ),
                client_ref,
            ));
        }
        let id = self.lock_jobs().next_id(self.agent_start_ms);
        let start_record = AuditRecord {
            job_id: Some(id.clone()),
            effective_count: Some(job.count()),
            profile: Some(job.profile().to_string()),
            ticket: job.ticket().map(str::to_string),
            rates: Some(AuditRates {
                global_pps: rates.global_pps,
                per_host_pps: rates.per_host_pps,
                max_concurrent: rates.max_concurrent,
                profile_per_host_pps: policy
                    .profile(job.profile())
                    .map_or(rates.per_host_pps, |p| p.per_host_pps),
            }),
            ..base
        };
        let json = ScanJobJson {
            id: id.clone(),
            method: fields.method.clone(),
            state: State::Queued,
            scope: job.scope().to_string(),
            requested: job.requested().to_vec(),
            effective_count: job.count(),
            port_set: job.port_set().to_string(),
            profile: job.profile().to_string(),
            ticket: job.ticket().map(str::to_string),
            client_ref: client_ref.clone(),
            failure: None,
            queued_at_ms: now_ms,
            ended_at_ms: None,
            field_provenance: None,
        };
        // Room for the job's store record first: a job that can't be kept
        // isn't started, and nothing is audited for it.
        let reserved = match &self.store {
            Ok(store) => store.reserve_job(&json, now_ms).map(|r| (store, r)),
            Err(r) => Err(r.clone()),
        };
        let (store, store_reserve) = match reserved {
            Ok(pair) => pair,
            Err(r) => {
                return Some(error(
                    REQUEST,
                    ScanErrorReason::StoreFull,
                    Some(r.rule),
                    r.detail,
                    client_ref,
                ))
            }
        };
        let start_len = serde_json::to_vec(&start_record).map_or(0, |v| v.len() as u64);
        let reserve = start_len + END_RECORD_SLACK;
        if let Err(e) = audit.append_reserving(&start_record, reserve) {
            store.release(store_reserve);
            return Some(audit_unavailable(REQUEST, e.to_string(), client_ref));
        }
        // Registered before anyone hears of it, so a cancel that follows the
        // broadcast at once finds the job.
        self.lock_jobs().insert(Job {
            json: json.clone(),
            audit: start_record,
            reserve,
            store_reserve,
        });
        self.broadcast(&json);
        if !RUNNABLE.contains(&fields.method.as_str()) {
            self.end(
                &id,
                State::Failed,
                Some(ScanFailureJson {
                    reason: ScanFailureReason::MethodUnavailable,
                    detail: format!("this build has no {} probes", fields.method),
                    field_provenance: None,
                }),
                now_ms,
            );
        }
        None
    }

    /// Moves a queued or running job to `state`, broadcasts it and writes
    /// its store record, then its `job_end` line. A failed write breaks the log: later starts are
    /// refused until restart.
    fn end(&self, id: &str, state: State, failure: Option<ScanFailureJson>, now_ms: u64) {
        let (json, record, reserve, store_reserve) = {
            let mut jobs = self.lock_jobs();
            let Some(job) = jobs.get_mut(id) else {
                return;
            };
            // Two paths can end a job (its own run and a cancel); only the
            // first writes a job_end and redeems the reservation.
            if job.json.state.is_terminal() {
                return;
            }
            let reserve = std::mem::take(&mut job.reserve);
            let store_reserve = std::mem::take(&mut job.store_reserve);
            job.json.state = state;
            job.json.failure = failure.clone();
            job.json.ended_at_ms = Some(now_ms);
            let record = AuditRecord {
                at: now_ms,
                record: RecordKind::JobEnd,
                state: Some(state_name(state)),
                failure: failure.map(|f| AuditFailure {
                    reason: serde_json::to_value(f.reason)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_default(),
                    detail: f.detail,
                }),
                ..job.audit.clone()
            };
            (job.json.clone(), record, reserve, store_reserve)
        };
        self.broadcast(&json);
        if let Ok(store) = &self.store {
            if let Err(e) = store.write_job_end(&json, now_ms, store_reserve) {
                eprintln!("capture-agent: scan store record not written for {id}: {e}");
            }
        }
        if let Ok(audit) = &self.audit {
            if let Err(e) = audit.append_releasing(&record, reserve) {
                eprintln!("capture-agent: scan audit job_end not written for {id}: {e}");
                audit.mark_broken();
            }
        }
    }

    fn cancel(&self, id: &str, now_ms: u64) -> Option<AgentEvent> {
        let current = self.lock_jobs().get(id).map(|job| job.json.clone());
        match current {
            None => Some(error(
                "cancel_scan",
                ScanErrorReason::NotFound,
                None,
                format!("no scan job {id}"),
                None,
            )),
            Some(json) if json.state.is_terminal() => {
                Some(AgentEvent::ScanJob(self.sent_job(json)))
            }
            Some(_) => {
                self.end(id, State::Cancelled, None, now_ms);
                None
            }
        }
    }

    fn reload(&self, now_ms: u64) {
        let view = self.policy.reload();
        let (outcome, sha) = match &view {
            PolicyStatusView::Available { sha256, .. } => {
                ("available".to_string(), Some(hex(sha256)))
            }
            PolicyStatusView::Unavailable(r) => (format!("unavailable: {}", r.rule), None),
        };
        if let Ok(audit) = &self.audit {
            let record = AuditRecord {
                at: now_ms,
                record: RecordKind::PolicyReload,
                outcome: Some(outcome),
                policy_sha256: sha,
                ..AuditRecord::default()
            };
            if let Err(e) = audit.append_soft(&record) {
                eprintln!("capture-agent: scan audit policy_reload not written: {e}");
            }
        }
        let _ = self
            .events
            .send(encode_event(&AgentEvent::ScanPolicyStatus(status_json(
                &view,
            ))));
    }

    fn broadcast(&self, json: &ScanJobJson) {
        let _ = self.events.send(encode_event(&AgentEvent::ScanJob(
            self.sent_job(json.clone()),
        )));
    }

    fn lock_jobs(&self) -> std::sync::MutexGuard<'_, JobRegistry> {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn audit_for_test(&self) -> &AuditLog {
        self.audit.as_ref().expect("an open audit log")
    }

    #[cfg(test)]
    pub(crate) fn store_for_test(&self) -> &ScanStore {
        self.store.as_ref().expect("an open store")
    }

    #[cfg(test)]
    pub(crate) fn job_count(&self) -> usize {
        self.lock_jobs().len()
    }

    /// A queued job with no start record, for cancel tests: jobs this build
    /// creates fail at once, so none is ever left queued otherwise.
    #[cfg(test)]
    pub(crate) fn register_queued_for_test(&self, message: &ControlMessage) -> String {
        let ControlMessage::StartScan(start) = message else {
            panic!("start_scan only");
        };
        let StartScanJson {
            method,
            scope,
            targets,
            port_set,
            ..
        } = start.as_ref();
        let id = self.lock_jobs().next_id(self.agent_start_ms);
        let json = ScanJobJson {
            id: id.clone(),
            method: method.clone(),
            state: State::Queued,
            scope: scope.clone(),
            requested: targets.clone(),
            effective_count: 1,
            port_set: port_set.clone(),
            profile: "normal".into(),
            ticket: None,
            client_ref: None,
            failure: None,
            queued_at_ms: self.agent_start_ms,
            ended_at_ms: None,
            field_provenance: None,
        };
        self.lock_jobs().insert(Job {
            json: json.clone(),
            audit: AuditRecord {
                job_id: Some(id.clone()),
                ..AuditRecord::default()
            },
            reserve: 0,
            store_reserve: 0,
        });
        self.broadcast(&json);
        id
    }
}

fn rate_limited(request: &str, client_ref: Option<String>) -> AgentEvent {
    error(
        request,
        ScanErrorReason::RateLimited,
        None,
        crate::measurement::dispatch::RATE_LIMITED_DETAIL,
        client_ref,
    )
}

fn audit_unavailable(
    request: &str,
    detail: impl Into<String>,
    client_ref: Option<String>,
) -> AgentEvent {
    error(
        request,
        ScanErrorReason::AuditUnavailable,
        None,
        detail,
        client_ref,
    )
}

fn status_json(view: &PolicyStatusView) -> ScanPolicyStatusJson {
    match view {
        PolicyStatusView::Unavailable(r) => ScanPolicyStatusJson::unavailable(ScanRuleJson {
            rule: r.rule.clone(),
            detail: r.detail.clone(),
        }),
        PolicyStatusView::Available { policy, .. } => {
            let rates = policy.rates();
            ScanPolicyStatusJson {
                state: ScanAvailability::Available,
                reason: None,
                scopes: Some(policy.scopes().iter().map(|s| s.name.clone()).collect()),
                port_sets: Some(policy.port_set_names()),
                profiles: Some(policy.profile_names()),
                max_addresses_per_job: Some(policy.max_addresses_per_job()),
                rates: Some(ScanRatesJson {
                    global_pps: rates.global_pps,
                    per_host_pps: rates.per_host_pps,
                    max_concurrent: rates.max_concurrent,
                }),
                require_ticket: Some(policy.require_ticket()),
                methods: Some(RUNNABLE.iter().map(|m| m.to_string()).collect()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::store::MAX_STORE_BYTES;
    use crate::scan_policy::Rejection;
    use crate::wire::{
        ControlMessage, RequestedByJson, ScanPortJson, ScanPortState, ScanResultJson, ScanTransport,
    };
    use serde_json::Value;
    use std::fs;
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use tokio::sync::broadcast;

    const EXAMPLE: &[u8] = include_bytes!("../../../docs/examples/scan-policy.json");
    const NOW_MS: u64 = 1_765_700_000_000;
    const START_MS: u64 = 1_765_600_000_000;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("scan-dispatch-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }
        fn policy(&self, bytes: &[u8]) -> PathBuf {
            let path = self.0.join("scan-policy.json");
            let _ = fs::remove_file(&path);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
        fn audit_dir(&self) -> PathBuf {
            self.0.join("scan")
        }
        fn audit_lines(&self) -> Vec<Value> {
            match fs::read_to_string(self.audit_dir().join(crate::scan::audit::AUDIT_FILE)) {
                Ok(text) => text
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect(),
                Err(_) => Vec::new(),
            }
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Fixed(Vec<IpAddr>);
    impl Resolver for Fixed {
        fn resolve(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    fn resolver() -> Fixed {
        Fixed(vec!["192.168.1.20".parse().unwrap()])
    }

    struct Harness {
        dir: Dir,
        scanner: Scanner,
        rx: broadcast::Receiver<String>,
    }

    fn harness_with(name: &str, caller_auth: bool, cap: Option<u64>) -> Harness {
        harness_caps(name, caller_auth, cap, None)
    }

    fn harness_caps(
        name: &str,
        caller_auth: bool,
        cap: Option<u64>,
        store_cap: Option<u64>,
    ) -> Harness {
        let dir = Dir::new(name);
        dir.policy(EXAMPLE);
        let (scanner, rx) = scanner_over(&dir, caller_auth, cap, store_cap, START_MS);
        Harness { dir, scanner, rx }
    }

    /// A scanner over `dir`'s policy, audit log and store, as an agent
    /// started at `start_ms` would build it.
    fn scanner_over(
        dir: &Dir,
        caller_auth: bool,
        cap: Option<u64>,
        store_cap: Option<u64>,
        start_ms: u64,
    ) -> (Scanner, broadcast::Receiver<String>) {
        let policy = PolicyState::load(Ok(dir.0.join("scan-policy.json")), caller_auth);
        let audit = match cap {
            Some(cap) => AuditLog::open_with_cap(&dir.audit_dir(), 3, NOW_MS, cap),
            None => AuditLog::open(&dir.audit_dir(), 3, NOW_MS),
        };
        let store = ScanStore::open_with_cap(
            &dir.audit_dir(),
            3,
            NOW_MS,
            store_cap.unwrap_or(MAX_STORE_BYTES),
        );
        let (tx, rx) = broadcast::channel(512);
        (Scanner::new(policy, audit, store, start_ms, tx), rx)
    }

    fn harness(name: &str) -> Harness {
        harness_with(name, true, None)
    }

    fn requester() -> Option<RequestedByJson> {
        Some(RequestedByJson {
            via: "proxy".into(),
            subject: Some("CN=ops-laptop".into()),
        })
    }

    fn start(method: &str, targets: &[&str]) -> ControlMessage {
        ControlMessage::StartScan(Box::new(StartScanJson {
            method: method.into(),
            scope: "home-lan".into(),
            targets: targets.iter().map(|t| t.to_string()).collect(),
            port_set: "top100".into(),
            profile: None,
            ticket: Some("CHG-1".into()),
            client_ref: Some("ui-1".into()),
            requested_by: requester(),
        }))
    }

    impl Harness {
        fn send(&self, limiter: &mut StartLimiter, message: ControlMessage) -> Option<Value> {
            self.scanner
                .handle(limiter, message, &resolver(), Instant::now(), NOW_MS)
                .map(|event| serde_json::to_value(&event).unwrap())
        }
        fn once(&self, message: ControlMessage) -> Option<Value> {
            self.send(&mut StartLimiter::new(), message)
        }
        fn broadcasts(&mut self) -> Vec<Value> {
            let mut out = Vec::new();
            while let Ok(line) = self.rx.try_recv() {
                out.push(serde_json::from_str(&line).unwrap());
            }
            out
        }
    }

    fn reason(reply: &Option<Value>) -> &str {
        reply.as_ref().expect("a reply")["reason"].as_str().unwrap()
    }

    #[test]
    fn every_job_has_start_and_end_audit_records() {
        let mut h = harness("audit-pair");
        assert_eq!(h.once(start("tcp_connect", &["192.168.1.0/28"])), None);
        let jobs = h.broadcasts();
        let id = jobs[0]["id"].as_str().unwrap().to_string();
        let lines = h.dir.audit_lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0]["record"], "job_start");
        assert_eq!(lines[1]["record"], "job_end");
        for line in &lines {
            assert_eq!(line["jobId"], id.as_str());
            assert_eq!(line["scope"], "home-lan");
            assert_eq!(line["method"], "tcp_connect");
            assert_eq!(line["portSet"], "top100");
            assert_eq!(line["ticket"], "CHG-1");
            assert_eq!(line["requested"][0], "192.168.1.0/28");
            // The example policy excludes 192.168.1.1 from the /28.
            assert_eq!(line["effectiveCount"], 15);
            assert_eq!(line["requestedBy"]["via"], "proxy");
            assert_eq!(line["requestedBy"]["subject"], "CN=ops-laptop");
            assert_eq!(line["source"]["interface"], "en0");
            assert_eq!(line["source"]["announced"][0], "192.168.1.10");
            assert_eq!(line["rates"]["globalPps"], 100);
            assert_eq!(line["rates"]["maxConcurrent"], 64);
            assert_eq!(line["policySha256"].as_str().unwrap().len(), 64);
        }
        assert_eq!(lines[1]["state"], "failed");
        assert_eq!(lines[1]["failure"]["reason"], "method_unavailable");
    }

    #[test]
    fn authorized_start_goes_queued_then_failed_method_unavailable() {
        let mut h = harness("lifecycle");
        h.once(start("discovery", &["192.168.1.7"]));
        let jobs = h.broadcasts();
        assert_eq!(jobs.len(), 2, "{jobs:?}");
        assert_eq!(jobs[0]["type"], "scan_job");
        assert_eq!(jobs[0]["state"], "queued");
        assert!(jobs[0].get("failure").is_none());
        assert_eq!(jobs[1]["state"], "failed");
        assert_eq!(jobs[1]["failure"]["reason"], "method_unavailable");
        assert_eq!(
            jobs[1]["failure"]["detail"],
            "this build has no discovery probes"
        );
        assert_eq!(jobs[0]["id"], jobs[1]["id"]);
        assert_eq!(jobs[0]["id"], format!("sj-{START_MS}-0"));
        assert_eq!(jobs[1]["clientRef"], "ui-1");
        assert_eq!(jobs[1]["effectiveCount"], 1);
    }

    #[test]
    fn hostname_targets_resolve_through_the_given_resolver() {
        let mut h = harness("hostname");
        h.once(start("discovery", &["printer.lab"]));
        assert_eq!(h.broadcasts()[0]["effectiveCount"], 1);
    }

    #[test]
    fn out_of_scope_start_is_rejected_with_rule_and_audited_as_refused() {
        let mut h = harness("refused");
        let reply = h.once(start("discovery", &["10.0.0.1"]));
        assert_eq!(reason(&reply), "rejected");
        let reply = reply.unwrap();
        let rule = reply["rule"].as_str().expect("rule named").to_string();
        assert_eq!(reply["request"], "start_scan");
        assert_eq!(reply["clientRef"], "ui-1");
        assert!(h.broadcasts().is_empty(), "no job");
        let lines = h.dir.audit_lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["record"], "job_refused");
        assert_eq!(lines[0]["rule"], rule.as_str());
        assert!(lines[0].get("jobId").is_none());
        assert_eq!(lines[0]["requestedBy"]["subject"], "CN=ops-laptop");
    }

    #[test]
    fn unknown_method_is_invalid_and_not_audited() {
        let mut h = harness("method");
        let reply = h.once(start("syn_flood", &["192.168.1.7"]));
        assert_eq!(reason(&reply), "invalid");
        assert!(h.broadcasts().is_empty());
        assert!(h.dir.audit_lines().is_empty());
    }

    #[test]
    fn missing_requested_by_is_invalid() {
        let h = harness("no-requester");
        let mut message = start("discovery", &["192.168.1.7"]);
        if let ControlMessage::StartScan(start) = &mut message {
            start.requested_by = None;
        }
        assert_eq!(reason(&h.once(message)), "invalid");
        assert!(h.dir.audit_lines().is_empty());
    }

    fn with_requester(via: &str, subject: Option<String>) -> ControlMessage {
        let mut message = start("discovery", &["192.168.1.7"]);
        if let ControlMessage::StartScan(start) = &mut message {
            start.requested_by = Some(RequestedByJson {
                via: via.into(),
                subject,
            });
        }
        message
    }

    #[test]
    fn session_via_with_subject_is_invalid() {
        let h = harness("session-subject");
        assert_eq!(
            reason(&h.once(with_requester("session", Some("CN=x".into())))),
            "invalid"
        );
        assert_eq!(reason(&h.once(with_requester("nobody", None))), "invalid");
    }

    #[test]
    fn subject_over_512_bytes_is_invalid() {
        let h = harness("long-subject");
        assert_eq!(
            reason(&h.once(with_requester("proxy", Some("C".repeat(513))))),
            "invalid"
        );
        assert_eq!(
            reason(&h.once(with_requester("proxy", Some("CN=a\nb".into())))),
            "invalid"
        );
        assert_eq!(h.once(with_requester("proxy", Some("C".repeat(512)))), None);
    }

    #[test]
    fn client_ref_over_64_bytes_is_invalid() {
        let h = harness("client-ref");
        let mut message = start("discovery", &["192.168.1.7"]);
        if let ControlMessage::StartScan(start) = &mut message {
            start.client_ref = Some("x".repeat(65));
        }
        assert_eq!(reason(&h.once(message)), "invalid");
    }

    #[test]
    fn caller_auth_off_refuses_every_scan_control() {
        let mut h = harness_with("no-auth", false, None);
        for message in [
            start("discovery", &["192.168.1.7"]),
            ControlMessage::CancelScan {
                id: format!("sj-{START_MS}-0"),
            },
            ControlMessage::ReloadScanPolicy,
        ] {
            assert_eq!(reason(&h.once(message)), "caller_auth_required");
        }
        assert!(h.broadcasts().is_empty());
        assert!(h.dir.audit_lines().is_empty());
    }

    #[test]
    fn missing_policy_start_is_policy_unavailable_with_rule() {
        let dir = Dir::new("no-policy");
        let policy = PolicyState::load(Ok(dir.0.join("nope.json")), true);
        let audit = AuditLog::open(&dir.audit_dir(), 3, NOW_MS);
        let store = ScanStore::open(&dir.audit_dir(), 3, NOW_MS);
        let (tx, _rx) = broadcast::channel(8);
        let scanner = Scanner::new(policy, audit, store, START_MS, tx);
        let reply = scanner
            .handle(
                &mut StartLimiter::new(),
                start("discovery", &["192.168.1.7"]),
                &resolver(),
                Instant::now(),
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap())
            .unwrap();
        assert_eq!(reply["reason"], "policy_unavailable");
        assert_eq!(reply["rule"], "policy.file");
    }

    #[test]
    fn flag_off_handler_replies_scan_disabled_for_each_control() {
        for (message, request) in [
            (start("discovery", &[]), "start_scan"),
            (ControlMessage::CancelScan { id: "x".into() }, "cancel_scan"),
            (ControlMessage::ReloadScanPolicy, "reload_scan_policy"),
        ] {
            let reply = serde_json::to_value(handle_disabled(&message).unwrap()).unwrap();
            assert_eq!(reply["reason"], "scan_disabled");
            assert_eq!(reply["request"], request);
        }
        assert!(handle_disabled(&ControlMessage::Pause).is_none());
    }

    #[test]
    fn queue_full_reply_is_rate_limited_and_echoes_client_ref() {
        let reply = serde_json::to_value(queue_full(&start("discovery", &[])).unwrap()).unwrap();
        assert_eq!(reply["reason"], "rate_limited");
        assert_eq!(reply["request"], "start_scan");
        assert_eq!(reply["clientRef"], "ui-1");
        assert_eq!(reply["detail"], QUEUE_FULL_DETAIL);
        assert!(queue_full(&ControlMessage::Pause).is_none());
    }

    #[test]
    fn ninth_start_in_a_second_is_rate_limited_without_an_audit_line() {
        let h = harness("rate");
        let mut limiter = StartLimiter::new();
        let now = Instant::now();
        for _ in 0..8 {
            assert_eq!(
                h.scanner
                    .handle(
                        &mut limiter,
                        start("discovery", &["10.0.0.1"]),
                        &resolver(),
                        now,
                        NOW_MS
                    )
                    .map(|e| serde_json::to_value(&e).unwrap()["reason"].clone()),
                Some(Value::from("rejected"))
            );
        }
        let before = h.dir.audit_lines().len();
        let reply = h
            .scanner
            .handle(
                &mut limiter,
                start("discovery", &["10.0.0.1"]),
                &resolver(),
                now,
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap());
        assert_eq!(reason(&reply), "rate_limited");
        assert_eq!(h.dir.audit_lines().len(), before);
        // A reload shares the budget: each one writes an audit line.
        let reply = h
            .scanner
            .handle(
                &mut limiter,
                ControlMessage::ReloadScanPolicy,
                &resolver(),
                now,
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap());
        assert_eq!(reason(&reply), "rate_limited");
        let later = now + Duration::from_secs(1);
        assert!(h
            .scanner
            .handle(
                &mut limiter,
                start("discovery", &["10.0.0.1"]),
                &resolver(),
                later,
                NOW_MS
            )
            .is_some());
    }

    #[test]
    fn start_record_unwritable_means_no_job() {
        let mut h = harness_with("no-start", true, Some(0));
        let reply = h.once(start("discovery", &["192.168.1.7"]));
        assert_eq!(reason(&reply), "audit_unavailable");
        assert!(h.broadcasts().is_empty(), "no job without its start record");
    }

    #[test]
    fn audit_dir_that_failed_to_open_refuses_starts() {
        let dir = Dir::new("audit-open");
        let policy = PolicyState::load(Ok(dir.policy(EXAMPLE)), true);
        let (tx, _rx) = broadcast::channel(8);
        let scanner = Scanner::new(
            policy,
            Err(Rejection::new("audit.dir", "HOME is not set")),
            ScanStore::open(&dir.audit_dir(), 3, NOW_MS),
            START_MS,
            tx,
        );
        let reply = scanner
            .handle(
                &mut StartLimiter::new(),
                start("discovery", &["192.168.1.7"]),
                &resolver(),
                Instant::now(),
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap());
        assert_eq!(reason(&reply), "audit_unavailable");
    }

    #[test]
    fn end_record_failure_breaks_the_log_and_refuses_later_starts() {
        let mut h = harness("no-end");
        h.scanner.audit_for_test().fail_writes_after(1);
        assert_eq!(h.once(start("discovery", &["192.168.1.7"])), None);
        let jobs = h.broadcasts();
        assert_eq!(
            jobs.last().unwrap()["state"],
            "failed",
            "the job still ends"
        );
        assert_eq!(h.dir.audit_lines().len(), 1);
        let reply = h.once(start("discovery", &["192.168.1.7"]));
        assert_eq!(reason(&reply), "audit_unavailable");
    }

    /// Bytes of the one `job_start` line a start writes, measured on an
    /// uncapped log.
    fn start_line_len(name: &str) -> u64 {
        let h = harness(&format!("measure-{name}"));
        h.once(start("discovery", &["192.168.1.7"]));
        let text =
            fs::read_to_string(h.dir.audit_dir().join(crate::scan::audit::AUDIT_FILE)).unwrap();
        text.lines().next().unwrap().len() as u64 + 1
    }

    #[test]
    fn a_start_without_room_for_its_end_is_refused() {
        let mut h = harness_with("no-room", true, Some(start_line_len("no-room") + 10));
        assert_eq!(
            reason(&h.once(start("discovery", &["192.168.1.7"]))),
            "audit_unavailable"
        );
        assert!(h.broadcasts().is_empty());
        assert!(h.dir.audit_lines().is_empty());
    }

    #[test]
    fn an_end_record_redeems_its_start_reservation() {
        let start = start_line_len("redeem");
        let cap = start + start + crate::scan::audit::END_RECORD_SLACK;
        let h = harness_with("redeem", true, Some(cap));
        assert_eq!(h.once(self::start("discovery", &["192.168.1.7"])), None);
        let lines = h.dir.audit_lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[1]["record"], "job_end");
        assert!(!h.scanner.audit_for_test().is_broken());
    }

    #[test]
    fn refused_record_truncates_each_text_field() {
        let h = harness("refused-fields");
        let huge = "x".repeat(100_000);
        let message = ControlMessage::StartScan(Box::new(StartScanJson {
            method: "discovery".into(),
            scope: huge.clone(),
            targets: vec![huge.clone()],
            port_set: huge.clone(),
            profile: Some(huge.clone()),
            ticket: Some(huge.clone()),
            client_ref: None,
            requested_by: requester(),
        }));
        assert_eq!(reason(&h.once(message)), "rejected");
        let line = &h.dir.audit_lines()[0];
        for key in ["scope", "portSet", "profile", "ticket"] {
            let value = line[key].as_str().unwrap_or_default();
            assert!(
                value.len() <= MAX_AUDIT_FIELD_BYTES,
                "{key}: {}",
                value.len()
            );
        }
        assert!(line["requested"][0].as_str().unwrap().len() <= MAX_AUDIT_FIELD_BYTES);
        let text = serde_json::to_string(line).unwrap();
        assert!(text.len() < 8 * 1024, "record is {} bytes", text.len());
    }

    #[test]
    fn refusal_flood_cannot_lock_out_jobs() {
        let mut h = harness_with("flood", true, Some(64 * 1024));
        let long: Vec<String> = (0..200)
            .map(|i| format!("10.{}.{}.1", i / 250, i % 250))
            .collect();
        let long: Vec<&str> = long.iter().map(String::as_str).collect();
        for _ in 0..400 {
            assert_eq!(reason(&h.once(start("discovery", &long))), "rejected");
        }
        let refused = h.dir.audit_lines().len();
        assert!(
            refused > 0 && refused < 400,
            "refusals stopped being written: {refused}"
        );
        assert_eq!(h.once(start("discovery", &["192.168.1.7"])), None);
        let jobs = h.broadcasts();
        assert_eq!(jobs.len(), 2, "a job still starts and ends: {jobs:?}");
        let lines = h.dir.audit_lines();
        assert_eq!(lines[lines.len() - 2]["record"], "job_start");
        assert_eq!(lines[lines.len() - 1]["record"], "job_end");
    }

    #[test]
    fn refused_record_keeps_the_first_16_targets_and_the_count() {
        let h = harness("refused-size");
        let many: Vec<String> = (0..40).map(|i| format!("10.0.0.{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        h.once(start("discovery", &many));
        let line = &h.dir.audit_lines()[0];
        assert_eq!(line["record"], "job_refused");
        assert_eq!(line["requested"].as_array().unwrap().len(), 16);
        assert_eq!(line["requested"][0], "10.0.0.0");
        assert_eq!(line["requestedCount"], 40);
        assert!(line["detail"].as_str().unwrap().len() <= 512);
    }

    #[test]
    fn cancel_of_ended_job_replies_its_state() {
        let mut h = harness("cancel-ended");
        h.once(start("discovery", &["192.168.1.7"]));
        let id = h.broadcasts()[0]["id"].as_str().unwrap().to_string();
        let lines_before = h.dir.audit_lines().len();
        let reply = h
            .once(ControlMessage::CancelScan { id: id.clone() })
            .unwrap();
        assert_eq!(reply["type"], "scan_job");
        assert_eq!(reply["id"], id.as_str());
        assert_eq!(reply["state"], "failed");
        assert_eq!(h.dir.audit_lines().len(), lines_before);
    }

    #[test]
    fn cancel_of_unknown_id_is_not_found() {
        let h = harness("cancel-unknown");
        let reply = h.once(ControlMessage::CancelScan {
            id: "sj-1-99".into(),
        });
        assert_eq!(reason(&reply), "not_found");
    }

    #[test]
    fn cancel_of_queued_job_ends_it_cancelled_with_an_end_record() {
        let mut h = harness("cancel-queued");
        let id = h
            .scanner
            .register_queued_for_test(&start("discovery", &["192.168.1.7"]));
        h.broadcasts();
        assert_eq!(h.once(ControlMessage::CancelScan { id: id.clone() }), None);
        let jobs = h.broadcasts();
        assert_eq!(jobs[0]["state"], "cancelled");
        let lines = h.dir.audit_lines();
        let end = lines.last().unwrap();
        assert_eq!(end["record"], "job_end");
        assert_eq!(end["state"], "cancelled");
        assert_eq!(end["jobId"], id.as_str());
    }

    #[test]
    fn a_job_ends_once_even_if_two_paths_end_it() {
        let mut h = harness("end-once");
        let id = h
            .scanner
            .register_queued_for_test(&start("discovery", &["192.168.1.7"]));
        h.broadcasts();
        h.scanner.end(&id, State::Cancelled, None, NOW_MS);
        h.scanner.end(
            &id,
            State::Failed,
            Some(ScanFailureJson {
                reason: ScanFailureReason::MethodUnavailable,
                detail: "x".into(),
                field_provenance: None,
            }),
            NOW_MS,
        );
        let ends: Vec<Value> = h
            .dir
            .audit_lines()
            .into_iter()
            .filter(|l| l["record"] == "job_end")
            .collect();
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0]["state"], "cancelled");
        let jobs = h.broadcasts();
        assert_eq!(jobs.len(), 1, "one transition broadcast: {jobs:?}");
    }

    #[test]
    fn a_registry_full_of_live_jobs_refuses_new_starts() {
        let h = harness("live-full");
        for _ in 0..MAX_JOBS {
            h.scanner
                .register_queued_for_test(&start("discovery", &["192.168.1.7"]));
        }
        let before = h.dir.audit_lines().len();
        let reply = h.once(start("discovery", &["192.168.1.7"]));
        assert_eq!(reason(&reply), "rate_limited");
        assert_eq!(h.scanner.job_count(), MAX_JOBS, "no live job was dropped");
        assert_eq!(h.dir.audit_lines().len(), before, "nothing written");
    }

    #[test]
    fn reload_records_policy_reload_and_broadcasts_status() {
        let mut h = harness("reload");
        h.broadcasts();
        assert_eq!(h.once(ControlMessage::ReloadScanPolicy), None);
        let events = h.broadcasts();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "scan_policy_status");
        assert_eq!(events[0]["state"], "available");
        let lines = h.dir.audit_lines();
        assert_eq!(lines[0]["record"], "policy_reload");
        assert_eq!(lines[0]["outcome"], "available");
        fs::write(h.dir.0.join("scan-policy.json"), b"{").unwrap();
        h.once(ControlMessage::ReloadScanPolicy);
        assert_eq!(h.broadcasts()[0]["state"], "unavailable");
        assert_eq!(
            h.dir.audit_lines()[1]["outcome"],
            "unavailable: policy.schema"
        );
    }

    #[test]
    fn status_event_summarizes_the_policy() {
        let h = harness("status");
        let status = serde_json::to_value(h.scanner.status_event()).unwrap();
        assert_eq!(status["type"], "scan_policy_status");
        assert_eq!(status["state"], "available");
        assert_eq!(status["scopes"][0], "home-lan");
        assert_eq!(status["maxAddressesPerJob"], 1024);
        assert_eq!(status["rates"]["perHostPps"], 5);
        assert_eq!(status["requireTicket"], false);
        assert_eq!(status["methods"], Value::Array(vec![]));
        let port_sets: Vec<&str> = status["portSets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            port_sets.contains(&"top100") && port_sets.contains(&"web"),
            "{port_sets:?}"
        );
        assert!(!port_sets.contains(&"all"), "all needs allow_all_ports");
        let profiles = status["profiles"].as_array().unwrap();
        assert!(profiles.contains(&Value::from("slow")));
        let off = harness_with("status-off", false, None);
        let status = serde_json::to_value(off.scanner.status_event()).unwrap();
        assert_eq!(status["state"], "unavailable");
        assert_eq!(status["reason"]["rule"], "agent.caller_auth");
    }

    #[test]
    fn records_name_the_policy_hash_they_ran_under() {
        let h = harness("hash");
        h.once(start("discovery", &["192.168.1.7"]));
        let mut edited = EXAMPLE.to_vec();
        edited.push(b'\n');
        h.dir.policy(&edited);
        h.once(ControlMessage::ReloadScanPolicy);
        h.once(start("discovery", &["192.168.1.7"]));
        let lines = h.dir.audit_lines();
        let starts: Vec<&Value> = lines
            .iter()
            .filter(|l| l["record"] == "job_start")
            .collect();
        assert_eq!(starts.len(), 2);
        assert_ne!(starts[0]["policySha256"], starts[1]["policySha256"]);
    }

    #[test]
    fn registry_keeps_at_most_256_jobs() {
        let h = harness("bound");
        for _ in 0..(MAX_JOBS + 5) {
            h.once(start("discovery", &["192.168.1.7"]));
        }
        assert_eq!(h.scanner.job_count(), MAX_JOBS);
        let first = format!("sj-{START_MS}-0");
        assert_eq!(
            reason(&h.once(ControlMessage::CancelScan { id: first })),
            "not_found"
        );
    }

    fn ids(reply: &Option<Value>) -> Vec<String> {
        reply.as_ref().expect("a reply")["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| j["id"].as_str().unwrap().to_string())
            .collect()
    }

    fn list(limit: Option<u32>) -> ControlMessage {
        ControlMessage::ListScanJobs { since: None, limit }
    }

    #[test]
    fn ended_jobs_survive_a_restart() {
        let h = harness("restart");
        assert!(h.once(start("tcp_connect", &["192.168.1.20"])).is_none());
        let before = ids(&h.once(list(None)));
        assert_eq!(before.len(), 1);
        let (restarted, _rx) = scanner_over(&h.dir, true, None, None, START_MS + 1);
        let after = restarted
            .handle(
                &mut StartLimiter::new(),
                list(None),
                &resolver(),
                Instant::now(),
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap());
        assert_eq!(ids(&after), before);
        let job = &after.unwrap()["jobs"][0];
        assert_eq!(job["state"], "failed");
        assert_eq!(job["queuedAtMs"], NOW_MS);
        assert_eq!(job["endedAtMs"], NOW_MS);
        // A cancel on it says it ended, and writes nothing.
        let audit_before = h.dir.audit_lines().len();
        let reply = restarted
            .handle(
                &mut StartLimiter::new(),
                ControlMessage::CancelScan {
                    id: before[0].clone(),
                },
                &resolver(),
                Instant::now(),
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap())
            .unwrap();
        assert_eq!(reply["type"], "scan_job");
        assert_eq!(reply["state"], "failed");
        assert_eq!(h.dir.audit_lines().len(), audit_before);
    }

    #[test]
    fn restarted_agent_issues_distinct_job_ids() {
        let h = harness("restart-ids");
        h.once(start("tcp_connect", &["192.168.1.20"]));
        let first = ids(&h.once(list(None)));
        // Even an agent restarted within the same millisecond.
        let (restarted, _rx) = scanner_over(&h.dir, true, None, None, START_MS);
        restarted.handle(
            &mut StartLimiter::new(),
            start("tcp_connect", &["192.168.1.20"]),
            &resolver(),
            Instant::now(),
            NOW_MS,
        );
        let both = restarted
            .handle(
                &mut StartLimiter::new(),
                list(None),
                &resolver(),
                Instant::now(),
                NOW_MS,
            )
            .map(|e| serde_json::to_value(&e).unwrap());
        let both = ids(&both);
        assert_eq!(both.len(), 2);
        assert_ne!(both[0], both[1]);
        assert_eq!(both[1], first[0]);
    }

    #[test]
    fn a_full_store_refuses_starts_with_store_full_and_writes_no_audit_start() {
        let mut h = harness_caps("store-full", true, None, Some(16));
        let reply = h.once(start("tcp_connect", &["192.168.1.20"]));
        assert_eq!(reason(&reply), "store_full");
        assert_eq!(reply.as_ref().unwrap()["rule"], "store.full");
        assert_eq!(reply.as_ref().unwrap()["clientRef"], "ui-1");
        assert!(
            h.dir
                .audit_lines()
                .iter()
                .all(|l| l["record"] != "job_start"),
            "{:?}",
            h.dir.audit_lines()
        );
        assert_eq!(h.scanner.job_count(), 0);
        assert!(h.broadcasts().is_empty());
    }

    #[test]
    fn a_store_that_failed_to_open_refuses_starts_and_lists_nothing() {
        let dir = Dir::new("store-open");
        let policy = PolicyState::load(Ok(dir.policy(EXAMPLE)), true);
        let (tx, _rx) = broadcast::channel(8);
        let scanner = Scanner::new(
            policy,
            AuditLog::open(&dir.audit_dir(), 3, NOW_MS),
            Err(Rejection::new("store.file", "store.jsonl is a symlink")),
            START_MS,
            tx,
        );
        let send = |m| {
            scanner
                .handle(
                    &mut StartLimiter::new(),
                    m,
                    &resolver(),
                    Instant::now(),
                    NOW_MS,
                )
                .map(|e| serde_json::to_value(&e).unwrap())
        };
        let reply = send(start("tcp_connect", &["192.168.1.20"]));
        assert_eq!(reason(&reply), "store_full");
        assert_eq!(reply.unwrap()["rule"], "store.file");
        assert!(ids(&send(list(None))).is_empty());
    }

    #[test]
    fn a_failed_audit_start_gives_back_the_store_reservation() {
        let h = harness_with("store-release", true, None);
        h.scanner.audit_for_test().fail_writes_after(0);
        assert_eq!(
            reason(&h.once(start("tcp_connect", &["192.168.1.20"]))),
            "audit_unavailable"
        );
        assert_eq!(h.scanner.store_for_test().reserved_for_test(), 0);
    }

    #[test]
    fn list_scan_jobs_is_newest_first_and_clamped_to_100() {
        let h = harness("list");
        for _ in 0..101 {
            assert!(h.once(start("tcp_connect", &["192.168.1.20"])).is_none());
        }
        let all = ids(&h.once(list(Some(500))));
        assert_eq!(all.len(), 100);
        assert_eq!(all[0], format!("sj-{START_MS}-100"), "newest first");
        assert_eq!(all[99], format!("sj-{START_MS}-1"));
        assert_eq!(ids(&h.once(list(Some(3)))).len(), 3);
        assert_eq!(ids(&h.once(list(None))).len(), 100);
        let future = h.once(ControlMessage::ListScanJobs {
            since: Some(NOW_MS + 1),
            limit: None,
        });
        assert!(ids(&future).is_empty());
    }

    fn result(job_id: &str, n: usize) -> ScanResultJson {
        ScanResultJson {
            job_id: job_id.into(),
            host: format!("192.168.1.{}", n % 250),
            ports: vec![ScanPortJson {
                port: 22,
                transport: ScanTransport::Tcp,
                state: ScanPortState::Open,
                evidence: "connected".into(),
                field_provenance: None,
            }],
            at: NOW_MS,
            field_provenance: None,
        }
    }

    #[test]
    fn get_scan_job_returns_results_and_truncation() {
        let h = harness("get");
        h.once(start("tcp_connect", &["192.168.1.20"]));
        let id = ids(&h.once(list(None)))[0].clone();
        let store = h.scanner.store_for_test();
        store
            .append_result(&result("sj-other-0", 0), NOW_MS)
            .unwrap();
        for n in 0..2 {
            store.append_result(&result(&id, n), NOW_MS).unwrap();
        }
        let reply = h
            .once(ControlMessage::GetScanJob { id: id.clone() })
            .unwrap();
        assert_eq!(reply["type"], "scan_job_detail");
        assert_eq!(reply["job"]["id"], id);
        assert_eq!(reply["results"].as_array().unwrap().len(), 2);
        assert_eq!(reply["resultsTruncated"], false);
        for n in 2..1001 {
            store.append_result(&result(&id, n), NOW_MS).unwrap();
        }
        let reply = h.once(ControlMessage::GetScanJob { id }).unwrap();
        assert_eq!(reply["results"].as_array().unwrap().len(), 1000);
        assert_eq!(reply["resultsTruncated"], true);
    }

    #[test]
    fn get_scan_job_unknown_is_not_found() {
        let h = harness("get-unknown");
        let reply = h.once(ControlMessage::GetScanJob {
            id: "sj-1-99".into(),
        });
        assert_eq!(reason(&reply), "not_found");
        assert_eq!(reply.unwrap()["request"], "get_scan_job");
    }

    #[test]
    fn prune_uses_the_current_policy_retention() {
        let h = harness("prune");
        let two_days_ago = NOW_MS - 2 * 86_400_000;
        h.scanner
            .store_for_test()
            .append_result(&result("sj-old-0", 0), two_days_ago)
            .unwrap();
        h.scanner
            .audit_for_test()
            .append(&AuditRecord {
                at: two_days_ago,
                record: RecordKind::JobRefused,
                ..AuditRecord::default()
            })
            .unwrap();
        h.scanner.prune(NOW_MS);
        assert!(
            h.scanner
                .store_for_test()
                .results_for("sj-old-0", 10)
                .unwrap()
                .0
                .len()
                == 1
        );
        let mut policy: Value = serde_json::from_slice(EXAMPLE).unwrap();
        policy["retention_days"] = 1.into();
        h.dir.policy(&serde_json::to_vec(&policy).unwrap());
        assert!(h.once(ControlMessage::ReloadScanPolicy).is_none());
        h.scanner.prune(NOW_MS);
        assert!(h
            .scanner
            .store_for_test()
            .results_for("sj-old-0", 10)
            .unwrap()
            .0
            .is_empty());
        assert!(h
            .dir
            .audit_lines()
            .iter()
            .all(|l| l["at"].as_u64().unwrap() >= NOW_MS - 86_400_000));
    }

    #[test]
    fn read_controls_need_caller_auth_and_the_flag() {
        for (message, request) in [
            (list(None), "list_scan_jobs"),
            (
                ControlMessage::GetScanJob {
                    id: "sj-1-0".into(),
                },
                "get_scan_job",
            ),
        ] {
            let off = handle_disabled(&message).map(|e| serde_json::to_value(&e).unwrap());
            assert_eq!(reason(&off), "scan_disabled");
            assert_eq!(off.unwrap()["request"], request);
            let h = harness_with(&format!("read-auth-{request}"), false, None);
            let reply = h.once(message);
            assert_eq!(reason(&reply), "caller_auth_required");
        }
    }

    #[test]
    fn prune_drops_ended_jobs_past_retention_from_memory() {
        let h = harness("prune-jobs");
        let two_days_ago = NOW_MS - 2 * 86_400_000;
        h.scanner.handle(
            &mut StartLimiter::new(),
            start("tcp_connect", &["192.168.1.20"]),
            &resolver(),
            Instant::now(),
            two_days_ago,
        );
        let live = h
            .scanner
            .register_queued_for_test(&start("tcp_connect", &["192.168.1.20"]));
        h.scanner.prune(NOW_MS);
        assert_eq!(ids(&h.once(list(None))).len(), 2, "inside three days");
        let mut policy: Value = serde_json::from_slice(EXAMPLE).unwrap();
        policy["retention_days"] = 1.into();
        h.dir.policy(&serde_json::to_vec(&policy).unwrap());
        assert!(h.once(ControlMessage::ReloadScanPolicy).is_none());
        h.scanner.prune(NOW_MS);
        assert_eq!(
            ids(&h.once(list(None))),
            vec![live],
            "the ended job is gone; a live one is never dropped"
        );
    }

    #[test]
    fn a_failed_reload_keeps_the_last_good_retention() {
        let h = harness("prune-broken-reload");
        let mut policy: Value = serde_json::from_slice(EXAMPLE).unwrap();
        policy["retention_days"] = 1.into();
        h.dir.policy(&serde_json::to_vec(&policy).unwrap());
        assert!(h.once(ControlMessage::ReloadScanPolicy).is_none());
        h.scanner.prune(NOW_MS);
        h.dir.policy(b"not json");
        assert!(h.once(ControlMessage::ReloadScanPolicy).is_none());
        let two_days_ago = NOW_MS - 2 * 86_400_000;
        h.scanner
            .store_for_test()
            .append_result(&result("sj-old-0", 0), two_days_ago)
            .unwrap();
        h.scanner.prune(NOW_MS);
        assert!(
            h.scanner
                .store_for_test()
                .results_for("sj-old-0", 10)
                .unwrap()
                .0
                .is_empty(),
            "a broken policy must not lengthen retention back to 3 days"
        );
    }

    // KAN-215 phase 4: labels go on what is sent, never on what is stored.
    fn labelled_scanner(dir: &Dir, start_ms: u64) -> (Scanner, broadcast::Receiver<String>) {
        let (scanner, rx) = scanner_over(dir, true, None, None, start_ms);
        (scanner.with_provenance(true), rx)
    }

    fn store_text(dir: &Dir) -> String {
        fs::read_to_string(dir.audit_dir().join(crate::scan::store::STORE_FILE)).unwrap()
    }

    #[test]
    fn a_job_is_broadcast_labelled_when_the_flag_is_on() {
        let dir = Dir::new("prov-on");
        dir.policy(EXAMPLE);
        let (scanner, mut rx) = labelled_scanner(&dir, START_MS);
        let h = Harness {
            dir,
            scanner,
            rx: rx.resubscribe(),
        };
        assert_eq!(h.once(start("tcp_connect", &["192.168.1.20"])), None);
        let mut jobs = Vec::new();
        while let Ok(line) = rx.try_recv() {
            jobs.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        assert!(!jobs.is_empty());
        for j in &jobs {
            assert_eq!(j["fieldProvenance"]["state"]["source"], "agent", "{j}");
        }
        let failed = jobs.last().unwrap();
        assert_eq!(
            failed["failure"]["fieldProvenance"]["reason"]["source"],
            "agent"
        );
    }

    #[test]
    fn a_job_is_broadcast_unlabelled_when_the_flag_is_off() {
        let mut h = harness("prov-off");
        assert_eq!(h.once(start("tcp_connect", &["192.168.1.20"])), None);
        for line in h.broadcasts() {
            assert!(!line.to_string().contains("fieldProvenance"), "{line}");
        }
    }

    #[test]
    fn store_lines_never_carry_provenance() {
        let dir = Dir::new("prov-store");
        dir.policy(EXAMPLE);
        let (scanner, rx) = labelled_scanner(&dir, START_MS);
        let h = Harness { dir, scanner, rx };
        assert_eq!(h.once(start("tcp_connect", &["192.168.1.20"])), None);
        h.scanner
            .store_for_test()
            .append_result(&result(&format!("sj-{START_MS}-0"), 0), NOW_MS)
            .unwrap();
        let text = store_text(&h.dir);
        assert!(text.contains("\"kind\":\"job\""), "{text}");
        assert!(!text.contains("fieldProvenance"), "{text}");
    }

    #[test]
    fn a_job_list_reply_labels_reloaded_jobs() {
        let dir = Dir::new("prov-reload");
        dir.policy(EXAMPLE);
        {
            let (scanner, rx) = scanner_over(&dir, true, None, None, START_MS);
            let h = Harness {
                dir: Dir(dir.0.clone()),
                scanner,
                rx,
            };
            assert_eq!(h.once(start("tcp_connect", &["192.168.1.20"])), None);
            std::mem::forget(h.dir);
        }
        let (scanner, rx) = labelled_scanner(&dir, START_MS + 1);
        let h = Harness { dir, scanner, rx };
        let reply = h.once(list(None)).unwrap();
        let job = &reply["jobs"][0];
        assert_eq!(job["id"], format!("sj-{START_MS}-0"));
        assert_eq!(
            job["fieldProvenance"]["effectiveCount"]["method"],
            "scan_scope/1"
        );
        assert_eq!(
            job["failure"]["fieldProvenance"]["detail"]["source"],
            "agent"
        );
        let id = job["id"].as_str().unwrap().to_string();
        h.scanner
            .store_for_test()
            .append_result(&result(&id, 0), NOW_MS)
            .unwrap();
        let detail = h
            .once(ControlMessage::GetScanJob { id: id.clone() })
            .unwrap();
        assert_eq!(detail["job"]["fieldProvenance"]["state"]["source"], "agent");
        assert_eq!(
            detail["results"][0]["ports"][0]["fieldProvenance"]["state"]["method"],
            "port_state/1"
        );
        let cancelled = h.once(ControlMessage::CancelScan { id }).unwrap();
        assert_eq!(cancelled["fieldProvenance"]["state"]["source"], "agent");
    }
}
