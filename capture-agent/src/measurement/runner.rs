//! KAN-226 (spec "Limits", "Lifecycle"): runs measurements. It owns the
//! queue (4 running, 16 queued), hard deadlines, cancellation within 1 s
//! and the move into the store. Probe code implements `Measurement` and
//! never manages its own lifecycle.
//!
//! Deadlines use `tokio::time::Instant` (monotonic): a wall-clock step never
//! stretches or shrinks one. Epoch milliseconds are for reporting only.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, watch};
use tokio::time::Instant;

use super::session::{
    validate_target, AddressFamily, Failure, FailureReason, Provenance, Sample, Session, SessionId,
    State,
};
use super::store::Store;

pub const MAX_RUNNING: usize = 4;
pub const MAX_QUEUED: usize = 16;

/// One kind of active measurement. `run` returns a `Send` future so the
/// runner can spawn it; the runner races it against the deadline and
/// cancellation, so a kind needs to honour `cancel` only to stop probing
/// promptly, not for correctness.
pub trait Measurement: Send + Sync + 'static {
    const KIND: &'static str;
    const VERSION: u16;
    const MAX_DEADLINE: Duration;

    /// Checks the target and parameters and returns the effective
    /// parameters. Sends nothing.
    fn validate(
        &self,
        target: IpAddr,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, Failure>;

    /// Probes, pushing each sample to `sink` as measured, and returns the
    /// summary.
    fn run(
        &self,
        target: IpAddr,
        effective: serde_json::Value,
        sink: SampleSink,
        cancel: CancelToken,
    ) -> impl Future<Output = Result<serde_json::Value, Failure>> + Send + 'static;
}

#[derive(Debug, Clone, PartialEq)]
pub enum RunnerEvent {
    State {
        id: SessionId,
        kind: &'static str,
        state: State,
        failure: Option<Failure>,
        client_ref: Option<String>,
    },
    Sample {
        id: SessionId,
        sample: Sample,
    },
    Summary {
        id: SessionId,
        summary: serde_json::Value,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    Cancelled,
    AlreadyFinished(State),
    NotFound,
}

#[derive(Clone)]
pub struct CancelToken(watch::Receiver<bool>);

impl CancelToken {
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once the session is cancelled.
    pub async fn cancelled(&mut self) {
        let _ = self.0.wait_for(|c| *c).await;
    }
}

/// Where a running kind sends its samples: appended to the session in the
/// store and published as `RunnerEvent::Sample`.
#[derive(Clone)]
pub struct SampleSink {
    id: SessionId,
    store: Arc<Mutex<Store>>,
    events: broadcast::Sender<RunnerEvent>,
}

impl SampleSink {
    pub fn push(&self, value: serde_json::Value) {
        let now = epoch_ms();
        let mut sample = None;
        self.store.lock().unwrap().update(&self.id, now, |s| {
            if let Some(seq) = s.push_sample(value, now) {
                sample = s.samples.get(seq as usize).cloned();
            }
        });
        if let Some(sample) = sample {
            let _ = self.events.send(RunnerEvent::Sample {
                id: self.id.clone(),
                sample,
            });
        }
    }
}

pub fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

type Launch = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Sched {
    running: usize,
    queue: VecDeque<(SessionId, Launch)>,
    cancels: HashMap<SessionId, watch::Sender<bool>>,
    client_refs: HashMap<SessionId, Option<String>>,
}

struct Inner {
    store: Arc<Mutex<Store>>,
    events: broadcast::Sender<RunnerEvent>,
    sched: Mutex<Sched>,
    agent_start_ms: u64,
}

#[derive(Clone)]
pub struct Runner {
    inner: Arc<Inner>,
}

impl Runner {
    pub fn new(
        store: Arc<Mutex<Store>>,
        events: broadcast::Sender<RunnerEvent>,
        agent_start_ms: u64,
    ) -> Runner {
        Runner {
            inner: Arc::new(Inner {
                store,
                events,
                sched: Mutex::default(),
                agent_start_ms,
            }),
        }
    }

    pub fn store(&self) -> &Arc<Mutex<Store>> {
        &self.inner.store
    }

    /// Starts a measurement and always returns its ID: a refusal (bad
    /// target, `validate` failure, full queue) is recorded as a `failed`
    /// session so it is visible, not silent.
    pub fn start<K: Measurement>(
        &self,
        kind: K,
        target_raw: &str,
        params: serde_json::Value,
        deadline: Option<Duration>,
        requested_by: Option<String>,
        client_ref: Option<String>,
    ) -> SessionId {
        let now = epoch_ms();
        let mut session = Session::new(
            K::KIND,
            K::VERSION,
            target_raw,
            params.clone(),
            now,
            Provenance::new(self.inner.agent_start_ms, requested_by),
        );
        let id = session.id.clone();
        self.inner
            .sched
            .lock()
            .unwrap()
            .client_refs
            .insert(id.clone(), client_ref);

        let checked = validate_target(target_raw).and_then(|target| {
            session.target_resolved = Some(target);
            session.address_family = Some(if target.is_ipv4() {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            });
            kind.validate(target, &params).map(|eff| (target, eff))
        });
        let (target, effective) = match checked {
            Ok(ok) => ok,
            Err(failure) => return self.refuse(session, failure, now),
        };
        session.params_effective = Some(effective.clone());
        let deadline = deadline.unwrap_or(K::MAX_DEADLINE).min(K::MAX_DEADLINE);

        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut sched = self.inner.sched.lock().unwrap();
            if sched.running >= MAX_RUNNING && sched.queue.len() >= MAX_QUEUED {
                drop(sched);
                return self.refuse(
                    session,
                    Failure::new(FailureReason::LocalError, "queue full"),
                    now,
                );
            }
            sched.cancels.insert(id.clone(), cancel_tx);
        }
        self.inner.store.lock().unwrap().insert(session, now);
        // No lock is held here: emit_state takes the scheduler lock itself.
        self.emit_state(&id, K::KIND, State::Queued, None);

        let me = self.clone();
        let launch_id = id.clone();
        let launch: Launch = Box::new(move || {
            me.launch(
                kind,
                launch_id,
                target,
                effective,
                deadline,
                CancelToken(cancel_rx),
            )
        });
        let mut sched = self.inner.sched.lock().unwrap();
        if sched.running < MAX_RUNNING {
            sched.running += 1;
            drop(sched);
            launch();
        } else {
            sched.queue.push_back((id.clone(), launch));
        }
        id
    }

    /// Cancels a queued or running session. A finished one is left alone.
    pub fn cancel(&self, id: &SessionId) -> CancelOutcome {
        let state = match self.inner.store.lock().unwrap().get(id) {
            None => return CancelOutcome::NotFound,
            Some(s) => s.state,
        };
        if state.is_terminal() {
            return CancelOutcome::AlreadyFinished(state);
        }
        let mut sched = self.inner.sched.lock().unwrap();
        if let Some(pos) = sched.queue.iter().position(|(q, _)| q == id) {
            sched.queue.remove(pos);
            sched.cancels.remove(id);
            drop(sched);
            self.finish(id, State::Cancelled, None, None);
            return CancelOutcome::Cancelled;
        }
        if let Some(tx) = sched.cancels.get(id) {
            let _ = tx.send(true);
        }
        CancelOutcome::Cancelled
    }

    fn refuse(&self, session: Session, failure: Failure, now: u64) -> SessionId {
        let id = session.id.clone();
        let kind = session.kind;
        self.inner.store.lock().unwrap().insert(session, now);
        self.emit_state(&id, kind, State::Queued, None);
        self.finish(&id, State::Failed, Some(failure), None);
        id
    }

    fn launch<K: Measurement>(
        &self,
        kind: K,
        id: SessionId,
        target: IpAddr,
        effective: serde_json::Value,
        deadline: Duration,
        cancel: CancelToken,
    ) {
        let me = self.clone();
        tokio::spawn(async move {
            let started = epoch_ms();
            me.inner.store.lock().unwrap().update(&id, started, |s| {
                let _ = s.transition(State::Running, None, started);
                s.deadline_at_ms = Some(started + deadline.as_millis() as u64);
            });
            me.emit_state(&id, K::KIND, State::Running, None);

            let sink = SampleSink {
                id: id.clone(),
                store: me.inner.store.clone(),
                events: me.inner.events.clone(),
            };
            let mut watcher = cancel.clone();
            let until = Instant::now() + deadline;
            let outcome = tokio::select! {
                r = kind.run(target, effective, sink, cancel) => match r {
                    Ok(summary) => (State::Completed, None, Some(summary)),
                    Err(f) => (State::Failed, Some(f), None),
                },
                _ = tokio::time::sleep_until(until) => {
                    let has_samples = me.inner.store.lock().unwrap().get(&id).is_some_and(|s| !s.samples.is_empty());
                    (if has_samples { State::Partial } else { State::TimedOut }, None, None)
                }
                _ = watcher.cancelled() => (State::Cancelled, None, None),
            };
            me.finish(&id, outcome.0, outcome.1, outcome.2);
            me.next();
        });
    }

    /// Frees a running slot and launches the oldest queued session.
    fn next(&self) {
        let mut sched = self.inner.sched.lock().unwrap();
        sched.running -= 1;
        if let Some((_, launch)) = sched.queue.pop_front() {
            sched.running += 1;
            drop(sched);
            launch();
        }
    }

    fn finish(
        &self,
        id: &SessionId,
        state: State,
        failure: Option<Failure>,
        summary: Option<serde_json::Value>,
    ) {
        let now = epoch_ms();
        let mut kind = "";
        self.inner.store.lock().unwrap().update(id, now, |s| {
            kind = s.kind;
            s.summary = summary.clone();
            let _ = s.transition(state, failure.clone(), now);
        });
        if let Some(summary) = summary {
            let _ = self.inner.events.send(RunnerEvent::Summary {
                id: id.clone(),
                summary,
            });
        }
        self.emit_state(id, kind, state, failure);
        let mut sched = self.inner.sched.lock().unwrap();
        sched.cancels.remove(id);
        sched.client_refs.remove(id);
    }

    fn emit_state(
        &self,
        id: &SessionId,
        kind: &'static str,
        state: State,
        failure: Option<Failure>,
    ) {
        let client_ref = self
            .inner
            .sched
            .lock()
            .unwrap()
            .client_refs
            .get(id)
            .cloned()
            .flatten();
        let _ = self.inner.events.send(RunnerEvent::State {
            id: id.clone(),
            kind,
            state,
            failure,
            client_ref,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measurement::{FailureReason, State};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::{advance, sleep, Instant};

    /// A scripted kind: each step sleeps, then pushes a sample. With `hang`
    /// it never returns after the script.
    #[derive(Clone)]
    struct Fake {
        steps: Vec<Duration>,
        hang: bool,
        runs: Arc<AtomicUsize>,
    }

    impl Fake {
        fn new(steps: Vec<Duration>, hang: bool) -> Fake {
            Fake {
                steps,
                hang,
                runs: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl Measurement for Fake {
        const KIND: &'static str = "fake";
        const VERSION: u16 = 1;
        const MAX_DEADLINE: Duration = Duration::from_secs(45);

        fn validate(
            &self,
            _target: IpAddr,
            params: &serde_json::Value,
        ) -> Result<serde_json::Value, Failure> {
            Ok(params.clone())
        }

        fn run(
            &self,
            _target: IpAddr,
            _effective: serde_json::Value,
            sink: SampleSink,
            _cancel: CancelToken,
        ) -> impl Future<Output = Result<serde_json::Value, Failure>> + Send + 'static {
            let me = self.clone();
            async move {
                me.runs.fetch_add(1, Ordering::SeqCst);
                for (i, d) in me.steps.iter().enumerate() {
                    sleep(*d).await;
                    sink.push(serde_json::json!({ "i": i }));
                }
                if me.hang {
                    std::future::pending::<()>().await;
                }
                Ok(serde_json::json!({ "done": true }))
            }
        }
    }

    fn runner() -> (Runner, broadcast::Receiver<RunnerEvent>) {
        let (tx, rx) = broadcast::channel(4096);
        (
            Runner::new(Arc::new(Mutex::new(Store::default_limits())), tx, 0),
            rx,
        )
    }

    async fn terminal(
        rx: &mut broadcast::Receiver<RunnerEvent>,
        id: &SessionId,
    ) -> (State, Instant) {
        loop {
            if let RunnerEvent::State { id: got, state, .. } = rx.recv().await.unwrap() {
                if &got == id && state.is_terminal() {
                    return (state, Instant::now());
                }
            }
        }
    }

    fn session(r: &Runner, id: &SessionId) -> Session {
        r.store().lock().unwrap().get(id).cloned().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn validate_failure_sends_nothing() {
        let (r, _rx) = runner();
        let fake = Fake::new(vec![], false);
        let id = r.start(
            fake.clone(),
            "example.com",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        let s = session(&r, &id);
        assert_eq!(s.state, State::Failed);
        assert_eq!(s.failure.unwrap().reason, FailureReason::InvalidConfig);
        assert!(s.samples.is_empty());
        sleep(Duration::from_millis(10)).await;
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_without_samples_is_timed_out() {
        let (r, mut rx) = runner();
        let t0 = Instant::now();
        let id = r.start(
            Fake::new(vec![], true),
            "127.0.0.1",
            serde_json::json!({}),
            Some(Duration::from_secs(2)),
            None,
            None,
        );
        let (state, at) = terminal(&mut rx, &id).await;
        assert_eq!(state, State::TimedOut);
        let took = at - t0;
        assert!(
            took >= Duration::from_millis(1_900) && took <= Duration::from_millis(2_100),
            "{took:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_after_samples_is_partial() {
        let (r, mut rx) = runner();
        let id = r.start(
            Fake::new(vec![Duration::from_millis(100)], true),
            "127.0.0.1",
            serde_json::json!({}),
            Some(Duration::from_secs(2)),
            None,
            None,
        );
        assert_eq!(terminal(&mut rx, &id).await.0, State::Partial);
        assert_eq!(session(&r, &id).samples.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_during_a_slow_probe_is_prompt() {
        let (r, mut rx) = runner();
        let t0 = Instant::now();
        let id = r.start(
            Fake::new(
                vec![Duration::from_millis(100), Duration::from_secs(10)],
                false,
            ),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        sleep(Duration::from_millis(500)).await;
        assert_eq!(r.cancel(&id), CancelOutcome::Cancelled);
        let (state, at) = terminal(&mut rx, &id).await;
        assert_eq!(state, State::Cancelled);
        assert!(at - t0 <= Duration::from_millis(1_500));
        assert_eq!(session(&r, &id).samples.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_twice_reports_already_finished() {
        let (r, mut rx) = runner();
        let id = r.start(
            Fake::new(vec![], true),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        sleep(Duration::from_millis(10)).await;
        assert_eq!(r.cancel(&id), CancelOutcome::Cancelled);
        terminal(&mut rx, &id).await;
        assert_eq!(
            r.cancel(&id),
            CancelOutcome::AlreadyFinished(State::Cancelled)
        );
        assert_eq!(
            r.cancel(&SessionId("ms-0-999999".into())),
            CancelOutcome::NotFound
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fifth_waits_twenty_first_is_refused() {
        let (r, _rx) = runner();
        let ids: Vec<_> = (0..21)
            .map(|_| {
                r.start(
                    Fake::new(vec![], true),
                    "127.0.0.1",
                    serde_json::json!({}),
                    None,
                    None,
                    None,
                )
            })
            .collect();
        sleep(Duration::from_millis(10)).await;
        let states: Vec<_> = ids.iter().map(|id| session(&r, id).state).collect();
        assert_eq!(
            states.iter().filter(|s| **s == State::Running).count(),
            MAX_RUNNING
        );
        assert_eq!(
            states.iter().filter(|s| **s == State::Queued).count(),
            MAX_QUEUED
        );
        let last = session(&r, &ids[20]);
        assert_eq!(last.state, State::Failed);
        let f = last.failure.unwrap();
        assert_eq!(
            (f.reason, f.detail.as_str()),
            (FailureReason::LocalError, "queue full")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn queued_session_starts_when_a_slot_frees_and_can_be_cancelled() {
        let (r, mut rx) = runner();
        let first: Vec<_> = (0..MAX_RUNNING)
            .map(|_| {
                r.start(
                    Fake::new(vec![Duration::from_secs(3)], false),
                    "127.0.0.1",
                    serde_json::json!({}),
                    None,
                    None,
                    None,
                )
            })
            .collect();
        let queued = r.start(
            Fake::new(vec![], false),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        let dropped = r.start(
            Fake::new(vec![], false),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        assert_eq!(r.cancel(&dropped), CancelOutcome::Cancelled);
        assert_eq!(session(&r, &dropped).state, State::Cancelled);
        terminal(&mut rx, &first[0]).await;
        assert_eq!(terminal(&mut rx, &queued).await.0, State::Completed);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_counts_from_start_not_queue() {
        let (r, mut rx) = runner();
        let blockers: Vec<_> = (0..MAX_RUNNING)
            .map(|_| {
                r.start(
                    Fake::new(vec![Duration::from_secs(3)], false),
                    "127.0.0.1",
                    serde_json::json!({}),
                    None,
                    None,
                    None,
                )
            })
            .collect();
        let id = r.start(
            Fake::new(vec![], true),
            "127.0.0.1",
            serde_json::json!({}),
            Some(Duration::from_secs(2)),
            None,
            None,
        );
        assert!(session(&r, &id).started_at_ms.is_none());
        let t0 = Instant::now();
        terminal(&mut rx, &blockers[0]).await;
        let (state, at) = terminal(&mut rx, &id).await;
        assert_eq!(state, State::TimedOut);
        assert!(
            at - t0 >= Duration::from_millis(4_900),
            "deadline started only once running"
        );
        let s = session(&r, &id);
        assert_eq!(s.deadline_at_ms.unwrap() - s.started_at_ms.unwrap(), 2_000);
    }

    #[tokio::test(start_paused = true)]
    async fn requested_deadline_is_clamped_to_kind_max() {
        let (r, _rx) = runner();
        let id = r.start(
            Fake::new(vec![], true),
            "127.0.0.1",
            serde_json::json!({}),
            Some(Duration::from_secs(100)),
            None,
            None,
        );
        sleep(Duration::from_millis(10)).await;
        let s = session(&r, &id);
        assert_eq!(s.deadline_at_ms.unwrap() - s.started_at_ms.unwrap(), 45_000);
    }

    #[tokio::test(start_paused = true)]
    async fn deadlines_use_monotonic_time() {
        // Paused tokio time moves only by advance(); the wall clock is not
        // consulted for the deadline, so a session ends exactly when tokio
        // time reaches it, whatever SystemTime does meanwhile.
        let (r, mut rx) = runner();
        let id = r.start(
            Fake::new(vec![], true),
            "127.0.0.1",
            serde_json::json!({}),
            Some(Duration::from_secs(1)),
            None,
            None,
        );
        sleep(Duration::from_millis(10)).await;
        advance(Duration::from_millis(900)).await;
        assert_eq!(session(&r, &id).state, State::Running);
        assert_eq!(terminal(&mut rx, &id).await.0, State::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn events_carry_client_ref_and_end_with_summary() {
        let (r, mut rx) = runner();
        let id = r.start(
            Fake::new(vec![Duration::from_millis(1)], false),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            Some("abc".into()),
        );
        let mut seen = Vec::new();
        loop {
            let e = rx.recv().await.unwrap();
            match &e {
                RunnerEvent::State {
                    client_ref, state, ..
                } => {
                    assert_eq!(client_ref.as_deref(), Some("abc"));
                    seen.push(format!("state:{state:?}"));
                    if state.is_terminal() {
                        break;
                    }
                }
                RunnerEvent::Sample { .. } => seen.push("sample".into()),
                RunnerEvent::Summary { .. } => seen.push("summary".into()),
            }
        }
        assert_eq!(
            seen,
            [
                "state:Queued",
                "state:Running",
                "sample",
                "summary",
                "state:Completed"
            ]
        );
        assert_eq!(
            session(&r, &id).summary,
            Some(serde_json::json!({ "done": true }))
        );
    }
}
