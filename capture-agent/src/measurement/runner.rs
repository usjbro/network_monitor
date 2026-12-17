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

    /// KAN-215: sets `fieldProvenance` on one sample value, in place (a
    /// value may hold rows that carry their own maps). No default: every
    /// kind says how its values were produced.
    fn label_sample(value: &mut serde_json::Value);

    /// KAN-215: as `label_sample`, for the summary.
    fn label_summary(summary: &mut serde_json::Value);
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
        /// The session's kind, so a sample can be labelled (KAN-215).
        kind: &'static str,
        sample: Sample,
    },
    Summary {
        id: SessionId,
        kind: &'static str,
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
/// store and published as `RunnerEvent::Sample`. Once the session has ended
/// a push is ignored, so a kind's leftover task can't change the record.
#[derive(Clone)]
pub struct SampleSink {
    id: SessionId,
    kind: &'static str,
    store: Arc<Mutex<Store>>,
    events: broadcast::Sender<RunnerEvent>,
}

impl SampleSink {
    pub fn push(&self, value: serde_json::Value) {
        let sample = self
            .store
            .lock()
            .unwrap()
            .push_sample(&self.id, value, epoch_ms());
        if let Some(sample) = sample {
            let _ = self.events.send(RunnerEvent::Sample {
                id: self.id.clone(),
                kind: self.kind,
                sample,
            });
        }
    }
}

/// A cancel sender and its token, for tests that drive a kind's probe loop
/// without a runner.
#[cfg(test)]
pub(crate) fn cancel_pair() -> (watch::Sender<bool>, CancelToken) {
    let (tx, rx) = watch::channel(false);
    (tx, CancelToken(rx))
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

/// Reads the capture interface's name and `interfaceEpoch` right now.
type CaptureInterfaceFn = dyn Fn() -> Option<(String, u64)> + Send + Sync;

struct Inner {
    store: Arc<Mutex<Store>>,
    events: broadcast::Sender<RunnerEvent>,
    sched: Mutex<Sched>,
    agent_start_ms: u64,
    capture_interface: Option<Box<CaptureInterfaceFn>>,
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
                capture_interface: None,
            }),
        }
    }

    /// Every session records the capture interface and its epoch as they
    /// are when it is created, for correlation; a later switch doesn't
    /// change the record. Call before the runner is cloned or used.
    pub fn with_capture_interface(
        mut self,
        read: impl Fn() -> Option<(String, u64)> + Send + Sync + 'static,
    ) -> Runner {
        Arc::get_mut(&mut self.inner)
            .expect("with_capture_interface is called before the runner is shared")
            .capture_interface = Some(Box::new(read));
        self
    }

    /// A receiver for every runner event from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<RunnerEvent> {
        self.inner.events.subscribe()
    }

    pub fn store(&self) -> &Arc<Mutex<Store>> {
        &self.inner.store
    }

    /// Starts a measurement and always returns its ID: a refusal (bad
    /// target, bad deadline, `validate` failure, full queue) is recorded as
    /// a `failed` session so it is visible, not silent.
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
        session.capture_interface = self
            .inner
            .capture_interface
            .as_ref()
            .and_then(|read| read());
        let id = session.id.clone();
        self.inner
            .sched
            .lock()
            .unwrap()
            .client_refs
            .insert(id.clone(), client_ref);

        let checked = match deadline {
            Some(d) if d.is_zero() => Err(Failure::new(
                FailureReason::InvalidConfig,
                "deadline must be above zero",
            )),
            _ => validate_target(target_raw).and_then(|target| {
                session.target_resolved = Some(target);
                session.address_family = Some(if target.is_ipv4() {
                    AddressFamily::Ipv4
                } else {
                    AddressFamily::Ipv6
                });
                kind.validate(target, &params).map(|eff| (target, eff))
            }),
        };
        let checked = checked.map(|(target, eff)| {
            session.params_effective = Some(eff.clone());
            (target, eff)
        });
        // Every session is stored and announced as queued first, so a
        // refusal reads queued -> failed like any other session.
        self.inner.store.lock().unwrap().insert(session, now);
        self.emit_state(&id, K::KIND, State::Queued, None);
        let (target, effective) = match checked {
            Ok(ok) => ok,
            Err(failure) => {
                self.finish(&id, State::Failed, Some(failure), None);
                return id;
            }
        };
        let deadline = deadline.unwrap_or(K::MAX_DEADLINE).min(K::MAX_DEADLINE);

        // Check and reserve capacity in one critical section, so concurrent
        // starts can't overfill the queue.
        let (cancel_tx, cancel_rx) = watch::channel(false);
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
            sched.cancels.insert(id.clone(), cancel_tx);
            drop(sched);
            launch();
        } else if sched.queue.len() < MAX_QUEUED {
            sched.cancels.insert(id.clone(), cancel_tx);
            sched.queue.push_back((id.clone(), launch));
        } else {
            drop(sched);
            self.finish(
                &id,
                State::Failed,
                Some(Failure::new(FailureReason::LocalError, "queue full")),
                None,
            );
        }
        id
    }

    /// Cancels a queued or running session. A finished one is left alone and
    /// reported as it is, even if it finished while this call ran.
    pub fn cancel(&self, id: &SessionId) -> CancelOutcome {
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
            return CancelOutcome::Cancelled;
        }
        drop(sched);
        match self.inner.store.lock().unwrap().get(id) {
            Some(s) => CancelOutcome::AlreadyFinished(s.state),
            None => CancelOutcome::NotFound,
        }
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

            // A cancel accepted before this task first ran wins outright:
            // no probe is started.
            if cancel.is_cancelled() {
                me.finish(&id, State::Cancelled, None, None);
                me.next();
                return;
            }
            let sink = SampleSink {
                id: id.clone(),
                kind: K::KIND,
                store: me.inner.store.clone(),
                events: me.inner.events.clone(),
            };
            let mut watcher = cancel.clone();
            // The probe runs in its own task so a panic in it is caught as a
            // JoinError (and the slot still frees), and so an ended session's
            // probe is aborted rather than left running.
            let mut probe = tokio::spawn(kind.run(target, effective, sink, cancel));
            let until = Instant::now() + deadline;
            // `biased`: when several branches are ready at once, a cancel is
            // honoured first, then the deadline, then the probe's result.
            let outcome = tokio::select! {
                biased;
                _ = watcher.cancelled() => (State::Cancelled, None, None),
                _ = tokio::time::sleep_until(until) => {
                    let has_samples = me.inner.store.lock().unwrap().get(&id).is_some_and(|s| !s.samples.is_empty());
                    (if has_samples { State::Partial } else { State::TimedOut }, None, None)
                }
                r = &mut probe => match r {
                    Ok(Ok(summary)) => (State::Completed, None, Some(summary)),
                    Ok(Err(f)) => (State::Failed, Some(f), None),
                    Err(e) => (
                        State::Failed,
                        Some(Failure::new(FailureReason::LocalError, format!("probe task ended abnormally: {e}"))),
                        None,
                    ),
                },
            };
            probe.abort();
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

    /// Moves a session to a terminal state. Only if the move is allowed are
    /// the summary stored and the events sent, so a late or second finish
    /// changes nothing.
    fn finish(
        &self,
        id: &SessionId,
        state: State,
        failure: Option<Failure>,
        summary: Option<serde_json::Value>,
    ) {
        let now = epoch_ms();
        let mut applied = None;
        self.inner.store.lock().unwrap().update(id, now, |s| {
            if s.transition(state, failure.clone(), now).is_ok() {
                s.summary = summary.clone();
                applied = Some(s.kind);
            }
        });
        let Some(kind) = applied else {
            return;
        };
        if let Some(summary) = summary {
            let _ = self.inner.events.send(RunnerEvent::Summary {
                id: id.clone(),
                kind,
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

        fn label_sample(_value: &mut serde_json::Value) {}

        fn label_summary(_summary: &mut serde_json::Value) {}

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

    #[derive(Clone)]
    struct Panics;

    // `async fn` can't be used: its future would borrow `self`, and the
    // trait needs a 'static one.
    #[allow(clippy::manual_async_fn)]
    impl Measurement for Panics {
        const KIND: &'static str = "panics";
        const VERSION: u16 = 1;
        const MAX_DEADLINE: Duration = Duration::from_secs(45);

        fn label_sample(_value: &mut serde_json::Value) {}

        fn label_summary(_summary: &mut serde_json::Value) {}
        fn validate(
            &self,
            _t: IpAddr,
            p: &serde_json::Value,
        ) -> Result<serde_json::Value, Failure> {
            Ok(p.clone())
        }
        fn run(
            &self,
            _t: IpAddr,
            _e: serde_json::Value,
            _s: SampleSink,
            _c: CancelToken,
        ) -> impl Future<Output = Result<serde_json::Value, Failure>> + Send + 'static {
            async { panic!("probe bug") }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_probe_fails_and_frees_its_slot() {
        let (r, mut rx) = runner();
        let ids: Vec<_> = (0..MAX_RUNNING)
            .map(|_| r.start(Panics, "127.0.0.1", serde_json::json!({}), None, None, None))
            .collect();
        for id in &ids {
            assert_eq!(terminal(&mut rx, id).await.0, State::Failed);
            let f = session(&r, id).failure.unwrap();
            assert_eq!(f.reason, FailureReason::LocalError);
        }
        let next = r.start(
            Fake::new(vec![], false),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        assert_eq!(terminal(&mut rx, &next).await.0, State::Completed);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_starts_never_exceed_the_queue_cap() {
        let (r, _rx) = runner();
        let mut handles = Vec::new();
        for _ in 0..64 {
            let r = r.clone();
            handles.push(tokio::spawn(async move {
                r.start(
                    Fake::new(vec![], true),
                    "127.0.0.1",
                    serde_json::json!({}),
                    None,
                    None,
                    None,
                )
            }));
        }
        let mut ids = Vec::new();
        for h in handles {
            ids.push(h.await.unwrap());
        }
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
        assert_eq!(
            states.iter().filter(|s| **s == State::Failed).count(),
            64 - MAX_RUNNING - MAX_QUEUED
        );
    }

    #[tokio::test(start_paused = true)]
    async fn no_samples_after_the_end() {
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
        let sink = SampleSink {
            id: id.clone(),
            kind: "fake",
            store: r.store().clone(),
            events: r.inner.events.clone(),
        };
        terminal(&mut rx, &id).await;
        sink.push(serde_json::json!("late"));
        assert!(session(&r, &id).samples.is_empty());
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_of_a_finished_session_never_reports_cancelled() {
        let (r, mut rx) = runner();
        let id = r.start(
            Fake::new(vec![], false),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        terminal(&mut rx, &id).await;
        // The scheduler has already forgotten it; the store says completed.
        assert_eq!(
            r.cancel(&id),
            CancelOutcome::AlreadyFinished(State::Completed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn finish_on_a_terminal_session_changes_nothing() {
        let (r, mut rx) = runner();
        let id = r.start(
            Fake::new(vec![], false),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        terminal(&mut rx, &id).await;
        r.finish(&id, State::Cancelled, None, None);
        let s = session(&r, &id);
        assert_eq!(s.state, State::Completed);
        assert_eq!(s.summary, Some(serde_json::json!({ "done": true })));
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_before_the_first_poll_wins_and_probes_nothing() {
        let (r, mut rx) = runner();
        let fake = Fake::new(vec![], false);
        let id = r.start(
            fake.clone(),
            "127.0.0.1",
            serde_json::json!({}),
            None,
            None,
            None,
        );
        assert_eq!(r.cancel(&id), CancelOutcome::Cancelled);
        assert_eq!(terminal(&mut rx, &id).await.0, State::Cancelled);
        assert_eq!(fake.runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_deadline_is_invalid() {
        let (r, _rx) = runner();
        let id = r.start(
            Fake::new(vec![], false),
            "127.0.0.1",
            serde_json::json!({}),
            Some(Duration::ZERO),
            None,
            None,
        );
        let s = session(&r, &id);
        assert_eq!(
            (s.state, s.failure.unwrap().reason),
            (State::Failed, FailureReason::InvalidConfig)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_follows_tokio_time() {
        // The deadline follows tokio's monotonic clock: it ends when tokio
        // time reaches it, not before. This can't prove the wall clock is
        // ignored (paused time never moves SystemTime); `launch` computing
        // the deadline only from `tokio::time::Instant` is what does.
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
