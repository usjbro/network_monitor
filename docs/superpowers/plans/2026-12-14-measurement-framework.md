# Active Measurement Framework (KAN-226) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build one session model that every active test runs through. It has explicit lifecycle and failure states, raw samples, limits the agent enforces, and a bounded in-memory store. Then move traceroute onto it.

**Architecture:**
- A new `capture-agent/src/measurement/` module owns sessions, the queue, deadlines, cancellation, the store and statistics.
- Probe code implements a `Measurement` trait and never manages its own lifecycle. Kinds dispatch through an enum, `MeasurementKind`, because the trait isn't object-safe.
- Wire controls and events sit behind `MEASUREMENTS=1`.
- Traceroute is the first kind. With the flag off it is unchanged.

**Tech stack:** Rust (tokio, serde, serde_json; **no new dependency**. Cancellation uses `tokio::sync::watch`) and TypeScript (Next.js relay and UI types).

**Spec:** `docs/superpowers/specs/2026-12-14-measurement-framework-design.md` (merged #415). Read it alongside this plan; it is the authority on behaviour.

**Delivery:** three PRs. PR 1 is Tasks 1–4, PR 2 is Tasks 5–7, PR 3 is Tasks 8–9. Each PR merges before the next starts (`.ai/BACKLOG_RUNBOOK.md` per-issue cycle).

## Global Constraints

- **Session ID:** `ms-<epoch_ms>-<seq>`. `seq` is a process-wide counter starting at 0.
- **States:** `queued`, `running`, `completed`, `partial`, `cancelled`, `timed_out`, `failed`. A terminal state is final.
- **`failure.reason`:** `unsupported`, `invalid_config`, `local_error`, `remote_error`. A `detail` string is always required.
- **Limits:**
  - 4 running and 16 queued. The next start is refused and recorded as `failed: local_error`, detail `"queue full"`.
  - Cancellation takes effect within 1 s.
  - 8 new sessions per second per connection.
- **Deadline:** `min(requested, kind maximum)`, counted from `startedAtMs`, never from queueing. Traceroute's maximum is 45 s. Its hop ceiling (30), timeout per hop (1 s) and attempts per hop (3) stay constants.
- **Store:** 72 h after `endedAtMs`, capped at 1,000 sessions or 64 MiB estimated, whichever comes first, oldest first. Running sessions are never evicted, and evictions are counted.
- **Statistics:** nearest-rank percentiles. Median, p95 and loss ratio need at least 3 samples of the same quantity; otherwise `insufficient_samples`, and those figures are left out.
- **Target validation:**
  - The target must be an IP literal; hostnames aren't accepted.
  - Unspecified, multicast and broadcast addresses are refused.
  - Loopback is allowed.
- **Units:** in the field name (`…Us`, `…Ms`), sizes in bytes. A traceroute `rttUs` is `round(rtt_ms × 1000)`.
- **Flag:** `MEASUREMENTS`, on only when exactly `1`. With it off, everything about traceroute stays byte-for-byte as it is today.
- **Wire changes** touch `capture-agent/src/wire.rs`, `lib/agent-mapping.ts`, `lib/types.ts` and `docs/wire-protocol.md` in the same PR.
- **No test needs Internet access.** Probes use the existing test-double `Prober` (`traceroute.rs` `mod tests`) or loopback.
- **Every PR passes** the checks in CLAUDE.md §4.

## Review Focus

1. **A cancel that arrives after a session has ended** (or a second cancel) is a no-op that replies with the current state. It never moves a terminal session. Owner: Task 1.
2. **Cancelling an unknown or evicted ID, or `get_measurement` on one,** gets a clear refusal (`not_found`), not a panic or silence. Owner: Task 6.
3. **The wall clock jumping mid-run** (NTP step) doesn't stretch or shrink a deadline. Deadlines use `tokio::time::Instant`; epoch milliseconds are for reporting only. Owner: Task 4.
4. **An interface switch during a run:** the session keeps the `captureInterface` and epoch it recorded at start. The run isn't failed. Owner: Task 9.
5. **`list_measurements` with `limit` over 100, or a `since` in the future,** is clamped to 100 or returns an empty list, never an error or an unbounded reply. Owner: Task 6.

---

## PR 1: model, lifecycle, limits and store (no wire change)

### Task 1: Session types, lifecycle and target validation

**Files:**
- Create: `capture-agent/src/measurement/mod.rs`, `capture-agent/src/measurement/session.rs`
- Modify: `capture-agent/src/lib.rs` (add `pub mod measurement;`)
- Test: `#[cfg(test)] mod tests` in `session.rs`

**Interfaces:**
- **Produces:**
  - `SessionId(String)` and `SessionId::next(now_ms: u64) -> SessionId`
  - `enum State { Queued, Running, Completed, Partial, Cancelled, TimedOut, Failed }`, with `State::is_terminal(self) -> bool`
  - `enum FailureReason { Unsupported, InvalidConfig, LocalError, RemoteError }`
  - `struct Failure { reason: FailureReason, detail: String }`
  - `struct Sample { seq: u32, at_ms: u64, value: serde_json::Value }`
  - `struct Session { id, kind: &'static str, kind_version: u16, target_requested: String, target_resolved: Option<IpAddr>, address_family: Option<AddressFamily>, interface: InterfaceUse, capture_interface: Option<(String, u64)>, params_requested: serde_json::Value, params_effective: Option<serde_json::Value>, queued_at_ms: u64, started_at_ms: Option<u64>, deadline_at_ms: Option<u64>, ended_at_ms: Option<u64>, state: State, failure: Option<Failure>, samples: Vec<Sample>, summary: Option<serde_json::Value>, provenance: Provenance }`
  - `enum InterfaceUse { Bound(String), OsRouted }`
  - `enum AddressFamily { Ipv4, Ipv6 }`
  - `struct Provenance { agent_start_ms: u64, agent_version: &'static str, requested_by: Option<String> }`
  - `Provenance` serializes a `correlation` object, `{ sessionId, targetResolved, interfaceEpoch, startedAtMs, endedAtMs }`, built from the session's own fields. Test `correlation_is_built_from_session_fields` checks this.
  - `Session::transition(&mut self, to: State, failure: Option<Failure>, now_ms: u64) -> Result<(), TransitionError>`
  - `Session::push_sample(&mut self, value: serde_json::Value, now_ms: u64) -> u32`
  - `validate_target(raw: &str) -> Result<IpAddr, Failure>`
- All types derive `Serialize` with `#[serde(rename_all = "camelCase")]`. State and reason values serialize snake_case.

- [ ] **Step 1: Write the failing tests**
  - `transitions_follow_the_spec`:
    - `Queued→Running`, `Running→{Completed, Partial, Cancelled, TimedOut, Failed}`, `Queued→{Cancelled, Failed}` are `Ok`;
    - `Queued→Completed` and any move out of a terminal state are `Err`;
    - after `Running`, `started_at_ms` is `Some`; after a terminal state, `ended_at_ms` is `Some`.
  - `failed_requires_a_failure_and_others_forbid_one`: `Failed` without a failure is an `Err`, and so is `Completed` with one.
  - `cancel_after_terminal_is_rejected_without_change` (Review Focus 1): transitioning a `Completed` session to `Cancelled` returns `Err`, and the state and `ended_at_ms` are unchanged.
  - `samples_are_append_only_and_numbered`: two `push_sample` calls return 0 and 1, `at_ms` is recorded, and earlier samples are unchanged.
  - `validate_target_refuses_what_the_spec_refuses`: `"example.com"`, `"0.0.0.0"`, `"::"`, `"224.0.0.1"`, `"ff02::1"` and `"255.255.255.255"` → `Err` with `reason == InvalidConfig`. `"127.0.0.1"`, `"::1"` and `"93.184.216.34"` → `Ok`.
  - `ids_are_unique_and_prefixed`: two `SessionId::next(5)` values differ, and both start with `"ms-5-"`.

- [ ] **Step 2: Run them and see them fail**

  Run `cd capture-agent && cargo test --lib measurement::session`. Expected: it fails to compile (the module doesn't exist).

- [ ] **Step 3: Implement the types and functions above in `session.rs`, re-exported from `mod.rs`**

  `SessionId::next` uses a `static AtomicU64`. The transition table is one `match (from, to)`.

- [ ] **Step 4: Run them and see them pass**

  Run `cargo test --lib measurement::session`. Expected: all pass.

- [ ] **Step 5: Commit** `KAN-226: measurement session types, lifecycle and target validation`

### Task 2: Statistics

**Files:**
- Create: `capture-agent/src/measurement/stats.rs`
- Test: in-file tests

**Interfaces:**
- **Produces:** `struct LatencySummary { status: Completeness, answered: u32, unanswered: u32, loss_ratio: Option<f64>, min_us: Option<u64>, median_us: Option<u64>, p95_us: Option<u64>, max_us: Option<u64> }`
- **Produces:** `enum Completeness { Complete, Partial, InsufficientSamples }`, serialized snake_case. Shared with KAN-210 and KAN-215.
- **Produces:** `summarize_latency(rtts_us: &[Option<u64>]) -> LatencySummary`. `None` means unanswered.
- **Produces:** `pub const MIN_SAMPLES: usize = 3;`

- [ ] **Step 1: Write the failing tests**
  - `nearest_rank_matches_transaction_rs`: `[10, 20, 30, 40, 50]` gives median 30, p95 50, min 10, max 50.
  - `below_three_samples_is_insufficient`:
    - `[Some(10), Some(20)]` gives status `InsufficientSamples`, with median, p95 and loss ratio all `None`, and min 10 / max 20 still reported.
    - `[Some(10), None]` gives `InsufficientSamples`.
  - `loss_counts_unanswered`: `[Some(1), None, Some(2), None]` gives answered 2, unanswered 2, loss ratio 0.5.
  - `percentiles_use_answered_only`: `[Some(5), None, Some(7), Some(9)]` gives median 7.

- [ ] **Step 2: Run them and see them fail**

  Run `cargo test --lib measurement::stats`. Expected: fails to compile.

- [ ] **Step 3: Implement `summarize_latency`**

  Nearest-rank means rank = ⌈p × n⌉ over the sorted answered values, the same as `transaction.rs`. Reuse that helper if it's `pub(crate)`. Otherwise make it so, and don't copy it.

- [ ] **Step 4: Run them and see them pass**

- [ ] **Step 5: Commit** `KAN-226: measurement statistics`

### Task 3: Bounded in-memory store

**Files:**
- Create: `capture-agent/src/measurement/store.rs`
- Test: in-file tests

**Interfaces:**
- **Consumes:** `Session` and `SessionId` (Task 1).
- **Produces:**
  - `Store::new(max_sessions: usize, max_bytes: usize, ttl_ms: u64) -> Store`
  - `Store::default_limits() -> Store`, which is 1,000 sessions, 64 MiB and 72 h.
  - `Store::insert(&mut self, s: Session, now_ms: u64)`, `Store::get(&self, id: &SessionId) -> Option<&Session>`, `Store::get_mut(...)`
  - `Store::list(&self, since_ms: Option<u64>, limit: usize) -> Vec<&Session>`. Newest first; `limit` is clamped to 100.
  - `Store::evict(&mut self, now_ms: u64)`
  - `Store::stats(&self) -> StoreStats { sessions, est_bytes, evicted_expired, evicted_cap }`
  - `fn estimated_size(s: &Session) -> usize`: serialized JSON length, which is good enough to enforce the cap.

- [ ] **Step 1: Write the failing tests**
  - `expires_72h_after_end`: a session that ended at t is present at t + 72 h − 1 ms and gone at t + 72 h. `evicted_expired` is then 1.
  - `cap_evicts_oldest_first`: with `max_sessions = 3`, inserting 4 ended sessions keeps the newest 3. `evicted_cap` is then 1.
  - `byte_cap_evicts_oldest_first`: a byte cap smaller than three sessions keeps only the newest that fit.
  - `running_sessions_are_never_evicted`: a `Running` session older than the TTL, and over the cap, is still present.
  - `list_clamps_limit_and_handles_future_since` (Review Focus 5): `list(None, 500)` returns at most 100; `list(Some(now + 1_000), 10)` returns an empty list.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement**

  The store is an ordered map keyed by insertion. `evict` runs inside `insert` and on demand.

- [ ] **Step 4: Run them and see them pass**

- [ ] **Step 5: Commit** `KAN-226: bounded in-memory measurement store`

### Task 4: Runner (queue, limits, deadlines, cancellation)

**Files:**
- Create: `capture-agent/src/measurement/runner.rs`
- Test: in-file `#[tokio::test(start_paused = true)]` tests, using a fake kind

**Interfaces:**
- **Consumes:** Tasks 1–3.
- **Produces:**
  - `trait Measurement { const KIND: &'static str; const VERSION: u16; const MAX_DEADLINE: Duration; fn validate(&self, target: IpAddr, params: &serde_json::Value) -> Result<serde_json::Value /* effective */, Failure>; async fn run(&self, target: IpAddr, effective: &serde_json::Value, sink: &SampleSink, cancel: &CancelToken) -> Result<serde_json::Value /* summary */, Failure>; }`
  - `enum MeasurementKind { Traceroute(...), #[cfg(test)] Fake(FakeKind) }`, which dispatches to the trait.
  - `struct CancelToken(watch::Receiver<bool>)`, with `async fn cancelled(&mut self)` and `fn is_cancelled(&self) -> bool`.
  - `struct SampleSink`, with `fn push(&self, value: serde_json::Value)`. It appends to the session and emits `RunnerEvent::Sample`.
  - `Runner::new(store: Arc<Mutex<Store>>, events: tokio::sync::broadcast::Sender<RunnerEvent>) -> Runner`, where `RunnerEvent` is `State{..} | Sample{..} | Summary{..}`.
  - `Runner::start(&self, kind: MeasurementKind, target_raw: &str, params: serde_json::Value, deadline: Option<Duration>, requested_by: Option<String>, client_ref: Option<String>) -> SessionId`. It always returns an ID: a refusal is recorded as a `Failed` session.
  - `Runner::cancel(&self, id: &SessionId) -> CancelOutcome`, where `CancelOutcome` is `Cancelled | AlreadyFinished(State) | NotFound`.
  - Constants: `MAX_RUNNING = 4`, `MAX_QUEUED = 16`.

- [ ] **Step 1: Write the failing tests**

  The tests use a `FakeKind` with a script of per-sample delays and values.
  - `validate_failure_sends_nothing`: a bad target ends `Failed/InvalidConfig` with 0 samples, and the fake's `run` call count is 0.
  - `deadline_without_samples_is_timed_out`: the fake never pushes a sample, and the deadline is 2 s. The session ends `TimedOut` at 2 s ± 100 ms of paused time.
  - `deadline_after_samples_is_partial`: the fake pushes 1 sample, then hangs. It ends `Partial` with 1 sample.
  - `cancel_during_a_slow_probe_is_prompt`: the fake's probe takes 10 s. Cancelling at 0.5 s ends `Cancelled` by 1.5 s, with the samples kept.
  - `cancel_twice_reports_already_finished` (Review Focus 1): the second cancel returns `AlreadyFinished(Cancelled)`.
  - `fifth_waits_twenty_first_is_refused`: 20 slow fakes give 4 `Running` and 16 `Queued`. The 21st is `Failed/LocalError` with detail `"queue full"`, and it's present in the store.
  - `deadline_counts_from_start_not_queue`: a session queued for 3 s then run with a 2 s deadline has `deadline_at_ms − started_at_ms == 2000`.
  - `requested_deadline_is_clamped_to_kind_max`: a 100 s request on a fake with `MAX_DEADLINE` 45 s has an effective deadline of 45 s.
  - `deadlines_use_monotonic_time` (Review Focus 3): the deadline comes from `tokio::time::Instant`. The test advances paused time and asserts there's no dependence on `SystemTime`.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement**

  Each session runs in its own task, racing `kind.run(...)`, `tokio::time::sleep_until(deadline)` and `cancel.cancelled()` in a `tokio::select!`. Queued sessions start when a running one ends. The outcome mapping:
  - run `Ok` → `Completed`;
  - deadline with ≥1 sample → `Partial`, with 0 samples → `TimedOut`;
  - cancel → `Cancelled`;
  - run `Err` → `Failed`.

- [ ] **Step 4: Run them, then the full Rust checks**

  Run `cargo test --lib measurement`, then the Rust line of CLAUDE.md §4. Expected: green.

- [ ] **Step 5: Commit, push and open PR 1**

  Run the review loop in `.ai/BACKLOG_RUNBOOK.md`.

---

## PR 2: wire controls and events behind `MEASUREMENTS=1`

### Task 5: Flag, wire types and docs

**Files:**
- Create: `capture-agent/src/measurement/config.rs`, containing `pub fn measurements_enabled(value: Option<&str>) -> bool`. Exactly `"1"` is on, as `follow_config::follow_enabled`.
- Modify: `capture-agent/src/wire.rs`:
  - `ControlMessage` gets `StartMeasurement { kind, target, params, deadline_ms: Option<u64>, client_ref: Option<String> }`, `CancelMeasurement { id }`, `ListMeasurements { since: Option<u64>, limit: Option<u32> }` and `GetMeasurement { id }`.
  - `AgentEvent` gets `MeasurementState`, `MeasurementSample`, `MeasurementSummary`, `MeasurementSession` and `MeasurementList { sessions, store_stats }`, plus `MeasurementError { request: String, reason: "measurement_disabled" | "not_found" | "rate_limited" | "invalid", detail, client_ref }`. `measurement_error` is this plan's form of the spec's "`capture_config_error`-style refusal": one closed-reason event for every refused control.
- Modify: `docs/wire-protocol.md` (new events and controls, each with a JSON example), `docs/feature-flags.md` and `.env.example`.
- Test: `wire.rs` tests.

**Interfaces:**
- **Produces:** the serialized JSON names `start_measurement`, `cancel_measurement`, `list_measurements`, `get_measurement`, `measurement_state`, `measurement_sample`, `measurement_summary`, `measurement_session`, `measurement_list` and `measurement_error`.
- **Field rules:** fields are camelCase. `clientRef` is at most 64 bytes; longer is refused as `invalid`. `get_measurement` returns at most 1,024 samples plus `samplesTruncated`.

- [ ] **Step 1: Write the failing tests**
  - Every new control parses from its documented JSON example.
  - Every new event serializes to its documented example.
  - An unknown `kind`, or a `clientRef` over 64 bytes, is refused as `invalid`.
  - `measurements_enabled`: `Some("1")` is true; `None`, `Some("0")` and `Some("true")` are false.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement the enums and serde attributes, and write the docs**

- [ ] **Step 4: Run them and see them pass**, then commit `KAN-226: measurement wire types and MEASUREMENTS flag`.

### Task 6: Agent dispatch

**Files:**
- Modify: `capture-agent/src/main.rs`:
  - build one `Runner` at startup, sharing the existing `trace_tx` broadcast so every client gets the events;
  - handle the four controls in the per-connection control loop beside `TraceRoute`;
  - add a per-connection `RateLimit`, 8 starts per second, reusing `capture_agent::rate_limit` if it fits.
- Test: an integration test, `capture-agent/tests/measurement_control.rs`, using the `control_auth.rs` pattern of a loopback agent with a fake kind enabled through a test-only constructor.

**Interfaces:**
- **Consumes:** `Runner` (Task 4) and the wire types (Task 5).

- [ ] **Step 1: Write the failing tests**
  - `flag_off_refuses_with_measurement_disabled`: with no `MEASUREMENTS`, `start_measurement` gets `measurement_error{reason:"measurement_disabled"}`, and no session is created.
  - `start_emits_state_sample_summary_in_order`: queued, then running, then samples, then summary, then completed. Every event carries the ID, and `clientRef` is echoed on the state events.
  - `unknown_id_is_not_found` (Review Focus 2): `cancel_measurement` and `get_measurement` for `ms-0-999` each get `measurement_error{reason:"not_found"}`.
  - `ninth_start_in_a_second_is_rate_limited`.
  - `list_and_get_return_store_contents`: a `list` with `limit:500` returns at most 100 entries and includes `storeStats`.
  - `events_reach_a_second_client`: a second authenticated connection receives the first one's `measurement_state`.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement the dispatch**

- [ ] **Step 4: Run them and see them pass**, then run the Rust line of CLAUDE.md §4. Commit `KAN-226: dispatch measurement controls`.

### Task 7: Relay and UI types

**Files:**
- Modify: `lib/types.ts`, adding `MeasurementSession`, `MeasurementSample`, `MeasurementState`, `MeasurementFailure` and `MeasurementStoreStats`.
- Modify: `lib/agent-mapping.ts`, adding `mapMeasurementStateEvent`, `mapMeasurementSampleEvent`, `mapMeasurementSummaryEvent`, `mapMeasurementSessionEvent`, `mapMeasurementListEvent` and `mapMeasurementErrorEvent`.
- Modify: the route allowlist in `app/api/control/route.ts`, if one exists, so it forwards the four new controls.
- Test: `lib/__tests__/measurement-mapping.test.ts`

- [ ] **Step 1: Write the failing tests**
  - Each mapper accepts its `docs/wire-protocol.md` example.
  - Each mapper throws on a missing `id`, or on a `state` or `reason` outside the closed set.
  - The control route forwards `start_measurement`, and still refuses unknown controls.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement the mappers and route change**

- [ ] **Step 4: Run them and see them pass**, then run the web checks in CLAUDE.md §4 (vitest, tsc, lint).

- [ ] **Step 5: Commit, push and open PR 2.** Run the review loop.

---

## PR 3: traceroute on the framework

### Task 8: Traceroute as a `Measurement`

**Files:**
- Modify: `capture-agent/src/traceroute.rs`:
  - `run_traceroute_loop` reports every attempt through a callback, `on_attempt(AttemptResult { hop: u8, attempt: u8, address: Option<String>, rtt_ms: Option<f64> })`, keeping its existing `on_hop`;
  - each probe wait races a `CancelToken`;
  - add `struct TracerouteKind` implementing `Measurement` (`KIND = "traceroute"`, `VERSION = 1`, `MAX_DEADLINE = 45 s`).
- Test: `traceroute.rs` `mod tests`, using the existing fake `Prober`.

**Interfaces:**
- **Consumes:** `Measurement`, `SampleSink` and `CancelToken` (Task 4).
- **Produces:** the sample value `{ "hop": u8, "attempt": u8, "address": string|null, "rttUs": u64|null }`.
- **Produces:** the summary `{ "reachedTarget": bool, "hops": u8, "perHop": [{ "hop", "address", "observedRttUs", "unansweredAttempts" }] }`. It has no median and no percentiles.

- [ ] **Step 1: Write the failing tests**
  - `every_attempt_is_a_sample`: the fake answers hop 1 on its 2nd attempt. That gives samples (hop 1, attempt 0, null) and (hop 1, attempt 1, address, rttUs), and the prober is called exactly 2 times for hop 1, so there's no extra traffic.
  - `rtt_is_rounded_to_microseconds`: an `rtt_ms` of 1.2345 gives an `rttUs` of 1235.
  - `silent_hops_still_complete`: the fake answers hops 1 and 3 and the target at hop 4, but never hop 2. The session is `Completed`, with `reachedTarget: true`.
  - `ceiling_without_target_completes_unreached`: the session is `Completed`, with `reachedTarget: false` and `hops: 30`.
  - `ipv6_is_unsupported`: `validate` with `::1` is `Failed/Unsupported`, detail `"IPv4 only"`.
  - `cancel_interrupts_a_probe_wait`: the fake's probe hangs 1 s. Cancelling 100 ms in ends the session by 200 ms of paused time.
  - `summary_has_no_statistics`: the serialized summary has no keys `medianUs` or `p95Us`.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement.** Keep `run_traceroute` and `run_traceroute_with_timeouts` as thin wrappers, so today's callers are unchanged.

- [ ] **Step 4: Run them and see them pass**, then run every existing traceroute test unchanged.

- [ ] **Step 5: Commit** `KAN-226: traceroute implements Measurement`

### Task 9: `trace_route` through the framework when the flag is on

**Files:**
- Modify: `capture-agent/src/main.rs`, in the `TraceRoute` arm:
  - **flag on:** `runner.start(MeasurementKind::Traceroute, ...)`, with `traceroute_hop` built from each hop's samples and carrying `session_id`. The session records `interface: OsRouted`, plus `captureInterface` and its epoch at start.
  - **flag off:** the existing code, untouched.
- Modify: `capture-agent/src/wire.rs`, adding `TracerouteHopJson.session_id: Option<String>` with `skip_serializing_if = "Option::is_none"`.
- Modify: `lib/types.ts` and `lib/agent-mapping.ts` (an optional `sessionId` on `TracerouteHop`), and `docs/wire-protocol.md` and `docs/geoip-protocol.md` (a note that the field is additive).
- Test: `capture-agent/tests/measurement_traceroute.rs`, with a fake prober through a test hook, plus `lib/__tests__/agent-mapping.test.ts`.

- [ ] **Step 1: Write the failing tests**
  - `flag_off_traceroute_hop_is_byte_identical`: the exact JSON lines match today's golden output for a scripted fake trace.
  - `flag_on_hop_events_agree_with_samples`: for each hop, the `traceroute_hop` `hopIp` and `rttMs` equal its answering sample's `address` and `rttUs / 1000`, and `sessionId` equals the session ID.
  - `flag_on_refusal_reports_and_emits_no_hops`: `trace_route` to `224.0.0.1` gives `measurement_state{state:"failed", failure.reason:"invalid_config"}` and zero `traceroute_hop` events.
  - `interface_switch_mid_run_keeps_start_epoch` (Review Focus 4): an `interface_changed` during the run leaves `captureInterface.epoch` at its start value, and the session still ends `Completed`.
  - TypeScript: `mapTracerouteHopEvent` keeps a `sessionId` when present and leaves it `undefined` when absent.

- [ ] **Step 2: Run them and see them fail**

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run every check in CLAUDE.md §4** (web, Rust, docs sync, catalog check). Expected: green, apart from the known macOS `follow-replay-audit` 5.

- [ ] **Step 5: Commit, push and open PR 3.** Run the review loop. After it merges, check KAN-226's acceptance criteria against the code, then move the issue to Done.
