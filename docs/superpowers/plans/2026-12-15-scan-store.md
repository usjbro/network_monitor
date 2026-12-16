# Active Scanning S3: Scan Result Store — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** KAN-403. An agent-owned scan store under `~/.network-monitor/scan/` that keeps jobs and results within a 64 MiB cap and `retention_days`. Read controls (`list_scan_jobs`, `get_scan_job`) let the UI read it back through the authenticated relay. One hourly prune covers both the store and the audit log.

**Architecture:**
- **One shared log type.** KAN-402's `AuditLog` becomes a reusable bounded JSON-lines log, `scan/jsonl.rs` `BoundedLog`. It handles:
  - directory and file checks;
  - reservations;
  - the 3/4 soft limit;
  - pruning by `at`, at most once a minute when full;
  - torn-line repair.
- **Two logs built on it.**
  - The audit log is `BoundedLog` over `audit.jsonl`, with a 16 MiB cap.
  - The store is `BoundedLog` over `store.jsonl`, with a 64 MiB cap. Each line is tagged `kind`: `job` or `result`.
- **The scanner** writes each ended job to the store. At startup it reloads the newest 256 jobs into the registry, so jobs survive a restart. It also answers the two read controls.

**Tech Stack:** Rust (tokio, serde; no new crate), TypeScript (Next.js route, vitest).

**Spec:** `docs/superpowers/specs/2026-12-13-active-scanning-design.md` §4 "Storage". This builds on KAN-402: `capture-agent/src/scan/` and `docs/superpowers/plans/2026-12-15-scan-wire.md`.

## James's decisions (chat, 2026-12-15)

1. **Read controls.** Add `list_scan_jobs` and `get_scan_job` now. They are gated like the other scan controls: `ACTIVE_SCAN=1`, and `RELAY_CALLER_AUTH=1` in both relay and agent.
2. **Store cap.** 64 MiB. At the cap, expired data is pruned first. If the store is still full:
   - new jobs are refused (`scan_error` `store_full`);
   - a running job ends `partial` with the reason;
   - results younger than retention are never dropped.
3. **One hourly prune.** It covers the store and `audit.jsonl`, and closes KAN-441 item 4.
4. **Retention is read at each prune.** It comes from the policy in force at that moment, or 3 days when no policy is loaded. The policy already limits it to 1–3 (`scan_policy/schema.rs`), so a reload can only shorten it.

## Global Constraints

- **Permissions:** directory 0700, files 0600, opened `O_NOFOLLOW`. These are the same checks as `audit.jsonl` and live in the same directory.
- **Standing Rule 7:** the store cap is 64 MiB (`MAX_STORE_BYTES`) and retention is at most 3 days. Neither may be raised without an approved plan.
- **Retention:** no job or result line is kept past retention for more than one hour plus the time one prune takes.
- **Flag off:** with `ACTIVE_SCAN` unset, no new event is sent, and the new controls get `scan_disabled`.
- **Wire:** Rust, TypeScript and `docs/wire-protocol.md` change together. Every new event and control gets a fixture in `capture-agent/tests/fixtures/scan-wire/`, read by both sides.
- **No new dependency.**

## Wire contract (decided here)

**Controls.** The relay validates and rebuilds them, and they run on the control lane.

```json
{"type":"list_scan_jobs","since":1765700000000,"limit":50}
{"type":"get_scan_job","id":"sj-1765700000000-0"}
```

- **`list_scan_jobs`:** jobs queued at or after `since` (epoch ms), newest first. `limit` defaults to 100 and is clamped to 100.
- **`get_scan_job`:** one job plus its stored results. At most 1,000 result lines are returned; `resultsTruncated` says when there were more.
- **Rate limit:** both controls share the control lane's 8-per-second budget.

**Replies.** These go to the requester only.

```json
{"type":"scan_job_list","jobs":[{...scan_job fields...}]}
{"type":"scan_job_detail","job":{...},"results":[{...scan_result fields minus type...}],"resultsTruncated":false}
```

**Changes to existing events.**
- **`scan_job` timestamps:** it gains `queuedAtMs` (always) and `endedAtMs` (once ended). Both are additive.
- **New `scan_error` reason:** `store_full`, returned when the store can't promise room for the job's record.

## Review Focus

1. **The store fills while a job runs.** `append_result` returns `store.full`, and the job must end `partial` with that reason, not `completed`. No producer exists until KAN-406, so the store API returns the error and a test pins it. KAN-406 owns ending the job `partial`.
2. **The store file is torn, corrupt or unreadable at startup.** The agent must still start. Unreadable lines are skipped when reloading jobs, kept by prune, and logged once.
3. **`get_scan_job` on a large store.** It reads the file under the lock. It must stop at the 1,000th result, and the lock must never be held across an `await`.
4. **The policy is reloaded with a shorter retention.** The next hourly prune uses it, and the startup prune uses the startup policy.
5. **Jobs survive a restart.** After a restart `list_scan_jobs` shows earlier jobs and `cancel_scan` on one says it ended, but job ids must not collide. `sj-<agentStartMs>-<n>` changes with the agent's start time. A test pins it.

---

### Task 1: Extract `BoundedLog` from `AuditLog`

**Files:**
- Create: `capture-agent/src/scan/jsonl.rs`. Move everything generic out of `audit.rs`: `LogState`, the dir and file checks, `prune`, `open_append` with torn-line repair, reservations, the soft limit and the prune gate.
- Modify: `capture-agent/src/scan/audit.rs`. Keep `AuditRecord` and friends. `AuditLog` becomes a thin wrapper around `BoundedLog::open(dir, "audit.jsonl", MAX_AUDIT_BYTES, ...)`.

**Interfaces (produces):**
- `BoundedLog::open(dir: &Path, file: &str, cap: u64, retention_days: u32, now_ms: u64) -> Result<BoundedLog, Rejection>`
- Append methods, each `(&self, line: &impl Serialize, at: u64, ...)`: `append`, `append_reserving`, `append_releasing`, `append_soft`.
- `prune_now(&self, now_ms: u64, retention_days: u32) -> Result<(), Rejection>`: the hourly prune. It ignores the once-a-minute gate and records the new retention for later full-log prunes.
- `read_lines(&self, f: impl FnMut(&[u8]) -> ControlFlow<()>) -> Result<(), Rejection>`: reads under the lock and stops early when `f` breaks.
- Rejection rules are parameterized by a prefix (`audit` or `store`), so the existing `audit.*` rule names don't change.

- [ ] **Step 1:** Add `jsonl.rs` tests:
  - `prune_now_uses_the_retention_it_is_given`;
  - `read_lines_stops_when_told`.

  Every existing `audit.rs` test must keep passing unchanged. They are the regression suite for the move.
- [ ] **Step 2:** Run `cargo test --locked --lib scan::`. Expect a compile failure.
- [ ] **Step 3:** Move the code and implement the two new methods.
- [ ] **Step 4:** Run the tests again. Expect every audit test and the new tests to pass.
- [ ] **Step 5:** Commit: `KAN-403: BoundedLog shared by the audit log and the store`.

### Task 2: The store

**Files:**
- Create: `capture-agent/src/scan/store.rs`.

**Interfaces (produces):**
- `pub const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;`
- `StoreRecord`: serde, tagged `kind`.
  - `Job { at, job: ScanJobJson }`, written once, when the job ends.
  - `Result { at, result: ScanResultJson }`.
- `ScanStore::open(dir, retention_days, now_ms) -> Result<ScanStore, Rejection>`, over `store.jsonl`.
- `reserve_job(&self, job: &ScanJobJson, at) -> Result<u64, Rejection>`: reserves room for the job's final record, sized from the serialized job plus `END_RECORD_SLACK`, and returns the reserve. It writes nothing; it is a reservation on the bounded log.
- `write_job_end(&self, job: &ScanJobJson, at, reserve)`.
- `append_result(&self, result: &ScanResultJson, at) -> Result<(), Rejection>`, which fails with `store.full`.
- `load_jobs(&self, max: usize) -> Vec<ScanJobJson>`: the newest `max` job records, newest last. Lines it can't parse are skipped.
- `results_for(&self, job_id, max: usize) -> (Vec<ScanResultJson>, bool)`: returns the results and whether there were more.

The "reserve without writing" operation extends `BoundedLog` with `reserve(&self, bytes) -> Result<(), Rejection>`. It follows the same accounting as `append_reserving` but writes no line.

- [ ] **Step 1:** Write the tests:
  - `job_end_round_trips_through_load_jobs`;
  - `load_jobs_keeps_the_newest_max`;
  - `a_corrupt_line_is_skipped_on_load`;
  - `results_for_stops_at_max_and_says_so`;
  - `append_result_past_the_cap_is_store_full` (a test cap);
  - `reserve_job_refuses_when_no_room_for_the_record`;
  - `store_and_audit_share_the_directory_checks` (a symlinked directory is refused with `store.dir`).
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them. Expect them to pass.
- [ ] **Step 5:** Commit: `KAN-403: scan store over store.jsonl`.

### Task 3: Wire contract additions (Rust)

**Files:**
- Modify: `capture-agent/src/wire.rs`:
  - `ControlMessage::{ListScanJobs { since, limit }, GetScanJob { id }}`;
  - `AgentEvent::{ScanJobList(ScanJobListJson), ScanJobDetail(ScanJobDetailJson)}`;
  - `ScanJobJson.queued_at_ms: u64` and `ended_at_ms: Option<u64>`;
  - `ScanErrorReason::StoreFull`.
- Fixtures:
  - add `list_scan_jobs.json`, `get_scan_job.json`, `scan_job_list.json`, `scan_job_detail.json`;
  - update `scan_job.*.json` with the timestamps.

- [ ] **Step 1:** Extend `scan_wire_tests` with the new fixtures: decode the controls and encode the events.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement. `main.rs`'s exhaustive match ignores the new controls until Task 5.
- [ ] **Step 4:** Run them. Expect them to pass.
- [ ] **Step 5:** Commit: `KAN-403: scan store wire contract`.

### Task 4: Scanner uses the store

**Files:**
- Modify: `capture-agent/src/scan/dispatch.rs` and `jobs.rs`.

**Changes:**
- `Scanner::new` gains `store: Result<ScanStore, Rejection>`. On construction it loads the newest `MAX_JOBS` jobs into the registry.
- `start` calls `reserve_job` after the audit `job_start`.
  - If the store reservation fails, it releases the audit reservation (writing nothing), writes a `job_refused`-style `job_end`... **no**: it refuses before the audit `job_start`. The order is: authorize → store `reserve_job` → audit `append_reserving` → register. On an audit failure after a successful store reservation, it releases the store reservation.
  - A refusal gets `scan_error` `store_full`. An unavailable store also refuses with `store_full`, whose detail names the reason.
- `end` writes the job's store record with `write_job_end`, then the audit `job_end`.
- New handlers:
  - `list_scan_jobs`: from the registry, which holds the reloaded and live jobs, filtered by `since`, newest first, clamped.
  - `get_scan_job`: from the registry, plus `results_for` from the store. An unknown id gets `not_found`.
- `Scanner::prune(&self, now_ms)` runs `prune_now` on the store and the audit log, with retention from `self.policy.current()`, or 3 when unavailable.

- [ ] **Step 1:** Write the tests:
  - `ended_jobs_survive_a_restart` (a new `Scanner` over the same directory lists the job);
  - `a_full_store_refuses_starts_with_store_full_and_writes_no_audit_start`;
  - `list_scan_jobs_is_newest_first_and_clamped_to_100`;
  - `get_scan_job_returns_results_and_truncation`;
  - `get_scan_job_unknown_is_not_found`;
  - `prune_uses_the_current_policy_retention` (reload with `retention_days: 1`, prune, and check that a two-day-old line is gone);
  - `read_controls_need_caller_auth_and_the_flag` (`handle_disabled` covers the new controls);
  - `restarted_agent_issues_distinct_job_ids`.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them. Expect them to pass.
- [ ] **Step 5:** Commit: `KAN-403: scanner keeps jobs in the store and answers list/get`.

### Task 5: Agent wiring and the hourly prune

**Files:**
- Modify: `capture-agent/src/main.rs`:
  - open the store next to the audit log;
  - route `ListScanJobs` and `GetScanJob` to the control lane (`ScanLanes::queue` already sends non-starts there);
  - spawn an hourly `tokio::time::interval` that calls `scanner.prune(wall_clock_ms())` on the blocking pool.

- [ ] **Step 1:** Write the tests in `scan_control_tests`:
  - `list_scan_jobs_reply_goes_only_to_the_asking_connection`;
  - `flag_off_read_controls_get_scan_disabled`.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement. The prune interval's first tick is skipped, because startup already pruned.
- [ ] **Step 4:** Run the full Rust check from CLAUDE.md §4 and expect it to pass.
- [ ] **Step 5:** Commit: `KAN-403: store wiring and hourly prune in the agent`.

### Task 6: TypeScript and relay

**Files:**
- `lib/types.ts`: `ScanJob` gains `queuedAtMs` and `endedAtMs?`; add `ScanJobList` and `ScanJobDetail`; add `store_full` to `SCAN_ERROR_REASONS`; add the controls to `ScanControl`.
- `lib/agent-mapping.ts`: add `mapScanJobListEvent` and `mapScanJobDetailEvent`, and update `mapScanJobEvent`.
- `app/api/control/route.ts`: add `list_scan_jobs` (`since` and `limit` counts, as for `list_measurements`) and `get_scan_job` (the `SCAN_JOB_ID` pattern) to `SCAN_TYPES`, with the same 403 rule. Neither needs `requestedBy`.
- Tests:
  - `lib/__tests__/scan-mapping.test.ts` picks up the new fixtures automatically through its fixture-coverage test;
  - `lib/__tests__/scan-control-route.test.ts` gets cases for the two controls (forwarded rebuilt; 403 when caller auth is off; 400 on a bad id or limit).

- [ ] **Step 1:** Write the tests.
- [ ] **Step 2:** Run `npx vitest run lib/__tests__/scan-mapping.test.ts lib/__tests__/scan-control-route.test.ts`. Expect them to fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the web checks from CLAUDE.md §4 and expect them to pass.
- [ ] **Step 5:** Commit: `KAN-403: scan store types, mappers and relay controls`.

### Task 7: Docs

- `docs/wire-protocol.md`: the two controls and two replies, the `scan_job` timestamps and `store_full`.
- `docs/active-scanning-policy.md`: a "Scan store" section covering the file, records, cap, refusal rule, hourly prune and restart behaviour. Update "Audit log" to say it is pruned hourly too.
- `docs/security.md` scanning section: one line on the store and its permissions.
- `docs/feature-flags.md` `ACTIVE_SCAN` row: mention the store.
- KAN-441: comment that item 4 is closed by this PR.

- [ ] **Step 1:** Make the edits.
- [ ] **Step 2:** Run `node .github/scripts/check-agent-docs-sync.mjs` and `node scripts/protocols/check-catalog.mjs`. Expect both to pass.
- [ ] **Step 3:** Commit: `KAN-403: docs for the scan store`.

## Not in this PR

- Baselines are KAN-410. Its records go into the same `store.jsonl` as a new `kind`; the format leaves room for it.
- Moving to KAN-253's persistence happens when that lands.
- Ending a running job `partial` on `store.full` is KAN-406's, since no producer exists yet. The store returns the error, and Review Focus 1 pins it.
