# Security Finding Model — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** KAN-414. The agent gets a graded `security_finding` model behind `SECURITY_FINDINGS=1`. It covers:
- grade rules enforced in code;
- de-duplication and a per-detector rate limit;
- a bounded store with 3-day retention;
- lifecycle controls and read-back controls;
- a drop count in `delivery_status`;
- the product definition in the docs.

No detector produces findings yet; security spec 2 adds the first.

**Architecture:**
- A new `capture-agent/src/security/` module, built like `scan/`:
  - `model` holds the types and grade rules;
  - `findings` holds the in-memory set (de-duplication, rate limit, lifecycle);
  - `store` holds the on-disk store;
  - `dispatch` holds the control handler.
- KAN-403's bounded JSON-lines log moves to crate level so both modules use it.
- Producers (spec 2 onwards) call one API, `SecurityFindings::record(draft, now_ms)`. KAN-414 ships that API with tests and no caller.

**Tech Stack:** Rust (serde, tokio; no new crate), TypeScript (Next.js route, vitest).

**Spec:** `docs/superpowers/specs/2026-12-14-security-findings-design.md` (approved 2026-12-14).

## James's decisions (chat, 2026-12-16)

1. **Model only.** No detector in KAN-414. Nothing sends `security_finding` until spec 2.
2. **Drop count.** A new additive field, `securityFindingsDropped`, in `delivery_status`. The relay carries it per tab, like `streamEventsDropped`.
3. **Store.** 16 MiB. When full, expired findings are pruned first. If it's still full, new findings are dropped and counted. A finding inside retention is never deleted from the store, and repeats of an existing finding still update it.
4. **Read back.** `list_security_findings` and `get_security_finding` controls, gated like the scan read controls.

## Global Constraints

- **Flag:** `SECURITY_FINDINGS=1` only (exactly `1`), off by default, registered in `docs/feature-flags.md`.
  - With it off, no `security_finding` event is sent, `delivery_status` has no new field, and every security control gets `security_error` `findings_disabled`.
- **Caller auth:** `ack_security_finding` and `resolve_security_finding` need `RELAY_CALLER_AUTH=1` in **both** the relay (403) and the agent (`caller_auth_required`), as for scan controls. The list and get controls need it too, like `list_scan_jobs`.
- **Store:** `~/.network-monitor/security/findings.jsonl`. The directory is 0700 and the file 0600, never a symlink: the same checks as the scan store.
- **Caps (Standing Rule 7):**
  - store: `MAX_FINDINGS_BYTES` = 16 MiB;
  - retention: 3 days (`RETENTION_DAYS`, fixed; there is no policy file here);
  - memory: `MAX_FINDINGS` = 4,096;
  - per finding: `MAX_EVIDENCE` = 16 references, `MAX_SUBJECTS` = 8, `MAX_SUMMARY_BYTES` = 240.
  - Raising any of them needs an approved plan.
- **Wire:** Rust (`wire.rs`), TypeScript (`lib/types.ts`, `lib/agent-mapping.ts`) and `docs/wire-protocol.md` change together. Fixtures live in `capture-agent/tests/fixtures/security-wire/` and both sides read them.
- **Expert Info `finding` events are unchanged.**
- **No new dependency. No simulated data.**

## Wire contract (decided here)

**Event** (to every client, as the spec's shape). Fields this plan adds to the spec's shape are marked †.

```json
{"type":"security_finding","finding":{"id":"sf-1765700000000-0","schemaVersion":1,"grade":"observed_weakness","code":"tls-deprecated-version","detector":{"id":"tls-version","version":"1"},"subjects":[{"kind":"device","ip":"192.168.1.20","mac":"aa:bb:cc:dd:ee:ff"}],"evidence":[{"kind":"frame","id":"pkt-1765700000000-7","source":"tls-version"}],"confidence":{"level":"high","reason":"ServerHello negotiated TLS 1.0"},"visibilityGaps":["capture_drops"],"summary":"TLS 1.0 negotiated by 192.168.1.20:443","firstSeen":1765700000000,"lastSeen":1765700030000,"occurrences":3,"state":"open"}}
```

- **Times:** `firstSeen` and `lastSeen` are epoch-ms numbers. The spec's placeholders were strings.
- **Subjects:** `{kind:"device", ip?, mac?}`, `{kind:"flow", id}`, `{kind:"service", ip, port, transport}` or `{kind:"external", address?, name?}`.
- **Evidence:** `{kind, id, source?†, expired?†}`.
  - `kind` is one of `frame`, `flow`, `scan_result`, `log`, `advisory` or `indicator`.
  - `source` is the detector id that produced a `frame` or `flow` reference. It is how the independence rule counts detectors.
  - `expired: true` marks a reference to data that has aged out. It is never removed.
- **`stateChangedAt`† and `stateChangedBy`†** (`{via, subject?}`) are present once an operator has acknowledged or resolved the finding.
- **`code`** must be in the agent's registry, `security::model::CODES`. It is empty in KAN-414; each detector spec adds its codes, and they are listed in `docs/wire-protocol.md`. TypeScript checks only the shape (`^[a-z0-9][a-z0-9-]{0,63}$`); the agent enforces the closed set. The fixtures use `tls-deprecated-version` as a sample code only.

**Controls** (the relay rebuilds them; ack and resolve get `requestedBy` from the relay, as `start_scan` does):

```json
{"type":"ack_security_finding","id":"sf-1765700000000-0","requestedBy":{"via":"session"}}
{"type":"resolve_security_finding","id":"sf-1765700000000-0","requestedBy":{"via":"proxy","subject":"CN=ops"}}
{"type":"list_security_findings","since":1765700000000,"limit":50,"state":"open"}
{"type":"get_security_finding","id":"sf-1765700000000-0"}
```

- **`list_security_findings`:** findings whose `lastSeen` is at or after `since`, newest `lastSeen` first. `limit` defaults to 100 and is clamped to 100. `state` is optional and filters by one state.
- **Ack and resolve:** each change is broadcast as a `security_finding` event.
  - Ack: an `open` finding becomes `acknowledged`.
  - Resolve: an `open` or `acknowledged` finding becomes `resolved`. The record is kept.
  - A no-op (acking an acknowledged finding, or acting on a resolved or expired one) replies with the current finding to the requester only and changes nothing.

**Replies** (to the requester only):

```json
{"type":"security_finding_list","findings":[{...finding...}]}
{"type":"security_finding_detail","finding":{...finding...}}
{"type":"security_error","request":"ack_security_finding","reason":"not_found","detail":"no security finding sf-1-9"}
```

- `security_error` reasons: `findings_disabled`, `caller_auth_required`, `not_found`, `invalid`, `rate_limited` or `store_unavailable`.

**`delivery_status`** gains `securityFindingsDropped`, present only with the flag on. It counts findings this connection missed since `sinceMs` for any of these reasons:
- the rate limit;
- the store being full;
- the memory cap.

## Grade rules (spec "Grades", made exact)

- **Two ladders for "the next grade down":**
  - `evidence_of_compromise` → `suspected_exploitation` → `suspicious_activity` → `unknown`;
  - `potential_vulnerability` → `observed_weakness` → `unknown`.
- **Kinds:** **passive** means `frame` and `flow`. **Non-behavioural** means `scan_result`, `log` and `indicator`.
- **Independent sources** of a finding: the distinct `source` detectors among its passive references, plus one for each distinct non-behavioural kind present. `advisory` doesn't count.
- **Minimum evidence for each grade** (applied top-down; the first rule met wins):

| Grade | Minimum evidence |
|---|---|
| `evidence_of_compromise` | At least 2 independent sources, at least one of them non-behavioural. |
| `suspected_exploitation` | At least 2 independent sources. |
| `suspicious_activity` | At least 1 reference of any kind except `advisory`, plus a `basis` (the rule or baseline it departs from). `basis` is on the draft only; its text goes into `confidence.reason`. |
| `potential_vulnerability` | An `advisory` reference plus at least one other reference showing the version. |
| `observed_weakness` | At least 1 `frame`, `flow` or `scan_result` reference, and the draft is **not** `version_only`. |
| `unknown` | Always allowed. |

- **No grade from a version string alone.** A draft marked `version_only` with no `advisory` becomes `unknown`.
- **Summary words.** A summary containing "malicious", "compromise", "attack" or "exploit" (case-insensitive) is refused for any grade except the top two. It's a detector bug, so `record` returns `Err`.

## Review Focus

1. **Repeats after a lifecycle change.** A repeat within 10 minutes of a `resolved` finding reopens it (`state` back to `open`, same id, broadcast). A repeat of an `acknowledged` finding keeps `acknowledged`.
2. **De-duplication key.** `code` plus the subjects, compared as a sorted, normalised set, so their order doesn't matter. A repeat **after** the 10-minute window opens a new finding with a new id.
3. **Rate limit vs state.** A finding or update the rate limit drops is still applied in memory and to the store. Only the broadcast is dropped, so `list_security_findings` stays true.
4. **Store full.**
   - A new finding is refused at three quarters of the cap (`append_soft`) and counted as dropped.
   - Updates and lifecycle changes may use the whole cap.
   - If even an update can't be written, the in-memory state still changes and the store logs it once.
5. **Restart.** At startup, the current line per id within retention is reloaded, highest grades first. Ids are never reused: they are `sf-<agentStartMs>-<n>`, skipping ids already loaded, as KAN-403 does.
6. **Expiry.** At the hourly prune, a finding whose `lastSeen` is older than 3 days is marked `expired` and broadcast once, then dropped from memory. The store prune drops its lines by `at`.

---

### Task 1: Move `BoundedLog` to crate level

**Files:**
- Move `capture-agent/src/scan/jsonl.rs` to `capture-agent/src/bounded_log.rs`, with `pub mod bounded_log;` in `lib.rs`.
- In `scan/mod.rs`, replace `pub mod jsonl;` with `pub use crate::bounded_log as jsonl;`, so `scan::jsonl::BoundedLog` paths keep working.
- Update the imports in `scan/audit.rs` and `scan/store.rs` to `crate::bounded_log::BoundedLog`.

**Interfaces:** unchanged. `BoundedLog::{open, append, append_reserving, append_releasing, append_soft, reserve, release, prune_now, read_lines}`.

- [ ] **Step 1:** Move the file and fix the imports.
- [ ] **Step 2:** Run `cd capture-agent && cargo test --locked --lib scan:: bounded_log::`. Expect every existing test to pass, with no test edits.
- [ ] **Step 3:** Commit: `KAN-414: BoundedLog moves to crate level for the findings store`.

### Task 2: Finding model and grade rules

**Files:** create `capture-agent/src/security/mod.rs`, `security/config.rs` and `security/model.rs`. Register `pub mod security;` in `lib.rs`.

**Interfaces (produces):**
- `config::findings_enabled(Option<&str>) -> bool`: true only for exactly `"1"`.
- Enums with serde and `snake_case`:
  - `Grade`;
  - `Confidence { level: ConfidenceLevel, reason: String }`;
  - `VisibilityGap`, with `encrypted_payload`, `capture_drops`, `partial_scan`, `no_baseline`, `single_source`, `log_source_missing`;
  - `EvidenceKind`;
  - `FindingState`, with `open`, `acknowledged`, `resolved`, `expired`.
- `Subject`: tagged `kind`, with variants `Device { ip, mac }`, `Flow { id }`, `Service { ip, port, transport }`, `External { address, name }`.
- `EvidenceRef { kind, id, source: Option<String>, expired: bool }`. `expired` is serialized only when true.
- `FindingDraft`: what a detector hands in.
  - `code: &'static str`;
  - `grade: Grade` (the grade it claims);
  - `detector_id: &'static str`, `detector_version: &'static str`;
  - `subjects: Vec<Subject>`, `evidence: Vec<EvidenceRef>`;
  - `confidence: Confidence`, `visibility_gaps: Vec<VisibilityGap>`;
  - `summary: String`;
  - `basis: Option<String>`, `version_only: bool`.
- `FindingJson`: the wire shape above, camelCase.
- `pub const CODES: &[&str] = &[];` and `fn code_known(code, registry: &[&str]) -> bool`.
- `pub fn effective_grade(draft: &FindingDraft) -> Grade`: the ladder rules above.
- `pub fn check_draft(draft: &FindingDraft, registry: &[&str]) -> Result<Grade, Rejection>`. It returns the effective grade, or `Err` for:
  - an unknown code;
  - an empty `confidence.reason`;
  - a forbidden summary word for the effective grade;
  - no subjects;
  - more than `MAX_SUBJECTS` subjects;
  - a summary over `MAX_SUMMARY_BYTES`.

  Evidence beyond `MAX_EVIDENCE` is cut to the newest 16, not refused.

- [ ] **Step 1:** Write the tests:
  - `each_grade_with_its_minimum_keeps_it`: one case per grade.
  - `each_grade_below_its_minimum_steps_down_its_ladder`:
    - `evidence_of_compromise` with only behavioural sources becomes `suspected_exploitation`;
    - `suspected_exploitation` with one source becomes `suspicious_activity`;
    - `suspicious_activity` without a `basis` becomes `unknown`;
    - `potential_vulnerability` without an advisory becomes `observed_weakness`;
    - `observed_weakness` with only an `advisory` reference becomes `unknown`.
  - `two_frames_from_one_detector_are_one_source`.
  - `a_version_string_alone_is_unknown`: `version_only` with a frame and no advisory, claiming `observed_weakness`, becomes `unknown`.
  - `version_plus_advisory_is_potential_vulnerability`.
  - `forbidden_words_only_in_the_top_two_grades`.
  - `unknown_codes_are_refused`.
  - `findings_enabled_only_for_exactly_1`.
- [ ] **Step 2:** Run `cargo test --locked --lib security::model security::config`. Expect a compile failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the tests and expect them to pass.
- [ ] **Step 5:** Commit: `KAN-414: security finding model and grade rules`.

### Task 3: The findings set: de-duplication, rate limit, lifecycle

**Files:** create `capture-agent/src/security/findings.rs`.

**Interfaces (produces):**
- `FindingSet::new(agent_start_ms) -> FindingSet`. It is in memory, holds at most `MAX_FINDINGS`, and is used under the caller's `Mutex`.
- `record(&mut self, draft: FindingDraft, registry: &[&str], now_ms) -> Result<Recorded, Rejection>`, where `Recorded` is one of:
  - `New(FindingJson)`;
  - `Updated(FindingJson)`;
  - `Dropped(DropReason::MemoryFull)`.
- `DEDUP_WINDOW_MS` = 600,000. The key is `code` plus the sorted subjects. A repeat within the window of `lastSeen`:
  - bumps `occurrences` and `lastSeen`;
  - keeps the higher grade;
  - merges the evidence, newest 16 kept;
  - reopens a `resolved` finding.
- `DetectorLimiter`: 20 per second for each detector id, as a token bucket. Use `crate::rate_limit` if it fits, otherwise a small local bucket. `admit(detector_id, now) -> bool`.
- `set_state(&mut self, id, to: FindingState, by: Requester, now_ms) -> StateChange`, where `StateChange` is one of `Changed(FindingJson)`, `Unchanged(FindingJson)` or `NotFound`.
- `expire_before(&mut self, cutoff_ms) -> Vec<FindingJson>`: marks findings `expired`, removes them, and returns them for one broadcast.
- `list(since, limit, state) -> Vec<FindingJson>` and `get(id) -> Option<FindingJson>`.
- `insert_loaded(FindingJson)` (Task 4).
- `next_id` skips ids already held.

- [ ] **Step 1:** Write the tests:
  - `a_repeat_within_ten_minutes_updates_the_finding`;
  - `a_repeat_after_ten_minutes_is_a_new_finding`;
  - `subject_order_does_not_matter`;
  - `a_repeat_reopens_a_resolved_finding_but_not_an_acknowledged_one`;
  - `the_limiter_admits_twenty_per_second_per_detector` (detectors are independent);
  - `ack_then_resolve_and_the_no_ops`;
  - `memory_full_drops_new_but_updates_existing`;
  - `expire_before_marks_and_removes`;
  - `list_is_newest_last_seen_first_clamped_and_filtered_by_state`;
  - `ids_skip_loaded_ones`.
- [ ] **Step 2:** Run them. Expect a compile failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them and expect them to pass.
- [ ] **Step 5:** Commit: `KAN-414: findings set with de-duplication, rate limit and lifecycle`.

### Task 4: The findings store

**Files:** create `capture-agent/src/security/store.rs`.

**Interfaces (produces):**
- `FINDINGS_FILE` = `"findings.jsonl"`, `MAX_FINDINGS_BYTES` = 16 MiB and `RETENTION_DAYS` = 3.
- `default_dir() -> Result<PathBuf, Rejection>`: `$HOME/.network-monitor/security`. It creates nothing.
- `FindingStore::open(dir, now_ms)`, over `BoundedLog`, prefix `security`.
- Each line is `{"at": lastSeen-or-change-time, "finding": FindingJson}`.
- Writes:
  - `write_new(&FindingJson, at)` uses `append_soft`;
  - `write_update(&FindingJson, at)` uses `append`.
- `load(max) -> Vec<FindingJson>`: the latest line per id, at most `max` of the newest. Unreadable lines are skipped and logged once.
- `prune_now(now_ms)`.

- [ ] **Step 1:** Write the tests:
  - `latest_line_per_id_wins_on_load`;
  - `new_findings_stop_at_three_quarters_updates_use_the_cap`;
  - `prune_drops_lines_past_three_days`;
  - `a_symlinked_dir_is_refused_with_security_dir`;
  - `a_corrupt_line_is_skipped_on_load`.
- [ ] **Step 2:** Run them. Expect a compile failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them and expect them to pass.
- [ ] **Step 5:** Commit: `KAN-414: findings store`.

### Task 5: Wire contract (Rust)

**Files:**
- `capture-agent/src/wire.rs`:
  - `AgentEvent::{SecurityFinding { finding }, SecurityFindingList { findings }, SecurityFindingDetail { finding }, SecurityError(SecurityErrorJson)}`;
  - `ControlMessage::{AckSecurityFinding { id, requested_by }, ResolveSecurityFinding { id, requested_by }, ListSecurityFindings { since, limit, state }, GetSecurityFinding { id }}`;
  - `DeliveryStatus.security_findings_dropped: Option<u64>`, skipped when `None`.
- Fixtures in `capture-agent/tests/fixtures/security-wire/`:
  - `security_finding.open.json`, `security_finding.resolved.json` (with `stateChangedBy`);
  - `security_finding_list.json`, `security_finding_detail.json`;
  - `security_error.not_found.json`;
  - `ack_security_finding.json`, `resolve_security_finding.json`, `list_security_findings.json`, `get_security_finding.json`;
  - `delivery_status.with_security.json`.

- [ ] **Step 1:** Write `security_wire_tests`: the controls decode from the fixtures, the events encode to them, and the existing `delivery_status` encoding is byte-identical when the new field is `None`.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement. `main.rs`'s exhaustive match routes the new controls in Task 6.
- [ ] **Step 4:** Run them and expect them to pass.
- [ ] **Step 5:** Commit: `KAN-414: security finding wire contract`.

### Task 6: Agent wiring

**Files:**
- Create `capture-agent/src/security/dispatch.rs`.
- Modify `capture-agent/src/main.rs`.

**Interfaces (produces):**
- `SecurityFindings::new(store: Result<FindingStore, Rejection>, caller_auth: bool, agent_start_ms, events: broadcast::Sender<String>) -> SecurityFindings`. It loads findings from the store.
- `record(&self, draft, now_ms) -> Result<(), Rejection>`: the producer API. The order is:
  1. check the draft;
  2. apply it to the set;
  3. write it to the store;
  4. if the limiter admits the detector, broadcast it; otherwise count a drop.
- `handle(&self, message: ControlMessage, now_ms) -> Option<AgentEvent>`: the control replies.
- `handle_disabled(&ControlMessage) -> Option<AgentEvent>`.
- `dropped() -> u64`: an atomic counter that each connection snapshots when it connects.
- `prune(&self, now_ms)`: expire, broadcast, then prune the store.
- **In `main.rs`:**
  - build it when `SECURITY_FINDINGS=1`;
  - route the four controls, running `handle` on `spawn_blocking` because it writes files;
  - add `securityFindingsDropped` to `delivery_status` (current counter minus the value at connect) only with the flag on;
  - add the findings prune to the hourly prune (generalise `spawn_scan_prune` to take a closure).

- [ ] **Step 1:** Write the tests.
  - In `security::dispatch`:
    - `ack_and_resolve_need_caller_auth`;
    - `ack_broadcasts_and_records_who`;
    - `list_and_get_replies`;
    - `unknown_id_is_not_found`;
    - `a_rate_limited_finding_is_counted_and_still_listed`;
    - `findings_survive_a_restart`;
    - `prune_expires_and_broadcasts_once`.
  - In `main.rs`:
    - `flag_off_delivery_status_and_connect_output_are_unchanged`;
    - `flag_off_security_controls_get_findings_disabled`;
    - `flag_on_list_reply_goes_only_to_the_asking_connection`.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the full Rust check from CLAUDE.md §4 and expect it to pass.
- [ ] **Step 5:** Commit: `KAN-414: security findings wiring in the agent`.

### Task 7: TypeScript and relay

**Files:**
- `lib/types.ts`: `SecurityFinding` and its parts, `SECURITY_GRADES`, `SECURITY_ERROR_REASONS`, and a `SecurityControl` union.
- `lib/agent-mapping.ts`: `mapSecurityFindingEvent`, `mapSecurityFindingListEvent`, `mapSecurityFindingDetailEvent`, `mapSecurityErrorEvent`, plus `securityFindingsDropped` on `mapDeliveryStatusEvent` (optional).
- `app/api/control/route.ts`: a `SECURITY_TYPES` list, with the same 403 rule as `SCAN_TYPES`.
  - Ack and resolve take the `sf-\d{1,20}-\d{1,20}` id pattern and `requestedBy` from the authenticated caller.
  - List takes `since` and `limit` counts as for `list_scan_jobs`, plus `state` from the closed set.
- `lib/tab-delivery.ts` and `lib/stream-response.ts`: carry `securityFindingsDropped` like `streamEventsDropped`, and send it to a tab only once the agent has sent it.
- Tests:
  - `lib/__tests__/security-mapping.test.ts` (fixture coverage, as `scan-mapping.test.ts`);
  - `lib/__tests__/security-control-route.test.ts`;
  - cases in `lib/__tests__/tab-delivery.test.ts`: the new count is carried when present and absent when the agent never sent it.

- [ ] **Step 1:** Write the tests.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the web checks from CLAUDE.md §4 and expect them to pass.
- [ ] **Step 5:** Commit: `KAN-414: security finding types, mappers, relay controls and drop count`.

### Task 8: Docs and product definition

- `docs/architecture.md` "Overview" and `README.md`: the spec's product definition, verbatim.
- `docs/wire-protocol.md`:
  - a "Security findings" section (event, grades and rules, controls, replies, errors, the empty code registry);
  - the `delivery_status` field.
- `docs/feature-flags.md`: a `SECURITY_FINDINGS` row.
- `.env.example`: `SECURITY_FINDINGS=`.
- `docs/security.md`: a short section on the store, its permissions, retention and caller auth.

- [ ] **Step 1:** Make the edits.
- [ ] **Step 2:** Run `node .github/scripts/check-agent-docs-sync.mjs` and `node scripts/protocols/check-catalog.mjs`. Expect both to pass.
- [ ] **Step 3:** Commit: `KAN-414: docs and product definition`.

## Not in this PR

- Any detector or code: security spec 2 onwards.
- The Security panel: KAN-415.
- Moving to KAN-253's persistence.
- A per-code de-duplication window, which the spec leaves for later.
- Checking whether evidence references have aged out. The model can mark them `expired`; producers set it.
