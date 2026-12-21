# Provenance Phase 4 (KAN-215) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Label phase 4's scan and security events with `fieldProvenance`, behind `PROVENANCE=1`: `scan_job`, `scan_result`, `scan_change` and `security_finding`, including the jobs, results and findings inside their replies (`scan_job_list`, `scan_job_detail`, `security_finding_list`, `security_finding_detail`).

**Architecture:** Phases 1–3's mechanism is reused unchanged: `capture_agent::model::provenance`, `lib/model.ts`, `uncovered()`, the compact form, `check_fixture`/`stripped`, and shared fixtures under `capture-agent/tests/fixtures/provenance/`. Each wire struct that is a row or a container gains `field_provenance: Option<FieldProvenance>`, last, skipped when `None`. What is new here is that these structs are also **stored** (`~/.network-monitor/scan/store.jsonl`, `~/.network-monitor/security/findings.jsonl`), so labels are put on a **copy at the send edge** and never reach a store line. The flag reaches the two dispatchers through their constructors. The TypeScript mappers keep each map through `readFieldProvenance`. The relay passes these events through, so it changes nothing.

**Tech Stack:** Rust (serde), TypeScript, vitest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-17-provenance-confidence-design.md`, phase 4 ("Scan and security"). Approved by James on 2026-12-17. Phase 3's plan (`docs/superpowers/plans/2026-12-21-provenance-phase3.md`) is the model.

## Global Constraints

- **Flag off: byte-identical output**, on the wire and in both stores. No existing fixture file is edited (`tests/fixtures/scan-wire/`, `tests/fixtures/security-wire/` included).
- **Stores never carry labels**, flag on or off. A store line written with the flag on is byte-identical to one written with it off. The new field is `#[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]`, so an older or hand-edited store line can't inject a map either.
- **Flag:** `PROVENANCE` exactly `"1"`, read once at startup (`provenance_on` in `main.rs`), passed to `dispatch::Scanner::new` and `dispatch::SecurityFindings::new` (`main.rs` about lines 3025 and 3069). Never read per event.
- **Labels, confidence, reasons, compact form, `calculated` rules:** as in phases 1–3 and the spec. A compact entry means `source: "capture"` only, so nothing in this phase is compact.
- **A label is never more confident than its evidence.** The agent's own records are `observed`/`agent`; a probe's outcome is `measured`/`scan`; a reading of that outcome is `inferred`; a detector's judgement is `inferred`/`detector`.
- **`Eq` goes where the map goes.** `ProvenanceEntry` can't be `Eq` (`Alternative.value` is a `serde_json::Value`). Each struct that gains the field drops `Eq` (keeps `PartialEq`), as phase 3 did for the Expert Info `FindingJson`; so do the structs that hold them (`StoreRecord`, `StoreLine`, the list and detail replies).
- **Key order is unchanged.** `fieldProvenance` is the last key of its object.
- Rust and TypeScript change in the same PR. No cap or retention changes.

### New sources

`scan` (an active probe's outcome) and `detector` (a security detector's judgement). Both are added to `docs/data-model.md`'s source list.

### Structural fields added in phase 4

Never labelled, and the coverage helper skips them whole:

- `jobId` on `scan_result` and `scan_change`: a reference, like `flowId` and `frameId`;
- on a security finding: `schemaVersion`; `detector` (the producer's identity); `subjects` and `evidence`. Subjects are the finding's identity (its de-duplication key is `code` plus subjects) and evidence entries are references to frames, flows and results, like `frameId`. Each referenced record carries its own provenance where it is sent.

`id` and `type` are already structural.

### Label table

| Object | Field | Entry |
|---|---|---|
| `scan_job` (and each `jobs[]`, `job`) | `method`, `scope`, `requested`, `portSet`, `profile`, `ticket`, `clientRef` | `observed`, source `agent` (the agent's record of the authorized request) |
| | `state`, `queuedAtMs`, `endedAtMs` | `observed`, source `agent` |
| | `effectiveCount` | `calculated` `scan_scope/1`, from `requested`, `scope` |
| | `failure` | container |
| `failure` | `reason`, `detail` | `observed`, source `agent` |
| `scan_result` (and each `results[]`) | `host`, `at` | `observed`, source `agent` |
| | `ports` | container; `ports: []` is `observed`/`agent` |
| `ports[]` | `port`, `transport` | `observed`, source `agent` (what was probed) |
| | `evidence` | `measured`, source `scan` |
| | `state` | `inferred`, source `scan`, method `port_state/1` |
| `scan_change` | `kind` | `inferred`, source `scan`, method `scan_diff/1` |
| | `before`, `after` | `measured`, source `scan` |
| | `host`, `port`, `at` | `observed`, source `agent` |
| `security_finding.finding` (and each `findings[]`) | `code`, `visibilityGaps` | `inferred`, source `detector` |
| | `grade` | `inferred`, source `detector`, method `grade_ladder/1` (the agent steps a claim down to what its evidence meets) |
| | `summary` | `calculated` `finding_summary/1`, from `code` |
| | `firstSeen`, `lastSeen`, `occurrences`, `state`, `stateChangedAt` | `observed`, source `agent` |
| | `confidence`, `stateChangedBy` | containers |
| `confidence` | `level`, `reason` | `inferred`, source `detector` |
| `stateChangedBy` | `via`, `subject` | `observed`, source `relay` (as the relay authenticated the caller) |

A `calculated` entry with inputs takes its weakest input's confidence (`summary` is medium, from an inferred `code`), as phase 3's finding summary does.

## Review Focus

1. **A labelled copy reaching a store.** An operator acks a finding with the flag on; the store line written must have no `fieldProvenance`. Test in Task 2 (and Task 1 for `write_job_end`).
2. **A store line that already has `fieldProvenance`** (hand-edited or from a future build) is read without error and the map is dropped, so reloaded records are labelled fresh. Tests in Tasks 1 and 2.
3. **Reloaded jobs and findings** sent in `scan_job_list` and `security_finding_list` replies are labelled the same as live ones. Tests in Tasks 1 and 2.
4. **`expired` broadcast at the hourly prune** carries labels too (it is a send site). Test in Task 2.
5. **`scan_result` and `scan_change` have no producer yet** (KAN-406, KAN-410). Their labellers are public and documented as the producers' job; their fixtures prove the labels now. Task 1; doc line in Task 4.

---

### Task 1: Scan events

**Files:**
- Modify: `capture-agent/src/wire.rs` (structs about lines 1205–1360; tests in `mod tests`)
- Modify: `capture-agent/src/scan/dispatch.rs` (`Scanner::new` about line 194; sends about lines 355, 382, 680, 718), `capture-agent/src/scan/store.rs`, `capture-agent/src/main.rs` (about line 3025), plus `field_provenance: None` in every literal the compiler names
- Create: `capture-agent/tests/fixtures/provenance/scan_job.json`, `scan_result.json`, `scan_change.json`

**Interfaces:**
- Produces: `wire::SCAN_STRUCTURAL: &[&str] = &["type", "id", "jobId"]`; `ScanJobJson::labelled(&self) -> ScanJobJson`, `ScanResultJson::labelled(&self) -> ScanResultJson`, `ScanChangeJson::labelled(&self) -> ScanChangeJson` (each returns a labelled copy, the nested `failure` and `ports[]` included).

- [ ] **Step 1: Write the failing tests** in `wire.rs` `mod tests`:
  - `scan_job_fixture`: `check_fixture("scan_job", on, off, SCAN_STRUCTURAL)` on a failed job (with `ticket`, `clientRef`, `failure`, `endedAtMs`), where `on` is the job's `labelled()` in an `AgentEvent::ScanJob`.
  - `scan_result_fixture`: two ports (one `open`/`connected`, one `unknown`/`no_reply`).
  - `scan_change_fixture`: `port_opened` with `port`, `before`, `after`.
  - `scan_result_with_no_ports_labels_the_empty_array`: `ports: []` gets `observed`/`agent`.
  - `scan_job_effective_count_is_calculated_from_the_request`: the entry is `{"label":"calculated","confidence":"high","method":"scan_scope/1","from":["requested","scope"]}`.
- [ ] **Step 2: Run** `cargo test --locked --lib scan_` — Expected: compile failure (`labelled` and the field don't exist).
- [ ] **Step 3: Implement.** Add the field (attributes as in Global Constraints) to `ScanJobJson`, `ScanFailureJson`, `ScanPortJson`, `ScanResultJson`, `ScanChangeJson`; drop `Eq` where the compiler requires it. Write the three `labelled` methods per the label table, then the fixtures from the tests' output, checked by hand against the table.
- [ ] **Step 4: Write the failing send-edge tests** in `scan/dispatch.rs` and `scan/store.rs` tests:
  - `a_job_is_broadcast_labelled_when_the_flag_is_on` and `... unlabelled_when_off` (a `Scanner` built with `provenance: true`/`false`; read the broadcast line).
  - `a_job_list_reply_labels_reloaded_jobs`: a job reloaded from the store comes back in `scan_job_list` with its map.
  - `store_lines_never_carry_provenance`: with the flag on, run a job to its end; the store file contains no `fieldProvenance`.
  - `a_store_line_with_a_map_reads_without_it`: a `StoreRecord` line with a `fieldProvenance` key deserializes and the job's field is `None`.
- [ ] **Step 5: Run** them — Expected: compile failure on `Scanner::new`'s new argument.
- [ ] **Step 6: Implement.** `Scanner::new(.., provenance: bool)` keeps it; every send and reply above sends `labelled()` copies when it is set; store writes keep the unlabelled value. `main.rs` passes `provenance_on`; tests pass `false` unless they test the flag.
- [ ] **Step 7: Run** `cargo test --locked` and `cargo clippy --all-targets --locked -- -D warnings` — Expected: all pass, and `scan_wire_tests` still pass unchanged (flag off is byte-identical).
- [ ] **Step 8: Commit** `KAN-215: fieldProvenance on scan events`.

### Task 2: Security findings

**Files:**
- Modify: `capture-agent/src/security/model.rs` (`FindingJson`, `Confidence`, `ChangedBy`), `capture-agent/src/security/dispatch.rs` (`SecurityFindings::new` about line 76; sends about lines 144, 257, 261, 286, and the prune's `expired` broadcast), `capture-agent/src/security/store.rs`, `capture-agent/src/main.rs` (about line 3069), plus literals the compiler names
- Create: `capture-agent/tests/fixtures/provenance/security_finding.json`

**Interfaces:**
- Produces: `security::model::FINDING_STRUCTURAL: &[&str] = &["type", "id", "schemaVersion", "detector", "subjects", "evidence"]`; `FindingJson::labelled(&self) -> FindingJson` (nested `confidence` and `stateChangedBy` included).

- [ ] **Step 1: Write the failing tests** in `security/model.rs` tests (or `wire.rs` beside `security_wire_tests`, wherever `check_fixture` is reachable):
  - `security_finding_fixture`: an acknowledged finding with `stateChangedAt` and `stateChangedBy` (`via: "session"`, `subject`), two subjects, two evidence refs, one visibility gap.
  - `security_finding_summary_is_medium_from_an_inferred_code`: `summary` is `{"label":"calculated","confidence":"medium","method":"finding_summary/1","from":["code"]}`.
  - `an_open_finding_has_no_state_changed_entries`: no `stateChangedAt` entry and no `stateChangedBy` object.
- [ ] **Step 2: Run** — Expected: compile failure.
- [ ] **Step 3: Implement** the field on the three structs, `labelled()`, `Eq` removals and the fixture.
- [ ] **Step 4: Write the failing send-edge tests** in `security/dispatch.rs` / `store.rs` tests:
  - `a_finding_is_broadcast_labelled_when_the_flag_is_on` and `... unlabelled_when_off`.
  - `list_and_detail_replies_label_their_findings`, including one reloaded from the store and an unchanged ack's `security_finding_detail`.
  - `the_prune_expired_broadcast_is_labelled`.
  - `an_ack_with_the_flag_on_writes_an_unlabelled_store_line`.
  - `a_store_line_with_a_map_reads_without_it`.
- [ ] **Step 5: Run** — Expected: compile failure on `SecurityFindings::new`'s new argument.
- [ ] **Step 6: Implement.** `SecurityFindings::new(.., provenance: bool)`; label copies at every send and reply; store writes stay unlabelled.
- [ ] **Step 7: Run** `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo fmt --check` — Expected: all pass, `security_wire_tests` unchanged.
- [ ] **Step 8: Commit** `KAN-215: fieldProvenance on security findings`.

### Task 3: TypeScript mappers

**Files:**
- Modify: `lib/agent-mapping.ts` (`mapScanJobEvent`, `scanPort`, `mapScanResultEvent`, `mapScanChangeEvent`, `securityFinding`), `lib/types.ts` (`ScanJob`, `ScanFailure`, `ScanPort`, `ScanResult`, `ScanChange`, `SecurityFinding`, its confidence type, `ScanRequestedBy` where used as `stateChangedBy`)
- Create: `lib/__tests__/provenance-scan.test.ts`

**Interfaces:**
- Consumes: Tasks 1–2's fixtures; `fp`, `load`, `noMaps`, `stripped`, `MAP_KEY` from `lib/__tests__/helpers/provenance-fixtures.ts`.

- [ ] **Step 1: Write the failing tests:** each fixture passes `uncovered()` with the structural lists above; each mapper keeps every map at its level (`job.failure`, `result.ports[i]`, `finding.confidence`, `finding.stateChangedBy`) equal to `fp(raw)`; the stripped fixtures map with `noMaps`; the list and detail mappers keep the maps of their entries.
- [ ] **Step 2: Run** `npx vitest run lib/__tests__/provenance-scan.test.ts` — Expected: FAIL (maps dropped).
- [ ] **Step 3: Implement** with `...withFieldProvenance(w)` at each object, last, as phase 3 did; optional `fieldProvenance?: FieldProvenance` on each type.
- [ ] **Step 4: Run** the file, then `npx vitest run`, `tsc --noEmit`, `npm run lint` — Expected: the new file passes; `scan-mapping` and `security-mapping` tests unchanged; tsc and lint clean.
- [ ] **Step 5: Commit** `KAN-215: browser mappers keep scan and security provenance`.

### Task 4: Docs

- [ ] `docs/data-model.md`: sources `scan` and `detector`; phase 4 structural fields; the label table; the ruling that stores never carry labels; event table "yes" for the four events and the replies.
- [ ] `docs/wire-protocol.md`: a `fieldProvenance` note under each scan event, the replies, and `security_finding`; `scan_result` and `scan_change` producers (KAN-406, KAN-410) send `labelled()` copies when the flag is on.
- [ ] `docs/feature-flags.md`: phases 1–4 and their events.
- [ ] `.ai/TEST_STATUS.md`: the phase 4 checks, as run.
- [ ] Run `node .github/scripts/check-agent-docs-sync.mjs` and `node scripts/protocols/check-catalog.mjs` — Expected: both pass. Commit `KAN-215: document phase 4 provenance`.
