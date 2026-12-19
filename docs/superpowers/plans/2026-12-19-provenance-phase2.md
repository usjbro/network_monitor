# Provenance Phase 2 (KAN-215) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Label phase 2's rollup and series events with `fieldProvenance`, behind `PROVENANCE=1`. The events are `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `io_buckets` and `tcp_samples`.

**Architecture:** Phase 1's mechanism is reused unchanged: `capture_agent::model::provenance`, `lib/model.ts`, `uncovered()`, the compact form and shared fixtures. Each wire struct that is a row or a container gains `field_provenance: Option<FieldProvenance>`. It is the struct's last field, skipped when `None`, and set only when the flag is on, exactly as phase 1 did for `ConnectionJson`.

The labels are **not** attached to the encoded JSON value, as `measurement/labels.rs` does. The agent's `serde_json` has no `preserve_order`, so a value round trip sorts keys alphabetically, and `tcp_samples` framing needs `type` first and `requestId` second.

The TypeScript mappers keep each map, read through `readFieldProvenance`.

**Tech Stack:** Rust (serde), TypeScript, vitest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-17-provenance-confidence-design.md`, phase 2 ("Rollups and series"), approved by James on 2026-12-17. Phase 1's plan, `docs/superpowers/plans/2026-12-17-provenance-phase1.md`, defines the shared types this plan uses.

## Global Constraints

- **Flag off: byte-identical output.** Every event is byte-identical to today, and no existing fixture file is edited.
- **Flag:** `PROVENANCE` is on only when it is exactly `"1"`. The agent reads it once (`provenance_on` in `main.rs`, `enabled_from_env()` elsewhere).
- **Labels, confidence, reasons, ceilings, compact form, `calculated` rules:** as in phase 1 and the spec. A compact entry means `source: "capture"` only.
- **Spec label table:** the following are `observed`:
  - byte and packet counts and addresses;
  - drop counters (OS counters use source `os`).

  "Rates, durations, percentiles, loss ratios, rollup totals" are `calculated`. A heuristic or lookup is `inferred`.
- **A label is never more confident than its evidence** (spec, "Problem"). When the agent can't tell which basis applies, it uses the weaker label.
- **Size bounds hold with the flag on:**
  - `io_buckets` lines stay within `io_series::MAX_LINE_BYTES` (64 KiB);
  - `tcp_samples` replies stay within `wire::TCP_SAMPLES_MAX_LINE_BYTES`.

  No cap is raised.
- **Key order is unchanged.** `tcp_samples` keeps `type` first and `requestId` second, and `fieldProvenance` is always the last key of its object.
- Rust and TypeScript change in the same PR.

### Structural fields added in phase 2

These never get an entry:

- `requestId`, `generation`, `firstIndex`, `nextIndex`, `more`, `droppedOlder`: paging and request echoes;
- `revision`, `epoch`, `bucketMs`: series bookkeeping;
- `cap`, `topN`: the agent's own configured bounds.

### Label table

| Event / object | Field | Entry |
|---|---|---|
| endpoint and conversation rows | `host`, `localAddr`, `remoteAddr` | `observed` |
| | `rxBytesTotal`, `txBytesTotal`, `rxPacketsTotal`, `txPacketsTotal` | `calculated` `sum/1`, plus `partial_flow` when `historyComplete` is false |
| | `flowCount` | `calculated` `count/1`, plus `partial_flow` when `historyComplete` is false |
| | `rxSpeed`, `txSpeed` | `calculated` `rate/1`, from the matching `*BytesTotal` (as in phase 1's `connection_provenance`) |
| | `historyComplete` | `observed`, source `agent` |
| | `firstSeenMs` | `observed`, plus `partial_flow` when `historyComplete` is false |
| | `lastSeenMs` | `observed` |
| | `durationMs` | `calculated` `duration/1`, from `firstSeenMs` and `lastSeenMs` |
| | `processName`, `pid` | `unknown` when `processName == "unknown"` or `pid == 0`; otherwise `inferred` `process_lookup` |
| | `ja3Label` | `inferred` `capture`, method `ja3_labels/1` |
| | `observedName` | `inferred` `capture`, method `dns_answer/1` (an address can have many names) |
| `bounds` (both rollups) | `tracked`, `evictions`, `unkeyed` | `observed`, source `agent` |
| | `sinceMs`, `horizonMs` | `observed`, source `agent`; `unknown` when `null` |
| `bounds.totals`, `bounds.evicted` | `rxBytes`, `txBytes`, `rxPackets`, `txPackets` | `calculated` `sum/1` |
| `service_time_update` rows | `protocol` | `observed` |
| | `answered`, `unanswered`, `untracked`, `sampleCount` | `calculated` `count/1` |
| | `minUs`, `maxUs`, `medianUs`, `p95Us` (when present) | `calculated` `min/1`, `max/1`, `median/1`, `p95/1`, from `sampleCount`. No `insufficient_samples`: no minimum is defined for service time. |
| `protocol_hierarchy_update` nodes | `name` at depth 4 (the app layer: root 0, Ethernet 1, IP 2, transport 3) | `inferred` `capture`, method `app_protocol/1`, reason `heuristic`. The tree merges port-guessed and decoded protocols, so this is the weaker label. |
| | `name` at any other depth | `observed` |
| | `bytes`, `packets` | `calculated` `sum/1` |
| | `children: []` | `observed` (no deeper layer seen); a non-empty `children` is a container |
| `io_buckets` (top level) | `coveredFromMs`, `coveredToMs` | `observed`, source `agent` |
| | `notObserved: []`, `series: []` | `observed`, source `agent`; non-empty means a container |
| `io_buckets.notObserved[]` | `fromMs`, `toMs`, `reason` | `observed`, source `agent` |
| `io_buckets.loss` | `kernelDropped`, `ifDropped` | `observed`, source `os` |
| | `unparseable` | `observed` |
| | `evaluationSkipped` | `observed`, source `agent` |
| `io_buckets.series[]` | `late` | `observed`, source `agent` |
| | `buckets`, `lateBuckets` | `calculated` `bucket/1`, plus `capture_drops` when this line's `loss.kernelDropped + loss.ifDropped > 0` |
| `tcp_samples` (top level; the page is flattened into it) | `found`, `stale` | `observed`, source `agent` |
| | `handshakeSeen` | `observed` |
| | `windowScale` | container when present; `unknown` when `null` |
| | `relativeTo` | `calculated` `seq_base/1`, from `handshakeSeen` |
| | `labels` | `inferred` `capture`, method `tcp_analysis/1` |
| `windowScale` | `local`, `remote` | `observed` |
| `seqBase` | `outbound`, `inbound` | `observed` |
| `samples`, `head.columns` | `tUs`, `win`, `len`, `flags` | `observed` |
| | `seq`, `ack` | `calculated` `relative_seq/1` |
| | `mark` | `inferred` `capture`, method `tcp_analysis/1` |
| | `rttUs` | `calculated` `ack_rtt/1` |

`head` holds only a structural field (`firstIndex`) and a container (`columns`), so it carries no map. A `found: false` or `stale: true` reply carries only `found` and `stale` in its map.

## Review Focus

1. **The `io_buckets` byte bound with the flag on.** The worst-case line (most series, longest buckets) must stay within `MAX_LINE_BYTES`, so the estimator has to count the maps. Test in Task 3.
2. **`tcp_samples` with the flag on.** The worst-case page must stay within the ceiling, with `type` first and `requestId` second. Test in Task 3.
3. **Evicted history.** With `historyComplete: false`, the totals, `flowCount` and `firstSeenMs` must carry `partial_flow`, and the speeds inherit it. Test in Task 1.
4. **Placeholders and nulls.** `processName: "unknown"` / `pid: 0`, a `null` `sinceMs`/`horizonMs`, and a `null` `windowScale` must be `unknown`, never `observed`. Tests in Tasks 1 and 3.
5. **Empty arrays.** A leaf's `children: []`, `series: []` and `notObserved: []` must get an entry, not go missing. Tests in Tasks 2 and 3.

---

### Task 1: Rust rollups (`endpoint_rollup`, `conversation_rollup`)

**Files:**
- Modify: `capture-agent/src/wire.rs`. Add `field_provenance` to `EndpointJson`, `ConversationJson`, `BoundsJson` and `TrafficJson`.
- Modify: `capture-agent/src/main.rs`, at the rollup encode sites (`EndpointRollup`, `ConversationRollup`). Pass `provenance_on`.
- Create: `capture-agent/tests/fixtures/provenance/endpoint_rollup.json` and `conversation_rollup.json`.

**Interfaces (Produces):**
- `pub fn endpoint_provenance(e: &EndpointJson) -> FieldProvenance` and `pub fn conversation_provenance(c: &ConversationJson) -> FieldProvenance`. They share a private `rollup_row_provenance(...)` for the common fields.
- `pub fn bounds_provenance(b: &BoundsJson) -> FieldProvenance` and `pub fn traffic_provenance() -> FieldProvenance`.
- `.with_provenance(on: bool) -> Self` on `EndpointJson`, `ConversationJson` and `BoundsJson`. `BoundsJson` also labels its `totals` and `evicted`.
- `pub const ROLLUP_STRUCTURAL: &[&str] = &["type", "cap", "topN"];`

- [ ] **Step 1: Write the fixtures.** Each holds one encoded event with two rows: one with `historyComplete: true` and a real process, and one with `historyComplete: false`, `processName: "unknown"`, `pid: 0` and a `null` `sinceMs`. Every entry follows the label table. Hand-write one row, then check it against the table, entry by entry.
- [ ] **Step 2: Write the failing tests** in `wire.rs` tests:
  - `endpoint_rollup_fixture` and `conversation_rollup_fixture`: with the flag on, the encoded event equals its fixture.
  - Flag off: the encoded event equals the fixture with every `fieldProvenance` key removed (phase 1's strip helper).
  - `uncovered(&fixture, ROLLUP_STRUCTURAL)` is empty.
  - `evicted_history_marks_totals_partial`: for the `historyComplete: false` row, `rxBytesTotal`, `flowCount`, `firstSeenMs` and `rxSpeed` each carry `reasons: ["partial_flow"]` and confidence `medium`.
- [ ] **Step 3: Run** `cd capture-agent && cargo test --locked rollup`. Expected: FAIL, because the functions don't exist yet.
- [ ] **Step 4: Implement** the functions and fields. Thread `provenance_on` to the two encode sites in `main.rs`.
- [ ] **Step 5: Run** `cargo test --locked rollup`. Expected: PASS. Then run the full `cargo test --locked`; the existing `encodes_endpoint_rollup_exactly` tests stay green.
- [ ] **Step 6: Commit** with the message `KAN-215: fieldProvenance on endpoint and conversation rollups`.

### Task 2: Rust `protocol_hierarchy_update` and `service_time_update`

**Files:**
- Modify: `capture-agent/src/wire.rs`. Add `field_provenance` to `ProtocolNodeJson` and `ServiceTimeSummaryJson`.
- Modify: `capture-agent/src/main.rs`, at the encode sites. Pass `provenance_on`.
- Create: `capture-agent/tests/fixtures/provenance/protocol_hierarchy_update.json` and `service_time_update.json`.

**Interfaces (Produces):**
- `pub fn label_protocol_tree(node: &mut ProtocolNodeJson, depth: u8)`. It is recursive; the root is depth 0.
- `pub fn service_time_provenance(s: &ServiceTimeSummaryJson) -> FieldProvenance`. It labels a timing field only when it is present.
- `pub const HIERARCHY_STRUCTURAL: &[&str] = &["type"];` and `pub const SERVICE_TIME_STRUCTURAL: &[&str] = &["type"];`

- [ ] **Step 1: Write the fixtures.**
  - The hierarchy fixture is root → Ethernet → IP → TCP → one app-layer leaf (`children: []`), plus one leaf at transport depth.
  - The service-time fixture has two rows: one with every timing field, and one with `sampleCount: 0` and none.
- [ ] **Step 2: Write the failing tests:**
  - `protocol_hierarchy_fixture` and `service_time_fixture`: flag on equals the fixture, flag off equals the stripped fixture, and `uncovered` is empty.
  - `app_layer_name_is_heuristic`: the depth-4 `name` is `inferred`, confidence `low`, reason `heuristic`. The depth-3 `name` is `"observed"`.
  - `leaf_children_get_an_entry`: every `children: []` has an entry.
- [ ] **Step 3: Run** `cargo test --locked hierarchy service_time`. Expected: FAIL.
- [ ] **Step 4: Implement** the functions and fields, and wire them in `main.rs`.
- [ ] **Step 5: Run** the same tests, then the full `cargo test --locked`. Expected: PASS.
- [ ] **Step 6: Commit** with the message `KAN-215: fieldProvenance on protocol hierarchy and service time`.

### Task 3: Rust `io_buckets` and `tcp_samples`, within their size bounds

**Files:**
- Modify: `capture-agent/src/wire.rs`. Add `field_provenance` to the following:
  - `IoBucketsJson`, the top-level map of the flattened event;
  - `IoLossJson`, `IoNotObservedJson` and `IoSeriesBucketsJson`;
  - `TcpSamplesJson`, whose top-level map also covers the flattened page's fields;
  - `WindowScaleJson`, `SeqBaseJson` and `TcpSampleColumnsJson`.

  `TcpSamplesPageJson` and `TcpHeadJson` get no field.
- Modify: `capture-agent/src/io_series.rs`. `build_lines(..., provenance: bool)`. When the flag is on, the line estimate adds the map overhead.
- Modify: `wire.rs`, adding a `provenance: bool` argument to `answer_tcp_samples` and `encode_tcp_samples_reply`'s callers. Also modify `main.rs`, threading `provenance_on` to both.
- Create: `capture-agent/tests/fixtures/provenance/io_buckets.json` and `tcp_samples.json`.

**Interfaces (Produces):**
- `pub fn label_io_buckets(b: &mut IoBucketsJson)`. It labels the top level, `loss`, each `notObserved` row and each series row. It applies `capture_drops` per the label table.
- `pub fn label_tcp_samples(r: &mut TcpSamplesJson)`.
- The `io_series` overhead constants are computed from a serialized representative map, never hand-counted:
  - `fn provenance_line_overhead() -> usize`: the top-level map plus `loss`;
  - `fn provenance_series_overhead() -> usize`: one series row's map;
  - `fn provenance_gap_overhead() -> usize`: one `notObserved` row's map.

  Each is computed once (`OnceLock`).
- `pub const IO_BUCKETS_STRUCTURAL: &[&str] = &["type", "revision", "epoch", "bucketMs", "id"];`
- `pub const TCP_SAMPLES_STRUCTURAL: &[&str] = &["type", "requestId", "connectionId", "generation", "firstIndex", "nextIndex", "more", "droppedOlder"];`

- [ ] **Step 1: Write the fixtures.**
  - `io_buckets`: two series (one plain, one aggregate), one `notObserved` gap, and `loss.kernelDropped: 3`, so the buckets carry `capture_drops`.
  - `tcp_samples`: a found page with `head`, two labelled samples and `windowScale: null`.
- [ ] **Step 2: Write the failing tests:**
  - `io_buckets_fixture` and `tcp_samples_fixture`: flag on equals the fixture, flag off equals the stripped fixture, and `uncovered` is empty.
  - `io_buckets_empty_arrays_get_entries`: with `series: []` and `notObserved: []`, both keys have an `observed`/`agent` entry.
  - `io_buckets_lines_stay_bounded_with_provenance`: the existing worst-case test (`io_buckets_lines_carry_7_tuples_for_aggregate_series_only_and_stay_bounded`) runs with `provenance: true`, and every line is `<= MAX_LINE_BYTES`.
  - `tcp_samples_with_provenance_keeps_type_and_request_id_first_and_fits`:
    - the worst-case page encoded with the flag on starts with `{"type":"tcp_samples","requestId":`;
    - it is `<= TCP_SAMPLES_MAX_LINE_BYTES`;
    - `windowScale` is `unknown`.
  - `tcp_samples_not_found_labels_found_and_stale_only`.
- [ ] **Step 3: Run** `cargo test --locked io_buckets tcp_samples`. Expected: FAIL.
- [ ] **Step 4: Implement:**
  - the labellers, fields and overhead constants;
  - make `build_lines`' `fits` check include the overheads when `provenance` is on;
  - thread the flag through `main.rs`.
- [ ] **Step 5: Run** the same tests, then the full `cargo test --locked`, then `cargo clippy --all-targets --locked -- -D warnings` and `cargo fmt --check`. Expected: PASS.
- [ ] **Step 6: Commit** with the message `KAN-215: fieldProvenance on io_buckets and tcp_samples, within size bounds`.

### Task 4: TypeScript mappers keep the maps

**Files:**
- Modify: `lib/agent-mapping.ts`. Spread `withFieldProvenance(w)` in the following:
  - `mapRollupRow`, `mapRollupBounds` and `mapRollupTraffic`;
  - `mapProtocolNode` (every node);
  - `mapServiceTimeUpdateEvent` (each row);
  - `mapIoBucketsEvent` (top level, `loss`, each `notObserved` row, each series row);
  - `mapTcpSamplesReply` (top level, `windowScale`, `seqBase`, `samples`, `head.columns`).
- Modify: `lib/types.ts` (`Endpoint`, `Conversation`, `RollupBounds`, `RollupTraffic`, `ProtocolNode`, `ServiceTimeSummary`, `IoBuckets` and its loss, gap and series types) and `lib/tcp-samples-reply.ts` (the page types). Each gets an optional `fieldProvenance?: FieldProvenance`.
- Create: `lib/__tests__/provenance-rollups.test.ts`.

**Interfaces:**
- Consumes: `readFieldProvenance` and `uncovered` from `lib/model.ts`, and the six Rust fixtures.
- Produces: an optional `fieldProvenance` on each type above. Nothing in the UI reads it in this phase.

- [ ] **Step 1: Write the failing tests.** For each of the six fixtures:
  - the mapper accepts it, so no strict check rejects the new key;
  - each mapped object's `fieldProvenance` equals `readFieldProvenance` of the fixture's map at that position;
  - mapping the stripped fixture gives an object with no `fieldProvenance` key, the same as today;
  - TS `uncovered(fixture, <the Rust structural list>)` is empty.
- [ ] **Step 2: Run** `npx vitest run lib/__tests__/provenance-rollups.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement** the spreads and type fields. Where a mapper rejects unknown keys, allow `fieldProvenance` only.
- [ ] **Step 4: Run** the test, then `npx vitest run`, `./node_modules/.bin/tsc --noEmit` and `npm run lint`. Expected: PASS. The only failures allowed are the known 5 macOS `follow-replay-audit` ones.
- [ ] **Step 5: Commit** with the message `KAN-215: browser mappers keep rollup and series provenance`.

### Task 5: Docs

**Files:**
- Modify: `docs/data-model.md`:
  - add the six events to the "Field provenance" column of the event table;
  - add the phase 2 structural fields;
  - add the two rulings: the hierarchy app layer is `heuristic`, and io bucket `capture_drops` is per line.
- Modify: `docs/wire-protocol.md`, adding a `fieldProvenance` note under each of the six events. Each note says the event is additive, appears only with `PROVENANCE=1`, and keeps the `tcp_samples` key order.
- Modify: `docs/feature-flags.md`. The PROVENANCE row stays "in progress" and its note lists phases 1–2 done.

- [ ] **Step 1: Write the doc changes.**
- [ ] **Step 2: Run** `node .github/scripts/check-agent-docs-sync.mjs` and `node scripts/protocols/check-catalog.mjs`. Expected: PASS.
- [ ] **Step 3: Commit** with the message `KAN-215: document phase 2 provenance`.
