# Provenance Phase 3 (KAN-215) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Label phase 3's capture and coverage events with `fieldProvenance`, behind `PROVENANCE=1`: `packet`, `finding`, `capture_stats`, `delivery_status` and `capture_config`. Measure what the labels cost `packet`, and report that to James before merging.

**Architecture:** Phase 1–2's mechanism is reused unchanged: `capture_agent::model::provenance`, `lib/model.ts`, `uncovered()`, the compact form, `check_fixture`/`stripped`, and shared fixtures. Each wire struct that is a row or a container gains `field_provenance: Option<FieldProvenance>`. It is the last field, skipped when `None`, and set only when the flag is on, as phase 2 did. The relay builds each browser tab's own `delivery_status`, so it labels that event itself when its `PROVENANCE=1` is set, as phase 1's relay events do. The TypeScript mappers keep each map, read through `readFieldProvenance`.

**Tech Stack:** Rust (serde), TypeScript, vitest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-17-provenance-confidence-design.md`, phase 3 ("Capture and coverage") and "Costs" ("`packet` is the heaviest … Phase 3 measures it against the delivery budget and reports the measurement to James before merging"). Approved by James on 2026-12-17. Phase 2's plan (`docs/superpowers/plans/2026-12-19-provenance-phase2.md`) is the model.

## Global Constraints

- **Flag off: byte-identical output.** Every event is byte-identical to today, and no existing fixture file is edited.
- **Flag:** `PROVENANCE` is on only when it is exactly `"1"`. The agent reads it once, at startup (`provenance_on` in `main.rs`), and passes it to the capture loop and the connection writer. It is never read per packet. The relay uses `isProvenanceEnabled()`.
- **Labels, confidence, reasons, ceilings, compact form, `calculated` rules:** as in phases 1–2 and the spec. A compact entry means `source: "capture"` only.
- **A label is never more confident than its evidence.** When the agent can't tell which basis applies, it uses the weaker label. A placeholder value (a zero standing for "not known") is `unknown`, never `observed`.
- **No cap is raised.** The packet limiter (100 a second), the 1,024-event stream queue and the relay's 16 MiB line limit stay as they are.
- **Key order is unchanged.** `fieldProvenance` is always the last key of its object.
- Rust and TypeScript change in the same PR.

### Structural fields added in phase 3

These never get an entry:

- the packet field registry's naming keys, on each `fields[]` row: `path`, `label`, `group`, `region` (and `type`, already structural);
- `frameId` on a finding, a reference like the already-structural `flowId`.

`id` (packet and finding) is already structural.

### Label table

| Event / object | Field | Entry |
|---|---|---|
| `packet.packet` | `timestamp`, `protocol`, `src`, `dst`, `length`, `hexDump`, `headerHexDump` | `observed` |
| | `relativeTimeMs` | `observed`, source `agent` |
| | `layer` | `calculated` `osi_layer/1` (no `from`: it also depends on what decoded) |
| | `summary` | `calculated` `summary/1`, from `protocol`, `src`, `dst` |
| | `fields: []` | `observed` (nothing decoded); a non-empty `fields` is a container |
| `packet.packet.fields[]` | `value` (when present) | `observed`, except the rows below |
| | `value` of `dns.time_us`, `http.time_us` | `calculated` `service_time/1` |
| | `value` of `dns.response_to`, `http.response_to`, `dns.response.duplicate` | `inferred` `capture`, method `transaction_match/1` (HTTP matches the oldest outstanding request, which can be wrong) |
| | `value` of `tls.ja3` | `calculated` `ja3/1` |
| | `value` of `tls.ja3_label` | `inferred` `capture`, method `ja3_labels/1` |
| | `offset`, `len` | `observed`; both `unknown` when `len == 0` (a derived field or a reassembled DNS message: no byte range in this frame) |
| `finding.finding` | `timestamp` | `observed` (the triggering frame's capture time); for `unanswered-request`, `observed` source `agent` (the agent's clock when the request expired) |
| | `code` | `connection-reset`, `malformed-frame`: `observed`. `retransmission`: `inferred` `capture`, method `tcp_analysis/1`. `unanswered-request`: `inferred` `capture`, method `transaction_match/1` (no response *seen*) |
| | `severity` | `calculated` `severity/1`, from `code` |
| | `summary` | `calculated` `finding_summary/1`, from `code` |
| `capture_stats.stats` | `received`, `dropped`, `ifDropped` | `observed`, source `os`; all three `unknown` when the agent has no `pcap::Stat` yet (before the first poll, and always during a file replay) |
| | `unparseableFrames` | `observed` |
| | `relayLaggedEvents`, `totalConnectionsObserved`, `capacityEvictions`, `idleEvictions`, `observedNameEvictions`, `replayWaiting` (when present), `tcpSampleRings`, `tcpSampleRingBytes`, `tcpSampleRingsRecycled` | `observed`, source `agent` |
| `delivery_status` (agent) | `stateTicksSkipped`, `streamEventsDropped`, `securityFindingsDropped` (when present), `sinceMs` | `observed`, source `agent` |
| `delivery_status` (relay, per tab) | the three counts | `calculated` `sum/1` (the tab's own losses plus the agent's increase since it opened) |
| | `sinceMs` | `observed`, source `relay` (new source, registered in `docs/data-model.md`) |
| `capture_config.config` | `filter`, `snaplen` | `observed`, source `agent`. A `null` filter means "no filter" (documented), so it is `observed`, not `unknown` |

Envelopes (`{"type":"packet","packet":{…}}` and the same for `finding`, `stats`, `config`) hold only `type` and a container, so they carry no map.

Two rulings to record in `docs/data-model.md`:

- **A redacted value stays `observed`.** `[REDACTED]` replaces what was seen, but the field still reports an observation; redaction is not a new label.
- **`src`/`dst` stay `observed` when they end in `:0`.** The `:0` is the documented "no decoded port" form, and the address is observed.

## Review Focus

1. **Packet size with the flag on.** Every `fields[]` row gains a map, so a packet roughly doubles its keys. Task 2 measures this and the result goes to James before merge. No cap changes either way.
2. **Zero-range rows.** `dns.time_us`, `*.response_to` and reassembled DNS rows have `offset: 0, len: 0`. Those must be `unknown`, never `observed`. Test in Task 1.
3. **Unpolled OS counters.** In a replay, or before the first poll, `received`/`dropped`/`ifDropped` are placeholder zeros and must be `unknown`. Test in Task 3.
4. **Heuristic findings.** `retransmission` and `unanswered-request` codes must not be `observed`. Test in Task 3.
5. **The relay's own `delivery_status`.** It must be labelled when the relay's flag is on and byte-identical when it is off, and its counts must not claim `observed`. Test in Task 4.

---

### Task 1: Rust `packet`

**Files:**
- Modify: `capture-agent/src/fields.rs`. Add `field_provenance: Option<FieldProvenance>` (last, `skip_serializing_if = "Option::is_none"`) to `Field`. Every constructor and literal sets `None`, including the test helpers in `io_series.rs` and `display_filter.rs` and the fuzz target `capture-agent/fuzz/fuzz_targets/display_filter.rs` (check it with `cd capture-agent/fuzz && cargo check`).
- Modify: `capture-agent/src/wire.rs`. Add `field_provenance` to `PacketJson`.
- Modify: `capture-agent/src/main.rs`. `build_packet_json(..., provenance: bool)` labels when on; thread `provenance_on` to the capture loop's call site.
- Create: `capture-agent/tests/fixtures/provenance/packet.json`.

**Interfaces (Produces):**
- `pub fn label_packet(p: &mut PacketJson)`: labels the top level and every `fields[]` row.
- `fn field_row_provenance(f: &Field) -> FieldProvenance` (private): the row rules from the label table, selected by `f.path`.
- `pub const PACKET_STRUCTURAL: &[&str] = &["type", "id", "path", "label", "group", "region"];`

- [ ] **Step 1: Write the fixture.** One encoded `packet` event: a DNS response over UDP/IPv4/Ethernet, with one A answer, `dns.time_us` and `dns.response_to`. It includes at least one group row (no `value`). Every entry follows the label table.
- [ ] **Step 2: Write the failing tests** in `wire.rs` tests:
  - `packet_fixture`: with the flag on, the encoded event equals the fixture; with it off, it equals `stripped(fixture)`; `uncovered(&fixture, PACKET_STRUCTURAL)` is empty.
  - `packet_zero_range_rows_are_unknown`: the `dns.time_us` row's `offset` and `len` are `{label: unknown, confidence: unknown}`; its `value` is `calculated` `service_time/1`; the `dns.response_to` value is `inferred`, confidence `medium`, method `transaction_match/1`.
  - `packet_ja3_is_calculated_and_its_label_inferred`: a row with path `tls.ja3` is `calculated` `ja3/1`; `tls.ja3_label` is `inferred` `ja3_labels/1`.
  - `packet_with_no_fields_labels_the_empty_array`: `fields: []` has an `observed` entry.
  - `packet_group_row_has_no_value_entry`: a group row's map has `offset` and `len` only.
- [ ] **Step 3: Run** `cd capture-agent && cargo test --locked packet_`. Expected: FAIL (`label_packet` doesn't exist).
- [ ] **Step 4: Implement** the field, `label_packet`, `field_row_provenance`, and the `build_packet_json` argument.
- [ ] **Step 5: Run** `cargo test --locked packet_`, then the full `cargo test --locked`. Expected: PASS; existing packet tests are unchanged.
- [ ] **Step 6: Commit** with the message `KAN-215: fieldProvenance on packet`.

### Task 2: Measure the packet cost

**Files:**
- Modify: `capture-agent/src/main.rs` tests.
- Modify: `.ai/TEST_STATUS.md` (the result).

**Interfaces:** Consumes `build_packet_json(..., provenance)` from Task 1, and the existing frame builders in `main.rs` tests.

- [ ] **Step 1: Write the test** `packet_provenance_size_report`, marked `#[ignore]` so CI doesn't run it. It builds four packets through `build_packet_json`:
  - a TCP SYN over IPv4;
  - a DNS response with 16 A answers (the `l7::MAX_DNS_ANSWERS` maximum), `dns.time_us` and `dns.response_to`;
  - an HTTP response with `http.time_us`;
  - a TLS ClientHello with SNI and `tls.ja3`.

  For each it prints the `encode_event` byte length with the flag off and on, and the ratio. It also prints, for the largest one, the bytes a second at the limiter's 100 packets a second, and a full 1,024-event stream queue of such packets. It asserts that each flag-on line is under the relay's 16 MiB line limit.
- [ ] **Step 2: Run** `cargo test --locked packet_provenance_size_report -- --ignored --nocapture`. Expected: PASS, with the table printed.
- [ ] **Step 3: Record** the table in `.ai/TEST_STATUS.md` under the phase 3 entry. It goes into the PR body and to James in chat before merge. If the largest packet more than doubles, say so plainly. Don't change the design to shrink it without James.
- [ ] **Step 4: Commit** with the message `KAN-215: measure packet provenance cost`.

### Task 3: Rust `finding`, `capture_stats`, `delivery_status`, `capture_config`

**Files:**
- Modify: `capture-agent/src/wire.rs`:
  - add `field_provenance` to `FindingJson` (drop its `Eq` derive if `FieldProvenance` is only `PartialEq`, as phase 2 did), `CaptureStatsJson` (after the flattened `tcp_sample_cost`) and `CaptureConfigJson`;
  - add `field_provenance` to the `AgentEvent::DeliveryStatus` variant.
- Modify: `capture-agent/src/main.rs`:
  - the four `AgentEvent::Finding` sites use `.with_provenance(provenance_on)`;
  - at the `capture_stats` encode site, call `label_capture_stats(&mut stats_json, stat.is_some())` when the flag is on, after `replay_waiting` and `tcp_sample_cost` are set;
  - the `capture_config` sites (on change, on connect, after a drop) use `.with_provenance(provenance_on)`;
  - the `delivery_status` writer sets the map when the flag is on.
- Create: `capture-agent/tests/fixtures/provenance/finding.json`, `capture_stats.json`, `delivery_status.json`, `capture_config.json`.

**Interfaces (Produces):**
- `impl FindingJson { pub fn with_provenance(self, on: bool) -> Self }`, using `fn finding_provenance(f: &FindingJson) -> FieldProvenance`. It matches on `FindingCode` exhaustively, so a new code can't go unlabelled.
- `pub fn label_capture_stats(s: &mut CaptureStatsJson, os_counters_known: bool)`.
- `pub fn delivery_status_provenance(security_findings_dropped: bool) -> FieldProvenance`.
- `impl CaptureConfigJson { pub fn with_provenance(self, on: bool) -> Self }`.
- `pub const FINDING_STRUCTURAL: &[&str] = &["type", "id", "frameId", "flowId"];` and `pub const COVERAGE_STRUCTURAL: &[&str] = &["type"];` (for the other three).

- [ ] **Step 1: Write the fixtures:**
  - `finding.json`: a `retransmission` with `frameId`;
  - `capture_stats.json`: polled counters, `replayWaiting: true` and the three ring fields;
  - `delivery_status.json`: with `securityFindingsDropped`;
  - `capture_config.json`: `filter: null`.
- [ ] **Step 2: Write the failing tests:**
  - `finding_fixture`, `capture_stats_fixture`, `delivery_status_fixture`, `capture_config_fixture`: flag on equals the fixture, flag off equals the stripped fixture, `uncovered` is empty.
  - `finding_codes_from_heuristics_are_inferred`: `retransmission` and `unanswered-request` codes are `inferred`, confidence `medium`; `connection-reset` and `malformed-frame` are `"observed"`; an `unanswered-request` timestamp is `observed`/`agent`.
  - `capture_stats_unpolled_os_counters_are_unknown`: with `os_counters_known: false`, `received`, `dropped` and `ifDropped` are `unknown`/`unknown`, and `unparseableFrames` is still `"observed"`.
  - `delivery_status_without_security_count_has_no_entry_for_it`.
- [ ] **Step 3: Run** `cargo test --locked finding_ capture_stats_ delivery_status_ capture_config_`. Expected: FAIL.
- [ ] **Step 4: Implement** the fields, functions and `main.rs` wiring.
- [ ] **Step 5: Run** the same tests, then the full `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo fmt --check` (and `(cd fuzz && cargo fmt --check)` if the fuzz crate builds `Field`). Expected: PASS.
- [ ] **Step 6: Commit** with the message `KAN-215: fieldProvenance on finding and capture coverage events`.

### Task 4: TypeScript mappers, and the relay's `delivery_status`

**Files:**
- Modify: `lib/agent-mapping.ts`:
  - `mapPacketEvent`: top level, plus each `fields[]` row. A row without a `fieldProvenance` key is returned as is; a row with one gets the raw key replaced by `withFieldProvenance(row)`.
  - `mapFindingEvent`, `mapCaptureStatsEvent`, `mapCaptureConfigEvent`, `mapDeliveryStatusEvent`: spread `withFieldProvenance(w)`.
- Modify: `lib/types.ts` (`WireField`, `PacketFrame`, `Finding`, `CaptureStats`, `CaptureConfig`) and `DeliveryLoss`: each gets an optional `fieldProvenance?: FieldProvenance`.
- Modify: `lib/tab-delivery.ts`. `status()` adds `fieldProvenance` (serialized with `serializeFieldProvenance`) when the relay's flag is on, per the label table's relay row. Pass the flag in from `lib/stream-response.ts` (`isProvenanceEnabled()`), the same way the GeoIP event gets it.
- Create: `lib/__tests__/provenance-capture.test.ts`.

**Interfaces:**
- Consumes: `readFieldProvenance`, `serializeFieldProvenance` and `uncovered` from `lib/model.ts`, and the five Rust fixtures.
- Produces: an optional `fieldProvenance` on each type above. Nothing in the UI reads it in this phase.

- [ ] **Step 1: Write the failing tests.** For each of the five fixtures:
  - the mapper accepts it;
  - each mapped object's `fieldProvenance` equals `readFieldProvenance` of the fixture's map at that position, including every packet `fields[]` row;
  - mapping the stripped fixture gives no `fieldProvenance` key anywhere, the same as today;
  - TS `uncovered(fixture, <the Rust structural list>)` is empty.

  Also, for the relay:
  - `tab delivery_status is labelled with the flag on`: counts `calculated` `sum/1`, `sinceMs` `observed`/`relay`, and `uncovered` is empty;
  - `tab delivery_status is unchanged with the flag off`: deep-equals today's object, with no `fieldProvenance` key.
- [ ] **Step 2: Run** `npx vitest run lib/__tests__/provenance-capture.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement** the spreads, type fields and relay labelling.
- [ ] **Step 4: Run** the test, then `npx vitest run`, `npx tsc --noEmit` and `npm run lint`. Expected: PASS. The only failures allowed are the 5 known macOS `follow-replay-audit` ones.
- [ ] **Step 5: Commit** with the message `KAN-215: browser mappers and relay keep capture provenance`.

### Task 5: Docs

**Files:**
- Modify: `docs/data-model.md`:
  - add the five events to the event table's "Field provenance" column;
  - add the phase 3 structural fields, a phase 3 label table and the two rulings;
  - register source `relay`.
- Modify: `docs/wire-protocol.md`. Under each of the five events, note that `fieldProvenance` is additive and appears only with `PROVENANCE=1`, and say that the relay labels each tab's `delivery_status` itself.
- Modify: `docs/feature-flags.md`. The PROVENANCE row stays "in progress", and its note says phases 1–3 are done.

- [ ] **Step 1: Write the doc changes.**
- [ ] **Step 2: Run** `node .github/scripts/check-agent-docs-sync.mjs` and `node scripts/protocols/check-catalog.mjs`. Expected: PASS.
- [ ] **Step 3: Commit** with the message `KAN-215: document phase 3 provenance`.
