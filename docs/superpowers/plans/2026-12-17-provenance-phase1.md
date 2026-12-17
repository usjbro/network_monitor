# Provenance Phase 1 (KAN-215) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the provenance mechanism (labels, confidence, reasons, the `fieldProvenance` map, the `PROVENANCE` flag and a coverage check), and label phase 1's events: `connections_snapshot`, the `measurement_*` events, `traceroute_hop`, and the relay's `connection_enrichment` and `geo_hop_update`.

**Architecture:** The shared types and rules go in `capture_agent::model::provenance` and are mirrored in `lib/model.ts`. Shared fixtures keep the two sides in agreement. Each producer builds a `fieldProvenance` map beside its existing fields, only when the flag is on; with it off, nothing new is serialized. A coverage helper on each side proves that every non-structural field of a fixture has an entry.

**Tech Stack:** Rust (serde, serde_json, `BTreeMap`/`BTreeSet`), TypeScript, vitest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-17-provenance-confidence-design.md` (approved by James, 2026-12-17; the map is `fieldProvenance`).

## Global Constraints

- **Flag off means byte-identical output.** With the flag off, every event is byte-identical to today: `field_provenance: Option<…>` with `skip_serializing_if = "Option::is_none"`. In TypeScript the key is left out. No existing fixture file is edited.
- **Flag:** `PROVENANCE`. It's on only when the value is exactly `"1"`, matching `isRelayCallerAuthEnabled` and `measurements_enabled`. The agent reads it once at startup; the relay reads `process.env`.
- **Labels:** `observed | measured | calculated | inferred | geolocated | estimated | unknown`.
- **Confidence:** `high | medium | low | unknown`, ordered `unknown < low < medium < high`.
- **Reasons:** `stale | conflicting_sources | lookup_failed | capture_drops | partial_flow | insufficient_samples | single_source | heuristic`. They're sorted and de-duplicated on output, in that declaration order.
- **Ceilings:** `observed` and `measured` → `high`; `inferred`, `geolocated` and `estimated` → `medium`; `unknown` → `unknown`; `calculated` → the weakest input in `from` (`high` when `from` is empty).
- **Confidence rules:** each reason lowers confidence one step, never below `low`. `conflicting_sources` caps it at `low`.
- **Compact form:** an entry with only a label and `high` confidence (no source, method, atMs, from, reasons or alternatives) serializes as the bare label string. Readers accept both forms.
- **Structural fields:** these never get an entry. Identifiers (`type`, `id`, `sessionId`, `targetIp`, `hopNumber`, `connectionId`, `tick`, `part`, `parts`, `seq`, `hop`, `attempt`, `kind`, `kindVersion`, `clientRef`), the agent's own timestamps (`atMs`, `queuedAtMs`, `startedAtMs`, `deadlineAtMs`, `endedAtMs`, `fetchedAt`), request echoes (`targetRequested`, `paramsRequested`, `paramsEffective`), KAN-226's record-level `provenance`, the `samplesTruncated` paging flag, and a value's own `source` tag (`enrichment.source`, `location.source`).
- **Staleness ages:** GeoIP 30 days (`lib/geoip.ts` `CACHE_TTL_MS`), RDAP/WHOIS 14 days (`lib/enrichment.ts` `CACHE_TTL_MS`), `process_lookup` 5 s. These are labels only. No cache or retention period changes.
- Rust and TypeScript change in the same PR, and there's no new dependency.

## Review Focus

1. **Flag off, every event family.** Output must be byte-identical. That's covered by the existing fixture tests plus one explicit flag-off test per producer, in Tasks 3–5.
2. **Placeholder values.** `processName: "unknown"`, `pid: 0`, `packetLoss: 0.0` with no segments, `sparkline: []`, and `null` in traceroute samples must get `unknown`, never `observed`. Tests are in Tasks 3 and 4.
3. **Port-guessed protocol.** `appLayerProtocol` guessed from the port has to be `inferred` with `heuristic`, and one decoded from payload has to be `observed`. Test in Task 3.
4. **A cached enrichment or GeoIP answer.** Its `atMs` is the original retrieval time, not now, so `stale` can fire later. Test in Task 5.
5. **A failed GeoIP lookup** (`location: null`). It gets a `location` entry `unknown` with `lookup_failed`, and is never silently missing. Test in Task 5.

---

### Task 1: Rust provenance core and coverage helper

**Files:**
- Modify: `capture-agent/src/model/provenance.rs` (keep `Completeness`; add the items below) and `capture-agent/src/model/mod.rs` (re-exports)
- Create: `capture-agent/tests/fixtures/provenance/entries.json`

**Interfaces (Produces):**
- `pub enum Label`, `pub enum Confidence` (derives `PartialOrd`/`Ord` in the order above) and `pub enum Reason` (derives `Ord`). All three serialize snake_case.
- `pub struct Alternative { pub value: serde_json::Value, pub source: String, pub at_ms: Option<u64> }`, serialized camelCase with `atMs` skipped when absent.
- `pub struct ProvenanceEntry { pub label, pub confidence, pub source: Option<String>, pub method: Option<String>, pub at_ms: Option<u64>, pub from: Vec<String>, pub reasons: BTreeSet<Reason>, pub alternatives: Vec<Alternative> }`. It has a custom `Serialize` producing the compact form or a camelCase object that omits empty fields.
- `pub type FieldProvenance = BTreeMap<&'static str, ProvenanceEntry>`.
- Constructors, each of which recomputes confidence:
  - `ProvenanceEntry::new(label: Label, source: &str) -> Self`
  - `.method(m: &str)`, `.at(ms: u64)`, `.reason(r: Reason)`
  - `ProvenanceEntry::calculated(method: &str, inputs: &[(&str, &ProvenanceEntry)]) -> Self`. Its `from` is the input names. It inherits `capture_drops`, `partial_flow` and `stale` from its inputs, and its ceiling is the weakest input.
  - `ProvenanceEntry::unknown() -> Self`
  - `ProvenanceEntry::lookup_failed(source: &str) -> Self`, which is `unknown` with `lookup_failed`.
  - `.conflict(alternatives: Vec<Alternative>)`
  - `.stale_if(now_ms: u64, max_age_ms: u64)`, which adds `stale` when `at_ms` is older than `max_age_ms`.
- `pub fn enabled(raw: Option<&str>) -> bool`, true only for `Some("1")`.
- `pub fn uncovered(value: &serde_json::Value, structural: &[&str]) -> Vec<String>`. It walks every object, including inside arrays, and returns JSON paths for:
  - a non-structural field with no entry in its object's `fieldProvenance`;
  - a `fieldProvenance` key naming a field that isn't present, unless that entry is `lookup_failed`;
  - an object with non-structural fields and no `fieldProvenance` at all.

  It doesn't descend into structural fields, or into `fieldProvenance` itself.

- [ ] **Step 1: Write `entries.json`.** Each case is `[{"build": <description>, "expected": <serialized>}]`. Cover:
  - `observed`/`capture` with nothing else → `"observed"` (compact);
  - `inferred`/`process_lookup` → `{"label":"inferred","confidence":"medium","source":"process_lookup"}`;
  - `inferred` with `heuristic` → `low`;
  - `geolocated` with `stale` → `low`;
  - `observed` with `conflicting_sources` and one alternative → `low`, with `alternatives`;
  - `calculated` over a `high` and a `medium` input carrying `partial_flow` → `medium`, minus one step for `partial_flow`, so `low`, with `from` and `reasons:["partial_flow"]`;
  - `lookup_failed("geoip:x")` → `{"label":"unknown","confidence":"unknown","source":"geoip:x","reasons":["lookup_failed"]}`;
  - `unknown()` → `{"label":"unknown","confidence":"unknown"}`.

  `build` is a small JSON description (`{"label","source","method","atMs","reasons","inputs","alternatives"}`) that both sides' tests turn into constructor calls.
- [ ] **Step 2: Write the failing tests** in `provenance.rs`:
  - `entries_fixture` checks each case;
  - `reasons_sort_and_dedupe`;
  - `confidence_never_below_low_from_reasons`;
  - `stale_if_uses_at_ms`: an entry at 1,000 with a max age of 500 is stale at 1,600 and not at 1,400;
  - `enabled_only_for_1`: `"1"` → true; `"true"`, `""`, `None` and `"0"` → false;
  - `uncovered_reports` covers a missing entry, an extra entry, an object with no map, and a structural-only object, which passes.
- [ ] **Step 3: Run** `cd capture-agent && cargo test --locked --lib model::provenance`. Expected: a compile failure.
- [ ] **Step 4: Implement** the interfaces above.
- [ ] **Step 5: Run** `cargo test --locked && cargo clippy --all-targets --locked -- -D warnings && cargo fmt --check`. Expected: all pass.
- [ ] **Step 6: Commit** `KAN-215: provenance labels, confidence rules and coverage helper (Rust)`.

### Task 2: TypeScript mirror

**Files:**
- Modify: `lib/model.ts`
- Test: `lib/__tests__/provenance.test.ts`

**Interfaces:**
- Consumes: the `entries.json` format from Task 1.
- Produces:
  - `PROVENANCE_LABELS`, `CONFIDENCE_LEVELS` and `PROVENANCE_REASONS`, as const in the same order as Rust.
  - Types `ProvenanceLabel`, `Confidence`, `ProvenanceReason`, `ProvenanceEntry` (expanded object form) and `FieldProvenance = Record<string, ProvenanceEntry>`.
  - `entry(label, source?, opts?: {method?, atMs?, reasons?, from?, alternatives?}): ProvenanceEntry`, which computes confidence.
  - `calculated(method, inputs: Record<string, ProvenanceEntry>)`, `lookupFailed(source)`, `staleIf(e, nowMs, maxAgeMs)`.
  - `serializeEntry(e): string | object`, the compact form.
  - `readFieldProvenance(raw: unknown): FieldProvenance | undefined`. It expands the compact form, and drops entries with unknown labels or reasons rather than throwing, because the input is from the wire.
  - `uncovered(value: unknown, structural: readonly string[]): string[]`, with the same rules as Rust.
  - `isProvenanceEnabled(env = process.env): boolean`, true only for `PROVENANCE === '1'`.

- [ ] **Step 1: Write the failing tests:**
  - every `entries.json` case, built and serialized, equals `expected`;
  - `readFieldProvenance` expands the compact form and drops a bad label;
  - `staleIf`;
  - `uncovered` on the same four cases as Rust;
  - `isProvenanceEnabled`.
- [ ] **Step 2: Run** `npx vitest run lib/__tests__/provenance.test.ts`. Expected: FAIL (missing exports).
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run** `npx vitest run lib/__tests__/provenance.test.ts lib/__tests__/model.test.ts && ./node_modules/.bin/tsc --noEmit && npm run lint`. Expected: all pass.
- [ ] **Step 5: Commit** `KAN-215: provenance mirror in lib/model.ts`.

### Task 3: `connections_snapshot`

**Files:**
- Modify: `capture-agent/src/flow.rs` (`FlowState`/`FlowSnapshot`), `capture-agent/src/wire.rs` (`ConnectionJson`, new `connection_provenance`) and `capture-agent/src/main.rs` (read the flag once; pass it to the tick loop at both `ConnectionJson` construction sites)
- Modify: `lib/types.ts` (`NetworkConnection.fieldProvenance?: FieldProvenance`) and `lib/agent-mapping.ts` (the connection mapper calls `readFieldProvenance`)
- Create: `capture-agent/tests/fixtures/provenance/connections_snapshot.json`
- Test: `wire.rs` tests and `lib/__tests__/provenance-connections.test.ts`

**Interfaces:**
- Produces:
  - `pub enum AppProtocolBasis { Decoded, Port, None }` on `FlowSnapshot` as `app_protocol_basis`. It's set in `flow.rs` where `app_layer_protocol` is assigned: an HTTP, DNS or TLS match is `Decoded`, `well_known_protocol` is `Port`, and otherwise it's `None`.
  - `loss_segments: u64` on `FlowSnapshot`, which is `state.segments`.
  - `pub fn connection_provenance(c: &ConnectionJson, basis: AppProtocolBasis, loss_segments: u64) -> FieldProvenance`.
  - `ConnectionJson.field_provenance: Option<FieldProvenance>`.

**Labels:**

| Field | Entry |
|---|---|
| `localAddr`, `localPort`, `remoteAddr`, `remotePort`, `transportProtocol`, `rxBytesTotal`, `txBytesTotal` | `observed`/`capture` |
| `appLayerProtocol`, `protocol` | `Decoded` → `observed`/`capture`; `Port` → `inferred`/`capture`, method `port_map/1`, reason `heuristic`; `None` (value `"Unknown"`) → `unknown()` |
| `osiStack` | `calculated("osi_stack/1", transportProtocol)` |
| `processName`, `pid` | `inferred`/`process_lookup`; `unknown()` when the name is `"unknown"` or the pid is 0 |
| `rxSpeed`, `txSpeed` | `calculated("rate/1", rxBytesTotal)` and `calculated("rate/1", txBytesTotal)` |
| `latencyMs` (when present) | `calculated("handshake_rtt/1", [])` with source `capture` |
| `packetLoss` | `estimated`/`capture`, method `retrans_ratio/1`; `unknown()` when `loss_segments == 0` |
| `status` | `calculated("tcp_state/1", [])` with source `capture` |
| `encryption` | `"TLS"` → `observed`/`capture`; otherwise `inferred`/`capture` with `heuristic` (no TLS seen is not proof of no encryption) |
| `sparkline` | `unknown()` (the agent never fills it) |
| `ja3Fingerprint` (when present) | `calculated("ja3/1", [])` with source `capture` |
| `ja3Label` (when present) | `inferred`, method `ja3_labels/1` |

Structural: `id`.

- [ ] **Step 1: Write the fixture:** one flag-on `connections_snapshot` with three rows: a decoded TLS flow, a port-guessed flow with an unknown process, and a UDP flow with `segments == 0`.
- [ ] **Step 2: Write the failing tests:**
  - Rust `connections_provenance_fixture`: build the three rows, encode with the flag on, and compare with the fixture as a `Value`. Also assert `uncovered(&fixture, CONNECTION_STRUCTURAL)` is empty.
  - Rust `connections_flag_off_unchanged`: the flag-off encoding equals the existing `connections_snapshot` test output, and there's no `fieldProvenance`.
  - TypeScript: the mapper keeps `fieldProvenance` from the fixture, `uncovered` is empty, and a flag-off event maps without it.
- [ ] **Step 3: Run** the Rust and TypeScript tests. Expected: FAIL.
- [ ] **Step 4: Implement.** Main reads `model::provenance::enabled(std::env::var("PROVENANCE").ok().as_deref())` once, next to `MEASUREMENTS`.
- [ ] **Step 5: Run** the full Rust suite and `npx vitest run && tsc && lint`. Expected: all pass, apart from the 5 known macOS `follow-replay-audit` failures.
- [ ] **Step 6: Commit** `KAN-215: fieldProvenance on connections_snapshot`.

### Task 4: Measurement events and `traceroute_hop`

**Files:**
- Modify:
  - `capture-agent/src/measurement/runner.rs`: the `Measurement` trait gains `fn sample_provenance(value: &Value) -> FieldProvenance` and `fn summary_provenance(value: &Value) -> FieldProvenance`, with no defaults, so every kind must answer.
  - `capture-agent/src/traceroute.rs`: implement both for `TracerouteKind`, and add `TracerouteHopJson` provenance.
  - `capture-agent/src/measurement/dispatch.rs`: `encode` attaches the maps when the flag is on.
  - `capture-agent/src/measurement/session.rs`: `Session` serialization adds a `fieldProvenance` when the flag is on.
  - `capture-agent/src/wire.rs`.
  - The test `Fake` kinds in `main.rs`, `runner.rs` and `dispatch.rs`: give them the trait methods.
- Modify: `lib/types.ts` and `lib/agent-mapping.ts` (the measurement and traceroute mappers keep `fieldProvenance`)
- Create: `capture-agent/tests/fixtures/provenance/measurement_session.json`, `measurement_sample.json`, `measurement_summary.json` and `traceroute_hop.json`

**Labels:**
- **Sample value** (`trace_route`): `address` and `rttUs` are `measured`/`trace_route`. When the value is `null`, each gets `unknown()` instead, since no reply means the value isn't known. `hop` and `attempt` are structural.
- **Summary** (`trace_route`): `reachedTarget` is `calculated("reached/1", [])`, and `hops` is `calculated("count/1", [])`. Each `perHop` row has its own map: `address` and `observedRttUs` are `measured`/`trace_route`, or `unknown()` when `null`; `unansweredAttempts` is `calculated("count/1", [])`. `hop` is structural.
- **Session:**
  - `targetResolved` is `observed`/`os_resolver`, and `addressFamily` is `calculated("family/1", targetResolved)`;
  - `interface` and `captureInterface` are `observed`/`agent`;
  - `state` is `observed`/`agent`, and `failure` (an object) gets its own map with `reason` and `detail` as `observed`/`agent`;
  - `samplesDropped` is `observed`/`agent`.
  - `samples` rows and `summary` carry their own maps, as above.
- **`measurement_state`:** `state` is `observed`/`agent`, and `failure` is as above.
- **`traceroute_hop`:** `hopIp` and `rttMs` are `measured`/`trace_route`. They're only labelled when present, because absent means no reply.

- [ ] **Step 1: Write the four fixtures**, including a hop with no reply and a `failed` state with a `failure`.
- [ ] **Step 2: Write the failing tests:**
  - Rust: each fixture matches the encoded event with the flag on, and `uncovered` is empty;
  - Rust: flag off, the existing measurement and traceroute tests are unchanged;
  - TypeScript: the mappers keep the maps, and `uncovered` is empty.
- [ ] **Step 3: Run.** Expected: FAIL.
- [ ] **Step 4: Implement.** The flag reaches `dispatch::forward`/`encode` and the session serializer through the `Dispatcher` (a `provenance: bool` field set at construction) and through the legacy traceroute path's existing state.
- [ ] **Step 5: Run** the full suites. Expected: all pass, apart from the known 5.
- [ ] **Step 6: Commit** `KAN-215: fieldProvenance on measurement events and traceroute_hop`.

### Task 5: Relay enrichment and GeoIP events

**Files:**
- Modify:
  - `lib/enrichment-mapping.ts` (`buildEnrichmentEvent`) and `lib/enrichment.ts`: pass the cache entry's `expiresAt − CACHE_TTL_MS` as the retrieval time on a cache hit; a fresh lookup uses `fetchedAt`.
  - `lib/geoip-mapping.ts` (`buildGeoHopEvent`) and `lib/geoip.ts`: same rule, with GeoIP's TTL.
  - `lib/stream-response.ts`: pass `isProvenanceEnabled()`.
  - `lib/types.ts` and the browser-side mappers.
- Create: `lib/__tests__/fixtures/provenance/connection_enrichment.json` and `geo_hop_update.json`
- Test: `lib/__tests__/provenance-relay.test.ts`

**Labels:**
- **`connection_enrichment`:**
  - The `enrichment` object's own map labels `org`, `asn`, `asnOrg`, `country` and `registrant` as `inferred`. The source is `rdap` or `whois`, taken from the record's `source`; for a cache hit, it's the original source if recorded, otherwise `rdap`. `atMs` is the retrieval time, then `staleIf(now, 14 days)`.
  - The top-level `remoteHostname` is `inferred`/`reverse_dns`.
  - The top-level map labels `remoteAddr` as `observed`/`capture`.
- **`geo_hop_update`:**
  - The `location` object's own map labels `city`, `country`, `lat` and `lon` as `geolocated`/`geoip:<provider host>`, with `atMs` the retrieval time, then `staleIf(now, 30 days)`.
  - The top-level map labels `hopIp` as `measured`/`trace_route`.
  - When `location` is `null`, the top-level map gets `location: lookupFailed("geoip")`.

- [ ] **Step 1: Write the fixtures:** a fresh enrichment with a hostname, a cached GeoIP hit, and a failed GeoIP lookup.
- [ ] **Step 2: Write the failing tests:**
  - each fixture matches, with the flag on and `now` injected;
  - `uncovered` is empty, with `lookup_failed` allowed for the absent `location`;
  - a cached hit's `atMs` equals `expiresAt − TTL`;
  - an injected max age shorter than the hit's age adds `stale` and lowers confidence to `low`;
  - flag off, the events equal today's shape (`toStrictEqual`, with no `fieldProvenance` key).
- [ ] **Step 3: Run.** Expected: FAIL.
- [ ] **Step 4: Implement.** `buildEnrichmentEvent` and `buildGeoHopEvent` each gain an optional final argument `provenance?: { nowMs: number; retrievedAtMs: number; maxAgeMs?: number }`. Absent, they behave exactly as today.
- [ ] **Step 5: Run** `npx vitest run && tsc && lint`. Expected: all pass, apart from the known 5.
- [ ] **Step 6: Commit** `KAN-215: fieldProvenance on relay enrichment and GeoIP events`.

### Task 6: Docs and flag registration

**Files:**
- Modify:
  - `docs/data-model.md`: a new "Provenance" section, with labels, confidence rules, reasons, staleness ages and the structural-field list, plus a "Provenance" column in the event table (phase 1 rows: "yes", others: "phase 2–4").
  - `docs/wire-protocol.md`: `fieldProvenance` under `connections_snapshot`, `measurement_*` and `traceroute_hop`, with one example each, taken from the fixtures.
  - `docs/enrichment-protocol.md` and `docs/geoip-protocol.md`: the same.
  - `docs/feature-flags.md`: a `PROVENANCE=1` row for the agent and relay, off by default, status "in progress (KAN-215 phase 1 of 4)".
  - `.env.example`: `# PROVENANCE=`.

- [ ] **Step 1: Write the docs.**
- [ ] **Step 2: Run** `node .github/scripts/check-agent-docs-sync.mjs` and the manual bind grep. Expected: sync passes, and the grep prints nothing.
- [ ] **Step 3: Commit** `KAN-215: document fieldProvenance and register PROVENANCE`.

### Finish

- [ ] Run all of CLAUDE.md §4 from a clean tree, and record the results in `.ai/TEST_STATUS.md`.
- [ ] Fresh whole-branch review on Opus, then `/security-review` and `/code-review`. Then follow the runbook from step 5.
