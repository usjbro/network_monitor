# Measurement Provenance and Confidence (KAN-215) — Design Spec

**Status:** approved by James in chat, 2026-12-17. The decisions below are his (chat, 2026-12-17). Everything marked *(Claude's call)* is open to correction.

**Issue:** KAN-215, under epic KAN-32. It is on the critical path: KAN-226 → KAN-210 → **KAN-215** → KAN-327 → KAN-328 → KAN-421 → KAN-423. It also blocks about 15 other issues, including KAN-220 (baselines), KAN-228 (correlation) and KAN-251 (device identity).

**Builds on, and does not rename:**
- `2026-12-16-unified-data-model-design.md` (KAN-210) and `docs/data-model.md`: the entities, raw versus derived, "unknown, absent, zero", enrichment's `source`/`retrievedAtMs`/`expired`, and the event table.
- `2026-12-14-measurement-framework-design.md` (KAN-226): `Completeness` and the minimum-sample rule.
- `2026-12-14-security-findings-design.md` (KAN-414): its confidence and visibility-gap vocabulary. That spec's grade rules are unchanged.

## Why

A reader of any value should be able to tell what kind of value it is and how much to trust it:
- was it seen on the wire, measured by a test, calculated, guessed by a heuristic, or looked up in a GeoIP database?
- where did it come from, and when?
- what weakens it?

Today each path answers differently or not at all. A process name from a socket lookup looks as solid as a byte count, and a 30-day-old GeoIP answer looks as fresh as a live packet. This spec gives every data value one label and one confidence, carried with it.

## James's decisions

1. **Every data event carries provenance.** That covers every event in `docs/data-model.md`'s event table. Control and state events (interface lists, `capture_file_*`, `agent_status`, `system_stats`, decryption status, policy/status/error replies) are the one exception. They report the agent's own state, not evidence about the network.
2. **Every field is labelled.** There is no event-level default: each field of a data event has its own provenance entry.
3. **Labels sit in an additive parallel map.** Field values stay exactly where they are, and each object gains a `fieldProvenance` map keyed by field name. (Named `fieldProvenance`, not `provenance`, because KAN-226's measurement session already has a `provenance` field for its record-level provenance, which stays unchanged. James, 2026-12-17.) Old readers ignore the map, and existing fixtures stay valid. It sits behind a flag, off by default (Standing Rule 6).
4. **Confidence is a closed level plus reason codes:** `high`, `medium`, `low` or `unknown`, with reasons from a registered set. There is no numeric score.
5. **Delivery is in phased PRs, mixed events first.** The flag stays off until every family is done.
6. **Conflicts keep one value plus alternatives.** The field keeps the value chosen by a documented precedence. Its entry lists the others under `alternatives`, adds the reason `conflicting_sources`, and caps confidence at `low`.
7. **The producer decides staleness.** Each source has a registered maximum age in `docs/data-model.md`. The producer adds `stale` and lowers the confidence; readers only display it.
8. **Wire and types only.** Mappers read the map into `lib/types.ts`. The UI displays it later, as gadgets (KAN-421/423), following the runbook's "data before UI".

## Approaches considered

| Choice | Chosen | Rejected, and why |
|---|---|---|
| Where | every data event | stored model only (live UI couldn't use it); control events too (labels bookkeeping as evidence) |
| Granularity | every field | event default plus overrides; event level only (a mixed event takes its weakest label and understates the raw parts) |
| Shape | parallel `fieldProvenance` map | wrapping each value as `{value, label}`, which breaks every event, mapper and fixture at once |
| Confidence | levels plus reason codes | a 0–1 score (false precision, needs calibration); reasons alone (every reader invents its own ranking) |
| Conflicts | value plus `alternatives` | dropping the field on conflict (readers that ignore provenance lose it) |
| Staleness | producer, registered max ages | each reader computing it from `atMs` (the rule is duplicated and drifts) |

## Goals, non-goals, anti-goals

**Goals:**
- One label set and one confidence rule, written once (`docs/data-model.md`) and shared in code (`capture_agent::model::provenance`, `lib/model.ts`).
- Every field of every data event labelled when the flag is on, enforced by tests rather than by review.
- Unknowns, lookup failures, stale values and conflicts are explicit on the wire.
- Derived values keep the provenance of their inputs.

**Non-goals:**
- Any UI.
- New measurements, new lookups or new sources.
- Changing any existing field's value, name or presence. With the flag off, the wire is byte-identical to today.
- The query store (KAN-327/328) storing provenance. It follows this spec when it's built.

**Anti-goals** (failure even if it technically works):
- A label more confident than its evidence, for example `observed` on a process name from a socket lookup.
- A guess presented as a value: unknown stays `unknown`, and a failed lookup stays visible.
- A calculated value more confident than its weakest input.
- A field with no provenance entry while the flag is on.

## The model

### Labels

The issue's seven labels, as a closed set. On the wire they are lowercase: `observed`, `measured`, `calculated`, `inferred`, `geolocated`, `estimated` and `unknown`.

| Label | Meaning | Examples |
|---|---|---|
| `observed` | Decoded directly from captured traffic, or read from the OS's own counters | byte and packet counts, addresses, ports, TCP flags, DNS answers, capture drop counters |
| `measured` | The result of an active test the agent ran | an RTT sample, a traceroute hop, a scan port state |
| `calculated` | A deterministic function of other labelled values | rates, durations, percentiles, loss ratios, rollup totals |
| `inferred` | A heuristic, lookup or rule that can be wrong | process name from a socket lookup, application protocol by port, service name, registered network owner *(Claude's call: ownership is the registrant, not proof of who operates the address)* |
| `geolocated` | From a GeoIP database | country, city, coordinates |
| `estimated` | Approximated because data is incomplete | values spanning capture drops, values from a capture that started mid-flow |
| `unknown` | Not known: the field is the closed value `unknown`, or its lookup failed | an `unknown` state, a failed owner lookup |

### Provenance entry

```json
{"label":"geolocated","confidence":"medium","source":"geoip:GeoLite2-City","atMs":1765700000000,"reasons":["stale"]}
```

| Field | When | Meaning |
|---|---|---|
| `label` | always | one of the seven |
| `confidence` | always | `high`, `medium`, `low` or `unknown` |
| `source` | always, except `calculated` | what produced it: `capture`, `os`, a measurement kind (`trace_route`), a scan job id, a lookup (`process_lookup`, `rdap`, `geoip:<db>`) |
| `method` | `calculated`, `inferred`, `estimated` | the rule and its version, e.g. `rate/1`, `port_map/1` |
| `atMs` | when the value was observed or retrieved at a time other than the event's own | epoch ms on the agent's (or relay's) wall clock |
| `from` | `calculated`, and `estimated` where it applies | the input fields it was derived from, by name in the same object |
| `reasons` | when anything weakens it | registered reason codes, sorted, without duplicates |
| `alternatives` | on a conflict | `[{value, source, atMs?}]`, the values not chosen |

**Compact form** *(Claude's call)*: an entry whose only content is `label` and `confidence: "high"` may be written as the bare label string, e.g. `"bytesSent":"observed"`. Readers expand it. This keeps every field labelled (decision 2) without paying an object per counter.

### Where the map goes

Each JSON object that holds data fields gains its own `fieldProvenance` map for its own fields:
- an event's top-level fields are labelled in the event's `fieldProvenance`;
- each row of an array (a connection, a hop, a rollup row) has its own `fieldProvenance`;
- a nested object (e.g. `geo`) has its own `fieldProvenance`.

Keys are field names exactly as on the wire. Identifiers that only name things (`type`, `id`, `schemaVersion`, `sessionId`, `flowId`) are structural, not evidence. They carry no entry *(Claude's call)*; `docs/data-model.md` lists which fields are structural, per event.

### Confidence rules

Each label has a ceiling. Each reason lowers confidence by one step from there, never below `low`. `unknown` is used only with the `unknown` label.

| Label | Ceiling *(Claude's call)* |
|---|---|
| `observed`, `measured` | `high` |
| `calculated` | its weakest input (from `from`) |
| `inferred`, `geolocated`, `estimated` | `medium` |
| `unknown` | `unknown` |

`conflicting_sources` caps confidence at `low` whatever else applies (decision 6).

### Reason codes

A closed registry in `docs/data-model.md`. It only grows, and each new code is added in the PR that first uses it. The initial set:

| Code | Meaning |
|---|---|
| `stale` | older than its source's registered maximum age |
| `conflicting_sources` | sources disagree; see `alternatives` |
| `lookup_failed` | the lookup was tried and failed; the field is absent, with an `unknown` entry |
| `capture_drops` | the capture dropped packets during the interval the value covers |
| `partial_flow` | the capture saw only part of the flow (it started mid-flow, or saw one direction) |
| `insufficient_samples` | fewer samples than the minimum (KAN-226) |
| `single_source` | one source where corroboration is expected |
| `heuristic` | a rule-based guess, e.g. port-to-protocol |

Codes deliberately match KAN-414's visibility gaps where they mean the same thing.

### Unknown, absent, failure

These extend KAN-210's rules:
- **Absent field, no entry:** not observed, or not applicable. Nothing was attempted.
- **Absent field, `unknown` entry with `lookup_failed`:** a lookup was attempted and failed. This is the one case where an absent field has an entry, so a failure is never silent *(Claude's call)*.
- **Field with the closed value `unknown`:** label `unknown`, confidence `unknown`.
- A provenance entry never invents a value.

### Staleness

Each source with retrieved data gets a maximum age, registered in `docs/data-model.md`. Initial values *(Claude's call)* match today's cache lifetimes, so nothing changes until James sets them:

| Source | Max age |
|---|---|
| `geoip:<db>` | 30 days (`lib/geoip.ts` `CACHE_TTL_MS`) |
| `rdap` / ownership | 14 days (`lib/enrichment.ts` `CACHE_TTL_MS`) |
| `process_lookup` | 5 seconds (a socket may have been reused) |

Staleness is not retention. These ages decide labels only, and nothing is kept longer. The two cache lifetimes stay a known Standing Rule 7 conflict (`docs/ADR-hardening.md`), unchanged.

### Calculated values keep their inputs

A `calculated` entry names its inputs in `from`. Its confidence is its weakest input's, and it inherits its inputs' `capture_drops`, `partial_flow` and `stale` reasons. A summary over samples (KAN-226) is `calculated`, with `insufficient_samples` when `Completeness` says so.

## Flag

`PROVENANCE=1` *(Claude's call)*. It is read by the agent and, for the events the relay produces (enrichment and GeoIP), by the relay. It is off by default and registered in `docs/feature-flags.md` as "in progress" until the last phase merges. With it off, no `fieldProvenance` key is sent and every existing fixture passes byte-identically.

## Phases

Each phase is one PR with its own plan, and the flag stays off throughout. The order follows decision 5: events that mix kinds of value first.

1. **Mechanism and mixed events.**
   - Shared types: `ProvenanceEntry`, `Label`, `Confidence`, `Reason`, the confidence rules and the compact form. The map is `fieldProvenance`; KAN-226's session `provenance` field is a different thing and stays as it is, in `capture_agent::model::provenance` and `lib/model.ts`.
   - The flag, and the coverage test helper (see Testing).
   - Events: `connections_snapshot`, `measurement_session`/`state`/`summary`, `measurement_sample`, `traceroute_hop`, and the relay's enrichment and GeoIP events.
2. **Rollups and series:** `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `io_buckets`, `tcp_samples`.
3. **Capture and coverage:** `packet`, `finding` (Expert Info), `capture_stats`, `delivery_status`, `capture_config`.
4. **Scan and security:** `scan_job`, `scan_result`, `scan_change`, `security_finding`.
5. **Close-out:** `docs/feature-flags.md` moves to "shipped, off by default". Deciding when to turn the flag on by default is James's call, then.

A new data event added after phase 1 carries provenance from the start.

## Costs

- **Size.** Labelling every field roughly doubles a data event's key count when the flag is on. The compact form keeps most entries to one short string. `packet` is the heaviest, with one entry per dissected field. Phase 3 measures it against the delivery budget and reports the measurement to James before merging.
- **Work.** Every data event's Rust producer, TypeScript mapper and fixtures are touched, once per family.

## Constraints

- With the flag off, the wire is byte-identical. Existing fixtures are the gate.
- Rust and TypeScript change together, family by family (`docs/wire-protocol.md`).
- No new dependency.
- No retention or cap changes. Staleness ages decide labels only.

## Testing

- **Coverage, per event:** with the flag on, every non-structural field of every object in the event's fixture has a provenance entry, and no entry names a field that isn't there. This is a shared helper on both sides, run on every family's fixtures. It's what enforces decision 2.
- **Unit tests, as the issue asks:**
  - propagation: a calculated value takes its weakest input's confidence and inherits its reasons;
  - stale data: a value just past its max age gets `stale` and a lower confidence;
  - enrichment failure: an absent field with an `unknown`/`lookup_failed` entry;
  - conflicting sources: one value, `alternatives`, and confidence `low`;
  - serialization: the compact form, and byte-identical output with the flag off.
- **Shared fixtures** in `capture-agent/tests/fixtures/provenance/`, read by Rust and TypeScript, for each family's flag-on shape.

## Left to the planner

- The exact structural-field list per event (recorded in `docs/data-model.md` in each phase).
- How producers thread provenance (builder, wrapper or per-struct companion), as long as the coverage test holds.
- Each `method` name and version.
