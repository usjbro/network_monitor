# Unified Observability Data Model (KAN-210) — Design Spec

**Status:** approved by James in chat, 2026-12-17. The two decisions below are his (chat, 2026-12-16), and he approved the playback of the proposals that follow them. Everything marked *(Claude's call)* is open to correction.

**Issue:** KAN-210, under epic KAN-32. It is on the critical path: KAN-226 → **KAN-210** → KAN-215 → KAN-327 → KAN-328 → KAN-421 → KAN-423.

**Builds on, and does not rename:**
- `2026-12-14-measurement-framework-design.md` (KAN-226), "Shared with KAN-210 and KAN-215": ID format, units in field names, provenance fields, completeness.
- `2026-12-14-analytics-architecture-baseline-design.md` (KAN-326), "What is indexed": what the query process stores from each wire event, and the minimum provenance columns.
- `2026-12-14-security-findings-design.md` (KAN-414): subject and evidence-reference shapes.

## Why

Evidence about a network comes from several places:
- passive capture (packets, flows, rollups, Expert Info);
- active measurements (traceroute, later latency, DNS);
- active scans;
- security findings;
- enrichment (owner, GeoIP);
- later, outside telemetry (KAN-425).

Each of these grew its own way of naming a device, a time, a unit and where a number came from. The query service (KAN-327/328), provenance (KAN-215), baselines (KAN-220), the per-device dashboard (KAN-204) and every detector need to group and compare them. Without one vocabulary, each consumer invents its own joins, and those guesses end up overstating what was observed.

The goal is auditable evidence: a reader can always tell what was observed, by what, when, on which interface, how complete it is, and what is derived rather than raw.

## James's decisions

1. **No wire change.** Existing live events keep their shapes. This spec defines the canonical model and maps each existing event onto it for the query store. New events follow the model from the start.
2. **Devices are keyed on what was observed, never merged.** A device is named by its MAC where the agent sees one, otherwise by its IP within one interface epoch. An IP seen with a MAC is recorded as a timestamped link, not a merge. Grouping happens in whatever reads the data, using the recorded links.

## Approaches considered

| Approach | Trade-off | Outcome |
|---|---|---|
| **A. Shared model for stored data and new events** | Low risk, and unblocks KAN-215 and KAN-327 quickly. Today's live events keep their own shapes. | **Chosen** |
| B. Common envelope on every wire event | One consistent stream, but it touches every Rust and TypeScript mapper, fixture and the relay, with no user-visible gain yet. | Rejected |

For device identity, an agent-assigned merged `dev-…` id was rejected: its merge rules are guesses (NAT, VMs, randomized phone MACs), and a wrong merge silently combines two machines' evidence. IP alone was rejected because DHCP reassignment makes it wrong.

## Goals, non-goals, anti-goals

**Goals:**
- One set of canonical entities, written down once (`docs/data-model.md`) and shared in code (one Rust module, one TypeScript module).
- Explicit device identity, unknown/absent rules, units, timestamps and retention classes.
- A table mapping every existing wire event onto the model, which KAN-327 implements.
- Security findings and measurements switched to the shared types, with byte-identical wire output.

**Non-goals:**
- Changing any existing wire event.
- A device inventory, discovery engine or ARP/NDP parser. KAN-247 and KAN-404 produce the IP↔MAC links this spec only shapes.
- The query store's schema. KAN-327/328 own it, built on this model.
- Confidence and visibility fields beyond what exists (KAN-215).

**Anti-goals** (failure even if it technically works):
- Any guessed merge of two subjects into one device.
- An untyped "blob" entity that hides what a value is.
- A zero or empty string standing in for "unknown".
- A derived number that can't be traced to its raw source.

## The model

Field names below are the wire and JSON names (camelCase). Rust uses the snake_case equivalent with `serde(rename_all = "camelCase")`, as today.

### Identity and time (reused from KAN-226)

- **IDs:** `<prefix>-<epoch_ms>-<seq>`. Prefixes in use: `ms-` (measurement session), `sj-` (scan job), `sf-` (security finding), `pkt-` (packet). New entities register a prefix in `docs/data-model.md`.
- **Timestamps:** epoch milliseconds on the agent's wall clock. They are named `…AtMs`, `…Ms` or `at` (the existing names stay). Monotonic time never goes on the wire. A timestamp is the agent's, not the remote device's, and the model never implies clock sync with another host.
- **Units in the field name:** `…Ms`, `…Us`, `…Bytes`, `…Pps`, `…Count`. A field without a unit suffix is a count or a closed-set value.

### Subject

What evidence is about. This is security findings' `Subject` (KAN-414), moved to the shared module unchanged:
- `{kind: "device", ip?, mac?}`;
- `{kind: "service", ip, port, transport}`;
- `{kind: "flow", id}`;
- `{kind: "external", address?, name?}`.

**Canonical forms** *(Claude's call)*. Producers call shared helpers so that equal things compare equal:
- **MAC:** lowercase, colon-separated (`aa:bb:cc:dd:ee:ff`).
- **IP:** Rust's `IpAddr` display form. IPv6 is compressed and lowercase; an IPv4-mapped IPv6 address is shown as IPv4.
- **Transport:** `tcp` or `udp`.

### Device key (decision 2)

A **device key** names one observed device. It is derived from what was observed and is never assigned or merged:
- **`{mac}`** when the agent observed a MAC for that subject on the capture interface's link;
- otherwise **`{ip, interfaceEpoch}`**: the same IP after an interface switch is a different key, since the agent can't tell it's the same machine.

The key is a value, not an id: two records with the same key are about the same observed device, and nothing more is claimed.

A MAC with the locally-administered bit set (`0x02` in the first octet) is marked `macRandomized: true`. That flag is information for whoever groups devices; it never changes the key *(Claude's call)*.

### Address link

The record that an IP was seen with a MAC. It is the only thing that connects an IP-keyed device to a MAC-keyed one:

```json
{"ip":"192.168.1.20","mac":"aa:bb:cc:dd:ee:ff","interface":"en0","interfaceEpoch":3,"firstSeenMs":1765700000000,"lastSeenMs":1765700300000,"source":"arp"}
```

- `source` is one of `arp`, `ndp`, `dhcp`, `frame` or `scan`: how the pairing was seen.
- A link isn't sent today. KAN-247 and KAN-404 produce it, following this shape.
- An IP whose MAC changes gives two links with non-overlapping times. Scanning's `mac_changed_for_ip` change event already reports that.

### Interface

`{name, epoch}`: the capture interface name and the number of switches before this data was read (`interfaceEpoch` on ticks, `captureInterface` on measurements). Data from different epochs is never combined into one series.

### Observation, measurement, sample, event

The model's four kinds of evidence:

| Kind | What it is | Existing examples |
|---|---|---|
| **observation** | Something passive capture saw, at a time, on an interface | `packet`, `finding` (Expert Info), rollup rows, `service_time_update`, `capture_stats` |
| **measurement** | A run of an active test, with its lifecycle (KAN-226's session, unchanged) | `measurement_session`, `scan_job` |
| **sample** | One raw value inside a measurement (KAN-226's sample, unchanged) | `measurement_sample`, `scan_result`, `traceroute_hop` |
| **event** | A derived statement about subjects, with evidence references | `security_finding`, `scan_change` |

**Raw versus derived.** Observations and samples are raw. Measurement summaries, events and enrichment are derived: each says what it was derived from (evidence references, or the session it summarizes), and the UI labels it as derived.

### Evidence reference

Security findings' `EvidenceRef` (`{kind, id, source?, expired?}`, with kinds `frame`, `flow`, `scan_result`, `log`, `advisory` and `indicator`), moved to the shared module unchanged. Every derived record cites its raw sources this way. A reference to data that has aged out is marked `expired`, never removed.

### Enrichment

Owner (WHOIS/RDAP) and GeoIP results are derived and outside the agent's own observation. Every enrichment value carries:
- `source` (the registry or database);
- `retrievedAtMs`;
- `expired` when past its cache age.

It is never stored or shown as an observation *(Claude's call)*.

### Provenance

KAN-226's fields, plus what KAN-326 requires per stored row:
- `agentStartMs` and `agentVersion`;
- `interfaceEpoch`, where the data came from capture or a capture-bound measurement;
- `sourceEvent` (the wire event type) and `schemaVersion`;
- `kind`/`kindVersion` for measurements, or `detector` (`{id, version}`) for events;
- `completeness`: `complete`, `partial` or `insufficient_samples`.

KAN-215 may add confidence and visibility fields. It must not rename these.

### Unknown, absent, zero *(Claude's call)*

- **Absent field:** not observed, or not applicable to this record.
- **Unknown:** an explicit closed-set value (`unknown`), never `null` and never a zero.
- **Zero:** a measured zero.
- **`null`:** allowed only where the wire already uses it to mean "hasn't happened yet" (measurement `startedAtMs`, `deadlineAtMs`, `endedAtMs`). Those are listed in `docs/data-model.md` as the only exceptions, and new fields don't add more.

### Retention classes

Every stored entity states one:

| Class | Where | How long | Examples |
|---|---|---|---|
| `live` | agent memory, bounded | until evicted or the agent restarts | flows, rollups, measurement store |
| `short` | agent-owned files | 3 days (Standing Rule 7) | scan audit log and store, findings store |
| `summary` | query process (KAN-326) | 72 hours, within the 2 GiB cap | per-minute rollup deltas, snapshots |
| `recording` | operator-chosen capture files | as the operator keeps them; indexed copies 72 hours (KAN-326) | pcap/pcapng |

Raising any of these needs an approved plan.

## Existing events mapped onto the model

The query store (KAN-327) follows this table. Live events are unchanged.

| Wire events | Kind | Subject / key | Retention when stored | Notes |
|---|---|---|---|---|
| `packet` | observation | flow; device keys from its addresses | `recording` only (KAN-326 indexes recordings, not the live feed) | `pkt-` id |
| `finding` (Expert Info) | observation | flow and/or frame | `summary` | an annotated observation, never a verdict |
| `endpoint_rollup`, `conversation_rollup` | observation | device key (IP, epoch); pair of keys | `summary` | per-minute deltas, KAN-326 rules |
| `protocol_hierarchy_update`, `service_time_update`, `io_buckets` | observation | interface | `summary` | snapshots, KAN-326 rules |
| `connections_snapshot`, `tcp_samples` | observation | flow | `live` | not indexed by KAN-326 |
| `capture_stats`, `delivery_status`, `capture_config` | observation (coverage) | interface | `summary` | what makes gaps honest |
| `measurement_session`, `measurement_state`, `measurement_summary` | measurement | target as `external` or device key | `live` (KAN-226) | summaries are derived |
| `measurement_sample`, `traceroute_hop` | sample | target | `live` | raw |
| `scan_job` | measurement | scope | `short` | `sj-` id |
| `scan_result` | sample | device key (host) | `short` | raw |
| `scan_change` | event | device key | `short` | derived; cites the scan results |
| `security_finding` | event | subjects | `short` | derived; `evidence[]` |
| enrichment and GeoIP events | enrichment | external | `live` (the relay's caches) | derived, labelled with source and age |
| `interface_*`, `capture_file_*`, `agent_status`, `system_stats`, `decrypted_payload`, `decryption_status`, policy/status/error replies | control and state | none | not stored | outside the model |

`docs/data-model.md` keeps this table current. A new event adds its row in the same PR.

## What gets built

1. **The living reference:** `docs/data-model.md`. It holds the model above, the ID prefixes, the `null` exceptions, the retention classes and the event table. `docs/wire-protocol.md` links to it.
2. **Rust:** `capture-agent/src/model/`:
   - `subject.rs`: `Subject`, moved from `security::model`; `DeviceKey`; `AddressLink`; canonicalising helpers `canonical_mac` and `canonical_ip`.
   - `evidence.rs`: `EvidenceRef` and `EvidenceKind`, moved.
   - `provenance.rs`: `Completeness`, moved from `measurement::stats`.
   - `retention.rs`: `RetentionClass`, named by each store as a constant.

   The old paths re-export the moved types, so callers don't change.
3. **TypeScript:** `lib/model.ts`, with the same types and helpers. `lib/types.ts` re-exports the moved ones.
4. **Tests:**
   - Every existing wire fixture still encodes and decodes byte-identically. The existing security, measurement and scan fixture tests are the proof.
   - New unit tests for the canonical forms (MAC case and separators, IPv6 compression, IPv4-mapped addresses) and for device-key derivation (MAC preferred, IP plus epoch otherwise, `macRandomized`).
   - Shared fixtures in `capture-agent/tests/fixtures/model/` for `DeviceKey` and `AddressLink`, read by both Rust and TypeScript tests.
5. **No behaviour change.** Nothing new is sent and nothing is stored differently. Existing producers adopt the canonical helpers only where that leaves their output unchanged; detectors and the query store use them from the start.

## Constraints

- No wire change (decision 1). Byte-identical fixtures are the gate.
- No new dependency.
- Rust and TypeScript change together.
- Standing Rule 7: retention classes are fixed at today's values.

## Testing

- `cargo test --locked` and `npx vitest run`: all existing fixture tests unchanged and passing.
- New canonical-form, device-key and shared-fixture tests on both sides.
- `node .github/scripts/check-agent-docs-sync.mjs`: unchanged, since no rule or required check changes.

## Left to the builder

- File layout inside `capture-agent/src/model/` beyond the four files named.
- Whether `RetentionClass` is a doc-only constant on each store or is also used in code.
- How `docs/data-model.md` is laid out.
