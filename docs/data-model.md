# Data model

The canonical vocabulary for evidence about a network: what a device, a time, a unit and a provenance are, and how each wire event maps onto them. The query store (KAN-327/328), provenance (KAN-215), baselines, detectors and the dashboard use it to group and compare evidence without guessing.

Design and rationale: `docs/superpowers/specs/2026-12-16-unified-data-model-design.md` (KAN-210, approved 2026-12-17).

**This page is current.** A new wire event adds its row to "Events mapped onto the model" in the same PR, and a new entity registers its ID prefix below.

## Where the code lives

| Type | Rust (`capture_agent::model`) | TypeScript (`lib/model.ts`) |
|---|---|---|
| Subject | `Subject` (re-exported from `security::model`) | `Subject` (`SecuritySubject` in `lib/types.ts`) |
| Evidence reference | `EvidenceRef`, `EvidenceKind` (re-exported from `security::model`) | `EvidenceRef`, `EVIDENCE_KINDS` (`SecurityEvidence`, `SECURITY_EVIDENCE_KINDS`) |
| Completeness | `Completeness` (re-exported from `measurement::stats`) | `COMPLETENESS` |
| Retention class | `RetentionClass`; each store's `RETENTION` constant | `RETENTION_CLASSES` |
| Device key | `DeviceKey`, `device_key()` | `DeviceKey`, `deviceKey()` |
| Address link | `AddressLink::new()`, `LinkSource` | `AddressLink`, `ADDRESS_LINK_SOURCES` |
| Canonical forms | `canonical_mac()`, `canonical_ip()`, `mac_randomized()` | `canonicalMac()`, `canonicalIp()`, `isMacRandomized()` |

Rust and TypeScript agree through the shared fixtures in `capture-agent/tests/fixtures/model/`: `canonical_forms.json`, `device_keys.json` and `address_link.json`. A case added there is checked on both sides.

## ID prefixes

IDs are `<prefix>-<epoch_ms>-<seq>`.

| Prefix | Entity |
|---|---|
| `ms-` | measurement session (KAN-226) |
| `sj-` | scan job (KAN-402) |
| `sf-` | security finding (KAN-414) |
| `pkt-` | packet |

## Allowed `null`s

Unknown is never `null` and never zero (see "Unknown, absent, zero"). The only fields that may be `null` are the measurement session's `startedAtMs`, `deadlineAtMs` and `endedAtMs`, meaning "hasn't happened yet". New fields don't add to this list.

## Store retention constants

| Store | Class |
|---|---|
| `measurement::store` | `live` (72-hour TTL, in memory) |
| `scan::store` (`~/.network-monitor/scan/store.jsonl`) | `short` |
| `scan::audit` (`~/.network-monitor/scan/audit.jsonl`) | `short` |
| `security::store` (`~/.network-monitor/security/findings.jsonl`) | `short` |

## Entities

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

**Canonical forms**. Producers call shared helpers so that equal things compare equal:
- **MAC:** lowercase, colon-separated (`aa:bb:cc:dd:ee:ff`).
- **IP:** Rust's `IpAddr` display form. IPv6 is compressed and lowercase; an IPv4-mapped IPv6 address is shown as IPv4.
- **Transport:** `tcp` or `udp`.

### Device key

A **device key** names one observed device. It is derived from what was observed and is never assigned or merged:
- **`{mac}`** when the agent observed a MAC for that subject on the capture interface's link;
- otherwise **`{ip, interfaceEpoch}`**: the same IP after an interface switch is a different key, since the agent can't tell it's the same machine.

The key is a value, not an id: two records with the same key are about the same observed device, and nothing more is claimed.

A MAC with the locally-administered bit set (`0x02` in the first octet) is marked `macRandomized: true`. That flag is information for whoever groups devices; it never changes the key.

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

It is never stored or shown as an observation.

### Provenance

KAN-226's fields, plus what KAN-326 requires per stored row:
- `agentStartMs` and `agentVersion`;
- `interfaceEpoch`, where the data came from capture or a capture-bound measurement;
- `sourceEvent` (the wire event type) and `schemaVersion`;
- `kind`/`kindVersion` for measurements, or `detector` (`{id, version}`) for events;
- `completeness`: `complete`, `partial` or `insufficient_samples`.

KAN-215 may add confidence and visibility fields. It must not rename these.

### Unknown, absent, zero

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

## Events mapped onto the model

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

