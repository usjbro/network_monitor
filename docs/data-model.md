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

KAN-215 adds per-field provenance beside these (below). It doesn't rename them.

### Field provenance (`fieldProvenance`, KAN-215)

Behind `PROVENANCE=1` (agent and relay), off by default. With it off, every event is byte-identical to before. Spec: `docs/superpowers/specs/2026-12-17-provenance-confidence-design.md`. Code: `capture-agent/src/model/provenance.rs`, `lib/model.ts`.

Each object with evidence fields gains a `fieldProvenance` map, keyed by field name exactly as on the wire. An object nested in a field (or a list of objects) carries its own map. A field is either labelled or structural; nothing else.

**Labels:** `observed` (seen in capture or the agent's own state), `measured` (an active test the agent ran), `calculated` (derived by a named method), `inferred` (a lookup or heuristic), `geolocated` (a location database), `estimated` (an approximation), `unknown`.

**Entry:** `{label, confidence, source?, method?, atMs?, from?, reasons?, alternatives?}`. `source` names the producer (`capture`, `agent`, `os`, `relay`, `scan` (an active probe's outcome), `detector` (a security detector's judgement), `trace_route`, `process_lookup`, `reverse_dns`, `rdap`, `whois`, `geoip:<host>`); a `calculated` entry has a `method` (`name/version`) and `from` (its inputs) instead.

**Compact form:** a high-confidence entry from `capture` with nothing else is written as the bare label, `"rxBytesTotal":"observed"`. Readers expand a bare label to `{label, confidence:"high", source:"capture"}`. Every other entry is an object, so no source is lost.

**Confidence:** `high`, `medium`, `low`, `unknown`. The ceiling is `high` for `observed`, `measured` and `calculated`; `medium` for `inferred`, `geolocated` and `estimated`; `unknown` for `unknown`. Each distinct reason lowers it one step, never below `low`. `conflicting_sources` caps it at `low`. A `calculated` value is as strong as its weakest input and inherits the inputs' `capture_drops`, `partial_flow` and `stale` reasons.

**Reasons:** `stale`, `conflicting_sources`, `lookup_failed`, `capture_drops`, `partial_flow`, `insufficient_samples`, `single_source`, `heuristic`. The set grows: a reader drops a reason code it doesn't know and keeps the entry; an entry with an unknown label or confidence is dropped.

**Staleness:** the producer adds `stale` when `now − atMs` exceeds the registered age: ownership (RDAP/WHOIS) 14 days, GeoIP 30 days (each cache's TTL), process lookup 5 s.

**A failed lookup** labels the absent field `{label:"unknown", confidence:"unknown", source, reasons:["lookup_failed"]}`. That is the only entry allowed for a field the object doesn't carry.

**Structural fields** (no entry): `type`, `id`, `tick`, `part`, `parts`, `kind`, `kindVersion`, `clientRef`, `seq`, `hop`, `attempt`, `requested`, `params`, the session's record-level `provenance`, `connectionId`, `targetIp`, `hopNumber`, `sessionId`, and an enrichment or location record's own `source`/`fetchedAt`. Phase 2 adds paging and request echoes (`requestId`, `generation`, `firstIndex`, `nextIndex`, `more`, `droppedOlder`), series bookkeeping (`revision`, `epoch`, `bucketMs`) and the agent's own configured bounds (`cap`, `topN`). Phase 3 adds the packet field registry's naming keys on each `fields[]` row (`path`, `label`, `group`, `region`) and a finding's `frameId`. Phase 4 adds `jobId` on scan results and changes, and a security finding's `schemaVersion`, `detector`, `subjects` (with `code`, its identity) and `evidence` (references, like `frameId`).

**Phase 1 labels (shipped):**

| Event | Labels |
|---|---|
| `connections_snapshot` | addresses, ports, transport and byte totals `observed`; app protocol `observed` when decoded, `inferred`/`port_map/1` + `heuristic` when guessed from the port, `unknown` otherwise; `encryption` `observed` for TLS, else `inferred` + `heuristic`; speeds `calculated` `rate/1`; `osiStack` `calculated`; `latencyMs` `calculated` `handshake_rtt/1`; `status` `calculated` `tcp_state/1`; `processName`/`pid` `inferred`/`process_lookup` (or `unknown`); `packetLoss` `estimated` `retrans_ratio/1` (or `unknown` with no segments); `ja3Fingerprint` `calculated`; `ja3Label` `inferred`; `sparkline` `unknown` |
| `measurement_state`, `measurement_session` | state, timestamps, interface, `samplesDropped` and failure fields `observed`/`agent` (a null value is `unknown`); `target.resolved` `calculated` `ip_literal/1`; `addressFamily` `calculated` `family/1`; `deadlineAtMs` `calculated`; `samplesTruncated` `calculated` |
| `measurement_sample`, `measurement_summary` (traceroute) | `atMs` `observed`/`agent`; `address`/`rttUs`/`observedRttUs` `measured`/`trace_route`, `unknown` when null (no reply); counts and `reachedTarget` `calculated` |
| `traceroute_hop` | `hopIp`/`rttMs` `measured`/`trace_route`, only when present |
| `connection_enrichment` (relay) | ownership fields `inferred`/`rdap` or `whois` with `atMs`, then the 14-day staleness rule; `remoteHostname` `inferred`/`reverse_dns`; `remoteAddr` `observed`; a reverse-DNS or registrant lookup that was tried and failed labels the absent field `lookup_failed`; a registrant from domain RDAP or WHOIS carries that lookup's own source and time |
| `geo_hop_update` (relay) | location fields `geolocated`/`geoip:<host>` with `atMs`, then the 30-day rule; `hopIp` `measured`; a failed lookup labels `location` `lookup_failed` |

**Phase 2 labels (rollups and series):**

| Event | Labels |
|---|---|
| `endpoint_rollup`, `conversation_rollup` rows | addresses `observed`; byte and packet totals `calculated` `sum/1`, `flowCount` `calculated` `count/1`; speeds `calculated` `rate/1` from the totals; `historyComplete` `observed`/`agent`; `firstSeenMs`/`lastSeenMs` `observed`; `durationMs` `calculated` `duration/1`; `processName`/`pid` `inferred`/`process_lookup` (or `unknown`); `ja3Label` `inferred` `ja3_labels/1`; `observedName` `inferred` `dns_answer/1` (an address can have many names). With `historyComplete: false` the totals, `flowCount` and `firstSeenMs` add `partial_flow`, and the speeds and `durationMs` inherit it |
| rollup `bounds` | `tracked`, `evictions`, `unkeyed`, `sinceMs`, `horizonMs` `observed`/`agent` (a `null` is `unknown`); `totals` and `evicted` counters `calculated` `sum/1` |
| `protocol_hierarchy_update` nodes | `name` `observed`, except at the app layer (depth 4: root, Ethernet, IP, transport, app), which is `inferred` `app_protocol/1` + `heuristic`; `bytes`/`packets` `calculated` `sum/1`; a leaf's `children: []` `observed` |
| `service_time_update` rows | `protocol` `observed`; counts `calculated` `count/1`; `minUs`/`maxUs` `calculated` `min/1`/`max/1`; `medianUs`/`p95Us` `calculated` `median/1`/`p95/1` from `sampleCount` (timing fields only when present; no `insufficient_samples`, as service time defines no minimum) |
| `io_buckets` | `coveredFromMs`/`coveredToMs`, an empty `notObserved` or `series`, and each gap row `observed`/`agent`; `loss.kernelDropped`/`ifDropped` `observed`/`os`, `unparseable` `observed`, `evaluationSkipped` `observed`/`agent`; each series' `late` `observed`/`agent` and `buckets`/`lateBuckets` `calculated` `bucket/1` |
| `tcp_samples` | `found`/`stale` `observed`/`agent` (all a reply without a page carries); `handshakeSeen`, `windowScale` and `seqBase` values, and the `tUs`/`win`/`len`/`flags` columns `observed`; a `null` `windowScale` `unknown`; `relativeTo` `calculated` `seq_base/1`; `seq`/`ack` `calculated` `relative_seq/1`; `rttUs` `calculated` `ack_rtt/1`; `mark` and `labels` `inferred` `tcp_analysis/1`. `head` carries its columns' map |

Two phase 2 rulings:

- **The hierarchy's app layer is `heuristic`.** The tree merges decoded protocols with ones guessed from the port, and a node can't say which, so every app-layer name gets the weaker label.
- **`io_buckets` `capture_drops` covers the whole batch.** When a batch's `loss` reports `kernelDropped + ifDropped > 0`, every line of that batch flags its series' buckets `capture_drops`. The counters travel on the batch's first line only, but the drops may fall in any of its buckets, so later lines take the weaker label too. A piece carried to the next tick (more than 8 lines in one tick) keeps its batch's flag.

With the flag on, an `io_buckets` line still stays within 64 KiB and a `tcp_samples` reply within its ceiling: the agent counts the maps when it sizes a line.

**Phase 3 labels (capture and coverage):**

| Event | Labels |
|---|---|
| `packet` | `timestamp`, `protocol`, `src`, `dst`, `length`, `hexDump`, `headerHexDump` `observed`; `relativeTimeMs` `observed`/`agent`; `layer` `calculated` `osi_layer/1`; `summary` `calculated` `summary/1` from `protocol`, `src`, `dst`; an empty `fields` `observed`. Each `fields[]` row: `value` `observed`, except `dns.time_us`/`http.time_us` `calculated` `service_time/1`, `*.response_to` and `dns.response.duplicate` `inferred` `transaction_match/1`, `tls.ja3` `calculated` `ja3/1` and `tls.ja3_label` `inferred` `ja3_labels/1`; `offset`/`len` `observed`, or both `unknown` when `len` is 0 (no byte range in this frame) |
| `finding` | `code` `observed` for `connection-reset` and `malformed-frame`, `inferred` `tcp_analysis/1` for `retransmission` and `inferred` `transaction_match/1` for `unanswered-request`; `severity` `calculated` `severity/1` and `summary` `calculated` `finding_summary/1`, both from `code`; `timestamp` `observed` (the frame's capture time); an `unanswered-request` is stamped at expiry, `observed` when a later packet's capture time expires it and `observed`/`agent` when an idle tick does |
| `capture_stats` | `received`, `dropped`, `ifDropped` `observed`/`os`, or `unknown` before the first poll and throughout a file replay (placeholder zeros); `ifDropped` is also `unknown` on every platform but Linux, where libpcap never reports it; `unparseableFrames` `observed`; the agent's own counters and `replayWaiting` `observed`/`agent` |
| `delivery_status` | from the agent: every field `observed`/`agent`. The relay labels each tab's own: the counts `calculated` `sum/1` (the tab's losses plus the agent's increase), `sinceMs` `observed`/`relay` |
| `capture_config` | `filter`, `snaplen` `observed`/`agent`; a `null` filter means "no filter", so it is `observed` |

Two phase 3 rulings:

- **A redacted value stays `observed`.** `[REDACTED]` replaces what was seen, but the field still reports an observation; redaction isn't a label.
- **`src`/`dst` stay `observed` when they end in `:0`.** That is the documented "no decoded port" form, and the address is observed.

Labels add 56–66% to a `packet` line (largest measured: a 16-answer DNS response, 14,483 to 22,602 bytes; `.ai/TEST_STATUS.md`). No cap changed.

**Phase 4 labels (scan and security):** the same objects inside `scan_job_list`, `scan_job_detail`, `security_finding_list` and `security_finding_detail` carry the same maps.

| Event | Labels |
|---|---|
| `scan_job` | `method`, `scope`, `portSet`, `profile`, `ticket`, `state`, `queuedAtMs`, `endedAtMs` `observed`/`agent`; `effectiveCount` `calculated` `scan_scope/1` from `requested`, `scope`; `failure`'s `reason` and `detail` `observed`/`agent` |
| `scan_result` | `host`, `at` `observed`/`agent` (an empty `ports` too). Each port: `port`, `transport` `observed`/`agent` (what was probed); `evidence` `measured`/`scan`; `state` `inferred`/`scan` `port_state/1` |
| `scan_change` | `kind` `inferred`/`scan` `scan_diff/1`; `before`, `after` `measured`/`scan`; `host`, `port`, `at` `observed`/`agent` |
| `security_finding` | `code`, `visibilityGaps` `inferred`/`detector`; `grade` `inferred`/`detector` `grade_ladder/1`; `summary` (the detector's own text) `inferred`/`detector`; `firstSeen`, `lastSeen`, `occurrences`, `state`, `stateChangedAt` `observed`/`agent`; `confidence`'s `level` and `reason` `inferred`/`detector`; `stateChangedBy`'s `via` and `subject` `observed`/`relay` |

**Stores never carry labels.** Scan jobs and results (`~/.network-monitor/scan/store.jsonl`) and security findings (`~/.network-monitor/security/findings.jsonl`) are stored bare, flag on or off; labels go on the copy that is sent. A stored line holding a map is read without it, so a reloaded record is labelled fresh.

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

| Wire events | Kind | Subject / key | Retention when stored | Notes | Field provenance |
|---|---|---|---|---|---|
| `packet` | observation | flow; device keys from its addresses | `recording` only (KAN-326 indexes recordings, not the live feed) | `pkt-` id | yes |
| `finding` (Expert Info) | observation | flow and/or frame | `summary` | an annotated observation, never a verdict | yes |
| `endpoint_rollup`, `conversation_rollup` | observation | device key (IP, epoch); pair of keys | `summary` | per-minute deltas, KAN-326 rules | yes |
| `protocol_hierarchy_update`, `service_time_update`, `io_buckets` | observation | interface | `summary` | snapshots, KAN-326 rules | yes |
| `connections_snapshot`, `tcp_samples` | observation | flow | `live` | not indexed by KAN-326 | yes |
| `capture_stats`, `delivery_status`, `capture_config` | observation (coverage) | interface | `summary` | what makes gaps honest | yes |
| `measurement_session`, `measurement_state`, `measurement_summary` | measurement | target as `external` or device key | `live` (KAN-226) | summaries are derived | yes |
| `measurement_sample`, `traceroute_hop` | sample | target | `live` | raw | yes |
| `scan_job` | measurement | scope | `short` | `sj-` id | yes |
| `scan_result` | sample | device key (host) | `short` | raw | yes |
| `scan_change` | event | device key | `short` | derived; cites the scan results | yes |
| `security_finding` | event | subjects | `short` | derived; `evidence[]` | yes |
| enrichment and GeoIP events | enrichment | external | `live` (the relay's caches) | derived, labelled with source and age | yes |
| `interface_*`, `capture_file_*`, `agent_status`, `system_stats`, `decrypted_payload`, `decryption_status`, policy/status/error replies | control and state | none | not stored | outside the model | none (control and state) |

