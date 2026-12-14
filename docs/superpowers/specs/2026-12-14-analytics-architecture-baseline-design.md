# Analytics Architecture and Acceptance Baseline (KAN-326) — Design Spec

**Status:** approved by James in chat on 2026-12-14, design and builder-check calls included. This is Phase 1 of `.ai/DASHBOARD_RUNBOOK.md`.

**Blocks:** KAN-327, KAN-339, KAN-418, KAN-421 and KAN-425.

**Builds on:**
- the KAN-125 spike (`2026-10-11-local-query-service-spike-result.md`) and its measurements;
- the dashboard runbook and catalog (#409);
- the relay caller authentication spec (KAN-105, `2026-12-03-relay-caller-auth-design.md`).

## Why

The dashboard is meant to become the main engineering workspace for Network Monitor, at home, in an office or in a datacenter. A workspace needs history. Today the browser holds only what arrived since the tab opened, and nothing can be queried after the fact.

This spec fixes the boundaries every later dashboard issue builds on:
- where history lives;
- who may read it;
- what it costs;
- how it is turned off.

It fixes those boundaries without building fleet mode, and without weakening the capture agent's isolation.

## Decisions

The KAN-125 spike left five decisions to James. All five are now settled, along with the runbook's earlier ones.

| # | Decision | Answer | Source |
|---|---|---|---|
| 1 | How the query process is isolated | A **dedicated OS account**, created by an admin-run installer, plus a sandbox. There is no same-user fallback. | James, 2026-12-14 |
| 2 | Recording | **Opt-in.** Nothing is written to disk unless the operator starts a recording, and each recording is size-capped. | Proposed and approved with this spec |
| 3 | Store | **SQLite**, embedded in the Rust query process through `rusqlite` with the `bundled` feature. It is pinned to SQLite ≥ 3.51.3, which has the WAL-reset fix. Approving this spec approves the dependency. | Proposed and approved with this spec |
| 4 | Retention and disk | Telemetry is kept for 72 hours or until a **2 GiB** index cap fills, whichever comes first, oldest first. Configuration is kept until deleted. Data at rest relies on disk encryption (FileVault or LUKS), and the installer warns when it is off. Raw recordings are never deleted automatically. | James, 2026-12-14 (72 h and config); the rest proposed and approved with this spec |
| 5 | Busy links | **Summaries are always indexed; packets only on request.** Flow, endpoint, protocol, service-time and finding summaries are indexed continuously. Packet-level search covers only recordings the operator chooses to index. | James, 2026-12-14 |

**Earlier decisions this spec keeps:**
- **Outside telemetry:** receivers listen on loopback only, and the operator runs a local forwarder to bring data in from other machines.
- **Dashboard layout:** `react-grid-layout`.
- **No simulated data**, anywhere in the UI.

## Approaches considered

The approach was chosen through these decisions, not as one package:

- **Isolation.** A dedicated account (chosen) against a same-user sandbox. The sandbox needs no installer, but it is the only barrier: one misconfiguration exposes capture rights, TLS keys and the user's files. Corporate and datacenter operators expect a service account.
- **Indexing.** Summaries plus on-request packets (chosen) against two alternatives:
  - **Index every recorded packet.** The spike measured an importer at about 32k packets/s, and 2 GiB holds about 128 s at 100k packets/s. That gives minutes of coverage on a busy link, not 72 hours.
  - **No history index.** Most historical gadgets would show as unavailable.
- **Store.** SQLite (chosen) against two alternatives:
  - **DuckDB.** Single-writer and multi-reader like SQLite, but its default memory budget is 80% of RAM, so it needs its own limits. It wasn't benchmarked.
  - **A custom offset index.** It would rebuild a database engine inside this project.

## Goals, non-goals, anti-goals

**Goals:**
- History of summaries for up to 72 hours that dashboards can query.
- Packet search inside chosen recordings.
- Every query bounded and cancellable.
- Fixed limits per deployment tier.
- A clean off switch.

**Non-goals:**
- Fleet mode, or a central store.
- Always-on packet recording.
- Indexing a recording while it is still being written (a later, committed-segment manifest).
- Cross-host queries.

**Anti-goals.** Each of these would make the design a failure even if it worked:
- The query process can read the agent's control token, TLS key material, decrypted payloads or the user's home directory.
- A query can make the agent drop packets.
- History is reported as complete when it has gaps.
- Packet bytes are kept longer than the operator chose.

## Processes and boundaries

```
  capture agent (user, capture grants) ──feed (read-only credential)──▶ query process (_netmon-query)
        │  control + feed (control token)                                 │ owns query/ index (SQLite)
        ▼                                                                 │ Unix socket, peer-UID checked
  relay (Next.js, user) ◀──────────── read-only queries ─────────────────┘
        │  .data/dashboards/ (config, 0600)
        ▼
  browser (signed in through KAN-105)
```

### Capture agent

**No change in role.** It captures, decodes and serves the loopback feed, and it never writes the index.

**One addition: a read-only feed credential.**
- Beside the control token, the agent publishes a second per-launch credential, `agent-feed-token`, created fresh at every launch like the control token.
  - **Location** *(Claude's call)*: outside `~`, in a directory the installer creates. On macOS it is `/Library/Application Support/NetworkMonitor/feed/`; on Linux, `/var/lib/network-monitor/feed/`. The directory is owned by the operator's user, group `netmon-query`, mode 0750. The file is 0640 with exactly one hard link.
  - **Validation:** today's rule (a current-UID 0700 directory and a 0600 file) stays for the control token. The feed credential gets its own rule: the directory and file are owned by the current UID, the group is exactly `netmon-query`, the modes are exactly 0750 and 0640, and there are no symlinks. Without the installer the directory doesn't exist, the agent publishes nothing, and the feature is unavailable.
- **Allowlist** *(Claude's call)*: a connection authenticated with the feed credential receives only the events the index needs. Those are `tick_begin`, `tick_end`, `agent_status`, `capture_stats`, `delivery_status`, `interface_changed`, `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `finding`, `capture_config` and (from KAN-327) `capture_file_finalized`. The agent filters per connection; no such filter exists today, and this adds it. New event types are excluded until they're added to the list. `packet`, `decrypted_payload`, `stream_data` and `traceroute_hop` are never sent, which also keeps the client cheap.
- Every control line is refused: the connection closes on its first one.
- This is a wire-protocol change, made in Rust and TypeScript together and documented in `docs/wire-protocol.md`. It belongs to KAN-328.
- The control token stays readable only by the user, so the query process can never start, stop or reconfigure capture.

### Query process (new)

- **Runs as:** the account `_netmon-query` on macOS (a launchd daemon) or `netmon-query` on Linux (a systemd unit with `ProtectHome=yes`, `PrivateTmp=yes` and `NoNewPrivileges=yes`). It also runs under a sandbox profile on macOS.
- **Language:** Rust, in the existing workspace as a new binary crate.
- **Owns:** the `query/` root, mode 0700, owned by the account. Databases, WAL and temporary files are 0600, with `umask 077`.
- **Paths** *(Claude's call)*: the root is `/Library/Application Support/NetworkMonitor/` on macOS and `/var/lib/network-monitor/` on Linux, holding:
  - `query/`, the index;
  - `inbox/`, recordings handed over;
  - `run/query.sock`, the socket;
  - `feed/`, the agent's feed credential.
- **Groups** *(Claude's call)*: the installer creates `netmon-query`, which the query account belongs to, and `netmon-clients`, which the operator's user is added to. `run/` is group `netmon-clients`, mode 0750.
- **Memory** *(Claude's call)*: memory is limited two ways. The query process counts its own query memory against each query's limit, and the OS enforces the tier's ceiling (`MemoryMax=` on Linux; a launchd resource limit plus self-accounting on macOS).
- **Tier** *(Claude's call)*: an operator setting in the query process's config, `home` by default. It is not detected, because the agent doesn't report link speed. It sets the memory ceiling and query targets; the 2 GiB cap can be configured separately.
- **Reads:**
  - the agent feed, through the read-only credential;
  - finalized recordings that the operator has handed over (see Recordings).
- **Serves:** a Unix domain socket, never TCP, so Standing Rule 3 holds. The socket is in a 0750 directory whose group is the relay user's.
  - Each connection's peer UID is checked with `getpeereid` or `SO_PEERCRED`, and only the relay's UID is accepted.
  - Requests carry the KAN-105 caller identity and a **read-only query capability**, separate from capture control.
  - *(Claude's call)* The query process trusts the relay's caller check and doesn't verify sessions itself. The relay checks the KAN-105 session and the capability. The query process logs each caller ID with the query. There are no roles yet; every signed-in caller may run read-only queries.

### Relay

- Signs callers in (KAN-105).
- Forwards queries as `POST /api/query` and cancels them with `DELETE /api/query/:id`.
- Stores dashboard configuration.

The relay is trusted. If it is compromised, an attacker can read what the user can read. That is the same residual risk the spike recorded.

### Dashboard configuration

Configuration is stored by the relay under `.data/dashboards/`, not in the query process:
- one JSON file per dashboard or template, 0600, in a 0700 directory;
- each file carries a `schemaVersion`.

Dashboards therefore work without the installer. Without the query process, history gadgets show `unavailable` with the reason "query service not installed". KAN-418 owns the schema.

### Outside-telemetry receivers (KAN-425)

- They bind to loopback only and run under the query account, never the user's.
- They write only through the query process's ingest interface, with a quota per source.
- The receivers' exact process layout is KAN-425's spec.

## What is indexed

| Source | Wire event | Stored as | Notes |
|---|---|---|---|
| Endpoint and conversation rollups | `endpoint_rollup`, `conversation_rollup` | Per-minute deltas from the cumulative totals, keyed by host or pair | The agent's top-N limits carry through: rows outside top N are absent, and each minute records the rollup's `bounds`, so gadgets can say "partial". A reset (interface switch or agent restart) starts a new series; deltas are never negative. |
| Protocol hierarchy | `protocol_hierarchy_update` | Per-minute cumulative snapshot | Gadgets compute differences between minutes. These counters survive an interface switch, so only an agent restart starts a new series. The interface epoch is stored with each snapshot. |
| Service response time | `service_time_update` | Per-minute snapshot | Only `answered`, `unanswered` and `untracked` are cumulative and may be differenced. `medianUs` and `p95Us` cover the last 1,024 answered requests, and `minUs` and `maxUs` cover the agent's whole run. These four are stored as labelled snapshots ("last 1,024 requests as of this minute", "since agent start"), never subtracted, and never shown as one minute's latency. Per-minute latency distributions would need interval histograms from the agent, which is a separate issue. |
| Expert findings | `finding` | One row per finding | A minute in which `delivery_status`'s dropped-event counter rose is marked `lossy` for findings. The number lost is known; which findings were lost is not. |
| Capture health | `capture_stats`, `delivery_status` | Per-minute snapshot | This is what makes coverage honest: drops and skipped ticks become gaps the UI shows. |
| Capture configuration | `capture_config` | One row per change, with a configuration epoch | A new capture filter or snaplen starts a new epoch. Every summary row and coverage answer carries the epoch, and the UI says when a range spans a filter change, so traffic a filter excluded doesn't look like an absence of traffic. |
| Security findings, scan results, outside telemetry | `security_finding`, KAN-402 events, KAN-425 | Added by their own issues | Each adds a table with the same provenance columns. |
| Packets | from recordings only | KAN-327 packet index | Only recordings the operator chose to index. |

**Rollup deltas** *(Claude's call)*:
- **A key missing from the top N** has no row for those minutes, and those minutes are marked `partial` for the key.
- **Series identity:** each series is the key plus the agent's `firstSeenMs` for it, within one agent start and interface epoch. The agent sets `firstSeenMs` when it inserts the entry, so a key that was evicted and re-inserted comes back with a different `firstSeenMs`, even if its new total is higher. That starts a new series, and nothing is subtracted across series.
- **When the same series comes back** after missing minutes, the difference goes to the return minute, flagged `spans_gap` with the gap's length, so a chart never shows it as one minute's traffic without saying so.
- **A lower total within one series** shouldn't happen. If it does, the row is marked `inconsistent` and a new series starts. A negative difference is never stored.

**Provenance.** Every row carries:
- agent start time and interface epoch;
- the source event type and `schemaVersion`;
- whether it is complete or partial.

KAN-210 and KAN-215 define the shared model. Until they merge, these columns are the minimum and KAN-215 extends them; it doesn't replace them.

**Coverage.** Every query answer includes:
- the time it covers;
- the minutes with no data;
- the minutes affected by drops or skipped ticks.

A gadget showing 72 hours over 30 hours of data says so.

## Recordings and packet search

- Recording uses the existing `start_capture_file` and `stop_capture_file`, written by the agent as the user. It is unchanged and still opt-in.
- **"Finalized"** means the writer has drained its queue and closed the file. `capture_file_status.writing` isn't enough: it turns `false` on a stop request, before queued packets are written (`request_writer_stop` in `capture-agent/src/main.rs`). KAN-327 therefore adds a `capture_file_finalized` stream event, sent after the file is closed and flushed, or after each ring segment rotates. It carries the path, the final byte count and a SHA-256. The relay hands over only files it has seen that event for. The query process checks the size and hash of its copy before importing, and refuses a mismatch. In a ring recording, each finalized segment can be handed over on its own.
- **Stored packet fields** follow the spike: headers, offsets, flow keys and timestamps. Payload bytes stay in the inbox copy and are read from it on demand, never copied into SQLite.
- **Indexing is per recording, and the operator chooses it.** The relay copies a *finalized* recording into the query process's inbox, a group-writable drop directory with the sticky bit set. The query process imports it from there. The query account never gets read access to the user's directories, and the operator's original file is never touched.
- Imports count against the 2 GiB cap. A recording that wouldn't fit is refused with its size and the free space; old summaries are never evicted to make room for it.
- An imported recording's index and its inbox copy are deleted together, when the operator removes them or 72 hours after import.

## Limits by tier

These are targets for the acceptance tests below. They are not measured yet. Only the home tier's 256 MiB matches the spike's budget; the office and datacenter ceilings are new and have to be measured.

| Tier | Link | Summary history | Query time (95% of queries) | Agent CPU added by the feed client | Query process memory |
|---|---|---|---|---|---|
| Home | ≤ 1 Gbps | 72 h | < 500 ms | ≤ 5% | ≤ 256 MiB |
| Office | 1–10 Gbps | 72 h, or what fits the cap | < 1 s | ≤ 5% | ≤ 512 MiB |
| Datacenter | > 10 Gbps | what fits the cap, shown as coverage | < 2 s | ≤ 5% | ≤ 1 GiB |

**Every query has these limits:**
- 10,000 rows per page;
- a 5-second deadline;
- 64 MiB of working memory.

It can be cancelled, and it returns `partial` with the limit it hit rather than failing silently. At most 4 queries run at once; more queue, up to 32, then get `busy`.

**The ingest side is bounded too:**
- One read transaction is held at most 2 s, so WAL checkpoints aren't blocked.
- Ingest writes in batches of up to 1 s.
- If the query process falls behind the feed, it records skipped ticks as gaps. It doesn't buffer without limit.

## Rollout and rollback

- **Flags:** `QUERY_SERVICE=1` on the relay and `AGENT_FEED_CREDENTIAL=1` on the agent are both off by default and registered in `docs/feature-flags.md`. With them off, nothing changes from today.
- **Rollback:** turn the flags off; nothing else depends on the query process.
- **Uninstalling** removes the account, the service unit, `query/`, `inbox/` (the service's recording copies, never the operator's originals), `run/` and `feed/`. No packet-bearing file the service owns survives it.
- **Schema changes:**
  - **Summary history is authoritative.** The agent keeps only the latest tick, so past minutes and findings can't be rebuilt. Summary tables migrate forward, in a transaction, after a backup copy of the database is taken. On a schema version it doesn't understand, for example after a rollback to an older build, the query process refuses to open the database, serves `unavailable` with the reason, and leaves the file untouched. It never deletes history to recover.
  - **Recording indexes are derived.** Their tables can be dropped and re-imported from the inbox copy, so an unknown version there is rebuilt.
  - The two kinds live in separate SQLite files, so a rebuild of one can't touch the other.
  - Dashboard configuration migrates forward and keeps the previous version readable. A failed migration leaves the file untouched and opens the dashboard read-only with the error.

## Threat model for this boundary

`THREAT_MODEL.md` gets its first section from this table.

| Threat | Mitigation | Residual |
|---|---|---|
| The query process is compromised, for example through a malformed recording or event | Separate account, sandbox, read-only feed credential, no access to the control token or the user's files, Rust with no new `unsafe`, and a fuzz target for the importer and event decoder | The attacker can read indexed summaries and imported packets |
| A local process impersonates the relay to the query process | The peer-UID check on the Unix socket | Another process running as the user's UID passes the check, as it already can with the agent |
| Queries are used to starve the agent | The query process is a separate feed client with the agent's existing per-client limits (KAN-314). A slow client is skipped, never waited for | — |
| Packet bytes kept longer than chosen | Recording is opt-in, indexing is per recording, deletion is paired, and there is a 72-hour limit | Recordings the operator keeps themselves are their responsibility |
| Disk theft | Disk encryption, with the installer warning when it is off | With encryption off, data on disk is in the clear |
| Gaps in history hidden | Coverage is in every answer, and drops are recorded | — |
| Decrypted TLS payload stored | `decrypted_payload` isn't on the feed credential's allowlist, so the query process never receives it | — |

## Acceptance

### Test data

| Fixture | Use |
|---|---|
| Existing replay captures (`capture-agent/tests/fixtures/`) | Exact summary deltas and finding rows |
| A synthetic rollup generator per tier: home with 1k hosts, office with 20k pairs, datacenter at the agent's top-N limit | Ingest rate, index size per hour and query times |
| A recording of 1 million packets | Import rate, the cap-refusal path, paired deletion and hash refusal |
| A key evicted and re-inserted with a higher total | New series, no subtraction |
| A capture filter change partway through a range | New configuration epoch shown in coverage |
| An older build opening a newer database | Refused, file untouched |
| An agent restart or interface switch partway through a series | No negative deltas; a new series starts |
| A forced slow client | Skipped ticks recorded as gaps |

### Tests that must pass before Phase 2 starts

- Each tier's query-time and memory targets, on the CI runner and on James's Mac, with results recorded.
- In CI, the Linux job creates the accounts and groups with `sudo` before the rejection tests run, as the installer would. Nothing in CI runs as root afterwards.
- The agent's CPU, with and without the feed client, within 5% (KAN-258's method).
- **Rejection cases:**
  - the query account can't read the control token, `~/` or a TLS key file;
  - a control line sent with the feed credential closes the connection;
  - a socket peer with the wrong UID is refused.
- Every query limit returns `partial` or `busy`, with the reason.
- Turning the flags off returns the product to today's behaviour.

## Phased plan

| Step | Issue | Delivers |
|---|---|---|
| 1 | KAN-226 → KAN-210 → KAN-215 | Shared measurement and provenance model, already on the critical path |
| 2 | KAN-418 | Dashboard configuration model, in parallel with step 1 |
| 3 | KAN-328 (part 1) | Installer, account, sandbox, read-only feed credential, Unix socket, summary ingest and query API with limits |
| 4 | KAN-327 | Recording handover, packet index, paired deletion |
| 5 | KAN-328 (part 2) | Query planner across summaries and packets; cancellation |
| 6 | KAN-421, KAN-422 | Gadget engine and client data layer on `/api/query` |
| 7 | KAN-425 | Outside-telemetry receivers under the query account |

## Left to the builder

- Table layout and indexes.
- The exact query language between relay and query process. It must express KAN-328's bounded operations and nothing more.
- Installer packaging: `pkg`, Homebrew service or a script.
- The sandbox profile's exact rules.
- The minute-delta compaction strategy.
