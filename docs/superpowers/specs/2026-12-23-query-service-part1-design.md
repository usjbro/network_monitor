# KAN-447: query service part 1 — design

**Status:** approved by James in chat, 2026-12-23.
**Issue:** KAN-447, split from KAN-328 on 2026-12-23 with James's approval. Blocks KAN-327 and KAN-328.
**Parent design:** `2026-12-14-analytics-architecture-baseline-design.md` (KAN-326, approved 2026-12-14). This document implements its phased plan, step 3. Where this document is silent, the baseline governs. Where they disagree, this document says so explicitly.

## Intent

Dashboards need history. Today the agent keeps only the latest tick, and the browser keeps a sampled, evicted buffer, so a gadget can't show the last 72 hours. This issue builds the program that keeps that history:
- a separate, unprivileged process under its own OS account;
- it reads a read-only copy of the agent's summary feed;
- it stores per-minute summaries in SQLite;
- it answers bounded, read-only queries through the relay.

KAN-327 then adds recorded-packet indexing inside the same process, KAN-328 part 2 adds the planner across summaries and packets, and KAN-421 draws gadgets from it.

## Decisions already made

From the baseline (James, 2026-12-14), unchanged here:
- **Isolation:** a dedicated OS account created by an admin-run installer, plus a sandbox. No same-user fallback.
- **Store:** SQLite through `rusqlite` with the `bundled` feature, SQLite ≥ 3.51.3. Approving the baseline approved this dependency.
- **Retention:** summary telemetry is kept for 72 hours or until the 2 GiB cap fills, whichever comes first, oldest first.
- **Busy links:** summaries are always indexed. Packets are indexed only on request, in KAN-327.
- **The feed credential and its allowlist** are a wire-protocol change, approved in the baseline as part of this work.
- **Flags:** `AGENT_FEED_CREDENTIAL=1` (agent) and `QUERY_SERVICE=1` (relay), both off by default.

New, James, 2026-12-23:
- **Order:** build and accept on Linux CI first. macOS (launchd, the sandbox profile, the installer run on James's Mac) is the final stage.
- **Approach A, a vertical slice from the agent outward:** feed credential, then ingest, then the query API, then the Linux installer, then macOS. The real account boundary is first tested in stage 4. Until then the query process runs in tests as an ordinary user.
- **Jira:** KAN-447 blocks KAN-327 and KAN-328.
- **Sign-in:** `/api/query` works only with `RELAY_CALLER_AUTH=1`. This is the baseline's "read-only query capability": the route can only read, never reaches the agent's control path, and needs a signed-in caller.

## Goals

1. The agent can publish a second, read-only feed credential. A connection authenticated with it receives only allowlisted events, and any control line from it closes the connection.
2. A Rust query process reads that feed and keeps per-minute summary history with provenance and coverage, as the baseline's "What is indexed" section defines.
3. The relay serves `POST /api/query` to signed-in callers, forwarding a closed set of typed, bounded, read-only queries over a Unix socket. Every answer carries its coverage.
4. On Linux, an installer creates the account, groups, folders and systemd unit, and an uninstaller removes them. CI proves the rejection cases.
5. On macOS, the same through launchd and a sandbox profile, accepted on James's Mac.
6. With both flags off, the product behaves exactly as today.

## Non-goals

- Packet indexing, recording handover, `capture_file_finalized` and the inbox flow: KAN-327.
- Queries that span summaries and packets, and explicit cancellation (`DELETE /api/query/:id`): KAN-328 part 2.
- Gadgets or any dashboard UI: KAN-421. Part 1 adds no visible UI. Its only user-facing surface is the relay route, including its new "query service not installed" answer.
- Outside telemetry: KAN-425.
- A query CLI: KAN-156.
- Fleet mode, cross-host queries, roles.

## Anti-goals

Each would make this a failure even if it worked:
- The query account can read the control token, a TLS key file, the operator's home directory, or decrypted payloads.
- The feed client can make the agent drop packets or delay other clients.
- An answer looks complete when its range has gaps, drops or filter changes.
- A malformed request or event makes the query process do unbounded work.
- Turning the flags off leaves anything changed.

## Constraints

- **Standing Rule 3:** nothing new listens on TCP. The query process serves only a Unix socket. The agent's listener stays `127.0.0.1:9990`.
- **Dependencies:** `rusqlite` (approved). Everything else comes from crates already in `capture-agent/Cargo.lock` (`tokio`, `serde`, `serde_json`, `libc`, `ring`, `zeroize`, `hex`). Anything else is asked for first.
- **Wire changes:** Rust, TypeScript and `docs/wire-protocol.md` change together in one PR.
- **No new `unsafe`** in the query crate, apart from narrowly scoped `libc` calls for credential and peer checks, each commented. Stage 5 adds one more: macOS's `proc_pidinfo`, for the memory self-accounting (Linux reads `/proc/self/status` with no `unsafe`).
- **Secrets:** the feed token follows the control token's rules: generated per launch, zeroized, never logged, compared in constant time.
- **Time:** coverage and minute assignment use the agent's `agentTimeMs` from `tick_begin`. Deadlines use monotonic time.

## Architecture

```
capture agent ──127.0.0.1:9990, feed token──▶ query process (_netmon-query / netmon-query)
     │ control token (operator only)               │ query/summaries.db (SQLite, 0600)
     ▼                                             │ run/query.sock (peer UID = relay's)
relay (Next.js) ──── POST /api/query ─────────────┘
     ▲ KAN-105 caller check
browser
```

### Code layout *(Claude's call)*

- `capture-agent/Cargo.toml` becomes a workspace root (`[workspace] members = [".", "query-service"]`, `exclude = ["fuzz"]`). Without the exclude, `fuzz/` (today its own implicit workspace with its own lockfile) would fail with "believes it's in a workspace". The root's `[patch]` and `[lints]` then apply to the query crate too, which is intended. The agent's code is unchanged by the move.
- `capture-agent/query-service/` is a new binary crate, `netmon-query`. It does **not** depend on the `capture_agent` library, so it doesn't link libpcap or carry capture, TLS or decryption code.
- The query crate has its own `serde` read types for the allowlisted events only. A contract test, in the agent package's tests with the query crate as a dev-dependency, encodes each allowlisted event with the agent's real `wire::encode_event` and decodes it with the query crate's types. Drift fails CI.
- CI's Rust job runs `cargo test --workspace`, `clippy --workspace` and `fmt` for both crates.

## Stage 1: the read-only feed credential (agent and wire)

**Flag:** `AGENT_FEED_CREDENTIAL=1`. Off: the agent publishes nothing new, and behaviour is byte-for-byte today's.

**Publication** (baseline, "Capture agent"):
- Directory: `QUERY_ROOT/feed/`. `QUERY_ROOT` defaults to `/var/lib/network-monitor` on Linux and `/Library/Application Support/NetworkMonitor` on macOS, and can be overridden with `NETMON_QUERY_ROOT` for tests *(Claude's call)*.
- File `agent-feed-token`, 0640, exactly one hard link, a fresh 32-byte token per launch, removed on clean exit, as with the control token.
- Validation before writing: the directory and file are owned by the current UID, their group is exactly the `netmon-query` group (looked up by name; tests inject the expected GID), modes are exactly 0750 and 0640, and there are no symlinks (descriptor-relative, no-follow checks, reusing `control_auth.rs`'s pattern).
- If the flag is on but validation fails or the directory is missing, the agent logs one line naming the path and the reason (never the token), publishes nothing, and runs normally. Capture never stops because of the feed.

**Authentication:**
- The same first line as today: `{"type":"authenticate","token":"<hex>"}`. The agent tries the control token, then the feed token, both in constant time. *(Replaced by KAN-448: the feed connection now uses a challenge-response handshake and never sends its token; `docs/wire-protocol.md`, "Feed credential".)*
- The ack for a feed connection is `{"type":"authenticated","role":"feed","agentStartMs":<u64>}` *(Claude's call)*. `agentStartMs` is the agent's wall-clock start time, fixed for the process's life. Nothing on the wire carries it today, and every stored row needs it to tell a restart from a reconnect: the query process starts new series exactly when `agentStartMs` changes, never because of a reconnect alone. The control ack is unchanged.
- **At most one feed connection at a time** *(Claude's call)*. A second is refused after authentication with a closed connection. It counts against the existing 64-connection admission limit too.

**What a feed connection receives:**
- Only these events (baseline allowlist, minus KAN-327's): `tick_begin`, `tick_end`, `agent_status`, `capture_stats`, `delivery_status`, `interface_changed`, `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `finding`, `capture_config`.
- The filter is an allowlist checked per line. A new event type is excluded until it's added.
- It is never sent: `connections_snapshot`, `layer_update`, `system_stats`, `capture_file_status`, `packet`, `decrypted_payload`, `stream_data`, `traceroute_hop`, scan, measurement or security events. A test sends every `AgentEvent` variant and asserts exactly the allowlist reaches the feed.
- Ticks keep their framing: a feed client gets `tick_begin`, the allowlisted state lines of that tick, then `tick_end`. Slow-client behaviour is KAN-314's: whole ticks are skipped and counted in `delivery_status`, and nothing waits for the feed.
- `finding`, `capture_config` and `interface_changed` are **stream** events, not tick lines. A slow feed client loses them through the per-client stream queue, which drops oldest first and counts each drop in `delivery_status`; it doesn't lose them by skipping ticks. Stage 2 handles each kind of loss (see "Stream events and loss").
- How to tag lines with their type without re-parsing every line is the builder's call, for example storing the type alongside each encoded line in `TickState`.

**Control lines:** the first byte received after authentication closes the connection. Nothing is parsed or acted on.

**Relay and TypeScript:** the relay keeps using the control token, and its ack is unchanged, so `isAgentAuthenticatedMessage` (`lib/agent-mapping.ts`) stays as it is. The TypeScript wire types and `docs/wire-protocol.md` document the feed role, its ack, the allowlist and the close-on-input rule.

**Tests (stage 1):** allowlist exactness; the feed token can't issue any control (each control message type closes the connection, and the agent's state is unchanged); a second feed connection is refused; the flag off publishes no file; validation refuses a wrong group, a wrong mode, a symlink and a second hard link; the feed token never appears in logs; a slow feed client is skipped and other clients are unaffected; agent CPU with and without a feed client, within 5% (KAN-258's method).

## Stage 2: the query process and summary ingest

**Process:** `netmon-query`, Rust, Tokio. In stages 2 and 3 tests run it as the ordinary user, against a temporary `NETMON_QUERY_ROOT`. Production runs it only under the account, from stage 4.

**Config** *(Claude's call)*: `QUERY_ROOT/query/config.json` (JSON, so no new dependency), holding `tier` (`home` by default, or `office` or `datacenter`) and `capBytes` (2 GiB by default). Unknown keys are refused with a clear message. A missing file means the defaults.

**Feed client:**
- Reads `feed/agent-feed-token`, connects to `127.0.0.1:9990` and authenticates. The token stays in a `Zeroizing` buffer.
- Reconnects with capped backoff (1 s doubling to 30 s). Each disconnect is a coverage gap, recorded with its start and end.
- Bounded reads *(Claude's call)*: at most **4 MiB per line**. The relay's 16 MiB cap would take too much of the home tier's 256 MiB, and the allowlisted events are bounded by the agent's top-N. A longer line is a protocol error: drop the connection and record a gap. Stage 2 measures the largest allowlisted line at each tier's synthetic load and records it. If any tier comes within 2× of the limit, stage 2 stops and comes back to James instead of raising it silently.
- Uses the browser's tick rules: apply a tick only when complete; ignore a tick whose `interfaceEpoch` is older than the last `interface_changed`; reset the epoch on reconnect.

**Storage:**
- `QUERY_ROOT/query/summaries.db`, WAL mode. The directory is 0700 and files are 0600, with `umask 077` set at startup.
- A `meta` table with `schemaVersion`. On a newer version than the binary knows, refuse to open, serve `unavailable` with the reason, and leave the file untouched. Forward migrations run in a transaction after a backup copy (`summaries.db.bak-v<N>`). History is never deleted to recover (baseline, "Rollout and rollback").
- KAN-327 will use a separate file for packet indexes. This file holds summaries only.

**What is stored:** exactly the baseline's "What is indexed" table and its rules. The builder implements those as written:
- per-minute rollup deltas with the series identity (`key`, `firstSeenMs`, agent start, interface epoch), `partial`, `spans_gap` and `inconsistent`, and never a negative delta;
- per-minute protocol-hierarchy snapshots;
- service-time snapshots, with only `answered`, `unanswered` and `untracked` treated as cumulative;
- one row per finding, with `lossy` minutes from `delivery_status`;
- per-minute capture-health snapshots;
- `capture_config` changes as configuration epochs.

Every row carries agent start time, interface epoch, source event type, `schemaVersion` and complete/partial. KAN-215's provenance columns are included where the event carries them.

**Minute assignment** *(Claude's call)*: by `floor(agentTimeMs / 60_000)` of the tick's `tick_begin`. A minute is closed when a tick for a later minute arrives, or 90 s after its last tick. A closed minute is written in the next batch.

**Stream events and loss** *(Claude's call)*:
- **A finding** goes in the minute of its own `timestamp` (capture time), not the surrounding tick's. A minute in which `delivery_status`'s stream-drop count rose is marked `lossy` for findings. The number lost is known; which findings were lost is not.
- **A lost `interface_changed`** can't hide a switch: every `tick_begin` carries `interfaceEpoch`, so a higher epoch on a tick starts a new epoch even with no `interface_changed` seen.
- **A lost `capture_config`** is recovered: the agent writes `capture_config` again after any queue drop and on every connect (`docs/wire-protocol.md`, "On connect"). Between the drop and the re-send, the configuration epoch is `unknown`, and coverage says so for those minutes. It is never assumed unchanged.

**Ingest bounds** (baseline): write batches of at most 1 s; no read transaction held over 2 s; when ingest falls behind, the skipped ticks become gaps instead of an unbounded buffer. The in-memory pending state is bounded by the agent's own top-N and the minute window.

**Retention:** an hourly task deletes rows older than 72 h. When the database plus WAL would exceed `capBytes`, the oldest minutes are deleted first until there is room, and the deletion is recorded as a coverage note ("history before T removed: cap"). Run `wal_checkpoint(TRUNCATE)` after a prune.

**Tests (stage 2):** each fixture from the baseline's "Test data" table that concerns summaries: exact deltas from the replay captures, an evicted and re-inserted key, a filter change mid-range, an agent restart and an interface switch mid-series, a forced slow client, and an older build opening a newer database. Also: the 72 h prune, the cap prune, reconnect gaps, and an oversized or malformed line.

**Stage 2 as built (2026-12-23):** the largest feed line measured against the real agent was 57 KB at home load (1,000 hosts), 288 KB at office load (20,000 hosts, `ROLLUP_TOP_N=1000`) and 290 KB at datacenter load (60,000 hosts); all `conversation_rollup`, all under 1/14 of the 4 MiB limit. A minute at top-1,000 writes in about 4 ms and adds about 330 KB (1.4 GiB over 72 h, under the 2 GiB cap). The stage 2 plan's decisions 1–3 (what history stores field by field, the first row of a series holding the full total, and findings placed by capture minute unless more than 5 min from the tick) were approved with the stage 2 plan (`docs/superpowers/plans/2026-12-23-query-service-stage2-summary-ingest.md`).

## Stage 3: serving queries

**Socket:** `QUERY_ROOT/run/query.sock`, created with `umask 0117` so it's 0660, in `run/` (group `netmon-clients`, 0750). Each accepted connection's peer UID (`UnixStream::peer_cred`) must equal the configured relay UID, `relayUid` in `config.json`, written by the installer. Anything else is closed without a response and counted.

**Protocol** *(Claude's call)*: NDJSON, one request and one response per line, at most 64 KiB per request line. Each request carries `requestId`, `caller` (the KAN-105 caller kind: `relay-token`, `session`, `proxy` or `disabled`) and `query`. The process logs `requestId`, caller and query kind, never values.

**The query set** is closed, typed and parameterized. No SQL, field names, table names or expressions come from the caller. Part 1 has four kinds:

| Kind | Parameters | Returns |
|---|---|---|
| `series` | `source` (rollup endpoint or conversation, protocol, service time, capture health), `key` or `top`, `range` `{fromMs, toMs}`, `bucketMs` (60 000 × 1, 5, 15, 60) | one row per bucket per series |
| `top` | `source` (endpoint or conversation), `metric` (bytes or packets), `range`, `limit` ≤ 100 | ranked keys with totals |
| `findings` | `range`, optional `code`, `severity`, keyset `cursor` | finding rows, newest first, stable order `(timestamp, id)` |
| `coverage` | `range` | the coverage block alone |

Every value is validated against an allowlist before a statement is built, and every value is bound as a parameter. Unknown kinds or parameters are explicit `invalid` errors.

**Every answer** carries:
- `coverage`: the range covered, minutes with no data, minutes affected by drops or skipped ticks, gaps from disconnects, configuration epochs spanned, and cap removals;
- `status`: `complete`, `partial` (with the limit hit), `busy` or `unavailable` (with the reason).

**Limits** (baseline): 10,000 rows per page; a 5-second deadline; 64 MiB working memory per query, counted by the process itself; at most 4 running and 32 queued, then `busy`. A client disconnect stops its query. Hitting any limit returns `partial` with that limit, never a silent subset. The process-wide memory ceiling per tier is enforced by the OS from stage 4.

**Relay:**
- `POST /api/query`, behind `QUERY_SERVICE=1`. Off, the route returns 404, as other flagged routes do.
- **Sign-in is required** (James, 2026-12-23). If `RELAY_CALLER_AUTH` isn't `1`, the route returns `503 {"status":"unavailable","reason":"sign-in required"}` even with `QUERY_SERVICE=1`, because 72 hours of history mustn't be readable by any local process. Signed-in callers of every kind (`session`, `relay-token`, `proxy`) may query, since there are no roles yet. The query process refuses a request whose `caller` is `disabled`, as a second layer.
- It runs `checkRelayCaller` (which returns the caller kind that `rejectUnlessRelayCaller` doesn't expose) before reading the body, and rejects with the same 401/503 bodies. It caps the body at 64 KiB, validates the query shape in TypeScript (the same closed set), and forwards it with the caller kind.
- If the socket is missing or refuses: `503 {"status":"unavailable","reason":"query service not installed"}`, or `"not running"` when the socket exists but doesn't answer.
- Response bodies are passed through as they are, with `Cache-Control: no-store`.
- A relay-side timeout of 6 s, one second past the process deadline.

**Tests (stage 3):** a wrong-UID peer is refused (tested with an injected expected UID); every limit and its limit+1 returns `partial` or `busy` with its reason; injection attempts in every string parameter return `invalid`; coverage is exact over constructed gaps; the relay rejects unauthenticated callers, oversized bodies and unknown kinds; with `RELAY_CALLER_AUTH` off the route answers "sign-in required" and never touches the socket; the query process refuses `caller: "disabled"`; tier query-time and memory targets with the synthetic rollup generators (home 1k hosts, office 20k pairs, datacenter at the agent's top-N limit), recorded for the CI runner. A fuzz target covers the request decoder and the feed event decoder.

**Stage 3 as built (2026-12-23):** on 72 hours of synthetic history (release build, Apple M3), the query p95 was 108 ms at home load (target 500), 532 ms at office load (1,000) and 544 ms at datacenter load (2,000). The slowest kinds are `top 100` and `series top 10` over 72 hours. Peak RSS of `netmon-query` while querying was 23–26 MiB on every tier; the targets are 256, 512 and 1,024 MiB. The OS page cache isn't counted. The databases were 285 MiB, 978 MiB and 1.4 GiB. A client that half-closes its socket counts as gone and its query is cancelled (`docs/query-protocol.md`). The relay route answers `401` to an unauthenticated caller before the flag check, as every API route must. The stage 3 plan's decisions 1–7 were approved with the plan (`docs/superpowers/plans/2026-12-23-query-service-stage3-serving-queries.md`).

## Stage 4: the Linux installer and the account boundary

**Installer** *(Claude's call: a shell script, not a package)*: `capture-agent/query-service/packaging/linux/install.sh`, run with `sudo`, idempotent, with `--uninstall`. It:
- creates the system account `netmon-query` (no login shell, no home) and the groups `netmon-query` (the account) and `netmon-clients` (the operator's user, named with `--operator <user>`);
- creates `QUERY_ROOT` with `query/` (account, 0700), `run/` (account:`netmon-clients`, 0750), `feed/` (operator:`netmon-query`, 0750), and `inbox/` (created now for KAN-327, sticky, group-writable by `netmon-clients`);
- installs the binary and a systemd unit with `User=netmon-query`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=` only for `query/` and `run/`, `RestrictAddressFamilies=AF_UNIX AF_INET` (loopback feed only), `IPAddressAllow=127.0.0.1`, `IPAddressDeny=any`, `CapabilityBoundingSet=` empty, and `MemoryMax=` from the tier (256 MiB, 512 MiB or 1 GiB);
- writes `relayUid` into `config.json`;
- warns when the disk isn't encrypted (LUKS not detected), without failing.

`--uninstall` removes the unit, the account, the groups, `query/`, `inbox/`, `run/` and `feed/`. It never touches the operator's own recordings or `~/.network-monitor/`.

**CI:** the Linux job runs the installer with `sudo`, as an operator would, then runs every rejection test without root:
- the account can't read the control token, `~` or a TLS key file (a fixture key file, 0600, owned by the runner user);
- a control line on the feed credential closes the connection;
- a wrong-UID socket peer is refused (a third test user);
- the account can't open a capture device;
- the uninstaller leaves nothing behind.

**Stage 4 as built (2026-12-24):** `capture-agent/query-service/packaging/linux/install.sh` creates the layout above, with the operator chosen by `--operator` (an existing non-root user). It writes `config.json` from its own options on every install, as the `netmon-query` account, through a temporary file that it renames into place. It refuses a root that isn't on a root-owned path closed to others, a symlinked root, and a dangling symlinked ancestor, and it acts on the root with every symlink resolved. The unit's sandbox is in the README. On GitHub's ubuntu-latest runner (CI run 51520326777), all fifteen boundary probes passed against the installed service: `config-symlink-not-followed`, `rerun-converges`, `layout`, `no-control-token`, `no-home`, `no-tls-key`, `no-read-by-permissions` (control token and TLS key, without the sandbox), `no-capture-device`, `feed-control-line-closes`, `service-holds-feed`, `relay-uid-answered` and `wrong-uid-refused`. Uninstalling passed `nothing-left` and `operator-files-kept`. A run with the installer replaced by `/bin/true` failed every probe. shellcheck wasn't run. The stage 4 plan's decisions 1–7 were approved with the plan (`docs/superpowers/plans/2026-12-23-query-service-stage4-linux-installer.md`).

## Stage 5: macOS

- The account `_netmon-query` (hidden, UID below 500, created with `dscl`), the same groups, and the folders under `/Library/Application Support/NetworkMonitor/`.
- A launchd daemon at `/Library/LaunchDaemons/` running as the account, with a memory resource limit plus the process's self-accounting.
- **Sandbox** *(Claude's call)*: a `sandbox-exec` profile that denies by default and allows only reads of the binary, read/write of `query/` and `run/`, read of `feed/agent-feed-token`, and a loopback connection to port 9990. `sandbox-exec` is deprecated but still enforced. A signed App Sandbox helper would need signing and entitlements this repo doesn't have. If `sandbox-exec` can't be made to enforce these denials on James's macOS version, stage 5 stops and comes back to James. There is no unsandboxed fallback.
- A FileVault-off warning.
- **Acceptance on James's Mac:** James runs the installer from a written checklist that starts with the uninstall command. The same rejection tests run, and their results go in `.ai/TEST_STATUS.md` along with the tier targets measured on that Mac.

**Stage 5 as built (2026-12-25):** `capture-agent/query-service/packaging/macos/install.sh` creates the hidden account `_netmon-query`, the groups `netmon-query` and `netmon-clients` (IDs 400–499), the Linux layout under `/Library/Application Support/NetworkMonitor`, and a launchd daemon that runs `netmon-query` through `sandbox-exec`.
- **The sandbox profile:** it builds on Apple's `system.sb`, with deny by default. It also allows the file metadata (only) of the root and its parents, which SQLite checks. The installer renders that list per root.
- **Memory:** launchd's memory limit is declared but not enforced by macOS, so `netmon-query` enforces the tier budget itself: it checks every 5 s and exits 3 when over.
- **The log:** `/Library/Logs/NetworkMonitor/netmon-query.log` is `root:netmon-query` 0660, because launchd opens it read-write as the account.
- **Writing `config.json`:** root writes it to a temporary file and renames it into `query/`, because macOS has no `setsid` to detach an account process from root's terminal.
- **Path checks:** the installer refuses unless the binary, log and LaunchDaemons folders are root's all the way up.
- **CI:** on GitHub's macos-latest runner (CI run 51739491418), all twenty-one boundary probes passed, including the watchdog under the installed profile, against the installed service, and uninstalling passed `nothing-left` and `operator-files-kept`. A run with the installer replaced by `/usr/bin/true` failed every probe.
- **Not yet done:** James's acceptance on his Mac.

The stage 5 plan's decisions 1–7 were approved with the plan (`docs/superpowers/plans/2026-12-24-query-service-stage5-macos-installer.md`); its rulings are in the PR.

## Rollout and rollback

- Each stage is its own PR, merged by James, with its own plan.
- Flags off is today's product. Rollback is: turn the flags off, then optionally run the uninstaller.
- `docs/feature-flags.md` gets both flags in stage 1 (`AGENT_FEED_CREDENTIAL`) and stage 3 (`QUERY_SERVICE`). `THREAT_MODEL.md` gets the baseline's boundary table as implemented, in stage 4. `CLAUDE.md` and `AGENTS.md` get the new component in the Project Map in stage 2.

## Approaches considered

- **A: a vertical slice from the agent outward** (chosen by James). Small, testable PRs, with the wire change first. The account boundary is first exercised in stage 4.
- **B: boundary first.** Every stage runs under the real account, but the first PR installs a program that does nothing, and the installer gets reworked as pieces arrive.
- **Code layout:** a second binary in the agent package was rejected because it would link libpcap and the decryption code into the query process. Extracting a shared wire crate was rejected as too large for this issue. Separate read types plus a contract test give the same safety.

## Left to the builder

- Table layout, indexes and the minute-compaction strategy.
- How tick lines carry their event type for the feed filter.
- The internal structure of the query crate.
- Exact `sandbox-exec` rules, within the denials above.
- Installer details not fixed above.
