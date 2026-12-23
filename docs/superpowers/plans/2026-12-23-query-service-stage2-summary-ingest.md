# Query service stage 2: the query process and summary ingest — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new Rust process, `netmon-query`, reads the agent's read-only feed (stage 1) and keeps per-minute summary history in SQLite, with series identity, provenance, coverage gaps and retention, exactly as the baseline's "What is indexed" defines.

**Architecture:** `capture-agent/` becomes a Cargo workspace. The new crate `capture-agent/query-service/` (`netmon-query`, library plus binary) has no dependency on `capture_agent`. An async feed task authenticates, reads bounded lines and assembles complete ticks. It hands each tick, without waiting, to one ingest thread that owns the SQLite connection. That thread aggregates ticks into minutes and writes each closed minute in one transaction. A tick that finds the ingest queue full is dropped and recorded as a gap. Retention runs on the same thread.

**Tech Stack:** Rust 2021, Tokio, serde/serde_json, `rusqlite` 0.44 with `bundled` (approved in the baseline), `zeroize`, `libc` (one `umask` call).

**Spec:** `docs/superpowers/specs/2026-12-23-query-service-part1-design.md` ("Code layout", "Stage 2"), which in turn follows `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md` ("What is indexed", "Limits by tier", "Rollout and rollback", "Test data").

## Global Constraints

- Nothing listens on TCP. Stage 2 serves nothing. The feed client dials only `127.0.0.1:9990`.
- Dependencies: `rusqlite` with `features = ["bundled"]`, bundling SQLite ≥ 3.51.3. Everything else must already be in `capture-agent/Cargo.lock` (`tokio`, `serde`, `serde_json`, `libc`, `zeroize`, `hex`, `ring`). Anything else is asked for first.
- The query crate does not depend on `capture_agent`: no libpcap, capture, TLS or decryption code.
- `#![deny(unsafe_code)]` in the query crate. The only exception is the `umask` call, which gets `#[allow(unsafe_code)]` and a comment.
- The feed token stays in `Zeroizing` buffers and is never logged, printed or put in an error.
- Time: minute assignment and coverage use `tick_begin.agentTimeMs`. Deadlines use monotonic `Instant`.
- Files: `QUERY_ROOT/query/` is 0700, owned by the process's euid. `summaries.db` and its WAL and SHM files are 0600 (`umask 077` at startup).
- Line limit: `MAX_LINE_BYTES = 4 * 1024 * 1024`. A longer line is a protocol error: the connection is dropped and a gap recorded.
- Backoff: 1 s, doubling, capped at 30 s, and reset after a successful authentication.
- Minute: `floor(agentTimeMs / 60_000) * 60_000`. A minute closes when a tick for a later minute arrives, or 90 s (monotonic) after its last tick.
- Retention: 72 h (`259_200_000` ms), plus the cap (`capBytes`, default `2_147_483_648`). Oldest minutes go first, a coverage note records the deletion, and `wal_checkpoint(TRUNCATE)` runs after a prune.
- Schema: `meta.schemaVersion`. A newer version than the binary knows is refused, and the file is left untouched. Forward migrations run in a transaction after a backup copy, `summaries.db.bak-v<N>`. History is never deleted to recover.
- Never a negative delta.
- `CLAUDE.md` and `AGENTS.md` change together: the Project Map entry and the §4 Rust command. The Standing Rules block doesn't change.

## Decisions this plan makes (for James to check)

1. **What gets stored, field by field.** This is the stage 1 carry-forward. The feed carries more text than history needs, and stored history is harder to take back than a later migration is to add. Stage 2 stores:

| Event | Stored | Not stored |
|---|---|---|
| `endpoint_rollup` | `host` (the series key), `firstSeenMs`, the four `*Total` counters, `flowCount`, `historyComplete`, `fieldProvenance`; `bounds` per minute | `observedName` (a name from DNS or SNI), `processName`, `pid`, `ja3Label`, `rxSpeed`/`txSpeed` (derived) |
| `conversation_rollup` | `localAddr` + `remoteAddr` (key), `firstSeenMs`, the four counters, `flowCount`, `historyComplete`, `fieldProvenance`; `bounds` | `processName`, `pid`, `ja3Label`, speeds, `durationMs` |
| `protocol_hierarchy_update` | each node as path (`eth/ipv4/tcp`), `bytes`, `packets` | — |
| `service_time_update` | everything (protocol labels and numbers) | — |
| `finding` | `id`, capture timestamp, `severity`, `code`, `frameId`, `flowId`, `fieldProvenance` | `summary` (already fixed text per code on the feed) |
| `capture_stats` | every counter | — |
| `delivery_status` | `stateTicksSkipped`, `streamEventsDropped`, `sinceMs` | — |
| `agent_status` | `interface`, `capturing`, `mode`, `directionAttributionUnavailable` | `replaySource` (an operator file path) |
| `interface_changed` | `name`, `interfaceEpoch` | `ipAddress` |
| `capture_config` | `filter` text, `snaplen` | — |

   Cost if wrong: history gadgets show addresses, not names, until a later migration adds names. The capture filter is kept because coverage has to explain *which* filter excluded traffic. It is operator-written configuration, not captured traffic.
2. **The first row of a series** stores the full total as its delta, flagged `series_start`. It doesn't compare `firstSeenMs` to the minute: `firstSeenMs` is capture time, which in replay is the recording's clock, not `agentTimeMs`. `spans_gap` is only for the same series coming back after missing minutes. The per-series sum of deltas always equals the last total.
3. **A finding's minute** comes from its own timestamp, as the spec says, unless that timestamp is more than 5 minutes from the latest `tick_begin.agentTimeMs`. That happens in replay (old capture time) or after a clock jump. Then the finding goes in the latest tick's minute, with `time_source = 'tick'` and its capture time kept. Without this, a replayed recording's findings would land days in the past and be pruned at once.
4. **Previous totals live in SQLite too.** Each rollup row stores the cumulative totals next to its delta. The in-memory series cache is capped at 50,000 entries per kind. On a cache miss, the ingest thread looks up the series' last row by index. Memory stays bounded under key churn, and deltas stay exact.
5. **"Batches of at most 1 s"**, from the baseline: one transaction per closed minute, and findings and gaps flushed at least once a second. Task 8 measures the closed-minute transaction at the datacenter load and records it. Over 1 s means stop and report.
6. **Spec correction.** The root `[lints]` table doesn't apply to workspace members (only `[workspace.lints]` with `lints.workspace = true` would). The query crate needs none of the root's lints (its only lint is the `cfg(fuzzing)` check), so it declares its own `[lints.rust] unsafe_code = "deny"`.
7. **No flag in stage 2.** Nothing runs `netmon-query` unless someone starts it. `QUERY_SERVICE` arrives with the relay route in stage 3.

## Review Focus

1. **A tick whose lines arrive with stream lines in between.** Up to 64 stream lines can sit between a tick's state lines (KAN-314). Stream events take effect at once; the tick still applies whole. (Task 4: `stream_lines_inside_a_tick_apply_and_tick_still_completes`.)
2. **A reconnect to a different agent run.** A new `agentStartMs` in the ack means every series, the epoch and the configuration epoch start fresh. Nothing is subtracted across the boundary. (Task 6: `agent_restart_starts_new_series_without_negative_delta`.)
3. **A `delivery_status` from a new connection with smaller counters.** The counters are per connection, so the drop baseline resets on reconnect instead of producing a negative "dropped" delta. (Task 6: `delivery_counters_reset_per_connection`.)
4. **An older build opening a newer database, in WAL mode.** The check must not create `-wal` or `-shm` files or change a byte. (Task 5: `newer_schema_is_refused_and_untouched`, with a WAL-mode fixture.)
5. **The cap prune when the WAL itself is most of the size.** The size counts the database plus the WAL. After pruning, the checkpoint must truncate the WAL so the next measurement is right. (Task 7: `cap_prune_counts_wal_and_truncates_it`.)

---

## File map

```
capture-agent/Cargo.toml                      + [workspace]; dev-dependency netmon-query
capture-agent/Cargo.lock                      + rusqlite, libsqlite3-sys (and their deps)
capture-agent/query-service/Cargo.toml        new crate netmon-query
capture-agent/query-service/src/lib.rs        module list, #![deny(unsafe_code)]
capture-agent/query-service/src/main.rs       binary: config, root, store, feed task, ingest thread
capture-agent/query-service/src/config.rs     config.json (tier, capBytes)
capture-agent/query-service/src/root.rs       QUERY_ROOT paths, query/ mode check, umask
capture-agent/query-service/src/wire.rs       read types for the 12 feed events
capture-agent/query-service/src/feed.rs       authenticate, bounded line reader, reconnect loop
capture-agent/query-service/src/ticks.rs      tick assembler (tick rules, epochs, stream events)
capture-agent/query-service/src/aggregate.rs  minutes, series, deltas, snapshots, findings, epochs
capture-agent/query-service/src/store.rs      schema v1, open/refuse/migrate, write, lookup, prune
capture-agent/query-service/src/ingest.rs     ingest thread, bounded queue, 90 s close, retention timer
capture-agent/query-service/tests/*.rs        per-task tests (named below)
capture-agent/tests/query_contract.rs         agent encoder → feed filter → query read types
capture-agent/tests/query_ingest_replay.rs    real agent + feed + ingest: exact deltas, line sizes
.github/workflows/ci.yml, CONTRIBUTING.md, CLAUDE.md, AGENTS.md, docs/architecture.md, .ai/TEST_STATUS.md
```

---

### Task 1: Workspace, crate skeleton, config and query root

**Files:**
- Modify: `capture-agent/Cargo.toml`, `capture-agent/Cargo.lock`, `.github/workflows/ci.yml` (Rust job), `CONTRIBUTING.md`, `CLAUDE.md` and `AGENTS.md` (§1 Project Map, §4 Rust line), `docs/architecture.md` (component list)
- Create: `capture-agent/query-service/{Cargo.toml,src/lib.rs,src/main.rs,src/config.rs,src/root.rs}`
- Test: `capture-agent/query-service/tests/config_root.rs`

**Interfaces:**
- Produces:
  - `config::Tier { Home, Office, Datacenter }` (serde lowercase); `config::Config { tier: Tier, cap_bytes: u64 }`.
  - `Config::load(path: &Path) -> Result<Config, ConfigError>`: a missing file gives the defaults (`Home`, `2_147_483_648`). Unknown keys are refused (`deny_unknown_fields`). JSON names are `tier` and `capBytes`. `capBytes` below `16_777_216` is refused. `ConfigError: Display` names the file and the problem.
  - `root::QueryRoot::new(root: PathBuf) -> io::Result<QueryRoot>`: the path must be absolute.
  - Path helpers: `.query_dir()`, `.db_path()` (`query/summaries.db`), `.config_path()` (`query/config.json`), `.token_path()` (`feed/agent-feed-token`).
  - `QueryRoot::prepare(&self) -> io::Result<()>`: creates `query/` with mode 0700 if missing. Otherwise it requires a real directory (no symlink), owner == euid, and mode & 0o7777 == 0o700, else `PermissionDenied` with the path in the message.
  - `root::set_umask_077()`.
  - Root default: `NETMON_QUERY_ROOT`, or else `/Library/Application Support/NetworkMonitor` on macOS and `/var/lib/network-monitor` elsewhere. These are the same as `capture_agent::control_auth::DEFAULT_QUERY_ROOT`; this crate copies the two constants rather than depending on the agent.

- [ ] **Step 1: Make the workspace.** In `capture-agent/Cargo.toml`, add `[workspace] members = [".", "query-service"]` and `exclude = ["fuzz"]`. Create `query-service/Cargo.toml`:
  - `name = "netmon-query"`, edition 2021, `[lib] name = "netmon_query"`, `[[bin]] name = "netmon-query"`.
  - Dependencies: `tokio` (`rt-multi-thread`, `net`, `io-util`, `sync`, `macros`, `time`), `serde` (derive), `serde_json`, `zeroize`, `libc`, `rusqlite = { version = "0.44", features = ["bundled"] }`.
  - Dev-dependencies: `tokio` with `test-util`.
  - `[lints.rust] unsafe_code = "deny"`.
  - Add `netmon-query = { path = "query-service" }` to the agent's `[dev-dependencies]`.

  `src/lib.rs` declares the modules, empty for now; `src/main.rs` is `fn main() {}`.

- [ ] **Step 2: Write the failing tests** in `query-service/tests/config_root.rs`:
  - `missing_config_gives_defaults`: `Config::load(<tmp>/none.json)` == `Config { tier: Home, cap_bytes: 2_147_483_648 }`.
  - `config_reads_tier_and_cap`: `{"tier":"office","capBytes":1073741824}` → `Office`, `1_073_741_824`.
  - `unknown_config_key_is_refused`: `{"tier":"home","relayUid":501}` → Err whose message contains `relayUid` and the file path.
  - `tiny_cap_is_refused`: `{"capBytes":1024}` → Err containing `capBytes`.
  - `bundled_sqlite_is_new_enough`: `rusqlite::version_number() >= 3_051_003`.
  - `prepare_creates_query_dir_0700`: a fresh root → `query/` exists with mode 0o700.
  - `prepare_refuses_open_query_dir`: `query/` at 0o755 → Err of kind `PermissionDenied`.
  - `prepare_refuses_symlinked_query_dir`: `query/` → a symlink to a 0700 directory → Err.
  - `relative_root_is_refused`: `QueryRoot::new("rel".into())` is Err.

  Temporary directories come from a small helper in the test file (`std::env::temp_dir()` plus pid and counter, removed on Drop). There is no `tempfile` crate.

- [ ] **Step 3: Run them.** `cd capture-agent && cargo test -p netmon-query --test config_root`. Expected: compile errors, because `Config` and `QueryRoot` don't exist yet.

- [ ] **Step 4: Implement** `config.rs` and `root.rs` as specified. `prepare` uses `symlink_metadata` and `std::os::unix::fs::{MetadataExt, DirBuilderExt}`. `set_umask_077` is the single `unsafe { libc::umask(0o077) }`, with a comment saying why it is sound.

- [ ] **Step 5: Run.** `cargo test -p netmon-query --test config_root`: 9 passed. Then check the version floor: `cargo tree -p netmon-query -i libsqlite3-sys`. If `bundled_sqlite_is_new_enough` fails, **stop and report**; don't pick another crate.

- [ ] **Step 6: CI and docs.** In `.github/workflows/ci.yml`'s Rust job:
  - Build becomes `cargo build --release --locked --workspace`.
  - Test becomes `cargo test --locked --workspace`.
  - Clippy becomes `cargo clippy --workspace --all-targets --locked -- -D warnings`.
  - The format step becomes `cargo fmt --all --check` (fuzz unchanged).
  - The ignored-test steps keep `--test <name>` (they belong to the root package).

  Make the same changes in `CONTRIBUTING.md`'s command list and in the Rust line of §4 in `CLAUDE.md` and `AGENTS.md`. Add a Project Map bullet in both: `capture-agent/query-service/`, the `netmon-query` process: reads the agent's read-only feed and keeps per-minute summary history in SQLite (KAN-447; no account, installer or query API yet).

  Add the same component line to `docs/architecture.md`.

- [ ] **Step 7: Verify the workspace.**
  - `cargo build --locked --workspace` succeeds.
  - `(cd fuzz && cargo build)` still works. Expected: no "believes it's in a workspace" error.
  - `node .github/scripts/check-agent-docs-sync.mjs` passes.

- [ ] **Step 8: Commit.** `KAN-447: workspace and netmon-query crate with config and query root`.

---

### Task 2: Feed read types and the contract test

**Files:**
- Create: `capture-agent/query-service/src/wire.rs`, `capture-agent/tests/query_contract.rs`
- Test: `capture-agent/query-service/tests/wire.rs`, `capture-agent/tests/query_contract.rs`

**Interfaces:**
- Produces:
  - `wire::EVENT_TYPES: [&str; 12]`, the same names as `capture_agent::feed::FEED_EVENT_TYPES`.
  - `wire::FeedEvent`: a serde enum with tag `type`, snake_case names and camelCase fields. Variants hold only the stored fields from Decision 1:
    - `TickBegin { tick: u64, interface_epoch: u64, agent_time_ms: u64 }`
    - `TickEnd { tick: u64 }`
    - `AgentStatus { status: AgentStatus }`
    - `CaptureStats { stats: CaptureStats }`
    - `DeliveryStatus { state_ticks_skipped: u64, stream_events_dropped: u64, since_ms: u64 }`
    - `InterfaceChanged { interface: InterfaceName, interface_epoch: u64 }`
    - `EndpointRollup { endpoints: Vec<Endpoint>, bounds: Bounds }`
    - `ConversationRollup { conversations: Vec<Conversation>, bounds: Bounds }`
    - `ProtocolHierarchyUpdate { hierarchy: ProtocolNode }`
    - `ServiceTimeUpdate { summaries: Vec<ServiceTime> }`
    - `Finding { finding: Finding }`
    - `CaptureConfig { config: CaptureConfig }`
  - Struct fields match the agent's `*Json` types for exactly the stored columns. `field_provenance: Option<serde_json::Value>` appears where the agent has it. Unknown fields are ignored, so an agent that sends more doesn't break ingest.
  - `Finding.timestamp: String`, parsed by `Finding::capture_ms(&self) -> Option<u64>` (decimal epoch ms).
  - `wire::parse_line(line: &str) -> Result<FeedEvent, ParseError>`: Err for an unknown type, bad JSON, or a protocol hierarchy deeper than 32 or with more than 4,096 nodes. The bound is checked after parsing; serde_json's own recursion limit is 128.

- [ ] **Step 1: Write the failing tests.**
  - `query-service/tests/wire.rs`:
    - `event_types_are_the_twelve`
    - `unknown_type_is_an_error`
    - `extra_fields_are_ignored` (an `endpoint_rollup` with `observedName`, `processName` and an unknown key parses, and none of them are kept)
    - `finding_capture_ms_parses_decimal` (`"1734900000123"` → `Some(1734900000123)`, `"x"` → `None`)
    - `deep_hierarchy_is_refused` (depth 33 → Err)
  - `capture-agent/tests/query_contract.rs`:
    - `every_feed_type_is_readable`: `netmon_query::wire::EVENT_TYPES` sorted == `capture_agent::feed::FEED_EVENT_TYPES` sorted.
    - `agent_encoder_output_parses_into_query_types`: one real value per allowlisted `AgentEvent` variant, with non-default numbers and `Some` options. Encode each with `capture_agent::wire::encode_event`, pass it through `capture_agent::feed::feed_line`, then `netmon_query::wire::parse_line`, and assert every stored field equals the value built. That includes `firstSeenMs`, all four totals, `bounds.topN`, `bounds.tracked`, `interfaceEpoch`, `agentTimeMs`, a finding's `code`/`severity` as their wire strings, and `capture_config.filter`.

- [ ] **Step 2: Run them.** `cargo test -p netmon-query --test wire; cargo test --test query_contract`. Expected: compile errors (the `wire` module is empty).

- [ ] **Step 3: Implement `wire.rs`.** `code` and `severity` are `String` (the query crate doesn't mirror the agent's enums; stage 3 validates query filters against stored strings).

- [ ] **Step 4: Run them.** Both pass: `wire` 5, `query_contract` 2.

- [ ] **Step 5: Commit.** `KAN-447: query read types for the feed, with a contract test against the agent encoder`.

---

### Task 3: Feed client: authenticate, bounded lines, reconnect

**Files:**
- Create: `capture-agent/query-service/src/feed.rs`
- Test: `capture-agent/query-service/tests/feed.rs`

**Interfaces:**
- Consumes: `wire::parse_line`, `root::QueryRoot::token_path`.
- Produces:
  - `feed::MAX_LINE_BYTES: usize = 4 * 1024 * 1024`.
  - `feed::read_token(path: &Path) -> io::Result<Zeroizing<String>>`: opened with `O_NOFOLLOW`. Requires 64 lowercase hex characters plus an optional newline, else `InvalidData`. The error message never contains file bytes.
  - `feed::authenticate<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut BufReader<S>, token: &str) -> Result<u64, FeedError>`:
    - Writes `{"type":"authenticate","token":"<hex>"}\n`, building it in a `Zeroizing<String>`.
    - Reads one bounded line and returns `agentStartMs`.
    - Returns Err unless the line is exactly `{"type":"authenticated","role":"feed",...}`. A control ack (no `role`) is refused as `FeedError::NotFeedRole`.
    - Has a 5 s timeout.
  - `feed::read_line<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Result<bool, FeedError>`:
    - `Ok(false)` at a clean EOF on a line boundary.
    - `FeedError::LineTooLong` past `MAX_LINE_BYTES`, without buffering the excess.
    - `FeedError::Truncated` at an EOF mid-line.
  - `feed::Backoff` with `new()`, `next_delay(&mut self) -> Duration` (1, 2, 4, 8, 16, 30, 30 … s) and `reset()`.
  - `feed::Connection` is the item sent onward: `Connected { agent_start_ms: u64 }`, `Event(FeedEvent, usize)` (the event and its line length, which the tick size bound in Task 4 uses), `Disconnected { reason: GapReason }`.
  - `GapReason` (shared with tasks 6–7): `Disconnected`, `LineTooLong`, `Malformed`, `IngestBehind`, `TickTooLarge`, `IncompleteTick`.
  - `feed::run<C, Fut, S>(connect: C, token: Zeroizing<String>, out: impl FnMut(Connection) -> bool)`:
    - `connect` is `FnMut() -> Fut` and `Fut: Future<Output = io::Result<S>>`.
    - Loops forever: connect, authenticate, read lines and parse them, emit, and on any error emit `Disconnected` and sleep the backoff.
    - A malformed line (parse error) is a protocol error (Disconnected with `Malformed`); the agent only sends allowlisted JSON.
    - `out` returns false to stop (used by tests).
  - `feed::connect_agent() -> impl Future<Output = io::Result<TcpStream>>`: dials `127.0.0.1:9990` only.

- [ ] **Step 1: Write the failing tests** in `query-service/tests/feed.rs`. The fake agent uses `tokio::io::duplex`; reconnect cases use a closure that hands out duplex halves in turn. Where the tests need a backoff of zero, use `start_paused`.
  - `authenticate_sends_token_and_reads_agent_start`: the far side asserts the first line is `{"type":"authenticate","token":"<64 hex>"}`, replies with the feed ack `agentStartMs: 42` → `Ok(42)`.
  - `control_ack_is_refused`: the reply `{"type":"authenticated"}` gives `Err(NotFeedRole)`.
  - `line_at_limit_is_read_and_one_over_is_refused`: a 4 MiB line including its newline gives `Ok(true)`. One byte more gives `Err(LineTooLong)`, and the reader has consumed at most `MAX_LINE_BYTES + 64 KiB`.
  - `eof_mid_line_is_truncated`.
  - `token_file_must_be_hex`: a file holding `secret!` gives `InvalidData`, and the error's Display doesn't contain `secret`.
  - `backoff_doubles_to_thirty_and_resets`.
  - `disconnect_is_reported_and_reconnects`: the first connection sends the ack and one `tick_begin`, then closes. The second sends the ack with `agentStartMs: 43`. `out` sees `Connected{42}`, `Event(TickBegin, _)`, `Disconnected{Disconnected}`, `Connected{43}`.
  - `oversized_line_disconnects_with_reason`: `Disconnected{LineTooLong}`.
  - `malformed_line_disconnects_with_reason`: `{"type":"packet"}` gives `Disconnected{Malformed}`.

- [ ] **Step 2: Run them.** `cargo test -p netmon-query --test feed`. Expected: compile errors.

- [ ] **Step 3: Implement `feed.rs`.** `read_line` uses `fill_buf`/`consume` the way `control_auth::verify_peer` does. It stops at the limit and never calls `read_until` without a bound.

- [ ] **Step 4: Run them.** 9 pass.

- [ ] **Step 5: Commit.** `KAN-447: feed client with bounded lines and reconnect backoff`.

---

### Task 4: Tick assembler

**Files:**
- Create: `capture-agent/query-service/src/ticks.rs`
- Test: `capture-agent/query-service/tests/ticks.rs`

**Interfaces:**
- Consumes: `feed::Connection`, `wire::FeedEvent`, `GapReason`.
- Produces:
  - `ticks::Tick { agent_start_ms: u64, tick: u64, interface_epoch: u64, agent_time_ms: u64, state: Vec<FeedEvent> }`: only state events (agent_status, capture_stats, the rollups, protocol hierarchy, service time).
  - `ticks::Item`:
    - `Tick(Tick)`
    - `Stream { agent_start_ms: u64, at_ms: u64, event: FeedEvent }`: finding, delivery_status, interface_changed, capture_config. `at_ms` is the latest `agentTimeMs` seen.
    - `Connected { agent_start_ms: u64 }`
    - `Gap { reason: GapReason, from_ms: u64, to_ms: Option<u64> }`: `to_ms` is filled in by the aggregator at the next tick.
  - `ticks::Assembler::new()`.
  - `Assembler::push(&mut self, c: Connection) -> Vec<Item>`:
    - A tick is applied only after `tick_begin(n)` … `tick_end(n)`.
    - A `tick_begin` while another tick is open drops the open one and emits `Gap{IncompleteTick}`. So does a `tick_end` with the wrong number.
    - Stream events are emitted as they arrive, even inside an open tick.
    - A tick whose `interface_epoch` is below the highest `interface_changed` epoch seen on this connection is dropped. That isn't a gap: it's a stale tick from the old interface, and the browser rule drops it the same way.
    - `Connected` resets the open tick and the epoch knowledge.
    - `Disconnected` emits `Gap{reason, from_ms: last agentTimeMs}`.
    - A tick's total line bytes are tracked; a tick over `MAX_TICK_BYTES = 8 * 1024 * 1024` is dropped with `Gap{TickTooLarge}`.

- [ ] **Step 1: Write the failing tests** in `query-service/tests/ticks.rs`:
  - `complete_tick_is_emitted_once`
  - `tick_without_end_is_dropped_as_gap`
  - `mismatched_tick_end_is_a_gap`
  - `stream_lines_inside_a_tick_apply_and_tick_still_completes` (Review Focus 1: a finding and a delivery_status between two state lines come out as `Stream` items before the `Tick`, and the `Tick` holds both state lines)
  - `stale_epoch_tick_is_dropped_after_interface_changed` (`interface_changed` epoch 3, then a tick with epoch 2 → nothing; epoch 3 → emitted)
  - `reconnect_resets_epoch_knowledge` (after `Connected`, a tick with epoch 1 is emitted again)
  - `oversized_tick_is_a_gap`
  - `disconnect_gap_starts_at_last_agent_time`

- [ ] **Step 2: Run them.** Expected: compile errors.
- [ ] **Step 3: Implement `ticks.rs`.**
- [ ] **Step 4: Run them.** 8 pass, and `--test feed` still has 9.
- [ ] **Step 5: Commit.** `KAN-447: tick assembler with the browser's tick and epoch rules`.

---

### Task 5: Store: schema v1, refusal, migration, writes, lookup

**Files:**
- Create: `capture-agent/query-service/src/store.rs`
- Test: `capture-agent/query-service/tests/store.rs`

**Interfaces:**
- Produces:
  - `store::SCHEMA_VERSION: u32 = 1`.
  - `store::Store::open(path: &Path) -> Result<Store, OpenError>`:
    - First open read-only (`SQLITE_OPEN_READ_ONLY`, with `immutable=1` through a `file:` URI so no `-shm` is created) and read `meta.schemaVersion` if the file exists.
    - A version > `SCHEMA_VERSION` gives `OpenError::NewerSchema { found, known }`, and nothing has been written.
    - Otherwise, open read-write, set `journal_mode=WAL` and `synchronous=NORMAL`, create v1 or migrate, and check that the file mode is 0600.
  - `store::Migration { to: u32, sql: &'static str }`.
  - `store::migrate(path: &Path, conn: &mut Connection, from: u32, migrations: &[Migration]) -> rusqlite::Result<()>`:
    - First copies the database to `summaries.db.bak-v<from>` with `VACUUM INTO`, so the WAL is included and the copy is consistent.
    - Then applies each step in one transaction and updates `meta`.
    - The v1 build passes an empty list. The test passes a fake list.
  - `OpenError: Display`, for example "summaries.db is schema v2; this build knows v1; not opened". Stage 3 serves it as `unavailable`.
  - Tables in v1 (the builder chooses indexes, with at least the ones named). Every row has `agent_start_ms`, `interface_epoch`, `source` (event type), `schema_version` and `partial`:
    - `rollup(kind TEXT, key TEXT, first_seen_ms, minute_ms, agent_start_ms, interface_epoch, config_epoch NULL, rx_bytes, tx_bytes, rx_packets, tx_packets, rx_bytes_total, tx_bytes_total, rx_packets_total, tx_packets_total, flow_count, partial, series_start, spans_gap_ms NULL, inconsistent, provenance NULL, source, schema_version)`, with index `(kind, key, first_seen_ms, agent_start_ms, interface_epoch, minute_ms)` and index `(minute_ms)`.
    - `rollup_bounds(kind, minute_ms, agent_start_ms, interface_epoch, cap, top_n, tracked, evictions, unkeyed, totals_*, evicted_*, provenance NULL, …)`.
    - `hierarchy(minute_ms, agent_start_ms, interface_epoch, path TEXT, bytes, packets, provenance NULL, …)`.
    - `service_time(minute_ms, agent_start_ms, interface_epoch, protocol, answered, unanswered, untracked, min_us NULL, max_us NULL, sample_count, median_us NULL, p95_us NULL, provenance NULL, …)`.
    - `finding(id, capture_ms, minute_ms, time_source TEXT, severity, code, frame_id NULL, flow_id NULL, agent_start_ms, interface_epoch, provenance NULL, …)`, with `UNIQUE(agent_start_ms, id)`.
    - `minute_health(minute_ms, agent_start_ms, interface_epoch, config_epoch NULL, ticks_seen, ticks_skipped, stream_dropped, lossy, capturing, mode, interface, received, dropped, if_dropped, relay_lagged_events, unparseable_frames, capacity_evictions, idle_evictions, observed_name_evictions, direction_attribution_unavailable, …)`, primary key `(minute_ms, agent_start_ms)`.
    - `config_epoch(id INTEGER PRIMARY KEY, agent_start_ms, from_ms, filter TEXT NULL, snaplen)`.
    - `gap(from_ms, to_ms NULL, reason TEXT, agent_start_ms NULL)`.
    - `note(at_ms, text)`.
    - `meta(key PRIMARY KEY, value)`.
  - `store::Batch`: plain rows, one `Vec` per table. Task 6 fills it.
  - `Store::write(&mut self, b: &Batch) -> rusqlite::Result<()>`: one transaction.
  - `store::SeriesKey { kind: &'static str /* "endpoint" | "conversation" */, key: String, first_seen_ms: u64, agent_start_ms: u64, interface_epoch: u64 }`.
  - `store::Totals { rx_bytes, tx_bytes, rx_packets, tx_packets: u64 }`.
  - `trait SeriesLookup { fn last(&mut self, k: &SeriesKey) -> Option<(u64 /*minute_ms*/, Totals)>; }`, implemented by `Store` through the index.

- [ ] **Step 1: Write the failing tests** in `query-service/tests/store.rs`:
  - `fresh_store_is_v1_wal_and_0600`: `meta.schemaVersion` = `1`, `PRAGMA journal_mode` = `wal`, and the db file mode is 0o600 after `set_umask_077`.
  - `newer_schema_is_refused_and_untouched` (Review Focus 4):
    - Build a WAL-mode database with `meta.schemaVersion = 2` and checkpoint it, so there is no `-wal`.
    - Record the bytes and the directory listing.
    - `Store::open` gives `NewerSchema{found: 2, known: 1}`, whose Display names both versions.
    - The bytes are identical, and the directory listing is identical (no `-wal`, `-shm` or `.bak`).
  - `migration_backs_up_then_applies_in_one_transaction`:
    - A v1 db, then `migrate` with `[Migration{to: 2, sql: "ALTER TABLE note ADD COLUMN x"}]`.
    - `summaries.db.bak-v1` exists and opens at v1, and the main db is at v2.
    - A second run with a failing SQL step leaves the db at its version before the run (the transaction rolled back).
  - `write_and_lookup_last_totals`: write two rollup rows for one series at minutes 0 and 60,000 → `last()` gives `(60_000, totals of the second)`. A different `first_seen_ms` → `None`.
  - `duplicate_finding_id_in_same_run_is_ignored`: written twice → one row (`INSERT OR IGNORE`).

- [ ] **Step 2: Run them.** Expected: compile errors.
- [ ] **Step 3: Implement `store.rs`.**
- [ ] **Step 4: Run them.** 5 pass.
- [ ] **Step 5: Commit.** `KAN-447: summary store schema v1, newer-version refusal and backed-up migrations`.

---

### Task 6: Aggregator: minutes, series and snapshots

**Files:**
- Create: `capture-agent/query-service/src/aggregate.rs`
- Test: `capture-agent/query-service/tests/aggregate.rs`

**Interfaces:**
- Consumes: `ticks::Item`, `store::{Batch, SeriesKey, Totals, SeriesLookup}`.
- Produces:
  - `aggregate::CLOSE_AFTER: Duration = 90 s`, `aggregate::SERIES_CACHE: usize = 50_000`, `aggregate::FINDING_SKEW_MS: u64 = 300_000`.
  - `aggregate::Aggregator::new()`.
  - `Aggregator::apply(&mut self, item: Item, now: Instant, lookup: &mut dyn SeriesLookup) -> Batch`: returns the rows ready to write; the batch is often empty.
  - `Aggregator::poll(&mut self, now: Instant, lookup: &mut dyn SeriesLookup) -> Batch`: closes the open minute 90 s after its last tick.
  - The rules each test pins:
    - **Minute:** `agentTimeMs / 60_000 * 60_000`. A tick for a later minute closes the open one.
    - **Rollup row** at a minute's close, for each key in that minute's last tick that contained it:
      - `delta = end_totals − previous_totals` for the same `SeriesKey`, taken from the cache or else from `lookup`.
      - `spans_gap_ms = minute − previous_minute − 60_000` when the series was absent in between.
      - With no previous row, `delta = totals` and `series_start = 1`.
      - Any counter lower than before gives `inconsistent = 1`, a delta of 0, and a new baseline. There is never a negative value.
      - `partial = !history_complete || key missing from some tick of that minute`.
    - **Series identity:** a new `firstSeenMs`, a new `agent_start_ms` or a new `interface_epoch` means a new `SeriesKey`.
    - **Hierarchy:** the last snapshot of the minute, flattened to paths.
    - **Service time:** the last snapshot of the minute.
    - **Bounds:** the last of the minute, per kind.
    - **minute_health:**
      - `ticks_seen`;
      - `ticks_skipped` = the rise in `stateTicksSkipped` since the last `delivery_status`, plus jumps in tick numbers within a connection;
      - `stream_dropped` = the rise in `streamEventsDropped`; `lossy = stream_dropped > 0`;
      - the last `capture_stats` and `agent_status` of the minute;
      - `config_epoch` = the current epoch, or NULL when unknown.
      - The drop baselines reset on `Connected` (Review Focus 3).
    - **Configuration epoch:**
      - A `capture_config` whose `(filter, snaplen)` differs from the current one, or that arrives while the current one is unknown, opens a new `config_epoch` row at `at_ms`.
      - A rise in `streamEventsDropped` makes the current epoch unknown until the next `capture_config`.
      - `Connected` makes it unknown.
      - A repeated identical `capture_config` while known changes nothing.
    - **Interface epoch:** a tick whose epoch is higher than the current one starts a new epoch even when no `interface_changed` was seen.
    - **Findings:** written in the next batch (`apply` returns them at once).
      - `minute = capture_ms / 60_000 * 60_000` with `time_source = 'capture'`.
      - If `|capture_ms − at_ms| > FINDING_SKEW_MS`, or `capture_ms` doesn't parse, then `minute = at_ms`'s minute with `time_source = 'tick'`.
    - **Gaps:** `Gap` items are written with `to_ms` = the next tick's `agentTimeMs`; one still open at a poll is written with `to_ms` NULL.
    - **Restart:** `Connected` with a different `agent_start_ms` closes the open minute and clears the series cache.

- [ ] **Step 1: Write the failing tests** in `query-service/tests/aggregate.rs`. Build `Item`s by hand with a small builder, and use an in-memory `SeriesLookup` (a `HashMap`).
  - `three_minutes_give_exact_deltas` (totals 100 → 250 → 400 across 3 minutes → deltas 100 (`series_start`), 150, 150; the sum equals the final total)
  - `evicted_and_reinserted_key_starts_new_series` (baseline fixture: same host, new `firstSeenMs`, higher total → a new series with `series_start = 1` and delta = full total, and nothing subtracted)
  - `same_series_returning_after_gap_flags_spans_gap` (present at minutes 0 and 3 → the minute-3 row has `spans_gap_ms = 120_000` and delta = total difference)
  - `lower_total_is_inconsistent_never_negative`
  - `agent_restart_starts_new_series_without_negative_delta` (Review Focus 2)
  - `interface_switch_by_tick_epoch_starts_new_series` (no `interface_changed`, epoch 1 → 2 → new series; the hierarchy keeps its series, and only `interface_epoch` changes)
  - `key_missing_from_some_ticks_is_partial`
  - `cache_miss_uses_lookup` (an `Aggregator` with an empty cache, and a lookup holding the previous row → delta from it)
  - `minute_closes_on_later_tick_and_after_90s` (with `start_paused`-free `Instant` arithmetic: `poll(now + 89 s)` gives an empty batch, and `poll(now + 90 s)` gives the minute)
  - `filter_change_mid_range_opens_new_config_epoch` (baseline fixture: minutes before and after carry different `config_epoch` ids, and the new epoch row has the new filter)
  - `stream_drop_makes_config_unknown_until_resent`
  - `delivery_counters_reset_per_connection` (Review Focus 3: counters at 10 before a reconnect, 2 after → `ticks_skipped` 2, not negative or 0)
  - `skipped_ticks_count_in_minute_health` (tick numbers 1, 2, 5 within one connection → `ticks_skipped ≥ 2`)
  - `finding_uses_capture_minute_unless_skewed` (capture time within 5 min → its own minute and `capture`; replay-style capture time 3 days earlier → the tick's minute and `tick`)
  - `gap_is_closed_by_next_tick`

- [ ] **Step 2: Run them.** Expected: compile errors.
- [ ] **Step 3: Implement `aggregate.rs`.** The series cache is a `HashMap<SeriesKey, (u64, Totals)>` capped at `SERIES_CACHE` per kind, evicting the entry with the oldest minute.
- [ ] **Step 4: Run them.** 15 pass.
- [ ] **Step 5: Commit.** `KAN-447: minute aggregation with series identity, snapshots and configuration epochs`.

---

### Task 7: Ingest thread, retention and the binary

**Files:**
- Create: `capture-agent/query-service/src/ingest.rs`; fill in `src/main.rs`
- Test: `capture-agent/query-service/tests/ingest.rs`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `ingest::QUEUE: usize = 2`, `ingest::FLUSH_EVERY: Duration = 1 s`, `ingest::PRUNE_EVERY: Duration = 1 h`, `ingest::RETAIN_MS: u64 = 259_200_000`, `ingest::PRUNE_CHUNK: usize = 10_000`.
  - `ingest::Sink` trait: `write(&mut self, b: &Batch) -> rusqlite::Result<()>` plus `SeriesLookup`. `Store` implements it. Tests use a slow wrapper.
  - `ingest::spawn<S: Sink + Send + 'static>(sink: S, cap_bytes: u64, now_ms: fn() -> u64) -> Ingest`:
    - Starts one `std::thread`. It loops on `recv_timeout(FLUSH_EVERY)`, applies items, polls the aggregator, writes non-empty batches, and prunes every `PRUNE_EVERY`.
  - `Ingest::offer(&self, item: Item) -> bool`:
    - A `try_send` on a `sync_channel(QUEUE)`.
    - On false, the caller records `Gap{IngestBehind}` locally. The pending gap is merged with any consecutive ones and offered again in front of the next item that fits.
    - The feed task never blocks on ingest.
  - `store::Store::prune(&mut self, now_ms: u64, cap_bytes: u64) -> rusqlite::Result<PruneReport>`:
    - Deletes rows with `minute_ms < now_ms − RETAIN_MS` in chunks of `PRUNE_CHUNK`, one transaction each.
    - Then, while `page_count * page_size + size(-wal) > cap_bytes`, deletes the oldest whole minute across all tables, and writes `note("history before <T> removed: cap")` once per prune.
    - Then `wal_checkpoint(TRUNCATE)`.
    - `PruneReport { aged_rows: u64, capped_before_ms: Option<u64> }`.
  - `main.rs`, in order:
    - `set_umask_077`;
    - root from the env or the default; `prepare`;
    - `Config::load`;
    - `Store::open`: on `NewerSchema`, print the reason on one stderr line, then idle without ingesting (stage 3 will serve `unavailable`). On another error, exit 1 with the error;
    - `read_token`, printing its path and error kind on failure, then exit 1;
    - a Tokio runtime runs `feed::run(connect_agent, token, …)` → `Assembler::push` → `Ingest::offer`.
    - stderr lines name paths and error kinds only, never token bytes or event contents.

- [ ] **Step 1: Write the failing tests** in `query-service/tests/ingest.rs`:
  - `forced_slow_client_records_skipped_ticks_as_gaps` (baseline fixture):
    - A `Sink` that sleeps 300 ms per write; offer 40 ticks spanning 20 minutes without pause.
    - Some `offer`s return false, and the store ends with ≥ 1 `gap` row of reason `ingest_behind`.
    - The process's queue never holds more than `QUEUE` items. Assert by counting from inside the sink: the maximum number of in-flight items is ≤ `QUEUE + 1`.
  - `aged_rows_are_pruned_at_72h` (rows at `now − 73 h` and `now − 71 h` → only the second remains; `aged_rows ≥ 1`)
  - `cap_prune_counts_wal_and_truncates_it` (Review Focus 5):
    - Fill to over 2 MiB with the WAL unflushed (`wal_autocheckpoint=0` in the test), then `prune(now, 1_048_576)`.
    - The oldest minutes are gone, a `note` row says `history before`, and afterwards the `-wal` size is 0 and the db size ≤ 1 MiB.
  - `cap_prune_never_deletes_the_newest_minute` (cap below a single minute's size → the newest minute stays, and the note is written)
  - `binary_refuses_open_query_dir_and_never_prints_token`:
    - Run the built `netmon-query` (`env!("CARGO_BIN_EXE_netmon-query")`) with `NETMON_QUERY_ROOT` = a temp root whose `query/` is 0755 and whose token file holds a known 64-hex token.
    - It exits non-zero within 5 s; stderr names `query` and doesn't contain the token.
  - `binary_idles_on_newer_schema`: a v2 db → the process is still running after 2 s; stderr has one line containing `schema v2`; the db bytes are unchanged. The test kills it.

- [ ] **Step 2: Run them.** Expected: compile errors.
- [ ] **Step 3: Implement `ingest.rs`, `Store::prune` and `main.rs`.**
- [ ] **Step 4: Run them.** `cargo test -p netmon-query`: all pass (tasks 1–7).
- [ ] **Step 5: Commit.** `KAN-447: ingest thread with bounded queue, retention and the netmon-query binary`.

---

### Task 8: Real agent end to end, line sizes and tier measurements

**Files:**
- Create: `capture-agent/tests/query_ingest_replay.rs`
- Modify: `.ai/TEST_STATUS.md`, `docs/superpowers/specs/2026-12-23-query-service-part1-design.md` (one line under Stage 2: measured line sizes, and the plan's decisions 1–3 recorded as "approved with the stage 2 plan")

**Interfaces:**
- Consumes: the `replay_agent` and `agent_auth` fixtures (`AGENT_LOCK`, `run_until_replayed`, `classic_pcap`), the `FeedRoot` pattern from `tests/feed_replay.rs`, and the query crate's `feed::authenticate`/`read_line`, `ticks::Assembler`, `aggregate::Aggregator` and `store::Store`.

- [ ] **Step 1: Write the failing tests** in `capture-agent/tests/query_ingest_replay.rs`, all `#[ignore]` with the reason "needs exclusive 127.0.0.1:9990", like `rollup_replay`. Add them to the CI step list next to `rollup_replay`.
  - `replayed_capture_gives_exact_deltas`:
    - Replay a fixture in real time (`REPLAY_SPEED=1`) with several hosts across at least 2 agent minutes; shorten it with a pcap whose timestamps span 130 s at 1× speed, or use `rollup_replay`'s builder.
    - Read the feed with the query crate into a temp `Store`, waiting for a 90 s close.
    - For every endpoint and conversation series, the sum of the stored deltas equals the last `*Total` the agent sent for it, and no delta is negative.
    - The hosts in the store are exactly the hosts in the agent's last `endpoint_rollup`.
  - `largest_line_per_tier_is_under_half_the_limit`: for each tier load, feed a synthetic pcap to the real agent and record the largest feed line in bytes. Assert each is `< MAX_LINE_BYTES / 2`; if not, **stop and report to James** (spec). The loads:
    - home: 1,000 hosts, default `ROLLUP_TOP_N` 200;
    - office: 20,000 conversations, `ROLLUP_TOP_N=1000`;
    - datacenter: `MAX_ENDPOINTS`/`MAX_CONVERSATIONS` at their defaults with 60,000 keys, `ROLLUP_TOP_N=1000`.
  - `datacenter_minute_writes_under_one_second`: an `Aggregator` + `Store` fed 60 synthetic ticks of 1,000 endpoints and 1,000 conversations. The closing minute's `write` takes < 1 s, and the db growth per minute is reported (Decision 5).

- [ ] **Step 2: Run them before they can pass.** `cargo test --test query_ingest_replay -- --ignored --test-threads=1` against a stub that skips the store write. Expected: `replayed_capture_gives_exact_deltas` fails (no rows).
- [ ] **Step 3: Remove the stub; run them.** All 3 pass. Record in `.ai/TEST_STATUS.md`:
  - the largest line per tier;
  - the datacenter minute write time;
  - db bytes per hour at each tier, extrapolated to 72 h and compared with the 2 GiB cap;
  - the RSS of `netmon-query` after 10 minutes of home load (`ps -o rss`). This is a stage 3/4 target (256 MiB), recorded now for trend.
- [ ] **Step 4: All checks.**
  - `cargo fmt --all --check && (cd fuzz && cargo fmt --check) && cargo test --locked --workspace && cargo clippy --workspace --all-targets --locked -- -D warnings`
  - `npx vitest run && ./node_modules/.bin/tsc --noEmit && npm run lint`
  - `node .github/scripts/check-agent-docs-sync.mjs`
  - the bind grep, which should print nothing
  - `cargo audit`
- [ ] **Step 5: Commit.** `KAN-447: real-agent ingest test, line sizes and tier measurements`.
