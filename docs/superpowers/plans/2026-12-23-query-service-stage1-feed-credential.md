# KAN-447 stage 1: read-only agent feed credential — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Behind `AGENT_FEED_CREDENTIAL=1`, the agent publishes a second per-launch token. A connection authenticated with it receives only the allowlisted summary events and is closed on any input.

**Architecture:**
- **Credential publication:** `control_auth.rs` gains a policy-parameterized publish. The control token keeps its owner-only policy. The feed token gets a group policy: setgid 2750 directory, 0640 file, group `netmon-query`.
- **Authentication:** `verify_peer` returns which token matched.
- **Serving:** a feed connection is served by a new, separate `serve_feed` (bin module `src/feed_connection.rs`). It has no control dispatch at all, reuses KAN-314's tick and stream delivery helpers, and filters every line through a lib allowlist (`capture_agent::feed`).

**Tech stack:** Rust (tokio, serde_json, libc, ring, zeroize, all already in `Cargo.lock`), TypeScript type only, Markdown.

**Spec:** `docs/superpowers/specs/2026-12-23-query-service-part1-design.md`, "Stage 1", approved by James 2026-12-23. Parent: `2026-12-14-analytics-architecture-baseline-design.md`.

## Global constraints

- Flag `AGENT_FEED_CREDENTIAL` is on only when exactly `"1"`. Off: no file, no new code path, and every byte on every connection is unchanged.
- Root: `NETMON_QUERY_ROOT` if set (absolute), else `/var/lib/network-monitor` on Linux and `/Library/Application Support/NetworkMonitor` on macOS. The token is `<root>/feed/agent-feed-token`.
- Group: the name in `NETMON_QUERY_GROUP` if set, else `netmon-query`, resolved to a GID with `getgrnam_r`. The environment is trusted (CLAUDE.md precedent). Document that this group can read the feed token.
- Feed token: 32 random bytes, 64 lowercase hex plus LF, `Zeroizing`, never in `Debug`, logs or error text, compared in constant time.
- The feed ack is exactly `{"type":"authenticated","role":"feed","agentStartMs":<u64>}` plus LF. The control ack stays `{"type":"authenticated"}` plus LF.
- The allowlist is exactly `tick_begin`, `tick_end`, `agent_status`, `capture_stats`, `delivery_status`, `interface_changed`, `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `finding`, `capture_config`.
- At most one feed connection at a time. It also holds one of the 64 authenticated slots.
- Any byte from a feed client after authentication closes the connection. Nothing is parsed.
- Feed problems never stop capture. With the flag on and an invalid or missing directory: exactly one stderr line naming the path and reason, no token, and the agent runs on.
- No new dependency. No new `unsafe` beyond `libc` calls, each with a `// SAFETY:` comment.
- Wire changes go to `docs/wire-protocol.md` in the same PR.

**Spec correction (Ruling, made while planning):** the spec says the `feed/` directory is mode 0750. It must be **2750 (setgid)**:
- The operator isn't a member of `netmon-query`, so the agent can't `chgrp` the file.
- On Linux, a new file takes the directory's group only when the directory is setgid.
- macOS always inherits the directory's group, and 2750 is harmless there.
- The agent verifies the new file's group with `fstat` before renaming it into place.
- Stage 4's installer creates `feed/` as 2750.

## Review focus

Things no task's main tests obviously cover, most likely to bite first. Each has a test in the task named:
1. **Control and feed tokens the same, or a feed token in the control file path.** `matches_hex` is checked against both tokens in constant time, with no short-circuit. A wrong token still fails. (Task 2: `role_is_control_when_both_match_is_impossible`, `wrong_token_fails_both_roles`.)
2. **A feed client writes nothing but holds the socket open while the agent is idle.** It must still get ticks and must not starve control clients. (Task 4: `idle_feed_client_still_receives_ticks`.)
3. **A tick whose lines are all non-allowlisted, except the framing.** The feed still gets `tick_begin` and `tick_end`, so the query process sees time pass. (Task 4: `tick_with_only_hidden_lines_still_frames`.)
4. **A stream lag on the feed.** Re-send `capture_config`, count the drop in the next `delivery_status`, and never forward a non-allowlisted line on that path. (Task 4: `lagged_feed_resends_capture_config_and_counts_drop`.)
5. **The agent restarts while a stale feed token file is left over from a crash.** Publishing replaces it only if that entry passes the group policy; an unsafe entry is refused, not replaced. (Task 1: `stale_safe_feed_token_is_replaced`, `unsafe_existing_entry_is_refused`.)

---

### Task 1: feed credential publication

**Files:**
- Modify: `capture-agent/src/control_auth.rs`
- Test: `capture-agent/tests/control_auth.rs`

**Interfaces:**
- Produces:
  - `pub struct CredentialPolicy { pub dir_mode: u32, pub file_mode: u32, pub gid: Option<libc::gid_t> }`;
  - `CredentialPolicy::OWNER_ONLY` (`0o700`, `0o600`, `None`);
  - `pub fn CredentialPolicy::feed(gid: libc::gid_t) -> Self` (`0o2750`, `0o640`, `Some(gid)`);
  - `pub fn group_gid(name: &str) -> io::Result<libc::gid_t>`;
  - `pub fn feed_credential_path() -> io::Result<CredentialPath>`, from `NETMON_QUERY_ROOT` or the platform default, plus `feed/agent-feed-token`. It does **not** create the directory;
  - `pub fn PublishedCredential::publish_with(path: &CredentialPath, token: AgentToken, policy: &CredentialPolicy) -> io::Result<Self>`;
  - the existing `publish(path, token)` becomes `publish_with(path, token, &CredentialPolicy::OWNER_ONLY)`, with behaviour unchanged.
- `safe_stat` takes the policy. Owner is always `geteuid()`. The group must equal `policy.gid` when `Some`. File `st_nlink == 1`.

- [ ] **Step 1: Write the failing tests** in `tests/control_auth.rs`. The fixture makes a directory with mode 2750 and the test process's own `getegid()` (no root needed):
  - `feed_policy_publishes_0640_with_group`: after `publish_with(.., &CredentialPolicy::feed(egid))`, the file mode is `0o640`, its gid is `egid`, it has 1 link, and its contents are 64 hex plus `\n`.
  - `feed_policy_refuses_wrong_dir_mode`: a directory at 0750 (no setgid), 0770 or 2700 gives `Err` with kind `PermissionDenied`, and no file is created.
  - `feed_policy_refuses_wrong_group`: `CredentialPolicy::feed(egid + 1)` against an `egid` directory gives `Err`.
  - `feed_policy_refuses_symlinked_dir` and `feed_policy_refuses_second_hard_link` (an existing token with a second link gives `Err`).
  - `stale_safe_feed_token_is_replaced`: an existing 0640, `egid`, single-link file is replaced, and the contents differ.
  - `unsafe_existing_entry_is_refused`: an existing 0644 file gives `Err`, and the file is untouched.
  - `owner_only_policy_unchanged`: the existing control-token tests still pass unmodified (run them; no new code).
  - `group_gid_resolves_own_primary_group`: `group_gid(<name of getegid()>)` returns `egid`; `group_gid("no-such-group-kan447")` gives `Err(NotFound)`.
  - `feed_path_uses_netmon_query_root`: with `NETMON_QUERY_ROOT=/abs/x`, the path ends in `feed/agent-feed-token`. A relative root gives `Err`. (Set the variable in a child process or serialize with the existing env lock, if there is one in that file.)

- [ ] **Step 2: Run them to verify they fail.**
  Run: `cd capture-agent && cargo test --locked --test control_auth`
  Expected: compile errors for `CredentialPolicy`, `publish_with`, `group_gid` and `feed_credential_path`.

- [ ] **Step 3: Implement them in `control_auth.rs`.**
  - After `fchmod(file_mode)`, `fstat` the temp file. Its gid must equal `policy.gid` (when `Some`); if not, unlink the temp file and return `invalid()`.
  - `group_gid` uses `getgrnam_r` with a growing buffer, capped at 64 KiB.
  - Every new `unsafe` gets a `// SAFETY:` line.

- [ ] **Step 4: Run them to verify they pass.**
  Run: `cd capture-agent && cargo test --locked --test control_auth`
  Expected: every test passes.

- [ ] **Step 5: Commit.**
  `git add capture-agent/src/control_auth.rs capture-agent/tests/control_auth.rs && git commit -m "KAN-447: feed credential publication with a group policy"`

### Task 2: roles at authentication, and feed admission

**Files:**
- Modify: `capture-agent/src/control_auth.rs`, `capture-agent/src/wire.rs` (beside `AuthenticatedMessage`)
- Test: `capture-agent/tests/control_auth.rs`

**Interfaces:**
- Produces:
  - `pub enum AuthRole { Control, Feed }`;
  - `pub async fn verify_peer<R>(reader: &mut BufReader<R>, control: &AgentToken, feed: Option<&AgentToken>) -> io::Result<AuthRole>`, which replaces today's signature. Both comparisons always run;
  - `pub async fn write_feed_ack<W>(writer: &mut W, agent_start_ms: u64) -> io::Result<()>`, with the same 5 s timeout as `write_ack`;
  - `Admission::try_feed(&self) -> io::Result<OwnedSemaphorePermit>`, from a `Semaphore::new(1)`;
  - `wire::FeedAuthenticatedMessage { agent_start_ms: u64 }`, serialized as `{"type":"authenticated","role":"feed","agentStartMs":N}`.
- Consumes: `AgentToken`, from Task 1's file.

- [ ] **Step 1: Write the failing tests** (tokio tests over `tokio::io::duplex`):
  - `control_token_yields_control_role` and `feed_token_yields_feed_role`.
  - `feed_token_rejected_when_feed_disabled`: `feed: None` with the feed token's hex gives `Err`.
  - `wrong_token_fails_both_roles`.
  - `role_is_control_when_both_match_is_impossible`: two independently generated tokens never both match one candidate, and the control token never yields `Feed`. This guards against a swapped comparison.
  - `feed_ack_bytes_exact`: `write_feed_ack(w, 1_700_000_000_123)` writes exactly `{"type":"authenticated","role":"feed","agentStartMs":1700000000123}\n`.
  - `second_feed_permit_refused`: the first `try_feed()` is `Ok`, a second while the first is held is `Err`, and after dropping the first it's `Ok`.
  - Update existing `verify_peer` callers in tests to the new signature with `None`. Their assertions stay the same.

- [ ] **Step 2: Run them to verify they fail.**
  Run: `cd capture-agent && cargo test --locked --test control_auth`
  Expected: compile errors for `AuthRole`, `write_feed_ack` and `try_feed`.

- [ ] **Step 3: Implement them.** Update the single call site in `main.rs`'s accept loop to pass `None` for now, so the build stays green and behaviour is unchanged.

- [ ] **Step 4: Run to verify they pass.**
  Run: `cd capture-agent && cargo test --locked --test control_auth && cargo test --locked --bin capture-agent delivery_tests`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git commit -am "KAN-447: authentication reports the token's role; one feed slot"`

### Task 3: the allowlist

**Files:**
- Create: `capture-agent/src/feed.rs`. Add `pub mod feed;` to `capture-agent/src/lib.rs`.
- Test: the same file (`#[cfg(test)] mod tests`).

**Interfaces:**
- Produces:
  - `pub const FEED_EVENT_TYPES: [&str; 12]`, the constraint list above, in that order;
  - `pub fn event_type(line: &str) -> Option<&str>`, which reads the value of a leading `{"type":"…"` without parsing the whole line, and returns `None` for anything else;
  - `pub fn is_feed_line(line: &str) -> bool`.

- [ ] **Step 1: Write the failing tests:**
  - `allowlist_is_exact`: `FEED_EVENT_TYPES` equals the 12 names, compared as a set and as a length.
  - `event_type_reads_agent_encoder_output`: for one real value of each allowlisted variant, built through `capture_agent::wire::encode_event`, `event_type` returns its name. This pins serde writing the tag first. Build each with the smallest constructor the wire module's own tests use. Where a variant's payload is large, `Default` or a test helper already in `wire.rs` is fine.
  - `hidden_types_are_refused`: real encoded lines for `connections_snapshot`, `layer_update`, `system_stats`, `capture_file_status`, `packet`, `decrypted_payload`, `stream_data`, `traceroute_hop`, `io_series_status`, and one each of a measurement, scan and security event. `is_feed_line` is `false` for every one.
  - `malformed_lines_are_refused`: `""`, `"{}"`, `"{\"kind\":\"finding\"}"`, `" {\"type\":\"finding\"}"` and `"{\"type\":\"finding"` (unterminated) are all `false`.
  - `prefix_spoof_is_refused`: `{"type":"finding_x"}` and `{"type":"findingx"…` are `false`. Equality is exact, not a prefix match.

  **Ruling:** the spec says "a test sends every `AgentEvent` variant". Because the filter is a positive allowlist, an unlisted variant is excluded by construction. These tests cover every allowlisted variant, every type the spec names as never sent, and the encoder's tag ordering. Constructing all of `AgentEvent`'s ~50 variants would add bulk without adding coverage. The cost if this is wrong: a future variant whose type string collides exactly with an allowlisted name. `allowlist_is_exact` and code review cover that.

- [ ] **Step 2: Run to verify they fail.**
  Run: `cd capture-agent && cargo test --locked --lib feed::`
  Expected: compile error (the module doesn't exist).

- [ ] **Step 3: Implement `event_type` and `is_feed_line` in `src/feed.rs`.**

- [ ] **Step 4: Run to verify they pass.**
  Run: `cd capture-agent && cargo test --locked --lib feed::`
  Expected: PASS.

- [ ] **Step 5: Commit.**
  `git add capture-agent/src/feed.rs capture-agent/src/lib.rs && git commit -m "KAN-447: feed event allowlist"`

### Task 4: serving a feed connection, and wiring it in

**Files:**
- Create: `capture-agent/src/feed_connection.rs` (bin module; add `mod feed_connection;` in `main.rs` next to the other `mod` lines).
- Modify: `capture-agent/src/main.rs`, the accept loop (around `let listener = TcpListener::bind`) and startup.
- Test: `#[cfg(test)] mod tests` in `feed_connection.rs`, using `tokio::io::duplex` like `main.rs`'s `delivery_tests`. Also `capture-agent/tests/feed_replay.rs`, through the real binary.

**Interfaces:**
- Consumes:
  - Task 2: `AuthRole`, `write_feed_ack`, `Admission::try_feed`;
  - Task 3: `is_feed_line`;
  - Task 1: `feed_credential_path`, `group_gid`, `CredentialPolicy::feed`, `publish_with`;
  - from `main.rs` (make them `pub(crate)` if needed): `TickState`, `TickSlot`, `adopt_tick`, `write_capture_config`, `MAX_STREAM_LINES_BETWEEN_STATE_LINES`, `DELIVERY_STATUS_INTERVAL`, `wall_clock_ms`.
- Produces:
  - `pub(crate) struct FeedShared { state_tx: TickSlot, trace_tx: broadcast::Sender<String>, relay_lagged_events: Arc<AtomicU64>, capture_config_state: Arc<Mutex<wire::CaptureConfigJson>>, provenance: bool }`. It deliberately holds no pause, keylog, decrypt, writer, follow, measurement, scan or security handle;
  - `pub(crate) async fn serve_feed<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(reader: R, write_half: W, shared: &FeedShared)`.
- `serve_feed` behaviour:
  - On connect, it writes `capture_config` (no `io_series_status`, no scan status).
  - It then follows `serve_connection`'s select structure for ticks, stream events, lag and `delivery_status`, writing only lines where `is_feed_line` is true. `tick_begin` and `tick_end` pass because they're allowlisted.
  - Its `delivery_status` uses `security_findings_dropped: None`.
  - The reader branch: any read of ≥ 1 byte, or EOF, or an error ends the connection. Use a 1-byte read; never buffer or parse.
- Accept loop:
  - At startup, with the flag on, publish the feed credential.
  - On failure, print one line, `capture-agent: feed credential unavailable at <path>: <reason>; continuing without it`, where `<reason>` is the `io::Error` kind only, never the token.
  - Keep the `PublishedCredential` alive for the process's life, as the control one is.
  - `let agent_start_ms = wall_clock_ms();` once, before the loop.
  - After `verify_peer(.., Some(feed_token))`:
    - `Control` runs today's path, unchanged.
    - `Feed` takes `try_authenticated()`, then `try_feed()` (if either is `Err`, return), then `write_feed_ack(agent_start_ms)`, then `serve_feed`.

- [ ] **Step 1: Write the failing unit tests** in `feed_connection.rs`:
  - `connect_sends_capture_config_first`: the first line's type is `capture_config`.
  - `tick_lines_filtered`: publish a tick framing `[service_time_update, connections_snapshot, layer_update, protocol_hierarchy_update, capture_stats, system_stats, capture_file_status, agent_status, endpoint_rollup, conversation_rollup]`. The feed receives `tick_begin`, `service_time_update`, `protocol_hierarchy_update`, `capture_stats`, `agent_status`, `endpoint_rollup`, `conversation_rollup` and `tick_end`, in that order.
  - `tick_with_only_hidden_lines_still_frames`: a tick of only `connections_snapshot` lines gives exactly `tick_begin` and `tick_end`.
  - `stream_lines_filtered`: broadcast `finding`, `packet`, `decrypted_payload`, `interface_changed`, `traceroute_hop` and `capture_config`. The feed receives `finding`, `interface_changed` and `capture_config` only, in order.
  - `any_input_closes`: for each of `{"type":"pause"}\n`, `{"type":"start_capture_file"}\n`, `x` and a single `\n`, write it from the peer. The agent side returns, and the peer reads EOF within 1 s. `serve_feed` never receives a handle that could act on any of them; that's structural, and `FeedShared`'s field list above is the check.
  - `lagged_feed_resends_capture_config_and_counts_drop`:
    - Overflow the 1,024-line broadcast with `packet` lines and one `finding`, without reading.
    - Then read. The feed gets a `capture_config`.
    - Its next `delivery_status` has `streamEventsDropped` ≥ 1.
    - No `packet` line is ever seen.
  - `slow_feed_skips_whole_ticks`: publish ticks 1–5 while the reader is paused, then read. It receives whole ticks only (every `tick_begin` matched by its `tick_end` before the next `tick_begin`), and a later `delivery_status` has `stateTicksSkipped` ≥ 1.
  - `idle_feed_client_still_receives_ticks`: with no stream traffic, a published tick arrives within 1 s.

- [ ] **Step 2: Run to verify they fail.**
  Run: `cd capture-agent && cargo test --locked --bin capture-agent feed_connection`
  Expected: compile error (`serve_feed` doesn't exist).

- [ ] **Step 3: Implement `FeedShared` and `serve_feed`.** Then make the helpers named above `pub(crate)`.

- [ ] **Step 4: Run to verify they pass.**
  Run: `cd capture-agent && cargo test --locked --bin capture-agent feed_connection`
  Expected: PASS.

- [ ] **Step 5: Write the failing end-to-end test** `capture-agent/tests/feed_replay.rs`, modelled on `tests/rollup_replay.rs`. Use the same `agent()` env scrubbing, plus removing `AGENT_FEED_CREDENTIAL`, `NETMON_QUERY_ROOT` and `NETMON_QUERY_GROUP`, and the same `AGENT_LOCK`. Use a temp root with `feed/` at 2750 and the test's own primary group, and `NETMON_QUERY_GROUP` set to that group's name.
  - `feed_flag_off_publishes_nothing`: run the agent with the flag unset. No `feed/agent-feed-token` appears, and the control token works as before.
  - `feed_receives_only_allowlist_through_real_binary`:
    - Run with `AGENT_FEED_CREDENTIAL=1` and a replay pcap built as in `rollup_replay.rs`.
    - Authenticate with the feed token. The ack matches `{"type":"authenticated","role":"feed","agentStartMs":<number>}`, and the number is within 60 s of now.
    - Read for 3 s. Every line's `type` is in the allowlist, and at least one `tick_begin`, `endpoint_rollup` and `capture_stats` arrive.
    - Read lines with a 4 MiB cap, as `read_agent_line` does.
  - `feed_control_line_closes_and_changes_nothing`:
    - Authenticate a control client and a feed client.
    - The feed client sends `{"type":"pause"}\n`, and its socket reaches EOF within 2 s.
    - The control client's next `agent_status` still has `capturing: true`.
  - `second_feed_connection_refused`: while one feed client is connected, a second authenticates with the feed token and gets EOF with no ack.
  - `bad_feed_dir_logs_and_continues`:
    - With `feed/` at 0750, the agent's stderr contains `feed credential unavailable at`.
    - It contains no 64-hex string.
    - The control client works.
    - No feed token file exists.

- [ ] **Step 6: Run to verify the end-to-end tests fail**, then wire up the accept loop and startup as described in Interfaces.
  Run: `cd capture-agent && cargo test --locked --test feed_replay`
  Expected before wiring: `feed_receives_only_allowlist_through_real_binary` fails, with no token file. After wiring: PASS.

- [ ] **Step 7: Run the whole Rust suite.**
  Run: `cd capture-agent && cargo fmt --check && cargo test --locked && cargo clippy --all-targets --locked -- -D warnings`
  Expected: PASS. The known live-loopback test may need capture rights on macOS; record it if it's skipped.

- [ ] **Step 8: Commit.**
  `git add capture-agent/src/feed_connection.rs capture-agent/src/main.rs capture-agent/tests/feed_replay.rs && git commit -m "KAN-447: serve the read-only feed behind AGENT_FEED_CREDENTIAL"`

### Task 5: wire docs, flags, the TypeScript type, and the CPU measurement

**Files:**
- Modify:
  - `docs/wire-protocol.md`: a new "Feed credential (KAN-447)" subsection under "Socket authentication";
  - `docs/feature-flags.md`: a new row;
  - `.env.example`: the names `AGENT_FEED_CREDENTIAL`, `NETMON_QUERY_ROOT` and `NETMON_QUERY_GROUP`, commented, with no values;
  - `lib/types.ts`: add `export interface AgentFeedAuthenticatedMessage { type: 'authenticated'; role: 'feed'; agentStartMs: number }` beside `AgentAuthenticatedMessage`;
  - `.ai/TEST_STATUS.md`.
- Test: `lib/__tests__/agent-auth.test.ts` (holds the `isAgentAuthenticatedMessage` tests).

- [ ] **Step 1: Write the failing TypeScript test** `feed ack is not a relay ack`: `isAgentAuthenticatedMessage({type:'authenticated', role:'feed', agentStartMs: 1})` is `false`. The relay must never treat a feed ack as its own. A plain `{type:'authenticated'}` stays `true`.
  Run: `npx vitest run lib/__tests__/agent-auth.test.ts -t "feed ack"`
  Expected: PASS already, since the exact-one-key check exists. That's acceptable: this is a pinning test, and the "watch it fail" step is a temporary change of the check to `type === 'authenticated'` only, which makes it fail. Revert that change.

- [ ] **Step 2: Add the TypeScript interface and write the docs.** `wire-protocol.md` states:
  - the flag;
  - the root and group variables and their defaults;
  - the 2750 and 0640 policy, and the setgid reason;
  - the ack's bytes;
  - the one-connection limit;
  - the exact allowlist;
  - that ticks keep their framing with hidden lines removed;
  - that stream events and lag behave as for any client;
  - that any input closes the connection;
  - that the relay never uses this token.

  Update the paragraph "Both the feed and controls require…" so it no longer implies one token. The `feature-flags.md` row says: off by default; Where `capture-agent/src/control_auth.rs`, `src/feed.rs`, `src/feed_connection.rs`, `main.rs`; Status: agent side only, and the consumer (the query process) arrives in KAN-447 stage 2.

- [ ] **Step 3: Measure the feed's CPU cost** (spec: within 5%):
  - Run the release agent on a fixture replay twice, with `REPLAY_SPEED=fast`, for the same replay file. Use a 200,000-packet classic pcap generated the way `rollup_replay.rs`'s `pcap()` generates one, written to the scratchpad.
  - Once with a control client only, once with a control client plus a feed client. Each client reads everything.
  - Record the agent's user+sys CPU from `/usr/bin/time -l` (macOS) or `-v` (Linux) for each run, best of 3.
  - Expected: the feed run's CPU is ≤ 1.05 × the control-only run's.
  - Record the numbers, the machine and the commands in `.ai/TEST_STATUS.md`. If it's over 5%, stop and report it rather than proceed.

- [ ] **Step 4: Run every check.**
  Run: `npx vitest run && ./node_modules/.bin/tsc --noEmit && npm run lint && node .github/scripts/check-agent-docs-sync.mjs && (cd capture-agent && cargo fmt --check && (cd fuzz && cargo fmt --check) && cargo test --locked && cargo clippy --all-targets --locked -- -D warnings) && git diff origin/main -- . ':!*.md' | grep -nE '0\.0\.0\.0|\[::\]|-H +0'`
  Expected: everything passes, except the five known `follow-replay-audit` failures on macOS, and the bind grep prints nothing.

- [ ] **Step 5: Commit.**
  `git add docs/wire-protocol.md docs/feature-flags.md .env.example lib/types.ts lib/__tests__/agent-auth.test.ts .ai/TEST_STATUS.md && git commit -m "KAN-447: feed credential docs, flag, type and CPU measurement"`
