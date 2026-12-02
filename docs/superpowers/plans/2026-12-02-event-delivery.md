# Event Delivery on Busy Links Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every client receive whole, current ticks of state at the default `MAX_FLOWS`. A slow client skips whole ticks instead of losing parts of them, memory per client is bounded, and the UI never shows stale data as current.

**Architecture:**
- The agent splits its events into two delivery classes. State events are framed by `tick_begin`/`tick_end` and published as one `Arc<TickState>` per tick through a `tokio::sync::watch` slot. Stream events stay on the 1,024-line broadcast queue.
- `serve_connection` writes stream lines first and state lines one at a time, and reports its own loss in `delivery_status`.
- The relay groups lines into ticks and bounds each tab. The page applies a tick only when it's complete.

**Tech stack:** Rust (tokio, serde) in `capture-agent/`; TypeScript (Next.js 16, React 19, Vitest, Playwright).

**Spec:** `docs/superpowers/specs/2026-12-02-event-delivery-design.md`. James approved all six decisions in chat on 2026-12-02. Read it before any task.

## Global Constraints

- `connections_snapshot` parts hold at most **1,000** connections. `parts = max(1, ceil(n / 1000))`, so an empty tick sends one part with `connections: []`.
- The agent's broadcast queue for stream events stays at **1,024** lines.
- The relay holds at most **two ticks** per tab (the one being sent and the newest), plus at most **1,024** stream events, and drops the oldest stream event first. A tick that has started going to a tab is always finished, as in the agent. (The spec says "the newest tick"; two is the bound once a partly sent tick is finished rather than cut off.)
- **Stream-first with a cap:** between two state lines the writer sends at most **64** stream lines, so a constant stream (packets, findings) can't hold ticks back indefinitely. Applies to the agent's writer and the relay's pump.
- The stale marker appears after **5 s** without a complete tick. The loss banner clears after **10 s** without new loss.
- `delivery_status` counts are cumulative since `sinceMs`, the start of that hop's connection. The agent sends at most one per second per client, and only when a count changed.
- **The tick's state events.** These lines go inside the tick framing, in today's order:
  - `service_time_update`;
  - the connection lines (`connection_update` in PR 1, `connections_snapshot` from PR 2);
  - `layer_update`, `protocol_hierarchy_update`, `capture_stats`, `system_stats`;
  - the per-tick `capture_file_status` and `agent_status`;
  - `endpoint_rollup`, `conversation_rollup`.
- **Stream events,** never framed: everything else, including `io_buckets`, `connection_closed` and the `interface_*` events.
- **`capture_config` is a stream event only.** Today it's sent on change (`main.rs:2312`, `:2380`) and again every tick. A tick built before a filter change but written after it would set the old filter back, so the per-tick copy goes. Each client instead gets the current `capture_config` from `capture_config_state` when it connects (beside the `io_series_status` bootstrap) and again after any broadcast lag. (Ruling against the spec's state list: one class per event; the cost is one extra line on connect and after lag.)
- **Closed connections stay closed.** A stream-first writer can deliver `connection_closed(X)` before an older tick that still lists X. The page keeps a tombstone for X and ignores X in ticks until a complete tick arrives without X; then the tombstone is dropped, so a later flow reusing the same 5-tuple id still shows. The page holds at most 4,096 tombstones, dropping the oldest.
- `interfaceEpoch` starts at 0 and goes up by one on each successful interface switch. It's carried on `tick_begin` and `interface_changed`. The switch raises it while holding the flow-table lock that `ft.reset` holds. The tick reads it under the same lock, when it takes its flow snapshot, never at framing time, so a tick's epoch always matches the interface its data came from.
- No feature flag (Decision 5). No new dependencies.
- The wire changes are only the ones in the spec's "Wire changes" table. The Rust and TypeScript contracts change in the same PR, along with `docs/wire-protocol.md`.
- Every PR runs the checks in CLAUDE.md §4. `deploy/` isn't touched.

## Review Focus

0. **An agent restart under an open tab.** Its counters start at 0 again; the page and relay must reset at the connection boundary rather than reject its ticks (Tasks 8, 9).
1. **An interface switch during a tick.** The tick being written or held in the slot was built for the old interface. The page must ignore it once it has seen `interface_changed` with a higher epoch (Task 9).
2. **A tick whose last line never arrives** (a connection drop, or the relay's line limit). Neither the relay nor the page may apply part of a tick, and stream events sent inside it must still arrive (Tasks 6, 7, 8).
3. **A stuck client.** It must not hold more than two ticks in the agent or one tick plus 1,024 stream events in the relay, and must not slow the tick or other clients (Tasks 3, 8).
4. **Control events under load, and ticks under stream load.** `interface_changed` and `capture_config_error` must arrive while a slow reader is behind on state, and ticks must still arrive under a constant stream (Tasks 3, 8).
6. **Reordering by the stream-first writer.** A close must not be undone by an older tick, and a filter change must not be undone by an older tick's config (Tasks 2, 4).
5. **Enrichment and GeoIP on connections.** Ownership and location attached to a connection must survive the per-tick list replacement. Background enrichment must still queue lookups (Tasks 6, 7).

---

## PR 1 — Agent: tick framing, latest-value state, per-client loss

The state lines keep today's order, and the page ignores the new lines. The writer sends stream events first, though, so a slow client can get `connection_closed` before an older tick that still lists that flow. PR 1 therefore includes the page's close tombstone (Task 4), so no dead row comes back.

### Task 1: Wire types

**Files:**
- Modify: `capture-agent/src/wire.rs`
- Test: `capture-agent/src/wire.rs` (the `#[cfg(test)]` module)

**Interfaces:**
- Produces:
  - `AgentEvent::TickBegin { tick: u64, interface_epoch: u64, agent_time_ms: u64 }`
  - `AgentEvent::TickEnd { tick: u64 }`
  - `AgentEvent::DeliveryStatus { state_ticks_skipped: u64, stream_events_dropped: u64, since_ms: u64 }`
  - `InterfaceChangedJson.interface_epoch: u64`, serialized as `interfaceEpoch`.

- [ ] **Step 1: Write the failing tests.** Assert the exact JSON of each event:
  - `encode_event(&TickBegin { tick: 7, interface_epoch: 2, agent_time_ms: 1790400000000 })` is `{"type":"tick_begin","tick":7,"interfaceEpoch":2,"agentTimeMs":1790400000000}\n`;
  - `TickEnd { tick: 7 }` is `{"type":"tick_end","tick":7}\n`;
  - `DeliveryStatus { 3, 1840, 1790400000000 }` gives `stateTicksSkipped`, `streamEventsDropped` and `sinceMs`;
  - `InterfaceChanged` includes `"interfaceEpoch":1`.
- [ ] **Step 2:** Run `cd capture-agent && cargo test --locked --lib wire`. Expect a compile failure: the variants don't exist yet.
- [ ] **Step 3:** Add the variants and the field. Update `InterfaceChanged`'s one sender in `main.rs` with epoch 0 for now; Task 2 wires the real value.
- [ ] **Step 4:** Run the tests. Expect them to pass.
- [ ] **Step 5:** Commit.

### Task 2: The tick publishes framed state into a watch slot

**Files:**
- Modify: `capture-agent/src/main.rs` (the tick loop at about `:3731`, `apply_interface_switch_request` at `:2433`, and `ConnectionShared`)
- Test: `capture-agent/src/main.rs` (`tcp_samples_reply_path_tests`, or a new `delivery_tests` module beside it)

**Interfaces:**
- Produces:
  - `pub(crate) struct TickState { pub tick: u64, pub lines: Vec<String> }`. `lines` includes the `tick_begin` and `tick_end` lines.
  - `state_tx: watch::Sender<Option<Arc<TickState>>>`, created next to the broadcast `tx`.
  - `ConnectionShared.state_rx: watch::Receiver<Option<Arc<TickState>>>`.
  - `interface_epoch: Arc<AtomicU64>`. `apply_interface_switch_request` raises it while holding the flow-table lock, before `interface_changed` is sent, and that event carries the new value. The tick reads it under that lock, alongside its flow snapshot.
- Consumes: the Task 1 variants.

- [ ] **Step 1: Write the failing test** `a_tick_is_published_whole_and_framed`. It calls a new pure function, `fn frame_tick(tick: u64, interface_epoch: u64, agent_time_ms: u64, state_lines: Vec<String>) -> TickState`, and asserts:
  - the first line is the `tick_begin` with those values;
  - the last line is `tick_end` with the same `tick`;
  - the state lines sit between them unchanged and in order.

  A test `a_tick_takes_its_epoch_with_its_flow_snapshot`: switch the interface after the snapshot and before framing. The tick still carries the old epoch.

  A test, `an_interface_switch_raises_the_epoch_before_announcing_it`, checks that the epoch an `interface_changed` carries equals the epoch read straight after the switch. Use whichever seam `apply_interface_switch_request` already has in tests. If it has none, test the helper that takes `&AtomicU64` and returns the new epoch.
- [ ] **Step 2:** Run the tests. Expect them to fail.
- [ ] **Step 3: Implement `frame_tick`.** In the tick loop, every state event listed in Global Constraints goes into a local `Vec<String>` instead of `tx.send`. At the end of the tick, publish `state_tx.send_replace(Some(Arc::new(frame_tick(...))))`.
  - `tick` is a `u64` counter in the loop, starting at 1.
  - `connection_closed` and `io_buckets` still go to `tx`.
  - The per-tick `capture_config` send is removed. `serve_connection` writes the current `capture_config` after the `io_series_status` bootstrap, and again after any `Lagged`. Test: `a_new_client_gets_the_capture_config_at_once`, and `a_filter_change_is_not_undone_by_an_older_tick` (change the filter while a tick built before it is held; the client's last `capture_config` has the new filter).
  - Remove the unread broadcast receiver `main.rs` keeps alive only if nothing depends on it. Keep it otherwise, and say so in a comment.
- [ ] **Step 4:** Run the tests. Expect them to pass.
- [ ] **Step 5:** Commit.

### Task 3: `serve_connection` writes both classes fairly and reports loss

**Files:**
- Modify: `capture-agent/src/main.rs` (`serve_connection` at about `:4324`)
- Test: `capture-agent/src/main.rs` (`delivery_tests`)

**Interfaces:**
- Consumes: `ConnectionShared.state_rx` and the Task 1 `DeliveryStatus`.
- Produces: one `delivery_status` line per client at most once a second, when either count changed. `since_ms` is the connection's start time.

- [ ] **Step 1: Write the failing tests.** Use a multi-thread runtime and `connect(...)`, as in `kan314_measure` (the throwaway from the spec). Publish ticks of 10,000 synthetic `connection_update` lines, built with `wire::ConnectionJson` as in that test, framed by `frame_tick`.
  - `a_reader_that_keeps_up_gets_every_tick_whole`: five ticks; the reader collects `tick_begin`…`tick_end` groups. Every group is complete (10,002 lines) and ticks 1–5 all arrive.
  - `a_slow_reader_gets_only_whole_ticks_and_the_newest_last`: the reader spins 5 µs per line. Every group it gets is complete and the last group is tick 5. After the last tick, the test keeps reading for 1.2 s, so the rate-limited status is flushed; the final `delivery_status.stateTicksSkipped` equals 5 minus the number of groups.
  - `control_events_arrive_while_state_is_behind`: under the 5 µs reader, send `interface_changed` and `capture_config_error` on `tx` in the middle of the run. Both arrive.
  - `a_stuck_reader_holds_at_most_two_ticks`: the reader never reads. The test keeps only a `Weak` to each published `TickState`. After 10 ticks, at most 2 of them still upgrade (the slot's and the writer's).
  - `lines_are_never_split`: inject stream events continuously while a slow reader receives 1,000-row snapshot parts (PR 1: 10,000 `connection_update` lines). Every line the reader gets parses as JSON.
  - `ticks_still_complete_under_constant_stream_load`: keep the stream queue full of `packet` lines for the whole run. Ticks still arrive whole, with at most 64 stream lines between two state lines.
  - `stream_loss_is_reported_to_that_client`: overflow the broadcast queue for one client only. Its `streamEventsDropped` is above 0, and the other client's `delivery_status` never arrives.
- [ ] **Step 2:** Run the tests. Expect them to fail.
- [ ] **Step 3: Implement.** Keep `current: Option<(Arc<TickState>, usize)>`, the tick being written and the next line index, plus `last_written_tick: u64`.
  - Loop on `tokio::select! { biased; ... }` in this order: control input as today; stream `rx.recv()` while fewer than 64 stream lines have been written since the last state line; then, when `current` is set, a branch on `std::future::ready(())` that writes one state line (resetting that count); else `state_rx.changed()`.
  - **Every write happens in a branch body, never as a `select!` future,** as `serve_connection` does today. A body runs to completion, so a line is always written whole with `write_all` and a half-written ~0.5 MB part can't be cancelled and restarted. The select only chooses which line goes next.
  - On picking up a tick T: `skipped += T.saturating_sub(last_written_tick + 1)` when `last_written_tick > 0`.
  - On `Lagged(n)`, add `n` to this client's `dropped` and to the global `relay_lagged_events`.
  - Send `delivery_status` from the same loop, at most once a second, when `(skipped, dropped)` changed.
- [ ] **Step 4:** Run the tests. Expect them to pass. Run the full Rust checks from CLAUDE.md §4.
- [ ] **Step 5:** Commit.

### Task 4: The page's close tombstone, and PR 1 documentation

**Files:**
- Create: `lib/closed-tombstones.ts`
- Modify: `app/page.tsx`, `docs/wire-protocol.md`
- Test: `lib/__tests__/closed-tombstones.test.ts`, a page test

**Interfaces:**
- Produces: `class ClosedTombstones { close(id: string): void; blocks(id: string): boolean; tickComplete(idsInTick: ReadonlySet<string>): void }`. `tickComplete` drops each tombstone whose id the tick doesn't list. At most 4,096 entries; the oldest goes first.

- [ ] **Step 1: Write the failing tests:**
  - **unit:** `close('X')`, then a tick that lists X: `blocks('X')` stays true; a tick without X: false;
  - **page:** `connection_closed(X)`, then a framed tick with `connection_update(X)`: X isn't shown. A later tick without X, then one with X again (reused id): X is shown.
- [ ] **Step 2:** Run them. Expect them to fail.
- [ ] **Step 3:** Implement. In PR 1 the page tracks the ids of the `connection_update` lines between `tick_begin` and `tick_end` to call `tickComplete`.
- [ ] **Step 4:** Document `tick_begin`, `tick_end`, `delivery_status`, `interface_changed.interfaceEpoch`, which events are state and which are stream, and `capture_config` on connect and after lag. Replace the `relayLaggedEvents` and `service_time_update` notes that say a tick can be lost in part.
- [ ] **Step 5:** Run the web and Rust checks. Commit, then open PR 1.

---

## PR 2 — Connections as a tick snapshot

### Task 5: `connections_snapshot` in the agent

**Files:**
- Modify: `capture-agent/src/wire.rs`, `capture-agent/src/main.rs`
- Modify (tests): `capture-agent/tests/replay_compatibility.rs`, `capture-agent/tests/live_loopback.rs`
- Test: `wire.rs`; `main.rs` `delivery_tests`

**Interfaces:**
- Produces:
  - `AgentEvent::ConnectionsSnapshot { tick: u64, part: u32, parts: u32, connections: Vec<ConnectionJson> }`;
  - `const CONNECTIONS_SNAPSHOT_PART_ROWS: usize = 1_000`;
  - `fn connections_snapshot_lines(tick: u64, connections: Vec<ConnectionJson>) -> Vec<String>`.
- Removes: `AgentEvent::ConnectionUpdate`.

- [ ] **Step 1: Write the failing tests** for `connections_snapshot_lines`:
  - 0 rows gives 1 line with `"parts":1,"connections":[]`;
  - 1,000 rows give 1 part;
  - 1,001 rows give 2 parts, of 1,000 and 1;
  - 10,000 rows give 10 parts, numbered 1–10, all with the same `tick`;
  - every line is under 4 MiB for 1,000 worst-case rows (the KAN-131 sizes and a 32-byte process name).
- [ ] **Step 2:** Run the tests. Expect them to fail.
- [ ] **Step 3: Implement.** The tick builds a `Vec<ConnectionJson>` and appends `connections_snapshot_lines(tick, …)` to the state lines, in place of the per-flow `connection_update` lines. Update the two integration tests to read connections from the snapshot parts.
- [ ] **Step 4:** Run the tests and the full Rust checks. Expect them to pass.
- [ ] **Step 5:** Commit.

### Task 6: Tick assembly and the snapshot in TypeScript

**Files:**
- Create: `lib/tick-assembler.ts`
- Modify: `lib/types.ts`, `lib/agent-mapping.ts`, `lib/stream-response.ts` (the enrichment hook)
- Test: `lib/__tests__/tick-assembler.test.ts`, `lib/__tests__/agent-mapping.test.ts`, the `stream-response` tests

**Interfaces:**
- Produces:
  - `mapConnectionsSnapshotEvent(json: unknown): { tick: number; part: number; parts: number; connections: NetworkConnection[] }`;
  - `class TickAssembler { push(event: { type: string }): { stream?: unknown; tick?: CompleteTick } }`, where `CompleteTick = { tick: number; interfaceEpoch: number; agentTimeMs: number; events: unknown[] }`.
- A stream event (any type not in Global Constraints' state list, and not a framing line) comes straight back as `{ stream }` at once, even between `tick_begin` and `tick_end`. It's never held in or discarded with a tick.
- `push` returns `{ tick }` only on the matching `tick_end`. A partial tick is discarded when a new `tick_begin` arrives first. A `tick_end` whose `tick` doesn't match is ignored.

- [ ] **Step 1: Write the failing tests:**
  - a whole tick comes back once, with its events in order;
  - `interface_changed` and `connection_closed` pushed between `tick_begin` and `tick_end` come back at once as `stream`, and aren't in the tick's `events`;
  - a stream event inside a tick that's then discarded still came back;
  - a tick missing `tick_end` and followed by a new `tick_begin` is never returned;
  - a mismatched `tick_end` returns nothing;
  - the mapper rejects a part with `part > parts`, or with `parts < 1`;
  - **the enrichment hook:** with background enrichment on, one `connections_snapshot` part calls `notifyObservedConnections` once, with every `{ id, remoteAddr }` in it.
- [ ] **Step 2:** Run `npx vitest run` on these files. Expect them to fail.
- [ ] **Step 3:** Implement. Move the hook in `stream-response.ts` from `connection_update` to `connections_snapshot`.
- [ ] **Step 4:** Run the tests. Expect them to pass.
- [ ] **Step 5:** Commit.

### Task 7: The page applies whole ticks

**Files:**
- Modify: `app/page.tsx`, `components/ConnectionsView.tsx` (the "showing N of M live" line)
- Modify (tests): `e2e/fake-agent.ts`, plus the e2e specs that send or assert `connection_update`: `smoke`, `tcp-graphs`, `follow-stream-real`, `flow-ladder`
- Test: `lib/__tests__/page-tick-apply.test.tsx`, a new page test using `helpers/page-harness.ts`

**Interfaces:**
- Consumes: `TickAssembler` and `mapConnectionsSnapshotEvent`.
- The page sends every event through a `TickAssembler`. On a complete tick it applies all of the tick's events in one React batch. The connection list becomes the snapshot's rows, minus ids blocked by `ClosedTombstones` (Task 4), carrying `enrichment`, `remoteHostname` and the GeoIP fields across by `id` from the previous list. `connection_closed` still removes a row at once.
- `connectionBufferLimit` limits only what is displayed. The view shows "showing {limit} of {N} live" when N is greater.

- [ ] **Step 1: Write the failing tests:**
  - **partial tick:** parts 1 of 2 followed by a new `tick_begin` leaves the list unchanged;
  - **closed connection:** a connection missing from the next complete tick disappears;
  - **empty tick:** an empty one-part snapshot empties the list;
  - **enrichment kept:** an enriched connection keeps its org after the next tick;
  - **display limit:** with a limit of 200 and 250 rows, 200 are shown with "showing 200 of 250 live", and none of the other 50 are treated as closed;
  - **immediate close:** `connection_closed` still removes a row at once.
- [ ] **Step 2:** Run the tests. Expect them to fail.
- [ ] **Step 3:** Implement. Update `e2e/fake-agent.ts` to send framed ticks with `connections_snapshot`, and update the e2e assertions.
- [ ] **Step 4:** Run `npx vitest run`, `tsc`, lint, and `npx playwright test`. Expect them to pass.
- [ ] **Step 5:** Commit, update `docs/wire-protocol.md` (remove `connection_update`, add `connections_snapshot`), and open PR 2.

---

## PR 3 — The relay bounds each tab

### Task 8: Per-tab delivery

**Files:**
- Create: `lib/tab-delivery.ts`
- Modify: `lib/stream-response.ts`
- Test: `lib/__tests__/tab-delivery.test.ts`, the `stream-response` tests

**Interfaces:**
- Produces:
  - `class TabDelivery { constructor(send: (event: unknown) => void); offerTick(tick: CompleteTick): void; offerStream(event: unknown): void; pump(room: number): void; status(agent?: DeliveryCounts): DeliveryStatusEvent }`;
  - `const MAX_TAB_STREAM_EVENTS = 1024`.
- **Ticks:** a tick that has started going to the tab is always finished. `offerTick` keeps only the newest tick not yet started, and counts every one it replaces as skipped. A tab holds at most two ticks.
- **Stream events:** `offerStream` drops the oldest event over 1,024, and counts each drop.
- **Sending:** `pump` is called from the `ReadableStream`'s `pull` and whenever something new is offered, while `desiredSize > 0`. It sends queued stream events first, at most 64 between two tick events, then the tick's events in order.
- **The relay's `delivery_status`:** the agent's `delivery_status` is never forwarded as is. Each tab records the agent counts current when it opened as a baseline. Its own status reports its own counts plus the agent's increase since that baseline. When the relay reconnects to the agent, whose counts restart at 0, the tab adds the last counts from the old connection to an offset first, so the tab's numbers never go down. `sinceMs` is the tab's start. A status is sent whenever the sum changes.

- [ ] **Step 1: Write the failing tests:**
  - **no reads:** a tab that never reads, offered 50 ticks and 5,000 stream events, holds 1 tick and 1,024 stream events. Its status shows 49 ticks skipped and 3,976 stream events dropped;
  - **partly sent:** tick 1 is 4 parts into sending when ticks 2 and 3 arrive. The tab gets all of tick 1, then tick 3, with 1 skipped;
  - **constant stream:** with stream events always queued, ticks still go out, with at most 64 stream events between two tick events;
  - **reconnect:** a tick half-assembled when the agent disconnects is never sent to the tab;
  - **baseline:** the agent had lost 1,840 events before the tab opened. The tab's first status shows 0. After a relay reconnect, the agent counts restart at 0 and the tab's counts don't go down;
  - **no agent loss:** a reading tab with no agent loss gets a status only when the relay drops something;
  - **independent tabs:** two tabs, one slow, don't affect each other's counts;
  - **incomplete tick:** a tick without its `tick_end` never reaches a tab. The `TickAssembler` sits in front of `TabDelivery`.
- [ ] **Step 2:** Run the tests. Expect them to fail.
- [ ] **Step 3:** Implement. Wire it into `stream-response.ts`, keeping the existing gating: decrypted payloads, correlated replies.
- [ ] **Step 4:** Run the web checks. Expect them to pass.
- [ ] **Step 5:** Commit, then open PR 3.

---

## PR 4 — UI and docs

### Task 9: Stale marker, interface epoch, banner, histogram gaps

**Files:**
- Modify:
  - `app/page.tsx`;
  - `components/ConnectionsView.tsx`, `components/EndpointsView.tsx`, `components/DashboardView.tsx`;
  - `lib/bandwidth-history.ts`.
- Test:
  - new page tests (`helpers/page-harness.ts`, fake timers);
  - `lib/__tests__/bandwidth-history.test.ts`.

**Interfaces:**
- The history type becomes `(number | null)[]`; `null` is a gap. `appendBandwidthSample(history, sample, skipped = 0)` appends `Math.min(skipped, 59)` nulls before the sample and keeps the last 60 entries. The histogram draws a gap as an empty slot, not as a zero-height bar with a tooltip.
- The page keeps:
  - `lastCompleteTickAt`: the browser clock when the last complete tick arrived;
  - `lastTick`: that tick's number;
  - `interfaceEpoch`: the highest epoch seen.
- **Agent connection boundary.** The relay reconnects to the agent without closing the tab (`lib/agent-client.ts` `disconnect`, then `connection_status`), and a restarted agent starts its epoch and tick counters at 0 again. On `connection_status` with `connected: false`, the page resets `interfaceEpoch`, `lastTick` and its `TickAssembler`, and keeps its close tombstones. The relay resets each tab's `TickAssembler` and held ticks on the same boundary (Task 8 already offsets the loss counts there).

- [ ] **Step 1: Write the failing tests:**
  - **stale marker:** no complete tick for 5,001 ms shows "not updating" on Connections, Hosts and Dashboard. The next complete tick clears it;
  - **slow but live:** a tick arriving every 4 s with skips doesn't show the marker;
  - **interface switch:** `interface_changed` with epoch 1 sets Connections and Hosts to "loading". A later tick with epoch 0 is ignored, and one with epoch 1 is applied;
  - **banner:** a `delivery_status` with new loss shows the per-tab banner, naming the data affected. It clears 10 s after the last increase;
  - **agent restart:** apply a tick with epoch 1, then `connection_status` disconnected and connected, then a tick with epoch 0 and tick 1: it is applied, and no histogram gap is added for the counter going backwards;
  - **histogram gaps:** tick 5 followed by tick 8 adds two gaps, then the sample; a jump of 10,000 ticks gives 59 gaps and the sample, never a larger array.
- [ ] **Step 2:** Run the tests. Expect them to fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the web checks. Expect them to pass.
- [ ] **Step 5:** Commit.

### Task 10: Docs and real-agent check

**Files:**
- Modify: `docs/wire-protocol.md`, `docs/troubleshooting.md` ("capture degraded"), `docs/security.md` (bounded memory per client and per tab).

- [ ] **Step 1:** Update the docs to match the behaviour.
- [ ] **Step 2: Real-agent check.** Build a replay of at least 10,000 concurrent flows with the existing `capture-agent/tests/fixtures/replay_capture.rs` helpers, written to a temporary file outside the repo. Run the agent with `REPLAY_FILE` and `REPLAY_SPEED=realtime`, and a dev server on a spare port. This needs port 9990 free, so ask James before stopping any agent he's running.
- [ ] **Step 3: Record the results** in the PR:
  - the ticks received and skipped in a browser tab;
  - the relay's resident memory with one tab paused (DevTools "pause script execution") for 60 s, before and after;
  - that the Connections list matches the agent's live count.
- [ ] **Step 4:** Commit, then open PR 4. After it merges, close KAN-314 in Jira with a link to all four PRs.
