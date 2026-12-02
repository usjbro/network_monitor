# Event Delivery on Busy Links — Design Spec

**Issue:** KAN-314 — "Agent event queue drops per-flow and snapshot events on busy links, and the UI can show stale rows as current"
**Status:** James approved all six recommendations in "Decisions" in chat on 2026-12-02, including the wire changes and no feature flag. The implementation plan follows in its own PR.

## Problem

The agent sends every event to every connected client through one `broadcast::channel::<String>(1024)` (`capture-agent/src/main.rs`). If a reader falls behind by more than 1,024 lines, the oldest unread lines are dropped (`RecvError::Lagged`), and `relay_lagged_events` counts them for all clients together.

Each one-second tick sends lines in this order:
1. `service_time_update`;
2. one `connection_update` per live flow;
3. one `connection_closed` per flow evicted that tick. `connection_closed` is also sent immediately from the packet path when a flow ends (`observe_result.closed_connection_id`), and once for every flow on an interface switch (`ft.reset`);
4. `layer_update`, `protocol_tree`, `capture_stats`, any `io_buckets`, `system_stats`;
5. `endpoint_rollup` and `conversation_rollup` (moved to the end by KAN-131).

`MAX_FLOWS` defaults to 10,000 (`flow::DEFAULT_MAX_FLOWS`), so a tick can be more than 10,000 lines.

There is normally one agent client: the Node relay (`lib/agent-client.ts`), shared by every browser tab. The relay hands each event to every tab's SSE stream with `controller.enqueue` (`lib/stream-response.ts`) and never checks `desiredSize`. As a result:

- **A slow tab buffers without limit in the relay.** Nothing is dropped for it, and relay memory grows. This is from reading the code; it wasn't measured.
- **The page does one React state update per `connection_update`** (`app/page.tsx`), which is 10,000 a tick at the default limit.
- **A lost `connection_closed` leaves a dead row on screen.** It stays until the page reloads or the connection list's display limit (200 by default) pushes it out.
- **`interface_changed` doesn't clear the Hosts tables,** and nothing marks a table that has stopped updating.
- **The "capture degraded" banner** counts losses for all clients together and never clears.

## Measurements

These came from a throwaway test that was not committed; the patch is kept outside the repo.

**Setup:**
- One tick's burst went through the real `serve_connection` and a 1,024-slot broadcast, over a 64 KiB in-process pipe, to one reader.
- Each `connection_update` was built with the real `wire::ConnectionJson` and `encode_event`. A typical IPv4 TLS row is 498 bytes.
- The rollup lines were filler of KAN-131's row sizes at 1,000 rows.
- Five ticks, one second apart, on a multi-thread tokio runtime in a release build.
- Apple M3, 8 cores, rustc 1.98.0. Not run on Linux or against live traffic.
- For a slower reader, the reader spun for a fixed time on each line.

The relay's own per-line cost, measured separately in Node 26.12.1 (`JSON.parse`, then the SSE `JSON.stringify` and encode), is about **1.5–2 µs per line**.

**Burst send time on the agent side** (one tick of `connection_update` lines, including encoding):

| Live flows | Burst |
|---|---|
| 1,000 | 2.6–3.7 ms |
| 2,000 | 4.4–7.1 ms |
| 5,000 | 11.8–14.3 ms |
| 10,000 | 18.3–26.6 ms |

**Delivered to one reader, out of five ticks:**

| Live flows | Reader cost per line | `connection_update` delivered | Rollups (sent last) |
|---|---|---|---|
| 500–10,000 | none (in-process) | 100% | 5/5 |
| 1,000 | 5 or 20 µs | 100% | 5/5 |
| 2,000 | 5 µs | 73.0% | 5/5 |
| 2,000 | 20 µs | 58.9% | 5/5 |
| 5,000 | 5 µs | 32.4% | 5/5 |
| 10,000 | 2 µs (about the relay's cost) | 32.3% | 5/5 |
| 10,000 | 5 µs | 23.4% | 5/5 |

**What the measurements show:**

- **Loss starts once one tick's burst exceeds the 1,024-slot queue plus what the reader drains during the burst.** At the default `MAX_FLOWS`, a reader running at the relay's own speed loses about two-thirds of the `connection_update` lines.
- **Rollups survive only because they're sent last,** and a lagging reader drops the oldest lines first. Any line sent early in the tick is at risk.
- **KAN-131's raw-client run** (0 of each rollup at 5,000 flows, with rollups sent first) agrees with this.

## Goals

1. At the default `MAX_FLOWS`, with every flow live, a client that keeps up receives every tick's state complete. A client that doesn't keep up skips whole ticks and always ends up with the latest complete state, never a mix.
2. A lost close can't leave a dead row. No view shows data from a previous interface, or data that has stopped updating, as current.
3. Memory per slow client is bounded and documented, in both the agent and the relay.
4. The loss signal is per client and names the data affected.

**Out of scope:**
- Reducing bytes per tick. 10,000 rows is about 5 MB per tab per second, the same as today. A top-N for connections, like KAN-131's for hosts, would be a separate issue.
- Changing `MAX_FLOWS`.
- Fleet mode.

## Design

### 1. Two delivery classes in the agent

**State events** describe "what is true now". Each tick replaces the last, so a client only needs the newest:
- the connection list;
- `endpoint_rollup` and `conversation_rollup`;
- `layer_update`, `protocol_tree`, `capture_stats`, `system_stats`, `service_time_update`.

**Stream events** are individual occurrences that can't be replaced by a later one:
- `packet`, `finding`, `decrypted_payload`, `io_buckets`;
- `traceroute_hop`, capture-file, interface and config events, `interface_changed`.

Every state event was checked field by field, and each one is a whole replaceable snapshot, so skipping a tick loses nothing a later tick doesn't carry:
- **Cumulative counters:** `capture_stats`, `protocol_tree`, and the `service_time_update` counts. Its percentiles cover a window of recent samples.
- **This tick's rates next to cumulative totals:** `layer_update`, the rollups and `system_stats`. One exception: the Dashboard histogram appends one sample for each `system_stats` it receives. A skipped tick is therefore a missing histogram sample, and the histogram has to show that as a gap rather than silently joining the samples either side of it (§5).
- **`io_buckets` stays a stream event,** because each bucket is a delta.

**Tick framing.** A tick's state lines are wrapped between two new lines, so the relay and the page can tell where a tick starts and ends without any change to the existing events:

```json
{ "type": "tick_begin", "tick": 1234, "interfaceEpoch": 3, "agentTimeMs": 1790400000000 }
... this tick's state lines, in today's order ...
{ "type": "tick_end", "tick": 1234 }
```

A tick counts as complete only once its `tick_end` arrives. A partly received tick is discarded, never shown.

**Interface epoch.** `interfaceEpoch` goes up by one on each successful interface switch, and `interface_changed` carries it too (a new field). Once a client has seen `interface_changed` with epoch E, it ignores any tick whose epoch is below E. Without this, a tick built before the switch, delivered on the other channel after `interface_changed`, would be taken as the first tick for the new interface.

**State events: one latest-value slot.**
- The tick encodes its framed state lines once and publishes them as one `Arc<TickState>` into a `tokio::sync::watch` channel.
- `serve_connection` writes a tick's lines in order. If newer ticks arrive while it's writing, it finishes the current tick and then jumps to the newest. Each tick it never writes is counted as skipped for that client.
- Memory per client is one `Arc` reference, because every client shares the encoded tick. Total agent memory for state is at most two ticks: the one being written and the newest.

**Stream events.** These stay on the broadcast queue with its 1,024-line limit. Lag is counted per connection as well as globally, and reported to that client (§4).

**Fairness between the two.** One task writes both classes to a client, so a long tick must not stop it draining the stream queue. Stream events go first:
- the writer sends every pending stream line before each state line it writes;
- a state line is at most one `connections_snapshot` part (about 0.5 MB), so stream events wait for at most one part.

The control and config events (`interface_changed`, `capture_config_error`, `interface_error`, capture-file events) are stream events, and the acceptance tests cover them under a slow reader.

### 2. Connections as a tick snapshot

`connection_update` is replaced by **`connections_snapshot`**, a state event: the complete live connection set for that tick, in parts. `connection_closed` stays, as a stream event: the immediate close from the packet path, from an interface reset and from tick eviction. It removes a row at once instead of up to a second later. The snapshot is the authority, so a lost close is corrected by the next complete tick.

```json
{ "type": "connections_snapshot", "tick": 1234, "part": 1, "parts": 10, "connections": [ ...up to 1,000 ConnectionJson... ] }
```

- `parts` is `max(1, ceil(n / 1,000))`. With no live connections, the tick still sends one part with an empty `connections` array, so an empty list replaces the old one.
- At 1,000 rows of about 500 bytes, a part is about 0.5 MB, well under the relay's 16 MiB line limit and the 4 MiB that KAN-131 keeps rollup lines under. 10,000 flows make 10 parts.
- **A client replaces its connection list only after it has all `parts` of one `tick`.** Parts from an older tick are discarded once a newer one starts. A connection missing from the snapshot has closed, so a lost close can't leave a dead row.
- The agent's internal cleanup on close (`remove_decrypt_connection` and similar) doesn't change. It runs on all three close paths, as today.
- The page swaps the list once per tick instead of 10,000 times. Enrichment and GeoIP results attached to a connection are carried across by id, as `connection_update` already requires.
- **Display limit.** The connection list's limit (`buffer conn`, 200 by default) becomes a display limit on the snapshot, and the view says "showing 200 of N live". Rows past the limit aren't treated as closed.
- **Background enrichment.** The relay's hook (`lib/stream-response.ts`, today keyed on `connection_update`) moves to `connections_snapshot`. It passes the tick's connections to `notifyObservedConnections` in one call.

### 3. The relay: the same two classes per tab

- **State events:** the relay groups the lines from `tick_begin` to `tick_end` into one tick. Each SSE tab keeps the newest complete tick, by reference, and sends it when the stream has room (`desiredSize > 0`). Older ticks it hasn't sent are skipped and counted.
- **Stream events:** at most 1,024 events per tab are queued; the oldest are dropped and counted.
- Memory per tab is one tick plus 1,024 stream events, and the tick is shared with other tabs.

### 4. Per-client loss signal

Each hop reports its own losses to the next hop, in a **`delivery_status`** event:

```json
{ "type": "delivery_status", "stateTicksSkipped": 3, "streamEventsDropped": 1840, "sinceMs": 1790400000000 }
```

- **Counts are cumulative since `sinceMs`,** when that hop's connection started. A client finds new loss by comparing with the last value it saw.
- **The agent sends one to each client,** at most once a second and only when a count changed.
- **The relay sends one to each tab** whenever either count changes: its own per-tab skips and drops added to the latest agent counts. A tab therefore hears about losses that happen only in the relay, even if the agent lost nothing.

`capture_stats.relayLaggedEvents` stays for compatibility, and is documented as the sum over all clients.

### 5. UI

- **Banner:** the "capture degraded" banner shows this tab's own `delivery_status`. It names the data affected: "live packets/findings dropped", or "N updates skipped; the tables show the newest complete tick". It clears after 10 s with no new loss.
- **Stale marker:** when no complete tick has arrived for more than 5 s, the Connections, Hosts and Dashboard views show "not updating — last update N s ago", and the rows are greyed instead of looking live. A tab that is receiving ticks but skipping some isn't stale. Its tables are current as of the newest complete tick, and the skips show in the banner instead. That keeps the marker from flickering on a slow tab that still gets a complete tick every few seconds.
- **Histogram gaps:** when `tick_begin.tick` jumps by more than one, the bandwidth histogram records the skipped ticks as gaps, not as joined-up samples.
- **Interface switch:** `interface_changed` sets the Connections and Hosts tables to "loading" until the first complete tick whose `interfaceEpoch` matches the new interface, in the same way the bandwidth history is already cleared on `interface_changed`.

## Alternatives considered

- **A bigger broadcast queue** (for example 16,384 lines). Loss would start at a higher flow count, but a slow client would still lose part of a tick. The agent would hold more lines in memory even with no client connected, because `main.rs` keeps an unread receiver. Rejected: it moves the limit without fixing what a client sees.
- **One `connection_update` batch line per tick, still on the broadcast queue.** This cuts the line count, but a lost batch still loses connections and closes. It's also as large as a snapshot without a snapshot's replace-the-whole-list behaviour. Rejected in favour of a snapshot, which fixes dead rows as well.
- **Backpressure from client to agent** (the agent waits for the slowest client). This guarantees delivery but lets one stuck tab stall the tick, and with it every other client and the flow table lock. Rejected.
- **A sequence number on every existing state event** instead of `tick_begin`/`tick_end`. This changes seven event shapes instead of adding two lines. Rejected (Decision 6).

## Wire changes (ask-first)

| Change | Kind |
|---|---|
| `connections_snapshot` | new event; replaces `connection_update` |
| `tick_begin`, `tick_end` | new events; frame each tick's state lines |
| `interface_changed.interfaceEpoch` | new field |
| `delivery_status` | new event, sent per client by the agent and per tab by the relay |
| `connection_update` | removed (Decision 2) |
| `connection_closed` | unchanged; a stream event |
| State events | same content; delivered as latest-value, inside the tick framing |

`docs/wire-protocol.md`, `docs/troubleshooting.md` ("capture degraded") and `docs/security.md` (bounded memory per client) change with the code. The Rust and TypeScript contracts change together. The macOS app is a WebView over the same page and needs no change. Tests that assert on `connection_update` move to `connections_snapshot`:
- Rust: `capture-agent/tests/replay_compatibility.rs`, `live_loopback.rs`;
- e2e: `smoke`, `tcp-graphs`, `follow-stream-real`, `flow-ladder`.

## Tests (acceptance)

- **Agent:** at `MAX_FLOWS` = 10,000 with every flow live, ticks are driven through `serve_connection`:
  - a reader that keeps up (as in the measurement above) gets every tick complete;
  - a reader at 5 µs per line gets only complete ticks, the newest one last, and `stateTicksSkipped` equal to the ticks it missed;
  - a stuck reader holds at most two ticks in memory;
  - under the 5 µs reader, every `interface_changed` and `capture_config_error` sent during the run arrives;
  - a tick with no live connections sends one empty part.
- **Relay:**
  - a tab that doesn't read stays bounded (one tick plus 1,024 stream events);
  - its counts appear in its own `delivery_status`, even when the agent lost nothing;
  - another tab is unaffected;
  - a tick without its `tick_end` is never sent to a tab;
  - background enrichment still queues lookups from `connections_snapshot`.
- **Page:**
  - a partial snapshot doesn't replace the list;
  - a connection missing from a snapshot disappears;
  - the stale marker appears after 3 s without a tick and clears on the next one;
  - `interface_changed` clears the Hosts tables, and a tick from an older `interfaceEpoch` that arrives afterwards is ignored;
  - the display limit shows "showing 200 of N" and doesn't drop the other rows as closed;
  - skipped ticks show as histogram gaps;
  - the banner is per tab and clears.
- **Real agent:** a browser check with a replay of at least 10,000 concurrent flows, recording before/after delivery and per-tab memory.

## Decisions for James

1. **Delivery classes:** state events through a latest-value slot (§1), stream events stay on the broadcast queue. *Recommended.*
2. **Connections:** `connections_snapshot` in parts of 1,000 (always at least one), replacing `connection_update` outright (§2), with no compatibility period. `connection_closed` stays, for immediate removal. Every consumer is in this repo: the page, the relay's enrichment hook and the tests listed above. The `osi-mon` CLI doesn't read either event. *Recommended.*
3. **Relay bounds:** the newest tick plus 1,024 stream events per tab (§3). *Recommended.*
4. **Timing:** a stale marker after 5 s without a complete tick, and a loss banner that clears after 10 s without new loss (§5). *Recommended.*
5. **Feature flag:** none. This changes how existing data is delivered rather than adding a feature, and running both delivery paths would double the test surface. Standing Rule 6 would otherwise call for a flag, so this needs your explicit approval. *Recommended: no flag.*
6. **Tick framing and interface epoch:** `tick_begin`/`tick_end` lines around each tick, and an `interfaceEpoch` on `tick_begin` and `interface_changed` (§1), rather than adding tick fields to every existing state event. *Recommended.*

## Plan outline

After approval, a plan goes under `docs/superpowers/plans/`. Each part is its own PR:

1. Agent: tick framing, the interface epoch, the latest-value state slot with stream-first fairness, and per-client `delivery_status`. The existing events are unchanged except for delivery.
2. Agent and TypeScript: `connections_snapshot`, replacing `connection_update` and `connection_closed`, with the page applying whole ticks.
3. Relay: per-tab bounds and counts.
4. UI: the stale marker, clearing on `interface_changed`, and the per-tab banner. Docs.
