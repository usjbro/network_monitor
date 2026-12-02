# Event Delivery on Busy Links — Design Spec

**Issue:** KAN-314 — "Agent event queue drops per-flow and snapshot events on busy links, and the UI can show stale rows as current"
**Status:** Draft for James's approval. No code until the "Decisions" below are approved in chat. Every wire change here is ask-first (CLAUDE.md §6).

## Problem

The agent sends every event to every connected client through one `broadcast::channel::<String>(1024)` (`capture-agent/src/main.rs`). If a reader falls behind by more than 1,024 lines, the oldest unread lines are dropped (`RecvError::Lagged`), and `relay_lagged_events` counts them for all clients together.

Each one-second tick sends lines in this order:
1. `service_time_update`;
2. one `connection_update` per live flow;
3. one `connection_closed` per flow evicted that tick;
4. `layer_update`, `protocol_tree`, `capture_stats`, any `io_buckets`, `system_stats`;
5. `endpoint_rollup` and `conversation_rollup` (moved to the end by KAN-131).

`MAX_FLOWS` defaults to 10,000 (`flow::DEFAULT_MAX_FLOWS`), so a tick can be more than 10,000 lines.

There is normally one agent client: the Node relay (`lib/agent-client.ts`), shared by every browser tab. The relay hands each event to every tab's SSE stream with `controller.enqueue` (`lib/stream-response.ts`) and never checks `desiredSize`. As a result:

- **A slow tab buffers without limit in the relay.** Nothing is dropped for it, and relay memory grows. This is from reading the code; it wasn't measured.
- **The page does one React state update per `connection_update`** (`app/page.tsx`), which is 10,000 a tick at the default limit.
- **A lost `connection_closed` leaves a dead row on screen.** It stays until the page reloads or the buffer limit pushes it out.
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

**State events: one latest-value slot.**
- The tick encodes its state lines once and publishes them as one `Arc<TickState>` (the tick number plus the lines in order) into a `tokio::sync::watch` channel.
- `serve_connection` writes a tick's lines in order. If newer ticks arrive while it's writing, it finishes the current tick and then jumps to the newest. Each tick it never writes is counted as skipped for that client.
- Memory per client is one `Arc` reference, because every client shares the encoded tick. Total agent memory for state is at most two ticks: the one being written and the newest.

**Stream events: unchanged.** They stay on the broadcast queue with its 1,024-line limit. Lag is counted per connection as well as globally, and reported to that client (§4).

### 2. Connections as a tick snapshot

`connection_update` and `connection_closed` are replaced by **`connections_snapshot`**, a state event: the complete live connection set for that tick, in parts.

```json
{ "type": "connections_snapshot", "tick": 1234, "part": 1, "parts": 10, "connections": [ ...up to 1,000 ConnectionJson... ] }
```

- At 1,000 rows of about 500 bytes, a part is about 0.5 MB, well under the relay's 16 MiB line limit and the 4 MiB that KAN-131 keeps rollup lines under. 10,000 flows make 10 parts.
- **A client replaces its connection list only after it has all `parts` of one `tick`.** Parts from an older tick are discarded once a newer one starts. A connection missing from the snapshot has closed, so a lost close can't leave a dead row.
- The agent's internal cleanup that runs on close (decrypt state and similar) doesn't change; only the wire event does.
- The page swaps the list once per tick instead of 10,000 times. Enrichment and GeoIP results attached to a connection are carried across by id, as `connection_update` already requires.

### 3. The relay: the same two classes per tab

- **State events:** each SSE tab keeps the newest complete tick, by reference, and sends it when the stream has room (`desiredSize > 0`). Older ticks it hasn't sent are skipped and counted.
- **Stream events:** at most 1,024 events per tab are queued; the oldest are dropped and counted.
- Memory per tab is one tick plus 1,024 stream events, and the tick is shared with other tabs.

### 4. Per-client loss signal

The agent sends a **`delivery_status`** event to each client, at most once a second and only when something changed:

```json
{ "type": "delivery_status", "stateTicksSkipped": 3, "streamEventsDropped": 1840, "sinceMs": 1790400000000 }
```

The relay adds its own per-tab counts before forwarding it to each tab.

`capture_stats.relayLaggedEvents` stays for compatibility, and is documented as the sum over all clients.

### 5. UI

- **Banner:** the "capture degraded" banner shows this tab's own `delivery_status`. It names the data affected: "live packets/findings dropped", or "N updates skipped; the tables show the newest complete tick". It clears after 10 s with no new loss.
- **Stale marker:** when no state tick has arrived for more than 3 s (three ticks), the Connections, Hosts and Dashboard views show "not updating — last update N s ago", and the rows are greyed instead of looking live.
- **Interface switch:** `interface_changed` sets the Connections and Hosts tables to "loading" until the first tick for the new interface arrives, in the same way the bandwidth history is already cleared on `interface_changed`.

## Wire changes (ask-first)

| Change | Kind |
|---|---|
| `connections_snapshot` | new event; replaces `connection_update` and `connection_closed` |
| `delivery_status` | new event, sent per client |
| `connection_update`, `connection_closed` | removed (Decision 2) |
| State events | same content, delivered as latest-value |

`docs/wire-protocol.md`, `docs/troubleshooting.md` ("capture degraded") and `docs/security.md` (bounded memory per client) change with the code. The Rust and TypeScript contracts change together. The macOS app is a WebView over the same page and needs no change.

## Tests (acceptance)

- **Agent:** at `MAX_FLOWS` = 10,000 with every flow live, ticks are driven through `serve_connection`:
  - a reader that keeps up (as in the measurement above) gets every tick complete;
  - a reader at 5 µs per line gets only complete ticks, the newest one last, and `stateTicksSkipped` equal to the ticks it missed;
  - a stuck reader holds at most two ticks in memory.
- **Relay:** a tab that doesn't read stays bounded (one tick plus 1,024 stream events), and its counts appear in its own `delivery_status`. Another tab is unaffected.
- **Page:**
  - a partial snapshot doesn't replace the list;
  - a connection missing from a snapshot disappears;
  - the stale marker appears after 3 s without a tick and clears on the next one;
  - `interface_changed` clears the Hosts tables;
  - the banner is per tab and clears.
- **Real agent:** a browser check with a replay of at least 10,000 concurrent flows, recording before/after delivery and per-tab memory.

## Decisions for James

1. **Delivery classes:** state events through a latest-value slot (§1), stream events stay on the broadcast queue. *Recommended.*
2. **Connections:** `connections_snapshot` in parts of 1,000, replacing `connection_update` and `connection_closed` outright (§2), with no compatibility period. The only consumers are in this repo: the page, the relay and the `osi-mon` CLI, which doesn't read them. *Recommended.*
3. **Relay bounds:** the newest tick plus 1,024 stream events per tab (§3). *Recommended.*
4. **Timing:** a stale marker after 3 s without a state tick, and a loss banner that clears after 10 s without new loss (§5). *Recommended.*
5. **Feature flag:** none. This changes how existing data is delivered rather than adding a feature, and running both delivery paths would double the test surface. Standing Rule 6 would otherwise call for a flag, so this needs your explicit approval. *Recommended: no flag.*

## Plan outline

After approval, a plan goes under `docs/superpowers/plans/`. Each part is its own PR:

1. Agent: the latest-value state slot and per-client `delivery_status`. The existing events are unchanged except for delivery.
2. Agent and TypeScript: `connections_snapshot`, replacing `connection_update` and `connection_closed`, with the page applying whole ticks.
3. Relay: per-tab bounds and counts.
4. UI: the stale marker, clearing on `interface_changed`, and the per-tab banner. Docs.
