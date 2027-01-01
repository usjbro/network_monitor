# Wire Protocol Reference

The contract between `capture-agent` (Rust, producer) and the Next.js relay (TypeScript, consumer). There is no compiler check across this boundary — if you change one side, you must change the other. Source of truth: `capture-agent/src/wire.rs` (Rust) and `lib/agent-mapping.ts` / `lib/types.ts` (TypeScript).

## Transport

- Newline-delimited JSON (NDJSON) over a plain TCP socket, `127.0.0.1:9990`.
- **Agent → relay**: one JSON object per line, each tagged with a `"type"` field.
- **Relay → agent**: authentication followed by control messages, same NDJSON framing, on the same connection.
- **Strict framing after authentication (JAM-175)**: the agent closes the connection on the first relay → agent line that is not a JSON object. Blank lines and JSON objects it can't decode (unknown `type`, missing or mistyped field) are skipped, and the connection stays open. The strict rule blocks cross-protocol requests: a browser `fetch` POST to `127.0.0.1:9990` sends an HTTP request line first, so the agent hangs up before reading the JSON body lines that would otherwise run as control messages. See `wire::classify_control_line`.
- **Control line cap (KAN-110 Task 3a)**: after authentication, each relay → agent line is at most 128 KiB (131,072 bytes) including its LF (`control_line::MAX_CONTROL_LINE_BYTES`). The cap is checked before the read buffer grows, so a longer line is never held. A line over the cap, terminated or not, closes the connection without being parsed or logged. The largest current control is `set_io_series` at its bounds: 8 series of 2,048-unit filters, written as six-byte JSON escapes, comes to about 99 KB, so it fits. The plan's 32 KiB would have refused legitimate non-ASCII filter sets. A final line at EOF without an LF is still read, as before, and counts its missing LF against the cap. A trailing CR is stripped, as before. A line that is not UTF-8 also closes the connection, as before. The cap bounds the line buffer (each connection also holds its 8 KiB read buffer), not the cost of parsing an accepted line, and there is still no per-line or idle timeout on an authenticated connection.
- All field names are `camelCase` on the wire (Rust uses `#[serde(rename_all = "camelCase")]`), matching the TypeScript field names exactly — no translation layer.

## Socket authentication (JAM-184)

The relay's connection, which carries both the event feed and controls, requires possession of a fresh per-launch control credential. This Unix-only handoff uses `$HOME/.network-monitor/agent-control-token` by default; set the same absolute `AGENT_TOKEN_FILE` path in both processes to override it. The agent generates 32 random bytes each launch and atomically publishes 64 lowercase hex characters plus LF only after binding successfully. Its immediate parent must be a real, current-UID directory with mode 0700; the credential must be a current-UID regular file with mode 0600 and exactly one hard link. Immediate-parent/final-file symlinks are rejected; platform ancestor aliases such as macOS `/var` are resolved. Agent publication is directory-FD anchored; relay validation and reading use one no-follow file FD.

The first client line is `{"type":"authenticate","token":"<64 lowercase hex characters>"}`. No extra fields are accepted. The first line, including LF, is bounded to 256 bytes and an absolute 5-second deadline. Missing/wrong credentials, a control-first message, non-JSON input, EOF or timeout close the connection before any feed subscription or control processing. Successful authentication produces `{"type":"authenticated"}` plus LF, written within a further 5 seconds before feed/control access. Coalesced bytes after the first LF remain available to normal parsing; the 256-byte cap does not apply to the larger following command/event. Strict framing below applies to controls after authentication.

There are separate budgets of 16 pending and 64 authenticated connections. Excess peers close; existing authenticated sessions remain served when pending admission fills. These limits do not guarantee admission of a new relay during a local flood. The relay reads the credential afresh on every attempt, sends authentication first, and reports connected/allows controls only after the exact acknowledgement. Pre-auth controls are dropped. Handshake messages never enter browser/SSE events. A rotated/stale credential may briefly cause a generic handshake failure during restart; normal reconnect loads the replacement.

Publication failure exits non-zero before entering the accept loop, with a credential-path diagnostic. Missing/unsafe relay credentials or handshake failure produce deduplicated server-side reasons and disconnected UI state. When the credential guard is dropped it removes only its own file identity. The agent does not install a signal handler: normal Ctrl-C/SIGTERM, abrupt termination or a crash can leave a stale private file, replaced on the next successful launch. Do not print or copy tokens into command arguments. Direct socket consumers must implement this handshake; `bin/osi-inspect.js` continues to use relay HTTP routes.

This protects the direct agent socket. Same-UID programs can read the credential, the ACK is not cryptographic server authentication, and the relay HTTP routes still lack caller authentication (JAM-196). See [security.md](security.md).

### Feed credential (KAN-447)

Behind `AGENT_FEED_CREDENTIAL=1` (exactly `1`; off by default) the agent publishes a second per-launch credential for the query service's read-only feed. Off, nothing below exists and every connection is unchanged. The relay never uses this credential.

- **Location:** `<root>/feed/agent-feed-token`, where `<root>` is `NETMON_QUERY_ROOT` (absolute) or the default `/var/lib/network-monitor` (Linux) or `/Library/Application Support/NetworkMonitor` (macOS). The agent never creates `feed/`; the installer does.
- **Policy:** `feed/` is owned by the agent's UID, its group is exactly the query group (`NETMON_QUERY_GROUP`, default `netmon-query`), mode exactly 2750; the token is a regular file with the same owner and group, mode exactly 0640 and one hard link. The directory is setgid so the new file takes its group: the agent's user isn't in that group and couldn't change the file's group itself. Symlinks are refused as for the control token. Every member of the group can read the token.
- **Failure:** with the flag on and `feed/` missing or unsafe, the agent writes one line to stderr, `capture-agent: feed credential unavailable at <path>: <reason>; continuing without it`, and runs normally. Capture never stops because of the feed.
- **Handshake (KAN-448):** the feed token never crosses the socket. Each side proves it holds the token, and the agent proves it first, so a program that listens on 9990 while the agent is down learns nothing it can use and can't pose as the agent. Every line below is at most 256 bytes, LF included; every nonce and proof is 64 lowercase hex characters, which are 32 bytes. A proof is HMAC-SHA256 keyed with the token's 32 bytes over `label || client nonce || agent nonce`. The label is `network-monitor-feed-agent-v1` for the agent's proof and `network-monitor-feed-client-v1` for the client's, so one side's proof can't be reflected back as the other's.
  1. Client: `{"type":"feed_hello","nonce":"<client nonce>"}`, from the OS random source, as the first line within the 5-second deadline above. The agent closes the connection when it has no feed credential, or on any other field or form.
  2. Agent: `{"type":"feed_challenge","nonce":"<agent nonce>","proof":"<agent proof>"}`, with a fresh random agent nonce.
  3. The client checks the agent's proof, in constant time. If it's wrong, the client closes without answering and reads nothing more. `netmon-query` then reports `agent did not prove the feed token` and stores nothing.
  4. Client: `{"type":"feed_proof","proof":"<client proof>"}`. The agent checks it in constant time and closes on a wrong proof. The whole handshake, from connect to the client's proof, must finish within that same 5-second deadline, so it holds a pending slot no longer than a control handshake does.
  5. Agent: exactly `{"type":"authenticated","role":"feed","agentStartMs":<u64>}` plus LF. `agentStartMs` is the agent's start time (wall clock, ms), fixed for the process's life, so a client can tell a restart from a reconnect.

  A plain `authenticate` line carrying the feed token is refused, like any wrong token. The control handshake and its acknowledgement are unchanged; the relay's control connection still sends its token (a follow-up gives it this handshake too). Neither handshake isolates same-UID programs, which can read the token files.
- **Admission:** at most one feed connection at a time; a second is closed after authentication, with no acknowledgement. A feed connection also holds one of the 64 authenticated slots.
- **What it receives:** only `tick_begin`, `tick_end`, `agent_status`, `capture_stats`, `delivery_status`, `interface_changed`, `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `finding`, `capture_config` and `capture_file_finalized` (KAN-327). Every other type, including any added later, is withheld until it is added to the list (`capture-agent/src/feed.rs`). A `finding`'s `summary` is replaced by fixed text for its code (`TCP retransmission`, `TCP connection reset`, `malformed frame`, `request with no response`), because a summary can carry request-derived text, such as an HTTP target with its query string, and the feed's consumer stores findings; a finding with an unknown code, or one that doesn't parse, is withheld. A `capture_file_finalized` arrives without its `path`, because the query service matches copies by `runId` and `segment` and checks `bytes` and `sha256`, and never needs the operator's folder or file names; one that doesn't parse is withheld. `netmon-query` skips a line whose `type` it doesn't read (an agent newer than it) instead of dropping the connection; a known type that doesn't parse still drops it as `malformed`. A `netmon-query` built before KAN-327 predates that skip, so upgrade `netmon-query` before, or together with, an agent that sends `capture_file_finalized`. On connect it gets `capture_config` (no `io_series_status`). Ticks keep their framing with the withheld lines removed, so a tick of only withheld lines arrives as `tick_begin` then `tick_end`. Stream events, lag (and the `capture_config` re-sent after it), skipped ticks and `delivery_status` behave as for any client (below); `securityFindingsDropped` is never present.
- **Input:** any byte from a feed client after authentication closes the connection, even while a write to it is blocked. Nothing is parsed or acted on.
- **Stalled client:** a write to the feed that makes no progress for 30 s closes the connection, so a client that holds the one feed slot but stops reading gives it up.

## Agent → relay events

Tagged by `"type"` (snake_case: `#[serde(tag = "type", rename_all = "snake_case")]`).

### Delivery: state ticks and stream events (KAN-314)

Spec: `docs/superpowers/specs/2026-12-02-event-delivery-design.md`. The agent delivers two classes of event differently.

**State events** describe the current state, and each one is a whole snapshot that a later one replaces. Once a second the agent builds one **tick** of them, in this order:
- `service_time_update`;
- `connections_snapshot`: every live flow, in parts of at most 1,000;
- `layer_update`, `protocol_hierarchy_update`, `capture_stats`, `system_stats`;
- `capture_file_status`, `agent_status`;
- `endpoint_rollup`, `conversation_rollup`.

The tick is framed by `tick_begin` and `tick_end` (below) and kept in one latest-value slot shared by every client. A client that falls behind finishes the tick it is receiving, then jumps to the newest; it never receives part of a tick. Each tick it misses is counted in its `delivery_status`. The agent holds at most two ticks per client.

**Stream events** are everything else: `packet`, `finding`, `io_buckets`, `connection_closed`, `capture_config`, the `interface_*` and `capture_*_error` events, `decrypted_payload`, `traceroute_hop` and the rest. They go through a 1,024-event queue per client, oldest dropped first, and each drop is counted (`relayLaggedEvents`, `delivery_status`). They are written before state lines, but at most 64 of them between two state lines, so neither class can hold up the other. Stream events can therefore appear between a tick's `tick_begin` and `tick_end`; they are not part of the tick.

Two consequences for a client:
- A `connection_closed` can arrive before an older tick that still lists that flow. Only the tick in progress when the close arrives, and the first tick to begin after it, can be that old. A client should ignore the flow in those two ticks; any later tick that lists the same id is a new, live flow (`lib/closed-tombstones.ts`).
- An `interface_changed` can arrive before, or in the middle of, a tick built from the previous interface. A client should ignore the state events of any tick whose `interfaceEpoch` is below the last `interface_changed`'s, while still applying stream events inside it. A restarted agent counts epochs from 0 again, so a client resets its epoch when the agent disconnects.

The browser does both with `lib/tick-assembler.ts`, which hands a stream event back at once and a tick only when it is complete; `app/page.tsx` then applies the whole tick in one React batch.

**The relay delivers the same two classes per browser tab** (`lib/tab-delivery.ts`, wired in `lib/stream-response.ts`). Each tab assembles ticks with its own `TickAssembler`, so a tick without its `tick_end` never reaches it, and writes to its SSE stream only while the stream has room (`desiredSize > 0`). A tab that falls behind holds at most the newest complete tick it hasn't started, the tick it is sending, and 1,024 stream events. A tick it has started is always finished; every held tick a newer one replaces is skipped, and every stream event over 1,024 is dropped, oldest first, except `connection_status`, which is never dropped, and `capture_config` and `io_series_status`, of which the newest of each is kept and never dropped (the relay replays them only when a tab opens). Stream events go out first, at most 64 between two tick events. When the relay loses the agent, each tab drops its held tick and its half-assembled one. Its `connection_status` waits for a tick already being sent, and no new tick starts while a `connection_status` is queued, so a tab never sees the new agent connection's tick before it learns the old one dropped. A `connection_enrichment` or `connection_closed` waits for the ticks the tab holds or is assembling when it arrives. A cached result is emitted as soon as the fastest tab is sent a tick, and a slower tab must not get it before the row. A close must not overtake two ticks built before it: the page expects at most one (`lib/closed-tombstones.ts`).

**On connect** the agent writes `io_series_status`, then `capture_config`, before anything else. After any queue drop it writes `capture_config` again, in case the drop lost a change.

### `tick_begin` / `tick_end` (KAN-314)

```json
{"type": "tick_begin", "tick": 1234, "interfaceEpoch": 3, "agentTimeMs": 1790400000000}
{"type": "tick_end", "tick": 1234}
```

- `tick` — numbers the agent's ticks from 1 since it started. A gap means ticks this client skipped. A restarted agent starts again from 1.
- `interfaceEpoch` — the number of interface switches before this tick's data was read, taken under the same lock as the flows. After `interface_changed` with epoch E, a client should ignore a tick whose `interfaceEpoch` is below E: it was built from the old interface.
- `agentTimeMs` — the agent's wall clock when it published the tick, in ms since the Unix epoch.

A tick is complete only when its `tick_end` arrives. A client should discard a tick whose `tick_end` never comes, for example when a new `tick_begin` arrives first.

### `delivery_status` (KAN-314)

```json
{"type": "delivery_status", "stateTicksSkipped": 3, "streamEventsDropped": 1840, "sinceMs": 1790400000000}
```

With the agent's `SECURITY_FINDINGS=1` it also carries `securityFindingsDropped` (KAN-414): security findings this connection missed since `sinceMs`, from the per-detector rate limit, a full store or the memory cap. The relay carries it into each tab's status the same way, once the agent has sent it.

This client's own losses, written only to it. Counts are cumulative since `sinceMs`, the wall-clock start of its connection (ms since the Unix epoch). Sent at most once a second, and only when a count changed. `streamEventsDropped` for this client is also added to the all-clients `relayLaggedEvents` in `capture_stats`.

The agent's client is the relay, so the relay never forwards the agent's `delivery_status` as is. Each browser tab gets its own, with the same fields: the tab's own skips and drops in the relay, plus the agent's increase since the tab opened (the relay keeps the agent's latest one as the starting point for a new tab). When the relay reconnects to the agent, whose counts restart at 0, the tab carries the old connection's increase forward, so its counts never go down. `sinceMs` is when the tab opened. The relay sends one when either count has changed and the tab has room, at most once a second. The starting point is only as fresh as the agent's last `delivery_status`, which it sends at most once a second, so a new tab can count agent losses from up to a second before it opened.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** The agent's event labels every field `observed`/`agent` (example: `capture-agent/tests/fixtures/provenance/delivery_status.json`). The relay labels each tab's own `delivery_status` itself when its `PROVENANCE=1` is set: the counts `calculated` `sum/1`, `sinceMs` `observed`/`relay`. Absent with the flag off.

The page shows a rise in either count as an amber "this tab fell behind" banner naming what was lost (skipped updates, dropped live packets/findings). It clears 10 s after the last rise. Separately, a tab with no complete tick for over 5 s marks Connections, Hosts and Dashboard "not updating — last update N s ago" until the next one. After `interface_changed`, Connections and Hosts show "Loading the new interface…" until a tick with the new `interfaceEpoch` is applied. The bandwidth chart leaves one empty slot per skipped tick (at most 59); the tick count restarts at a switch or an agent reconnect, so a restarted agent adds no slot.

### `connections_snapshot` (KAN-314)

Every live flow, once per tick, as one or more parts. It replaced the per-flow `connection_update`, so a client can tell a flow that ended from one it simply has not heard about yet.

```json
{
  "type": "connections_snapshot",
  "tick": 1234,
  "part": 1,
  "parts": 1,
  "connections": [{
    "id": "Tcp-192.168.1.10:51000-93.184.216.34:443",
    "protocol": "HTTPS/TLS",
    "appLayerProtocol": "HTTPS/TLS",
    "transportProtocol": "TCP",
    "osiStack": "L4:Tcp -> L3:IP",
    "localAddr": "192.168.1.10",
    "localPort": 51000,
    "remoteAddr": "93.184.216.34",
    "remotePort": 443,
    "processName": "Safari",
    "pid": 1234,
    "rxSpeed": 1024.0,
    "txSpeed": 512.0,
    "rxBytesTotal": 4096,
    "txBytesTotal": 2048,
    "latencyMs": 20.0,
    "packetLoss": 0.0,
    "status": "ESTABLISHED",
    "encryption": "TLS",
    "sparkline": [],
    "ja3Fingerprint": "e7d705a3286e19ea42f587b344ee6865",
    "ja3Label": "matches Chrome 12x"
  }]
}
```

- `tick` — the tick this part belongs to, the same as its `tick_begin`.
- `part` / `parts` — this part's number, from 1, and how many the tick has. A part holds at most 1,000 connections (`CONNECTIONS_SNAPSHOT_PART_ROWS`), so `parts` is `max(1, ceil(n / 1000))`. An empty table is still one part with `"connections": []`.
- A full part of the widest rows the agent can build stays under 4 MiB (`wire.rs` `a_full_part_of_worst_case_rows_is_under_4_mib`).

A client replaces its connection list only when it has every part of a complete tick. The rows carry no ownership or looked-up name; those arrive in `connection_enrichment`, and the page carries them across to the same `id` (`replaceConnections` in `lib/enrichment-mapping.ts`). The flow table has no order, so the page keeps a listed flow in its place and puts a new one first. The relay queues a tick's rows for background enrichment only after that tick's `tick_end`, so a cached result never reaches the page before its row. `mapConnectionsSnapshotEvent` (`lib/agent-mapping.ts`) maps a part, and each row through `mapConnectionEvent` to `NetworkConnection` (`lib/types.ts`). Either throws if any required field is missing: a malformed part is a loud failure, never part of a list.

Field notes:
- `status` — one of `ESTABLISHED` / `SYN_SENT` / `TIME_WAIT` / `CLOSE_WAIT`, derived from observed TCP flags. Non-TCP flows (UDP, ICMP) report `ESTABLISHED` — there's no TCP-style closing state for a connectionless protocol.
- `packetLoss` — a retransmission-based *approximation*, not a precise measurement. See [troubleshooting.md](troubleshooting.md#what-does-retransmit-anomaly-mean).
- `latencyMs` (optional) — SYN→SYN-ACK round-trip time. Absent when no RTT was measured: every non-TCP flow, and any TCP flow whose handshake wasn't observed (e.g. the connection predates the agent starting). Never sent as a placeholder `0` (JAM-156); the Connections view shows `—` for an absent value.
- `processName` is at most 32 bytes, cut at a UTF-8 character boundary (KAN-313; see the rollup field notes below).
- `remoteHostname` (optional in the TS type) is never populated by the current agent — reverse-DNS/WHOIS enrichment is a separate, not-yet-built sub-project.
- `fieldProvenance` (KAN-215, optional): present only when the agent runs with `PROVENANCE=1`. One entry per field of the row (`docs/data-model.md` "Field provenance"); `id` is structural. A bare label means high confidence from `capture`. Excerpt from `capture-agent/tests/fixtures/provenance/connections_snapshot.json`, for a flow whose protocol was guessed from its port:

  ```json
  "fieldProvenance":{"appLayerProtocol":{"label":"inferred","confidence":"low","source":"capture","method":"port_map/1","reasons":["heuristic"]},
    "rxBytesTotal":"observed","rxSpeed":{"label":"calculated","confidence":"high","method":"rate/1","from":["rxBytesTotal"]},
    "processName":{"label":"unknown","confidence":"unknown"}, …}
  ```
- `ja3Fingerprint`/`ja3Label` (both optional) — present once the agent has observed this flow's TLS ClientHello; absent for flows without an observed handshake (e.g. non-TLS, or the connection predates the agent starting). `ja3Label` is best-effort and informational only — never treat it as an authenticated client identity, it is trivially spoofable by any TLS client (see `docs/superpowers/specs/2026-08-29-tls-interception-design.md`, Security model).

### `packet`

Sent once per captured packet, immediately (not batched).

```json
{
  "type": "packet",
  "packet": {
    "id": "pkt-1787799628962-37",
    "timestamp": "1787799628962",
    "relativeTimeMs": 2243,
    "layer": 4,
    "protocol": "TCP",
    "src": "192.168.1.10:51000",
    "dst": "93.184.216.34:443",
    "length": 60,
    "summary": "Tcp 192.168.1.10 -> 93.184.216.34",
    "hexDump": "00 01 02 ...",
    "headerHexDump": "06 07 08 09 0a 0b 00 01 02 03 04 05 08 00 45 00 ...",
    "fields": [
      {"path":"eth","label":"Ethernet II","type":"group","region":"header","offset":0,"len":14},
      {"path":"eth.dst","label":"Destination MAC","type":"addr","group":"eth","region":"header","value":"06:07:08:09:0a:0b","offset":0,"len":6},
      {"path":"eth.src","label":"Source MAC","type":"addr","group":"eth","region":"header","value":"00:01:02:03:04:05","offset":6,"len":6},
      {"path":"eth.type","label":"EtherType","type":"str","group":"eth","region":"header","value":"IPv4","offset":12,"len":2},
      {"path":"ip","label":"Internet Protocol Version 4","type":"group","region":"header","offset":14,"len":20},
      {"path":"ip.src","label":"Source Address","type":"addr","group":"ip","region":"header","value":"192.168.1.10","offset":26,"len":4},
      {"path":"ip.dst","label":"Destination Address","type":"addr","group":"ip","region":"header","value":"93.184.216.34","offset":30,"len":4},
      {"path":"ip.ttl","label":"Time to Live","type":"uint","group":"ip","region":"header","value":64,"offset":22,"len":1},
      {"path":"ip.protocol_num","label":"Protocol","type":"uint","group":"ip","region":"header","value":6,"offset":23,"len":1},
      {"path":"ip.checksum","label":"Header Checksum","type":"str","group":"ip","region":"header","value":"0xbeef","offset":24,"len":2},
      {"path":"tcp","label":"Transmission Control Protocol","type":"group","region":"header","offset":34,"len":20},
      {"path":"tcp.src_port","label":"Source Port","type":"uint","group":"tcp","region":"header","value":51000,"offset":34,"len":2},
      {"path":"tcp.dst_port","label":"Destination Port","type":"uint","group":"tcp","region":"header","value":443,"offset":36,"len":2},
      {"path":"tcp.seq","label":"Sequence Number","type":"uint","group":"tcp","region":"header","value":1000,"offset":38,"len":4},
      {"path":"tcp.ack_number","label":"Acknowledgment Number","type":"uint","group":"tcp","region":"header","value":0,"offset":42,"len":4},
      {"path":"tcp.flags","label":"Flags","type":"group","group":"tcp","region":"header","offset":47,"len":1},
      {"path":"tcp.flags.syn","label":"SYN","type":"bool","group":"tcp.flags","region":"header","value":true,"offset":47,"len":1},
      {"path":"tcp.flags.ack","label":"ACK","type":"bool","group":"tcp.flags","region":"header","value":false,"offset":47,"len":1},
      {"path":"tcp.flags.fin","label":"FIN","type":"bool","group":"tcp.flags","region":"header","value":false,"offset":47,"len":1},
      {"path":"tcp.flags.rst","label":"RST","type":"bool","group":"tcp.flags","region":"header","value":false,"offset":47,"len":1},
      {"path":"tcp.window_size","label":"Window Size","type":"uint","group":"tcp","region":"header","value":65535,"offset":48,"len":2}
    ]
  }
}
```

Maps to `PacketFrame` via `mapPacketEvent`, which requires `fields` to be present (including when empty). `PacketJson` (`capture-agent/src/wire.rs`) carries `fields: Vec<Field>` from `fields::build_fields` and `headerHexDump` from `ParsedPacket.header_bytes`. `timestamp` is epoch milliseconds as a string, not ISO-8601. It is the packet's capture timestamp: the live capture clock in live mode, and the timestamp recorded in the file during replay. `relativeTimeMs` remains elapsed agent time, so replay speed affects that relative value but not `timestamp`.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** The packet and each `fields[]` row carry a map. A row's map labels `value` (when present), `offset` and `len`; `path`, `label`, `group`, `type` and `region` are structural. A row with `len: 0` (a derived field, or a reassembled DNS message) labels its `offset` and `len` `unknown`. Service times are `calculated`, request links and JA3 labels `inferred`. Labels add 56–66% to a packet line. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/packet.json`.

`layer`, `protocol`, `src`, and `dst` describe the captured physical frame. An IPv4 fragment stays at layer 3 with its parsed protocol and addresses (and `:0` endpoints when its own frame has no decoded ports), even when completing the fragment group lets the agent decode application data from the reconstructed datagram. Reassembled application fields are also omitted from that physical frame's byte fields because their offsets refer to bytes across multiple frames. The one exception is DNS over TCP: a message decoded through the TCP stream reassembler still carries its `dns.*` fields on the packet event, with `offset` 0 and `len` 0 (no byte range, as for the service-time fields) because the message is not contained in this frame's bytes. Reassembled HTTP fields are not attached to the packet event. If the frame that completes a TCP message is itself an IP fragment, that physical frame parses as `Other` (layer 3, no transport), so it carries no `dns.*` fields either.

`hexDump` contains at most the first 64 payload bytes. `headerHexDump` contains all parsed Ethernet/IP/transport header bytes and has no artificial cap. Field `offset` and `len` are relative to the pane named by `region`: `"header"` for `headerHexDump`, `"payload"` for `hexDump`. A payload field can extend beyond the 64 visible bytes; its full range is retained for data consumers while the UI highlights only visible bytes.

`path` is the stable dotted abbreviation used by filters; `label` is display text. `group` names the immediate parent path and is omitted for top-level fields. `type` is `group`, `bool`, `uint`, `str`, `addr`, or `bytes`. Group entries omit `value` entirely. Sibling TCP flag fields share one byte, so their ranges legitimately overlap. Header field offsets account for variable-length IP headers and extension headers when present; leaf offsets within TCP/UDP's fixed portion remain RFC-defined. Text and derived application fields span the payload range, while `tls.handshake.sni` identifies the precise server-name bytes.

Top-level groups describe only protocols actually decoded: `eth` appears for Ethernet framing, `ip` or `ip6` for the network layer, `tcp` or `udp` for decoded transport, and `http`, `dns`, or `tls` when application decoding succeeds. Loopback and raw-IP framing have no `eth` group. An 802.1Q tag appears as `eth.vlan` with child `eth.vlan.id`. ICMP and unrecognized transports have no transport group because no fields are decoded for them today.

**DNS fields (JAM-15).** A DNS message over UDP decodes as a query (`dns.flags.response` false) or a response (true); before JAM-15 a response's echoed question was reported as though it were a query. Both carry `dns.id` (transaction ID), `dns.qry.name` and `dns.qry.type` (a mnemonic such as `"A"`/`"AAAA"`, or `"TYPE<n>"` for an unknown type). A response adds `dns.flags.rcode` (`"NOERROR"`, `"NXDOMAIN"`, ... or `"RCODE<n>"`), `dns.count.answers` (the header's ANCOUNT as sent), and an `dns.answers` group holding one `dns.answer.<i>` group per decoded record, each with `.name`, `.type`, `.ttl` (seconds) and, for A/AAAA (type `addr`) and CNAME/NS/PTR/TXT (type `str`), `.data`. At most 16 records are decoded (`l7::MAX_DNS_ANSWERS`), so `dns.count.answers` can exceed the number of `dns.answer.<i>` groups; a truncated message keeps the records decoded before the cut. Answer paths are indexed rather than repeated because a path is unique within a packet. TXT `.data` is the record's character-strings concatenated with no separator; bytes outside printable ASCII and the backslash use RFC 1035 §5.1 escapes (`\DDD`, `\\`). The text is capped first, at 512 bytes per answer (`l7::MAX_DNS_TXT_ANSWER_BYTES`) and 2,048 across the response (`l7::MAX_DNS_TXT_RESPONSE_BYTES`). The capped text is then redacted, using the part before the first `=` or `:` as a header name, and checking the unescaped bytes (so `authorization=...`, `Cookie: a=b` or a `Bearer ...` value, even after leading whitespace, becomes `[REDACTED]`). A sensitive key later in the text, as in `v=1; cookie=x`, is not caught. A capped value stops at a whole escape and the answer gains `dns.answer.<i>.truncated` (`bool`, always `true`, absent otherwise). A character-string overrunning its RDATA yields no `.data`. Redaction covers the decoded `.data` field only. `hexDump` carries the first 64 payload bytes as captured, and a capture file holds the whole frame, so both keep the raw TXT bytes unredacted.

**HTTP response fields (JAM-21).** A response carries `http.response.code` and, when decoded, `http.response.phrase` (`str`, the reason phrase), `http.content_type` (`str`, the media type only: lowercased, parameters dropped) and `http.content_length` (`uint`: a JSON number up to 2^53 - 1, and a decimal JSON string above that, which a JavaScript number could not hold exactly). **Absent means not observed, not "the response had no such header".** The agent reads only the bytes in the segment that holds the status line, so headers in a later segment are absent; the response is still decided on that first segment (JAM-15's `http.time_us` depends on it). The header scan stops at the blank line and reads at most 8,192 bytes and 100 lines after the status line (`l7::MAX_HTTP_HEADER_SCAN_BYTES`, `MAX_HTTP_HEADER_LINES`), ignoring an unterminated final line. `http.response.phrase` is printable ASCII of at most 128 bytes (`MAX_HTTP_REASON_BYTES`); `http.content_type` must be `token/token` of at most 255 bytes (`MAX_HTTP_CONTENT_TYPE_BYTES`); `http.content_length` is ASCII digits that fit a `u64`. Anything else is absent, as is a header given twice with different values, a header name followed by a space before the colon, or a header continued on a folded line. The reason phrase is redacted like any HTTP header value (a `Bearer ...` value becomes `[REDACTED]`); the `token/token` form of a media type cannot hold one.

**DNS over TCP (JAM-21).** TCP traffic with either port 53 decodes with the same `dns.*` fields as UDP, with `dns.id`, `dns.flags.*` and `dns.count.answers` byte ranges two bytes further in when the message sits in one segment. For a message reassembled from several segments, the packet event carries the `dns.*` fields with an empty byte range (`offset` 0, `len` 0), as described above. A TCP DNS message is preceded by a two-byte big-endian length (RFC 1035 §4.2.2), and the decoder reads the message from after the prefix, so name-compression pointers are relative to the message and cannot reach bytes beyond its declared end. The message goes through the existing stream reassembler, so segmentation, reordering, overlap (first-seen bytes win), the idle timeout and the existing buffer caps all apply unchanged. A declared length above 16,382 bytes (`l7::MAX_DNS_TCP_MESSAGE_BYTES`, the per-direction stream buffer less the prefix) can never be fully buffered, so it decodes nothing, and one below 12 (the header size) is not a DNS message. In both cases the reassembler still holds the segments for the usual decision window, within the existing caps, and never reports a partial-message shortfall for them. A complete message the decoder rejects (a root query, or one with no question such as an AXFR continuation) yields no fields, but its buffer is released as soon as the boundary covers it, so the next message decodes. The stream's next message boundary is tracked per direction as sequence state, not bytes (at most 2,048 entries, dropped after 30 s idle). A segment from inside a message whose length prefix was recorded is not decoded as a new message, including after the buffer was abandoned or the message decoded. If it reaches past the boundary, the length prefixes in its remainder, and a prefix split across segments, move the boundary on. Segments the reassembler consumes without sniffing move it the same way if they start on it or reach past it, and one that starts past it is not contiguous with it and changes nothing. With no boundary recorded, such a segment is walked as a message start only if its bytes pass the check below. An empty segment (a pure ACK, or a bare SYN or FIN) never creates, moves or refreshes a boundary. A SYN clears that direction's boundary and, when bare, leaves none. If capture lost the bytes between messages, the next segment is read as a message start as before, but it records a boundary only if its bytes look like a DNS header: an assigned opcode and rcode, the Z bit clear, no rcode and at most one question on a query, and section counts that fit the declared length at 5 bytes a question and 11 a record. A head shorter than the 14 bytes of a prefix and header records nothing then; it is checked again if the rest arrives within the 2 s window, and never records if the rest arrives later. Otherwise the segment may be the tail of a message whose head was never seen, its first two bytes are not a length, and any boundary already held stays. The check is a filter, not proof. Over random 1,400-byte tails at uniform alignment, 0 of 4,000 runs of A answers passed (66 of 1,000,000 in a wider sample), as did 0 of 4,000 ASCII TXT tails and 0 of 1,000,000 AAAA runs, but that holds only for uniformly random addresses. Real addresses with long zero runs pass at 1 or 2 of a record's 28 alignments (`2620:fe::fe`, `2001:500:2f::f`, `2606:4700:4700::1111`). In samples sharing a prefix, 0.15% (/64), 1.94% (/48) and 12.4% (/32 plus a low byte) passed. Printable text cannot pass, but mostly zero bytes can. When one passes, a boundary is recorded, and later messages stay undecoded until that boundary is reached or 30 s pass. An undecided segment is still held for the decision window, so messages behind a tail are not decoded for up to 2 s, nor are the two segments after that, which release and clear the buffer. A complete frame that fails both the check and the decoder (a header-only response echoing its counts) is held for the window too. From port 53 to a port other than 53, HTTP and TLS are tried before DNS, so a connection that merely uses 53 as its source port is still decoded as itself, and a boundary is recorded there only for a message whose QR bit shows a response. Once that direction has a boundary, a message whose flags byte falls past the end of the segment is followed without that check, and one whose QR bit is clear forgets the boundary. A declared length below 12 bytes records no boundary, and a skipped segment that does not move the boundary does not refresh its idle timer, so a crafted prefix ages out after 30 s. If a legitimate message takes longer than that, its boundary lapses and segments inside it are read as message starts. Two cooperating endpoints can still mislabel their own traffic, for example by sending a response-shaped message first, so this decoding is not a detection control, and an injector who can forge segments can still reopen decoding. Two accepted limits: a whole message that arrives after a later message has moved the boundary is not decoded (it fails closed), and on source port 53 a non-DNS segment whose QR bit is set can suppress decoding until the boundary is reached or the idle timeout passes. **Limitation:** only the first message in a buffer is decoded, and a buffer holding an undecodable message followed by a decodable one (`[bad][good]`) decodes neither. A pipelined or multi-message stream yields fields for its first message, because one packet event carries one application-layer value. Request/response matching (`dns.time_us`, `dns.response_to`) remains UDP-only.

**Service-time fields (JAM-15).** A response matched to its request (`capture-agent/src/transaction.rs`) gets derived fields with `offset` 0 and `len` 0 (they come from the match, not from this packet's bytes):

- `dns.time_us` / `http.time_us` (`uint`): microseconds from the request's capture timestamp to the response's. Microseconds because display filters compare integers only, and milliseconds would round a cached sub-millisecond DNS answer to 0. Measured on the frames' own capture timestamps, in replay as well as live.
- `dns.response_to` / `http.response_to` (`str`): the request's `packet` event `id`. Present only when the request was itself sent as a `packet` event; a request the packet-event limiter skipped gets a matched response with a time but no link, so the UI is never pointed at a frame it never received.
- `dns.response.duplicate` (`bool`, always `true`): a second response to a DNS transaction answered within the last 5 s. It carries no time.

Matching rules: DNS matches on flow, transaction ID and the echoed question name (case-insensitive), and only for unicast DNS over UDP port 53. mDNS/LLMNR are answered on other flows, and DNS over TCP is decoded but never matched. HTTP/1.x matches a final response to the oldest outstanding request on the connection. A `1xx` other than `101` is interim and doesn't consume it. A response must travel the opposite way to its request, or nothing is consumed. A TCP-retransmitted request segment is not queued twice. Repeating a DNS query while the first is pending keeps the first send time.

**Rate-limited event sampling, not every packet.** `packet` events are throttled by `PacketEventLimiter::new(100, 1000)` (`capture-agent/src/rate_limit.rs`, applied in the capture loop in `capture-agent/src/main.rs`). It is a minimum-interval throttle: at most one `packet` event every 10 ms (100 per second), spaced evenly across each second. There is no burst allowance, so a busy second doesn't front-load 100 events and then go quiet. A packet that arrives before the next slot gets no `packet` event, and nothing records that it was skipped. This samples the *event stream* only. What the limiter does **not** affect:

- **Flow accounting.** `FlowTable::observe` runs on every successfully parsed IP frame before the limiter, so each `connections_snapshot` row's byte and packet totals are complete for that flow. Frames that match no tracked flow (e.g. broadcast or multicast seen in promiscuous mode) aren't attributed to any connection. Frames that fail decoding never reach `observe` and count in `capture_stats.unparseableFrames`. Successfully framed non-IP Ethernet traffic is outside IP flow analysis and is excluded from that failure counter. `layer_update` carries no packet counts.
- **Capture files.** Every successfully parsed IP frame is handed to the pcapng writer before the limiter, subject only to the writer's own backpressure (`capture_file_status.backpressureDrops`). Frames that fail to parse and unsupported non-IP frames are not written. Recording non-IP Ethernet traffic is tracked separately in [KAN-63](https://theantimeridian.atlassian.net/browse/KAN-63) (formerly JAM-254).
- **Kernel totals.** In a live capture, `capture_stats.received` (repeated as `system_stats.totalPacketsCaptured`) is the OS capture driver's count of every frame it delivered. It is not polled during a file replay, so it reads 0 there.

`finding` events are throttled per code, not as one stream:
- **`malformed-frame`** has its own limiter at 20 per second.
- **`connection-reset`** isn't throttled.
- **`retransmission`** is only evaluated for packets that pass the `packet` limiter, so it shares that budget (see the note under `finding`).
- **`unanswered-request`** shares the `malformed-frame` limiter's 20 per second. A finding it drops is still counted in `service_time_update`'s `unanswered`.

`decrypted_payload` has its own 100-per-second limiter. The browser keeps only the most recent `buffer packets <n>` events (default 100; see `docs/usage.md`). Use them for inspection, not for counting. Historical note: before issue #27 (fixed in PR #34), every captured packet produced its own event.

### `finding`

Sent immediately (like `packet`, not batched) — Expert Info (JAM-12): an annotated observation, never a verdict. No finding's `summary` may assert intent, cause, or maliciousness ("attack", "suspicious", "malicious") — only what was observed.

```json
{
  "type": "finding",
  "finding": {
    "id": "finding-1790400000000-1",
    "timestamp": "1790400000000",
    "severity": "warning",
    "code": "retransmission",
    "summary": "retransmitted segment",
    "frameId": "pkt-1790400000000-1"
  }
}
```

Maps to `Finding` via `mapFindingEvent` (`lib/agent-mapping.ts`), which owns the `finding` envelope unwrap the same way `mapCaptureStatsEvent`/`mapTracerouteHopEvent` do.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** Inside `finding`: `timestamp`, `code`, `severity` and `summary`; `id`, `frameId` and `flowId` are structural. A `retransmission` or `unanswered-request` code is `inferred`, and `severity` and `summary` follow from the code. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/finding.json`.

`timestamp` is epoch milliseconds as a string. A packet-triggered finding uses the triggering frame's capture timestamp, including during replay. An `unanswered-request` finding has no triggering packet; its timestamp is the capture/live time when the request expires. Replay expiry is evaluated as packets advance through capture time, while live idle expiry continues on wall time.

Field notes:
- `severity` is advisory display metadata (`error` / `warning` / `note` / `chat`, mirroring Wireshark's own Expert Info severity vocabulary), not a verdict derived from "how bad is this" — a `connection-reset` finding is `note`, not `error`, because a reset is a normal TCP closing mechanism as often as an abnormal one.
- `code` is a small, closed, stable set, additive-only once shipped, like a field registry `path`. Three codes ship in JAM-12: `retransmission`, `connection-reset`, `malformed-frame`. JAM-15 adds `unanswered-request`.
- `frameId`/`flowId` are each independently optional, and a finding may carry neither. `retransmission` carries `frameId` only; `connection-reset` carries `flowId` only; `malformed-frame` carries **neither** — `parse::parse_packet` failing means no `ParsedPacket`, and therefore no `packet` event or flow, was ever produced for that frame, so there is nothing to navigate to. This is by design, not a gap to fix later (see `docs/superpowers/specs/2026-09-26-expert-info-findings-design.md`).
- `retransmission`'s `frameId` always corresponds to a `packet` event the UI actually received: both are gated by the same capture-loop rate limiter and generated from the same `pkt-<epoch_ms>-<seq>` id, so a rate-limited-out retransmission simply produces no finding, consistent with producing no `packet` event either.
- `unanswered-request` (severity `warning`) fires once per DNS query or HTTP/1.x request with no response within 5 s (DNS) or 30 s (HTTP) of capture time, e.g. `no DNS response to "example.com" A within 5 s`. It always carries `flowId`, and carries `frameId` when the request was sent as a `packet` event. The request text in `summary` is display-safe: anything other than printable ASCII is escaped as `\u{..}`, and it is cut at 120 characters. HTTP's 30 s is exceeded by long-poll requests, which is why the summary says no response was *seen*, not that the request failed. Pending requests are bounded (4,096 overall, 32 per HTTP connection). A request past those bounds is counted as `untracked`, not matched. A runtime interface switch discards pending requests without reporting them.
- `connection-reset` fires once per flow, on the transition into `rst_seen`, not on every subsequent RST-flagged packet on an already-reset flow (e.g. a retransmitted RST).
- `malformed-frame`'s `summary` names the active link type and the frame's byte length (e.g. "58-byte frame did not decode as Ethernet framing") — not a per-parse-stage failure reason. The capture loop uses `parse_packet_result` to distinguish decoder failures from unsupported non-IP Ethernet traffic. ARP, VLAN-tagged ARP, and unknown non-IP EtherTypes whose framing decoded successfully produce neither this finding nor a parse-failure count. Truncated ARP/VLAN/IP headers, inconsistent known ARP address sizes, and undecoded known encapsulation at the decoder nesting limit still count as parse failures. Unknown protocol payloads are not validated or decoded; successful framing does not certify their contents. The legacy `parse_packet` API remains Option-returning for existing consumers and fuzz coverage.

Not yet implemented (deferred, not silently dropped — see the design spec's "Deferred to a later task"): duplicate-ACK and zero-window findings (need new detection state, not just surfacing something already computed), and `capture-drop`/`relay-lag` findings (already covered by the existing capture-degraded banner driven by `capture_stats`).

### `layer_update`

Sent once per tick (~1 second), one entry per independently-measurable layer.

```json
{
  "type": "layer_update",
  "layers": [
    { "layer": 3, "rxSpeed": 585.0, "txSpeed": 462.0, "rxPacketsPerSec": 0, "txPacketsPerSec": 0, "totalBytes": 2061, "errorRate": 0.0, "activeSockets": 5, "sparkline": [] },
    { "layer": 4, "rxSpeed": 585.0, "txSpeed": 462.0, "rxPacketsPerSec": 0, "txPacketsPerSec": 0, "totalBytes": 2061, "errorRate": 0.0, "activeSockets": 5, "sparkline": [] },
    { "layer": 7, "rxSpeed": 585.0, "txSpeed": 462.0, "rxPacketsPerSec": 0, "txPacketsPerSec": 0, "totalBytes": 1647, "errorRate": 0.0, "activeSockets": 5, "sparkline": [] }
  ]
}
```

Only layers 3, 4, and 7 are ever present — the agent has no independent way to measure 1, 2, 5, or 6 separately from the IP/transport byte counts it already has. `mergeLayerStats` (`lib/agent-mapping.ts`) fills the missing layers in with zeroed values merged onto `STATIC_LAYER_INFO`'s descriptive metadata, and sorts the result descending (7→1) to match the UI's expected display order.

`rxPacketsPerSec`/`txPacketsPerSec` are always `0` currently — not implemented.

### `protocol_hierarchy_update`

Sent once per tick (~1 second), immediately after that tick's `layer_update`. Measured protocol hierarchy (JAM-13/GitHub #80): cumulative bytes/packets since capture start, nested by the layers a frame actually traversed — replaces the static, always-the-same protocol lists `ProtocolMatrixView` used to render regardless of real traffic.

```json
{
  "type": "protocol_hierarchy_update",
  "hierarchy": {
    "name": "Capture",
    "bytes": 214300,
    "packets": 940,
    "children": [
      {
        "name": "Ethernet",
        "bytes": 214300,
        "packets": 940,
        "children": [
          {
            "name": "IP",
            "bytes": 214300,
            "packets": 940,
            "children": [
              {
                "name": "TCP",
                "bytes": 198100,
                "packets": 810,
                "children": [
                  { "name": "HTTPS/TLS", "bytes": 150200, "packets": 520, "children": [] },
                  { "name": "HTTP", "bytes": 30100, "packets": 180, "children": [] },
                  { "name": "Unknown", "bytes": 17800, "packets": 110, "children": [] }
                ]
              },
              {
                "name": "UDP",
                "bytes": 16200,
                "packets": 130,
                "children": [
                  { "name": "DNS", "bytes": 16200, "packets": 130, "children": [] }
                ]
              }
            ]
          }
        ]
      }
    ]
  }
}
```

Note the nesting: fields sit under a `hierarchy` key, same convention as `traceroute_hop`'s `hop` key (`capture-agent/src/wire.rs`'s `ProtocolHierarchyUpdate { hierarchy: Box<ProtocolNodeJson> }`). `mapProtocolHierarchyEvent` (`lib/agent-mapping.ts`) owns this unwrap and the recursive conversion; pass it the full event, not `event.hierarchy`.

Field notes:
- Every node's `bytes`/`packets` equal the sum of its own `children`'s, by construction — a percentage at any level is `child.bytes / parent.bytes`. This is cumulative since capture start and, unlike `layer_update`'s L3/L4 aggregates, is never derived from currently-live flows: a closed or capacity-evicted connection's already-observed traffic still counts, permanently (see `flow::ProtocolNode`'s doc comment in `capture-agent/src/flow.rs`).
- `children` is `[]` at a leaf, never omitted — same convention as `sparkline: []` elsewhere in this document.
- `Ethernet` and `IP` are always the entire capture's totals (100% of `bytes`) — every currently-decoded frame that reaches `FlowTable::observe` has already been parsed at both layers. The transport level (`TCP`/`UDP`/`ICMP`/`Other`) is where real variation first appears.
- An app-protocol child (`HTTP`, `DNS`, `HTTPS/TLS`, or a well-known-port guess) only nests under `TCP`/`UDP` — `ICMP`/`Other` have no app-layer concept in this model, so their path stops at the transport label.
- `Unknown` under a transport node is real, unidentified traffic — deliberately visible rather than rounded away, per the task's "identify unknown traffic honestly" requirement. Its size is a useful signal for prioritizing future dissector work (epic JAM-128/GitHub #58).

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** Every node carries a map: `name`, `bytes`, `packets`, and `children` when it is `[]`. App-layer names (depth 4) are `inferred` + `heuristic`. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/protocol_hierarchy_update.json`.

### `endpoint_rollup` / `conversation_rollup`

Sent once per tick (~1 second), `endpoint_rollup` then `conversation_rollup`, as the last two events of the tick, after `agent_status`. (They went last so a queue overflow would not drop them. Since KAN-314 a tick is delivered whole or not at all, and the order is unchanged.) Per-remote-host and per-(local,remote)-pair traffic rollups (JAM-14/GitHub #81), bounded since KAN-131. Each event is a full replacement of the rows the client holds, not a delta, but the rows are **a partial list**: the agent tracks a bounded number of keys and sends only those in its top N. `bounds` says exactly what is left out.

The agent keeps the totals itself rather than deriving them from currently-live flows, so a tracked host's total survives its flows closing or being evicted. It does not survive the host's own eviction from the rollup table (`evictions` below) or an interface switch (see "Reset").

```json
{
  "type": "endpoint_rollup",
  "endpoints": [
    {
      "host": "93.184.216.34",
      "rxBytesTotal": 40960,
      "txBytesTotal": 20480,
      "rxPacketsTotal": 120,
      "txPacketsTotal": 80,
      "rxSpeed": 1024.0,
      "txSpeed": 512.0,
      "flowCount": 50,
      "firstSeenMs": 1200,
      "lastSeenMs": 61200,
      "processName": "Safari",
      "pid": 1234,
      "ja3Label": "matches Chrome 12x",
      "observedName": "example.com",
      "historyComplete": true
    }
  ],
  "bounds": {
    "cap": 50000, "topN": 200,
    "tracked": 50000, "evictions": 812, "unkeyed": 0,
    "sinceMs": 1200, "horizonMs": 41200,
    "totals":  { "rxBytes": 90000000, "txBytes": 40000000, "rxPackets": 120000, "txPackets": 80000 },
    "evicted": { "rxBytes": 61000, "txBytes": 22000, "rxPackets": 900, "txPackets": 810 }
  }
}
```

```json
{
  "type": "conversation_rollup",
  "conversations": [
    {
      "localAddr": "192.168.1.10",
      "remoteAddr": "93.184.216.34",
      "rxBytesTotal": 40960,
      "txBytesTotal": 20480,
      "rxPacketsTotal": 120,
      "txPacketsTotal": 80,
      "rxSpeed": 1024.0,
      "txSpeed": 512.0,
      "flowCount": 50,
      "firstSeenMs": 1200,
      "lastSeenMs": 61200,
      "durationMs": 60000,
      "processName": "Safari",
      "pid": 1234,
      "ja3Label": "matches Chrome 12x",
      "historyComplete": false
    }
  ],
  "bounds": {
    "cap": 50000, "topN": 200,
    "tracked": 50000, "evictions": 40, "unkeyed": 0,
    "sinceMs": 1200, "horizonMs": 38000,
    "totals":  { "rxBytes": 90000000, "txBytes": 40000000, "rxPackets": 120000, "txPackets": 80000 },
    "evicted": { "rxBytes": 61000, "txBytes": 22000, "rxPackets": 900, "txPackets": 810 }
  }
}
```

Both are flat arrays under their own key (`mapEndpointRollupEvent`/`mapConversationRollupEvent` in `lib/agent-mapping.ts` own the unwrap, same convention as `mapInterfaceListEvent`'s `interfaces` key) — not nested under a singular envelope key the way `protocol_hierarchy_update`'s `hierarchy` is.

Field notes:
- `host` (endpoint) is always the flow's *remote* address — the local side is "this machine" and isn't itself an interesting dimension to break `endpoint_rollup` down by. `localAddr`/`remoteAddr` (conversation) keep both: two local addresses talking to the same remote host are two separate conversations but one combined endpoint.
- A host that opened many short-lived flows (e.g. a browser opening 50 connections to one CDN endpoint) always collapses to exactly one row — `flowCount` is the number of distinct flows seen since this row's entry was inserted, not a count of currently-live ones.
- `rxSpeed`/`txSpeed` are this-tick-only rates (same tick-elapsed/drain contract as a `connections_snapshot` row's own `rxSpeed`/`txSpeed`) — every other traffic counter is a running total since the entry was inserted. If a key is evicted and returns within one tick, that tick's rate omits its earlier packets. The first rate after an interface switch is averaged over the whole tick that contains the switch.
- `processName`/`pid` reflect whichever of this tick's currently-*live* flows contributing to that host/pair was most recently active (largest `last_seen_ms`) — a host with zero currently-live flows (every contributing flow gone, only the rollup surviving) reports `"unknown"`/`0`, the same fallback a `connections_snapshot` row uses for an unrecognized local port.
- `processName` is at most 32 bytes everywhere it appears (KAN-313): the agent cuts a longer name from `lsof` at a UTF-8 character boundary (`MAX_PROCESS_NAME_BYTES` in `capture-agent/src/process_lookup.rs`). The limit counts raw bytes; it is sized so even 32 control bytes, each JSON-escaped to six, keep every rollup line below 4 MiB.
- `ja3Label` is the most recently observed non-empty label across every flow contributing to that host/pair — deliberately not "first ClientHello wins" the way a single connection's own `ja3Label` is, since a host with many short-lived TLS flows should show its current fingerprint. Omitted (not `null`) when no flow contributing to that host/pair has ever completed a TLS handshake.
- `durationMs` (conversation only) is `lastSeenMs - firstSeenMs`.
- `observedName` (endpoint only, JAM-21) is the name the local host asked for in an answered DNS response that listed this `host` among its A/AAAA records. Omitted (not `null`) when no live name is known. Rules: only a UDP/53 response matched to its query with rcode 0 teaches a name (unmatched, duplicate, error and DNS-over-TCP responses do not); the name is the *question* name, and an address counts only when an A/AAAA record's owner is the question or is reachable from it through the response's CNAMEs; only ASCII letters, digits, `-`, `_` and `.` up to 253 bytes are accepted, stored lowercase, and a name whose last label is all digits (`8.8.8.8`, `host.123`) is not learned, so an IP-shaped name never stands in for an address; one name per address, the most recent response winning; an entry lives `clamp(ttl, 1 h, 24 h)` on the agent's flow clock (replay time in replay mode) and is gone at exactly that time; the table holds `MAX_OBSERVED_DNS_NAMES` entries (see `docs/architecture.md`) and is cleared on an interface switch. It is passive and unauthenticated: the name is whatever the queried server said, and any process able to send a query, or any zone owner, can choose it (no on-path attacker is needed), so it is a separate field from `remoteHostname` (reverse DNS) and no new event carries it.
- Reverse-DNS/ownership and geoIP enrichment are not part of this wire event at all — they're looked up client-side, opt-in, exactly as a connection's own `enrichment` already is, just triggered once per `host` row instead of once per flow. `observedName` is the one name the agent itself supplies here, and it is not a substitute for them.

- `historyComplete` is `true` only if no eviction had been counted in that table when the entry was inserted. `false` means "may have earlier, evicted history": it is conservative, and does not say that this key was evicted.
- A key that returns after eviction starts from zero, with `firstSeenMs` at its return. Nothing is restored or estimated, and a conversation's `durationMs` covers only the time since the return. A flow that outlived its host's eviction counts again, once, towards the new entry.

**Which rows are sent.** The union of four top-N lists (bytes, packets, current rate, most recent), so between N and 4N rows, or every tracked key when fewer than N are tracked. The rank values are computed only from fields on the wire: `rxBytesTotal + txBytesTotal`, `rxPacketsTotal + txPacketsTotal`, `rxSpeed + txSpeed` and `lastSeenMs`. Ties go to the higher `lastSeenMs`, then to the older entry. Rows are sent oldest entry first, so a client's last tie-break is array position and it must preserve that order. For each ranking, descending, the first N rows a client computes are exactly the agent's top N *tracked* keys. Nothing is claimed about evicted keys. `lib/rollup-rank.ts` is the client side; `testdata/rollup-rank.jsonl` is the shared fixture.

**`bounds`** belongs to its own event's table: the two tables have separate caps and evict independently. The row set and its `bounds` are from one instant.
- `cap`, `topN` — the limits in force (`MAX_ENDPOINTS` or `MAX_CONVERSATIONS`, and `ROLLUP_TOP_N`; defaults 50,000, 50,000 and 200, accepted ranges 1 to 500,000, 1 to 500,000 and 1 to 1,000, startup-only).
- `tracked` — keys held now. `tracked` minus the rows sent is exactly the number held but not sent.
- `evictions` — eviction **events** since the last reset. It is not a number of distinct hosts: one key may be evicted more than once, so it is only an upper bound on them.
- `unkeyed` — packets since the last reset whose address did not parse. They are in no row and not in `totals`.
- `sinceMs` — time of the first packet recorded or counted as `unkeyed` since the agent started or last reset, in the same clock as `firstSeenMs`; `null` before any. The cumulative counters in `bounds` start there.
- `horizonMs` — the latest `lastSeenMs` among evicted entries, `null` if none. With a forward-moving clock, every key active after it is still tracked. Eviction follows packet **arrival**, not timestamps, so in a replay whose timestamps go backward this does not hold.
- `totals`, `evicted` — all traffic recorded since the last reset, and the part of it that belonged to evicted entries. `totals - evicted` equals the sum over the tracked keys, sent or not.

Counters are JSON numbers and saturate in the agent. Above 2^53 JavaScript loses precision, so the ranking guarantee and the balance hold only below that. The mapper accepts such values.

**Reset.** An interface switch (`set_interface`) clears both tables and every `bounds` counter, `sinceMs` and `horizonMs` included. `protocol_hierarchy_update` and `service_time_update` are not cleared. One tick built before a switch may arrive after `interface_changed`; its `tick_begin.interfaceEpoch` is the old one, so a client can ignore it (see "Delivery" above).

**Validation and version mismatch.** The mapper rejects an event whose `bounds` or rows are missing or malformed, including `tracked` above `cap` or more rows than `min(tracked, 4 x topN)`. `app/page.tsx` then clears that table and says its data could not be read, until the next valid event. These events replace `endpoint_update` and `conversation_update`, which the agent no longer sends; the names changed because a full list became a partial one. A page that receives the old events does not render them and says the running agent must be restarted. A tab opened before the upgrade ignores the new events (see `docs/troubleshooting.md`).

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** Each row, `bounds`, `bounds.totals` and `bounds.evicted` carry a map; `cap` and `topN` are structural. A row with `historyComplete: false` marks its totals, `flowCount` and `firstSeenMs` `partial_flow`. Absent with the flag off. Examples: `capture-agent/tests/fixtures/provenance/endpoint_rollup.json`, `conversation_rollup.json`.

### `service_time_update`

Sent once per tick (~1 second), first in the tick, before its `connections_snapshot` parts. Service response time per protocol (JAM-15), from `transaction::ServiceTimeStats`. Always one entry per protocol (`DNS`, then `HTTP`), so a client can show "0 answered" rather than guess why one is missing.

```json
{
  "type": "service_time_update",
  "summaries": [
    {"protocol": "DNS", "answered": 42, "unanswered": 1, "untracked": 0,
     "minUs": 310, "maxUs": 240000, "sampleCount": 42, "medianUs": 11200, "p95Us": 95000},
    {"protocol": "HTTP", "answered": 0, "unanswered": 0, "untracked": 0, "sampleCount": 0}
  ]
}
```

Maps to `ServiceTimeSummary[]` via `mapServiceTimeUpdateEvent` (`lib/agent-mapping.ts`).

Field notes:
- `answered`, `unanswered`, `untracked`, `minUs` and `maxUs` cover the whole run of the agent process. They are not reset by an interface switch, like `protocol_hierarchy_update`.
- `medianUs`/`p95Us` are nearest-rank percentiles (always an observed value, never interpolated) over the most recent `sampleCount` answered requests, at most 1,024 (`transaction::RECENT_SAMPLES`).
- `minUs`, `maxUs`, `medianUs` and `p95Us` are omitted, not zero, until a response has been matched.
- Times are measured at the capture point: server processing plus one network round trip from where the capture runs.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** Each summary carries a map; a timing field is labelled only when present. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/service_time_update.json`.

### `capture_stats`

Sent once per tick (~1 second), immediately after that tick's `protocol_hierarchy_update`. Reports capture health — issue #61.

```json
{
  "type": "capture_stats",
  "stats": {
    "received": 40213,
    "dropped": 0,
    "ifDropped": 0,
    "relayLaggedEvents": 0,
    "unparseableFrames": 0,
    "totalConnectionsObserved": 812,
    "capacityEvictions": 0,
    "idleEvictions": 47,
    "observedNameEvictions": 0,
    "tcpSampleRings": 12,
    "tcpSampleRingBytes": 1648608,
    "tcpSampleRingsRecycled": 0
  }
}
```

Note the nesting: fields sit under a `stats` key, not flat on the event — same shape as `traceroute_hop`'s `hop` key (`capture-agent/src/wire.rs`'s `CaptureStats { stats: CaptureStatsJson }`). `mapCaptureStatsEvent` (`lib/agent-mapping.ts`) owns this unwrap; pass it the full event, not `event.stats`.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** Inside `stats`, one entry per field. `received`, `dropped` and `ifDropped` are `observed`/`os`, or `unknown` until the first poll and throughout a file replay, when they are placeholder zeros. `ifDropped` is `unknown` on every platform but Linux, whose libpcap is the only one that reports it. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/capture_stats.json`.

Field notes:
- `received`, `dropped`, `if_dropped` come straight from `pcap::Capture::stats()` (`ps_recv`/`ps_drop`/`ps_ifdrop`) — cumulative since the capture handle opened, not per-tick deltas. `dropped` is the kernel/driver's capture buffer filling up before the agent could read from it; `if_dropped` is the network interface driver dropping frames upstream of that buffer (`0` on platforms that don't report it separately). Both are `0` until the capture thread's first successful poll (roughly one second after the agent starts).
- `relayLaggedEvents` is unrelated to the three fields above: it's the **agent's** own outbound backlog — a cumulative count (since agent start, not per-tick) of **stream** events dropped for a connected client (normally the Next.js relay) that fell behind its 1,024-event broadcast queue, oldest first (see `RecvError::Lagged` in `main.rs`), summed over every connected client. The agent does the counting. Any stream event can be dropped, not only `packet`/`decrypted_payload`. Since KAN-314, a tick's state events never go through that queue, so a large tick no longer overflows it; each client's own count, and the ticks it skipped, are in its `delivery_status`. A capture can have `dropped: 0` and still have a nonzero `relayLaggedEvents`.
- `unparseableFrames` is a fourth, independent signal: a cumulative count of frames the agent *did* receive from the capture handle but couldn't decode (e.g. malformed/truncated input or known encapsulation beyond the decoder nesting limit or opaque MACsec or undecoded PPPoE sessions, MPLS, PBB, E-tag, or IP-over-SNAP). Successfully framed non-IP Ethernet traffic (including ARP and unknown non-IP EtherTypes) is intentionally excluded: it is outside IP flow analysis, not evidence of degraded capture. Unlike `dropped`/`if_dropped`, counted frames did reach this process; unlike `relayLaggedEvents`, this has nothing to do with the relay's outbound side. The dashboard labels these as "frame(s) could not be parsed (non-IP traffic excluded)". The wire field name and shape are unchanged.

  Visibility trade-off: excluded ARP, LLDP, and 802.3/LLC traffic (such as STP) produces no packet/flow events and has no dedicated wire counter. This fixes misleading capture-health warnings without expanding the Rust/TypeScript contract; it does not provide non-IP traffic visibility. Ethernet padding on an otherwise decodable ARP frame does not change its classification. Unknown EtherType and LLC payload contents are not validated or certified valid. 802.3 lengths require all declared payload bytes (padding is allowed); reserved type/length values 1501–1535 remain failures. Undecoded PPPoE sessions (`0x8864`), MPLS (`0x8847`/`0x8848`), 802.1ah PBB (`0x88E7`), 802.1BR E-tag (`0x893F`), and 802.3 LLC/SNAP carrying IPv4/IPv6 (OUI `00-00-00` or `00-00-F8`) remain decode failures because they may carry IP (decoding is tracked in JAM-253). This is a fixed list, not proof that every other EtherType or SNAP protocol is IP-free. Encrypted/modified MACsec remains a decode failure because its opaque payload could contain IP; decodable cleartext MACsec follows its inner protocol.

  Capture truncation and decode failure are separate decisions. The existing capture-length check runs before classification and still reports when captured length is less than original length. A cut non-IP frame remains excluded from `unparseableFrames` if the available framing/known headers decode successfully; a cut Ethernet, VLAN, or ARP header, or an 802.3 payload shorter than its declared length, still increments the counter and emits a malformed-frame finding. An authenticated replay regression covers cut LLDP framing with the truncation warning preserved and no added parse-failure count.
- `totalConnectionsObserved` — the "N" half of an honest "showing N of M" horizon (JAM-6/GitHub #73): a cumulative count of every distinct flow this session's `FlowTable` has ever observed. A repeat packet on an already-tracked flow never inflates this, so it climbs only as genuinely new connections appear.
- `capacityEvictions`/`idleEvictions` — two independent reasons a flow can leave the table. `capacityEvictions` counts flows dropped because the table exceeded its capacity ceiling (`MAX_FLOWS`) — a nonzero, growing value here means this session is losing still-active flows under memory pressure, a materially different health signal from ordinary churn. `idleEvictions` counts flows evicted for going idle past their status-appropriate threshold — normal connection turnover, not a capacity concern.
- `observedNameEvictions` — cumulative count of observed DNS names (the `observedName` source on `endpoint_rollup`) dropped because the name table reached `MAX_OBSERVED_DNS_NAMES`, soonest-to-expire first. Names that simply expired are not counted. A nonzero, growing value means `observedName` may be absent for hosts whose DNS answer was seen earlier. The mapper treats it as optional (unlike its sibling counters): an agent that predates it omits the field, and the mapper then leaves it `undefined` rather than 0. The Connections view shows nothing for either `undefined` or 0 (it only displays a positive count).
- `tcpSampleRings`, `tcpSampleRingBytes`, `tcpSampleRingsRecycled` (KAN-129) — the cost of the per-flow TCP sample rings behind `tcp_samples`. `tcpSampleRings` is the number of rings held now (at most 128); `tcpSampleRingBytes` is their **reserved capacity**, not their fill (each ring reserves its full 4 096 × 32-byte sample buffer and both directions' 256-entry RTT tables from the start, 137 384 bytes in the current build, so at most about 17.6 MB); `tcpSampleRingsRecycled` is a cumulative count of rings taken from the least recently active flow because all 128 were in use. The first two rise and fall with the flows that own rings and are cleared by a `set_interface` switch; only `tcpSampleRingsRecycled` is a counter. The mapper treats all three as optional and leaves them `undefined` (unknown, not 0) for an older agent.
- The other nine counters are monotonically non-decreasing for the life of the agent process (never reset mid-run, even across a `pause`/`resume`).

Any connection's `packetLoss` (in `connections_snapshot`) is derived purely from observed TCP retransmits — it has no way to know about packets the kernel or the relay itself lost before ever reaching that computation. A nonzero `dropped`/`ifDropped`/`relayLaggedEvents`/`unparseableFrames` here means `packetLoss` figures elsewhere in this same tick may under-report actual loss; the UI treats these two as independent signals (see `app/page.tsx`'s capture-degraded banner and `ConnectionsView`'s loss-column caveat) rather than trying to merge them into one number.

- `replayWaiting` (JAM-18) — present and `true` only while the replay reader is held by `REPLAY_WAIT_FOR_IO_SERIES=1`, waiting for a first IO-graph series set. Omitted otherwise; the mapper leaves it `undefined`.

### `system_stats`

Sent once per tick (~1 second), after that tick's `capture_stats` and any `io_buckets` lines. Host/interface identity and aggregate throughput — issue #64. Replaces the placeholder `SystemStats` values the UI used to seed itself with client-side; every field here is a real measurement.

```json
{
  "type": "system_stats",
  "stats": {
    "hostname": "osi-gw-01",
    "interfaceName": "en0",
    "ipAddress": "192.168.1.104",
    "rxTotalMbps": 4.68,
    "txTotalMbps": 3.7,
    "rxPpsTotal": 480.0,
    "txPpsTotal": 220.0,
    "totalPacketsCaptured": 184200
  }
}
```

Note the nesting: fields sit under a `stats` key, same shape as `capture_stats`'s `stats` and `traceroute_hop`'s `hop` — not flat on the event.

Field notes:
- `hostname` — from `gethostname(2)`, read once at agent startup (not re-read per tick). Empty string if the syscall failed, never fabricated.
- `interfaceName`, `ipAddress` — the interface `detect_interface()` resolved at startup and its first assigned address; both fixed for the life of the process (restart the agent, e.g. after `CAPTURE_INTERFACE` changes, to pick up a different value). `ipAddress` is empty if the interface has no assigned address.
- `rxTotalMbps`/`txTotalMbps`/`rxPpsTotal`/`txPpsTotal` — aggregate interface throughput, computed from a **cumulative byte/packet counter delta between ticks**, divided by the tick's *actual* elapsed wall time (not assumed to be exactly 1s — a delayed tick still reports an honest rate). Deliberately not a sum over currently-live flows the way `layer_update`'s L3/L4 aggregates are: summing live flows moves when a flow evicts from the table even though nothing about the wire traffic changed, which would show as a throughput drop that never happened.
- `totalPacketsCaptured` — the same cumulative `pcap::Stat::received` count as `capture_stats.received` (see above), repeated here so this event is self-contained; not a separate counter.

What this event does **not** carry, and why: the placeholder `SystemStats` shape this replaces also had `interfaceSpeedMbps`, `duplexMode`, `macAddress`, `cpuUsagePct`, `memUsagePct`, and `uptimeSeconds`. None of these are measurable from this agent today — interface speed/duplex and the NIC's own hardware MAC would need additional, fiddlier platform-specific lookups; host CPU/memory/uptime are host-monitoring, not network-monitoring, and out of this agent's scope. Per issue #64's resolution, these are omitted entirely rather than wired up or faked — the UI renders an explicit "not wired" state for anything this event doesn't carry, never a zero formatted as a measurement.

### `agent_status`

Sent once per tick (~1 second), alongside `capture_stats`/`system_stats` — previously defined but never sent (the relay's `connection_status` event, below, is a separate, TCP-connection-derived signal and still exists independently). Revived by epic #55 (JAM-125) to carry the live/replay mode indicator file-replay needs.

```json
{
  "type": "agent_status",
  "status": {
    "interface": "lo",
    "capturing": true,
    "mode": "replay",
    "replaySource": "/Users/me/captures/incident.pcapng",
    "directionAttributionUnavailable": false
  }
}
```

Note the nesting: fields sit under a `status` key, same shape as `capture_stats`'s `stats`/`capture_file_status`'s own `status` — not flat on the event. `mapAgentStatusEvent` (`lib/agent-mapping.ts`) owns this unwrap, mapping to `AgentStatus` (`lib/types.ts`).

This section previously documented the event as flat, and `mapAgentStatusEvent` was written to match the doc rather than the agent (JAM-150). It never worked against a real agent: every tick threw `missing required field "interface"` into the SSE handler's catch, so the live/replaying/disconnected banner never left its default state. Corrected to what `capture-agent/src/wire.rs`'s `AgentStatus { status: AgentStatusJson }` has always emitted.

Field notes:
- `interface` — the same interface name reported by `system_stats.interfaceName`; repeated here so this event is self-contained.
- `capturing` — `true` whenever the capture loop is actively processing frames; `false` while `pause`d. Distinct from `mode`: pausing doesn't change live vs. replay.
- `mode` — `"live"` or `"replay"`, fixed for the life of the agent process (see `REPLAY_FILE` in [troubleshooting.md](troubleshooting.md#replaying-a-capture-file-instead-of-live-traffic)) — never changes mid-session; there is no runtime live↔replay switch.
- `replaySource` — present only when `mode` is `"replay"`; the file path passed via `REPLAY_FILE`.
- `directionAttributionUnavailable` — `true` for the whole session when replay had no derivable local-address information (`REPLAY_LOCAL_ADDRS` unset and the file's own Interface Description block carried no address option). Every connection in that session used a positional fallback (the packet's source treated as local by convention) rather than a real determination — see `capture-agent/src/flow.rs`'s `key_for`. Always `false` in live mode.

### `decrypted_payload`

Tier B only (opt-in, per-process decrypted TLS content via `osi-inspect` / `SSLKEYLOGFILE` — see `docs/superpowers/specs/2026-08-29-tls-interception-design.md`, Components §2–§5). Sent per HTTP/2 frame successfully decrypted and reassembled for a decrypt-eligible connection; rate-capped at the same 100/sec discrete-event budget as `packet`.

```json
{
  "type": "decrypted_payload",
  "payload": {
    "connectionId": "Tcp-192.168.1.10:51000-93.184.216.34:443",
    "direction": "client_to_server",
    "streamId": 3,
    "redacted": false,
    "dataBase64": "OmF1dGhvcml0eTogZXhhbXBsZS5jb20="
  }
}
```

Field notes:
- `connectionId` — matches a `connections_snapshot` row's `id`, so the browser can associate decrypted content with the connection/packet stream it belongs to.
- `direction` — `client_to_server` or `server_to_client`, derived from the endpoint that sent ClientHello.
- `streamId` (optional) — the HTTP/2 stream ID this frame belongs to; absent for content the agent couldn't attribute to a specific stream.
- `redacted` — `true` if this event's `dataBase64` decodes to a `[REDACTED]` placeholder (sensitive header name or bearer-token-shaped value; see `capture-agent/src/redact.rs`). The redaction pass runs on parsed HTTP/2 headers only — body content is never redacted (named limitation, not a bug).
- `dataBase64` — base64-encoded UTF-8 text: either a decrypted HTTP/2 header block (`Name: value` pairs joined by `\n`, after redaction) or a decrypted HTTP/2 DATA frame body.

**Refused outright over any non-loopback listener; once served through the LAN-access Caddy mTLS proxy (`deploy/`), requires the `X-Mtls-Verified: true` upstream header** — see `lib/decrypted-payload-gate.ts`'s `isDecryptedPayloadAllowed` (used by `app/api/stream/route.ts`; kept in its own module rather than exported from the route file because Next.js's typed-routes build step rejects non-standard exports from `route.ts`). A request with no such header at all (direct loopback, no Caddy in front) is allowed; a request proxied through Caddy without a verified client cert is refused. This is the same event type in both cases — the gating happens relay-side, per-connection, not by the agent withholding the event.

TLS records are reconstructed from in-order TCP bytes per direction. Each direction has its own traffic secret, record sequence, and HTTP/2/HPACK decoder. Unsupported suites and missing keys produce `decryption_status`; a TCP gap or authentication failure ends decryption for that direction so unauthenticated or misordered content is never emitted.

### `decryption_status`

This additive event reports why opted-in traffic cannot be decrypted. It contains no ciphertext, plaintext, or key material and is not subject to the `decrypted_payload` rendering gate.

```json
{
  "type": "decryption_status",
  "status": {
    "connectionId": "Tcp-192.168.1.10:51000-93.184.216.34:443",
    "direction": "server_to_client",
    "status": "desynchronized",
    "reason": "tcp_gap"
  }
}
```

`status` is `unavailable` for a missing key, unsupported cipher, unobserved handshake, or budget eviction; it is `desynchronized` when record boundaries or authentication can no longer be trusted. Reasons are bounded agent values (`no_key`, `unsupported_cipher`, `handshake_not_observed`, `evicted_budget`, `early_data_unresolved`, `tcp_gap`, `capture_truncated`, `overlap_conflict`, `record_invalid`, `record_overflow`). Consumers should tolerate future reason strings.

### `traceroute_hop`

Sent once per resolved hop, progressively, as a `trace_route` control message's trace runs — never automatically, and never more than once per hop (see the `trace_route` control message below for what triggers a trace at all).

```json
{
  "type": "traceroute_hop",
  "hop": {
    "targetIp": "93.184.216.34",
    "hopNumber": 4,
    "hopIp": "12.122.1.1",
    "rttMs": 18.4
  }
}
```

Note the nesting: hop fields sit under a `hop` key, not flat on the event — this matches `capture-agent/src/wire.rs`'s `TracerouteHop { hop: Box<TracerouteHopJson> }` (an internally-tagged enum variant holding a single named struct field, which serde nests rather than flattens). This doc previously showed a flat shape here, which two independent call sites each copied — see [issue #46](https://github.com/usjbro/network_monitor/issues/46).

Maps to `TracerouteHop` (`lib/types.ts`) via `mapTracerouteHopEvent` (`lib/agent-mapping.ts`), which owns this unwrap — pass it the full event, not `event.hop`.

Field notes:
- `hopIp`/`rttMs` are both **omitted from the JSON entirely** (not `null`) when that hop got no reply within its retry budget — this is expected, real trace data ("no response at this hop"), not an error. See the design spec's Error handling & lifecycle section.
- `hopNumber` never exceeds the hop ceiling (30); a trace stops early once `hopIp` equals `targetIp` (destination reached) or the total-trace timeout (45s) elapses.
- `targetIp` is repeated on every hop of a given trace so the relay/browser can correlate hops to the trace that produced them without tracking a separate trace-id — see `docs/geoip-protocol.md` for how the relay uses this same field to attach geoIP results.
- `sessionId` (KAN-226, additive): present only when the agent runs with `MEASUREMENTS=1`. It names the traceroute session the hop came from (see "Measurement events"); consumers that don't know it ignore it. Without the flag the event is byte-for-byte as above.
- `fieldProvenance` (KAN-215, additive, `PROVENANCE=1`): inside `hop`, labelling `hopIp` and `rttMs` as `measured`/`trace_route`. A hop with no reply has neither field and no map. From `capture-agent/tests/fixtures/provenance/traceroute_hop.json`:

  ```json
  {"type":"traceroute_hop","hop":{"targetIp":"192.0.2.7","hopNumber":1,"hopIp":"192.0.2.1","rttMs":1.5,"sessionId":"ms-1765700000000-0",
    "fieldProvenance":{"hopIp":{"label":"measured","confidence":"high","source":"trace_route"},"rttMs":{"label":"measured","confidence":"high","source":"trace_route"}}}}
  ```

### `capture_config`

Reports the capture-time controls currently in effect — issue #68. A stream event since KAN-314, sent:
- when a `set_capture_filter`/`set_snaplen` change, or an interface switch, changes them;
- to each client on connect, right after `io_series_status`;
- to a client again after it dropped stream events, in case the drop lost a change.

It is no longer repeated every tick: a tick built before a filter change but delivered after it would have put the old filter back. The relay keeps the latest one and sends it to a browser tab that opens later (`AgentClient.latestCaptureConfig`), as it does for `io_series_status`.

```json
{
  "type": "capture_config",
  "config": {
    "filter": "tcp port 443",
    "snaplen": 96
  }
}
```

Note the nesting: fields sit under a `config` key, same shape as `capture_stats`'s `stats`/`traceroute_hop`'s `hop` — not flat on the event. `mapCaptureConfigEvent` (`lib/agent-mapping.ts`) owns this unwrap.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** Inside `config`: `filter` and `snaplen`, `observed`/`agent` (a `null` filter included). Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/capture_config.json`.

Field notes:
- `filter` — the active BPF capture filter expression, or **explicit `null`** (not omitted) when no filter is active, the default. `requireField`'s undefined-only check lets `null` through as a real, present value rather than throwing.
- `snaplen` — bytes retained per captured frame; anything beyond this is truncated by the kernel before the agent ever sees it. `65535` (`DEFAULT_SNAPLEN` in `capture-agent/src/main.rs`) at startup — effectively "full frame" for any real interface's MTU.

### `capture_config_error`

Sent once, immediately, when a `set_capture_filter`/`set_snaplen` control message is rejected — an invalid BPF expression, an oversized filter, an out-of-range snap length, or a reopen failure. Unlike `capture_config` above, this is a one-off signal, not a per-tick snapshot: it carries no nested envelope.

```json
{"type": "capture_config_error", "message": "invalid capture filter: syntax error"}
```

The rejected change never takes effect — the previous, still-active `filter`/`snaplen` keeps running, and no new `capture_config` is sent for it. The UI (`app/page.tsx`) treats this as a dismissible banner rather than clearing it on the next `capture_config`, since a later re-send of the same unchanged config (on reconnect, or after a drop) isn't evidence the rejection was resolved.

### `capture_file_status`

Sent once per tick (~1 second), reporting whether the agent is currently writing captured traffic to a pcapng file on disk — capture-to-file (epic #55/JAM-132/GitHub #70), ring rotation (JAM-5/GitHub #72). It is a persistent snapshot resent every tick, not triggered by the `start_capture_file`/`stop_capture_file` control messages (below) arriving.

```json
{
  "type": "capture_file_status",
  "status": {
    "writing": true,
    "path": "/Users/me/captures/incident-0002.pcapng",
    "bytesWritten": 1048576,
    "ringFile": 2,
    "backpressureDrops": 0
  }
}
```

Note the nesting: fields sit under a `status` key, same shape as `capture_stats`'s `stats`/`traceroute_hop`'s `hop` — not flat on the event. `mapCaptureFileStatusEvent` (`lib/agent-mapping.ts`) owns this unwrap.

Field notes:
- `writing` — `true` while a capture-to-file run is active. `false` both before the first `start_capture_file` of the process's life and after a run stops (operator-requested or autostop) — the fields below keep reporting that run's last known values in the `false` case too (see next bullet), rather than resetting.
- `path`/`bytesWritten` — the currently (or, if `writing` is `false`, most recently) active file's path and cumulative bytes written. Present starting with the first successful `start_capture_file`; absent (`path`) or `0` (`bytesWritten`) before that. Only reset by the *next* successful `start_capture_file`, so a client sees the run's actual end state rather than the fields just disappearing the moment it stops.
- `ringFile` — present only while `ring` was configured on the active/most-recent `start_capture_file` request; a plain, non-rotating capture never has a ring file number at all. Counts up from `1` each time the writer rotates to a new file.
- `ringTotal` — reserved for a future fixed-size ring (wraps after N files); every ring mode this agent implements today (`size`/`duration`/`count`) rotates indefinitely rather than wrapping, so this is always absent.
- `autostopReason` — present only on the one tick a run just stopped itself: `"duration"`/`"totalSize"` (an autostop condition configured on `start_capture_file` fired) or `"lowDisk"` (the disk-space guard fired — free space on the target volume dropped below its floor, default 500MB). Absent while still actively writing, and absent again on an operator-requested `stop_capture_file` (that's not an *auto*-stop).
- `backpressureDrops` — cumulative count of packets the writer's bounded internal queue couldn't accept because the writer thread was falling behind (e.g. a slow disk) — never silently dropped from the operator's view even though the frame itself is gone. Distinct from `capture_stats`'s `dropped`/`unparseableFrames` counters above, which are about the kernel and the parser respectively, not this writer.

### `capture_file_error`

Sent once, immediately, when a `start_capture_file` control message is rejected — an invalid or unsafe path, a ring/autostop configuration with an invalid mode or a zero threshold, a capture already active (the operator must `stop` first), the previous capture file still closing, the writer's queue full ("busy; try again"), the writer thread gone ("has stopped"), or free space already below the disk-space-guard floor. Same flat, one-off shape as `capture_config_error`/`interface_error`.

```json
{"type": "capture_file_error", "message": "a capture is already active — stop it first"}
```

The rejected request never takes effect — if a capture was already running, it keeps running unchanged; if none was, none starts. The *next* `capture_file_status` tick reports that unchanged state, same "rejection doesn't imply a state change" posture as `capture_config_error`.

### `capture_file_finalized` (KAN-327)

A stream event, sent once for each capture file the agent closes cleanly: flushed, synced and renamed to its final name (ring members drop their `.partial` suffix first). A plain recording sends one when it stops; a ring sends one per rotated-out member and one for the last member. A file whose close or rename fails, or that had any failed write or flush while open (a block may be cut short, as when the disk fills), is logged to stderr and sends nothing; a torn file is still closed and renamed, so the operator keeps it. Flat, like `capture_file_error`; it needs no flag, because it exists only after an operator's `start_capture_file`.

```json
{"type":"capture_file_finalized","path":"/Users/me/captures/run1-0003.pcapng","runId":"0b0c8a52-6f4e-4d2a-9c11-3f2a6b7e8d90","segment":3,"bytes":104857600,"sha256":"<64 lowercase hex>","packets":812345,"firstTsNs":"1800000000123456789","lastTsNs":"1800000060123456789","backpressureDrops":2,"reason":"rotated"}
```

- `path`: the file's final path, as the operator's `start_capture_file` resolved it. Removed on the feed (above).
- `runId`: a random version-4 UUID made when `start_capture_file` opens the first file, shared by every segment of that run.
- `segment`: `0` for a plain recording; the ring member number (from 1, as in the file name's `-0001`) otherwise.
- `bytes`, `sha256`: the whole file as it sits on disk, headers and interface statistics included; `sha256` is lowercase hex. Computed while writing, so the agent never reads the file back.
- `packets`: Enhanced Packet Blocks in the file.
- `firstTsNs`, `lastTsNs`: the first and last packet's capture time, nanoseconds since the Unix epoch, as decimal strings so JSON numbers can't round them. Absent when `packets` is 0.
- `backpressureDrops`: packets the writer's full queue refused while this file was the open one (the per-file share of `capture_file_status`'s cumulative count).
- `reason`: `stopped` (`stop_capture_file`), `rotated` (a ring rotation), `autostop` (an `autostop` limit) or `lowDisk` (the disk-space guard).

### `interface_list`

Sent on-demand, once, in response to a `list_interfaces` control message (below) — issue #69. Unlike `system_stats`, this is not a per-tick snapshot; the header's interface picker requests it lazily (when opened), not automatically.

```json
{
  "type": "interface_list",
  "interfaces": [
    { "name": "en0", "addresses": ["192.168.1.104"] },
    { "name": "lo0", "addresses": ["127.0.0.1", "::1"] }
  ]
}
```

Only interfaces `is_capturable` accepts (at least one assigned address) are ever included — an addressless interface can't be attributed as local/remote by `FlowTable` and would silently capture nothing if selected, so it's filtered out before the browser ever sees it as a choice, same principle as the `CAPTURE_INTERFACE` startup override's own rejection of one. `interfaces` can be an empty array (no capturable interfaces found) — that's reported honestly, not treated as an error.

### `interface_changed`

Sent once, immediately, on a successful `set_interface` — an ack for UI responsiveness (e.g. closing the picker, clearing an earlier `interface_error`) rather than waiting for the next `system_stats` tick, which also carries the same `interfaceName`/`ipAddress` every tick thereafter as the enduring source of truth.

```json
{"type": "interface_changed", "interface": {"name": "lo0", "ipAddress": "127.0.0.1"}, "interfaceEpoch": 1}
```

Note the nesting: fields sit under an `interface` key, same shape as `capture_config`'s `config`/`traceroute_hop`'s `hop` — not flat on the event. `interfaceEpoch` (KAN-314) is top-level: the switch count this interface began, as carried by every later `tick_begin`.

### `interface_error`

Sent once, immediately, when a `set_interface` control message is rejected — an oversized name, no matching interface, an addressless (uncapturable) interface, a device-list/open failure, or an unsupported link type on the target interface. Same flat, one-off shape as `capture_config_error`.

```json
{"type": "interface_error", "message": "no such interface: en9"}
```

The rejected switch never takes effect: the previous capture handle, link type, local-address list, and `FlowTable` all keep running exactly as they were — nothing is torn down speculatively before the new interface is confirmed to actually work. Unlike `capture_config_error`, the UI clears this banner automatically once `interface_changed` arrives, since that event only ever fires on a *successful* switch — real evidence the rejection was resolved, not just an unrelated periodic re-send.

### `io_series_status` (JAM-18)

The agent's single shared IO-graph series set. Sent on every `set_io_series` (accepted or refused) and, once, straight to each newly authenticated agent connection, before any other event. The relay caches the latest one and replays it to every new SSE subscriber right after `connection_status`, so a tab opened on an already-connected relay still learns the set; the cache is cleared when the agent disconnects. Flat: fields sit beside `type`.

```json
{"type":"io_series_status","revision":1,"requestId":"c41f09aa","epoch":"f181901688f7d41c","replayWaiting":false,
 "series":[{"id":"all","filter":"","ok":true},
           {"id":"big","filter":"frame.len > 1000 and ==","ok":false,"error":{"message":"Unexpected token","token":"==","position":21}}]}
```

- `epoch` — random per agent process. A new epoch is a new history; revisions restart with it.
- `revision` — assigned by the agent, strictly increasing within an epoch; 0 before any set.
- `requestId` — echoed from the `set_io_series` this answers; absent on the connection bootstrap.
- `rejected` — present when that `set_io_series` was refused: `conflict` (stale `baseEpoch`/`baseRevision`), `too_many_series`, `invalid_id`, `duplicate_id`, `filter_too_long`, `invalid_aggregate`, `invalid_request_id`, `invalid_epoch`. `series` is then the unchanged current set.
- `series[]` — every entry carries its authoritative `filter` source, so any tab can rebuild the editor and resend the other series unchanged. A filter that fails to compile is kept with `ok:false` and its `error` (same `message`/`token`/`position` as the browser's display-filter errors; `position` is in UTF-16 code units) and is never counted. An empty filter means every parsed frame. `connection.*` and `*.response_to` are rejected for series: the first is never present on a packet, and the second exists only when the request was itself sent to the browser, so it would count a sample.
- `replayWaiting` — the replay barrier is still waiting (see `REPLAY_WAIT_FOR_IO_SERIES`).
- `aggregate` — echoed, as sent, on an aggregate series (Task 5; see `set_io_series`). An aggregate whose `field` is not a uint field makes that series `ok:false`, with an `error` whose `token` is the field and `position` 0; it is shown and never counted, like a filter error.

### `io_buckets` (JAM-18)

Closed 100 ms buckets for every series, sent from the 1 s emitter tick. Flat. Never subject to the packet-event limiter.

```json
{"type":"io_buckets","revision":1,"epoch":"f181901688f7d41c","bucketMs":100,
 "coveredFromMs":1794120000000,"coveredToMs":1794120001000,"notObserved":[],
 "loss":{"kernelDropped":0,"ifDropped":0,"unparseable":0,"evaluationSkipped":0},
 "series":[{"id":"all","late":0,"lateBuckets":[],"buckets":[[1794120000000,4,192],[1794120000100,4,192]]},
           {"id":"big","late":0,"lateBuckets":[],"buckets":[]}]}
```

- **Counts are complete, not sampled.** Each series' filter is evaluated in the agent on every parsed IP frame, before the packet-event limiter, over the same field tree the browser's `packet` events carry (`build_packet_fields` plus transaction fields such as `dns.time_us`). Non-IP frames (which the agent skips entirely) and unparseable frames are not series inputs; unparseable frames are reported in `loss`.
- **Buckets** are `[startMs, packets, bytes]`, keyed by the frame's own timestamp (capture time live, recorded time in replay), `startMs` a multiple of 100. **Bytes are the on-wire (original) length**, while `frame.len` in filters is the captured length, so under snap-length truncation a `frame.len` filter and the byte count can legitimately disagree.
- **Sparse and gap-explicit.** Only non-empty buckets are listed. Every bucket in `[coveredFromMs, coveredToMs)` that is neither listed nor inside a `notObserved` range is a true zero. Consecutive messages' covered ranges abut; time outside them is unknown, never zero. A message may cover zero time (`coveredFromMs == coveredToMs`) when it only reports late frames or a marker.
- **Closing.** A bucket closes once the closing clock passes its end by 500 ms. The closing clock is the newest frame timestamp seen (a high-water mark that never moves backwards), in replay and live alike; on a quiet live link, each 1 s read timeout advances it to wall-clock time, so covered zero-traffic time keeps being published. End of file (or a replay read error) closes every open bucket, so no tail is lost.
- **Late frames.** A frame whose bucket already closed (out-of-order file, clock step, a file with a timestamp reset) is never added to that bucket. It is reported in `lateBuckets` against its original bucket, at most 256 entries per series per message; the rest are summed into `late`. After a backward timestamp reset in a file, the frames behind the high-water mark show as late, not on a fabricated timeline.
- **`notObserved`** — `interface_switch` (the span of a runtime `set_interface`), `replay_error` (a zero-length marker at the point the file stopped being readable) and `backlog` (live only: the emitter fell more than an hour of buckets behind, and those frames were not counted; also summed in `loss.evaluationSkipped`). Unknown reasons map to `unknown` in the browser. Pause has no marker: while paused the agent stops reading, the kernel keeps buffering, and frames read after `resume` are counted; frames the kernel dropped meanwhile show in `loss.kernelDropped`.
- **`loss`** — deltas since the previous `io_buckets` that carried them, attached to the first line of a tick: kernel and interface drops (live), unparseable frames, and backlog frames.
- **Bounds.** At most 8 series; every line is at most 64 KiB (a tick's buckets are split across lines, never truncated); at most 8 lines per tick. In replay the capture thread blocks rather than drop when more than about an hour of buckets is queued.
- **Aggregates** (Task 5, spec D10). A series with an `aggregate` sends 7-tuples `[startMs, packets, bytes, count, sum, min, max]` in `buckets`; plain series keep the 3-tuple. `count` is how many of the bucket's matched on-time frames had the field, and `sum`/`min`/`max` are over their values. The value is the field's first occurrence in the frame (the same lookup a filter uses; `frame.len` is the captured length). `sum` is exact (a `u128` in the agent): a JSON number up to 2^53 - 1 and a decimal string above it, like a uint field's value. `min` and `max` are `null` when `count` is 0. The agent computes all four whatever `fn` is; `fn` only says what the chart plots, and AVG is sum ÷ count at every interval, never an average of averages. Late frames carry no aggregate: their counts go to `lateBuckets` (3-tuples) and their field values to no bucket.
- **Revision changes.** On a new set, the old set's open buckets are closed and reported under the old revision, and counting restarts under the new one. A browser keys history by `(epoch, revision)`.
- **Cost** (JAM-18 Task 2 benchmark, `capture-agent/tests/io_graph_bench.rs`, one development machine): while any series is configured, the agent builds a field tree for every frame. End to end in fast replay of 200 000 mixed frames: 3 742 ns/frame with no series, 7 277 with 1, 7 804 with 8 (2.09×). Almost all of it is the field tree; evaluating 8 filters instead of 1 adds about 0.5 µs. With no series configured the cost is one atomic load per frame. Re-run with aggregates (Task 5, same machine): 3 566 ns/frame with no series, 8 091 with 8 plain series, 8 406 with 8 series that each also aggregate a field (about 0.3 µs more); per frame, outside the agent, aggregates added 193 ns over 8 plain series.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** The line, `loss`, each `notObserved` row and each series carry a map; `revision`, `epoch`, `bucketMs` and `id` are structural. A series' buckets carry `capture_drops` when the batch's `loss` (sent on its first line) reports kernel or interface drops; every line of that batch is flagged. A labelled line still fits `MAX_LINE_BYTES` (64 KiB). Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/io_buckets.json`.

### `tcp_samples` (KAN-129, KAN-130)

The reply to one `get_tcp_samples` (below): one page of a TCP flow's sample ring, written **only to the agent connection that asked** and never through the broadcast channel, so it never reaches another relay connection, the SSE feed or any `on('event')` listener. The relay correlates it by `requestId` (`lib/agent-request.ts`) and returns it, with `requestId` removed, as the body of that `POST /api/tcp-samples` response. Flat. Design: `docs/superpowers/specs/2026-11-11-tcp-stream-graphs-design.md` D5, as amended by the plan's A1–A5.

```json
{"type":"tcp_samples","requestId":"9f2c41d07e1a4b6c8d3e5f708192a3b4","connectionId":"Tcp-192.168.1.10:51000-93.184.216.34:443",
 "found":true,"stale":false,"generation":"4be1a07c9d22f310:17",
 "handshakeSeen":true,"windowScale":{"local":7,"remote":8},
 "seqBase":{"outbound":1294467712,"inbound":3011845120},"relativeTo":"isn",
 "firstIndex":18230,"nextIndex":21302,"more":true,"droppedOlder":18230,
 "samples":{"tUs":[1794120000000000,1200,1350],"seq":[0,1,1449],"ack":[0,1,1],"win":[65535,131328,131328],
            "len":[0,1448,1448],"flags":[2,24,24],"mark":[1,1,3],"rttUs":[0,0,0]}}
```

- **Key order.** `type` is the first key and `requestId` the second: the relay recognises a reply line before parsing it, so a line that reaches it over the ceiling fails its request with 502. (The agent never sends such a line; see Bounds.)
- **Absent cases carry no page.** `found: false` (the id is not a TCP flow the agent tracks, does not parse, or the flow has no ring) has only `type`, `requestId`, `connectionId`, `found`, `stale`. `stale: true` (the request's `generation` is not the ring's current one) adds the current `generation` and nothing else; the reader discards what it holds and starts again from index 0.
- `connectionId` is echoed byte for byte, even when it does not parse (the relay answers 502 when it differs from what it sent).
- `generation` — `"<epoch>:<counter>"`: 16 lowercase hex digits of a random per-process epoch, then the decimal ring counter. A ring reused for another flow, or a flow that reappears on the same tuple, gets a new generation.
- `handshakeSeen` — both the SYN and the SYN-ACK were captured. `windowScale` — `{local, remote}` shift counts (clamped to 14) when both captured SYNs carried the option; `null` means windows are raw. `relativeTo` — `isn` when both `seqBase` values are the captured ISNs, `firstSeen` when a direction's handshake was not captured and its base is its first seen sequence number. The mapper turns any other value into `unknown`.
- **Columns.** `samples` holds eight arrays of equal length, one entry per captured segment of either direction, in capture order:
  - `tUs` — `tUs[0]` is the frame timestamp in µs since the epoch (capture time live, recorded time in replay); every later entry is a **signed** delta from the previous sample, negative when a replayed file's timestamps go backwards. A timestamp above 2^53 − 1 is sent as 2^53 − 1, so every value is exact in JSON.
  - `seq` — relative to the sending direction's `seqBase`, across the 2^32 wrap. `ack` — relative to the receiving direction's `seqBase`, 0 on a segment without ACK.
  - `win` — scaled when `mark` has `WIN_SCALED`, otherwise the raw header value. `len` — TCP payload bytes. `flags` — header flags at their wire positions (FIN 1, SYN 2, RST 4, PSH 8, ACK 16).
  - `mark` — agent marks: `OUTBOUND` 1 (sent by the local side), `RETRANSMIT` 2, `WIN_SCALED` 4, `ZERO_WINDOW` 8, `RTT` 16. Bits a client does not know are kept as sent.
  - `rttUs` — valid when `mark` has `RTT`: the time from the first transmission of the data this ACK newly acknowledges to the ACK, under Karn's rule (no sample for retransmitted data, nor for data that was in flight after it, whose ACK waited for the retransmission). **RTT is measured at the capture point**, not end to end: on the host that sent the data it approximates the path RTT; captured in the middle of the path, it covers only the part beyond the capture point. The handshake RTT is not in this reply; it stays on the connection as `latencyMs`.
- **Paging.** Each sample has a per-ring `u64` index. A reply returns at most **3 072** samples from `max(fromIndex, firstIndex)`. `firstIndex` is the oldest index the ring still holds; `nextIndex` is the first returned index plus the number returned, the index to ask for next; `more: true` means the ring already holds samples at or after `nextIndex`, so the reader asks again at once. A `fromIndex` at or past the ring's write index returns no samples, `more: false`, and `nextIndex` equal to the write index (which can be lower than the `fromIndex` asked for). `droppedOlder` is `firstIndex − fromIndex` when `fromIndex < firstIndex` (samples asked for that the ring had already overwritten), else 0. A full ring (4 096 samples) takes two requests.
- **`head` (KAN-130).** The ring pins copies of its first 16 samples (indices 0–15) so a long flow's handshake survives the rolling buffer. A page carries a `head` object only when `fromIndex` is below the number of head samples recorded **and** the ring no longer holds `fromIndex` in its rolling buffer (`firstIndex > fromIndex`). It holds the head samples from `fromIndex` up to `min(16, firstIndex)`, so no index appears in both `head` and `samples`. Its layout is `samples`' (the same eight columns, `tUs[0]` absolute, the same `seqBase`s) plus `firstIndex`, the index of its first entry. Absent otherwise, including before the ring wraps, when the head is ordinary `samples`. A reader keeps the head it got: later requests start past it.
- **`labels` (KAN-130).** `[index, kind, text]` for every labelled sample in this page's `head` or `samples`, in index order; always present (possibly `[]`) on a page, never on an absent case. Kinds: `tls_client_hello` (`ClientHello (SNI: <sni>)`, only for a ClientHello with SNI), `tls_server_hello` (`ServerHello`, from the segment's first six payload bytes: record type 22, version major 3, handshake type 2), `http_request` (`HTTP <method> <path>`, the path's query and fragment removed) and `http_response` (`HTTP <status> [<reason>]`, the reason already redacted). **This is the reply's only payload-derived content.** The text is printable ASCII of at most 64 bytes: anything else is escaped as `\u{..}` and a cut is marked `...`. For a message reassembled from several segments the label is on the segment that completed it. A ring keeps at most 32 labels; labels on head samples are never evicted, and a rolling label goes with its overwritten sample or, when the table is full, the oldest rolling label goes first.
- **Bounds.** 3 072 samples cost at most 79 bytes each with every column at its maximum. With a 16-sample head at its maximum and 32 labels whose text needs JSON escaping in every byte, the measured worst-case line is 226 620 bytes (`wire.rs` test `a_full_page_with_a_maximal_head_and_labels_fits`), so every reply fits the 256 KiB line ceiling (LF included) whatever the values. The agent still measures the line before writing it; an over-ceiling line is a bug, is not written, and is logged as one stderr line with its size (never its contents), and the request ends as a 504 at the relay.
- **Mapper.** `mapTcpSamplesReply` (`lib/agent-mapping.ts`) returns one object per sample with absolute timestamps and an `outbound` flag, keeps `seq`/`ack` relative, and ignores unknown fields. It throws on columns of different lengths, non-integers, out-of-range values (including a window shift above 14), a reconstructed timestamp or index that is not a non-negative safe integer, and indices that do not cover the page (`nextIndex − samples < firstIndex`). It decodes `head` with the same rules (throwing on the same faults) into `{ firstIndex, samples }`, or `null` when absent. A label that is not a 3-tuple of a non-negative safe-integer index, a string kind and a printable-ASCII text of at most 64 characters is dropped, never fatal; an unknown kind is kept for the UI to show as unknown. A reply without `labels` (an agent before KAN-130) maps to `labels: []`.

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** The reply's map is its last key, so `type` stays first and `requestId` second. It covers `found`, `stale` and the page's own fields; `windowScale`, `seqBase`, `samples` and `head` (its columns) carry their own. Request echoes and paging fields are structural. A labelled reply still fits the line ceiling. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/tcp_samples.json`.

### `stream_data` (KAN-110, Follow Stream)

The reply to one `get_stream` (below), built by `capture-agent/src/follow_response.rs`: one page of a retained TCP conversation, written **only to the agent connection that asked**, never through the broadcast channel. Design: `docs/superpowers/specs/2026-10-31-follow-stream-design.md` D4, with plan P2 (`relay_port_mismatch`) and P3 (`clientIsLocal`).

```json
{"type":"stream_data","requestId":"0123456789abcdef0123456789abcdef","connectionId":"Tcp-10.0.0.1:40000-93.184.216.34:80",
 "enabled":true,"found":true,"stale":false,"generation":"000000000000feed:1","flowStartCaptured":true,"closed":false,"clientIsLocal":true,
 "directions":{
   "clientToServer":{"classification":"cleartext","tlsFrom":null,"offset":0,"nextOffset":67,"storedBytes":67,"seenBytes":68,"stoppedReason":null,
     "gaps":[{"at":63,"missing":10,"reason":"missing"}],"conflictingOverlapBytes":0,
     "redactedRanges":[{"start":31,"len":19,"reason":"credential"},{"start":63,"len":4,"reason":"uncertain"}],"dataBase64":"R0VUIC8g..."},
   "serverToClient":{"classification":"cleartext","tlsFrom":null,"offset":0,"nextOffset":38,"storedBytes":38,"seenBytes":38,"stoppedReason":null,
     "gaps":[],"conflictingOverlapBytes":0,"redactedRanges":[],"dataBase64":"SFRUUC8x..."}},
 "turnsFrom":0,"turnsNext":null,
 "lastTurn":{"index":3,"dir":"s2c","start":17,"len":21,"firstSeenMs":15000},
 "turns":[{"dir":"c2s","start":0,"len":16,"firstSeenMs":10000},{"dir":"s2c","start":0,"len":17,"firstSeenMs":10000},
          {"dir":"c2s","start":16,"len":51,"firstSeenMs":13000},{"dir":"s2c","start":17,"len":21,"firstSeenMs":15000}]}
```

That line is the first in `lib/__tests__/fixtures/stream-data-samples.jsonl`, which is the encoder's real output (its test fails when the two differ); `dataBase64` is shortened here.

- **Local conversations.** If both endpoints are local, the lexicographically smaller `(IP string, port)` is the canonical local side, so reversed packets share one connection ID. `clientIsLocal` says whether the handshake client is that canonical side, not whether only that endpoint belongs to this host. Local/remote and TX/RX fields follow the same canonical orientation.
- **Replay expiry.** Five minutes after replay EOF or read failure, original retained bytes expire without extending capture time. Reads never refresh the deadline. The emitter clears expired entries and each request checks expiry before encoding; an expired flow returns `found: false`. Already fetched copies are outside this store deadline.
- **Order of checks.** Follow Stream off: `enabled: false`, nothing else. Otherwise the request's `relayPort` must equal the agent's `RELAY_PORT`, or the reply is `unavailable: "relay_port_mismatch"` (plan P2) before any entry is looked up. Then no entry for `connectionId`: `found: false`. A `generation` that is not the entry's current one: `stale: true` with the current `generation` (the client restarts from offset 0 without one). Only then is content sent. Every reply but the last has empty pages (`classification: "pending"`, zero offsets and counts, no gaps, ranges or data), no turns and `lastTurn: null`; `generation` is `null` except on a stale reply. `busy: true` is a content-free reply for a connection whose reply budget is full. The agent never sends it today, since it writes one reply at a time per connection, but it stays in the contract and the relay must treat it as retryable.
- **Pages.** Per direction a page covers stored bytes `[offset, nextOffset)`: at most 32 768 bytes, stopping at the emission horizon (bytes still withheld while TLS classification or a header is uncertain are not sent). `dataBase64` is exactly those bytes, every redacted byte already replaced with `*`; `redactedRanges` are clipped to the page and use absolute offsets. A page carries at most 128 gaps and 128 ranges; when its window holds more, the page ends at the first one left out, so metadata is never dropped and `nextOffset` always moves past `offset` while bytes remain. A gap belongs to the page holding its offset `at`. One at the very end of the stored bytes belongs to the empty page that starts there (the request after the last data page), and is sent only once the direction is closed or stopped with nothing withheld, so no gap appears on pages at two different offsets. Gaps at the same offset are merged: `missing` adds up, and the reason is `snaplen_likely` only if every merged hole was. Offsets and lengths count stored bytes, not TCP sequence space.
- **Turns** page separately from data: at most 256 from `turnsFrom`, and `turnsNext` is the next index or `null`. `lastTurn` is always the current final turn, even when `turnsFrom` is past it, because a live final turn keeps growing.
- **Counters.** `seenBytes` (observed payload bytes, retransmissions included) and `conflictingOverlapBytes` are `u64`; `firstSeenMs` is capture-time milliseconds.
- **Bounds.** The whole line, LF included, is at most 196 608 bytes. The agent writes it through a writer that refuses to pass that, into a buffer preallocated to exactly that size, and zeroizes the buffer and its scratch copies afterwards. An over-ceiling line is a bug and is not sent.
- **Mapper.** `mapStreamData` (`lib/agent-mapping.ts`) throws on any structural or bounds fault: a request ID that is not 32 lowercase hex characters, a non-canonical `generation`, a non-integer or out-of-range number, `dataBase64` that is not base64, over a page, or not exactly `nextOffset − offset` bytes, more than 128 gaps or ranges, a gap or range outside its page, more than 256 turns, or a `turnsNext` that is not `turnsFrom` plus the turns returned. Unknown fields are ignored; unknown `classification`, `dir`, `reason`, `stoppedReason` and `unavailable` values map to `"unknown"`. `u64` counters above `Number.MAX_SAFE_INTEGER` saturate to it. `FOLLOW_LIMITS` (`lib/types.ts`) mirrors the Rust limits, checked by `follow-stream-mapping.test.ts`.

The browser requests a page with `POST /api/follow-stream` and JSON
`{ "connectionId": "…", "generation": "000000000000feed:1", "c2s": { "offset": 0 }, "s2c": { "offset": 0 }, "turnsFrom": 0 }`.
The first request omits `generation`. The relay supplies its own random
request ID and actual bound socket port; clients cannot choose those
control fields. It validates the response and returns it only to that
HTTP requester with `Cache-Control: no-store`. `stream_data` never appears
in `/api/stream`, including an unmatched, late or malformed reply.

Disabled (`enabled:false`), evicted (`found:false`) and replaced
(`stale:true`) are distinct content-free replies. On replacement the
browser clears its old bytes and restarts at zero without a generation.
Agent `busy:true` or `unavailable:"relay_port_mismatch"` becomes fixed
HTTP 503; server-wide/per-flow admission refusal is fixed 429. Identifiable
invalid or oversized replies produce fixed 502 for their matching request;
uncorrelated malformed input is discarded without settling other callers.
An unanswered request times out after 5 s with fixed 504. A request body over 2,048 bytes is rejected
before buffering it further. All error bodies are at most 256 bytes and
contain no captured text. The 192 KiB output reservation stays held
through HTTP finish/close/error, with a 10 s write deadline after a reply,
not merely until agent correlation is removed. There are four slots
globally and one per connection ID. Cancellation removes pending work;
later responses remain excluded from SSE. The relay frames ordinary compact
type-first events separately with a 16 MiB ceiling (including LF); unknown
layouts start with the 192 KiB ceiling. Ambiguous top-level type keys,
including escaped spellings, are rejected before full-line JSON decoding.

### Measurement events (KAN-226, `MEASUREMENTS=1`)

Spec: `docs/superpowers/specs/2026-12-14-measurement-framework-design.md`. Sent only when the agent starts with `MEASUREMENTS=1`. Sessions live in a process-wide store (72 h after they end, at most 1,000 sessions or 64 MiB), so they outlive the connection that started them, and an agent restart empties it.

`measurement_state`, `measurement_sample` and `measurement_summary` are **stream events sent to every client**, not only the one that asked. `measurement_session`, `measurement_list` and `measurement_error` are **replies written only to the agent connection that sent the control**, inline as for `tcp_samples`.

**Through the relay today, every browser tab sees the replies too.** The relay sends every tab's controls over its one agent connection, and these replies are not registered reply types, so the SSE stream passes them to every tab like any other event. `/api/control` returns only `{ok:true}`, so a tab matches a reply by `clientRef` (start) or `id`. Routing a reply back to the one caller that asked, with a `requestId` as `get_stream` does, is a follow-up.

**Kinds:** `traceroute` (version 1) is the only one. Any other `kind` gets `measurement_error` `invalid` `"unknown kind"`.

**Traceroute sessions:** IPv4 only (an IPv6 target fails `unsupported`, `"IPv4 only"`). `params` must be `{}`: the 30-hop ceiling, 1 s per attempt and 3 attempts per hop are fixed in v1 and recorded as the session's effective params; only the deadline (at most 45 s) can be set. A run that reaches the target or the hop ceiling ends `completed`, whatever the answers; silent hops don't make it `partial`. Every session records `interface: "os_routed"` (the ping socket is unbound) and the capture interface with its `interfaceEpoch` at the moment it was created; a later interface switch doesn't change that record.

**`measurement_state`**: sent on every transition. Every session starts `queued`, including a refused one, so a refusal reads `queued` then `failed`. `failure` is present only when `state` is `failed`. `clientRef` echoes the `start_measurement` that created the session.

```json
{"type":"measurement_state","id":"ms-1765700000000-0","kind":"traceroute","state":"running","clientRef":"ui-1"}
{"type":"measurement_state","id":"ms-1765700000000-0","kind":"traceroute","state":"failed","failure":{"reason":"local_error","detail":"queue full"}}
```

- `state`: `queued`, `running`, `completed`, `partial`, `cancelled`, `timed_out` or `failed`. The last five are final.
- `failure.reason`: `unsupported`, `invalid_config`, `local_error` or `remote_error`, always with a human-readable `detail`.

**`measurement_sample`**: one raw sample, as measured. `seq` counts from 0; `value` is kind-specific. A session keeps at most 1,024 samples; later ones are counted in the session's `samplesDropped` and not sent.

```json
{"type":"measurement_sample","id":"ms-1765700000000-0","sample":{"seq":0,"atMs":1765700000120,"value":{"hop":1,"attempt":1,"address":"192.0.2.1","rttUs":812}}}
```

A traceroute sample is one probe attempt: `hop` (from 1), `attempt` (from 0 within the hop), and `address` and `rttUs` (`round(rtt_ms × 1000)`), both `null` when that attempt got no reply.

**`measurement_summary`**: sent once, when a run returns a summary. Derived only from the samples; kind-specific.

```json
{"type":"measurement_summary","id":"ms-1765700000000-0","summary":{"reachedTarget":true,"hops":2,"perHop":[
  {"hop":1,"address":"192.0.2.1","observedRttUs":812,"unansweredAttempts":1},
  {"hop":2,"address":"192.0.2.7","observedRttUs":4210,"unansweredAttempts":0}]}}
```

A traceroute summary reports observed values only, never a median or percentiles: a hop is answered at most once. `hops` is the number of hops probed; a hop with no answer has `address` and `observedRttUs` `null`.

**`measurement_session`**: the reply to `get_measurement`: the whole session, samples included. `samplesTruncated` is true when the session dropped samples past its 1,024 cap.

```json
{"type":"measurement_session","samplesTruncated":false,"session":{
  "id":"ms-1765700000000-0","kind":"traceroute","kindVersion":1,
  "target":{"requested":"192.0.2.7","resolved":"192.0.2.7"},"addressFamily":"ipv4","interface":"os_routed",
  "captureInterface":null,"params":{"requested":{},"effective":{"deadlineMs":45000}},
  "queuedAtMs":1765700000000,"startedAtMs":1765700000001,"deadlineAtMs":1765700045001,"endedAtMs":1765700002400,
  "state":"completed","samples":[{"seq":0,"atMs":1765700000120,"value":{"hop":1,"attempt":1,"address":"192.0.2.1","rttUs":812}}],
  "samplesDropped":0,"summary":{"reachedTarget":true,"hops":3},
  "provenance":{"agentStartMs":1765699000000,"agentVersion":"0.1.0","correlation":{
    "sessionId":"ms-1765700000000-0","targetResolved":"192.0.2.7","interfaceEpoch":null,"startedAtMs":1765700000001,"endedAtMs":1765700002400}}}}
```

**`measurement_list`**: the reply to `list_measurements`: newest first, at most 100 entries, without samples, params or provenance. `storeStats` counts what the store holds and every eviction, so a missing session is explained.

```json
{"type":"measurement_list","sessions":[{"id":"ms-1765700000000-0","kind":"traceroute","state":"failed",
  "failure":{"reason":"invalid_config","detail":"hostnames are not accepted"},
  "queuedAtMs":1765700000000,"startedAtMs":null,"endedAtMs":1765700000001,"summary":null}],
 "storeStats":{"sessions":1,"estBytes":900,"evictedExpired":0,"evictedCap":2}}
```

**`measurement_error`**: one refused control. No session is created. `request` is the refused control's `type`; `clientRef` is echoed for `start_measurement`.

```json
{"type":"measurement_error","request":"start_measurement","reason":"rate_limited","detail":"more than 8 starts in one second","clientRef":"ui-1"}
```

- `reason`: `measurement_disabled` (the agent started without `MEASUREMENTS=1`; every measurement control gets it), `not_found` (no session with that `id`, or it was evicted), `rate_limited` (more than 8 starts in one second on this agent connection; through the relay that budget is shared by every tab and user) or `invalid` (an unknown `kind`, or a `clientRef` over 64 bytes).
- A bad target, a zero deadline or a full queue is not a `measurement_error`: the session is created and fails with `invalid_config` or `local_error`, so the refusal stays visible in the store.

**Field provenance (KAN-215, `PROVENANCE=1`).** `measurement_state`, `measurement_sample`, `measurement_summary` and `measurement_session` gain `fieldProvenance` maps; `measurement_list` and `measurement_error` don't. Each object carries its own: the event (`state`, `samplesTruncated`), `failure`, the session, `target`, `captureInterface`, each sample, each sample `value`, the summary and each `perHop` row. The kind labels its own values and summaries. A `null` value (no reply, not started) is labelled `unknown`. Full examples: `capture-agent/tests/fixtures/provenance/measurement_*.json`. A sample with no reply:

```json
{"type":"measurement_sample","id":"ms-1765700000000-0","sample":{"seq":1,"atMs":1765700000200,
  "value":{"hop":2,"attempt":1,"address":null,"rttUs":null,
    "fieldProvenance":{"address":{"label":"unknown","confidence":"unknown"},"rttUs":{"label":"unknown","confidence":"unknown"}}},
  "fieldProvenance":{"atMs":{"label":"observed","confidence":"high","source":"agent"}}}}
```

### Scan events (KAN-402, `ACTIVE_SCAN=1`)

Spec: `docs/superpowers/specs/2026-12-13-active-scanning-design.md`; policy: `docs/active-scanning-policy.md`. Sent only when the agent starts with `ACTIVE_SCAN=1`; with it off nothing here is ever sent unprompted. Every example below is a fixture in `capture-agent/tests/fixtures/scan-wire/`, which the Rust (`wire.rs` `scan_wire_tests`) and TypeScript (`lib/__tests__/scan-mapping.test.ts`) tests both read.

`scan_policy_status` and `scan_job` are **stream events sent to every client**. `scan_error`, `scan_job_list` and `scan_job_detail` are **replies written only to the agent connection that sent the control**; through the relay every tab sees them, as for `measurement_error`.

**No probe is sent yet.** This build has no scan methods (`methods` is empty): an authorized `start_scan` creates a job that goes `queued` then `failed` with `method_unavailable`. Discovery and port scanning arrive from KAN-404.

**`scan_policy_status`**: written to each new connection on connect and broadcast after every `reload_scan_policy`. The relay keeps the latest one and replays it to each browser tab that opens later, after `capture_config`. When `available`, it carries the policy's scope names, port sets (the built-in `top100` and `common_udp`, `all` only with `allow_all_ports`, then the policy's own), profiles, address ceiling, rates, `requireTicket`, and the methods this build can run. When `unavailable`, `reason` names the rule: a missing or invalid policy file (`policy.*`), or `agent.caller_auth` when the agent itself was started without `RELAY_CALLER_AUTH=1`.

```json
{"type":"scan_policy_status","state":"available","scopes":["lab"],"portSets":["top100","web"],"profiles":["fragile","normal"],"maxAddressesPerJob":1024,"rates":{"globalPps":100,"perHostPps":5,"maxConcurrent":64},"requireTicket":false,"methods":[]}
{"type":"scan_policy_status","state":"unavailable","reason":{"rule":"policy.file","detail":"/home/op/.network-monitor/scan-policy.json not found"}}
```

**`scan_job`**: sent on every transition. `state` uses the measurement states. `requested` is the request's targets as sent; `effectiveCount` is the address count after the policy's excludes and never-scanned ranges. `failure` is present only when `state` is `failed`; its `reason` is `method_unavailable` or `local_error`. `clientRef` echoes the `start_scan`. `queuedAtMs` (epoch ms) is always present; `endedAtMs` once the job has ended (KAN-403). Ids are `sj-<agentStartMs>-<n>`, never one a job reloaded from the store already has. The agent keeps the last 256 jobs: each ended job is written to the scan store, and at startup the newest 256 ended jobs are reloaded from it, so they survive a restart (`docs/active-scanning-policy.md` "Scan store"). It never drops a job that is still queued or running: when all 256 are, a new start gets `rate_limited`.

```json
{"type":"scan_job","id":"sj-1765700000000-0","method":"tcp_connect","state":"failed","scope":"lab","requested":["192.0.2.0/28"],"effectiveCount":16,"portSet":"top100","profile":"normal","ticket":"CHG-1","clientRef":"ui-1","failure":{"reason":"method_unavailable","detail":"this build has no tcp_connect probes"},"queuedAtMs":1765700000500,"endedAtMs":1765700000501}
```

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** On the job and its `failure`, here and in `scan_job_list` and `scan_job_detail` (whose results carry theirs too). `requested` and `clientRef` are request echoes and structural; `effectiveCount` is `calculated` `scan_scope/1`; the rest `observed`/`agent`. The scan store never holds a map. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/scan_job.json`.

**`scan_error`**: one refused scan control. No job is created. `rule` is present for `rejected` (the policy rule that blocked it, from `docs/active-scanning-policy.md`) and `policy_unavailable`.

```json
{"type":"scan_error","request":"start_scan","reason":"rejected","rule":"allow_public","detail":"203.0.113.9 is public and allow_public is false","clientRef":"ui-1"}
```

- `reason`: `scan_disabled` (no `ACTIVE_SCAN=1`), `caller_auth_required` (the agent has no `RELAY_CALLER_AUTH=1`), `policy_unavailable`, `rejected`, `audit_unavailable` (the audit record couldn't be written, so the job didn't start), `not_found` (`cancel_scan` or `get_scan_job` of an unknown or evicted id), `rate_limited` (more than 8 starts, or 8 reloads, in one second on this agent connection; more than 8 reloads, lists and gets together; or more than 16 of either kind waiting on it), `invalid` (an unknown `method`, a `clientRef` over 64 bytes, or a missing or malformed `requestedBy`) or `store_full` (KAN-403: the scan store can't promise room for the job's record, or couldn't be opened; `rule` is `store.full`, `store.dir`, `store.file` or `store.write`, and no audit `job_start` is written).

```json
{"type":"scan_error","request":"start_scan","reason":"store_full","rule":"store.full","detail":"the store log has reached its 67108864-byte limit","clientRef":"ui-1"}
```

**`scan_job_list`** (KAN-403): the reply to `list_scan_jobs`. Jobs queued at or after `since`, newest first, at most `limit` (default and maximum 100): the live jobs and those reloaded from the store. Each entry has the `scan_job` fields without `type`.

```json
{"type":"scan_job_list","jobs":[{"id":"sj-1765700000000-1","method":"discovery","state":"queued","scope":"lab","requested":["192.0.2.7"],"effectiveCount":1,"portSet":"top100","profile":"normal","queuedAtMs":1765700000600},{"id":"sj-1765700000000-0","method":"tcp_connect","state":"failed","scope":"lab","requested":["192.0.2.0/28"],"effectiveCount":16,"portSet":"top100","profile":"normal","ticket":"CHG-1","clientRef":"ui-1","failure":{"reason":"method_unavailable","detail":"this build has no tcp_connect probes"},"queuedAtMs":1765700000500,"endedAtMs":1765700000501}]}
```

**`scan_job_detail`** (KAN-403): the reply to `get_scan_job`. The job, and its stored results oldest first (the `scan_result` fields without `type`), at most 1,000; `resultsTruncated` is `true` when the store holds more, or when the store couldn't be read.

```json
{"type":"scan_job_detail","job":{"id":"sj-1765700000000-0","method":"tcp_connect","state":"failed","scope":"lab","requested":["192.0.2.0/28"],"effectiveCount":16,"portSet":"top100","profile":"normal","ticket":"CHG-1","clientRef":"ui-1","failure":{"reason":"method_unavailable","detail":"this build has no tcp_connect probes"},"queuedAtMs":1765700000500,"endedAtMs":1765700000501},"results":[{"jobId":"sj-1765700000000-0","host":"192.0.2.7","ports":[{"port":22,"transport":"tcp","state":"open","evidence":"connected"},{"port":53,"transport":"udp","state":"unknown","evidence":"no_reply"}],"at":1765700001000}],"resultsTruncated":false}
```

**Defined now, produced later:** `scan_result` (one host's ports, from KAN-406), `scan_change` (spec §4's change events, from KAN-410) and `scan_backoff` (capture-health backoff, from KAN-408). Nothing sends them yet.

```json
{"type":"scan_result","jobId":"sj-1765700000000-0","host":"192.0.2.7","ports":[{"port":22,"transport":"tcp","state":"open","evidence":"connected"},{"port":53,"transport":"udp","state":"unknown","evidence":"no_reply"}],"at":1765700001000}
{"type":"scan_change","kind":"port_opened","jobId":"sj-1765700000000-0","host":"192.0.2.7","port":22,"before":"closed","after":"open","at":1765700001000}
{"type":"scan_backoff","jobId":"sj-1765700000000-0","action":"halved","reason":"capture drops rose during the job","at":1765700001000}
```

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** `scan_result` and each of its ports, and `scan_change`, carry maps: a probe's `evidence` and a change's `before`/`after` are `measured`/`scan`, a port's `state` `inferred` `port_state/1` and a change's `kind` `inferred` `scan_diff/1`; `jobId` is structural. Their producers (KAN-406, KAN-410) send `labelled()` copies when the flag is on, as `scan_job` does. Examples: `capture-agent/tests/fixtures/provenance/scan_result.json`, `scan_change.json`.

### Security findings (KAN-414, `SECURITY_FINDINGS=1`)

Spec: `docs/superpowers/specs/2026-12-14-security-findings-design.md`. Sent only when the agent starts with `SECURITY_FINDINGS=1` **and** `RELAY_CALLER_AUTH=1`: findings are as sensitive as the controls that manage them. The relay also drops every `security_*` event unless it runs with `RELAY_CALLER_AUTH=1` itself (`lib/stream-response.ts`). With the flag off, nothing here is sent and `delivery_status` has no new field. Expert Info `finding` events are separate and unchanged. Every example is a fixture in `capture-agent/tests/fixtures/security-wire/`, read by the Rust (`wire.rs` `security_wire_tests`) and TypeScript (`lib/__tests__/security-mapping.test.ts`) tests.

**No detector produces findings yet.** Security spec 2 adds the first; until then the code registry is empty and nothing sends `security_finding`. The controls and the store work.

**`security_finding`**: a new or changed finding, to every client.

```json
{"type":"security_finding","finding":{"id":"sf-1765700000000-0","schemaVersion":1,"grade":"observed_weakness","code":"tls-deprecated-version","detector":{"id":"tls-version","version":"1"},"subjects":[{"kind":"device","ip":"192.168.1.20","mac":"aa:bb:cc:dd:ee:ff"},{"kind":"service","ip":"192.168.1.20","port":443,"transport":"tcp"}],"evidence":[{"kind":"frame","id":"pkt-1765700000000-7","source":"tls-version"},{"kind":"flow","id":"192.168.1.20:443-192.168.1.5:51000-tcp","expired":true}],"confidence":{"level":"high","reason":"ServerHello negotiated TLS 1.0"},"visibilityGaps":["capture_drops"],"summary":"TLS 1.0 negotiated by 192.168.1.20:443","firstSeen":1765700000000,"lastSeen":1765700030000,"occurrences":3,"state":"open"}}
```

**`fieldProvenance` (KAN-215, additive, `PROVENANCE=1`).** On the finding, its `confidence` and its `stateChangedBy`, in every broadcast (the prune's `expired` one included) and in `security_finding_list` and `security_finding_detail`. `schemaVersion`, `detector`, `subjects` and `evidence` are structural. The detector's judgement and text (`code`, `grade`, `summary`, `confidence`, `visibilityGaps`) is `inferred`/`detector`; `stateChangedBy` is `observed`/`relay`; the agent's own fields are `observed`/`agent`. The findings store never holds a map. Absent with the flag off. Example: `capture-agent/tests/fixtures/provenance/security_finding.json`.

- `id` is `sf-<agentStartMs>-<n>`, never reused across a restart. `firstSeen`, `lastSeen` and `stateChangedAt` are epoch ms.
- `grade` is one of the six grades below. `code` comes from a closed, additive-only registry (`capture-agent/src/security/model.rs` `CODES`); each detector spec registers its codes in this section. **Registered codes: none yet.** The fixtures' `tls-deprecated-version` is a sample only.
- `subjects` (1–8): `{kind:"device", ip?, mac?}`, `{kind:"flow", id}`, `{kind:"service", ip, port, transport}` or `{kind:"external", address?, name?}`.
- `evidence` (at most the newest 16): `{kind, id, source?, expired?}`, with `kind` one of `frame`, `flow`, `scan_result`, `log`, `advisory` or `indicator`. `source` is the detector that produced a frame or flow reference. `expired: true` marks data that has aged out; the reference is never removed.
- `confidence` is `{level: "low"|"medium"|"high", reason}`; a reason is always present. `visibilityGaps` draws from `encrypted_payload`, `capture_drops`, `partial_scan`, `no_baseline`, `single_source` and `log_source_missing`.
- `summary` is at most 240 bytes. `state` is `open`, `acknowledged`, `resolved` or `expired`. `stateChangedBy` (`{via, subject?}`, as the relay authenticated the caller) and `stateChangedAt` are present once an operator acknowledged or resolved it.

**Grades and their minimum evidence** (enforced by the agent; a detector's draft is stepped down its ladder until its evidence meets the grade). The ladders are `evidence_of_compromise` → `suspected_exploitation` → `suspicious_activity` → `unknown`, and `potential_vulnerability` → `observed_weakness` → `unknown`. *Independent sources* are the distinct detectors among frame and flow references plus one per distinct `scan_result`, `log` or `indicator` reference; `advisory` doesn't count.

| Grade | Minimum evidence |
|---|---|
| `evidence_of_compromise` | at least 2 independent sources, at least one of them a `scan_result`, `log` or `indicator` |
| `suspected_exploitation` | at least 2 independent sources |
| `suspicious_activity` | a reference other than `advisory`, plus the rule or baseline it departs from (in `confidence.reason`) |
| `potential_vulnerability` | an `advisory` plus another reference showing the version; never "confirmed" |
| `observed_weakness` | a `frame`, `flow` or `scan_result` reference that is more than a version string |
| `unknown` | always |

No grade comes from a version string alone. The words "malicious", "compromise", "attack" and "exploit" appear in a summary only for the top two grades.

**De-duplication and rate limit.** The same `code` and subjects (in any order) within 10 minutes of the finding's `lastSeen` update it: `lastSeen` and `occurrences` rise, the higher grade is kept and evidence is merged. A repeat reopens a `resolved` finding, and one that raises the grade reopens an `acknowledged` finding. Each detector may broadcast 20 findings per second; past that a finding is still held and stored, and the broadcast is counted in `securityFindingsDropped`.

**Bounds and storage.** The agent holds at most 4,096 findings; when full, a new finding is dropped unless it outranks the oldest lowest-grade finding, which it then replaces in memory (the store keeps it). Findings are stored in `~/.network-monitor/security/findings.jsonl` (16 MiB, 3-day retention; `docs/security.md`). At three quarters of the store's cap new findings are dropped and counted; updates and lifecycle changes keep the whole cap. Findings not seen for 3 days are broadcast once as `expired` at the hourly prune and dropped.

**Replies** (to the requester only):

```json
{"type":"security_finding_list","findings":[{...finding...}]}
{"type":"security_finding_detail","finding":{...finding...}}
{"type":"security_error","request":"ack_security_finding","reason":"not_found","detail":"no security finding sf-1765700000000-9"}
```

- `security_finding_list` answers `list_security_findings`; `security_finding_detail` answers `get_security_finding`, and an ack or resolve that changed nothing (with the finding as it is).
- `security_error` `reason`: `findings_disabled` (no `SECURITY_FINDINGS=1`), `caller_auth_required` (the agent has no `RELAY_CALLER_AUTH=1`), `not_found`, `invalid` (a missing or malformed `requestedBy`), `rate_limited` (more than 8 security controls in one second on this connection) or `store_unavailable` (reserved).

## Relay → browser (SSE, not the raw agent protocol)

`app/api/stream/route.ts` re-wraps agent events as Server-Sent Events (`data: <json>\n\n`) and adds one synthetic event type the agent itself never sends:

```json
{"type": "connection_status", "connected": true}
```

Emitted immediately on a fresh browser connection (so the UI doesn't have to wait for the next real status change), and whenever the relay's TCP connection to the agent connects or disconnects.

## Relay → agent (control messages)

Tagged by `"type"` (snake_case).

```json
{"type": "pause"}
{"type": "resume"}
{"type": "register_decrypt_eligible", "pid": 4242, "keylogPath": "/Users/you/project/.data/keylogs/ab12cd34.keylog"}
{"type": "unregister_decrypt_eligible", "pid": 4242}
```

Sent by `app/api/control/route.ts` (POST endpoint, called by the UI's `pause`/`resume` command-bar commands and the header pause button) over the same TCP socket the agent uses to send events. `pause` stops the capture loop from processing new packets (existing flow state is retained, not cleared); `resume` restarts it.

`register_decrypt_eligible`/`unregister_decrypt_eligible` (Tier B) add/remove a PID from the agent's in-memory `KeyLogWatcher` (`capture-agent/src/keylog.rs`) — `bin/osi-inspect.js` sends these itself: `register_decrypt_eligible` as soon as the wrapped process's PID is known (right after spawn), `unregister_decrypt_eligible` when that process exits, for whatever reason. `keylogPath` must point at a key-log file the agent can read (normally the one `bin/osi-inspect.js` created). Decrypt-eligibility state is in-memory only and never persists across an agent restart. If the relay is unreachable when `osi-inspect` tries to register, it warns to stderr and still runs the wrapped process — decryption just won't be active for that run.

### `trace_route`

```json
{"type": "trace_route", "targetIp": "93.184.216.34"}
```

Sent by `app/api/traceroute/start/route.ts` (POST endpoint, called by `ConnectionsView`'s "Trace Route" button — see `docs/geoip-protocol.md` and this repo's `CLAUDE.md` for the rest of the UI wiring). On-demand only; the agent never starts a trace on its own. Triggers `traceroute::run_traceroute` (`capture-agent/src/traceroute.rs`) on a dedicated task per trace, bounded by a 30-hop ceiling, a 1s-per-hop-attempt timeout with up to 3 retries per hop, and a 45s total-trace timeout — these bounds are enforced agent-side regardless of what the relay sends. Each resolved hop streams back as its own `traceroute_hop` event (above) as soon as it's known, not batched until the trace completes.

**With `MEASUREMENTS=1` (KAN-226)** a `trace_route` is a `traceroute` measurement session, started exactly like `start_measurement` (same target checks, queue, deadline and 8-per-second budget). Its `traceroute_hop` events carry `sessionId` and are built from the session's samples: a hop's event goes out when its answering attempt arrives (`hopIp` = the sample's `address`, `rttMs` = `rttUs / 1000`) or its third attempt goes unanswered. A refused trace (for example a multicast `targetIp`) reports `measurement_state` `failed` with its reason and sends no `traceroute_hop`; without the flag such a failure only reaches the agent's log. Over the start budget the asker gets `measurement_error` with `request: "trace_route"` and `reason: "rate_limited"`. A hop cut short by the 45 s deadline sends no `traceroute_hop`; the session ends `partial`.

The session's `measurement_state` events, and a rate-limit refusal, carry `clientRef: "trace_route:<targetIp>"`. A trace can end with no final hop, so the UI clears "tracing" for that target on a final state (`endedTraceTarget`, `lib/traceroute-state.ts`). If the agent falls behind on events, it re-sends any finished hop it missed from the stored session, so each hop is still sent exactly once.

### `set_capture_filter` / `set_snaplen`

```json
{"type": "set_capture_filter", "filter": "tcp port 443"}
{"type": "set_snaplen", "bytes": 96}
```

Sent by `app/api/control/route.ts` (same POST endpoint as `pause`/`resume`), called by the command bar's `filter <bpf expression>` / `filter clear` / `snaplen <bytes>` / `snaplen full` commands — issue #68. `filter clear` sends `{"filter": ""}`; an empty string is not a separate variant, it's the same request as any other filter, and compiles (via `pcap_compile`) to an unconditional-match BPF program, which is exactly "no filter."

Both are queued from the async connection-handling task into the capture thread (the only place the open `pcap::Capture` handle lives) via an in-process channel — `CaptureConfigRequest` in `capture-agent/src/main.rs`. `set_capture_filter` is applied live (`Capture::filter` recompiles and installs a new BPF program on the already-open handle, no capture interruption). `set_snaplen` has no live equivalent in libpcap: applying it closes and reopens the capture handle entirely (a brief, expected gap — logged, not hidden), then reapplies whatever filter was already active, since filter state doesn't survive a reopen. If that reapply itself fails, the whole snap length change is rejected — the agent never silently swaps in a reopened-but-unfiltered handle, since that would widen what gets captured as an unannounced side effect of a request that only asked to change the snap length.

Validation happens both relay-side (`app/api/control/route.ts` rejects a non-string/oversized filter or a non-positive-integer snap length with `400` before ever reaching the agent) and agent-side (the authoritative check: `MAX_CAPTURE_FILTER_LEN` = 1024 bytes, `validate_snaplen` rejects `0` and anything not representable as a positive `i32`). Either layer rejecting a request emits `capture_config_error` (above) and leaves the previous capture configuration running unchanged — never a half-applied state.

A BPF filter expression is new attacker-reachable input to this privileged process (it arrives from the browser and is compiled by libpcap in the agent), even though it's not a shell string and libpcap's own compiler is what parses it — see `docs/security.md`.

### `list_interfaces` / `set_interface`

```json
{"type": "list_interfaces"}
{"type": "set_interface", "name": "en1"}
```

Sent by `app/api/control/route.ts` (same POST endpoint as `pause`/`resume`/`set_capture_filter`), called by the command bar's `iface list` / `iface <name>` commands and the header's interface picker — issue #69. `list_interfaces` triggers an `interface_list` response; it doesn't touch the open capture handle at all, so it's handled directly in the async connection-handling task rather than round-tripping through the capture thread.

`set_interface` is queued into the capture thread the same way `set_capture_filter`/`set_snaplen` are (the open `pcap::Capture` handle only ever lives there) via `apply_interface_switch_request` (`capture-agent/src/main.rs`). A successful switch:

1. Looks up the named device via `pcap::Device::list()`, rejecting (via `interface_error`) if it doesn't exist or has no assigned address — same validation `CAPTURE_INTERFACE` already applies at startup.
2. Opens a new capture handle on it (at the default snap length — a filter/snaplen tuned for the previous interface may not even be meaningful on this one, so both reset to their defaults rather than carrying forward silently) and re-resolves its link type, since a different interface can use an entirely different one (e.g. switching from `en0`, Ethernet, to `lo0`, loopback). An unsupported link type is rejected the same way `resolve_link_type` would reject it at startup, except non-fatally here — `datalink_to_link_type` (the non-panicking primitive `resolve_link_type` wraps) — a bad interface choice at runtime must never crash the whole agent.
3. Resets `FlowTable` entirely (`FlowTable::reset`, `capture-agent/src/flow.rs`) — every previously-tracked flow belonged to the interface that just stopped being captured, and leaving one behind with a now-wrong local-address frame of reference is exactly the silent-direction-flip bug this issue calls out as the error-prone part of switching interfaces. Each flow discarded this way emits its own `connection_closed` event, same as normal idle eviction.
4. Only once all of the above succeeds does it replace the live capture handle, link type, local-address list, and `capture_config`/`system_stats`-reported identity — a failure at any step leaves every one of those exactly as it was.

`CAPTURE_INTERFACE` still wins at startup and is unaffected by any of this — it's read once, before the TCP listener even binds; `set_interface` only ever changes the *runtime* selection made after that.

### `start_capture_file` / `stop_capture_file`

```json
{"type": "start_capture_file", "path": "/Users/me/captures/incident.pcapng"}
{"type": "start_capture_file", "path": "/Users/me/captures/incident.pcapng", "ring": {"mode": "size", "threshold": 104857600}, "autostop": {"mode": "duration", "threshold": 3600}}
{"type": "stop_capture_file"}
```

Sent by `app/api/control/route.ts` (same POST endpoint as `pause`/`resume`/`set_capture_filter`), called by the command bar's `capture <path> [ring <mode> <n>] [autostop <mode> <n>]` / `capture stop` commands — capture-to-file (epic #55/JAM-132/GitHub #70, ring rotation JAM-5/GitHub #72).

`ring`/`autostop` are both optional and independent of each other — a `start_capture_file` with neither writes one plain, non-rotating file until stopped. `ring.mode` is one of `"size"` (rotate after `threshold` bytes), `"duration"` (rotate after `threshold` seconds), or `"count"` (rotate after `threshold` packets); `autostop.mode` is one of `"duration"` (stop after `threshold` seconds) or `"totalSize"` (stop after `threshold` bytes written across every file in the run, not just the current one) — there is no `"lowDisk"` autostop mode to request; the disk-space guard below is a separate, always-active mechanism, not something `autostop` configures. An invalid mode string or a zero `threshold` on either `ring` or `autostop` is rejected via `capture_file_error` — same validation posture as `set_capture_filter`'s BPF expression checks.

Queued from the async connection-handling task into the dedicated writer thread (the only place the open `pcapng::Writer`/`ring::RingState` lives) via an in-process channel, the same pattern `set_capture_filter`/`set_snaplen`/`set_interface` use for the capture thread. Rejected via `capture_file_error` rather than silently switching files out from under an in-flight write or writing somewhere unsafe: `start_capture_file` while one is already active; an empty path; a path containing a `.data/` component; or a path that resolves *inside* the agent's own working directory (`validate_capture_file_path` in `capture-agent/src/main.rs` — capture files must be written somewhere outside the agent's own project checkout, not inside it). `stop_capture_file` with no capture active is a no-op, reported success — same idempotent tolerance `pause`/`resume` already have for a redundant call.

Neither control blocks the connection task when the writer's bounded queue is full (a slow disk during a live capture fills it with packets; KAN-287). `start_capture_file` is then rejected with `capture_file_error` ("the capture-file writer is busy; try again"). `stop_capture_file` is never rejected or dropped: the agent stops queueing packets at once, and the Stop waits for queue room off the connection task (a repeat while one is waiting adds nothing), so packets queued before it are still written and the file then closes. Until the writer has processed that Stop, a `start_capture_file` is rejected with `capture_file_error` ("the previous capture file is still closing; try again"), and `capture_file_status` reports `writing: false`.

Refuses to begin at all if free space on the target volume is already below a fixed 500MB floor (`DEFAULT_LOW_DISK_FLOOR_BYTES` in `capture-agent/src/ring.rs` — not operator-configurable; `start_capture_file`'s wire shape has no field for it); while running, the writer thread checks free space each rotation tick and stops cleanly (same clean-stop path as autostop, reported via `capture_file_status`'s `autostopReason: "lowDisk"`) rather than running the volume to zero.

### `set_io_series` (JAM-18)

```json
{"type":"set_io_series","baseEpoch":"f181901688f7d41c","baseRevision":0,"requestId":"c41f09aa",
 "series":[{"id":"all","filter":""},{"id":"dns","filter":"dns"},
           {"id":"win","filter":"tcp","aggregate":{"fn":"avg","field":"tcp.window_size"}}]}
```

Replaces the agent's single shared series set (every tab sees the same set). Compare-and-swap: accepted only if `baseEpoch` and `baseRevision` match the agent's current epoch and revision (from the latest `io_series_status`), checked and swapped under one lock, so two edits from the same base can never both win; a mismatch is refused as `conflict`, never silently overwritten. An empty `series` list turns counting off. `/api/control` validates before forwarding and forwards only these fields, rebuilt: at most 8 series; `id` matching `^[a-z0-9-]{1,32}$` and unique; `filter` at most 2048 characters (UTF-16 code units — the display-filter limit, not BPF's 1024); `baseRevision` an integer 0..2^32-1; `requestId` and `baseEpoch` 8–32 hex digits; an optional `aggregate` with `fn` one of `sum`, `min`, `max`, `avg` and `field` 1–64 characters of letters, digits, `_` and `.` (otherwise `invalid_aggregate`, refusing the whole request). Whether `field` is a uint field is checked by the agent per series (see `io_series_status`); the uint fields are listed in `UINT_PATHS` in `capture-agent/src/fields.rs`, plus each DNS answer's `dns.answer.<n>.ttl`. The agent re-validates everything and answers with `io_series_status`.

### `get_tcp_samples` (KAN-129)

```json
{"type":"get_tcp_samples","requestId":"9f2c41d07e1a4b6c8d3e5f708192a3b4","connectionId":"Tcp-192.168.1.10:51000-93.184.216.34:443",
 "generation":"4be1a07c9d22f310:17","fromIndex":21302}
```

Sent only by `pages/api/tcp-samples.ts` (`lib/tcp-samples-route.ts`), never by `/api/control`, whose allowlist does not include it. The relay creates `requestId` (128 random bits); the browser supplies `connectionId` (a `connections_snapshot` row's `id`), the optional `generation` from its last reply and the optional `fromIndex` (default 0).

- **Input limits** (agent side). `requestId` must be exactly 32 lowercase hex characters and `connectionId` 1 to 384 bytes; `fromIndex`, when present, a non-negative integer. A message outside these cannot have come from this relay and is ignored, like an unknown control type. Every message inside them gets one `tcp_samples` reply, except in the over-ceiling case under `tcp_samples` Bounds, where nothing is written and the relay's request times out with 504. The relay must therefore keep its timeout.
- **Lookup.** `connectionId` resolves to a flow only in its exact canonical form: `Tcp-<local addr>:<port>-<remote addr>:<port>`, addresses as Rust's standard formatting writes them (IPv6 compressed, no brackets). Leading zeros, signs, an uncompressed IPv6 address and every other spelling give `found: false`. A `generation` that is present and is not exactly the ring's current one (including one in the wrong format) gives `stale: true`.
- **Answered inline.** The connection's task reads the request, copies at most one page of the ring under the flow lock, releases the lock, encodes the reply and writes it, and reads its next control line only after that write returns. So a connection never holds more than one unflushed reply (at most 256 KiB), and a slow reader holds back only its own connection: its events wait in the broadcast buffer meanwhile and, past its 1 024 lines, are counted in `relayLaggedEvents` when the connection next reads them. The packet-event limiter does not apply.

### `get_stream` (KAN-110, Follow Stream)

```json
{"type":"get_stream","requestId":"0123456789abcdef0123456789abcdef","connectionId":"Tcp-10.0.0.1:40000-93.184.216.34:80",
 "generation":"000000000000feed:1","c2s":{"offset":0},"s2c":{"offset":0},"turnsFrom":0,"relayPort":3000}
```

Sent only by the relay's own Follow Stream route; `app/api/control/route.ts` never forwards it. The agent answers inline on the connection that asked, as for `get_tcp_samples`: it reads that connection's next control line only after the reply is written, so each connection has at most one reply (at most 196,608 bytes) waiting to flush, and the reply buffer is zeroized after every write or cancelled write. The Pages API route sends it through the same process-wide authenticated AgentClient singleton as the SSE route; it never creates another agent connection for a browser request.

- **Input limits** (agent side). `requestId` exactly 32 lowercase hex characters; `connectionId` 1 to 128 bytes; `generation`, when present and not `null`, exactly what the agent renders (16 lowercase hex digits, a colon, a decimal counter without leading zeros); `c2s.offset` and `s2c.offset` integers from 0 to 262 144; `turnsFrom`, when present, an integer from 0 to 4 096 (default 0). A message outside these is ignored and gets no reply, so the relay must keep its timeout.
- **`relayPort`** is the relay's own listening port (`req.socket.localPort`), so the agent can refuse content when it is not the port it excludes from capture (plan P2). It decodes tolerantly: missing, `null`, not an integer, 0 or above 65 535 still gets a correlated `relay_port_mismatch` reply rather than silence.

**`REPLAY_WAIT_FOR_IO_SERIES=1`** (startup, only with `REPLAY_FILE`; unset or empty means off, any other value fails startup): the replay reader waits before reading the first frame until a `set_io_series` with at least one compiling series is accepted. Because that message arrives through a browser's `/api/control` call, a subscriber exists by then and receives every bucket of the file. While waiting, `capture_stats` and `io_series_status` report `replayWaiting: true`. Without it, a replay that finishes before series are set has no IO graph.

### Measurement controls (KAN-226, `MEASUREMENTS=1`)

```json
{"type":"start_measurement","kind":"traceroute","target":"192.0.2.7","params":{},"deadlineMs":20000,"clientRef":"ui-1"}
{"type":"cancel_measurement","id":"ms-1765700000000-0"}
{"type":"list_measurements","since":1765700000000,"limit":50}
{"type":"get_measurement","id":"ms-1765700000000-0"}
```

Without `MEASUREMENTS=1` every one of these gets `measurement_error` `measurement_disabled`.

- **`start_measurement`**: `params` (default `{}`), `deadlineMs` and `clientRef` are optional. A field of the wrong JSON type makes the control undecodable, and it is ignored with no reply, like any unknown control. `target` must be an IP literal (no hostnames); unspecified, multicast and broadcast addresses are refused, loopback is allowed. The deadline is `min(deadlineMs, the kind's maximum)`, counted from the start of the run. At most 4 sessions run and 16 queue; beyond that the session fails `local_error` `"queue full"`. At most 8 starts per second per agent connection; the relay uses one connection, so through it the budget is shared by every caller. `clientRef` is an opaque string of at most 64 bytes, echoed on the session's `measurement_state` events.
- **`cancel_measurement`**: a queued or running session ends `cancelled` within 1 s, keeping its samples. Cancelling a finished session changes nothing and replies with its current `measurement_state`. An unknown or evicted `id` gets `not_found`.
- **`list_measurements`**: sessions queued at or after `since` (epoch ms), newest first. `limit` defaults to and is clamped at 100; a `since` in the future returns an empty list.
- **`get_measurement`**: replies `measurement_session`, or `not_found`.

### Scan controls (KAN-402, `ACTIVE_SCAN=1`)

```json
{"type":"start_scan","method":"tcp_connect","scope":"lab","targets":["192.0.2.0/28","printer.lab"],"portSet":"top100","profile":"normal","ticket":"CHG-1","clientRef":"ui-1","requestedBy":{"via":"proxy","subject":"CN=ops-laptop,O=Example"}}
{"type":"cancel_scan","id":"sj-1765700000000-0"}
{"type":"reload_scan_policy"}
{"type":"list_scan_jobs","since":1765700000000,"limit":50}
{"type":"get_scan_job","id":"sj-1765700000000-0"}
```

Without `ACTIVE_SCAN=1` each gets `scan_error` `scan_disabled`. The agent also refuses every one with `caller_auth_required` unless its own environment has `RELAY_CALLER_AUTH=1`.

- **`start_scan`**: `method` is `discovery`, `liveness`, `tcp_connect` or `udp`. `targets` are addresses, prefixes, ranges or hostnames (empty means the whole scope); a hostname is resolved once, on the agent's scan worker, and every address it gives must be in scope. At most 16 targets may be hostnames (`request.hostnames`). `profile`, `ticket` and `clientRef` are optional. `requestedBy` is required and comes from the relay, never the browser: `via` is `session`, `relay-token` or `proxy`, and `subject` (the mTLS client certificate subject, at most 512 bytes, no control characters) only with `proxy`. A field of the wrong JSON type makes the control undecodable, and it is ignored with no reply. Every start, allowed or refused by the policy, is written to the audit log first (`docs/active-scanning-policy.md` "Audit log").
- **`cancel_scan`**: a queued or running job ends `cancelled`. Cancelling an ended job changes nothing and replies with its current `scan_job`. An unknown id gets `not_found`.
- **`reload_scan_policy`**: rereads the policy file and broadcasts `scan_policy_status`. The relay can't change policy. At most 8 per second per connection, since each reload writes an audit line.
- **`list_scan_jobs`** (KAN-403): replies `scan_job_list`. `since` (epoch ms) and `limit` are optional; `limit` is clamped to 100.
- **`get_scan_job`** (KAN-403): replies `scan_job_detail`, or `not_found`. It reads the store file, so it shares the 8-per-second budget with reloads and lists.
- Scan controls run off the connection's own loop, on two lanes per connection: starts, and everything else. A slow hostname lookup holds up only later starts, never a `cancel_scan`, a reload or any non-scan control.

### Security finding controls (KAN-414, `SECURITY_FINDINGS=1`)

```json
{"type":"ack_security_finding","id":"sf-1765700000000-0","requestedBy":{"via":"session"}}
{"type":"resolve_security_finding","id":"sf-1765700000000-1","requestedBy":{"via":"proxy","subject":"CN=ops"}}
{"type":"list_security_findings","since":1765700000000,"limit":50,"state":"open"}
{"type":"get_security_finding","id":"sf-1765700000000-0"}
```

Without `SECURITY_FINDINGS=1` each gets `security_error` `findings_disabled`; without the agent's own `RELAY_CALLER_AUTH=1`, `caller_auth_required`. All four share 8 per second per connection.

- **`ack_security_finding`**: an `open` finding becomes `acknowledged`, broadcast as `security_finding` with `stateChangedBy`. `requestedBy` is required and comes from the relay, as for `start_scan`.
- **`resolve_security_finding`**: an `open` or `acknowledged` finding becomes `resolved`. The record is kept.
- An ack or resolve that changes nothing replies `security_finding_detail` to the asker only.
- **`list_security_findings`**: findings seen at or after `since`, newest `lastSeen` first, at most `limit` (default and maximum 100), optionally in one `state`.
- **`get_security_finding`**: one finding, or `not_found`.

The relay answers `403` to every security control unless it runs with `RELAY_CALLER_AUTH=1`, accepts ids matching `sf-<digits>-<digits>`, `since` and `limit` as for `list_measurements` and `state` from the closed set, attaches `requestedBy` (the caller it authenticated) to ack and resolve, and forwards a rebuilt message.

The relay (`app/api/control/route.ts`) answers `403` to every scan control unless it runs with `RELAY_CALLER_AUTH=1`, bounds the fields (names 1–64 bytes, at most 256 targets of at most 255 bytes, a ticket of at most 128 printable ASCII bytes; `since` a non-negative integer and `limit` an unsigned 32-bit count, as for `list_measurements`), replaces any `requestedBy` in a `start_scan` body with the caller it authenticated, and forwards a rebuilt message. `list_scan_jobs` and `get_scan_job` carry no `requestedBy`.

## Adding a new field or event type

1. Add the field to the relevant `*Json` struct in `capture-agent/src/wire.rs`, or a new `AgentEvent` variant.
2. Populate it in `capture-agent/src/main.rs` where that event gets constructed.
3. Add the matching field to `lib/types.ts`.
4. Update the mapping function in `lib/agent-mapping.ts` to read it.
5. Update this document.
6. Add the event's row to "Events mapped onto the model" in `docs/data-model.md`, and use its shared types (`capture_agent::model`, `lib/model.ts`) for any subject, evidence reference, device key or retention class.

Field name mismatches between steps 1 and 4 are the single most common way this pipeline breaks silently — there's no compiler to catch it.

For a new packet field, register it in `capture-agent/src/fields.rs` (`eth_fields`, `ip_fields`, `transport_fields`, or `app_fields`) instead of adding a new wire struct. `WireField` in `lib/types.ts` and `mapPacketEvent` in `lib/agent-mapping.ts` already accept any registered path with an existing field type. Check that its byte range points into the correct hex pane and document the new stable path here.

Live capture omits TCP traffic between loopback peers involving the agent's `127.0.0.1:9990` endpoint before reassembly, packet/flow output and raw recording, so the plaintext authentication credential cannot escape as captured payload. IPv4 TCP fragments involving `127.0.0.1` and another loopback address lack reliable port attribution; these rare live fragments are conservatively omitted too. Other unfragmented loopback traffic, non-TCP fragments, non-loopback traffic and all replay frames retain their existing handling. Kernel capture counters may include omitted transport frames. This does not prevent a separately privileged packet sniffer from observing the plaintext loopback handshake.
