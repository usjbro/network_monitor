# Usage

For step-by-step investigations, start with the [analysis guide](analysis-guide.md). This page is the command/view reference. Commands below run in the browser command bar, not a shell.

## Views

Switch between views with the tab bar, or the command bar (see below).

### Dashboard (`dash`)

The landing view: per-OSI-layer throughput sparklines and a "Protocol Health" indicator.

- **Protocol Health** shows "99.8% Efficiency" (NOMINAL) when the current average retransmission-based error rate across layers 3/4/7 is under 0.2%, or "Retransmit Anomaly" (ATTENTION) above that. This is a heuristic, not a precise measurement — see [troubleshooting.md#retransmit-anomaly](troubleshooting.md#what-does-retransmit-anomaly-mean) before treating it as a real network problem.
- "Open streams" reflects the transport-layer (L4) active connection count.

### Layer detail (`layer <1-7>`)

Drill into one of the 7 OSI layers (1 = Physical, 7 = Application) for its protocol list, throughput, and health status. Layers the agent can independently measure (3, 4, 7) show real numbers; layers 1, 2, 5, 6 show zero, honestly, rather than a fabricated value — this agent doesn't have a way to separately measure link-layer, session-layer, or presentation-layer volume distinct from the IP/transport bytes it already counts.

### Connections (`conn` / `sockets` / `connections`)

The observed-flow table (UI label **F3: SOCKETS**), with local/remote address and port, the owning process (name + PID, via `lsof`), transport protocol, RX/TX speed, Latency, `% loss`, and inferred status (`ESTABLISHED`, `SYN_SENT`, `TIME_WAIT`, `CLOSE_WAIT`). It is not a complete OS socket inventory. Latency is observed TCP handshake RTT; an unobserved handshake/UDP shows `—`, not zero. `% loss` is a payload-segment retransmission heuristic, not measured end-to-end loss; see [measurement interpretation](analysis-guide.md#diagnose-connection-problems-without-inventing-measurements) and the active-measurement follow-up [KAN-241](https://theantimeridian.atlassian.net/browse/KAN-241) (formerly JAM-70).

Flows expire after state-dependent idle periods and can be evicted for capacity (default `MAX_FLOWS=10000`, configured at agent startup). The browser separately retains 200 connections by default. The capacity-eviction warning distinguishes agent pressure from ordinary idle turnover. Quick search matches protocol, process, addresses and available hostnames; use display filters for ports despite the search placeholder. **EXPORT CSV** downloads displayed rows.

Three additional pieces of detail live here, all read-only until you interact with them:

- **JA3 fingerprint** — a short label next to a connection's encryption info once the agent has observed that flow's TLS ClientHello. Informational only; treat it as "roughly what TLS client made this connection," never as an authenticated identity (JA3 is trivially spoofable by any TLS client).
- **Ownership lookup** — trigger a WHOIS/RDAP lookup for a connection's remote IP/domain to see the owning organization. Off by default; turn it on with `enrich on` in the command bar first (see below) — the trigger does nothing while enrichment is off.
- **Trace Route button** — runs an on-demand ICMP traceroute to that connection's remote address and renders the result as a per-hop table (RTT, and — if you also enable it — a rough geographic location per hop). Bounded agent-side to 30 hops / 45s total; a trace that doesn't complete within that window just stops, it doesn't hang the UI. Per-hop location is a **separate** opt-in from ownership enrichment — every hop shows "location unavailable" until you run `geoip enable` in the command bar. Note this only affects *new* hop events: enabling it doesn't retroactively backfill locations for a trace that already finished, so click Trace Route again after enabling.
- **TCP graphs button** (TCP flows only, next to Trace Route) — opens a panel of [TCP stream graphs](#tcp-stream-graphs) for that flow.
- **Ladder button** (TCP flows only, next to TCP graphs) — opens the same panel on its [flow ladder](#flow-ladder) tab.
- **Follow Stream button** (TCP flows only) — explicitly fetches that flow's retained conversation; see [Follow Stream](#follow-stream). It does not start retention or fetch on hover.

### Follow Stream

Start the agent with `FOLLOW_STREAM=1` before capturing traffic, select a TCP flow in Connections, then choose **Follow Stream**. Without that startup opt-in the panel says `not enabled`; opening the panel cannot turn retention on. Follow Stream supports the current live capture or startup replay, not a query over an arbitrary recorded file. It never reads the separate decrypted-payload store.

**Text** displays captured bytes as text through React text nodes. Controls, terminal escapes, bidi/format characters and other unsafe Unicode characters appear as visible escapes; invalid UTF-8 bytes remain visible as `\xNN`. **Hex** shows 16 bytes per row with absolute stored-byte offsets and a printable-ASCII column. Client/server arrows and labels accompany the colors; a capture without handshake evidence uses local/remote labels instead of guessing the initiator. A safe cleartext prefix remains visible when a later part of a direction switches to TLS.

Every cleartext view states: **content is shown as captured; only credential header lines are masked**. HTTP credential headers and uncertain line fragments are masked with same-length `*` bytes; bodies and non-HTTP credentials can remain visible. A mask has a reason (`credential` or `uncertain`), and a gap is an explicit row, never invented zero bytes or text joined across missing data.

The panel retrieves bounded data and turn pages sequentially when opened. **Load more** explicitly requests a newer retained head; there is no background polling. It holds at most 256 KiB per direction from one confirmed generation. Changing the selected flow, a replaced tuple or an interface reset clears old accumulation; an old request cannot update the new selection. A live final turn can grow between requests and is refreshed without duplicating content.

The status labels distinguish `complete so far`, `gaps: frames missing`, `gaps: snap length likely too small`, `head only` (including the stop reason), `flow start not captured`, `classifying…`, `encrypted (TLS)`, `switched to TLS`, `not enabled`, `no longer retained`, `restarted: flow was replaced` and `busy, try again`. `complete so far` describes retained captured bytes, not a promise that the entire original exchange was observed. TLS explanations point to `bin/osi-inspect.js` and the existing decrypted packet view; Follow Stream does not decrypt TLS.

**Save** downloads only already-fetched, masked bytes for the chosen direction as `stream-1.bin` or `stream-2.bin` (`application/octet-stream`). A partial-data/gap warning is shown before export; missing bytes are not fabricated. A saved file is therefore a sequence of the retained bytes, not a reconstruction of missing network bytes. Saving is disabled during replacement/restart or when the content classification is unknown. The agent and relay do not write a Follow Stream file.

The agent retains the **head**, up to 256 KiB per direction, at most 256 flows and 16 MiB total reserved capacity. Flow eviction or an interface switch removes retained bytes. Replay bytes expire five minutes after EOF or a replay read failure; fetching does not extend that deadline. Cleanup runs on the next agent tick, and requests check expiry before reading. Flow rows can remain visible after their content expires. Closing the panel does not erase the agent's retained flow; already fetched browser copies and downloads are outside this deadline. Match `RELAY_PORT` to the actual Next.js port, including a dev port auto-increment, or the content request fails closed. See [startup configuration](../capture-agent/README.md#follow-stream-follow_stream-relay_port-front_door_port) and [the content boundary](security.md#follow-stream-content-boundary).

### TCP stream graphs

Opened from **TCP graphs** on a selected TCP flow in Connections. The panel asks the agent for that flow's retained header samples once per second while it is open, on screen and the capture is live (paused, disconnected, or another tab selected: it stops asking and keeps what it has), and stops when you close it. The plots use header metadata only: sequence and acknowledgement numbers, window, flags, length and frame time. The same samples also carry the short labels the [flow ladder](#flow-ladder) shows, which the agent derives from a few segments' payload (TLS SNI, an HTTP method and path without its query, an HTTP status line); the plots never use them.

- **Time / sequence:** one dot per data segment at its relative sequence end, so a healthy transfer is a staircase. Retransmissions are red; FIN and RST are marked. The green **ACK line** is the other side's cumulative ACK, and the yellow **receive-window line** is ACK + advertised window: the gap between the dots and the ACK line is data in flight, and dots reaching the window line are window-limited.
- **RTT:** one point per ACK that newly acknowledges data, by Karn's rule (an ACK that might cover a retransmission gives no sample; the agent also drops any later outstanding segment's sample at a retransmission, so a few samples are missing rather than wrong). It is measured **at this host's capture point**: for outbound data (the default) it is the round trip from here to the peer and back; for inbound data it is only **this host's ACK delay, not network latency**. The dashed line is the connection's handshake RTT, shown only when the agent measured one.
- **Throughput:** payload bytes per second in each direction, binned at an interval chosen from the visible window (at most 200 bins). Bins sit on fixed multiples of the interval and count every sample in them, so panning does not change a bin's value; a bin the held samples only partly cover is left out rather than drawn as a dip: the one still in progress while the flow may send more, or the first when earlier samples were missed. A flow captured from its SYN keeps its first bin, and one that has ended (FIN both ways, a reset, or no longer tracked) keeps its last.
- **Window:** each side's advertised window. It is labelled **scaled** only when both the SYN and the SYN-ACK were captured with the window-scale option; otherwise **unscaled (handshake not seen)** or **unscaled (scaling not negotiated)**, and the raw value is shown — no scale is guessed. Zero-window periods are shaded; one still in progress runs to the newest sample, and one interrupted by a gap stops at the gap.

Values that hold between samples (ACK, windows) are drawn as steps. Use the direction selector to plot the other side's data. With the panel focused, `+`/`-` (or the wheel) zoom, arrow keys pan, and `0` fits all samples and follows new ones.

**Retention horizon.** The agent keeps the newest 4 096 samples per flow, so a long transfer only shows its recent part. It holds at most 128 such rings: a flow gets one on its first captured segment, and when all are in use a new flow takes the ring of the flow idle longest. A flow without a ring says "has no samples for this flow". The line above the plots says so: "samples since HH:MM:SS; N older dropped". If the ring overwrote samples before the panel read them (a very fast flow, or the relay was busy), the plots show a gap — never a line drawn across it. "handshake not captured: sequence relative to first seen segment; window unscaled" means the flow was already running when capture started. "Agent busy … retrying" (HTTP 429/503/504) means the request was refused or timed out; the panel retries every second and keeps the samples it has.

### Flow ladder

The **Ladder** tab of the same panel (or the **Ladder** button on a TCP flow) draws the flow as a sequence diagram: this host's lifeline on the left, the remote host's on the right, time down the page and one arrow per TCP segment. It reads the same retained samples as the graphs, polled the same way, so it is **complete within the retained window, not sampled** like the packet stream.

- **Arrows** are labelled with their flags and payload length (`SYN`, `SYN,ACK`, `PSH,ACK len=517`), plus what the agent recognised in that segment: `ClientHello (SNI: …)` (only when the ClientHello carries SNI), `ServerHello`, `HTTP GET /path` (the query string is dropped) or `HTTP 200 OK`. For an HTTP message spread over several segments, the label is on the segment that completed it. Retransmissions and RST are red and say so in the text; TCP arrows use the layer 4 colour, TLS labels layer 6 and HTTP labels layer 7.
- **Bulk transfer is collapsed.** SYN, FIN, RST, retransmissions, zero windows, labelled segments and the first segment with payload in each direction are always drawn; any other run of more than 4 segments becomes one row, such as "1,203 segments over 2.310 s · → 1,190 data, 1.40 MB · ← 13 ACKs". Byte counts are payload bytes in decimal units, counted over the retained samples only.
- **Missing history is a row of its own.** The agent keeps a flow's first 16 segments as well as its newest 4 096, so a long flow still shows its handshake, followed by "N segments not retained" where the middle was overwritten. Beyond 200 rows, the first and last 100 are kept and the middle is one "N rows not shown" row.
- **Opening a frame.** An arrow marked ↗ matches exactly one frame in the packet stream (same direction, sequence and ACK numbers, flags and millisecond). Click it, or press Enter on it, to open the Packets tab with that frame selected; this clears the packet stream's own search, layer filter and freeze. The packet stream is sampled and keeps only its newest frames, so most arrows have no frame: clicking one shows its details instead and says why. If the frame has since left the buffer, or the display filter hides it, the ladder says so and stays put.

With the list focused, the up and down arrow keys move between rows, and Home and End jump to the first and last. The header shows the flow, whether sequence numbers are relative to the ISN or to the first segment seen, and the time of the oldest segment held. Labels are display-safe text of at most 64 characters.

### Endpoints host names

An endpoint row can show a name under its address. A name with the tooltip "Learned from observed DNS" was read passively from a DNS answer the agent saw on the wire (A/AAAA, following CNAMEs) for that address. The agent never sends a DNS or WHOIS query to find it. It is the name a client was told, not proof the address belongs to that name, and the name is whatever the queried server said: any process able to send a query, or anyone who owns a zone, can choose it. A second line is the reverse-DNS (PTR) name from ownership enrichment, shown only when it differs. If the agent's name table fills, the names that expire soonest are dropped (the Connections view shows a count), so a missing name does not mean none was seen. The host filter also matches these names. A small `DNS` tag sits beside such a name so the source is visible without hovering; a reverse-DNS (PTR) name carries no tag.

### Packet stream (`pcap` / `packets`)

A scrolling feed of the latest 100 retained packet events by default. The agent samples packet events at most once every 10 ms; this is not a complete capture. Click a frame to expand the decoded field tree, header bytes and first 64 payload bytes. Application fields include decoded TLS SNI, HTTP method/path and DNS metadata when available. Field abbreviations map to [wire paths](wire-protocol.md#packet). Quick search matches protocol/source/destination/summary; the layer selector refines rows. **EXPORT JSON** downloads displayed frames; **COPY HEX** copies a selected frame's available payload hex. Decrypted TLS segments are excluded from exports.

**Decrypted content**: normally TLS payloads only ever show as ciphertext. If you launched the process generating this traffic through the bundled `osi-inspect` CLI (see [getting-started.md](getting-started.md#optional-features)), eligible connections can show separate decrypted HTTP/HTTP2 segments alongside the raw packet inspector, behind a persistent "decrypting" banner so it's always obvious when you're looking at plaintext rather than the normal ciphertext view.

### Protocol matrix (`matrix` / `topology`)

A cross-tab of layers vs. protocols currently in use, plus **SERVICE RESPONSE TIME** for matched UDP DNS and plaintext HTTP/1.x transactions. Missing timing shows `—`, not zero. The interval includes the network path visible at the capture point; it is not pure server processing time. See the [DNS/HTTP recipe](analysis-guide.md#inspect-dnshttp-metadata-and-response-time) for matching limits, counters and sample windows.

### Hosts (click `F7: HOSTS`)

**Endpoints** and **Conversations** modes roll up traffic per host and per address pair. The list is **partial by design**: the agent tracks up to 50,000 hosts and 50,000 conversations by default and sends the union of its top 200 by bytes, packets, rate and most recent activity.

- `F7: HOSTS (n)` counts the hosts tracked, not the rows shown. The line above the table gives rows shown, rows received and keys tracked separately.
- **Rank by** (bytes, packets, rate, recent) picks which received rows are shown, the first N, and sets the column sort to match. It is per tab and per table and is not remembered. Clicking a column only reorders the rows displayed, and a note says so.
- **Search** covers every *received* row by address/hostname/process, not only those shown. It can't find a row that is tracked but not sent.
- When the agent has evicted keys, an amber line gives the number of **evictions** (not distinct hosts: one host can be evicted more than once), the bytes that are therefore in no row, and the time at or before which a host's last activity may be missing. That time is unreliable in a replay whose timestamps go backward.
- `≥` on bytes, packets, flows or duration, and "may be earlier" under First Seen, mark a row that may have earlier, evicted history.
- Select a row for ownership/available JA3 detail. If it leaves the received rows, the panel says so and names it.

Totals outlive individual flow eviction, but an **interface switch clears both tables** and their counters. Totals above 2^53 are not exact in a browser. Ownership already looked up is kept per tab for every received host plus up to 1,000 others; if both tables become unreadable (or the agent turns out to be too old) at once, all but 1,000 hosts lose theirs until looked up again. The limits are startup settings ([agent README](../capture-agent/README.md#rollup-limits-max_endpoints-max_conversations-rollup_top_n)). There is no `hosts` command.

### Findings (click `F6: FINDINGS`)

Grouped diagnostic observations such as retransmissions, resets, malformed frames and unanswered requests, with severity and related frame/flow markers. Clicking a navigable finding switches to its view; it does not select the target frame/flow. These are observations, not diagnoses of intent or root cause. There is no `findings` command. The F-number tab labels are clickable buttons, not implemented function-key shortcuts.

## Command bar

Type a command and press enter. Available commands:

| Command | Effect |
|---|---|
| `dash` / `dashboard` | Switch to the Dashboard view |
| `layer <1-7>` | Switch to the Layer Detail view for the given layer |
| `conn` / `sockets` / `connections` | Switch to the Connections view |
| `pcap` / `packets` | Switch to the Packet Stream view |
| `matrix` / `topology` | Switch to the Protocol Matrix view |
| `theme <name>` | Switch color theme (see theme list below) |
| `pause` | Tell the agent to pause capture (also available as a button in the header) |
| `resume` | Tell the agent to resume capture |
| `reset` | Clear local connections, packets, decrypted segments and findings (does not reset agent counters, Hosts rollups or service-time statistics) |
| `enrich on` / `enrich off` / `enrich clear` | Turn on-demand ownership (WHOIS/RDAP) lookups on/off for the current relay session (never persisted — off again after every relay restart), or wipe the local enrichment cache and query log |
| `enrich background on` / `enrich background off` | Turn whole-table background ownership lookups on/off, instead of only on-demand per-connection |
| `geoip enable` / `geoip disable` / `geoip clear` | Turn per-hop geoIP location lookups on/off for Trace Route (separate opt-in from `enrich`, also session-only), or wipe the on-disk geoIP cache |
| `display <expression>` / `display clear` | Show only buffered packets and connections matching a display-filter expression, or clear it. This runs in the browser and does not change capture. See [Display filters](#display-filters). |
| `filter <bpf expression>` / `filter clear` | Set (or clear) a BPF capture filter at the agent, e.g. `filter tcp port 443` — narrows what's captured at the source, applied live with no interruption. An invalid expression is rejected with libpcap's own error shown in a dismissible banner; the previous filter keeps running. Active filter always shown in the header. |
| `snaplen <bytes>` / `snaplen full` | Set (or restore, via `full`) the capture snap length in bytes, e.g. `snaplen 96` — truncates each captured frame past this many bytes, keeping headers while discarding payload. Applying this briefly reopens the capture (logged, expected). Active snap length always shown in the header. |
| `iface list` / `iface <name>` | List capturable interfaces (also available from the header's interface picker, which lazily loads the same list), or switch capture to one at runtime — no agent restart needed. Switching resets the active filter/snap length to their defaults and clears tracked connections (every existing flow belonged to the interface that just stopped being captured). An interface with no assigned address, or one this agent can't parse the link type of, is rejected rather than silently accepted. |
| `capture <path> [ring <mode> <n>] [autostop <mode> <n>]` / `capture stop` | Start/stop writing pcapng on the agent machine. Use an existing absolute directory outside the repository, with no spaces or shell expansion; see [capture paths, rotation and replay](#capture-files-and-offline-replay). The path preserves case. Active file/status appears in the header; rejected requests show a capture-file error banner. |
| `buffer packets <n>` / `buffer connections <n>` / `buffer decrypted <n>` | Adjust how many recent items *this browser tab* keeps for each view (defaults: 100 / 200 / 100). Purely client-side — nothing is sent to the agent, and the agent's own flow-table ceiling is the separate startup `MAX_FLOWS` environment variable (see [agent README](../capture-agent/README.md#flow-table-capacity-max_flows)). Lowering a limit discards the excess immediately rather than waiting for the next event. Connections are the exception: the tab keeps every live connection (each tick replaces the list), and the limit only caps the rows shown, as "showing N of M live". Each view shows a "showing N of M observed" line so a capped list never silently stands in for far more traffic than it lists. |
| `install` / `macos` / `brew` / `curl` / `sw_vers` | Open the Install modal (see below) |

## Display filters

Enter `display <expression>` to filter the Packet Stream and Connections views using decoded fields. For example:

```text
display tcp.dst_port == 443
display tls.handshake.sni contains "example.com"
display tcp.dst_port in {80, 443, 8080}
display (tcp.dst_port == 80 or tcp.dst_port == 443) and not tcp.flags.syn == true
display frame.len >= 100
display tcp.flags.syn == true
display tls.handshake.sni
display connection.remote_addr contains "2001:db8"
display clear
```

A bare field path, such as `tls.handshake.sni`, tests whether the field exists. Packet fields use the dotted paths in [the wire protocol reference](wire-protocol.md#packet). `frame.len` is the packet length. Connection rows support `connection.protocol`, `connection.transport`, `connection.local_addr`, `connection.local_port`, `connection.remote_addr`, `connection.remote_port`, and `connection.process`. Packet fields have no value on connection rows, and `connection.*` fields have no value on packets; the same expression is evaluated separately against each view.

Phase 1 supports `==`, `!=`, `>`, `<`, `>=`, `<=`, `in {value, ...}`, `contains "text"`, `not`, `and`, `or`, and parentheses. Values can be base-10 integers, `true` or `false`, or double-quoted strings. Parentheses bind first, followed by `not`, comparisons and existence, `and`, then `or`. Field paths and keywords are case-insensitive. String and address equality, membership, and substring matching are case-insensitive; numeric and boolean values require their own types. Ordered comparisons work on numbers, and `contains` works on strings and addresses.

An absent field does not match a comparison, including `!=`; an unknown field path is treated as absent. A syntax error identifies the offending token and character position, and leaves the last valid display filter active. Each view shows its display-filter match count. Non-matching records remain in the browser's buffers, so `display clear` restores them; each view's quick search and layer or protocol controls can further narrow its visible rows.

Display expressions are limited to 2,048 source characters, 512 non-end tokens, 64 nested `not` operators/parentheses, and 128 values in an `in` set. Oversized filters are rejected locally with an error at the first disallowed position, leaving the last valid display filter active. The token allowance accommodates a full 128-value set.

`display` only changes what this browser tab shows. Use `filter <bpf expression>` and `filter clear` to control what the capture agent receives at the source. A BPF expression such as `tcp port 443` is not display-filter syntax.

## Capture files and offline replay

In a terminal on the agent machine, prepare the example directory. For an existing directory, inspect its ownership/permissions before reuse:

```bash
umask 077
mkdir -p /tmp/network-monitor-captures
```

Then enter these in the **browser command bar** (stop when finished):

```text
capture /tmp/network-monitor-captures/incident.pcapng ring size 104857600 autostop duration 3600
capture stop
```

The first command rotates numbered files around 100 MiB and stops the run after 3,600 seconds unless stopped earlier. `ring` supports `size` (bytes), `duration` (seconds), and `count` (packets); `autostop` supports `duration` (seconds) and `totalSize` (bytes). Both are optional and independent; `capture <path>` writes one file until stopped. Rotation retains all earlier members; it does not bound disk usage. The agent refuses a second concurrent run and stops/refuses recording below its 500 MiB free-space floor. Active names end in `.partial`; clean stop/rotation renames them to final names. Use fresh names: existing partials fail creation and final rename may replace an old final file. `/tmp` is temporary storage.

No shell processes these commands: `~` and `$HOME` are literal, quotes do not group spaces, and backslashes do not escape them. Use an absolute path without spaces, unquoted in the command bar. Parent directories are not created by the agent. Paths with `..`, `.data/`, or resolving inside the agent's working directory (including via symlinks) are rejected.

There is no UI file-open dialog. Restart the agent with `REPLAY_FILE`, optional `REPLAY_LOCAL_ADDRS` and `REPLAY_SPEED` to open pcapng/classic pcap in the same UI. Use the [record/replay recipe](analysis-guide.md#record-open-and-replay-a-capture) for exact terminal commands, expected status and limitations; [Troubleshooting](troubleshooting.md#replaying-a-capture-file-instead-of-live-traffic) covers replay configuration. Raw files avoid UI event sampling but remain subject to capture/writer drops, snap length and decoder exclusions. They never include opt-in decrypted TLS output; ordinary plaintext traffic remains sensitive.

## Themes

10 terminal color themes, switchable via `theme <name>` or the header picker:

`sophisticated`, `macos_pro`, `macos_homebrew`, `iterm_snazzy`, `matrix`, `dracula`, `amber`, `cyberpunk`, `catppuccin`, `nord`

Example: `theme dracula`

## Install as an app

The header's install button offers two options:

- **PWA install** — uses the browser's native "install as app" prompt (Chrome/Edge/Safari support varies).
- **Standalone CLI script** — downloads a bash installer that writes a self-contained Node script mimicking the terminal UI, for use outside the browser. This is a separate, self-contained feature (`app/api/install/route.ts`) — it does not share state with the live-capture pipeline described in this doc; it's a cosmetic terminal-UI mimic, not a real capture client. With `RELAY_CALLER_AUTH=1` the installer route needs the relay token too. Pass it on standard input, never as a command-line argument (other users can read those with `ps`): `printf 'Authorization: Bearer %s\n' "$(cat ~/.network-monitor/relay-token)" | curl -fsS -H @- http://127.0.0.1:3000/api/install | bash`. (`printf` is a shell builtin, so the token never appears in a process's arguments.) `osi-mon` then reads `~/.network-monitor/relay-token` (or `RELAY_TOKEN_FILE`) itself on each connection, and sends it only to `http://127.0.0.1` (an install from `localhost` connects to `127.0.0.1`, since `localhost` can resolve to `::1`, which the relay doesn't bind).
