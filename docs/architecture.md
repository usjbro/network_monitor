# Architecture

## Overview

**What it is** (product definition, KAN-414; every later security spec and issue is checked against it):

> Network Monitor continuously monitors networks — a home LAN, a datacenter or a corporate network — actively and passively. It finds devices and services and surfaces operational and security problems, each backed by evidence, a stated confidence and its visibility limits.
>
> **Active** means device discovery and port/service checks within an operator-approved policy (active scanning), plus connectivity and performance measurements.
>
> **Network Monitor never** exploits a weakness, attempts credentials, sends vulnerability probes, manipulates application input, or blocks traffic or devices on its own.

The app has three pieces, split by trust level: a privileged capture agent, an unprivileged relay, and a browser UI. Nothing in the web tier ever needs elevated permissions — only the agent does, and it's a small, narrowly-scoped process.

```
┌───────────────────────┐             ┌────────────────────────┐             ┌─────────────────┐
│  capture-agent (Rust)   │             │  Next.js app             │             │  Browser          │
│  ────────────────────   │             │  ──────────────────      │             │  app/page.tsx      │
│  opens en0 via pcap,     │   TCP       │  lib/agent-client.ts      │   SSE       │  EventSource(...)   │
│  parses every packet     │◄──────────►│  (reconnecting client)    │────────────►│  React state →       │
│  itself, tracks flow     │  :9990      │                            │  GET /api/  │  components/         │
│  state, streams NDJSON   │  loopback   │  app/api/stream/route.ts  │  stream     │                      │
│  back only               │  only       │  app/api/control/route.ts │◄────────────│  fetch() POST for    │
│                          │             │  loopback only            │  POST /api/ │  pause/resume, NOT   │
└───────────────────────┘             │                            │  control    │  part of the SSE conn │
                                        └────────────────────────┘             └─────────────────┘
```

The SSE connection is one-way, server → browser only. `pause`/`resume` from the browser go over a separate plain `fetch('/api/control', ...)` POST request, not back over the SSE stream.

Both the agent and the Next.js server bind to `127.0.0.1` only. The agent requires a per-launch credential before feed and controls; the relay reads its private Unix credential file and authenticates on every reconnect ([wire-protocol.md](wire-protocol.md#socket-authentication-jam-184)). The relay HTTP routes still lack caller authentication (JAM-196). LAN access, when you opt into it, is a fourth piece in front of them: a Caddy reverse proxy (`deploy/`) that terminates TLS and requires a client certificate signed by a local mkcert CA before proxying to `127.0.0.1:3000`. It ships bound to loopback (`bind 127.0.0.1`, site address `localhost:8443`); exposing it to the LAN is a manual, documented switch (`deploy/README.md` step 5). `macos-app/` is a native macOS viewer for that endpoint — a `WKWebView` locked to one origin with a Secure-Enclave-backed client certificate. See [security.md](security.md) for the posture and its residual risks, and `deploy/README.md` for setup.

## Connection flow and trust boundaries

Standing Rules 3 and 4 in `CLAUDE.md` / `AGENTS.md` govern this section.

**Single-host mode (built).** Every listener is on loopback. The relay dials the agent's `127.0.0.1:9990` socket, authenticated with a per-launch token. The browser reaches Next.js on `127.0.0.1:3000`. Nothing on the host accepts a non-loopback connection unless the operator deliberately exposes the Caddy/mTLS front door (`deploy/README.md` step 5). Trust boundaries:

| Boundary | Crossed by | Protection |
|---|---|---|
| Kernel/network → agent | captured packets (untrusted input) | parsers are fuzzed; bounded caps; packet content is data, never instructions |
| Agent ↔ relay | loopback TCP NDJSON | `127.0.0.1` bind + per-launch HMAC credential (`docs/wire-protocol.md`) |
| Relay ↔ browser | loopback HTTP/SSE | `127.0.0.1` bind; relay routes lack caller auth (JAM-196) |
| LAN → front door | HTTPS | Caddy mTLS client certificate (`docs/security.md`) |
| Host → internet | enrichment, GeoIP, traceroute | enrichment: opt-in, queued/rate-limited; GeoIP: opt-in, cached, on demand, **not** rate-limited; traceroute: on demand, each run bounded (45 s), concurrent runs **not** capped |

**Fleet mode (planned, not built yet).** Each device runs the capture agent plus a separate **fleet uplink** process. Connections are **outbound only**: the uplink dials the **Rust ingest** service, and ingest feeds the **central backend + dashboard**. Devices open no listener beyond loopback, and nothing dials in to a device. No proxy, broker or interception may sit on the agent↔uplink or uplink↔ingest links.

```
device:  capture-agent ◄─loopback─ fleet uplink ──outbound──►  Rust ingest ──► central backend + dashboard
         (listens 127.0.0.1 only)  (no listener)                (planned)
```

How the uplink reads from the agent, and how ingest authenticates devices, are not designed yet. `docs/ADR-hardening.md` tracks this.

## The three pieces

### 1. `capture-agent/` — the privileged process

A standalone Rust binary, run separately from the web app. It:

- Detects the interface actually carrying your default route (`route -n get default`, cross-referenced against `pcap::Device::list()` — not just `pcap::Device::lookup()`, which on macOS can pick a near-idle virtual interface like `ap1` instead of your real Wi-Fi/Ethernet interface)
- Opens that interface via `pcap` in promiscuous + immediate mode
- Parses every packet itself — Ethernet/IP/TCP/UDP headers (`src/parse.rs`), plaintext HTTP/DNS/TLS-SNI (`src/l7.rs`) — never trusting a black-box dissector, and never panicking on malformed bytes (fuzzed via `cargo-fuzz`, since this code runs on untrusted, attacker-reachable network data)
- Aggregates packets into a flow table (`src/flow.rs`): byte counters, TCP-state-derived status, RTT (SYN→SYN-ACK timing), and a retransmission-based loss estimate
- Attributes each flow to a local process name/PID via `lsof` (`src/process_lookup.rs`)
- Streams the result as newline-delimited JSON (`src/wire.rs`) over a TCP socket bound to `127.0.0.1:9990`

**Privilege model:** the agent runs as your normal user, in the macOS `access_bpf` group (one-time setup, see `capture-agent/README.md`) — never `sudo`, never root, at runtime.

Three later sub-projects extended the agent in place, each opt-in and each with its own design spec under `docs/superpowers/specs/`:

- **TLS visibility** (epic #25): `src/ja3.rs` fingerprints each observed TLS ClientHello (informational only — never treat it as an auth signal, it's trivially spoofable). Separately, `src/keylog.rs`'s `KeyLogWatcher` tails an ephemeral `SSLKEYLOGFILE` for one specific opted-in PID, `src/tls_decrypt.rs` decrypts that connection's TLS 1.3 records, `src/http2.rs` reassembles HTTP/2 streams and decodes HPACK, `src/redact.rs` strips sensitive headers, and `src/ring_buffer.rs` holds the resulting decrypted content in a capped, `mlock`'d, zeroed-on-evict buffer — never written to disk. Nothing decrypts unless a process was explicitly launched through `bin/osi-inspect.js` (a Node CLI, not part of the agent itself, that sets `SSLKEYLOGFILE` and registers the child PID as decrypt-eligible over the existing control channel). This is a per-process opt-in, not a blanket MITM proxy — no CA install, no traffic redirection.
- **Network path visualization** (epic #24): `src/traceroute.rs` runs a bounded, on-demand ICMP traceroute using an unprivileged macOS ping-socket (`SOCK_DGRAM`/`IPPROTO_ICMP` — no raw-socket privilege needed, confirmed working; see `docs/superpowers/specs/2026-09-01-path-visualization-privilege-spike-result.md`), capped at 30 hops with per-hop retry/timeout and a 45s total-trace ceiling enforced agent-side.

See [wire-protocol.md](wire-protocol.md) for the `decrypted_payload` and `traceroute_hop` event shapes these produce.

### 1a. `capture-agent/query-service/` — the query process (KAN-447, in progress)

`netmon-query` is a separate Rust process in the agent's Cargo workspace. It doesn't link the agent's library, so it carries no capture, TLS or decryption code. It reads the agent's read-only feed (`AGENT_FEED_CREDENTIAL=1`; see [wire-protocol.md](wire-protocol.md), "Feed credential") and keeps per-minute summary history in `QUERY_ROOT/query/summaries.db` (SQLite, 72 hours or a 2 GiB cap). It doesn't yet serve queries, and doesn't yet run under its own account; those come in later stages (`docs/superpowers/specs/2026-12-23-query-service-part1-design.md`).

### 2. The Next.js relay — unprivileged

- `lib/agent-client.ts` — a Node `net.Socket` client that connects to the agent, parses its NDJSON stream (handling TCP chunk boundaries splitting a JSON object across reads), and re-emits `'event'`/`'status'` on an `EventEmitter`. Reconnects automatically if the agent isn't running or drops, with a guard against the classic "both `error` and `close` fire, doubling reconnect attempts" bug.
- `app/api/stream/route.ts` — a Server-Sent Events route. The browser opens one `EventSource` connection here; every agent event gets forwarded as an SSE `data:` line.
- `app/api/control/route.ts` — a POST endpoint the browser uses to send `pause`/`resume` back to the agent.

Both routes share one `AgentClient` singleton (`global.__agentClient`) — there's one TCP connection to the agent regardless of how many browser tabs are watching.

Sibling routes handle the three sub-projects: `app/api/enrichment/control/route.ts` + `app/api/enrichment/lookup/route.ts` (ownership enrichment, below), `app/api/traceroute/start/route.ts` + `app/api/geoip/control/route.ts` (path visualization, above). `pages/api/tcp-samples.ts` (behaviour in `lib/tcp-samples-route.ts`) is a Pages API route, not an App Router handler. A TCP stream graph fetches its flow's samples there on demand. The reply comes back on that HTTP response only, never on the SSE feed. The route uses the shared request/response core: `lib/agent-request.ts` (`AgentClient.request`), admission in `lib/agent-admission.ts`, and the one `AgentClient` from `lib/agent-client-singleton.ts`. See `docs/superpowers/specs/2026-11-11-tcp-stream-graphs-design.md` D5.

### 3. `lib/datalayer/`, `app/page.tsx` and `components/` — the browser UI

The browser's data lives in a client data layer (`lib/datalayer/`, KAN-422; design in `docs/superpowers/specs/2026-12-22-client-data-layer-design.md`):

- `feed.ts` opens the one `EventSource('/api/stream')` per browser tab and folds incoming events into **slices** (`slices.ts`), one per kind of data (connections, packets, rollups, capture status, ...). Buffers keep their caps (`buffer`, at most 10,000).
- `store.ts` (`DataLayer`) holds the slices, counts their readers and resets live data a few seconds after its last reader goes (the main page holds every slice, so nothing is evicted there). Controllers in the layer own request/response features: enrichment lookups (`enrichment.ts`) and traceroute (`traceroute.ts`).
- Views read slices through hooks (`hooks.ts` `useSlice`, `useEnrichment`, ...), so a change re-renders only its readers. Controls go through `useControl` (`use-control.ts`) and the command bar through `useCommands` (`use-commands.ts`, parsing in `lib/command-bar.ts`).
- `app/page.tsx` is layout, tab selection and wiring. Each tab is a small component (`components/DashboardTab.tsx`, `ConnectionsTab.tsx`, `PacketsTab.tsx`, ...) that reads its own slices and renders the existing view.

The feed applies these events, among others:

| Event type | Effect |
|---|---|
| `connection_status` | drives the "agent not connected" banner |
| `connections_snapshot` | inside a complete tick, replaces the `connections` list (rows carry `ja3Fingerprint`/`ja3Label`, see below; KAN-314) |
| `packet` | prepends into a capped `packets` buffer (newest 100 by default, adjustable per tab with `buffer packets <n>` — see Resource limits below) |
| `layer_update` | merges into `liveLayers`; `layers` is *derived* from it via `useMemo` |
| `decrypted_payload` | mapped via `lib/decrypted-mapping.ts`, gated by `lib/decrypted-payload-gate.ts` to loopback/mTLS-authenticated transport, rendered in `PacketStreamView` |
| `traceroute_hop` / `geo_hop_update` | folded into `lib/traceroute-state.ts`, rendered as a per-hop table in `ConnectionsView` |

There is no simulation code anywhere in this path — but that's not quite the same as "every number displayed originates from the capture agent": the header bar's CPU%, memory%, hostname, and uptime are still static invented values from the original scaffold, not wired to anything (see "Known, deliberate gaps" below). `components/` holds one file per view (`DashboardView`, `LayerDetailView`, `ConnectionsView`, `PacketStreamView`, `ProtocolMatrixView`, ...), plus chrome (`HeaderBar`, `CommandLineBar`, `InstallModal`). The views are presentational — they receive `theme` and view-specific data as props from the tab components above, which read the data layer.

## Supporting files

- `lib/agent-mapping.ts` — pure functions (`mapConnectionEvent`, `mapPacketEvent`, `mergeLayerStats`) translating the agent's wire JSON into the app's domain types. This is the one place that has to agree field-for-field with `capture-agent/src/wire.rs` — see [wire-protocol.md](wire-protocol.md).
- `lib/types.ts` — all domain types (`OSILayerInfo`, `NetworkConnection`, `PacketFrame`, `SystemStats`, `ThemeConfig`).
- `lib/osi-engine.ts` — `THEMES` (10 color schemes), `STATIC_LAYER_INFO` (per-layer *descriptive* metadata — name, PDU, protocol list, badge colors; not live values), and formatting helpers (`formatSpeed`, `formatBytes`).
- `lib/enrichment.ts` + `lib/enrichment/` (`bootstrap.ts`, `cache.ts`, `query-log.ts`, `rdap-client.ts`, `referral-allowlist.ts`, `request-queue.ts`, `reverse-dns.ts`, `scope-filter.ts`, `whois-client.ts`, `types.ts`) + `lib/enrichment-mapping.ts` — **ownership enrichment** (epic #23): opt-in-only (`enrich on` in the command bar, never persisted across a relay restart) WHOIS/RDAP lookups attributing a remote IP/domain to an owning organization. Cache-first, rate-limited, SSRF-hardened against a reviewed RDAP/registrar host allowlist. See [enrichment-protocol.md](enrichment-protocol.md).
- `lib/decrypted-mapping.ts` + `lib/decrypted-payload-gate.ts` — map and transport-gate the TLS-visibility sub-project's `decrypted_payload` event (see above).
- `lib/geoip.ts` + `lib/geoip-mapping.ts` + `lib/traceroute-state.ts` — client-side state for the path-visualization sub-project (see above). See [geoip-protocol.md](geoip-protocol.md).
- `bin/osi-inspect.js` — the standalone CLI (published via `package.json`'s `bin` field) that is the *only* way TLS decryption (above) ever turns on for a process.

## Why this shape

- **Privilege isolation**: only the agent touches raw sockets; a bug in the (much larger, much more frequently changed) web tier can't escalate to packet-capture privilege.
- **One clock, one source of truth**: the agent computes all derived metrics (speed, RTT, loss, per-layer aggregates) once, server-side; the relay and UI just forward and render.
- **No polling**: SSE + a persistent agent connection means the UI updates as events happen, not on a fixed interval.

## Resource limits

Every cap in the system, and what actually happens when you hit it. Nothing
here silently discards data without saying so somewhere — that's the point of
the "what happens" column (JAM-6/GitHub #73).

| Limit | Default | Configurable via | What happens at the limit |
| --- | --- | --- | --- |
| Packet buffer (browser tab) | 100 | `buffer packets <n>` | Oldest entries drop. The view states "showing last N of M observed" so the list never silently stands in for more traffic than it shows |
| Connection list (browser tab) | 200 shown | `buffer connections <n>` | Every live connection is kept; the limit caps the rows shown, as "showing N of M live" (KAN-314) |
| Decrypted-segment buffer (browser tab) | 100 | `buffer decrypted <n>` | Same |
| Flow table capacity (agent) | 10,000 | `MAX_FLOWS` env var, startup-only | The least-recently-seen flow is evicted. Counted as `capture_stats.capacityEvictions`, separately from idle eviction, and surfaced in the Connections view as a distinct warning — capacity eviction means the table may be missing recent activity, unlike ordinary turnover |
| Observed DNS name table (agent) | 16,384 | `MAX_OBSERVED_DNS_NAMES` env var, startup-only (same parsing as `MAX_FLOWS`: unset or empty gives the default, `0` or non-numeric fails at startup) | Expired entries are dropped first, then the entry expiring soonest; those evictions are counted as `capture_stats.observedNameEvictions` and shown in the Connections view beside the flow-capacity warning. Worst-case entry (253-byte name, 39-byte address) measured at about 539 bytes: 2.1 MiB at 4,096, 8.4 MiB at 16,384, 539 MiB at 1,048,576 (`cargo test --release --test dns_names_entry_cost -- --ignored --nocapture`). The 16,384 default follows from that measurement: 16,384 × 539 B is about 8.4 MiB, which bounds the worst case at that size. |
| Endpoint and conversation rollups (agent, KAN-131) | 50,000 each, 1 to 500,000 | `MAX_ENDPOINTS`, `MAX_CONVERSATIONS` env vars, startup-only (blank means the default; out of range or non-numeric fails at startup) | The key whose last packet arrived longest ago is evicted, per table. Counted in `bounds.evictions` with its traffic in `bounds.evicted`, and shown above the Hosts table. An interface switch clears both tables |
| Rollup rows per update (agent, KAN-131) | top 200, 1 to 1,000 | `ROLLUP_TOP_N` env var, startup-only (same rules) | Each event sends the union of four top-N lists, at most 4N rows; the rest stay tracked and are counted in `bounds.tracked` |
| Ownership kept for Hosts rows (browser tab, KAN-131) | every received host, plus 1,000 others (`MAX_IDLE_ENRICHMENT`) | not configurable | The least recently received of the others is dropped and needs a new lookup |
| DNS-over-TCP message boundaries (agent) | 2,048 entries (`MAX_TCP_STREAMS`) | not configurable | Oldest entry evicted first; an entry idle 30 s (`TCP_STREAM_IDLE_MS`) is dropped. A segment inside a message whose boundary was lost is then read as a message start |
| DNS TXT text (agent) | 512 bytes per answer, 2,048 per response (`MAX_DNS_TXT_ANSWER_BYTES`, `MAX_DNS_TXT_RESPONSE_BYTES`) | not configurable | Text is cut at a whole escape before redaction; the answer gains `dns.answer.<i>.truncated` |
| Control line after authentication (agent) | 131,072 bytes including LF (`MAX_CONTROL_LINE_BYTES`); the largest `set_io_series` is about 99 KB | not configurable | The connection closes without parsing or logging the line; the relay reconnects. Checked before the read buffer grows. The 256-byte first-line authentication cap is separate |
| Follow Stream reply (agent, KAN-110) | 196,608 bytes per `stream_data` line including LF (`MAX_STREAM_DATA_LINE_BYTES`); per direction per page 32,768 bytes, 128 gaps, 128 redacted ranges; 256 turns per reply | not configurable | A page is shortened so its metadata fits, and `nextOffset` continues from there; nothing is dropped. A line over the ceiling is a bug and is not sent |
| HTTP response header scan (agent) | 8,192 bytes and 100 lines after the status line (`MAX_HTTP_HEADER_SCAN_BYTES`, `MAX_HTTP_HEADER_LINES`) | not configurable | Scanning stops; headers beyond the limit are absent from `http.content_type` / `http.content_length` |
| Flow idle eviction (agent) | 30s `SYN_SENT` / 60s UDP / 120s closing (`TIME_WAIT`/`CLOSE_WAIT`) / 1800s ceiling for any status | not configurable | Flow removed. Counted as `capture_stats.idleEvictions` — normal churn, not a health signal |
| Packet events to the wire (agent) | 100 per 1s window | not configurable | Excess packet events are dropped rather than queued (`rate_limit.rs`). Connection/stats events are unaffected — only the per-packet firehose is shaped |
| Decrypted-content ring buffer (agent) | capped, `mlock`'d, zeroed on evict | not configurable | Oldest segment evicted and its memory zeroed. Never written to disk (`ring_buffer.rs`) |
| Capture-to-file ring | none (a single, non-rotating file if `ring` is omitted) | `capture <path> ring size\|duration\|count <n>` | Rotates to a **new** numbered file. It does **not** wrap or overwrite: every mode rotates indefinitely, so a ring alone does not bound disk use — pair it with `autostop`, and note the disk floor below is the only always-on backstop |
| Capture-to-file autostop | none (runs until stopped) | `capture <path> autostop duration\|totalSize <n>` | Capture stops cleanly; `capture_file_status.autostopReason` names which condition fired |
| Capture-to-file low-disk floor | 500MB free on the target volume | not configurable (`DEFAULT_LOW_DISK_FLOOR_BYTES`, `ring.rs`) | Refuses to start below the floor; if free space falls below it mid-run, stops cleanly with `autostopReason: "lowDisk"` rather than filling the volume |
| Capture filter expression | 1024 bytes | not configurable (`MAX_CAPTURE_FILTER_LEN`) | Rejected before reaching libpcap's compiler; the previous filter keeps running |

The browser-side buffers are per tab and reset on reload — they change what
*this* tab retains, never what the agent captures. The agent-side limits are
the ones that affect what is observed at all.

## Known, deliberate gaps

These aren't oversights — they're scoped out of the current increment and tracked as GitHub issues in [usjbro/network_monitor](https://github.com/usjbro/network_monitor):

- **No per-viewer identity or permissions.** Every client past the mTLS front door has identical, full access, and relay-wide toggles (ownership enrichment, geoIP) apply to all of them at once. See [security.md](security.md).
- **Live↔replay is a startup-only choice.** `REPLAY_FILE` is read once; there is no runtime switch between live capture and replaying a file, deliberately, to avoid doubling the capture loop's state space.
- **Replay has no seek or single-step.** A capture file plays start to finish (optionally paced with `REPLAY_SPEED`); arbitrary-offset seeking and frame stepping are out of scope.
- **Capture files carry no decryption secrets, name-resolution blocks, or per-packet comments.** The writer emits Section Header, Interface Description, Enhanced Packet and Interface Statistics blocks only.
- **Host CPU/memory/uptime and interface speed/duplex are absent from `SystemStats`, on purpose.** None are measurable from this agent today, so they are omitted rather than faked — don't add them back without a real wire producer.

Four gaps listed here previously (no `SystemStats` wire event, `headerBreakdown`
never reaching the wire, an uncapped packet-event stream, and flows never
expiring) have all since been closed — see the resource-limits table above for
what actually governs them now.
- **The app has no application-layer auth of its own** — epic #22 landed mTLS at the Caddy layer (`deploy/`) plus a native viewer (`macos-app/`), so LAN access is gated on a client certificate, but the relay still can't distinguish one authenticated client from another and every one of them has full access. That layer also carries known residual risks (an unencrypted local CA key, long-lived certs with no revocation, and an App Sandbox limitation in the native app's cert provisioning) — see [security.md](security.md).

See [troubleshooting.md](troubleshooting.md) for what these look like in practice, and [security.md](security.md) for the full security posture.
