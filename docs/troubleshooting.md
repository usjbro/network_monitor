# Troubleshooting

## "capture agent not connected" banner won't go away

1. Is the agent actually running? Check Terminal 1 for `capture-agent: listening on 127.0.0.1:9990`. If it crashed or was never started, `cd capture-agent && cargo run --release`.
2. Is anything else listening on port 9990? `lsof -i :9990` should show exactly one `capture-agent` process. If something else is bound to that port, the agent will fail to start.
3. Check the Next.js server log for `credential unavailable or unsafe` versus `authentication failed or timed out`. The credential defaults to `$HOME/.network-monitor/agent-control-token`; different HOME directories or different `AGENT_TOKEN_FILE` values make the processes use different files. Run both as the same Unix UID. A custom override must be absolute and identical in both processes, with an existing real 0700 immediate parent owned by that UID. The final file must be a 0600 regular file owned by it, without symlinks or multiple hard links. Inspect ownership/permissions with `ls -ld` and `ls -l`, without displaying the file contents. An agent publication error names its path and exits before accepting clients; fix the unsafe location, then restart the agent. A stale-token handshake failure immediately after restart can be expected; the relay reloads on reconnect. The UI continues to show disconnected rather than the server diagnostic.
4. Restart the web app (`npm run dev`) if you started the agent *after* the web app and the banner doesn't clear within a few seconds on its own — this shouldn't normally be necessary (the relay reconnects automatically), but is a reasonable first thing to try if something seems stuck.

## Wrong interface detected

The agent auto-detects the interface carrying your default route. Check the startup log:

```
capture-agent: using interface en0
```

If it says something else — `ap1`, `awdl0`, `lo0`, `utun0`, etc. — that's the wrong interface and you won't see real traffic. Verify what your actual default-route interface is:

```bash
route -n get default
```

Look at the `interface:` line. The agent runs the same command internally and cross-references it against available capture devices (`pcap::Device::list()`), falling back to `pcap::Device::lookup()`'s own guess only if that fails.

**A VPN client is a common, deceptive case of this**: when a VPN is connected, it commonly becomes your actual default-route interface (a `utun*` device) — `route -n get default` genuinely reports it, and the agent picks it up correctly per its own logic, so nothing above looks wrong. But `utun*` tunnel interfaces are typically not visible to packet capture the way a real Wi-Fi/Ethernet interface is: the agent starts and reports "using interface utun8" with no error, then silently captures zero packets — every layer/connection stat stays at 0 indefinitely. Confirm this is what's happening with `curl -N http://127.0.0.1:3000/api/stream` (see [getting-started.md](getting-started.md#verifying-its-really-working)): if you only ever see `layer_update` events with everything zeroed, no `packet` events and only empty `connections_snapshot` lines (`"connections":[]`), this is almost certainly it.

**Override the auto-detected interface** by setting `CAPTURE_INTERFACE` before starting the agent — this wins over auto-detection, and fails loudly rather than silently falling back: if you name one that doesn't exist, if it has no assigned address (which would otherwise silently capture nothing, the same failure mode as above), or if the value isn't valid UTF-8.

```bash
CAPTURE_INTERFACE=en0 cargo run --release
```

Use the `route -n get default` output from *before* your VPN connected to find your real interface name (or `ifconfig -l` as a starting point — usually the same set `pcap::Device::list()` sees, but not guaranteed).

**You don't have to restart the agent to try a different interface.** `CAPTURE_INTERFACE` still wins at startup and needs a restart to change — it's the right tool for "always start on this interface." But for a quick "let me just try another one" without killing the process, use the header's interface picker (or `iface list` / `iface <name>` in the command bar) — issue #69. Switching takes effect within about a second, no restart needed, though it does reset the active `filter`/`snaplen` to their defaults and clears tracked connections (every existing flow belonged to the interface that just stopped being captured). Same validation as `CAPTURE_INTERFACE`: an addressless interface, or one this agent can't parse the link type of, is rejected with a clear error rather than silently accepted.

## Replaying a capture file instead of live traffic

Set `REPLAY_FILE` to a path before starting the agent to replay a previously-captured file (this agent's own pcapng output, another tool's pcapng, or classic pcap/`tcpdump`) through the exact same pipeline live traffic uses — same wire events, same UI, no special cases. `REPLAY_FILE` is mutually exclusive with `CAPTURE_INTERFACE`: setting both is a startup error naming both conflicting values, the same fail-loud posture `CAPTURE_INTERFACE` alone already has for a bad value.

```bash
REPLAY_FILE=/Users/me/captures/incident.pcapng cargo run --release
```

This is a startup-only choice — there is no control message or command-bar verb that switches a running agent between live and replay, or restarts a replay from the beginning; restart the process to replay a different file or go back to live capture. The agent tries its own pcapng reader first (richer metadata: the real interface name/link type the file was originally captured on, not this machine's), falling back to classic pcap via libpcap only for files that don't look pcapng-shaped at all — a file that looks like pcapng but fails to parse is refused outright rather than being handed to a second, less-audited parser. `REPLAY_FILE` set to a path that's neither valid pcapng nor classic pcap fails loudly at startup, naming the file and the parse failure.

**`REPLAY_LOCAL_ADDRS`** (optional, comma-separated) names the addresses that were *local* in that capture — e.g. `REPLAY_LOCAL_ADDRS=10.0.0.5,10.0.0.6`. Without it, flows use stable lexicographic endpoint ordering, not a real local/remote determination; RX/TX direction is unavailable. The replay banner and `agent_status.directionAttributionUnavailable` flag this. Supply actual addresses from the capture; the variable only splits/trims strings, not validates IP addresses.

**`REPLAY_SPEED`** (optional, `fast` or `realtime`, default `fast`) controls playback pacing: `fast` reads and emits every frame back-to-back as quickly as the pipeline can process them (best for "reproduce this bug quickly" or an automated test); `realtime` sleeps between frames to reproduce the file's own inter-packet timing, capped at 5 seconds between any two frames so a capture with a multi-hour gap in it doesn't stall replay for that long (best for "watch it happen again" review). `pause`/`resume` work unchanged in either mode.

**`REPLAY_WAIT_FOR_IO_SERIES`** (optional, `1` or unset, only with `REPLAY_FILE`) holds the replay before its first frame until an IO-graph series set is configured, so a fast replay cannot finish before the graph is listening. The agent prints `replay waiting for an IO-graph series set` while held. Any value other than `1` or empty refuses to start. See [the wire protocol](wire-protocol.md#set_io_series-jam-18).

Process-attribution (`processName`/`pid` on each connection) is never populated during replay — the processes that owned those flows may never have run on this machine at all, or have long since exited if it's an old capture of this same machine, so every connection reports `"unknown"`/`0` rather than risking mis-attribution to whatever unrelated process happens to hold a matching local port on this machine today.

For recording prerequisites and an end-to-end replay command, use the [analysis guide](analysis-guide.md#record-open-and-replay-a-capture). Attach the relay/browser before replay starts and use `realtime` for interactive viewing: fast replay can finish before attachment, and the browser does not receive historical packet events. EOF logs `replay finished`; read failures log `replay failed`. The listener remains connected after EOF, so its capturing indicator is not evidence of continuing replay.

## Capturing on `lo0` (loopback), or the agent panics with "uses link type ... which this agent doesn't know how to parse"

Loopback (`lo0`) and raw-IP interfaces don't use Ethernet framing, so the agent reads the capture handle's actual link type at startup (`pcap::Capture::get_datalink()`) rather than assuming Ethernet. It understands three shapes: Ethernet II (`DLT_EN10MB`), BSD loopback (`DLT_NULL`/`DLT_LOOP`), and raw IP (`DLT_RAW`) — see `capture-agent/src/parse.rs`'s `LinkType` and issue #63. Loopback and raw-IP frames have no real MAC addresses; the agent reports `00:00:00:00:00:00` for both rather than fabricating or omitting them.

If `CAPTURE_INTERFACE` (or auto-detection) points at an interface whose link type isn't one of those three, the agent panics at startup rather than starting up and silently showing an idle network forever — the panic message names both the interface and the link type it saw. This is deliberate, matching the `CAPTURE_INTERFACE` "fail loudly" precedent above: a link type this agent can't decode would otherwise reject every single frame with zero visible signal.

If you're deliberately capturing on `lo0` and it isn't working, check `capture_stats.unparseableFrames` (`docs/wire-protocol.md`) — a nonzero, climbing count there means frames are arriving but something about their shape isn't matching what's expected (e.g. a platform whose `DLT_NULL` header isn't exactly 4 bytes), which is a different problem from the interface being silently wrong.

## No packets/connections appear at all, even though the agent says it's listening

- **Confirm real traffic is happening**: open a new website in a browser tab while watching the Connections view.
- **Confirm the agent can actually see packets**, independent of this app, using `tcpdump` as a baseline:
  ```bash
  sudo tcpdump -i en0 -c 5
  ```
  (substitute your real interface name). If this shows nothing either, the problem is your network/permissions setup, not this app.
- **Check `access_bpf` group membership** — see [getting-started.md](getting-started.md#one-time-setup).
- If you're running the agent inside some kind of sandboxed/virtualized shell environment (a container, a restricted CI runner, certain remote dev environments), raw packet capture may be blocked at that layer regardless of `access_bpf` — this app needs genuine, unsandboxed access to the network interface and to `/dev/bpf*`.

## What does "Retransmit Anomaly" mean?

The Dashboard's "Protocol Health" card shows "Retransmit Anomaly" when the average retransmission-based error rate across layers 3/4/7 crosses 0.2%. **This is a heuristic, not measured end-to-end packet loss.** Connections' `% loss` label has the same limitation; active loss measurement is tracked in [KAN-241](https://theantimeridian.atlassian.net/browse/KAN-241) (formerly JAM-70). Two reasons a high value need not identify a network fault:

1. **Small sample sizes**: one flagged retransmission among five observed payload-bearing TCP segments displays 20%. Pure ACKs do not enter that denominator.
2. **Observation ambiguity**: repeated or older sequence numbers can result from retransmissions, duplicate observations or reordering. This detector cannot establish their cause or measure radio-layer retries. The observation point, one-sided traffic and missing frames all affect interpretation. Capture drops mean observations were missed locally; they are not network packet loss.

**What to do about it:** generally, nothing — it's informational, not an alarm. If you want to investigate a specific spike, check the Connections view for which flow(s) are driving it; local Apple-services traffic (device sync, push notifications) on short-lived connections is a common, harmless source of high-percentage-but-low-count spikes. If the noise bothers you, the threshold (`0.2%` in `components/DashboardView.tsx`) and the lack of a minimum-segment-count filter are both easy, contained changes — not made by default, since the current behavior is an honest (if noisy) reflection of what was actually captured.

## Build / dependency issues

- **`cargo: command not found`**: your shell's `PATH` doesn't include `~/.cargo/bin`. Either restart your shell after installing Rust (rustup normally handles this), or run `export PATH="$HOME/.cargo/bin:$PATH"` for the current session.
- **npm install fails or behaves unexpectedly**: use `npm ci` instead of `npm install` where possible (matches the committed lockfile exactly), and check you're not running with `ignore-scripts` disabled unexpectedly if a native-dependency build step is failing.
- **`npx tsc --noEmit` or `npm run build` fails after pulling changes**: run `npm install` again — a dependency may have changed.

## The Rust agent panics or crashes

This should not happen under normal operation — the parser is specifically hardened (every function returns `Option`/`Result`, never panics on malformed packet bytes, and is exercised by a `cargo-fuzz` target) because it processes untrusted, attacker-reachable network data. If you do hit a panic:

1. Note the exact panic message and, if possible, what traffic was happening at the time.
2. Please [open an issue](https://github.com/usjbro/network_monitor/issues/new) with the panic output — a genuine agent crash is a real bug (of exactly the kind the fuzz target exists to catch), not expected behavior.

## Numbers seem inflated or too fast

If speeds look wildly unrealistic (many multiples of what your actual connection could sustain), you may be running a build from before the "shared clock" fix — `capture-agent/src/main.rs`'s periodic emitter previously computed elapsed time incorrectly, inflating speed metrics by roughly 1000x. Make sure you're on a current build (`git pull && cd capture-agent && cargo build --release`).

## Connections or packets are missing from the list

Three different ceilings can be responsible, and the UI distinguishes them.

**The browser tab's own buffer.** Each view keeps only its most recent N items (defaults: 100 packets, 200 connections, 100 decrypted segments) and says so in a "showing N of M observed" line beneath the controls. Raise it with `buffer packets <n>` / `buffer connections <n>` / `buffer decrypted <n>` in the command bar. This is purely client-side — it changes what this tab retains, nothing about what the agent captures, and it resets on reload. Connections are the exception: each tick replaces the whole live list, so the tab keeps every live connection and `buffer connections <n>` only caps how many rows are shown, as "showing N of M live".

**The agent's flow table.** If the Connections view shows an amber "N connection(s) evicted for capacity" line, the agent hit its own ceiling (10,000 concurrent flows by default) and dropped flows to stay within it, so the table may be missing recent activity. A burst of this during a port scan or a traffic spike is the mechanism working as intended; a steadily growing count on ordinary traffic means the ceiling is too low for your link. Raise it by starting the agent with `MAX_FLOWS` set (see `capture-agent/README.md`). Note that this counter is specifically *capacity* eviction — ordinary idle-connection turnover is tracked separately and is not a problem.

**The agent's Hosts tables.** The Hosts view is a bounded list and says what it leaves out: the line above the table separates rows shown, rows received and keys tracked, and an amber line reports evictions. If evictions keep rising on ordinary traffic, start the agent with a higher `MAX_ENDPOINTS` or `MAX_CONVERSATIONS`; to receive more of what is tracked, raise `ROLLUP_TOP_N` (see `capture-agent/README.md`). An interface switch clears both tables by design.

None of these is the same as **capture-side loss** (kernel/driver drops or a lagging relay), which shows up as the separate red "capture degraded" banner at the top of the window — that means data never reached the UI at all.

## "This tab fell behind", or "not updating"

Since KAN-314 the agent and the relay send each tick (every live connection, the Hosts lists, the dashboard figures) whole, and a client that can't keep up skips to the newest tick rather than receiving part of one. Live packets, findings and other stream events go through a 1,024-event queue per client and per tab, and the oldest are dropped. Memory per tab stays bounded either way.

- **Amber "this tab fell behind — N updates skipped; … M live packets/findings dropped".** This tab, or the relay's link to the agent, lost that much since the tab opened. The tables show the newest complete tick, so they are current but less frequent; the packet list and findings have gaps. It clears 10 s after the counts stop rising. Usual causes: a busy link with thousands of live flows, a slow machine or browser, or a backgrounded tab. Other tabs are unaffected.
- **"not updating — last update N s ago" on Connections, Hosts or Dashboard.** No complete tick has reached this tab for over 5 s, so the faded table is the last one it got. Check the agent connection indicator first; if the agent is connected, the tab is too far behind to receive a whole tick. Close other tabs, or lower `MAX_FLOWS`, `ROLLUP_TOP_N` or the capture filter's scope to shrink each tick.
- **"Loading the new interface…".** An interface switch cleared the old rows; this clears with the first tick from the new interface, normally within a second.
- **Gaps in the bandwidth chart.** One empty slot per tick this tab skipped. They aren't zero traffic.

## The Hosts view stopped updating, or says the agent is older or its data could not be read

After upgrading the capture agent, reload every open Network Monitor tab. A tab left open keeps its last host and conversation lists without a warning until it is reloaded.

- **"The running capture agent is older than this page. Restart the agent."** The agent still sends `endpoint_update`/`conversation_update`, which are full, unbounded lists this page does not render. Rebuild and restart it; the notice clears on the first new event.
- **"Waiting for the first update.", or counts that don't move.** Since KAN-314 the Hosts lists travel inside each whole tick, so a busy link can delay them but no longer drops them on their own. A tab that is behind shows "not updating" and the "this tab fell behind" banner instead (see above).
- **"This table's data could not be read."** The agent's event was malformed, so the page cleared that table instead of leaving old rows up. It recovers on the next valid event; if it doesn't, the browser console has the reason, and the agent and page are probably from different versions.

## Ownership enrichment shows nothing, or is very slow

- **Is it actually on?** It's off by default and never persisted — type `enrich on` in the command bar first (see [usage.md](usage.md)). Check that it didn't silently turn back off across a relay restart.
- **First lookup for a given IP/domain is slower than subsequent ones** — results are cache-first with a 14-day TTL, so a repeat lookup should be near-instant; a fresh one goes out over the network and is deliberately rate-limited to one in-flight request with jitter between them, so a burst of lookups queues rather than firing in parallel.
- **Some IPs never resolve an owner** — the SSRF-hardened host allowlist deliberately rejects redirects/referrals pointing at loopback/internal addresses, and private/reserved IP ranges are filtered out before any query is even made (`lib/enrichment/scope-filter.ts`). Both are expected behavior, not bugs — see `docs/superpowers/specs/2026-08-28-ownership-enrichment-design.md` for the full allowlist and threat model.

## JA3 label is missing on a connection

The agent can only compute a JA3 fingerprint from an observed TLS ClientHello. If a connection predates the agent starting, or its handshake happened before the agent's flow table picked it up, there's nothing to fingerprint — this is expected, not a bug. Remember the label is informational and best-effort, never an authenticated client identity (see [security.md](security.md)).

## Trace Route hop table is empty or never finishes

- The agent bounds every trace to 30 hops and a 45s total timeout, enforced agent-side regardless of what the relay sends — if the destination is more than 30 hops away, or a hop along the way silently drops ICMP without ever replying, the trace stops without ever reaching the destination. That's the ceiling doing its job, not a hang.
- Some networks/firewalls rate-limit or drop ICMP Time Exceeded / Echo Reply packets entirely, which looks identical to "no hops appeared" from this app's side — try the same destination with the system `traceroute`/`ping` as an independent baseline.
- Traceroute is on-demand only; the agent never starts one on its own, so nothing appears until you click "Trace Route" on a specific connection.

## Trace Route hop table populates, but every row says "location unavailable"

This is expected, not a bug — per-hop geoIP is a **separate** opt-in from both Trace Route itself and ownership enrichment (`enrich`). Type `geoip enable` in the command bar, then **click Trace Route again** on that connection: enabling geoIP only affects hop events from a trace that runs *after* you enable it, it doesn't retroactively backfill locations onto a trace that already finished. See [usage.md](usage.md) and [geoip-protocol.md](geoip-protocol.md).

## Decrypted content isn't showing in the Packet Stream

- **Did you launch the process through `osi-inspect`?** This is the only way decryption ever turns on for a process — running it normally, even with the agent capturing its traffic, never decrypts anything. See [getting-started.md](getting-started.md#optional-features).
- **Are you on a LAN/mTLS connection rather than loopback?** `lib/decrypted-payload-gate.ts` restricts rendering decrypted content to loopback or mTLS-authenticated transport — if you're seeing this from a browser accessing over plain `http://` on a non-loopback address (which shouldn't be reachable at all per this app's network posture, but worth ruling out), it's expected to stay hidden.
- **Did the target process exit and get relaunched without `osi-inspect`?** Decrypt-eligibility is registered per-PID and unregistered on exit — a process restarted outside the wrapper needs to be relaunched through it again.
