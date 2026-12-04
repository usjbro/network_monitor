# Getting Started

## Prerequisites

- **Node.js** (for the web app)
- **Rust** (for the capture agent) — install via [rustup](https://rustup.rs) if you don't have it: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- **macOS** for the user setup below (`access_bpf` group and `route -n get default`). Linux live-loopback capture is tested in CI with explicit capabilities (see [Contributing](../CONTRIBUTING.md#live-loopback-packet-capture-integration-test-issue-114)); these macOS permission commands do not apply there. No Windows setup is provided.

## Agent credential handoff

Run the agent and Next.js relay under the same Unix user. The agent publishes a fresh private credential at `$HOME/.network-monitor/agent-control-token` each launch; the relay reads it automatically on each reconnect. No manual token copying is needed. For a custom location, configure the same absolute `AGENT_TOKEN_FILE` in both processes and create its immediate parent with mode 0700 under that user's ownership. The final credential is a regular, owner-only 0600 file, with no symlink or hard-link handoff. macOS ancestor aliases such as `/var` are supported. Unsafe credential locations prevent startup; missing/unsafe credentials leave the relay disconnected. Do not print the token or pass its contents in command arguments.

## One-time setup

Real packet capture needs access to `/dev/bpf*`. Rather than run the agent as root, add your own user to macOS's `access_bpf` group once:

```bash
sudo dseditgroup -o edit -a $(whoami) -t user access_bpf
```

Log out and back in (or reboot) for the new group membership to take effect. After this, the agent never needs `sudo` again.

**Check if you already have it** (Wireshark's installer sets this up too, so you may already be done):

```bash
dscl . -read /Groups/access_bpf GroupMembership
```

If your username is in the output, skip the setup step above.

## Install and build

```bash
git clone https://github.com/usjbro/network_monitor.git
cd network_monitor
npm install
cd capture-agent && cargo build --release && cd ..
```

## Run it

> **Before your first capture:** the agent records traffic from other devices on your network as well as your own. Capture only on networks you own or administer, and read [Capture sensitivity, storage and legal guidance](security.md#capture-sensitivity-storage-and-legal-guidance) first.

You need **two processes running at once**, in two terminals.

**Terminal 1 — the capture agent:**

```bash
cd capture-agent
cargo run --release
```

(`capture-agent/README.md` covers the same one-time setup and running steps if you want the source-of-truth version — the in-app "agent not connected" banner links there too.)

You should see:

```
capture-agent: using interface en0
capture-agent: listening on 127.0.0.1:9990
```

Check that the interface it picked is right — it should be your actual Wi-Fi/Ethernet interface (`en0` is typical), not something like `ap1`/`awdl0`. If it picked the wrong one, see [troubleshooting.md](troubleshooting.md#wrong-interface-detected).

**Terminal 2 — the web app:**

```bash
npm run dev
```

Open **http://127.0.0.1:3000**. If the agent from Terminal 1 is running, you should see real connections, packets, and per-layer throughput appear within a second or two — try opening a few websites in another tab to generate visible traffic.

If the agent *isn't* running, the app still loads and shows a red "capture agent not connected" banner instead of failing — that's expected, not a bug.

## Verifying it's really working

A few sanity checks, if you want to confirm this isn't fake data before trusting it:

1. **Watch the Connections view** while you open a new website — a new row should appear with the real remote IP and the process name of your browser.
2. **Stop the agent** (Ctrl-C in Terminal 1) — the "agent not connected" banner should appear within a couple seconds, and reappear-and-clear automatically if you restart the agent (no page reload needed).
3. **Check the raw stream directly**, bypassing the UI entirely:
   ```bash
   curl -N http://127.0.0.1:3000/api/stream
   ```
   You should see a stream of `data: {"type":"connections_snapshot",...}` / `"type":"packet"` / `"type":"layer_update"` lines.

## Optional features

Everything above is the core live-capture pipeline. These additional features are opt-in and off by default.

- **Follow Stream** — start the agent with `FOLLOW_STREAM=1` to retain bounded TCP conversation heads, then explicitly open **Follow Stream** on a selected TCP flow in Connections. For example, start `FOLLOW_STREAM=1 RELAY_PORT=3100 cargo run --release --locked` from `capture-agent/`, and `npm run dev -- -p 3100` from the repository root in the other terminal. For production, build first and use `npm run start -- -p 3100`. Both processes keep their existing loopback binds. The route checks the actual HTTP socket port against the agent's excluded `RELAY_PORT`; if dev selects a different port, restart the agent with that port before requesting content. The view supports Text, Hex and masked raw Save, and makes gaps, truncation and TLS uncertainty explicit. Bodies and non-HTTP credentials can still be visible. Read [Follow Stream usage](usage.md#follow-stream) and [its content boundary](security.md#follow-stream-content-boundary). Do not enable it on a LAN deployment before authenticated relay callers (KAN-105, formerly JAM-196) are implemented.

- **Relay caller authentication** (KAN-105, in progress) — start the relay with `RELAY_CALLER_AUTH=1` and every API route requires a credential, so other users on this computer can't read the feed or drive the controls through the relay. The relay writes a per-launch token to `~/.network-monitor/relay-token` (0600; override with `RELAY_TOKEN_FILE`). `npm run open` will sign your browser in with a one-time code, but the browser side of that sign-in is not built yet (KAN-105 Task 4). Until it is, don't run `npm run open` on a computer with other users: the code it issues sits unused for 60 seconds where `ps` can show it, and nothing would notice someone else redeeming it. For now the flag is for testing the API. The clients send the token only to `http://127.0.0.1`, and only after the server there proves it is the relay that wrote the token file, so a different program on the default port 3000 can't collect it when your relay runs on another port. Set `OSI_INSPECT_RELAY_URL` when the relay isn't on 3000. `osi-inspect` and `osi-mon` read the token file themselves. LAN access through Caddy needs a proxy secret that isn't wired up yet either (Task 5), so leave the flag off on a LAN deployment for now.

- **Ownership enrichment** — type `enrich on` in the command bar to turn on WHOIS/RDAP lookups (who owns a remote IP/domain) for the current relay session. This is a runtime-only toggle: it's off again after every relay restart, and it makes outbound queries to public registrar/RIR servers, so only turn it on if you're comfortable with that. `enrich off` turns it back off; `enrich clear` wipes the local lookup cache. See [usage.md](usage.md) and [enrichment-protocol.md](enrichment-protocol.md).
- **Network path visualization** — click "Trace Route" on any connection in the Connections view to run an on-demand ICMP traceroute to it, rendered as a per-hop table. No setup needed: it uses an unprivileged macOS ping-socket, the same mechanism the base capture already relies on for its privilege model, confirmed working without `sudo` (see `docs/superpowers/specs/2026-09-01-path-visualization-privilege-spike-result.md`). Per-hop geoIP (rough location) is a further, separate opt-in on top of that — every hop shows "location unavailable" until you type `geoip enable` in the command bar, and (since it only affects new hop events, not a trace that already finished) you'll need to click Trace Route again afterward. See [geoip-protocol.md](geoip-protocol.md).
- **Decrypted TLS content** — normally the Packet Stream only ever shows ciphertext for HTTPS traffic. To see one process's actual decrypted content, launch that process through the bundled CLI instead of directly, with both the agent and relay already running:

  ```bash
  npx osi-inspect <command> [args...]
  # e.g.: npx osi-inspect curl https://example.com
  ```

  (Launching a browser this way needs an extra `--yes-decrypt-entire-browser` flag, since that decrypts everything the browser does, not just one request.) This sets `SSLKEYLOGFILE` to a fresh, ephemeral file for just that child process and registers it with the agent as decrypt-eligible — nothing else on your machine is affected, no CA is installed, and decrypted content is never written to disk. See [usage.md](usage.md#packet-stream-pcap--packets).

## Stopping

Ctrl-C both processes. Nothing runs in the background or as a system service — there's no persistent install step beyond the one-time `access_bpf` group membership.

## Next steps

- [analysis-guide.md](analysis-guide.md) — practical investigations, filtering, capture/replay, export and measurement limits
- [usage.md](usage.md) — what each view shows, the command bar, themes
- [architecture.md](architecture.md) — how the pieces fit together
- [enrichment-protocol.md](enrichment-protocol.md) / [geoip-protocol.md](geoip-protocol.md) — the wire/control contracts for the two opt-in features above
- [troubleshooting.md](troubleshooting.md) — common problems and what they mean
