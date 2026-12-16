# Feature Flags

Standing Rule 6 (`CLAUDE.md` / `AGENTS.md`): new features start behind a flag that is **off by default**. Add a row here in the same PR that adds the flag. There's no flag registry in code yet; this list is the registry *(code registry and CI check: planned, not enforced yet)*.

| Feature | How it's enabled | Default | Where | Status |
|---|---|---|---|---|
| Follow Stream (KAN-110) | `FOLLOW_STREAM=1` env var for the capture agent | off | `capture-agent/src/follow_config.rs`, `main.rs` | shipped (agent side in #327–#346, relay, renderer and browser UI in #363); stays off by default; don't enable on a LAN deployment without `RELAY_CALLER_AUTH=1` (KAN-105, `docs/security.md`) |
| Relay caller authentication (KAN-105) | `RELAY_CALLER_AUTH=1` env var for the relay | off | `lib/relay-auth/` | shipped on loopback, off by default: every API route is guarded (#392–#396); `playwright.relay-auth.config.ts` runs the browser suite with it on. Through the front door it needs Caddy started with `RELAY_PROXY_SECRET` (Task 5, `deploy/README.md` "Running"); without it LAN and macOS-app requests get `401`. Settings: `RELAY_TOKEN_FILE`, `RELAY_PROXY_SECRET_FILE` (relay), `RELAY_PROXY_SECRET` (Caddy). The capture agent reads it too (Task 7, spec D9): set to `1` in the agent's environment, live capture leaves out the relay and front-door ports (`RELAY_PORT`, `FRONT_DOOR_PORT`), as Follow Stream does |
| Measurement framework (KAN-226) | `MEASUREMENTS=1` env var for the capture agent | off | `capture-agent/src/measurement/`, `main.rs` | shipped, off by default (KAN-226, #416–#418). With it on, the agent accepts `start_measurement`, `cancel_measurement`, `list_measurements` and `get_measurement` and sends `measurement_*` events (`docs/wire-protocol.md`); off, those controls get `measurement_disabled`. `traceroute` is the one kind. With it on, `trace_route` also runs as a traceroute session (validated, queued, rate-limited) and its `traceroute_hop` events carry `sessionId`. Sessions stay in agent memory for 72 h (at most 1,000 or 64 MiB); a restart empties them. With the flag off, traceroute stays exactly as today |
| Active scanning (KAN-402) | `ACTIVE_SCAN=1` env var for the capture agent | off | `capture-agent/src/scan/`, `main.rs`, `app/api/control/route.ts` | wire and audit only, off by default: no probe is sent until KAN-404. With it on, the agent reads the scan policy file (`ACTIVE_SCAN_POLICY_FILE`, `docs/active-scanning-policy.md`), sends `scan_policy_status` on connect and accepts `start_scan`, `cancel_scan` and `reload_scan_policy`; off, those get `scan_disabled` and nothing new is sent. Scanning also needs `RELAY_CALLER_AUTH=1` for **both** the agent and the relay: the relay answers `403` without it and the agent refuses with `caller_auth_required`. Every job is written to the audit log at `~/.network-monitor/scan/audit.jsonl` first. Since KAN-403 jobs and results are kept in `~/.network-monitor/scan/store.jsonl` (64 MiB, pruned hourly to the policy's retention), read back with `list_scan_jobs` and `get_scan_job` |
| Protocol and port names (KAN-363) | `PROTOCOL_NAMES=1` env var for the relay | off | `lib/protocol-names.ts`, `components/ProtocolNamesContext.tsx`, `app/layout.tsx` | shipped, off by default. With it on, the UI shows `Other (GRE)` for undecoded IP protocols, "registered to: …" under ports, and the registry name beside a differing connection label, all from the checked-in IANA snapshot (`docs/protocols/README.md`); nothing is fetched. Restart the relay to change it |
| TLS decrypted-content visibility | launch a process via `npx osi-inspect <cmd>` (`bin/osi-inspect.js`); a browser needs `--yes-decrypt-entire-browser` | off (per process, explicit) | `bin/osi-inspect.js`, `capture-agent/src/tls_decrypt.rs` | shipped |
| Ownership enrichment (WHOIS/RDAP) | `enrich on` / background mode via `app/api/enrichment/control` | off (`mode = 'off'`) | `lib/enrichment.ts` | shipped |
| GeoIP for traceroute hops | `geoip enable` via `app/api/geoip/control` | off (`mode = 'off'`) | `lib/geoip.ts` | shipped |
| Traceroute probe | on demand, per connection | not run until requested | `capture-agent/src/traceroute.rs` | shipped |
| Capture replay | `REPLAY_FILE=<path>` (with `REPLAY_SPEED`, `REPLAY_LOCAL_ADDRS`, `REPLAY_WAIT_FOR_IO_SERIES`) | off (live capture) | `capture-agent/src/main.rs` | shipped (a mode, not a feature flag) |
| Dev HMR disable | `DISABLE_HMR=true` | HMR on | `next.config.ts` | dev-only, from AI Studio scaffold |

Configuration values that aren't features (`CAPTURE_INTERFACE`, `RELAY_PORT`, `FRONT_DOOR_PORT`, `MAX_FLOWS`, `MAX_OBSERVED_DNS_NAMES`, `MAX_ENDPOINTS`, `MAX_CONVERSATIONS`, `ROLLUP_TOP_N`, `AGENT_TOKEN_FILE`, `ALLOWED_HOSTS`, `OSI_INSPECT_RELAY_URL`) are listed by name in `.env.example`.

The bounded Hosts rollups (KAN-131) have no flag: James exempted them from Standing Rule 6 on 2026-11-23, because they bound an existing feature and off-by-default would leave it unbounded. `endpoint_rollup` and `conversation_rollup` replace the older events outright; `MAX_ENDPOINTS`, `MAX_CONVERSATIONS` and `ROLLUP_TOP_N` are startup limits.

## Planned (not built)

| Feature | Intended flag | Default |
|---|---|---|
| Fleet uplink (separate process, outbound to ingest) | TBD | off |
| Device blocking | TBD; also needs a Standing Rule 1 plan per action | off |
