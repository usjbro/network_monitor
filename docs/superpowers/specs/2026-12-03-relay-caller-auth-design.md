# Relay Caller Authentication — Design Spec

**Issue:** KAN-105 (formerly JAM-196): "Relay HTTP routes (/api/stream, /api/control) have no caller authentication on loopback"
**Status:** Approved. On 2026-12-03 James chose in chat to authenticate loopback callers (option A), then approved all four recommendations in "Decisions approved" below. The implementation plan follows in its own PR.

## Problem

The Next.js relay binds to `127.0.0.1:3000` and holds the agent's control token (JAM-184). It forwards the feed and controls for anyone who can reach its HTTP routes. JAM-184 protects the agent socket on `127.0.0.1:9990`. It does not protect the relay's own routes, so any local process, including one run by another OS user, can use the relay as a deputy.

The issue listed three things that hadn't been checked. Reading `main` at `1138ddc` answers them:

1. **The cross-site check doesn't stop non-browser callers, by design.** `lib/same-origin.ts` lets a request through when it has neither `Sec-Fetch-Site` nor `Origin` (case 3 in `isCrossSite`), so that `bin/osi-inspect.js` works. A non-browser caller can also set `Sec-Fetch-Site: same-origin` itself. The Host allowlist (`middleware.ts`, `lib/host-allowlist.ts`) doesn't help either, because a non-browser caller can set `Host` to anything.
2. **Every relay route has the same gap.** These are reachable without credentials:

   | Route | Method | Effect for an unauthenticated local caller |
   |---|---|---|
   | `/api/stream` | GET | Live feed, including `decrypted_payload` events (see 3) |
   | `/api/control` | POST | Pause/resume, interface switch, BPF filter, snap length, writing a capture file to a chosen path, decrypt-eligible PID registration |
   | `/api/enrichment/control` | POST | Turn outbound RDAP/WHOIS lookups on or off, clear the cache |
   | `/api/enrichment/lookup` | POST | Trigger outbound lookups |
   | `/api/geoip/control` | POST | Turn GeoIP on or off |
   | `/api/traceroute/start` | POST | Start an outbound traceroute |
   | `/api/install` | GET | `osi-mon` installer script (no captured data) |
   | `/api/follow-stream` (Pages API) | GET | Follow Stream content (original TCP bytes, when `FOLLOW_STREAM=1`) |
   | `/api/tcp-samples` (Pages API) | POST | TCP stream graph samples |

3. **Loopback callers also get decrypted content.** `lib/mtls-gate.ts` treats a request without `X-Mtls-Verified` as direct loopback access, and `lib/decrypted-payload-gate.ts` and the Follow Stream content check let direct loopback through. So any local process can read `decrypted_payload` events and Follow Stream bytes. A local process can also send `X-Mtls-Verified: true` itself. Today that only makes the CSP stricter, but once authentication exists that header must not be trusted on its own (D5).

The Caddy/mTLS front door (`deploy/Caddyfile`) is separate. It requires a verified client certificate and then sets `X-Mtls-Verified: true` towards the relay. The macOS app goes through Caddy only (`macos-app/OSINetStrikerViewer/ContentView.swift`, `https://localhost:8443` by default).

## Threat model

**Assets:** the live feed (flow metadata, DNS names, process names), decrypted TLS content, Follow Stream bytes, the capture controls (one writes a file to a path the caller chooses), and the outbound-lookup toggles, which send queries off the machine.

| Actor | In scope? | Outcome with this design |
|---|---|---|
| Another OS user on the same host | **Yes** | Can't read the 0700/0600 token files, so it gets `401` on every API route. |
| A web page in the operator's browser (cross-site) | Yes, already covered | JAM-151 cross-site check and JAM-176 Host allowlist, unchanged. It now also has no credential. |
| A server on another loopback port (any local user) that gets the operator's browser to visit it | **Yes** | Can't get the browser credential, because it is kept in origin-scoped storage and sent as a header, not as a cookie (D3). Cookies don't separate ports. |
| A process running as the operator's own UID | **No** | Can read the token file, the browser profile and process memory. Documented as a limitation, as JAM-184 already does for the agent token. |
| root | No | Out of scope. |
| A LAN client with a valid client certificate | Unchanged | Authenticated by Caddy mTLS. Every such client still has identical full access (`docs/security.md` "What's explicitly NOT done yet"). |
| A local process forging `X-Mtls-Verified` | **Yes** | Rejected unless it also carries the Caddy proxy secret (D5). |

## Decisions

### D1. A new per-launch relay token, kept in a 0600 file

At startup, when the flag is on (D8), the relay generates 32 random bytes and stores them as 64 lowercase hex characters plus `\n` in `RELAY_TOKEN_FILE`. The default path is `~/.network-monitor/relay-token`, next to the agent's `agent-control-token`. The file and its parent use the same checks as `lib/agent-auth.ts`: current-UID 0700 parent, 0600 regular file, no symlinks, one link. The relay writes a temporary file with `O_CREAT|O_EXCL` and renames it into place, so a reader never sees a partial token. The token lives in `globalThis`, so dev-mode module reloads don't change it. It changes on every relay start.

The relay never prints or logs the token (Standing Rule 5). It is separate from the agent token: holding one doesn't give the other, and the relay token's lifetime is the relay process.

If the relay can't write the file safely, it fails closed. Every guarded route answers `503` and the error is logged without the token.

### D2. One guard at the top of every API route

A single function, `requireRelayCaller(request)`, runs first in every App Router handler and Pages API handler. That is before the body is read, before the agent client is touched, and before an SSE stream is set up. It returns `401` with `WWW-Authenticate: Bearer` and a fixed JSON body when no valid credential is present. Order: Host allowlist (middleware, unchanged), then this guard, then the cross-site check, then the route.

Accepted credentials, compared with `crypto.timingSafeEqual` over fixed-length values:

- `Authorization: Bearer <relay token>`, for local non-browser callers (D4);
- `Authorization: Bearer <browser session token>`, for the web UI (D3);
- `X-Relay-Proxy-Auth: <proxy secret>`, only for requests forwarded by Caddy (D5).

The one exception is `POST /api/session/exchange` (D3), which can't require a credential it hands out. It keeps the cross-site check, reads at most 256 bytes, and only accepts a valid one-time code.

**Why per-route instead of `middleware.ts`:** `middleware.ts` runs in the Edge runtime, which can't read the token from Node's memory or from disk. Next 16's `proxy.ts` runs in Node, but whether it shares memory with route handlers in both `next dev --webpack` and `next start` hasn't been checked. A per-route guard has no such dependency. To stop a new route from shipping unguarded, a test walks `app/api/**/route.ts` and `pages/api/*.ts`, calls each exported handler without credentials, and requires a `401`. A new route then fails CI until it calls the guard. The plan may move the check into `proxy.ts` instead, if a test proves that the token is shared and that the check covers Pages API routes too.

### D3. The browser gets a session token through a one-time code, kept in `localStorage`

The browser can't read the token file. The handover:

1. The operator runs `npm run open` (new `bin/open-ui.js`, no new dependency). It reads `RELAY_TOKEN_FILE` and calls `POST /api/session/bootstrap` with the relay token. The relay returns a one-time code: 32 random bytes, valid for 60 seconds, usable once. At most 4 codes are outstanding; a fifth evicts the oldest.
2. `open-ui.js` opens `http://127.0.0.1:3000/#auth=<code>` with the platform opener (`open` on macOS, `xdg-open` on Linux). The code is in the fragment, so it is never sent in a request line or stored in a server log.
3. The page reads the fragment, removes it with `history.replaceState`, and posts the code to `/api/session/exchange`. The relay returns the browser session token: a random per-launch value, distinct from the relay token.
4. The page stores the session token in `localStorage`, which is scoped to the origin, port included. Every API call adds `Authorization: Bearer <session token>`. When a call returns `401`, the page clears the stored token and shows "Not signed in: run `npm run open`".

There is a single session token for the relay's lifetime, not one per tab. That keeps relay memory fixed and means every tab works after one sign-in. Restarting the relay signs everyone out.

**The live feed moves from `EventSource` to `fetch`.** `EventSource` can't send headers. `app/page.tsx` would read `/api/stream` with `fetch` and a `ReadableStream` SSE parser. It must keep KAN-314's reconnect, stale and banner behaviour, which today relies on `EventSource` reconnecting by itself. Putting the token in the `/api/stream` query string was rejected, because request lines appear in dev-server and proxy logs.

**The alternative is an HttpOnly cookie.** The exchange would set `SameSite=Strict; HttpOnly; Path=/`, `EventSource` would stay, and the page would need fewer changes. The cost: cookies are scoped by host, not port. Any server on another `127.0.0.1` port, run by any local user, that the operator's browser visits would receive the cookie. That is the actor this issue is about. A header token in `localStorage` doesn't have this problem. It is readable by script on our own origin, but that origin is already protected by the nonce CSP, and an injected script could drive the API even with an HttpOnly cookie. **Decision: header plus `localStorage`.**

**Residual risk:** `open`'s command line, which contains the code, is briefly visible to other users in `ps`. The code is short-lived and single-use. If someone else redeems it first, the operator's page shows "sign-in link already used", so the theft is visible, and `npm run open` issues a new code.

### D4. Local non-browser clients read the token file

- `bin/osi-inspect.js` reads `RELAY_TOKEN_FILE` with the same checks and sends the bearer token on its `/api/control` POSTs. If the file is missing or unsafe, it says so and keeps running the inspected process undecrypted, as it does today when the relay is unreachable.
- `osi-mon` (`lib/osi-mon-client.ts`): for a loopback `SERVER_URL` it reads the same file and sends the bearer token. For `https` through Caddy it has no client certificate support today; that doesn't change.
- `/api/install` is guarded like every other route. It returns no captured data, but one rule for every route is simpler to test. The documented install command becomes `curl -H "Authorization: Bearer $(cat ~/.network-monitor/relay-token)" …`.

### D5. Caddy proves itself with a proxy secret **(Caddyfile change approved in principle; the implementing PR asks again before editing it)**

With the flag on, `X-Mtls-Verified` on its own counts for nothing. Caddy also sends `X-Relay-Proxy-Auth: <proxy secret>` from a long-lived secret file:

- The secret is generated once, with the certificates (`deploy/README.md` setup), into `RELAY_PROXY_SECRET_FILE` (default `~/.network-monitor/relay-proxy-secret`, 0600). It stays the same across relay restarts, so Caddy doesn't need restarting with the relay. Rotating it means regenerating the file and restarting both.
- The relay reads it at startup with the `lib/agent-auth.ts` checks. Without the file, every request carrying `X-Mtls-Verified` or `X-Relay-Proxy-Auth` gets `401`, so the LAN path fails closed until it is set up.
- `deploy/Caddyfile` adds `header_up X-Relay-Proxy-Auth {env.RELAY_PROXY_SECRET}`. `header_up` replaces any copy the client sent. The documented launch command sets the variable from the file. The plan must confirm the placeholder works in the Caddy version `deploy/README.md` requires, and that Caddy's access log doesn't record upstream request headers.
- `deploy/test-mtls-rejection.sh` gains three checks: a client-supplied `X-Relay-Proxy-Auth` is overwritten; a direct loopback request with a forged `X-Mtls-Verified` gets `401`; a request with a verified certificate still gets the feed.

The macOS app needs no change: it goes through Caddy. The plan must still check it by building it and loading the feed through Caddy with the flag on.

### D6. Unauthenticated requests are rejected before any work

The `401` response carries no feed data, the control isn't forwarded, no agent connection is opened or subscribed to, and the request body isn't read. Static assets and the HTML page stay open: the page holds no captured data, and it has to load to perform the exchange.

### D7. Bounds

Fixed state only: one relay token, one browser session token, one proxy secret, at most 4 outstanding codes with 60-second expiry, and a 256-byte limit on the exchange body. No per-session or per-client growth.

### D9. The agent leaves relay traffic out of live capture when the flag is on

Added 2026-12-03 after Codex's review of the plan PR (#390); James chose this option in chat ("a").

With the flag on, relay traffic on loopback carries the relay token, the browser session token, the exchange and Caddy's proxy secret in plaintext HTTP. Today the agent drops relay-port traffic from live capture only when `FOLLOW_STREAM=1` (`capture-agent/src/follow_config.rs` `resolve_follow_ports`, used by `exclude_live_control_capture` in `main.rs`). So with Follow Stream off, a loopback capture shows these credentials in the live view and keeps them in capture files.

The agent therefore also reads `RELAY_CALLER_AUTH`. When it is exactly `1`, live capture drops the relay port and the front-door port, using the same exclusion Follow Stream already uses and the same `RELAY_PORT`/`FRONT_DOOR_PORT` settings. That exclusion is unchanged, conservative loopback cases included. The Follow Stream store and its relay-port check stay tied to `FOLLOW_STREAM` alone. Replay is unaffected. The operator sets `RELAY_CALLER_AUTH=1` for both the relay and the agent, and the docs say so. Without it in the agent's environment, nothing tells the agent to drop that traffic.

The cost: with the flag on, every application's loopback traffic on those two ports is missing from captures, as it already is with Follow Stream on. No wire change.

### D10. The relay proves itself before a client sends the token

Added 2026-12-04 during Task 3 (#394), after review found the clients pinned the host to `127.0.0.1` but not the port. With the relay on 3100 (the Follow Stream setup), `osi-inspect` and `npm run open` default to `127.0.0.1:3000`, where another local user could listen and collect the current token. James chose this option in chat.

- `POST /api/session/prove` takes `{"nonce": <64 hex>}` and answers `{"proof": HMAC-SHA256(relay token, "relay-proof:v1:<nonce>:127.0.0.1:<port>")}`. The port is the one the relay is listening on, taken from `request.url`, which Next builds from its own listener, not the `Host` header (checked against a running relay). The route has no caller guard, since a client can't authenticate before it trusts the server. It keeps the cross-site check, reads at most 256 bytes, answers 404 with the flag off, and sends `no-store`.
- Every local client (`osi-inspect`, `npm run open`, `osi-mon`) sends a fresh nonce first and sends the token only if the proof matches the address it dialled. A server on another port that forwards the challenge to the real relay gets back a proof for the relay's port, not its own, so the client refuses. A 404 means the relay runs without the flag and needs no token.
- Clients only ever send the token to `http://127.0.0.1` (D4), and fetch with `redirect: 'error'`.
- **Assumption to keep:** the port binding relies on Next building `request.url` from its own listener options (`resolve-routes.js` `initURL`). That holds while `experimental.trustHostHeader` stays off and nothing sits in front of Next on loopback. A change to either needs D10 revisited.

### D8. Behind a flag, off by default

`RELAY_CALLER_AUTH=1` turns all of this on. Like `FOLLOW_STREAM`, only exactly `1` counts. Registered in `docs/feature-flags.md` as off by default (Standing Rule 6). With the flag off, behaviour is unchanged, and no token file or proxy secret is read or written. **It must be on before any LAN enablement of Follow Stream** (Follow Stream spec D6, and James's recorded decision). Turning it on by default is a separate later item, after the flag has been run for a while.

New names for `.env.example`: `RELAY_CALLER_AUTH`, `RELAY_TOKEN_FILE`, `RELAY_PROXY_SECRET_FILE`. Caddy's environment gets `RELAY_PROXY_SECRET` (`deploy/README.md`).

## Out of scope

- Per-user identities, roles or permissions (Standing Rule 8's policy files). Every authenticated caller still has full access.
- Isolating processes that run as the operator's own UID.
- Changing the agent wire protocol or the agent token. The only `capture-agent/` change is D9's capture exclusion.
- Making the relay-wide enrichment toggle per viewer.
- TLS on internal loopback hops.

## Testing

- **Unit:** the guard accepts each credential and rejects missing, wrong, wrong-length and wrong-scheme values; with the flag off it lets everything through; a forged `X-Mtls-Verified` without the proxy secret is rejected; the token file writer gets permissions and atomic rename right and fails closed; codes are single-use, expire after 60 seconds, are capped at 4, and evict the oldest.
- **Route coverage:** the walker from D2 requires `401` from every handler without credentials, and checks that the agent client was never called. A deliberately unguarded handler makes the test fail.
- **Ordering:** tests for `/api/stream` and `/api/control` prove the body isn't read and no SSE stream is opened before the guard rejects (KAN-105 acceptance criterion).
- **Clients:** `osi-inspect.js` and `osi-mon` send the token and handle a missing file.
- **Browser (Playwright, flag on, real relay):** `npm run open`'s exchange signs the page in; the feed, a control and Follow Stream work; a reused code is rejected; clearing `localStorage` shows the sign-in message; a `curl` without a token gets `401` on every route. The existing e2e suites keep running with the flag off.
- **Feed transport:** the `fetch`-based reader keeps KAN-314's reconnect, stale marker and delivery banner behaviour; its existing tests run against it.
- **Deploy:** `deploy/test-mtls-rejection.sh` with the three new checks; the macOS app loads the feed through Caddy.

## Documentation

- `docs/security.md`: the threat model above; replace "The relay HTTP routes still have no caller authentication on loopback (JAM-196)" with what the flag does and what it doesn't cover (same-UID processes); stop the Follow Stream section implying that loopback means authenticated.
- `docs/feature-flags.md`: `RELAY_CALLER_AUTH`.
- `deploy/README.md`: generating the proxy secret, the Caddy launch environment, and that `RELAY_CALLER_AUTH=1` is required before LAN Follow Stream.
- `docs/usage.md` and `README.md`: `npm run open`, and the authenticated `osi-mon` install command.
- `.env.example`: the new names.

## Suggested task split for the plan

1. Token store, guard, flag, `/api/session/*` routes, route-coverage test.
2. Local clients: `bin/open-ui.js` and `npm run open`, `osi-inspect.js`, `osi-mon`, `/api/install`.
3. Browser: fragment exchange, a shared `relayFetch` wrapper used by every `fetch('/api/…')` in `app/` and `lib/`, and the `fetch`-based feed reader.
4. Caddy proxy secret, `deploy/` documentation and `test-mtls-rejection.sh` (after James approves the Caddyfile change).
5. Security and flag documentation, flag-on e2e suite.

## Decisions approved

James approved all four in chat on 2026-12-03 ("all as recommended"):

1. **D3:** the browser session token goes in an `Authorization` header and is kept in `localStorage`; the feed moves from `EventSource` to `fetch`. Not an HttpOnly cookie, which other loopback ports would receive.
2. **D4:** `/api/install` is guarded like every other route.
3. **D5:** the `deploy/Caddyfile` change that adds the proxy secret header is approved in principle. The implementing PR still asks again before editing the file.
4. **D8:** ships off by default (Standing Rule 6) and is turned on by default in a later item. Running with `RELAY_CALLER_AUTH=1` is what clears the LAN Follow Stream prerequisite.
