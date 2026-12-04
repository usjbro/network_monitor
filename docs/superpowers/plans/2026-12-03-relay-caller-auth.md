# Relay Caller Authentication Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** With `RELAY_CALLER_AUTH=1`, every relay API route refuses a caller without a valid credential, before doing any work.

**Architecture:** A per-launch relay token in a 0600 file serves local clients. A per-launch browser session token is handed over through a single-use code and sent as a header. A long-lived proxy secret, sent by Caddy, marks requests that passed mTLS. One guard module checks all three. Each route calls it first, and a test that walks the route files keeps new routes from skipping it.

**Tech Stack:** Next.js 16 App Router and Pages API (Node runtime), TypeScript, Node `crypto`/`fs`, Vitest, Playwright, Caddy, bash.

**Spec:** `docs/superpowers/specs/2026-12-03-relay-caller-auth-design.md` (PR #389, merged as `c3144c5`). James approved D3 (header plus `localStorage`), D4 (guard `/api/install`), D5 in principle, and D8 on 2026-12-03. On the same day he chose Claude to implement.

## Global Constraints

- The flag counts only when `process.env.RELAY_CALLER_AUTH === '1'` exactly. With it off, every route behaves exactly as on `main`, and no token file or proxy secret is read or written.
- Relay token, session token, one-time codes and the proxy secret are each 32 random bytes from `crypto.randomBytes`, as 64 lowercase hex characters. On disk: the 64 characters plus `\n`.
- Default paths: `RELAY_TOKEN_FILE` defaults to `~/.network-monitor/relay-token`, and `RELAY_PROXY_SECRET_FILE` to `~/.network-monitor/relay-proxy-secret`. Each needs a current-UID 0700 parent and a 0600 regular file, with no symlink and one link. Read both with `readAgentToken` from `lib/agent-auth.ts`, which already enforces exactly this.
- Codes: valid for 60 seconds, single use, at most 4 outstanding (a fifth evicts the oldest). The exchange body is at most 256 bytes.
- Credential comparison uses `crypto.timingSafeEqual` on equal-length buffers, after a length check.
- No token, code or secret ever reaches `console.*`, an error message, a response body (except the exchange response that carries the session token, and the bootstrap response that carries a code), a URL query string, or a test snapshot.
- No new npm dependencies (ask-first rule). `next.config.ts` and the `--webpack` flags stay unchanged. No wire changes. The only `capture-agent/` change is Task 7 (spec D9). No bind changes.
- Task 5 edits `deploy/Caddyfile`. Ask James in chat before that edit, even though the spec approves it in principle.
- Every task ends with `npx vitest run && ./node_modules/.bin/tsc --noEmit && npm run lint` passing.
- Each task is its own PR: gate, worktree and PR per task, with James merging. Tasks 3 and 5 depend only on Tasks 1–2. Task 7 depends on nothing and must merge before Task 6.
- Until Task 5 merges, the flag works on loopback only. Guard rule 2 rejects every request carrying `X-Mtls-Verified` when no proxy secret is set, and today's Caddyfile sends that header on every proxied request. So LAN and the macOS app get 401. The `docs/feature-flags.md` row Task 2 adds says so.

## Review Focus

1. **Relay restarted while a tab is open:** the stored session token is now invalid. The page should show the sign-in message once and stop reconnecting, not retry every 3 seconds (test in Task 4).
2. **Bad sign-in link:** the page is opened with `#auth=` holding a used, expired or malformed code. It should strip the fragment and show "This sign-in link has expired or was already used. Run `npm run open` again." (test in Task 4).
3. **A valid bearer together with a forged `X-Mtls-Verified`:** must get `401`. Downstream checks treat that header as proof of mTLS (test in Task 1).
4. **Unsafe token directory:** `~/.network-monitor` exists with mode 0755, perhaps from an older agent run. The relay should answer `503 {"error":"relay_auth_unavailable"}` on every guarded route and log the path, never a token (test in Task 1).
5. **`Authorization` formatting:** the scheme in any case (`bearer`) or extra spaces before the token. Expected: the scheme matches case-insensitively and the token must match exactly (test in Task 1). A trailing `\n` can't reach the guard through `Headers` or a real request, because both strip surrounding whitespace, so it is tested only with a plain `HeaderReader` stub. Clients still trim what they read (Task 3).

---

### Task 1: Relay auth core

**Files:**
- Create: `lib/relay-auth/flag.ts`, `lib/relay-auth/token-file.ts`, `lib/relay-auth/codes.ts`, `lib/relay-auth/state.ts`, `lib/relay-auth/guard.ts`
- Test: `lib/__tests__/relay-auth-token-file.test.ts`, `lib/__tests__/relay-auth-codes.test.ts`, `lib/__tests__/relay-auth-guard.test.ts`

**Interfaces:**
- Produces:
  - `isRelayCallerAuthEnabled(env?: NodeJS.ProcessEnv): boolean`
  - `resolveRelayTokenPath(env?: NodeJS.ProcessEnv): string` and `resolveProxySecretPath(env?: NodeJS.ProcessEnv): string`. Both throw on a non-absolute path, as `resolveAgentTokenPath` does.
  - `writeRelayToken(file: string, token: string): void`. Creates the parent with mode 0700 if it is missing, then validates it as `readAgentToken` does. Writes `<file>.<8 random hex>.tmp` with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0600, fsyncs it, and renames it over `file`. Throws `Error('unsafe or unavailable relay credential')`, which carries no path or token.
  - `class OneTimeCodes { constructor(now?: () => number); issue(): string; redeem(code: string): boolean }`, with `MAX_CODES = 4` and `CODE_TTL_MS = 60_000` exported.
  - `type RelayAuth = { status: 'disabled' } | { status: 'failed' } | { status: 'ready'; relayToken: string; sessionToken: string; proxySecret: string | null; codes: OneTimeCodes }`
  - `getRelayAuth(): RelayAuth`. Created once and kept on `globalThis.__relayAuth`, because App Router and Pages API are separate bundles (see `lib/agent-client-singleton.ts`). When the flag is on it generates both tokens, writes the relay token, and reads the proxy secret file. `readAgentToken` throws the same error for a missing file and an unsafe one, so first check the path with `fs.lstatSync`: `ENOENT` gives `proxySecret: null`, and only then call `readAgentToken`, where a throw gives `failed`. On a write failure it logs `[relay-auth] cannot write relay token file <path>` and returns `failed`.
  - `resetRelayAuthForTests(): void`
  - `type HeaderReader = { get(name: string): string | null }`
  - `type CallerResult = { ok: true; via: 'disabled' | 'relay-token' | 'session' | 'proxy' } | { ok: false; status: 401 | 503 }`
  - `checkRelayCaller(headers: HeaderReader, options?: { relayTokenOnly?: boolean }): CallerResult`
  - `rejectUnlessRelayCaller(request: Request, options?): Response | null`. Returns `401` with `WWW-Authenticate: Bearer` and body `{"error":"unauthorized"}`, or `503` with `{"error":"relay_auth_unavailable"}`.
  - `rejectUnlessRelayCallerNode(req: IncomingMessage, res: ServerResponse, options?): boolean`. Writes the same responses and returns `true` when it rejected.

Guard rules, in order (flag on):
1. `failed` → 503.
2. `X-Mtls-Verified` or `X-Relay-Proxy-Auth` present → OK only if `proxySecret` isn't null and `X-Relay-Proxy-Auth` equals it, and only if `relayTokenOnly` isn't set. Otherwise 401. This holds even when a valid bearer is also present.
3. `Authorization` must match `/^bearer +([0-9a-f]{64})$/i` on the whole header value. The captured token must equal `relayToken`, or equal `sessionToken` when `relayTokenOnly` isn't set. Otherwise 401.

- [ ] **Step 1: Write failing tests.**
  - `relay-auth-token-file.test.ts`: a written file is mode 0600 in a 0700 parent and reads back through `readAgentToken`; a 0755 parent throws; an existing symlink at `file` is replaced, not followed (the symlink target stays unchanged); no `.tmp` file is left behind.
  - `relay-auth-codes.test.ts`: with a fake `now`, `redeem(issue())` is true and a second redeem is false; a redeem at `CODE_TTL_MS + 1` is false; after 5 issues the first code fails and the fifth succeeds; `redeem('')` and a 63-character string are false.
  - `relay-auth-guard.test.ts`, using `vi.stubEnv` and a temp `RELAY_TOKEN_FILE`:
    - flag off: `{ok:true, via:'disabled'}` and no file is created;
    - the token in the file accepted as `relay-token`;
    - the session token accepted as `session`;
    - `relayTokenOnly` rejects the session token;
    - wrong, missing, `Basic`, 63-character and trailing-`\n` values give 401 (the trailing-`\n` case through a plain `HeaderReader` stub, since `Headers` strips it);
    - lowercase `bearer` with two spaces is OK;
    - valid bearer plus `X-Mtls-Verified: true` gives 401 (Review Focus 3);
    - a correct proxy secret is OK as `proxy`, and with no secret file it gives 401;
    - a missing proxy-secret file still gives `ready`, with the relay token accepted;
    - a 0755 parent gives 503, and a spy on `console.error` never sees the token (Review Focus 4);
    - `rejectUnlessRelayCaller` gives a 401 with `WWW-Authenticate: Bearer`.
- [ ] **Step 2: Run** `npx vitest run lib/__tests__/relay-auth-` and expect failures from the missing modules.
- [ ] **Step 3: Implement** the five modules with the signatures above.
- [ ] **Step 4: Run** the same command. All pass.
- [ ] **Step 5: Run** the full web check (Global Constraints) and commit: `Relay caller auth core: token file, codes, guard (KAN-105)`.

### Task 2: Guard every route, add the session routes

**Files:**
- Modify (guard as the first statement):
  - `app/api/stream/route.ts`, `app/api/control/route.ts`, `app/api/enrichment/control/route.ts`, `app/api/enrichment/lookup/route.ts`, `app/api/geoip/control/route.ts`, `app/api/traceroute/start/route.ts`, `app/api/install/route.ts`;
  - `lib/follow-stream-response.ts` (`buildFollowStreamResponse`, before `guardedRequest`) and `lib/tcp-samples-route.ts` (`handleTcpSamples`, before the body read).
- Create: `app/api/session/bootstrap/route.ts`, `app/api/session/exchange/route.ts`
- Modify: `instrumentation.ts` (call `getRelayAuth()` when `NEXT_RUNTIME === 'nodejs'` and not building, next to the enrichment call), `docs/feature-flags.md` (row: `RELAY_CALLER_AUTH=1`, off, `lib/relay-auth/`, "in progress (KAN-105)"), `.env.example` (`RELAY_CALLER_AUTH`, `RELAY_TOKEN_FILE`, `RELAY_PROXY_SECRET_FILE`)
- Test: `lib/__tests__/relay-auth-route-coverage.test.ts`, `lib/__tests__/session-routes.test.ts`

**Interfaces:**
- Consumes: Task 1's `getRelayAuth`, `rejectUnlessRelayCaller`, `rejectUnlessRelayCallerNode`.
- Produces:
  - `POST /api/session/bootstrap`: guard with `{ relayTokenOnly: true }`, then `200 {"code":"<64 hex>"}`. With the flag off it answers `404 {"error":"not_enabled"}`.
  - `POST /api/session/exchange`: no guard. It does the cross-site check (`rejectIfCrossSite`), reads at most 256 bytes and requires `{"code":"<64 hex>"}`. A redeemed code gives `200 {"token":"<session token>"}`; anything else gives `401 {"error":"code_invalid"}` and an oversized body `413`. With the flag off it answers `404`. Both responses carry `Cache-Control: no-store`.

Spec correction, to record in the PR: the spec's route table lists `/api/follow-stream` as GET, but the handler is POST (`lib/follow-stream-response.ts`). The guard doesn't depend on the method.

- [ ] **Step 1: Write the failing coverage test.** It globs `app/api/**/route.ts` and `pages/api/*.ts` (excluding `app/api/session/exchange/route.ts`). With the flag on and a temp token file, it calls every exported HTTP method handler (Pages handlers through `node-mocks-http`-style fakes built on `IncomingMessage`/`ServerResponse`, as `tcp-samples-route.test.ts` does today) with no credentials, and asserts `401`. It asserts `getAgentClient` was never called: spy on `globalThis.__agentClient` with a stub whose methods throw. For `/api/control` it passes a body whose `json()` throws, which proves the body wasn't read. For `/api/stream` it asserts the response isn't `text/event-stream`. A guard-less handler added in a scratch copy must fail it; record that check in the PR, then delete the scratch copy.
- [ ] **Step 2: Write the failing `session-routes.test.ts`:**
  - bootstrap with the relay token gives a code;
  - with the session token it gives 401;
  - exchange of that code gives the session token, and a second exchange gives 401;
  - a cross-site `Sec-Fetch-Site: cross-site` exchange gives 403;
  - a 257-byte body gives 413;
  - flag off gives 404 on both routes.
- [ ] **Step 3: Run** both new test files and expect failures.
- [ ] **Step 4: Add the guard** to the nine handlers, create the two session routes, and update `instrumentation.ts`, the flag row and `.env.example`.
- [ ] **Step 5: Run** both new tests, then the full web check. Existing route tests must still pass unchanged; they run with the flag off.
- [ ] **Step 6: Check against a real relay.** Run `RELAY_CALLER_AUTH=1 RELAY_TOKEN_FILE=<tmp>/t/relay-token npm run dev`, with a 0700 `<tmp>/t`. Then:
  - `curl -s -o /dev/null -w '%{http_code}' -X POST 127.0.0.1:3000/api/control` gives `401`;
  - with `-H "Authorization: Bearer $(cat <tmp>/t/relay-token)"` and a `pause` body it gives `503 {"error":"agent not connected"}`, because no agent is running and nothing has opened `/api/stream`. Any status other than 401 proves the request got past the guard;
  - `/api/tcp-samples` without a token gives `401`, which proves the token is shared across the Pages bundle.

  Record the output in the PR. `git checkout next-env.d.ts` afterwards.
- [ ] **Step 7: Commit:** `Guard every relay route; session bootstrap and exchange (KAN-105)`.

### Task 3: Local clients

**Files:**
- Create: `bin/open-ui.js`; modify `package.json` (`"open": "node bin/open-ui.js"`)
- Modify: `bin/osi-inspect.js` (`sendControlMessage`), `lib/osi-mon-client.ts` (generated `connect()`), `app/api/install/route.ts` (the comment in the printed install instructions, if any), `docs/usage.md`, `README.md`
- Test: `bin/__tests__/open-ui.test.ts`, `bin/__tests__/osi-inspect.test.ts` (extend), `lib/__tests__/osi-mon-client.test.ts` (extend or create)

**Interfaces:**
- Consumes: `POST /api/session/bootstrap` (Task 2).
- Produces:
  - `bin/open-ui.js` exports `async function openUi({ relayUrl, tokenFile, opener, fetchImpl }): Promise<number>` (exit code) for tests. Its CLI entry uses `OSI_INSPECT_RELAY_URL || 'http://127.0.0.1:3000'`, the `RELAY_TOKEN_FILE` default path, `open` on darwin and `xdg-open` elsewhere, run with `child_process.spawn(opener, [url], { stdio: 'ignore', detached: true })` and no shell. It prints `Opened the Network Monitor UI.` or a reason (`relay token file missing or unsafe`, `relay is not running with RELAY_CALLER_AUTH=1`, `relay rejected the token`), never the URL.
  - Each JS client gets its own copy of the token-file read, because `bin/` and the generated `osi-mon` can't import TypeScript. It applies the same checks as `readAgentToken` and trims the trailing `\n`.

- [ ] **Step 1: Write failing tests:**
  - `openUi` with a fake fetch returning `{code}` calls the opener once with exactly `http://127.0.0.1:3000/#auth=<code>`;
  - it prints nothing containing the code or token;
  - it returns non-zero on a 404, a 401 or a missing file;
  - `osi-inspect`'s `sendControlMessage` sends `Authorization: Bearer <token>` when the file is valid, and none when it is absent;
  - the generated `osi-mon` source, run against a stub HTTP server, sends the header for a loopback `SERVER_URL` and not for an `https` one.
- [ ] **Step 2: Run** them and expect failures.
- [ ] **Step 3: Implement** the code. In the docs, the install command becomes `curl -fsS -H "Authorization: Bearer $(cat ~/.network-monitor/relay-token)" http://127.0.0.1:3000/api/install | bash`, shown only for flag-on use.
- [ ] **Step 4: Run** the tests and the full web check.
- [ ] **Step 5: Commit:** `Local clients authenticate to the relay; npm run open (KAN-105)`.

> **Task 3 amendment (2026-12-04, spec D10):** Task 3 also adds `POST /api/session/prove` (unguarded, so the route-coverage test lists it next to exchange), and the clients prove the relay before sending the token. See the spec.

### Task 4: Browser sign-in and fetch-based feed

**Files:**
- Create: `lib/relay-session.ts`, `lib/sse-reader.ts`, `components/SignInNotice.tsx`
- Modify:
  - `app/page.tsx`: the seven `fetch('/api/…')` calls become `relayFetch`; the stream effect at the `new EventSource('/api/stream')` line uses `openEventStream`; render `SignInNotice`;
  - `lib/tcp-samples-poll.ts`: the `fetchImpl` default becomes `relayFetch`;
  - `components/FollowStreamView.tsx`: `createFollowStreamSession(relayFetch)`;
  - `components/InstallModal.tsx`: when the sign-in state is `signed-in`, both generated commands send the relay token: `curl -fsSL -H "Authorization: Bearer $(cat ~/.network-monitor/relay-token)" <url> | bash`. In the alias, `\$(cat …)` is escaped so the file is read when the alias runs, not when it is written. Otherwise the commands stay as they are. The session token never appears in a copyable command;
  - `e2e/follow-stream-transport.spec.ts` and `e2e/follow-stream-real.spec.ts`: they watch the feed through CDP `Network.eventSourceMessageReceived`, which a `fetch` reader never fires. Replace that with a `page.addInitScript` that wraps `window.fetch`: for `/api/stream` it `tee()`s the body, appends the decoded text to `window.__streamText`, and returns the other branch. Then count `data:` events from that text. Keep every assertion that Follow Stream content never reaches the feed.
- Test: `lib/__tests__/relay-session.test.ts`, `lib/__tests__/sse-reader.test.ts`, `lib/__tests__/page-sign-in.test.tsx`, `lib/__tests__/install-modal.test.tsx`

**Interfaces:**
- Consumes: `/api/session/exchange` (Task 2).
- Produces:
  - `relay-session.ts`: `STORAGE_KEY = 'network-monitor.relay-session'`; `type SignInState = 'signed-in' | 'signed-out' | 'link-invalid' | 'not-required'`; `completeSignInFromFragment(win?: Window): Promise<SignInState>`; `relayFetch(input: string, init?: RequestInit): Promise<Response>`; `onSignInStateChange(listener: (s: SignInState) => void): () => void`.
    - `completeSignInFromFragment` strips `#auth=…` with `history.replaceState` before any network call. It posts the code, then stores the token on 200; a 401 gives `link-invalid` and a 404 gives `not-required`, since the flag is off.
    - `relayFetch` adds the stored bearer. On a 401 it removes the key only if the key still holds the token that request sent, then emits `signed-out`. That way a late 401 from an old token can't sign out a session another tab just stored.
  - `sse-reader.ts`: `openEventStream(url: string, handlers: { onMessage(data: string): void; onUnauthorized(): void; onFailed(status: number): void }, options?: { fetchImpl?: typeof fetch; reconnectMs?: number }): { close(): void }`. `reconnectMs` defaults to 3000. Parsing follows the HTML SSE rules: `data:` lines are joined with `\n` and dispatched on a blank line; comment lines are ignored; events with an `event:` field other than `message` are ignored (`EventSource.onmessage` ignores them today); 1 MiB is the most held between chunks. It reconnects after a network error or a clean end. On a 401 it calls `onUnauthorized` and stops (Review Focus 1). Any other non-200 response, or a 200 without `text/event-stream`, calls `onFailed(status)` and stops, as `EventSource` does; the page logs it with `console.error`. `close()` aborts and stops reconnecting.
  - `SignInNotice` copy:
    - `signed-out`: "Not signed in. Run `npm run open` on this computer to sign in."
    - `link-invalid`: "This sign-in link has expired or was already used. Run `npm run open` again." (Review Focus 2)

- [ ] **Step 1: Write failing tests:**
  - `sse-reader.test.ts`, with a fake fetch returning `ReadableStream`s:
    - a message split across chunks arrives once;
    - two `data:` lines arrive joined;
    - `event: other` is skipped;
    - after the body ends, a second fetch starts after `reconnectMs` (fake timers);
    - a 401 calls `onUnauthorized` and never refetches;
    - a 403, a 503 and a 200 `text/html` each call `onFailed` once and never refetch;
    - `close()` during a pending reconnect prevents the refetch;
    - a 1 MiB + 1 chunk without a newline drops the buffer and reconnects.
  - `relay-session.test.ts`:
    - the fragment is stripped even when the exchange fails;
    - 200 stores the token;
    - 401 gives `link-invalid`, 404 gives `not-required`;
    - `relayFetch` adds the header and on a 401 clears storage and emits `signed-out`;
    - a 401 for an old token, after storage already holds a new one, leaves the new token in place.
  - `install-modal.test.tsx`: when `signed-in`, both commands contain `Authorization: Bearer $(cat ~/.network-monitor/relay-token)` and no 64-hex value; when `not-required`, they are unchanged.
  - `page-sign-in.test.tsx`: following `page-control-errors.test.tsx`'s harness, a 401 from the stream shows the signed-out copy and opens no second stream.
- [ ] **Step 2: Run** them and expect failures.
- [ ] **Step 3: Implement.** `onMessage` receives exactly what `source.onmessage` received as `event.data`, so the parsing and tick/banner logic in `page.tsx` stays unchanged. KAN-314 detects a reconnect from a new `sinceMs`, so that behaviour carries over.
- [ ] **Step 4: Run** the tests, then the full web check, then `npx playwright test` and `npx playwright test -c playwright.follow-real.config.ts`. Existing e2e runs with the flag off. Apart from the two Follow Stream specs' new way of observing the feed, they must pass unchanged, which proves the `fetch` reader on the default path. Before switching the reader, confirm the rewritten observation also passes against `EventSource`.
- [ ] **Step 5: Run the app** with the `run` skill against a replay agent (`REPLAY_FILE`, `REPLAY_SPEED=realtime`), with `RELAY_CALLER_AUTH=1`:
  - `npm run open` signs in, the feed renders, pause and resume work, and Follow Stream loads;
  - restart the relay and the page shows the sign-in notice once.

  Note the result in the PR.
- [ ] **Step 6: Commit:** `Browser sign-in and fetch-based feed (KAN-105)`.

### Task 5: Caddy proxy secret (ask James before editing `deploy/Caddyfile`)

**Files:**
- Modify: `deploy/Caddyfile` (in the existing `reverse_proxy` block, add `header_up X-Relay-Proxy-Auth {env.RELAY_PROXY_SECRET}` and update the comment), `deploy/setup-ca.sh` (write `RELAY_PROXY_SECRET_FILE` with `openssl rand -hex 32`, 0600 in a 0700 directory, without overwriting an existing one), `deploy/README.md` (launch: `RELAY_PROXY_SECRET="$(cat ~/.network-monitor/relay-proxy-secret)" caddy run --config deploy/Caddyfile &`; rotation), `deploy/test-mtls-rejection.sh`

**Interfaces:**
- Consumes: Task 1's proxy rule.

- [ ] **Step 1: Ask James in chat** to approve the Caddyfile edit, quoting the one added line. Stop until he replies.
- [ ] **Step 2: Extend `test-mtls-rejection.sh`** with checks 4–6, renumbered `n/6`:
  - (4) with the valid client certificate, sending `-H 'X-Relay-Proxy-Auth: forged'` still gives 200 on `/api/stream` with the flag on, which shows Caddy overwrote it;
  - (5) `curl` straight to `127.0.0.1:${RELAY_PORT:-3000}/api/stream -H 'X-Mtls-Verified: true'` gives 401;
  - (6) the same with the relay token as bearer and no forged header gives 200 and `text/event-stream`.

  `/api/stream` never closes, so checks 4 and 6 read only the response headers (`curl -sk -D - -o /dev/null --max-time 3`) and treat exit 28 as success once a status line arrived. Then they check the status and `Content-Type` from the captured headers. The script skips 4–6 with a printed `SKIP: relay not running with RELAY_CALLER_AUTH=1` when `/api/session/exchange` returns 404.
- [ ] **Step 3: Run it** before the Caddyfile change, with Caddy and a flag-on relay up. Check 4 fails, because there is no proxy secret yet.
- [ ] **Step 4: Make the edits.** Confirm that the installed `caddy version` supports `{env.*}` in `header_up`, and that `caddy adapt` shows the header. Confirm the access log doesn't print upstream request headers by grepping the log for the secret after a request.
- [ ] **Step 5: Run** `deploy/test-mtls-rejection.sh`. All six pass. Build `macos-app` with `CODE_SIGNING_ALLOWED=NO` and load the feed through Caddy with the flag on, or record why that couldn't run.
- [ ] **Step 6: Commit:** `Caddy proves itself to the relay with a proxy secret (KAN-105)`.

### Task 7: Agent leaves relay traffic out of live capture (spec D9)

**Files:**
- Modify: `capture-agent/src/follow_config.rs`, `capture-agent/src/main.rs` (the `follow_ports` block near the "Follow Stream is a startup opt-in" comment, and the `exclude_live_control_capture(&parsed, mode == "live", follow_ports)` call)
- Test: `capture-agent/src/follow_config.rs` tests, `capture-agent/src/main.rs` tests, `capture-agent/tests/follow_loopback.rs`

**Interfaces:**
- Produces: `pub fn resolve_excluded_ports(follow_stream: Option<&str>, relay_caller_auth: Option<&str>, relay_port: Option<&str>, front_door_port: Option<&str>) -> Result<Option<FollowPorts>, PortError>`. It returns `Some` when Follow Stream is enabled (`follow_enabled`) or `relay_caller_auth == Some("1")`, and parses the ports exactly as `resolve_follow_ports` does. `main.rs` keeps `follow_ports` (from `resolve_follow_ports`) for the Follow store and its `relay_port`, and passes a new `excluded_ports` to `exclude_live_control_capture`. The startup line becomes `capture-agent: live capture excludes relay port {} and front door port {}`, printed whenever `excluded_ports` is `Some`.

- [ ] **Step 1: Write failing tests.**
  - `follow_config.rs`:
    - `(None, Some("1"), None, None)` gives `Some(DEFAULTS)`;
    - `(None, None, None, None)` and `(None, Some("true"), None, None)` give `None`;
    - `(None, Some("1"), Some("x"), None)` gives the `RELAY_PORT` error.
  - `main.rs`: `with_relay_caller_auth_on_relay_frames_are_excluded`. A port-3000 frame carrying `Authorization: Bearer <64 a's>` is excluded in live mode with the resolved ports, and kept in replay. `with_follow_stream_off_a_loopback_app_on_the_default_relay_port_is_kept` stays as it is.
  - `follow_loopback.rs`: add an `#[ignore]`d `relay_auth_traffic_is_not_recorded`. The agent runs with `RELAY_CALLER_AUTH=1` and no `FOLLOW_STREAM`. The test listens on its own loopback port, given to the agent as `RELAY_PORT`. It starts a capture file, sends an HTTP request carrying a sentinel bearer to that port, and sends the same request to a second, unexcluded port as the positive control. It then stops the file and asserts, using the existing `pcapng::Reader` helpers, that the sentinel appears only on the control port.
- [ ] **Step 2: Run** `(cd capture-agent && cargo test --locked follow_config relay_caller_auth)` and expect failures.
- [ ] **Step 3: Implement** the code with the signature above.
- [ ] **Step 4: Run the Rust checks** from `CLAUDE.md` §4 (`cargo fmt --check`, the fuzz `fmt --check`, `cargo test --locked`, and `clippy` with `-D warnings`). Then run the ignored test for real, as `capture-agent/tests/follow_loopback.rs`'s existing test is run (`CONTRIBUTING.md` "Follow Stream acceptance": on macOS with pcap access, on Linux with `CAP_NET_RAW`). Break it on purpose by passing `follow_ports` instead of `excluded_ports`: the test must fail on the sentinel. Then revert. Record it as skipped in the PR if it can't run.
- [ ] **Step 5: Update docs.** Add to `docs/feature-flags.md`'s `RELAY_CALLER_AUTH` row that the agent reads it too. Add to the `docs/security.md` loopback-exclusion paragraph (the one beginning "Live capture omits TCP traffic between loopback peers…") that the relay and front-door ports are also omitted when `RELAY_CALLER_AUTH=1`.
- [ ] **Step 6: Commit:** `Agent leaves relay traffic out of live capture under RELAY_CALLER_AUTH (KAN-105)`.

### Task 6: Flag-on browser suite, security docs, close-out

**Files:**
- Create: `playwright.relay-auth.config.ts`, modelled on `playwright.follow-real.config.ts`, with `testMatch: 'relay-auth.spec.ts'`. Its env sets `RELAY_CALLER_AUTH: '1'` and a temp 0700-parent `RELAY_TOKEN_FILE`, with `AGENT_TOKEN_FILE` set as in `playwright.config.ts`. Also create `e2e/relay-auth.spec.ts`, and add `relay-auth.spec.ts` to `playwright.config.ts`'s `testIgnore`.
- Modify: `.github/workflows/ci.yml` (run the new config in the e2e job, next to the follow-real one; the agent it starts gets `RELAY_CALLER_AUTH=1` too), `docs/security.md`, `docs/feature-flags.md` (status: shipped, off by default), `CONTRIBUTING.md` (the new e2e command), `.ai/` state files

- [ ] **Step 1: Write `e2e/relay-auth.spec.ts`:**
  - (a) read the token file, `POST /api/session/bootstrap`, `page.goto('/#auth=' + code)`: the fragment is gone, the connection status renders, and a pause control succeeds;
  - (b) reusing that code in a new context shows the link-invalid notice;
  - (c) clearing `localStorage` and reloading shows the signed-out notice;
  - (d) `request.fetch` without credentials returns 401 for each of the nine routes;
  - (e) with `X-Mtls-Verified: true` plus the bearer, it returns 401.
- [ ] **Step 2: Run** `npx playwright test -c playwright.relay-auth.config.ts`. All pass. Disabling the guard on `/api/stream` makes (d) fail; revert that.
- [ ] **Step 3: Update `docs/security.md`:**
  - replace the "relay HTTP routes still have no caller authentication on loopback (JAM-196)" bullet with what `RELAY_CALLER_AUTH=1` does, and say that it doesn't isolate same-UID processes;
  - in the Follow Stream section, replace "Do not enable Follow Stream on a LAN deployment before KAN-105…" with "…without `RELAY_CALLER_AUTH=1`";
  - add the threat model table from the spec.

  Update the Follow Stream row in `docs/feature-flags.md` the same way.
- [ ] **Step 4: Run** the full web check, `node .github/scripts/check-agent-docs-sync.mjs` and the bind check from `CLAUDE.md` §4.
- [ ] **Step 5: Commit:** `Relay caller auth: flag-on e2e suite and security docs (KAN-105)`. After the merge, close out KAN-105 against its acceptance criteria, citing each PR. The legacy id JAM-196 is in the archived Linear project, so nothing else needs closing.
