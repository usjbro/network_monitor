# KAN-447 stage 5 (macOS installer, launchd daemon, sandbox profile) — 2026-12-25

Branch `KAN-447-stage5-plan`, PR #447.

- **Local (macOS 26.6.2, Apple M3):**
  - Rust workspace: 1,598 passed, 0 failed, 1,599 after the final review (Linux reads `VmRSS` without `unsafe`), including `memory` (4 unit tests) and `tests/memory_budget.rs` (over the budget exits 3; the tier budget keeps running).
  - `packaging/macos/tests/render.sh` and `packaging/linux/tests/render.sh` passed. The macOS script checks the plist with `plutil`, the profile, the config, the dry-run order, the refusals, and `ensure_dir` run for real.
  - `tests/installer_config.rs`: 1 passed (both installers).
  - The profile under `sandbox-exec`, run as the operator:
    - `netmon-query` started and served its socket;
    - reads of `~/.zshrc` and of a file outside the root were denied with EPERM;
    - connections to `1.1.1.1:443` and `127.0.0.1:22` were denied;
    - `127.0.0.1:9990` connected.
  - launchd, tested with a throwaway user-domain job: a write-only `StandardErrorPath` fails the job with exit code 78 (`EX_CONFIG`).
- **CI, macos-latest (run 51739491418, the final head, after the final review's fixes):** all 21 checks passed, including the new `watchdog-under-profile` (the real binary under the installed profile, with a 1 MiB budget, exits 3) and `service-survived`, which now checks the same PID from the first probe to the planned stop. Both uninstall checks passed.
- **CI, macos-latest (run 51733629158 on `a5d4349`):** a real sudo install, then `boundary.sh install-and-probe`. All 20 checks passed: `config-symlink-not-followed`, `rerun-converges`, `layout`, `service-is-sandboxed`, `profile-allows-feed-token`, `no-control-token`, `no-home`, `no-tls-key`, `no-outside-root`, `no-network`, `no-loopback-other-port`, `no-read-by-permissions` ×2, `no-capture-device`, `feed-control-line-closes`, `service-holds-feed`, `relay-uid-answered`, `wrong-uid-refused` and `service-survived`. `uninstall-and-check` passed `nothing-left` and `operator-files-kept`.
- **CI, ubuntu-latest (same run):** Linux's 15 probes and both uninstall checks passed on the shared `probes.py` and `common.sh`. The Rust job failed only at Clippy, on lints Rust 1.101.0 added to existing code (`reassembly.rs`, `measurement/stats.rs`; main fails the same way). That is fixed separately in PR #448.
- **Negative run (run 51725950084, installer replaced by `/usr/bin/true`):** every macOS probe failed, as required.
- **James's acceptance on his Mac (2026-12-31, macOS 26.6.2, Apple M3, MacBook Air), `packaging/macos/ACCEPTANCE.md`:**
  - Steps 1–3 (uninstall, dry run, install): the install ended with `installed.`; every folder's owner and mode matched.
  - Step 4 (boundary probes): all 21 passed, with `boundary: ok`. The sandbox enforced every denial on this Mac.
  - Step 6 (`uninstall-and-check`): `nothing-left` and `operator-files-kept` passed.
  - Step 5 (tier targets), first runs: **failed under load.** Home passed: p95 143 ms (target < 500 ms), peak RSS 23 MiB (≤ 256 MiB), database 285 MiB. Office and datacenter each failed the same way: one `series top 10, 72 h, 1 h` query hit the 5 s query deadline. The office tier failed again on a rerun. The stage 3 commit (`5538da8`), run the same day on the same Mac, failed the same way, so this isn't a stage 5 change. The query code, the test and the lock file are unchanged since stage 3, which passed here on 2026-12-23. At the time, Spotlight (`mdworker`) and `suggestd` were busy, with a load average of 3.5–5.7 and 26 days of uptime; that cause isn't proven. A rerun 8 minutes after a restart failed the same way (office and datacenter; home p95 134 ms), with a 5-minute load average of 19.7 from post-boot indexing.
  - Step 5 rerun on an idle Mac (same day, 7 h uptime, load average about 2, 70% memory free): **all three tiers pass** (`3 passed`, 142.9 s).
    - home: p95 109 ms (target < 500 ms), peak RSS 23 MiB (≤ 256 MiB), database 285 MiB, built in 14.4 s.
    - office: p95 536 ms (target < 1,000 ms), peak RSS 26 MiB (≤ 512 MiB), database 978 MiB, built in 46.8 s.
    - datacenter: p95 890 ms (target < 2,000 ms), peak RSS 26 MiB (≤ 1,024 MiB), database 1,461 MiB, built in 59.8 s.
    - The slowest query in each tier was a `series top 10, 72 h, 1 h` or a `top 100, 72 h`: 94 and 109 ms (home), 446 and 537 ms (office), 1,487 and 890 ms (datacenter). The datacenter series query took about 3x its time in Linux CI the same day (469 ms, run 52986332045). It still finished under the 2 s per-statement limit, but with less margin than in CI.
    - Conclusion: the code meets the targets on this Mac. The earlier failures came while the machine was heavily loaded, and this run doesn't prove that load caused them.
- **Not run:** shellcheck (not installed).

# KAN-447 stage 4 (Linux installer and account boundary) — 2026-12-24

Branch `KAN-447-stage4-plan`, PR #446.

- **Local (macOS 26.6.2, Apple M3):**
  - `packaging/linux/tests/render.sh` passed. It checks the unit, the config, the dry-run actions and their order, and its refusals: bad arguments, root as operator, a missing user, a missing binary, `/` as root, an unsafe root, and an unsafe missing ancestor.
  - `tests/installer_config.rs`: 1 passed (every tier, with and without a cap, through `Config::load`).
- **CI, ubuntu-latest (run 51520326777 on `d1b8dcd`, the final head; first passed on run 51517025224):** a real sudo install, then `boundary.sh install-and-probe`. All 15 checks passed: `config-symlink-not-followed`, `rerun-converges`, `layout`, `no-control-token`, `no-home`, `no-tls-key`, `no-read-by-permissions` ×2, `no-capture-device`, `feed-control-line-closes`, `service-holds-feed`, `relay-uid-answered`, `wrong-uid-refused`. `uninstall-and-check` passed `nothing-left` and `operator-files-kept`. Every other job was green.
- **Negative run (run 51512470625 on `ef26ede`, installer replaced by `/bin/true`):** every probe failed, as required.
- **Not run:** shellcheck (not installed).
- **Intermittent, not caused by this branch:**
  - `office_tier_meets_its_targets` measured p95 1009 ms on one CI run (target < 1000 ms), then 995 ms and 780 ms on reruns of the same code.
  - main's run on `f377ce6` failed `live_loopback` `authentication_rejects_without_feed_or_control_side_effects` (the 17th pending connection wasn't closed within 2 s); it passed on this branch.

# KAN-448 feed handshake (the agent proves the feed token first) — 2026-12-23

Branch `KAN-448-feed-handshake`, macOS 26.6.2 (Apple M3), local:

- **Agent, `tests/control_auth.rs`:** 37 passed. This includes 7 new handshake tests:
  - a fixed HMAC vector, computed independently in Python;
  - the agent proves first, then accepts a right client proof;
  - a fresh agent nonce on every challenge;
  - a wrong proof, or its own proof reflected back, is refused;
  - the feed token is refused as a plain `authenticate` line;
  - `feed_hello` is refused without a feed credential, or with a bad nonce;
  - a client that never proves is dropped after 5 s.

  Two stage 1 tests now expect the feed token to be refused as a plain line.
- **Agent, real binary (`tests/feed_replay.rs`):** 6 passed, now through the handshake, plus a new plain-line refusal test.
- **`netmon-query`:** 146 passed. In `tests/feed.rs`:
  - the fake agent now runs the real handshake and fails the test if the token ever crosses;
  - new tests: the same fixed vector; an agent that can't prove the token gets no proof and no token; a malformed challenge is refused;
  - acceptance test `an_impostor_on_the_agent_port_feeds_nothing_and_is_reported`: nothing reaches the ingest, and the one report is "agent did not prove the feed token".
- **Mutation checks:**
  - the client skipping the agent-proof check fails exactly the 2 impostor tests;
  - the agent accepting any proof fails `a_wrong_client_proof_is_refused`.
- **Real agent with `netmon-query`'s client:** `query_ingest_replay -- --ignored`, 3 passed.
- **Whole workspace:** `cargo test --locked --workspace --no-fail-fast`, 1,590 passed, 0 failed, 28 ignored. fmt (with fuzz) and clippy `-D warnings` pass.
- **Flake fixed, test only:** `binary_query` could connect between the socket file appearing at `bind()` and `listen()`. It was seen once, then passed 8 of 8 runs; `ask` now retries a refused connect for up to 2 s.
- **Not changed or run:** web tests (no TypeScript changed), Playwright, fuzz.
- **`/code-review` fixes:**
  - one deadline now covers the agent's whole feed handshake, so a pending slot is held at most 5 s, as for a control handshake (`one_deadline_covers_the_whole_feed_handshake`);
  - the client reads handshake lines with a 256-byte cap (`an_oversized_challenge_is_refused_at_256_bytes`).
  - After the fixes: workspace 1,592 passed, 0 failed; `query_ingest_replay -- --ignored` 3 passed; clippy and fmt clean. `/security-review` found nothing.

---

# KAN-447 query service part 1, stage 3 (serving queries) — 2026-12-23

Branch `KAN-447-stage3`, macOS 26.6.2 (Apple M3), local:

- New `netmon-query` tests:
  - request decoding 5, over a 103-case fixture shared with the relay;
  - coverage 12;
  - execution 19 (18 integration, 1 unit);
  - socket server 17;
  - binary 3: serves with `relayUid`, no socket without it, unavailable on a newer schema;
  - tier targets 3: ignored, so CI runs them in their own release step.
- New web tests:
  - `query-validate.test.ts` 85, the same fixture's query cases plus 2 more;
  - `query-route.test.ts` 13.
- New fuzz targets `query_request` and `query_feed_event`: 20 s each locally, about 860,000 and 900,000 runs, no crash.
- Rust: `cargo test --locked --workspace` 1,576 passed, 0 failed, 28 ignored, before the PR review fixes. After them, `--no-fail-fast`: 1,558 passed, 21 failed. All 21 are real-agent replay tests in `capture-agent/tests` (feed, Follow Stream, I/O series, TCP samples) that need port 9990, which a separately started agent was holding (KAN-448). None of them changed in this PR, and CI runs them. Every `netmon-query` suite passes. `cargo fmt --all --check` (and fuzz) and `cargo clippy --workspace --all-targets --locked -- -D warnings`: pass.
- Tier targets on 72 h of synthetic history (release):

  | Tier | p95 | Target | Peak RSS | Target | Database |
  |---|---|---|---|---|---|
  | Home | 108 ms | < 500 ms | 26 MiB | ≤ 256 MiB | 285 MiB |
  | Office | 532 ms | < 1,000 ms | 23 MiB | ≤ 512 MiB | 978 MiB |
  | Datacenter | 544 ms | < 2,000 ms | 26 MiB | ≤ 1,024 MiB | 1.4 GiB |

  The mix per tier was 50 queries: 10 each of series top 10 over 72 h, series by key over 24 h, top 100 over 72 h, findings over 72 h and coverage over 72 h. The slowest single query was `top 100` at 551 ms (datacenter).
- Web: `vitest run` 3,128 passed, 5 failed: the known macOS `follow-replay-audit` failures, in a file not touched here. `tsc --noEmit` and `npm run lint`: pass.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. Nothing new listens on TCP; the socket is a 0660 Unix socket. Playwright: default suite 11 passed, 1 skipped; `playwright.relay-auth.config.ts` 5 passed.

---

# KAN-447 query service part 1, stage 2 (query process and summary ingest) — 2026-12-23

Branch `KAN-447-stage2`, macOS 26.6.2 (Apple M3), local:

- New crate `capture-agent/query-service` (`netmon-query`), in a Cargo workspace with the agent. Its tests: config and root 9, wire 5, feed client 12, tick assembly 12, store 8, minute aggregation 20, ingest, prune and binary 14. Agent-side: `tests/query_contract.rs` 2 (every feed type the agent encodes parses into the query types), `tests/query_ingest_replay.rs` 3 (ignored; CI runs them in their own step).
- Rust: `cargo test --locked --workspace` 1,520 passed, 0 failed, 25 ignored. `cargo fmt --all --check` (and fuzz), `cargo clippy --workspace --all-targets --locked -- -D warnings`: pass. `query_ingest_replay -- --ignored`: 3 passed.
- Largest feed line from the real agent (limit 4 MiB, stop if within 2×): home, 1,000 hosts: 56,619 bytes; office, 20,000 hosts, `ROLLUP_TOP_N=1000`: 287,876; datacenter, 60,000 hosts, `ROLLUP_TOP_N=1000`: 289,867. All `conversation_rollup`.
- Minute write (synthetic, 60 ticks a minute; debug build): top 200: 1–2 ms, 84 KB a minute (5 MB/h, 344 MiB at 72 h); top 1,000: 4–9 ms, 338 KB a minute (20 MB/h, 1.4 GiB at 72 h). Under 1 s and under the 2 GiB cap.
- Home load end to end (release agent replaying 1,000 hosts in real time, top 200, plus the release `netmon-query`, 10 minutes): RSS 5.7 MB at 1 min, 6.6 at 2, 7.4 at 5, 9.3 at 10 (stage 3/4 target 256 MiB). summaries.db after a checkpoint 3.2 MB for 10 minutes (about 1,000 rollup rows per kind per minute, since the top 200 change from tick to tick): about 19 MB/h, 1.3 GiB at 72 h. WAL reached 5.3 MB before its automatic checkpoint. No gaps recorded. The script was a scratch file, not committed.
- Web: `vitest run` 3,029 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. `cargo audit`: not run (not installed on this machine). No Follow Stream change.

---

# KAN-447 query service part 1, stage 1 (read-only feed credential) — 2026-12-23

Branch `KAN-447-query-service`, macOS 26.6.2 (Apple M3), local:

- New Rust tests: feed credential policy 10 (`tests/control_auth.rs`), auth roles, feed ack and feed slot 7 (same file), allowlist and fixed finding summaries 9 (`src/feed.rs`), `serve_feed` 9 (`src/feed_connection.rs`), real-binary feed 5 (`tests/feed_replay.rs`). New web test: the feed ack isn't a relay ack (`agent-auth.test.ts`).
- Rust: `cargo test --locked` 1,432 passed, 0 failed. `cargo fmt --check` (agent and fuzz), `cargo clippy --all-targets --locked -- -D warnings`: pass.
- Web: `vitest run` 3,029 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- Agent CPU with and without a feed client (spec: within 5%): release build, a 200,000-packet classic pcap replayed in real time (10,000 packets/s for 20 s, 750 remote hosts), the agent run 25 s with one control client, then with a control client and a feed client, each reading everything; user+sys CPU of the agent process (`getrusage` of the child), 3 runs each. Control only 0.519 / 0.513 / 0.525 s; with feed 0.521 / 0.504 / 0.528 s. Best of 3: 0.513 s and 0.504 s, ratio 0.98 (within noise; under 1.05). The script was a scratch file, not committed.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. No Follow Stream change.

---

# KAN-422 client data layer, stage 6 (Controls and finish) — 2026-12-23

Branch `KAN-422-stage6-controls`, macOS, local:

- New tests: `useControl` 7 (with `sendIoSeries`, moved), `parseCommand` 6, page hooks 4 (display filter, `clearLiveBuffers`, `packets` retained by `usePacketNav`, stale timer), `useCommands` 7, TabBar/AppHeader/EnrichmentDisclosure 3. The 18 page test files unchanged. `app/page.tsx` 212 lines (from about 1,300 before stage 1).
- Web: `vitest run` 3,028 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- Final memory measurement (`datalayer-memory.test.ts`, same shape as stage 1: 1,000,000 events, 20 subscribers, packet and decrypted buffers at the 10,000 ceiling): heapUsed after gc 58.5 MB at 100,000 events, 51.7 MB after 1,000,000; every buffer at or under its cap; 5 MB limit; about 27 s. The tabs read the same `DataLayer` and keep no copies of slice data, so the layer is what holds memory.
- Playwright, production builds (`E2E_PRODUCTION=1`): default 12 passed (IO graph key update median 2.7 ms, live ingest+compute 2.0 ms; TCP graphs 2.9 ms); relay-auth 5 passed; dashboards 5 passed.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. `lib/` imports no component. No Rust or Follow Stream change.

---

# KAN-422 client data layer, stage 5 (Overview group) — 2026-12-23

Branch `KAN-422-stage5-overview`, macOS, local:

- New tests: DashboardTab 2, LayerTab 1, IoTab 2, FindingsTab 1, StatusBanners 4. Existing page, dashboard, layer-detail, IO graph and findings tests unchanged. `app/page.tsx` 703 lines.
- Web: `vitest run` 3,002 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). The 18 page test files: 261 passed. `tsc --noEmit`, `npm run lint`: pass.
- Playwright, production builds (`E2E_PRODUCTION=1`): default 12 passed (IO graph key update median 3.4 ms, live ingest+compute 2.1 ms; TCP graphs 2.5 ms); relay-auth 5 passed; dashboards 5 passed.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. `lib/` imports no component. No Rust or Follow Stream change.

---

# KAN-422 client data layer, stage 4 (Rollups group) — 2026-12-23

Branch `KAN-422-stage4-rollups`, macOS, local:

- New tests: HostsTab 3, TopologyTab 3. Existing page, endpoints, protocol-matrix and service-time tests unchanged. `app/page.tsx` 901 lines.
- Web: `vitest run` 2,992 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- Playwright, production builds (`E2E_PRODUCTION=1`): default 12 passed (IO graph key update median 3.2 ms; TCP graphs 2.7 ms); relay-auth 5 passed; dashboards 4 passed, 1 failed on the first run ("create, arrange by keyboard alone, save, reload": the new tab wasn't selected within 5 s), then 5 passed on three reruns. No dashboards code is changed on this branch.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. `lib/` imports no component. No Rust or Follow Stream change.

---

# KAN-422 client data layer, stage 3 (Packets group) — 2026-12-22

Branch `KAN-422-stage3-packets`, macOS, local:

- New tests: `timed` 2, `usePacketNav` 7, PacketsTab 3. Existing page and packet-stream tests unchanged. `app/page.tsx` 948 lines.
- Web: `vitest run` 2,986 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- Playwright, production builds (`E2E_PRODUCTION=1`): default 12 passed (IO graph key update median 2.8 ms, live ingest+compute 1.9 ms; TCP graphs 2.9 ms); `playwright.relay-auth.config.ts` 5 passed; `playwright.dashboards.config.ts` 5 passed.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. `grep -rn "@/components" lib/datalayer`: nothing. No Rust or Follow Stream change.

---

# KAN-422 client data layer, stage 2 (Connections group) — 2026-12-22

Branch `KAN-422-stage2-connections`, macOS, local:

- New tests: enrichment controller 7, traceroute controller 3, TCP graph and Follow Stream hooks 4, ConnectionsTab 3, control error 1. Existing page, connections-view, flow-ladder and follow-stream tests unchanged.
- Web: `vitest run` 2,974 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched), including the stage 1 memory test. `tsc --noEmit`, `npm run lint`: pass.
- Playwright, production builds (`E2E_PRODUCTION=1`): default 12 passed, `playwright.relay-auth.config.ts` 5 passed, `playwright.dashboards.config.ts` 5 passed.
- Follow Stream acceptance (`CONTRIBUTING.md`): `npm run build` ok; `test_follow_stream_live.py` 6 passed; `cargo test --test follow_replay` 4 passed; `follow_loopback` builds; `playwright.follow-real.config.ts` 18 passed. Live recapture (`run-follow-stream-live.py` with `setcap`) not run: it needs Linux capture capabilities.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. No Rust change.

---

# KAN-422 client data layer, stage 1 (core and feed) — 2026-12-22

Branch `KAN-422-dashboard-data-layer`, macOS, local:

- New tests: data layer store 7, hooks 2, historical 3, feed 13, provider 1, memory 1; one new page case (`buffer packets 50000` clamps to 10,000 and says so). Every existing page test passes with no change to what it asserts.
- Memory (`datalayer-memory.test.ts`, 1,000,000 events, 20 subscribers, packet and decrypted buffers at the 10,000 ceiling, a complete tick of 200 connections and both rollups every 1,000 events): heapUsed after gc 66.1 MB at 100,000 events, 66.1–66.4 MB at every later 100,000-event checkpoint, 58.1 MB at the end; every buffer at or under its cap. The 5 MB limit fails with a leak of one small number per event injected into the feed (9.8 MB growth). Runs in about 27 s locally (each packet copies the 10,000-entry buffer).
- Web: `vitest run` 2,956 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- Playwright, production builds (`E2E_PRODUCTION=1`): default 12 passed (IO graph key update median 3.2 ms, TCP graphs 2.8 ms, both within a frame); `playwright.relay-auth.config.ts` 5 passed; `playwright.dashboards.config.ts` 5 passed.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. No Rust change.
- Fresh whole-branch review (Opus): 0 Critical; 2 Important fixed test-first (eviction would have reset settings and state such as buffer limits and capture config; the memory test ran at the default buffers with a 20 MB margin); 4 Minor deferred.

---

# KAN-331 dashboard layout engine — 2026-12-22

Branch `KAN-331-dashboard-layout-engine`, macOS, local:

- Web: `vitest run` 2,927 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- Playwright, production builds (`E2E_PRODUCTION=1`): default suite 12 passed (includes the new flag-off 404 check); `playwright.relay-auth.config.ts` 5 passed; new `playwright.dashboards.config.ts` 5 passed (keyboard-only create/arrange/save/reload, leave prompt, narrow viewport, keyboard swap of stacked gadgets keeping focus, one Back after Save; no CSP violations).
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. No Rust change.
- Fresh whole-branch review (Opus): 0 Critical; 4 Important fixed test-first (keyboard couldn't swap stacked gadgets; a dead history entry after each save; Alt+Up/Down could carry a gadget onto a hidden tab; Tab order wasn't reading order), plus a Minor re-graded to Important and fixed (Escape after Save restored the pre-save layout); 8 Minor deferred.
- `/security-review`: no findings. `/code-review` (medium): 3 Important, all fixed test-first (a v1 file with an unplaced or repeated gadget would fail the upgrade; Escape restored the whole dashboard, dropping other edits; the guard's own step back could prompt after a new edit).

---

# KAN-418 dashboard configuration model — 2026-12-21

Branch `KAN-418-dashboard-config-model`, macOS, local:

- New tests: schema 11, migrations 9, store 17, routes 13 (plus the repo-wide unauthenticated-caller coverage, which now walks the two new routes), draft 7, hook 9.
- Web: `npx vitest run` 2,843 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched), after the review fixes. `tsc --noEmit`, `npm run lint`: pass (main checkout's `node_modules`).
- Playwright: default suite 10 passed, 1 skipped; `playwright.relay-auth.config.ts` 5 passed (required: new API routes).
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing. No Rust change.
- Fresh whole-branch review (Opus): 0 Critical, 2 Important fixed test-first (edits made while a Save was in flight were dropped; one unreadable file made the whole list 503 instead of reporting it corrupt); 11 Minor deferred to a follow-up issue.
- `/security-review`: no findings (the 503 body's absolute path noted, in KAN-446). `/code-review medium 432`: 4 Important fixed test-first (edit-then-save sent the old draft; the migration backup was not written atomically; Save threw on a network error; a Discard during a Save left a stale dirty draft); 2 nits left (a same-user lstat/readFile race; the 503 path, KAN-446).

---

# KAN-215 provenance phase 4 — 2026-12-21

Branch `KAN-215-provenance-phase4`, macOS, local:
- Rust: `cargo fmt --check` (agent and fuzz), `cargo test --locked` (lib 1,168 passed, 2 ignored; every binary passes), `cargo clippy --all-targets --locked -- -D warnings`: pass. Existing `scan-wire` and `security-wire` fixtures unchanged and passing (flag off is byte-identical).
- Store tests: with the flag on, scan and findings store lines carry no `fieldProvenance`; a stored line holding a map is read without it.
- Web: `npx vitest run` 2,776 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass (run from the main checkout's `node_modules`, which the worktree lacks).
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing.
- Fresh whole-branch review (Opus): 0 Critical, 1 Important (a security finding's `summary` labelled `calculated` from `code`, but it is the detector's own text) fixed test-first; 4 Minor deferred. After the fix: `cargo test --locked` lib 1,168 passed, clippy clean.
- `/security-review`: no findings. `/code-review medium 430`: 1 Important (a `get_scan_job` detail reply can exceed the relay's 16 MiB line cap; flag-independent, unreachable until KAN-406), deferred to KAN-406. Codex: no major issues on `13b91cb`. PR #430 CI 10/10; main CI green on `c83c7e5`. Not run: Playwright (no UI change), `deploy/test-mtls-rejection.sh` (no deploy change).

---

# KAN-215 provenance phase 3 — 2026-12-21

Branch `KAN-215-provenance-phase3`, macOS, local, after the review fix:
- Rust: `cargo fmt --check` (agent and fuzz), `cargo test --locked` (lib 1,148 passed, 2 ignored; every binary passes), `cargo clippy --all-targets --locked -- -D warnings`: pass. Existing wire fixtures unchanged; flag-off output equals each new fixture with its maps stripped.
- Web: `npx vitest run` 2,762 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `npx tsc --noEmit`, `npm run lint`: pass.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing.
- Fuzz: only the `display_filter` target was checked (it builds `Field`); the `follow_store` target fails `cargo check` on a missing `audit()` (needs the fuzzing cfg), untouched by this branch.
- Fresh whole-branch review (Opus): 0 Critical, 1 Important (`ifDropped` labelled `observed`/`os` where libpcap never reports it, i.e. everywhere but Linux) fixed test-first; 4 Minor deferred.
- After the PR opened: `/security-review` no findings; `/code-review` 1 Important (`unanswered-request` timestamp clock) fixed test-first in 19e2b6c; Codex clean; SonarCloud duplication fixed in 10d0b1c. Not run: Playwright (no UI change), `deploy/test-mtls-rejection.sh` (no deploy change).

**Packet cost with `PROVENANCE=1`** (spec "Costs"; for James before merge). `cargo test --locked packet_provenance_size_report -- --ignored --nocapture` builds each packet with the real field builders (`build_packet_fields`, `transaction_fields`) and encodes it with the flag off and on:

| packet | fields | off (bytes) | on (bytes) | on/off |
|---|---|---|---|---|
| TCP SYN | 21 | 3,025 | 4,967 | 1.64 |
| DNS response, 16 answers | 103 | 14,483 | 22,602 | 1.56 |
| HTTP response | 28 | 4,147 | 6,870 | 1.66 |
| TLS ClientHello | 24 | 3,619 | 5,819 | 1.61 |

- Labels add 56–66% to a packet line. None doubles.
- Worst case, every packet the largest (a 16-answer DNS response) at the limiter's 100 a second: 2,260 KB/s with the flag on, 1,448 KB/s off. A full 1,024-event stream queue of them: about 22 MiB on, 14 MiB off. A typical mix is a third of that or less.
- Each line is far under the relay's 16 MiB line limit. No cap changed.

---

# KAN-215 provenance phase 2 — 2026-12-20

Branch `KAN-215-provenance-phase2`, macOS, local, at cecefdb:
- Rust: `cargo fmt --check` (agent and fuzz), `cargo test --locked` (lib 1,134 passed; every binary passes), `cargo clippy --all-targets --locked -- -D warnings`: pass. Existing wire fixtures unchanged; flag-off output equals each new fixture with its maps stripped.
- Size bounds with the flag on: worst-case `io_buckets` line within 64 KiB (mutation-checked: without the map overhead in the estimate a line reaches 86,177 bytes and the test fails); maximal `tcp_samples` reply within 256 KiB with `type`/`requestId` first.
- Web: `npx vitest run` 2,744 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `npx tsc --noEmit`, `npm run lint`: pass.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing.
- A mid-run Rust pass failed 3 `follow_replay` tests while an outside `capture-agent` (James's, from a VS Code terminal) held 127.0.0.1:9990; the later runs passed.
- Fresh whole-branch review (Opus): 0 Critical, 1 Important (`io_buckets` `capture_drops` only on a batch's first line) fixed test-first in cecefdb; 5 Minor deferred.
- Not run: `/security-review`, `/code-review`, Playwright (no UI change), `deploy/test-mtls-rejection.sh` (no deploy change).

---

# KAN-215 provenance phase 1 — 2026-12-17

Branch `KAN-215-provenance`, macOS, local. Full CLAUDE.md §4 from a clean tree at 6ebf831, then the review-fix commit 5f3f89e:
- Rust: `cargo fmt --check` (agent and fuzz), `cargo test --locked --no-fail-fast` (1,342 passed, 23 binaries), `cargo clippy --all-targets --locked -- -D warnings`: pass. Existing wire fixtures unchanged; flag-off output byte-identical (tested per event family).
- Web: `npx vitest run` 2,723 passed after the /code-review fixes, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit`, `npm run lint`: pass.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing.
- An early full Rust run failed 3 `follow_replay` tests because an outside release `capture-agent` (not this session's) held 127.0.0.1:9990; after it stopped, the rerun passed.
- Fresh whole-branch review (Opus): 1 Critical (failed GeoIP lookup unlabelled) and 1 Important (enrichment never used `lookup_failed`), both fixed test-first in 5f3f89e; 7 Minor deferred. `/security-review`: no findings. `/code-review` (medium): 6 Important; 4 fixed test-first (registrant source/time, registrant lookup_failed only for a real failure, unknown reasons kept-entry, Hosts rollup reads the map), 2 ruled phase 2 (browser state doesn't keep the event-level maps; no UI reads them in phase 1).
- Not run: Playwright (no UI change), `deploy/test-mtls-rejection.sh` (no deploy change).

---

# KAN-210 unified data model — 2026-12-17

Branch `KAN-210-data-model` at f011389, macOS, local:
- Rust: `cargo fmt --check` (agent and fuzz), `cargo test --locked` (1,329 passed across all targets), `cargo clippy --all-targets --locked -- -D warnings`: pass. No existing wire fixture changed.
- Web: `npx vitest run` 2,676 passed, 5 failed (the known macOS `follow-replay-audit` failures; file untouched). `tsc --noEmit` and `npm run lint`: pass.
- `check-agent-docs-sync.mjs`, `check-catalog.mjs`: pass. Manual bind grep: prints nothing.
- Fresh whole-branch review (Opus): 0 Critical, 0 Important, 4 Minor deferred. Its Rust-vs-TypeScript differential test of `canonicalIp`/`canonicalMac` over 450,103 inputs had 0 mismatches.
- Not run: Playwright (no UI, route or relay change), `deploy/test-mtls-rejection.sh` (no deploy change).

---

# PR #363 current-main reconciliation — 2026-11-30

Merged origin/main c6e799a (PR #362, enrichment test teardown) into the existing Follow Stream branch. The only conflicts were CURRENT_TASK, HANDOFF and TEST_STATUS; both branches' added records and the identical historical tails were preserved. Imported source/test files exactly match main; Follow Stream source remains byte-identical to bd1d6d4. Validation: 120 enrichment tests, TypeScript, Standing Rules sync and diff checks passed.

At bd1d6d4, remote Rust/Web/fuzz/CodeQL/Snyk passed; Codex code review had no findings. E2E failed at the Linux nondefault-port live step: no capture_config event before timeout, before positive-control payload checks. Capture config is queued to the capture thread, which processes it between blocking pcap reads. Linux libpcap can keep polling for packets despite its buffer timeout; quiet filtered capture is the leading hypothesis, not a reproduced root cause. The fixture discards agent stderr and does not identify which filter wait failed. No failure was suppressed and Linux acceptance remains out of scope locally.

Sonar reported B security rating on new code (requires A). The requested web link could not be read and installed sonar CLI reports Not authenticated. The sonar-list-issues skill requires integration setup consent before alternatives; that question is pending. No specific Sonar issue or fix is claimed yet.

---

# KAN-110 loopback and replay-expiry fixes — 2026-11-30

James explicitly requested fixing the split loopback conversation and choosing a reasonable wall-time replay-EOF expiry. Implemented in the existing isolated follow-stream-current checkout; no commit, push, publication, merge or Slack mutation. This supersedes the earlier unresolved split-flow and indefinite replay-EOF retention entries below.

Both-local endpoints now use stable (IP string, port) ordering in FlowTable::key_for, producing one conversation with opposite directions. SYN evidence still determines client/server roles. Canonical local/remote and TX/RX are endpoint orientation for this case, not client identity. One-local and third-party behavior is preserved.

FollowStore has a fixed five-minute monotonic deadline from replay EOF or read failure. Repeated reads do not extend it. Emitter cleanup zeroizes entries on the next tick (normally within one second); content requests check expiry under the store lock before encoding. Capture-time ordering/gap timers and flow metadata are unchanged. Scheduler delays/host suspension can delay physical cleanup; already encoded masked replies, fetched browser copies and downloads are outside this store deadline. No memory locking or V8 zeroization claim.

Verified: the original loopback-key split and no-op expiry regression failed before fixes; 825 library tests passed. Full Rust suite passed outside the sandbox: 1,004 passed, 20 ignored; the subsequently added frozen-clock emitter regression also passed separately. All-target Clippy with warnings denied, release build, six Python runner tests, Standing Rules sync and diff whitespace checks passed. Actual macOS live production-relay checks passed at 3126 and 3000: exact IPv4/IPv6 request and response bytes in the same page, both before and after interface reset, plus existing masking/mismatch/recapture assertions. Independent scoped code/security review and final fixture/doc recheck found no actionable findings. No browser UI rerun after these source fixes; prior walkthrough is historical, while these live checks assert the actual agent/HTTP content paths. Linux remains explicitly out of scope.

Failed attempts retained: initial full Rust run inside the sandbox could not complete real-agent replay fixtures; unsandboxed rerun passed. Initial strengthened live fixture waited for a complete unterminated response body while keeping the socket open, and timed out; closing the completed fixture exchange flushed the held tail and both final port runs passed. No production behavior was weakened to satisfy that test.

Evidence: .superpowers/sdd/follow-stream-tasks4-7/mac-fixes-2026-11-30/. Design: docs/superpowers/specs/2026-11-29-follow-stream-local-flow-and-expiry-design.md. No test-owned listeners remained on ports 9990, 3126 or 3000 after cleanup. Earlier full web/browser results remain historical; web sources were not changed by these two fixes.

---

# KAN-110 operator walkthrough — 2026-11-29

James completed startup prerequisites and then authorized Codex to run the remaining walkthrough. Used the restored checkout's release agent on lo0, production Next on 127.0.0.1:3100 and synthetic Python fixture on 127.0.0.1:8088. Chrome native accessibility/UI was used; the browser connector was unavailable. No production code changed.

Observed: disabled panel says `not enabled`, Save and Load more disabled. Restarted the identified walkthrough agent with FOLLOW_STREAM=1, CAPTURE_INTERFACE=lo0 and RELAY_PORT=3100. Request Text shows GET /enabled and same-length stars in place of the synthetic Authorization value. Hex shows stored offsets and 2a masked bytes. Save presents the partial/gap warning and downloads stream-1.bin. The actual /Users/jamesbrown/Downloads/stream-1.bin is 171 bytes, starts with GET /enabled HTTP/1.1, contains the 30-star Authorization mask, and does not contain synthetic-follow-secret. Selection of another socket clears the Follow panel. The response-side /second entry displays literal <b> tags and a visible \u{001b} escape; Load more preserves one response without duplication. No mixed /enabled content was observed in the /second response.

Important limitation found: this live loopback fixture produces separate request and response FlowTable entries, each with the other direction still `classifying…`. Thus a single Follow panel does not show the full bidirectional local conversation. Source explanation: unchanged capture-agent/src/flow.rs key_for chooses src as local whenever src is local, even when dst is local too; reversing a loopback packet reverses the key. This is a verified existing source behavior with newly observed Follow impact, not an accepted limitation or full bidirectional walkthrough pass. Scope/design decision needed before altering shared flow identity.

Separate pre-existing UI issue: Connections search placeholder advertises port matching, but its predicate checks protocol/process/address/hostname only. Searching 8088 hid fixture rows; direct row selection worked. No fix made.

The remaining walkthrough steps have been exercised with these findings, not marked all passed. Replay-EOF retention still requires James's explicit acceptance. Linux remains out of scope per James. Review of the two earlier local fixture corrections remains pending. No commit, push, publication or Slack mutation.

---

# KAN-110 acceptance scope decision — 2026-11-28

James explicitly removed Linux testing from scope because a Linux environment cannot be created. Linux-only exact-fragment injection is untested and out of scope, not an acceptance blocker or a passed check. The completed macOS live results remain valid within their recorded coverage.

Remaining in-scope items: explicit replay-EOF retention acceptance, the complete operator walkthrough, and review of the local fixture corrections. This scope decision does not accept replay-EOF retention or authorize publication. Historical entries below retain the earlier scope for provenance and are superseded by this decision.

---

# KAN-110 macOS continuation — 2026-11-28

Restored archive SHA-256 `d9d0fdb1114800cb6cfdf74e373aa029b367e793510fdfffbe70d7ed82849085` into the isolated checkout `/Users/jamesbrown/Documents/GitHub/network_monitor/.worktrees/follow-stream-current`, branch `KAN-110-follow-stream-current`, base `2c119404f9c5e40e1b62a71be0b4eaa63fbb2a6f`. Verified all 539 payload hashes and original 60-path unstaged/untracked status before continuation. Main checkout untouched. No commit, push, publication or Slack mutation.

Local fixture corrections: Python artifact-selection assertion now compares the canonical path (`/var` resolves to `/private/var` on macOS). The live positive controls now observe a handshake and space handshake/payload and successive controls by 25 ms to respect the existing 10 ms packet-event sampling interval. Payload, store, masking, exclusion and recording assertions remain intact; no production code changed. Initial live failure observed only a zero-payload IPv4 handshake event; intermediate diagnostics confirmed IPv4 payload passed but the immediate IPv6 handshake was sampled out. Diagnostic failure logs retained.

Fresh results: locked scripts-disabled npm install; production build; TypeScript; lint; 106 focused web tests; six Python runner tests; five Rust rate-limit-filtered tests; final all-target warnings-denied Clippy; diff whitespace and Standing Rules checks passed. Full web/Rust suites and browser replay were not rerun locally; earlier cloud results remain historical.

Live runner passed on both 3126 and 3000 outside the sandbox using existing access_bpf permissions (no permission or service configuration changes). Actual IPv4/IPv6 positive controls, masked HTTP content, relay-port mismatch rejection, retained-stream/raw-recording exclusion and interface-switch/reset windows passed. Default-port output records two full IPv4/IPv6 windows, confirming switch execution. Exact IP-fragment injection explicitly skipped on macOS; Linux evidence remains outstanding. The first sandbox attempt failed to bind loopback (EPERM), not port contention.

Evidence: `.superpowers/sdd/follow-stream-tasks4-7/mac-2026-11-28/`. Commands: `npm ci --ignore-scripts --no-audit --no-fund`; `npm run build`; `./node_modules/.bin/tsc --noEmit`; `npm run lint`; `./node_modules/.bin/vitest run lib/__tests__/follow-stream-client.test.ts lib/__tests__/follow-stream-view.test.tsx lib/__tests__/stream-render.test.ts lib/__tests__/safe-characters.test.ts`; `python3 .github/scripts/test_follow_stream_live.py`; in capture-agent, `cargo test --locked --test follow_loopback --no-run`, `cargo test --locked --lib rate_limit`, `cargo clippy --all-targets --locked -- -D warnings`; root `python3 .github/scripts/run-follow-stream-live.py --port 3126` and `RUST_TEST_NOCAPTURE=1 python3 .github/scripts/run-follow-stream-live.py --port 3000`.

Remaining: James's explicit replay-EOF retention decision (asked in chat, not yet received), Linux exact-fragment matrix, complete operator walkthrough, and review of these local fixture corrections. Feature remains opt-in; not fully accepted or shipped.

---

# KAN-110 Tasks 4–7 — current-main verification (2026-11-27)

Target: `/workspace/network-monitor-review/.worktrees/follow-stream-current`, branch `KAN-110-follow-stream-current`, unchanged HEAD `2c119404f9c5e40e1b62a71be0b4eaa63fbb2a6f` plus uncommitted feature. Linux x86_64, Next 16.4.5, system Chromium; current locked npm dependencies installed with `npm ci --ignore-scripts --no-audit --no-fund`. Source identity and log hashes are in the task's final manifest. Earlier results at `a6db720` below or in archived reports are not current-main results.

| Command/check | Result | Log under `/workspace/` |
|---|---|---|
| `npx vitest run` | 123 files / 2,077 passed | `kan110-current-web-tests.log` |
| `tsc --noEmit --incremental false` | Passed, including after final production-path regeneration | `kan110-current-web-types.log`, `kan110-current-final-web-types.log` |
| `npm run lint` | Passed | `kan110-current-web-lint.log` |
| `npm run build` | Passed | `kan110-current-web-build.log` |
| `cargo test --locked -- --test-threads=1` | Full isolated rerun: 1,004 passed, 20 ignored | `kan110-current-rerun-rust-tests.log` |
| `cargo clippy --all-targets --locked -- -D warnings` | Passed | `kan110-current-rerun-rust-clippy.log` |
| `cargo build --release --locked` | Passed | `kan110-current-rerun-rust-release.log` |
| `cargo test --locked --bin capture-agent follow_reply_is_wiped -- --nocapture` | Four Tokio observer cases passed | `kan110-current-rerun-rust-zeroize.log` |
| `cargo test --locked --test follow_loopback --no-run` | Compiled only, live assertion unrun | `kan110-current-rerun-rust-follow-build.log` |
| `python3 .github/scripts/test_follow_stream_live.py` | Six passed | `kan110-current-rerun-live-runner-tests.log` |
| `python3 .github/scripts/run-follow-stream-live.py --print-test-executable` | Actual Cargo artifact selected | `kan110-current-rerun-live-artifact.log` |
| `E2E_PRODUCTION=1 playwright test` | Eleven passed, actual identity/gzip and real dev fallback 3001 | `kan110-current-web-browser-production.log` |
| `playwright test --config playwright.follow-real.config.ts` | Sixteen passed, fast/realtime real-agent Chromium | `kan110-current-web-real-replay.log` |
| `cargo +nightly fuzz run follow_store -- -max_total_time=30` | 3,388 runs in 31 seconds, no failure | `kan110-current-fuzz-rust-follow-fuzz.log` |
| External paired flag production/replay probe | Both cases passed, authenticated SSE then actual HTTP 200; default empty, opt-in exact masked bytes; cleanup passed | `kan110-current-flag-walkthrough-retry.log` |
| `node .github/scripts/check-agent-docs-sync.mjs`, `git diff --check` | Passed | `kan110-current-final-agent-docs.log`, `kan110-current-final-whitespace.log` |

Reproduction helpers live outside source in `/workspace/.tools/kan110/`: `run-web-verification.sh current-checks`, `current-browser-production`, `current-replay`, `current-flag-walkthrough-retry`, `current-final-types`; `run-cargo-verification.sh current-rerun`, `current-fuzz`. Network-enabled execution permits ordinary loopback/subprocess tests. These helpers select current source; the old feature worktree's target directories are reused only as build caches to fit disk limits. Real replay explicitly selects the resulting current-source debug binary via documented FOLLOW_TEST_AGENT. Fuzz copied only ignored seed/lock files and aligned the ignored fuzz lock to current etherparse 0.20.4; tracked manifests/lockfiles did not change. Rust/libpcap/toolchains are workspace-local.

Failed attempts retained: the first full current Rust run stopped at existing `tcp_samples_replay::labels_are_identical_at_realtime_and_fast_replay` with ConnectionRefused before label assertions (`kan110-current-rust-tests.log`). Unchanged helper/startup source permits replay EOF before listener readiness; stderr suppression prevents proving exact causation. The subsequent complete isolated run passed. The initial external flag probe failed before response verification and did not log its assertion reason (`kan110-current-flag-walkthrough.log`); its corrected startup waits for authenticated SSE status, with both successful statuses and checks recorded separately. No product source was changed for those reruns.

Response output audit: four real observations at both replay speeds, after a verified content-bearing no-store response and after Next exit/pipes close. Each inspected `.next/trace` at 52,943 bytes; named response output artifacts, fetch cache and application/Next cache/log paths were absent. Next observed output was 319 bytes per fixture. Checks retained precise times, paths, rules and bounds in `/workspace/network-monitor-review/.superpowers/sdd/follow-stream-tasks4-7/current-runtime-output-audit.json`. Limit: exact synthetic raw/base64 marker at named paths/check times and observed process streams only; no assertion about all files, transformed fragments or temporary files removed between checks.

Review/TDD: independent per-unit, whole-change, scoped correction and current-main integration reviews are retained in the plan workspace. Final correction regressions were observed failing against the frozen pre-wave implementation (6 table-selection, 9 HTTP serializer and 1 process-lifetime test); current suites pass. Original red/green and review manifests are preserved. Current integration preserves latest rollup/enrichment regressions and all protected decrypted gate/export source/tests. Final production declaration paths retain Next's compatibility reference after the real dev test.

Not run/accepted: privileged live default/nondefault/IPv4/IPv6/fragment/interface-switch matrix; complete live/macOS/clean operator command walkthrough; Aikido/Claude services or remote CI/scanners. Capture blocker: UID1000, CapPrm/CapEff zero, sudo absent, raw sockets EPERM (`kan110-capture-capabilities.log`). No capability grants or alternate privilege mechanism were attempted. Replay retention freezes at EOF and needs explicit James acceptance per plan line47; not a universal retention pass. Feature remains off, no publication or Jira Done transition.

---

# KAN-173 flaky enrichment-client tests — verification (2026-11-27)

- Before: 1 of 20 full-suite runs on `2c11940` plus the spacing fix failed with ENOTEMPTY (cidr0 test). With cache-hit log writes slowed by 50 ms, the enrichment tests left 6 data folders behind; after, none. The two new idle() tests fail without the fix; 2 of 3 deliberate breaks fail a test, the third hangs the run.
- After both review rounds: 20 of 20 full-suite runs pass (1,912 tests), no ENOTEMPTY or timeouts; the only leftover temp files are geoip.test.ts's (KAN-356). tsc, lint, production build, docs sync and Playwright 7/7 pass. Rust not run (no Rust change).

---

# KAN-319 query-log stall — verification (2026-11-26)

- New tests with held writes: 7 of the first 9 failed on `73993b8` (the other two guard behaviour that must not change). after both review rounds, 33 deliberate breaks caught. Full vitest 1,906, tsc, lint, production build, docs sync, bind check and Playwright 7/7 pass. Rust not run (no Rust change).
- next start in a throwaway copy with the query log replaced by a named pipe (a real blocking open): clear returned 500 `clear timed out` after 10 s, enable worked at once, and after the pipe was opened for writing the relay logged `clear finished after timing out` and both files were empty. This first run found that `instanceof ClearTimeoutError` fails across Next bundles; the route now matches the error's name.

---

# KAN-322 cache shape — verification (2026-11-26)

- New tests fail on `ea27c77` (two shapes, a number and null, already loaded as misses); after PR review fixes, 25 deliberate breaks are caught. Full vitest 1,888, tsc, lint, production build, docs sync and Playwright 7/7 pass. Rust not run (no Rust change).
- next start in a throwaway copy with broken ownership and GeoIP caches: both clients started, both controls returned 200, and the log held only `[enrichment] ignored the unreadable cache file` and `[geoip] ignored 2 unreadable cache entries`.

---

# KAN-317 enrich clear — verification (2026-11-26)

- 13 first new tests fail on `34e4e0f`; two rounds of review fixes added 13 more, each shown failing first. 26 deliberate breaks are caught. Full vitest 1,846, tsc, lint, production build, docs sync and Playwright 7/7 pass. Rust not run (no Rust change).
- next start in a throwaway copy: clear returned 200 and removed both temp files; with the log path a directory it returned 500, logged `[enrichment] clear failed: EISDIR` with no path, and lookups stayed off. No lookups were sent.

---

# KAN-318 cached lookup with an unwritable query log — verification (2026-11-25)

- The 9 first new tests fail on the old code; two rounds of review fixes added 13 more (a bounded, never-throwing error label and a catch at the lookup call sites). 20 deliberate breaks are caught. Full vitest 1,821, tsc, lint, production build, docs sync and Playwright 7/7 pass. Rust not run locally (no Rust change).
- Reproduced at `7a644b3` on next start and next dev: the server kept running, Next.js logged an unhandledRejection with the log's path, and no cached result was sent. On this branch, the same setup sent all 3 cached results to the live stream and logged one line by code.

---

# KAN-321 and KAN-320 query-log retention — verification (2026-11-25)

- 23 deliberate breaks are caught. Full vitest 1,799, tsc, lint, production build, docs sync and Playwright 7/7 pass (Playwright and the server runs below before the last review fixes). Rust not run locally (no Rust change).
- In a throwaway copy, `next start` and `next dev` pruned a seeded log with no requests; `next build` left it alone.
- Longest server stall for one prune (Mac, AC, median of 5): 422 ms before and 1.9 ms after at 500,000 entries; 80 and 1.8 ms at 100,000. Later writes still wait for the prune (364 ms at 500,000).

---

# KAN-316 malformed query-log lines — verification (2026-11-25)

- 21 of the 22 new tests fail on the old code (the other pins that nothing is reported for a clean log); some fail there only because the old prune returns no count. Ten deliberate breaks are caught. Full vitest 1,779, tsc, lint, production build and docs sync pass. Playwright and Rust not run locally.

---

# KAN-315 IO graph timing — verification (2026-11-25)

- Production Playwright, 10 runs each way on this Mac, same spec: median compute 3.05 ms before, 2.5 ms after; key update 3.75 and 3.2 ms. Drawn paths are pinned to the old code's output; three deliberate breaks are caught.
- The interleaved reference itself changes the timings slightly (compute before the change was 3.35 ms without it), so later CI logs are not directly comparable with earlier ones.
- A deliberate 20 ms slowdown fails the check. Full Playwright (7), vitest, tsc, lint, build and docs sync pass.

---

# KAN-286 query log follow-up — verification (2026-11-25)

- At a0f71e1: 20 of 20 consecutive full vitest runs (1,756 tests each, AC power, sleep prevented), no ENOTEMPTY; 0 of 3,000 in the folder-deletion check; build and docs sync pass. Later commits change tests, comments and notes only.
- An earlier version (0a95b6e) passed 19 of 20; the last run hit timeouts when the Mac woke from deep idle (likely cause, not proved).

---

# KAN-286 query log writes — verification of #352 at fd9d466 (2026-11-24)

- Deleting the data directory right after creating the client: ENOTEMPTY 465 of 3,000 before, 0 of 3,000 after.
- Five of the eight new tests fail on the old code; eight of eight deliberate breaks of the fix are caught.
- 20 of 20 consecutive full vitest runs passed (1,752 tests each), no ENOTEMPTY. tsc, lint, production build and docs sync pass. Playwright and Rust not run locally.

---

# KAN-309 vite upgrade — verification (2026-11-24)

- Marker check from the lockfile installs: module IDs unescaped with vite 8.3.5 + rolldown 1.2.16, escaped with 8.3.8 + 1.2.19 (both virtual modules; plugin container only, no listening server).
- Vitest 1,744 passed, twice; tsc, lint, production build, npm audit check and docs sync pass. Playwright 7/7 (next dev). Rust not run locally (no Rust change).

---

# KAN-131 bounded rollups — verification at 22fb958 (2026-11-24)

- Rust: 994 passed, 19 ignored, both ignored replays run, clippy `-D warnings` clean. Web: 1,728 tests, tsc, lint pass. Docs sync passes. Playwright 7/7.
- P9 lock-hold gate: failed at `36949c3` (10.4 ms vs 5.7 ms at 50,000); passed at `25e936d` (1.1 vs 7.5 ms), plus the pre-registered scan shape gate.
- Not run on 22fb958: fuzz, audits, `live_loopback`, the mTLS script, a production build. One earlier `control_auth` flake, not reproduced.

---

# KAN-110 Task 3c-2 — Codex continuation verification (2026-11-20)

- Final local change: bounded replay-test line reader and shared PCAP writer.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml -- --test-threads=1`: exit 0, 964 passed, 15 ignored, 0 failed (outside sandbox for loopback tests). Log: `/private/tmp/follow-stream-reply-codex-serial-tests.log`.
- `cargo clippy --locked --manifest-path capture-agent/Cargo.toml --all-targets -- -D warnings`: exit 0. `git diff --check`: clean.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml --test follow_replay agent_line_reader_enforces_the_limit_before_parsing`: failed on the original unbounded reader, passed after bounding and validating before serde. Covers bounded consumption, exact limit, unterminated input and EOF.
- Earlier baseline full suite outside sandbox: 963 passed, 15 ignored. Sandbox run failed three follow_replay subprocess-start tests; unchanged baseline passed outside sandbox. A subsequent parallel run hit pre-existing `control_auth::publication_survives_parent_path_rename` fixture `AlreadyExists` at line 18 (PID + wall-clock nanoseconds are not a unique parallel directory allocator). Final serial run passed; auth fixture unchanged.
- Published PR #346 head `9e91028`: Rust, Web, Playwright, fuzz, individual CodeQL analyses, SonarCloud and Snyk pass; overall CodeQL gate fails alert 26 in replay-test serde. Local fixes remain uncommitted/unpushed, so no claim of a cleared remote alert.
- SonarCloud public API for PR346: follow_replay.rs 0 duplicated lines / 0%; fixtures/replay_agent.rs 17 / 22.67%, matching io_graph_replay.rs. Removed that exact duplicate locally; hosted reanalysis pending publication.

---

# KAN-110 Task 3c-2 (2026-11-20)

`cargo test --locked`: 963 passed, 0 failed. Clippy `-D warnings` clean; release and fuzz builds OK; `follow_store` fuzz 44,760 runs clean in 121 s (a planted past-horizon page bug is caught in under 90 s). Five duplex tests failed before the handler; planted broadcast, missing relay port and ignored store are each caught. `tests/follow_replay.rs` (3 tests) passed 5 runs in a row after making temp names unique; planted not-fed and raw-fragment-fed breaks fail both enabled tests.

---

# KAN-110 Task 3c-1 review fixes (2026-11-20)

`cargo test --locked` 955 passed, 0 failed; clippy clean; release and `cargo +nightly fuzz build` OK. New: snaplen-stamp test (TCP, TCP fragment, unparsed stamp; UDP, UDP fragment, ICMP do not); planted breaks of each rule and of the eviction drop caught.

---

# KAN-110 Task 3c-1 (2026-11-20)

`cargo test --locked` 954 passed, 0 failed; clippy `-D warnings` clean; release build OK; `cargo +nightly fuzz build` OK. New: 6 `follow_feed_tests`, 2 flow tests (the fragment-closure one failed first). Planted breaks of each helper rule and the fragment merge are each caught. The `main.rs` wiring (snaplen notify, emitter call, reset on switch) has no unit test; 3c-2's real-binary replay test covers feed and tick; the live interface switch needs a real device.

---

# KAN-110 Task 3b (2026-11-20)

/code-review fixes on #343: `cargo test --locked` 946 passed, 0 failed (port 9990 free again, so `io_graph_replay` ran and passed); clippy clean; Vitest 1,205 passed; lint clean. The new closed-flow tail-gap test failed first (gap delivered twice); planted breaks of the new end-gap rule, the mapper's page bounds and byte-counted connection IDs are each caught. The short-copy guard is defensive and has no test (no current path triggers it).

`cargo test --locked`: 911 passed, 5 failed: all five in `tests/io_graph_replay.rs`, which need the fixed port 9990, held by another agent process (PID 13644, started from the main checkout, not this session's); this branch does not touch `tests/`. Clippy `-D warnings` clean; release build OK. Vitest: 1,201 passed (108 files); lint clean. New: 17 `follow_response` tests, 5 `wire::stream_tests`, 34 TS mapper tests. Builder written before its tests, so red evidence is planted breaks: 14 in the builder, 6 in decoding, 6 in the TS mapper/limits, and an encoder output change failing the fixture test; each caught.

---

# KAN-294 (2026-11-19)

/code-review fixes on #342: 923 passed, 0 failed; clippy clean; release build OK. 2 new tests (front-door QUIC; same-address fragments), both red first; planted breaks (no QUIC, QUIC on the relay port too, the earlier TCP-only same-address rule) each caught. Binary logs `excludes relay port 3000 and front door port 443`.

`cargo test --locked`: 921 passed after rebasing on #341 (887 before), 0 failed; clippy `-D warnings` clean; release build OK. New: 3 config tests (both ports, the error naming its variable, `FollowPorts::contains`) and 4 exclusion tests (front door both ways on IPv4/IPv6 loopback, this host's own LAN address on a follow port, another host's front-door traffic kept, front door kept with the feature off); the existing exclusion tests now go through `FollowPorts`. Planted breaks caught: relay port only, no same-host rule, same-host on any port, any host on a follow port. Release binary in replay: `FOLLOW_STREAM=1` with `FRONT_DOOR_PORT=+8443` or blank fails startup naming the variable; `FRONT_DOOR_PORT=+8443` alone and `FOLLOW_STREAM=1 FRONT_DOOR_PORT=9443` start normally.

---

# KAN-110 Task 3a (2026-11-19)

`cargo test --locked`: 881 passed, 0 failed. Clippy `-D warnings` clean; release build OK. 14 reader tests (stub run: 11 red) and 2 connection tests through `serve_connection`. Planted breaks caught: off-by-one cap, no cap, `TooLong` not closing, buffer cleared on re-entry (cancel safety); the worst-case `set_io_series` test fails at 32 KiB.

/code-review fixes on #334 (PR #335), after its own review: 884 passed, 0 failed; clippy clean. New tests for CR stripping, the EOF-line cap and a trickled line read through a one-byte-at-a-time reader (restoring per-read `reserve_exact` fails it with 1,723 reallocations), and a connection test for the non-UTF-8 close.

---

# KAN-293 review fixes (2026-11-19)

`cargo test --locked`: 851 passed, 0 failed. Clippy `-D warnings` clean; `follow_store` fuzz 8,260 runs clean in 41 s. Five new tests; the forged-far-ACK, long-fat-link and tail-gap tests failed on #331's code (the first two pass with its resync disabled, so #331 introduced them). Planted breaks (no resync; resync moving back; no tail gap; an unconfirmed peer vouching) are each caught.


/code-review on #333: 854 passed, 0 failed; clippy clean; fuzz 5,835 runs clean (41 s). Three new tests; planted breaks (no confirmed resync, RST seq as gap evidence, window-bounded gap, vouched replace of a confirmed side) are each caught.
---

# KAN-110 Follow Stream Task 2 (2026-11-19)

`cargo test --locked`: 853 passed, 0 failed; clippy `-D warnings` clean; release build OK. 7 new config tests (failed against stubs first) and 4 new exclusion tests (the two feature-on tests failed on the unchanged rule; the two keep-tests guard). Planted breaks caught: no relay-port match, unchanged fragment rule, no IPv6 untyped rule, excluding 3000 when off. Release binary in replay: `FOLLOW_STREAM=1` with `RELAY_PORT=+3000` or blank fails startup with the error; `RELAY_PORT=+3000` alone and `RELAY_PORT=3100` with the feature on start normally.


Review fixes (#332), rebased on #331: 859 passed, 0 failed, clippy clean; the new undecoded-loopback-IPv4 test failed before the rule was widened.
---

# KAN-293 (2026-11-19)

`cargo test --locked`: 846 passed, 0 failed. Clippy `-D warnings` clean; release build OK; `follow_store` fuzz 40,080 runs clean in 121 s. Four new tests; three failed before the change; planted removals of the forward resync, the unconfirmed-peer replace, the confirmed-ACK filter and the immediate hole expiry at RST are each caught by exactly one test (the guard test's first version could not catch its plant and was fixed).

---

# KAN-292 review fixes (2026-11-19)

`cargo test --locked`: 842 passed, 0 failed. Clippy `-D warnings` clean; release build OK; `follow_store` fuzz 47,657 runs clean in 121 s (20,877 more after the SYN|RST normalization). Four new tests; removing the SYN|RST normalization fails both SYN|RST tests; disabling `at_sender` still fails 4 tests with the ACK-bearing fixture; the two rejection tests failed before the fix, and planted reverts of the `!sender.confirmed` gate and of the RST-start exclusion are each caught. `a_planted_segment_does_not_stop_a_refused_connection_from_closing` guards the gate choice (gating on `seq_hi.is_none()` instead would let a forger block a refused-connection RST).

---

# KAN-292 (2026-11-19)

`cargo test --locked`: 838 passed, 0 failed (earlier runs had transient failures under parallel contention — `io_graph_replay` "agent did not publish isolated credential", which passes 5/5 serially; reruns clean). Clippy `-D warnings` clean; release build OK; `follow_store` fuzz 20,288 runs clean. Thirteen RST tests; each rejection/regression test failed before its change; planted removals of the tracker's window gate and of the confirmation filter are each caught.

---

# KAN-110 Follow Stream Task 1 — 2026-11-18

- Red: 46 `follow::` tests written first; `cargo test --locked follow::` failed to compile (module/API missing).
- Green: `cargo test --locked` all pass (820 across suites, 0 failed; 46 `follow::`). `cargo clippy --all-targets --locked -- -D warnings` clean. `cargo build --release --locked` ok. `cargo +nightly fuzz run follow_store -- -max_total_time=40`: 25 228 runs, no failure.
- Mutations, each caught then restored: credential values unmasked (4 tests fail), pending bytes emittable (8 tests fail; fuzz target fails in seconds with "pending bytes emitted"), chunk freed without zeroizing (release-path test fails).

---

# KAN-288 Karn discard spec amendment — 2026-11-18

- New test `karn_discards_entries_sent_after_the_retransmitted_range` passes on the existing code (it pins current behaviour). Mutation check: an overlap-only discard (the old spec wording) fails it, and no other lib test; restored.
- `cargo test --locked`: all pass (lib 639, 1 ignored). `cargo clippy --all-targets --locked -- -D warnings`: clean. `rustfmt --check src/tcp_samples.rs`: clean (the crate-wide `cargo fmt --check` already reports diffs in other files; CI does not run it).

# KAN-129 Task 4 review fixes — 2026-11-18

- New tests written first and seen failing for the right reason: `tcp-graphs` +4 (open zero window to newest, gap ends span, whole-bin edges both sides, partly covered bins omitted), `time-axis` +1 (sub-100 ms ticks), `tcp-graphs-view` +1 (fit by min/max time), `page-tcp-graphs` +2 (re-click keeps state, tab leave stops polling and resumes). Then +1 `heldValues` (Codex) and +1 region role (Sonar S6848), both red first. Then +3 throughput edge-bin tests (from SYN, ended by FIN/RST/found:false, flow shorter than a bin), red first.
- `npm run lint`, `npx tsc --noEmit`: pass. `npx vitest run`: final run 104 files / 1 115 tests pass (one earlier run after the edge-bin fix failed one enrichment-client test: KAN-286). Two earlier runs each failed one `enrichment-client.test.ts` test (ENOTEMPTY in afterEach; file untouched here, 18/18 alone 3×): KAN-286.
- `E2E_PRODUCTION=1 npx playwright test e2e/tcp-graphs.spec.ts e2e/io-graph.spec.ts`: 2 pass; TCP key update median 2.5 ms, live poll median 11.0 ms (budget 16.7).

# KAN-129 Task 4 verification — 2026-11-17

- New tests written first and seen failing (missing module / missing behaviour): `tcp-graphs` 16, `time-axis` 3, `tcp-samples-poll` 11, `tcp-graphs-view` 8, `page-tcp-graphs` 5. Mutations each failing a test, then restored: gap break, 4 096 cap, page overlap, follow-up cap, stop guard, abort on stop, live gating, poller stop on close, latencyMs reference line.
- `npm run lint`, `npx tsc --noEmit`, `npx vitest run` (104 files / 1 102 tests): pass. Existing IO graph tests unchanged after the time-axis move.
- `E2E_PRODUCTION=1 npx playwright test` (includes `next build --webpack`): 3 pass. TCP graphs, full 4 096 ring in pages 3 072 + 1 024: key update median 2.6 ms, live poll (reply parsed → commit) median 10.8 ms, budget 16.7. IO graph unchanged (key 3.1 ms). `next-env.d.ts` restored.
- Real-agent check: release agent replayed a generated classic pcap (handshake wscale 7/7, 300 × 1 000 B segments, ACK 2 ms later, retransmission of seg 50 after seg 60, zero window 300 ms after seg 149, FIN both ways) into `next start` + Chromium. Plots: 300 data dots + 1 red retransmission, 299 RTT points all 2 000 µs, 1 zero-window shade, 2 FIN marks, window "scaled" (65 536 = 512 ≪ 7), horizon "0 older dropped", reference line from the 10 ms handshake. Missing RTT is the ACK for seg 60, dropped by the agent's Karn `discard_from` (see HANDOFF). First screenshot showed sloped window/ACK lines across the stall and clipped FIN labels; fixed (steps, edge-anchored marks) with red/green tests and rechecked. Scripts and screenshot in the session scratchpad (not committed).

---

# KAN-129 Task 3 verification — 2026-11-17

- `cargo test --locked` (capture-agent): every suite passes; lib 638, bin 91, new `tests/tcp_samples_replay.rs` 5 (real binary, generated pcaps, realtime = fast).
- `cargo clippy --all-targets --locked -- -D warnings`: clean.
- Mutations, each failing a test then restored: 3 072 cap, `nextIndex` sum, `from_connection_id` round-trip equality, stale check, reply routed through broadcast, handler removed (all 5 e2e fail), TS reconstructed-timestamp guard.
- Worst-case reply (every column at max, 384-byte escaped id): 219 841 bytes ≤ 262 144.
- `npm run lint`, `npx tsc --noEmit`, `npx vitest run` (99 files / 1 056 tests), `npm run build`: pass; `next-env.d.ts` restored after build.
- `security-review` on the diff: no findings.

---

# KAN-280 review follow-up — 2026-11-17

- Precision regression: failed on raw `8.632047904191618` output, passed after formatting to `8.63 Mbps` (also checks `0.125` -> `0.13 Mbps`). All 12 focused tests pass.
- `npm test`: 98 files / 1,031 tests pass. First run hit unrelated enrichment-client fixture cleanup ENOTEMPTY; one full rerun passed. Log `/private/tmp/kan280-tests-final.log`.
- `npm run lint` and `npm run build`: pass after precision fix; build includes TypeScript. Log `/private/tmp/kan280-build-final.log`.
- Independent code and security review of the complete diff plus precision change: no actionable findings. Log `/private/tmp/kan280-final-reviews.log`.
- Original PR head 2f5764b: every CI check passed and merge state CLEAN. A new CI run is required for the precision commit.
- Existing real-agent/browser and Playwright evidence below covers the unchanged pipeline/layout; follow-up changes only text precision.

---

# KAN-280 verification — 2026-11-16

- `npm test -- lib/__tests__/bandwidth-history.test.ts lib/__tests__/dashboard-view-system-stats.test.tsx lib/__tests__/page-system-stats-handling.test.tsx`: 11/11 pass after restoring implementation.
- Regression evidence: original page/component plus an unbounded helper produced six expected failures (capacity, samples, reset precondition, zero height, units, empty state). Isolated removal of interface reset produced the expected stale-bar failure. All temporary mutations restored. Logs: `/private/tmp/kan280-regression-red.log`, `/private/tmp/kan280-reset-red.log`.
- `npm test` outside sandbox: 98 files, 1,030 tests passed. Sandbox attempt could not bind test sockets and was stopped. Log: `/private/tmp/kan280-tests-unrestricted.log`.
- `npm run lint`: pass. `npm run build`: pass on retry, including TypeScript. First build exited after reporting a Next.js security advisory; no dependency change or suppression was made. Log: `/private/tmp/kan280-build.log`.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: pass, to run the existing real agent for browser verification. No Rust source changed.
- Real Chromium + production Next server on 127.0.0.1:3138 + real capture-agent on lo0: four measured ticks rendered, zero RX bars and positive TX bars (~8.65 Mbps) with Mbps tooltips. Generated bounded UDP loopback traffic. Screenshot `/private/tmp/kan280-live-browser.png`; script `/private/tmp/kan280-browser.cjs`. First assertion inspected only RX; corrected to inspect both directions because loopback traffic is attributed to TX. Processes stopped after checks.
- `codex review --uncommitted`: no actionable regressions; independently ran the 11 focused tests. Log `/private/tmp/kan280-resumed-review.log`.
- `./node_modules/.bin/playwright test`: 2/2 pass (browser relay smoke and IO graph).
- `git diff --check`: pass.

---

# KAN-129 Task 2 — relay request core, admission, Pages route (2026-11-11)

Linux cloud worktree, Node + Vitest 5.0.5, base main `77ab587`. Relay only; the agent does not answer `get_tcp_samples` until Task 3.

- **Tests first.** Three of the four new files (`agent-request`, `agent-admission`, `tcp-samples-route`) failed to load: their modules did not exist. The isolation test showed a `tcp_samples` event reaching the SSE stream. The middleware Host-allowlist tests passed from the start, because the allowlist has no path matcher; they guard that property.
- **Mutation checks.** Each was run, made a test fail and was restored:
  - releasing the lease when the agent replies (the slow-reader test failed);
  - removing the SSE defensive drop;
  - `AgentClient` also emitting replies (3 failed);
  - removing the partial-line guard;
  - counting the ceiling in UTF-16 units instead of bytes;
  - a disconnect not failing pending requests;
  - removing the per-key admission limit.
- **Checks.** `npm run lint`, `npx tsc --noEmit` and `npx vitest run` (97 files, 1 023 tests) all pass. The four new test files passed 3 runs in a row. `npm run build` lists `/api/tcp-samples` as a Pages route; `next-env.d.ts` was restored afterwards. `E2E_PRODUCTION=1 npx playwright test` passes 2/2.
- **Production check** (`npm run start` with a fake authenticating agent on 9990, not committed):
  - The stream route and the tcp-samples route share exactly one authenticated agent connection, whichever starts first.
  - SSE carried 12 events and 0 `tcp_samples`.
  - Guards returned 405, 403, 413, 400 and 421, each with its fixed body; replies carry `Cache-Control: no-store`.
  - An ignoring agent gave 504 after 5.0 s.
  - The first request before the client connected got 503.

---

# KAN-129 Task 1 — TCP sample rings, RTT, window scale (2026-11-11)

Linux cloud worktree, stable Rust + nightly for fuzz, base main `82d68d4`. Capture agent only; no wire, relay or UI change.

- Tests first: 24 of 25 new `tcp_samples` tests failed against a stub store (the 25th, "a new store allocates nothing", holds for any stub). The 4 positive window-scale parse tests failed against a stub walker. 8 of 11 new `flow::tcp_sample_tests` failed against stub `observe_frame`/`tcp_sample_view`; the other 3 are negative guards (UDP, IP fragment, reset).
- Mutation checks, each failing at least one test and then restored: Karn discard removed (2 fail); window scale from either side (1); LRU choosing the oldest allocation (1); off-by-one wrap index (16); option walker returning on the first window-scale option despite a later malformed one (1).
- `cargo +nightly fuzz run parse_packet -- -max_total_time=60`, seeded locally with 13 option-list frames (corpus gitignored): 2 257 866 runs, no crash.
- `cargo build --release --locked`, `cargo test --locked` (lib 612 passed; all integration suites pass), `cargo clippy --all-targets --locked -- -D warnings`: pass.
- `io_graph_bench` end-to-end fast replay, 0 series, ns/frame: main 3 478 / 3 778 / 3 496, this change 3 517 / 3 539 / 3 678 (runs interleaved). That is about +1 %, inside run-to-run noise.

---

# JAM-256 + JAM-186 — documentation verification (2026-11-06)

Linux cloud checkout; Node v24.22.1, Vitest 5.0.5, base main `6066372`.

- Tests first: docs/compiler + command-bar capture suites failed 5 checks for the missing guide and original literal `~/captures` example (13 passed). After documentation changes, 2 files / 18 tests pass. Temporarily replacing a guide filter with `display tcp.dst_port ==` made the compiler check fail; restored exact bytes, then 18/18 passed again.
- `./node_modules/.bin/vitest run`: 85 files / 663 tests pass with network permission (`/tmp/nm-vitest-network.log`). Initial sandbox-only baseline had 34 failures / 24 errors, including socket `listen EPERM`; enabling networking resolves those without test/app changes.
- `npm run lint`, `./node_modules/.bin/tsc --noEmit`, `npm run build`: pass. Build-only generated changes to AGENTS.md/next-env.d.ts restored after inspection.
- `npm audit --json` + `node .github/scripts/check-npm-audit.mjs /tmp/nm-audit.json`: pass, no high/critical advisories.
- `PLAYWRIGHT_BROWSERS_PATH=/tmp/nm-pw-browsers ./node_modules/.bin/playwright test`: 1/1 browser/SSE smoke test passes with network permission (`/tmp/nm-e2e.log`).
- Local-link/heading-anchor validation: 65 links in seven changed documentation files pass. Independent reviewer separately checked paths, all filter fields against producers/resolver, commands/tabs/env vars, path validation/writer semantics, measurement/security claims, and both issues' criteria; no blocking findings. Reviewer independently ran focused 18/18 tests and links.
- `cargo test --locked --bin capture-agent validate_capture_file_path`: unable to execute locally. Rust installed under /tmp; dependency fetch failed HTTP 403 from static.crates.io for cfg-if 1.0.4 (`No approved upstream IPv4 address`). No network-policy bypass or production workaround. PR CI must supply Rust build/test/clippy/audit/live-loopback evidence.
- No manual macOS live capture, privileged local capture or local Rust replay executed. Source+existing Rust fixture/test inspection and real UI command-routing tests support documented path/record/replay semantics; do not claim local end-to-end Rust capture proof. No capture-agent source, UI source, dependencies or CI/security configuration changed.

---

# JAM-261 — WHOIS fixture reset/lifecycle correction (2026-11-05)

Runtime: macOS 26.6.2 (25G83), Node v26.12.1, Vitest 5.0.5. Base e78fd32. No production WHOIS, dependency or runner changes.

Root-cause evidence: 20 baseline runs of `./node_modules/.bin/vitest run lib/__tests__/enrichment-whois-client.test.ts --maxWorkers=1`, with an external NODE_OPTIONS emit observer labeling both client and accepted sockets. 8/20 exited 1 while all six assertions passed. Every failure showed accepted server socket #4 (the oversized-response fixture) emitting ECONNRESET after client socket #3 closed; Vitest attributed the late error to the following timeout test. Expected client #7 ECONNREFUSED was already handled. The observer added no error listener and did not suppress errors. Timeout fixture's accepted socket also lacked awaited teardown. Logs `/private/tmp/jam261-baseline-{01..20}.log`, observer `/private/tmp/jam261-instrument.cjs`, summary `/private/tmp/jam261-baseline-summary.json`.

Correction: test-only loopback fixture tracks accepted sockets, allows ECONNRESET only for fixtures explicitly testing intentional client abort, collects all unexpected socket errors and fails awaited teardown with AggregateError, and destroys/awaits accepted sockets plus server close. Original response, 64KiB-abort, timeout and refused-connection assertions are preserved. New real resetAndDestroy regression is independent of timing in the oversized-response race; cleanup regression covers a never-responding connection; unexpected EIO (with/without reset allowance) and unexpected reset still reject teardown. No global runner suppression or empty error listener.

Verified:
- New fixture regression first failed with missing helper; reproduced baseline above is the actual failing behavior.
- Mutation check disabled the expected-reset branch: real-reset regression failed (count 0 vs 1) and teardown surfaced ECONNRESET, exit 1; original helper restored. `/private/tmp/jam261-mutation.log`. The initial mutation checker expected an AggregateError label, while Vitest printed nested errors; actual failing assertions were inspected and independently checked.
- `./node_modules/.bin/vitest run lib/__tests__/enrichment-whois-client.test.ts lib/__tests__/whois-server-fixture.test.ts --maxWorkers=1`: 20 consecutive passes, 2 files / 11 tests each, exit 0, no unhandled errors. `/private/tmp/jam261-focused-{01..20}.log`.
- `./node_modules/.bin/vitest run`: 84 files / 657 tests pass, exit 0, no unhandled errors. `/private/tmp/jam261-full-standard.log`.
- `./node_modules/.bin/vitest run --maxWorkers=1`: 84 files / 657 tests pass, exit 0, no unhandled errors. `/private/tmp/jam261-full-single-worker.log`.
- `./node_modules/.bin/tsc --noEmit`, `npm run lint`, `git diff --check`: pass.
- Independent code review: no actionable findings, and reviewer independently ran 2 files / 11 focused tests. Independent security review: no findings; reviewer independently passed the same 11 focused tests after sandbox socket access was allowed. Cross-platform Linux behavior remains CI evidence, not a local claim.

No build/Rust/audit rerun for a test-only change with unchanged manifests/production source. Existing Vite native-config/Node module.register deprecation warnings remain. JAM-255 already merged/Done, so its historic validation-blocker relation is no longer an active blocker; preserve that history while recording resolution.

# JAM-17 independent review corrections (2026-11-05)

Independent code review found missing client/local role metadata; independent security review found unbounded authenticated control-line allocation before serde. Verified source confirms both: FlowKey/NetworkConnection expose local/remote while c2s orientation is SYN-derived; main.rs uses reader.lines().next_line() after authentication. Plan now adds proposed generation-scoped clientIsLocal plus selected endpoint props and inbound/outbound/midstream tests, and explicitly assigns a pre-allocation 32KiB control-line reader with legacy-control compatibility/boundary tests to the wire PR. All amendments still require James plan approval before feature implementation. Re-review requested; no runtime code changed.

# JAM-17 implementation-plan validation (2026-11-05)

Plan-only change against main e78fd32. Source/spec cross-check and self-review complete; relative spec link and seven PR/task sections validated by Python; `git diff --check` passed. No feature implementation exists or is claimed. Existing application suites were not rerun for this documentation-only change.

Throwaway Next 16.4.1 probe outside repository: `next build --webpack` passed; `next start -H 127.0.0.1 -p 3137`; `node /private/tmp/jam17-egress-client.cjs` exited 0. With a synthetic 32MiB body and paused HTTP reader, default producer pulled twice/released early; highWaterMark:0 held at one pull until drain. All responses were identity encoded, including gzip requests; no compression-path result claimed. This tests stream mechanics, not production 192KiB cap compliance or a complete transport guarantee. Evidence `/private/tmp/jam17-egress-results.log` and build/server logs. Probe server stopped.

Plan proposes explicit corrections requiring James approval: Node Pages API finish/close lifetime with shared gates and middleware tests; actual bound relayPort carried in get_stream and checked before content generation. Full independent Claude checklist review requested on publication. No Follow Stream execution is authorized by plan publication.

---

# JAM-258 — fresh main-refresh verification (2026-11-05)

Source: main ace0d40 merged into prior PR head f11ad5f; main manifests/spec/contract exact and JAM-258 application/tests byte-identical to prior reviewed source. Independent staged merge review: no findings. No new test code or audit policy change.

- `npm ci --ignore-scripts --no-audit --no-fund --cache /workspace/.npm-cache --fetch-retries=0 --fetch-timeout=15000`: passed,481packages installed; manifest/lock unchanged.
- Online `npm audit --package-lock-only --json` plus unchanged `node .github/scripts/check-npm-audit.mjs <report>`: passed;0high/0critical,10moderate. Usable online report retained externally; offline audit is not evidence.
- `./node_modules/.bin/tsc --noEmit`: passed.
- `npm run lint`: passed.
- `npm test -- --maxWorkers=2`:83files/652tests passed in48s.
- `npm run build`: passed; existing middleware/Edge Runtime warnings remain.
- First `npm run test:e2e`: browser launch failed because Chromium executable was missing, before browser behavior ran. Installed the pinned Playwright headless Chromium/FFmpeg into `/workspace/pr291-refresh-evidence/pw-browsers`; no project/config changes.
- `PLAYWRIGHT_BROWSERS_PATH=/workspace/pr291-refresh-evidence/pw-browsers npm run test:e2e`:1Chromium smoke test passed in18.9s.
- Generated AGENTS.md/next-env.d.ts dev side effects restored from the merge index; fresh diff/manifest/source preservation checks pass.

Logs: `/workspace/pr291-refresh-evidence/`. Local checks do not establish new remote CI success; inspect the exact pushed head. The fake-agent smoke test is separate from the still-unverified original real-capture-agent browser condition. No local Rust/fuzz rerun was needed for unchanged Rust source; GitHub CI remains required. Do not merge PR #291.

---

# JAM-258 — verification (2026-10-31)

PR: https://github.com/usjbro/network_monitor/pull/291

- Original full web suite: `npm test -- --maxWorkers=2` —83 files/649 tests passed. Original lint, production build and TypeScript passed.
- Review regression: the delayed/out-of-order pause response reproduced incorrect header state. A serialization test then failed in3 outcome cases before the pending guard was added.
- Follow-up focused suite: `./node_modules/.bin/vitest run lib/__tests__/page-control-errors.test.tsx lib/__tests__/install-modal.test.tsx lib/__tests__/traceroute-stream.test.ts` —3 files/59 tests passed on the final source.
- Follow-up `npm run lint`, `./node_modules/.bin/tsc --noEmit` and `git diff --check`: passed. Independent scoped review approved the serialization, CLI assertion and documentation cleanup.
- Fresh `npm test -- --maxWorkers=2`: 623 passed, 29 failed across 5 files, with 27 unhandled listener errors. Loopback binds fail with `listen EPERM`; spawned-process assertions also fail because child stdout is empty. A minimal child running `console.log(42)` exits 0 with empty stdout. Network-enabled rerun attempts never returned an execution result; no successful final full run is claimed.
- `npm run build`: failed parsing empty TypeScript `--showConfig` output from a child process. The same Next.js configuration helper independently reproduces this, while direct `tsc --showConfig` produces valid JSON. Build must be rerun in a working runtime.
- CLI regression asserts the existing failed-registration stderr warning after process `close`. Its filtered run fails in the loopback-listener setup hook before reaching the assertion; execution remains unverified here.
- Real-agent browser run: blocked by occupied loopback port9990. No browser pass claimed. GitHub Playwright smoke uses a fake agent and does not replace this check.
- CI head7849426: Rust (including live/replay/Clippy/audit) and Playwright passed; fuzz execution was path-filtered; Web failed at the existing JAM-262 npm-audit gate and skipped downstream checks.
- Correction CI head `b4978d4`: [run 41272518561](https://github.com/usjbro/network_monitor/actions/runs/41272518561) passed Rust (including live/replay/Clippy/audit) and Playwright. Fuzz execution was path-filtered. Web failed at npm audit and skipped TypeScript, lint, tests and build. No final web CI pass is claimed.

---

# JAM-262 — draft candidate verification (2026-11-02)

- Baseline current-main `dc698aa` [CI run41200617279](https://github.com/usjbro/network_monitor/actions/runs/41200617279) fails the unchanged npm audit gate.
- npm-generated candidate: Next16.4.1, Vitest/mocker5.0.5, undici7.30.1 and Zod4.6.7, within existing dependency ranges.
- Fresh manifest/lock root consistency, expected versions, unchanged scripts/dependency keysets, no overrides, exact five-file staged scope and `git diff --cached --check` pass. Independent publication review: no MUST source finding; one native libc metadata SHOULD remains in HANDOFF.
- Online audit/install requests previously stalled without execution results; no candidate audit report or node_modules exists. Build, lint, TypeScript, full Vitest and Playwright have not run on these installed candidate versions.
- Offline npm audit returned0/empty vulnerabilities on the known-bad baseline and is discarded as evidence. A fresh usable online audit is required.
- Published code commit `8b94b15` to draft [PR #294](https://github.com/usjbro/network_monitor/pull/294) under James's explicit authorization. Remote ref and PR head verified; code-head CI run41458131362 was in progress at publication. This does not claim audit green, tests passing or readiness to merge.

---

# JAM-257 — CI supply-chain hardening (2026-10-13)

Worktree `.worktrees/ci-pin-actions-and-npx`; PR https://github.com/usjbro/network_monitor/pull/283. All 13 Action references pinned to verified upstream SHAs. Both Rust steps use durable master-history SHA `e2a55d2ffb04f378e9626c28d38b36d230d1e12f` with explicit stable/nightly inputs, following upstream guidance. CI tools use installed local binaries; explicit scripts-disabled installs preserve `.npmrc` policy.

- `python3 /private/tmp/jam257-check-workflows.py`: baseline failed (13 floating refs, four npx calls, two implicit install policies); edited workflow passed.
- `node /private/tmp/jam257-check-semantics.cjs`: passed; parsed YAML preserves all jobs, steps, conditions, permissions, timeouts, audit, capture and fuzz/E2E checks except the approved pin/tool/install fields. Final references match saved upstream provenance.
- `npm ci --ignore-scripts`: passed, 480 packages installed fresh. Lockfile install-script packages are oxide, unrs-resolver and fsevents; native binding loads and Sharp 2x2 PNG generation passed without rebuilds.
- `./node_modules/.bin/tsc --noEmit`, `npm run lint`, `npm run build`: passed. Existing middleware/Edge warnings; Next webpack flags unchanged.
- `./node_modules/.bin/vitest run`: initial sandbox run hit listener EPERM errors/timeouts; approved unsandboxed rerun passed all 82 files / 602 tests, exit 0. No tests suppressed or changed. JAM-261 WHOIS error did not reproduce and is not claimed fixed.
- `npm audit --json`: initial sandbox DNS failure; approved network rerun reported advisories (exit 1). `node .github/scripts/check-npm-audit.mjs /private/tmp/jam257-npm-audit.json`: passed unchanged gate, only existing allowlisted GHSA-vfj7-8cjw-p6xm.
- `./node_modules/.bin/playwright --version`: 1.63.0. Missing-local-tool probes fail immediately without package-manager fallback.
- `git diff --check`: passed. Scope checks confirm application, Rust, dependency manifests/lockfile, .npmrc, Next configuration/flags and deploy unchanged.

Independent local review corrected generated Rust-channel candidates to durable master history; re-review passed. Published PR code review found historical test-status loss; this entry restores the complete baseline below. Published workflow/Dependabot security review found no actionable issues. Reviewer inspected actual PR diff and saved provenance, without rerunning suites. Local Node25 has a Vitest engine-support warning; CI remains Node22. PR Sonar gate and Playwright passed on initial head; full CI/reviews on the updated head and post-merge main Sonar findings remain required. Do not merge own branch.

---

# PR #281 — review follow-ups (2026-10-11)

- RED/GREEN: `ip_carrying_pbb_and_etag_remain_decode_failures` and `ieee8023_snap_carrying_ip_remains_a_decode_failure` failed (classified `UnsupportedNonIp`) before the guards and pass after. Earlier follow-ups (`35c3028`) likewise reproduced PPPoE/MPLS and short-802.3 false exclusions, and opaque MACsec, before fixing them.
- `non_ip_replay` (ignored) passes locally and now runs in CI after live-loopback; it fails when the capture-loop `UnsupportedNonIp` exclusion is removed. CI run 38157352312 (`c347e61`) passed including that step.
- `cargo test --locked` (capture-agent): 486 passed, 11 ignored. Warnings-denied Clippy and release build pass. `cargo +nightly fuzz run parse_packet` 30 s: 915,348 runs, no crash; the fuzz target asserts only Ethernet can yield `UnsupportedNonIp`.
- Web code unchanged since the original commit; web/audit/browser results below still apply.

---

# JAM-165 / JAM-192 — unsupported non-IP traffic versus parse failures (2026-10-10)

Worktree `.worktrees/unparsed-frames-non-ip-and-counter`, branch `jamesmbrownjr/jam-165-unparsed-frames-non-ip-and-counter`, based on main `28e19db`.

- RED: `cargo test --locked --manifest-path capture-agent/Cargo.toml --test non_ip_replay -- --ignored --test-threads=1 --nocapture` on the old capture loop: the six-frame classic-pcap fixture produced `unparseableFrames=4` and four malformed-frame findings (ARP 42 bytes, LLDP 16 bytes, VLAN ARP 46 bytes, truncated Ethernet 4 bytes). The assertion expected 1 and failed. The other two frames were valid UDP. Thus unsupported non-IP traffic explained 3/4 (75%) of this fixture's old failure count.
- GREEN: the same authenticated binary replay passed after the change, reporting count 1 and only the 4-byte truncated-frame finding. Final rerun passed again. The test binds an exclusive loopback port and is opt-in by default.
- RED/GREEN: the capture-stats UI regression failed on the old generic text; after the update the banner explicitly excludes non-IP traffic from its parse-failure count.
- Review RED/GREEN: added regressions reproduced suppression at etherparse's bounded VLAN-extension limit and inconsistent known ARP address sizes; both failed before the guards and passed after. Six default classification tests now pass (ARP, VLAN/QinQ, unknown EtherTypes, header truncation, decoder-limit handling, and ARP address-size consistency).
- `cargo test --locked --manifest-path capture-agent/Cargo.toml`: final pass, 478 passed, 11 ignored across library/binary/integration tests. The ignored set includes live/port-dependent tests and the new replay test; the new replay was separately exercised as above.
- `cargo clippy --all-targets --locked --manifest-path capture-agent/Cargo.toml -- -D warnings`: final pass.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: final pass.
- `npx vitest run --maxWorkers=2`: final pass, 82 files / 602 tests.
- `npm run lint`: final pass; `npx tsc --noEmit`: final pass.
- `npm run build`: final pass (Next.js 16.3.8, Webpack). `cargo +nightly fuzz run parse_packet /tmp/network-monitor-fuzz-corpus -- -max_total_time=30 -max_len=65535` (from capture-agent/): passed, 2,538,928 runs in 31 seconds, no crash. Seeds include ARP prefixes, inconsistent address sizes, and VLAN nesting boundaries.
- Independent code/security review: two initial boundary findings were reproduced and fixed; final re-review reported no remaining findings and ran six focused tests (one ignored).
- `git diff --check`: passed. No whole-crate formatting was applied; the new Rust test file was formatted with rustfmt.

Environment: Rust stable 1.99 and libpcap 1.10.5 were staged under `/tmp` because the cloud workspace initially lacked them; `/tmp/network-monitor-env.sh` selects those tools/libraries. npm used a writable `/tmp` cache. No product dependency or lockfile changes. Existing Vite config migration and Next.js middleware deprecation notices are informational.

Limits: this is fixture evidence, not a replay of the original live capture/screenshots. Unknown non-IP payloads are intentionally not decoded or certified valid. Known undecoded encapsulation retains the prior parse-failure behavior. The existing Option parser/fuzz API delegates to the classified path. No commit, push, PR or merge performed.

---

CI follow-up: Rust1.99 clippy rejected `map_err(&credential_error)` as an unnecessary borrow; changed to `map_err(credential_error)`. Local warnings-denied clippy and full Rust suite passed again; CI must verify its newer toolchain. No behavior change or new test required for this lint correction.

Published review follow-up: corrected the wire-fixture regeneration recipe to authenticate; `npx vitest run lib/__tests__/agent-wire-contract.test.ts` passed all 10 tests. Signal cleanup documentation clarified; no production behavior changed.

# Test Status

## JAM-173 — fragment-completing packet event consistency (2026-10-08)

In `.worktrees/fragment-completing-packet-consistency` on `jamesmbrownjr/jam-173-p2-fragment-completing-packet-event-shows-contradictory`.

- RED: `cargo test --locked --manifest-path capture-agent/Cargo.toml fragment_completing_packet_event_uses_its_physical_network_layer -- --nocapture` reproduced `(layer 7, protocol OTHER, 192.0.2.1:0 -> 198.51.100.53:0)` for a two-fragment DNS query.
- GREEN: the same focused regression passes and confirms the physical packet event is layer 3 while the reassembled datagram decodes as DNS.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml`: passed (372 library tests, 82 binary tests, 12 control-auth, 2 no-disk, 4 pcapng, and 1 protocol-regression; environment-gated tests ignored).
- `cargo clippy --all-targets --locked --manifest-path capture-agent/Cargo.toml -- -D warnings`: passed.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: passed.
- `git diff --check`: passed.
- `cargo fmt --manifest-path capture-agent/Cargo.toml -- --check`: reports existing formatting differences in untouched code; no broad reformat was applied.

## JAM-250 — CI job timeouts and bounded apt retries (2026-10-08)

In `.worktrees/ci-job-timeouts-apt-retry` on `jamesmbrownjr/jam-250-p3-ci-add-job-timeouts-and-an-apt-get-retry-so-a-hung-runner`.

- `python3` PyYAML validation: parsed `.github/workflows/ci.yml`; confirmed all four jobs have timeouts and both apt steps contain per-command 120-second bounds, apt acquisition retries, and exactly three outer attempts.
- `bash -n` on all 27 workflow `run` blocks: passed.
- `git diff --check`: passed.
- Independent `codex review --uncommitted`: no actionable findings.
- Initial temporary unreachable-mirror PR probe (run 37805550567, commit 3c2def0) did not trigger retries because apt-get update returned success despite the unreachable source; this revealed that apt update's partial-error default must be overridden.
- Added `apt-get update --error-on=any` so any repository error enters the bounded retry loop.
- Temporary unreachable-mirror probe (run 37806849918, commit `eb11e33`) failed as intended after logging all three attempts; `apt-get update` rejected the unreachable source each time. The install step completed in about 24 seconds, well below its 120-second per-command limit. The test-only change was removed with revert commit `77542d3`; this probe run is expectedly red and the restored PR head requires a fresh green run.

## JAM-168 — reassembled L7 field offsets (2026-10-08)

In `.worktrees/p2-keep-reassembled-l7-field-offsets-tied-to-packet-bytes`.

- RED: split ClientHello regression failed before the fix because the SNI range exceeded the completing physical segment payload.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml packet_fields_ -- --nocapture`: passed (2 focused regressions: split and unsplit ClientHello).
- `cargo test --locked --manifest-path capture-agent/Cargo.toml`: passed (371 library, 81 binary, 12 control-auth, 2 no-disk, 4 pcapng, 1 protocol-regression; 9 ignored).
- `cargo clippy --locked --manifest-path capture-agent/Cargo.toml --all-targets -- -D warnings`: passed.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: passed.
- `git diff --check`: passed.
- `cargo fmt --manifest-path capture-agent/Cargo.toml -- --check`: reports existing formatting differences across unrelated Rust files; a broad rustfmt pass was reverted to avoid unrelated churn.
- Independent `codex review --uncommitted`: no blocking findings.

## JAM-204 — TLS 1.3 record-layer decryption

- `cargo test --locked --manifest-path capture-agent/Cargo.toml -- --test-threads=1`: passed (366 library tests, 77 binary tests, 12 control-auth tests, 2 no-disk tests, 4 pcapng integration tests, 1 protocol regression; 9 environment-gated live-capture/replay tests ignored by default). A parallel run hit an existing `control_auth::Fixture::new` temp-name collision (`AlreadyExists`); serialized run passed.
- Focused `cargo test --locked --manifest-path capture-agent/Cargo.toml http2::tests`: passed (10 tests), including immediate release of buffer and HPACK state on sequence gaps, oversized frames, and malformed HPACK after dynamic insertion.
- `cargo test --locked --manifest-path capture-agent/vendor/fluke-hpack/Cargo.toml`: passed (59 unit tests, 6 doc tests), including owned Cow scrubbing and dynamic-table cleanup.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml --test no_disk_write_invariant`: passed (2 tests).
- `cargo clippy --all-targets --locked --manifest-path capture-agent/Cargo.toml -- -D warnings`: passed after final cleanup fixes.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: passed after final cleanup fixes.
- `cargo +nightly fuzz run tls_record_stream -- -runs=1000`: passed (1,000 runs, no crash).
- `npx vitest run --maxWorkers=1 --no-file-parallelism`: passed (82 files, 602 tests). Two standard parallel runs hit an existing `ENOTEMPTY` cleanup race in `lib/__tests__/enrichment-client.test.ts`; the test file passed alone and the serial full suite passed.
- `npm run lint`: passed.
- After PR #276's first CI run caught three stale `DecryptedPayloadSegment` fixtures missing the newly required `direction`, updated those fixtures in commit `07ac312`; `npx tsc --noEmit` and `npx vitest run lib/__tests__/packet-stream-decrypted.test.tsx` passed (4 tests). Refreshed PR checks are running.
- CodeQL then flagged the nonce unit test's fixed `[0xAA; 12]` input as a hard-coded cryptographic IV. Changed the deterministic test input to runtime-generated bytes without altering production logic; the focused `tls_decrypt::tests::record_nonce_xors_the_sequence_number_into_the_final_eight_iv_bytes` test passes. Refreshed checks are pending.
- `rustfmt --check --edition 2021` on the five touched TLS/HPACK Rust files and `git diff --check`: passed.
- The ignored live capture and fixed-port replay tests were not run in this verification pass.

## JAM-189 — replay flow-aging clock

- Regression-first evidence: the first test version incorrectly swept before re-observation; independent review reproduced the production ordering and found the stale tuple was refreshed before the periodic sweep. The corrected test initially failed because the close-id result field was absent. Now replay-specific `FlowTable::observe_replay` expires just the matching stale flow before updating it, returns its close ID, and the capture loop emits `ConnectionClosed`; live observation retains periodic-only eviction. The corrected test observes the same UDP tuple 60.001 seconds later without an intervening sweep and verifies one idle eviction plus two total flows, while a live-path test verifies no arrival-time expiry.
- `cargo build --release --locked`: passed.
- After rebasing onto current main and fixing the replay snapshot race, `cargo test --locked` passed (339 library tests, 67 main tests, 19 enabled integration tests; 5 privileged live-capture tests and 2 exclusive-port replay tests ignored by default). The 60.001-second tuple-reuse regression now exercises `with_flow_observation`, which updates the flow table and publishes its replay clock under the same mutex.
- `cargo build --release --locked`: passed after the replay snapshot race fix.
- `cargo clippy --all-targets --locked -- -D warnings`: passed after rebase and replay snapshot race fix.
- `git diff --check`: passed.
- Independent review follow-up: the reported physical-fragment close-ID path is unreachable because current IPv4 fragments carry no ports and cannot independently address a flow. A proposed >24-hour clock guard was removed after review showed it corrupts valid long-gap replay; far-future timestamp handling is explicitly tracked as out-of-scope JAM-190. A replay snapshot race was fixed by publishing and reading the replay clock under the flow-table mutex with packet observations and snapshot counters. Replay EOF behavior is documented: the agent/emitter remain alive, replay time stops, and final flows stay visible until restart.
- `cargo fmt --manifest-path capture-agent/Cargo.toml --check` does not pass on the existing crate baseline; it reports formatting differences across numerous untouched files (including existing `main.rs` content). No crate-wide formatting was applied to avoid unrelated changes. New/changed lines were manually aligned with rustfmt output.

## JAM-184 — verified 2026-10-05, independent review fix verified

Commands run in `.worktrees/capture-agent-control-token` (Rust in its capture-agent subdirectory or with --manifest-path).

- Initial credential tests failed on missing modules/contracts; high-bit credential regression then failed because Node ASCII decoding masked non-ASCII bytes. Switched to byte-preserving latin1 validation; 14 credential/ACK-shape tests pass.
- Relay pre-ACK regression failed with isConnected:true, expected false. Auth-first/no controls until ACK, rejection/rotation/buffer reset/old callbacks and every ACK split boundary now pass. TCP tests required sandbox escalation.
- Actual unsafe-file startup regression failed because its diagnostic lacked the configured path; now exits non-zero before accepting, preserves the unsafe file and names its path without contents.
- Playwright smoke failed on the visible disconnected banner before fake-server authentication; passed after the fixture handshake migration.
- `cargo test --locked`: 419 passed, 8 ignored, including 12 credential/admission/framing/deadline tests.
- `cargo test --locked --test live_loopback -- --ignored --test-threads=1`: all 5 passed, including actual rejection without feed/file side effects, 16 pending/64 authenticated bounds, existing-session service under pending saturation, failed-second-bind preservation, strict post-auth HTTP rejection and unsafe publication. Existing fixtures first failed on Linux lo naming on macOS; tests now select lo0 on macOS and lo on Linux.
- `cargo test --locked --test replay_compatibility -- --ignored --test-threads=1`: passed, 3 scenarios with authenticated observers.
- `cargo test --locked --test replay_truncation -- --ignored --test-threads=1`: passed, 8 scenarios with isolated credential paths.
- `cargo build --release --locked` and `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `npx vitest run`: 82 files, 600 tests passed.
- `npx tsc --noEmit`, `npm run lint`, `npm run build`: passed. Build retains existing Next middleware/Edge-runtime warnings; no new dependency/config changes.
- `npx playwright test`: 1 actual Chromium smoke passed through authenticated fake TCP agent → real relay/SSE → browser and control return path.
- `/private/tmp/jam184-audit-tools/bin/cargo-audit audit --file capture-agent/Cargo.lock`: clean, 70 dependencies scanned. `npm audit --json` plus `.github/scripts/check-npm-audit.mjs`: only existing allowlisted GHSA-vfj7-8cjw-p6xm.
- Independent whole-branch code/security review found one Important leak through live loopback packet/capture output. Two new full/split-auth and fragment exclusion tests failed; actual recording test failed on raw credential persistence. Fixed by early live endpoint/fragment exclusion, documented narrow omission, preserving replay and unrelated traffic. Two exclusion tests and actual raw-recording regression now pass; final default Rust suite (419), all 5 live tests, both replay suites, release/clippy and full Vitest (600) rerun green. No Critical or Minor findings; reviewed Important finding fixed in one RED→GREEN pass.

James approved temporary agent stop/restart; original main-checkout agent restored again after final verification as PID32578 on en0/default filter/snaplen, no recording active. No token contents printed. No privileged foreign-UID file fixture was available; actual current-UID/mode/type/link/symlink cases were exercised, while foreign-UID rejection remains implemented and subject to review. No new fuzz target/parser files requiring existing fuzz commands changed.

## JAM-194 — verified 2026-10-05

Commands ran in `.worktrees/third-party-pcapng-replay`, with `--manifest-path capture-agent/Cargo.toml` where applicable.

- Pre-fix native RAW DLT mapping test failed (None versus Raw); malformed-tail test failed because source returned EOF. Reader mixed-endian regression failed on bogus little-endian length 469762048.
- `cargo test --locked`: 405 passed, 6 ignored. Includes per-source link type, timestamp and decoded-IP checks across mixed sections, native classic RAW and malformed replay errors; pcapng suite has 34 tests.
- `cargo build --release --locked`: passed.
- `cargo clippy --all-targets --locked -- -D warnings`: passed, rerun after final reader tests.
- `cargo test --locked --test replay_compatibility --test replay_truncation -- --ignored --test-threads=1`: passed both tests, three JAM-194 binary scenarios plus eight JAM-174 cases. Loopback bind needed sandbox escalation; no existing agent was stopped.
- Negative control: temporarily forcing every frame through the startup link type failed binary compatibility exactly on missing raw/loopback flows (only port3001 observed, expected3001/3002/3003). Restored code and reran both binary tests green.
- `cargo +nightly fuzz run pcapng_reader -- -max_total_time=40 -rss_limit_mb=512`: seeded mixed-section reader fuzz passed 1,150,653 executions in41s; no crashes. Existing target unchanged.
- `git diff --check`: passed.
- Review follow-up: retry now clears a stale rejection; the test verifies a fresh rejection renders again. Focused suite: 12 passed; standard full suite rerun: 82 files / 601 passed. An intermediate concurrent full run had an `ENOTEMPTY` cleanup error in an unrelated enrichment test; a single-worker run exposed existing `ECONNRESET` from the unrelated WHOIS timeout test server. The subsequent standard full run was clean.
- Independent correctness and security reviews found no introduced issues. Reviewers reran reader/source tests; binary validation was run by implementer.

No live capture exercised. Timestamp offsets, FCS stripping and interface-address fallback remain excluded follow-ups; Simple Packet and obsolete Packet blocks fail explicitly.

## JAM-174 — verified 2026-10-05

Commands ran in `.worktrees/replay-capture-truncation/capture-agent`.

| Command | Result |
|---|---|
| Baseline `cargo test --locked` | Passed before edits. |
| Pre-fix `cargo test --locked --test replay_truncation` | Failed as expected: small-snaplen pcapng replay emitted 0 warnings, expected 1. |
| `cargo test --locked` | 392 passed, 5 ignored (existing 1 reassembly + 3 live-loopback, and new opt-in binary replay). Includes real-file pcap/pcapng source metadata and truncation count tests, boundary original lengths, and TCP gap attribution. |
| `cargo build --release --locked` | Passed. |
| `cargo clippy --all-targets --locked -- -D warnings` | Passed after all test additions. |
| `cargo +nightly fuzz run pcapng_reader -- -max_total_time=40` | Passed: 1,403,207 executions in 41s. |
| `cargo +nightly fuzz run pcapng_reader /private/tmp/jam174-pcapng-corpus -- -max_total_time=30` | Passed: 1,094,427 executions in 31s, seeded with valid EPBs and original lengths 0/4/128/u32::MAX. |
| `git diff --check` | Passed. |
| Earlier post-fix binary replay attempts | NOT a pass: sandbox denied loopback bind; unsandboxed retry found port 9990 occupied by PID 94514. Truncation warning appeared, but replay did not finish. |

Final verification after James approved resuming on 2026-10-05:

- `cargo test --locked --test replay_truncation -- --ignored`: passed (one test, eight scenarios across pcapng/classic-pcap; actual binary startup, once-only warning, decodable/unparseable cuts, and no warning for complete frames).
- `cargo test --locked` rerun: 392 passed, 5 ignored.
- `cargo clippy --all-targets --locked -- -D warnings` rerun: passed.
- The old agent had already exited; no process needed to be stopped or restarted. Test child agents were cleaned up.
- A classic raw-IP fixture first reproduced a separate macOS DLT12/101 startup mapping failure, recorded on JAM-194. The final truncation fixtures declare Ethernet1 and use Ethernet frames; this test-only change passed independent review.

Publication checks rerun on 2026-10-05: release build, default suite (392 passed, 5 ignored), clippy and opt-in binary replay (eight scenarios) all passed. Independent security review found no introduced issues and reran three focused tests successfully.

Independent review: no remaining findings. No live capture exercised for this change.


# Security review fixes JAM-175 to JAM-179 — verified 2026-10-04

Each fix ran in its own `.worktrees/<slug>` worktree; changed tests failed before the fix and pass after.

| Issue / PR | Command | Result |
|---|---|---|
| JAM-175 / #247 | `cargo test --locked --test live_loopback -- --ignored --test-threads=1` (as root) | 3/3 passed; the new cross-protocol test failed against the unpatched loop (`start_capture_file` from an HTTP body ran). |
| JAM-175 / #247 | `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo build --release --locked` | Passed (204 lib tests). |
| JAM-176 / #248 | `npx vitest run` + manual `next start` Host probes | 522 tests passed; a foreign Host got 421 on `/`, `/api/control`, `/api/stream`. |
| JAM-177 / #249 | `npx vitest run` | 504 tests passed. |
| JAM-178 / #250 | `npx vitest run` | 504 tests passed. |
| JAM-179 | `npx vitest run` | 509 tests passed. |
| all web PRs | `npm run lint`, `npx tsc --noEmit` | Passed. |

# JAM-27 — verified 2026-09-28

All local commands ran in `.worktrees/offline-name-resolution-mac-vendor-oui-lookup-and-port-service-names`.

| Command | Result |
|---|---|
| `npx vitest run lib/__tests__/mac-vendor.test.ts lib/__tests__/packet-stream-mac-vendor.test.tsx` | 3 targeted tests passed; resolver test asserts no `fetch` calls. |
| `npx vitest run` | 501 tests passed across 75 files. |
| `npx tsc --noEmit` | Passed. |
| `npm run lint` | Passed. |
| `cargo test --locked common_service_ports_are_named_without_network_lookups` | Passed. |
| `cargo test --locked` | Passed; privileged live-loopback tests are ignored by default. |
| `cargo clippy --all-targets --locked -- -D warnings` | Passed. |
| `cargo build --release --locked` | Passed. |
| `git diff --check` | Passed. |

## JAM-164 — verified 2026-09-28

All local commands ran in `.worktrees/live-pcap-per-packet-layer-field-is-hardcoded-to-4-breaking`.

| Command | Result |
|---|---|
| `cargo test --locked packet_osi_layer` | 2 targeted Rust tests passed. |
| `cargo test --locked` | Passed: 202 library tests, 53 binary tests, 6 integration tests; 2 privileged live-loopback tests ignored by default. |
| `cargo clippy --all-targets --locked -- -D warnings` | Passed. |
| `cargo build --release --locked` | Passed. |
| `npx vitest run lib/__tests__/packet-stream-layer-filter.test.tsx` | 1 component test passed. |
| `npx vitest run` | 498 tests passed across 73 files. |
| `npm run lint` | Passed. |
| `npx tsc --noEmit` | Passed. |
| `git diff --check` | Passed. |
| `codex review --uncommitted` and `codex review --commit 8257fca` | No actionable findings. |

PR #240's CI also passed Rust, Web, Playwright E2E, fuzz targets, and all CodeQL analyses. Verify the live checks again before merge.

## JAM-16 — verified 2026-09-28

2026-09-28, in `.worktrees/stream-reassembly-ip-fragments-and-tcp-segments` (branch `jamesmbrownjr/jam-16-stream-reassembly-ip-fragments-and-tcp-segments`, based on `main` at `3140d89d`), for JAM-16 (stream reassembly: IP fragments and TCP segments). Commands below were run twice independently — once by the implementing agent, once by the reviewing session — with matching results.

### Rust (`capture-agent/`)

| Command | Result |
| --- | --- |
| `cargo build --release --locked` | PASS — clean release build |
| `cargo test --locked` | PASS — 259 lib tests + 51 main-bin tests + 2 no_disk_write_invariant + 3 pcapng_roundtrip + 1 protocol_regression = 316 passing, 0 failed, 3 ignored (2 live_loopback need `CAP_NET_RAW`, 1 pre-existing) |
| `cargo clippy --all-targets --locked -- -D warnings` | PASS — zero warnings |
| `cargo +nightly fuzz run stream_reassembly -- -max_total_time=45` | PASS — two independent runs (421,330 and 199,510 executions), no crash, no cap-assertion failure |

New: `capture-agent/src/reassembly.rs` (IP fragment + TCP segment reassemblers, 38 tests), `capture-agent/fuzz/fuzz_targets/stream_reassembly.rs` (new fuzz target, wired into `.github/workflows/ci.yml`'s fuzz job and its path filter). Modified: `parse.rs` (+`ip_declared_payload_len`, `ip_fragment` fields, 7 new tests), `l7.rs` (desegmentation hand-off `sniff_l7_desegmenting`/`L7Sniff`, 11 new tests, plus a truncated-start-line fix to `sniff_http`/`sniff_http_response` — see Decisions/Handoff below), `flow.rs` (`FlowTable::key_for` made public), `fields.rs`/`main.rs` (wiring + snap-length-truncation attribution).

### TypeScript / Web

| Command | Result |
| --- | --- |
| `npx vitest run` | PASS — 72 files, 497/497 tests (no wire/type change — confirms no TS-visible regression) |

No `lib/types.ts` or `docs/wire-protocol.md` change; reassembly is internal to the capture agent (see spec's Deferred section for the wire-visible-status follow-up).

### Security Review

Manual review by the implementing agent (the `security-review` skill's own harness produced an empty diff in that context) plus the fuzz run above. Two robustness issues found and fixed during that review (an `unwrap_or` decoupled from its invariant; an unbounded printable-ASCII scan, now capped at 2048 bytes).

An independent security-review pass by the orchestrating session (on the actual pushed PR diff) then found a real, concrete Medium-High severity bug: `TcpStream::rebase`'s only guard was `shift > MAX_TCP_STREAM_BYTES`, not `shift + already-held bytes`, so a crafted backward-sequence segment could silently truncate away already-filled (first-seen) bytes and their `filled` markers — voiding the documented first-seen-wins guarantee for the truncated range, since a later segment could then write different content there without being counted as a conflict. Reproduced with a failing regression test first (`a_backward_shift_that_would_truncate_already_held_bytes_is_rejected_not_silently_evicted`), then fixed by checking `shift + stream.data.len()` against the cap instead of `shift` alone. Re-verified after the fix: full test suite green (316 passing, +1 for the regression test), clippy clean, fuzz re-run 45s / 179,169 executions with no crash.

### Known Limits

- Live capture against a real interface was not exercised for this task (no `CAP_NET_RAW` in this environment); reassembly correctness is established by the unit/fuzz suite, not a live run.
- A pre-existing, unrelated bug was found in the course of this work: `parse_packet` returns `None` (not a partial parse) for any frame shorter than its declared IP header length, so a narrowed `snaplen` currently causes affected frames to disappear entirely rather than show as truncated. Documented on `ReassemblyStatus` rather than silently assumed fixed; not in JAM-16's scope to fix the root cause. See task contract Handoff for tracker follow-up.

## JAM-166 — verified 2026-10-03

Fix for PR #239 review finding #2 (reconstructed transport identity lost for flow tracking), merged via PR #242 into the JAM-16 branch as commit `1dd1999`. Verified independently in `.worktrees/preserve-reconstructed-transport-identity` before merge (`cargo test --locked` 318 passed/0 failed/2 ignored, clippy clean).

## Post-rebase re-verification — 2026-10-03

Rebased the JAM-16 branch onto `main` at `539f055` to clear PR #239's merge conflict. The rebase produced a **clean-but-wrong merge** in `capture-agent/src/main.rs`'s `use capture_agent::{...}` block: it silently dropped the `l7` import (still needed by `packet_osi_layer`'s `l7::L7Info` reference) because this branch's own commit removed the only other usage (`l7::sniff_l7`, replaced by the reassembler) in the same import list, and `origin/main` had reordered that same hunk — `cargo build` failed with `error[E0433]: cannot find module or crate l7`, not a silent `git rebase` success. Fixed by re-adding `l7` to the import list; no other changes needed.

| Command | Result |
| --- | --- |
| `cargo build --release --locked` | PASS — clean release build |
| `cargo test --locked` | PASS — 261 lib + 53 main-bin + 0/2 ignored (live-loopback) + 2 no_disk_write + 3 pcapng + 1 protocol_regression = 320 passed, 0 failed, 3 ignored |
| `cargo clippy --all-targets --locked -- -D warnings` | PASS — zero warnings |

Remaining PR #239 review findings (JAM-169 `[P1]`, JAM-167/168/170 `[P2]`) are not yet fixed — see `HANDOFF.md`.

## JAM-193 — verified 2026-10-05

Commands run in `.worktrees/p2-capture_file_error-sse-event-has-no-ui-handler-rejected`.

- New rejected `start_capture_file` UI test failed before implementation because `capture_file_error` had no handler; passed after adding the SSE state and dismissible banner.
- `npx vitest run lib/__tests__/page-command-bar-capture.test.tsx`: 12 passed.
- `npx vitest run`: 82 files, 601 tests passed.
- `npm run lint`: passed with warnings denied.
- `npm run build`: passed. Existing Next.js middleware deprecation and Edge Runtime `process.cwd` warnings remain.
- `git diff --check`: passed.

## JAM-198 — verified 2026-10-06

In `.worktrees/npm-audit-source-map-js`, updated only the `node_modules/source-map-js` lock entry from 1.2.1 to patched 1.2.2 (existing ranges already accept it). GitHub Advisory Database confirms versions `<1.2.2` are affected by GHSA-68fv-2mgg-jv7q.

- `npm update source-map-js --package-lock-only --ignore-scripts`: passed; lock resolves 1.2.2.
- `npm audit --json`: reports no `source-map-js` advisory after the update. The command exits 1 for the repository's existing allowlisted GHSA-vfj7-8cjw-p6xm; `node .github/scripts/check-npm-audit.mjs /private/tmp/jam198-audit-after.json` passes with only that allowlisted advisory.
- `npm run lint`: passed.
- `npm run build`: passed, with existing middleware deprecation and Edge Runtime `process.cwd` warnings.
- `npx vitest run`: 82 files and 601 tests passed.
- `git diff --check`: passed.

## JAM-199 — verified 2026-10-06

In `.worktrees/npm-audit-sharp`, updated the existing Next.js optional `sharp` resolution from 0.35.4 to patched 0.35.5 using the existing `^0.35.4` range. `npm ls sharp --all` reports `next@16.3.8 -> sharp@0.35.5`.

- `npm update sharp --package-lock-only --ignore-scripts --cache /private/tmp/jam199-npm-cache`: passed; sharp and its platform packages resolve to 0.35.5, with libvips packages at 1.3.4.
- `npm ci --ignore-scripts --cache /private/tmp/jam199-npm-cache`: passed.
- `npm audit --json`: still reports five high advisories across packages in the existing `braces` chain, plus two moderate advisories; no sharp advisory remains. `node .github/scripts/check-npm-audit.mjs /private/tmp/jam199-audit.json`: passed, only the existing allowlisted GHSA-vfj7-8cjw-p6xm.
- `npm run lint`: passed.
- `npm run build`: passed with the existing middleware deprecation warning.
- `npx vitest run`: 82 files, 601 tests passed.
- `git diff --check`: passed.
- Advisory grace-window decision: keep high/critical advisories as immediate blockers when a patched dependency is available. This fix was available within Next.js's current declared range; a grace period would knowingly leave a fixable high-risk dependency in place and delay unrelated remediation only until the audit update lands.
- PR #272 (`0f186b1`): all GitHub checks passed, including Web (Next.js), CodeQL, Rust analysis, E2E, fuzz, and Snyk; merged as `b4744a8`. PR #271 is being updated to the merged main base and needs fresh CI.

## JAM-170 — verified 2026-10-06

Worktree: `.worktrees/reassembly-coverage-memory-accounting`.

- RED: `cargo test --locked memory_budget_counts_data_and_coverage_capacities -- --nocapture` failed both new tests as expected: fragment accounting was 65,535 vs 131,070 allocated capacity bytes; TCP was 16,384 vs 32,768.
- `cargo test --locked`: 338 library, 65 binary, 12 control-auth, 2 disk-invariant, 4 pcapng, and 1 protocol-regression tests passed; 8 ignored.
- `cargo build --release --locked` and `cargo clippy --all-targets --locked -- -D warnings` passed.
- `cargo +nightly fuzz run stream_reassembly -- -max_total_time=40`: 243,992 runs in 41 seconds; after restoring the per-direction invariant, the 20-second run passed 106,628 runs.
- `git diff --check`: passed. PR #269 is rebased/merged with the JAM-198 main commit; CI rerun is pending.

## JAM-167 — verified locally 2026-10-06

In `.worktrees/feed-fragment-reassembled-tcp`.

- RED: `cargo test --locked tcp_segment_rebuilt_from_ip_fragments_continues_with_a_later_tcp_segment -- --nocapture` failed because the later ordinary segment produced `L7Info::None` instead of completing HTTP.
- `cargo test --locked`: 338 library + 65 binary + 12 control-auth + 2 disk-invariant + 4 pcapng + 1 protocol-regression tests passed; 8 ignored.
- `cargo clippy --all-targets --locked -- -D warnings`: passed.
- `cargo build --release --locked`: passed.
- `git diff --check`: passed.
- `cargo fmt --all -- --check`: reports extensive formatting differences in untouched existing Rust files; this is not a CI step. New code was formatted to rustfmt's output by inspection.

## JAM-189 replay binary follow-up — verified 2026-10-07

In `.worktrees/flow-table-replay-clock`, added an opt-in authenticated binary replay test using a classic-pcap fixture with the same UDP tuple at capture times 61 seconds apart. It checks a connection snapshot observed after replay EOF contains only one packet's bytes after the stale flow is replaced.

- Negative control: temporarily routed replay packets through the live `observe` path; the binary test failed as intended (142 accumulated bytes vs. the expected 71). Restored the production path afterward.
- `cargo test --locked --test replay_compatibility -- --ignored`: 2 passed under Cargo's default parallel runner; the fixed-port tests now share a mutex, and the new test waits for replay EOF before asserting its final snapshot.
- `cargo test --locked`: 339 library + 67 binary + 12 control-auth + 2 disk-invariant + 4 pcapng + 1 protocol-regression tests passed; 8 ignored.
- `cargo build --release --locked`: passed.
- `cargo clippy --all-targets --locked -- -D warnings`: passed.
- `git diff --check`: passed.

## JAM-203 — replay capture-time timestamps (2026-10-07)

In `.worktrees/replay-capture-time-timestamps`. The focused binary replay regression checks capture timestamps at fast and realtime speeds for findings and transaction outcomes, checks an emitted packet timestamp, and verifies packet/finding IDs remain unique. The fast-speed packet event is intentionally rate-limited, so packet timestamp is asserted in realtime only; `relativeTimeMs` remains agent elapsed time.

- `cargo test --locked --bin capture-agent unanswered_finding_timestamp_uses_the_expiry_capture_time`: passed (1 test).
- `cargo test --locked --test replay_compatibility replay_packet_and_unanswered_timestamps_are_capture_time_at_both_speeds -- --ignored --test-threads=1`: passed (1 test; 9.33s). An initial sandbox attempt could not bind `127.0.0.1:9990` (`Operation not permitted`); the same command passed when rerun with local-network permission.
- `cargo test --locked`: passed (339 library, 68 binary, 12 control-auth, 2 disk-invariant, 4 pcapng, 1 protocol-regression; 9 ignored).
- `cargo build --release --locked`: passed.
- `cargo clippy --all-targets --locked -- -D warnings`: passed.
- `git diff --check`: passed.
- `cargo fmt --check`: not clean because rustfmt reports extensive pre-existing differences across unrelated Rust files; no repository-wide formatting was applied.
- Independent Codex and Claude Code code/security reviews of the worktree diff: no blocking findings. Documented the `u64::MAX` microsecond saturation edge noted by Claude; no timer clamp was added (JAM-190 scope).

## JAM-204 TLS record-layer review fixes — 2026-10-08

In `.worktrees/tls-decrypt-record-layer` on `jamesmbrownjr/jam-204-tls-decrypt-record-layer`.

- `cargo test --locked --manifest-path capture-agent/Cargo.toml -- --test-threads=1`: passed (370 library, 81 binary, 12 control-auth, 2 no-disk, 4 pcapng, and 1 protocol-regression tests; 11 ignored across live/opt-in suites).
- `cargo test --locked --manifest-path capture-agent/vendor/fluke-hpack/Cargo.toml`: passed (59 unit + 6 doc tests).
- `npx vitest run --maxWorkers=1 --no-file-parallelism`: passed (82 files, 602 tests).
- `npx tsc --noEmit` and `npm run lint`: passed.
- `cargo clippy --locked --manifest-path capture-agent/Cargo.toml --all-targets -- -D warnings`: passed after replacing needless references and aliasing the derived key/IV tuple.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: passed.
- `rustfmt --edition 2021 --check --config skip_children=true` on the five changed Rust source files and `git diff --check`: passed. Rustfmt without `skip_children` reports pre-existing formatting in the nested third-party capture fixture; that unrelated fixture was not changed.
- Added regressions for plaintext sequence advancement, late-key replay before expiry, ring-budget accounting/eviction, header-string zeroization, bounded key-log polling and newline handling, and oversized handshake rejection. Focused module tests and full Rust suite passed.
- CI/security review on the newly pushed PR head remains pending.

## JAM-173 packet-event builder follow-up — verified 2026-10-08

In `.worktrees/fragment-packet-event-builder-test` on `jamesmbrownjr/jam-173-fragment-packet-event-builder-test`. Extracted the capture loop's `PacketJson` construction into `build_packet_json`; the two-fragment DNS regression now calls the same builder and asserts the returned event is layer 3 / `OTHER` with the physical fragment's `:0` endpoints and no `dns.*` fields.

- RED: the updated focused test failed to compile because `build_packet_json` did not exist; after extraction it passed.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml`: passed (371 library tests, 82 binary tests, 12 control-auth, 2 no-disk, 4 pcapng, and 1 protocol-regression; live/replay integration cases ignored as configured).
- `cargo test --locked --manifest-path capture-agent/Cargo.toml a_tls_client_hello_split_across_two_segments_decodes_once_rejoined`: passed.
- `cargo test --locked --manifest-path capture-agent/Cargo.toml packet_fields_keep_sni_range_for_unsplit_client_hello`: passed.
- `cargo clippy --all-targets --locked --manifest-path capture-agent/Cargo.toml -- -D warnings`: passed.
- `cargo build --release --locked --manifest-path capture-agent/Cargo.toml`: passed.
- `git diff --check`: passed.
- PR and CI review are pending.


## JAM-255 architecture spike — 2026-10-13

Documentation and measurement evidence only; source baseline `fce195e0d87dac6fb3d14cec5b459ab3b7efc141`. Three original synthetic runs (60k/600k/6m packets) retained with hashes/methodology in `docs/superpowers/specs/2026-10-11-local-query-service-measurements.md` and raw JSON. No production capacity or worker enforcement claim.

- Evidence validation: raw-copy/harness hashes, deterministic counts, source-size/import math, p50/p95/max, cancellation flags and all 4096 template checksums pass; Markdown local links resolve. No fresh performance or database integrity run.
- Focused seven-file Vitest security/filter command in measurement record: 88 passed.
- `cargo test --locked --test no_disk_write_invariant --test pcapng_roundtrip`: 6 passed.
- `cargo test --locked -- --test-threads=1`: 487 passed, 10 ignored (live privileges/fixed-port opt-ins not run).
- `npx vitest run --maxWorkers=1` and `npx vitest run`: both exit 1 despite 82 files/602 assertions passing, due to unhandled `read ECONNRESET` in `enrichment-whois-client.test.ts`. Focused `npx vitest run lib/__tests__/enrichment-whois-client.test.ts --maxWorkers=1` reproduces the error with 6 passing assertions. Full TypeScript is not green.
- Read-only diagnosis: fixture accepted sockets lack an error listener; client has one. A loopback Node timeout probe (approved after sandbox EPERM) did not reproduce the error. Root cause not conclusively established; no out-of-scope fix applied.
- Independent source/security/evidence review: missing plaintext-at-rest disclosure fixed and re-review found no remaining issues. Claude Code cross-review pending.
- `git diff --check` and final scope/link checks pass. No commit, push, PR, service, dependency or recording-policy change.

JAM-255 review delta: Claude's three MUST items addressed without changing scope: corrected retained evidence links and explicit non-reproducibility from a clean clone; measured-cost quota/rate arithmetic and high-rate selection/rollup follow-up; admin installation cost and same-user sandbox comparison with explicit deny-case proof. Two SHOULD items documented (unmeasured post-load indexing; high-cardinality risk). Independent delta review verified numbers and found only a contradictory OS-identity requirement sentence; qualified it to the recommended path. Re-review requested from Claude. JAM-18/19/117 received the high-rate consequence update.

JAM-255 cross-review checked on 2026-10-13: Claude approved the corrected record at 11:50 EDT (Slack `1791906618.440619`), resolving all three MUST items and accepting both SHOULD responses. Verified those corrections in the current files; no new test run was needed for this review-state update. Optional harness attachment to Linear remains unapproved/not performed. Local Vitest error is reported separately as JAM-261; full local TS validation remains non-green.

JAM-255 publication continuation: James authorized finishing the reviewed spike on 2026-10-13. No production changes were added. Final evidence, local-link, whitespace, JSON and owned-file checks plus `git diff --check` are rerun before commit; local suites above are retained as executed evidence, with JAM-261's full-Vitest failure disclosed. PR CI/review will supply publication checks.

JAM-21 Task 5 (endpoint observed name): `npx vitest run` 667 passed, `npm run lint`, `npx tsc --noEmit`, `npm run test:e2e` clean. Acceptance check run unprivileged (user in `access_bpf`, no sudo): generated a classic pcap (DNS A query/response for a one-off `jam21-sentinel-<hex>.example` -> 198.51.100.77, then TCP SYN/SYN-ACK/ACK to it), replayed it through the release agent (`REPLAY_FILE`, default config, 127.0.0.1) and a `next dev` relay. `/api/stream` carried `"observedName":"jam21-sentinel-...example"` in `endpoint_update`, and Playwright (Chromium) rendered the Hosts row with the name and `title="Learned from observed DNS"`. During replay `lsof -i` on agent and relay showed only 127.0.0.1 sockets. `tcpdump -n -i en0 -w ... 'port 53 or port 43 or host 198.51.100.77'` (en0 only, the default-route interface; utun/awdl not captured) captured 116 packets over about 110 s, including the control `dig` queries for example.org and example.net, and zero packets contained the sentinel, went to/from 198.51.100.77, or used port 43. Limits: one interface, single short replay; capture files deleted, not committed.

JAM-21 final, rebased on main `023cc1a` (2026-11-06, macOS): `cargo test --no-fail-fast` passes (lib 499, bin 90), clippy `-D warnings`, `npx vitest run` 85 files / 675 tests, `npm run lint`, `npx tsc --noEmit`, `npm run test:e2e` and `npm run build` pass. `cargo fmt --check` fails on `main` too (411 diffs) and is not a CI gate. Intermittent: `enrichment-client.test.ts` 15 s timeout under load, and `control_auth publication_rejects_unsafe_entries` failed once; neither recurred here.

JAM-21 after ADR-006 fixes (2026-11-06, macOS), code at `45cb1bb` on main `023cc1a`: `cargo test --no-fail-fast` passes (lib 524, bin 90), `non_ip_replay --ignored` 2 passed, clippy `-D warnings`, `npx vitest run` 86 files / 682 tests, lint, `tsc`, `test:e2e` and `build` pass. Evidence at `ee37851`, code unchanged since except comments: 24 of 24 UDP sentinel names reached `/api/stream` and the rendered row with its `DNS` tag, and the DNS over TCP name was not learned. tcpdump on en0 caught 256 packets, 0 dropped, including control lookups; 0 sentinels, answered addresses or port 43 on any of 11 interfaces; the other 10 captured nothing, and no control lookup was routed over them. `lsof` showed loopback only. Fuzz, 600 s each: `l7_transactions` 3,741,616 runs, `stream_reassembly` 905,006 runs, no crash. Wrapping measured at 1440, 900 and 600 px in Chromium, Firefox and WebKit with no overlap; the 253-byte PTR name was injected by a loopback fake agent, the observed name came from the real agent.
