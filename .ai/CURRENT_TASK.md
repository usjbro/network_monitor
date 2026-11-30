# KAN-110 closeout — 2026-11-30

James approved the closeout in chat (2026-11-30, "all as recommended"): fix stale records, cover the both-local loopback fix in a browser, then move KAN-110 to Done. PR #363 merged as `3e0aef2` with every check passing, including the Linux capture fix (KAN-357, now Done).

- New real-agent browser tests: `e2e/follow-stream-real.spec.ts` "both endpoints local" replays the fixture with both endpoints in `REPLAY_LOCAL_ADDRS`, at fast speed and, with client and server addresses swapped, at realtime. Each asserts exactly one row per conversation, `clientIsLocal`, and request/response by handshake role. Both pass on macOS. Disabling the `flow.rs` both-local branch fails both; deriving roles from endpoint order in `follow.rs` fails the swapped case.
- Records corrected: `docs/feature-flags.md` (shipped, off by default, no LAN before KAN-105), the review's retention row (James's 2026-11-29 five-minute decision), a status line on the plan, `coordination/tasks/follow-stream.md` done.
- Source disagreement resolved: the earlier handoff below names four `kan-110__follow-stream-{relay,renderer,ui,docs}` gates; only `relay` existed, still awaiting approval. It was withdrawn as superseded by #363 (`follow-stream-current` gate).
- Out of scope, unchanged: Linux exact-fragment acceptance (excluded by James 2026-11-28); LAN enablement waits for KAN-105.

---

# PR #363 current-main reconciliation — 2026-11-30

Merged origin/main c6e799a (PR #362, enrichment test teardown) into the existing Follow Stream branch. The only conflicts were CURRENT_TASK, HANDOFF and TEST_STATUS; both branches' added records and the identical historical tails were preserved. Imported source/test files exactly match main; Follow Stream source remains byte-identical to bd1d6d4. Validation: 120 enrichment tests, TypeScript, Standing Rules sync and diff checks passed.

At bd1d6d4, remote Rust/Web/fuzz/CodeQL/Snyk passed; Codex code review had no findings. E2E failed at the Linux nondefault-port live step: no capture_config event before timeout, before positive-control payload checks. Capture config is queued to the capture thread, which processes it between blocking pcap reads. Linux libpcap can keep polling for packets despite its buffer timeout; quiet filtered capture is the leading hypothesis, not a reproduced root cause. The fixture discards agent stderr and does not identify which filter wait failed. No failure was suppressed and Linux acceptance remains out of scope locally.

Sonar reported B security rating on new code (requires A). The requested web link could not be read and installed sonar CLI reports Not authenticated. The sonar-list-issues skill requires integration setup consent before alternatives; that question is pending. No specific Sonar issue or fix is claimed yet.

---

# KAN-110 publication authorized — 2026-11-30

James explicitly instructed “commit, push, and open the PR” in live chat. Publish the full reviewed Tasks 4–7 implementation plus the macOS loopback and five-minute replay-expiry fixes from KAN-110-follow-stream-current. Remote main was verified at the existing base 2c119404f9c5e40e1b62a71be0b4eaa63fbb2a6f; no remote task branch or existing PR was found. This authorization supersedes earlier publication restrictions only; James retains merge control and Slack writes remain paused. Remote CI/security results are pending publication, not a local pass claim.

The production-generated next-env.d.ts compatibility reference is intentional for the new Pages API route; its imports use production .next/types paths, not dev output. No manifest/lockfile, webpack/flags, Caddy or decrypted store/export changes.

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

# KAN-110 Follow Stream Tasks 4–7 — local review (2026-11-27)

James authorized implementation, tests and documentation in this chat, then explicitly said “Approved claim task four through seven.” The four existing approved/delegated claims remain held at the coordination root; no claim was reset or taken over. No Slack mutations, commits, pushes, PR publication or merge are authorized or performed.

Current delivery: `/workspace/network-monitor-review/.worktrees/follow-stream-current`, branch `KAN-110-follow-stream-current`, base `2c119404f9c5e40e1b62a71be0b4eaa63fbb2a6f`, plus reviewable uncommitted changes. Original feature worktree at `a6db720` is preserved. Latest-main rollups, enrichment behavior and protected decrypted paths are retained. Jira KAN-110 remains In Progress; this is not a shipped or fully accepted feature.

Relay/API, safe text/hex rendering, bounded selected-flow UI/Save, reply zeroization coverage, integration fixtures and operator/wire/security documentation are implemented and independently reviewed. Current verification: 2,077 web tests; 1,004 Rust tests with 20 ignored; 11 production browser and 16 real-agent replay browser cases; tsc/lint/build/Clippy/release; six Python tests; 3,388 fuzz iterations in 31 seconds. The first Rust run had one startup connection failure; the full isolated rerun passed. See TEST_STATUS.md for actual attempts, logs and scope.

Remaining acceptance: privileged live recapture/default/nondefault/dual-stack/fragment/interface-switch matrix (host has no capture grants or sudo); full live operator walkthrough; explicit acceptance of the approved plan's replay-EOF retention limitation. No Aikido scanner is callable. Feature remains off by default; LAN enablement remains excluded pending KAN-105. Do not mark KAN-110 Done or release claims from these local results.

Next: review the local diff and HANDOFF.md; run the documented live acceptance on a suitably provisioned host and record explicit retention acceptance. Publication still requires James's applicable authorization.

---

# KAN-173 flaky enrichment-client tests (2026-11-27)

Approved under James's standing backlog instruction (KAN-319 merged as `2c11940`). Gate `kan-173__enrichment-client-flake`. Two causes, both in tests: the two /32-fallback tests waited up to 10 s of their 15 s limit for the production 3-10 s queue spacing, and test cleanup removed the data folder while a lookup or write was still running (a cached result goes out before its log entry, KAN-319), which recreated the folder or failed with ENOTEMPTY. `EnrichmentClient.idle()` now waits for running lookups and both write queues; a shared test helper drains every client before the folder is removed.

---

# KAN-319 a stalled query-log write (2026-11-26)

Approved under James's standing backlog instruction (KAN-322 merged as `73993b8`) and his chat answer "319: yes" to the three decisions recorded on the issue. Gate `kan-319__query-log-stall`. A cached result no longer waits for its log entry; at most 1,000 log writes are queued, beyond which cached-lookup entries are dropped and counted (entries for queries sent off the machine never are); `enrich clear` times out after 10 s with lookups off and its wipe still queued behind the stall; a stalled prune is logged and the skipped one runs once it finishes.

---

# KAN-322 wrong-shaped cache files (2026-11-26)

Approved under James's standing backlog instruction in chat (2026-11-26; KAN-317 merged as `ea27c77`). Gate `kan-322__cache-shape`. KAN-319 is next: James approved its three decisions in chat ("319: yes"), recorded on the issue. An ownership or GeoIP cache file that can't be read, can't be parsed or has the wrong shape, and any entry whose fields have the wrong types, is now a cache miss reported by count; no loaded entry stays fresh beyond its cache's TTL.

---

# KAN-317 enrich clear leaves nothing behind (2026-11-26)

Approved under James's standing backlog instruction in chat (2026-11-26: his merge of the previous PR approves the next issue end to end; KAN-318 merged as `34e4e0f`). Gate `kan-317__enrich-clear-complete`. `enrich clear` turns lookups off first, drops lookups already underway (nothing more sent, recorded or shown, including queued queries and registrar referrals), serializes cache writes, removes leftover temp files, and a failed clear returns 500, logs a code only and still leaves lookups off in the server and the UI. KAN-318 is Done.

---

# KAN-318 cached lookup with an unwritable query log (2026-11-25)

James approved KAN-318 in chat ("approve KAN-318, commit and push"; James merges) while Slack posts were paused; the gate record was written by hand. A cached result is shown even when its query-log entry cannot be written, that failure is reported once per outage, and enrichment errors give a code or name, never the address. KAN-321 and KAN-320 merged as `7a644b3` (#356) and are Done.

---

# KAN-321 and KAN-320 query-log retention (2026-11-25)

James approved gate `kan-321__query-log-retention` in chat (commit, push, PR; James merges). The query log is pruned when the server starts (`instrumentation.ts`) and six hours after each prune, in chunks; `append()` starts a new line after a cut-off one. KAN-316 merged as `214a2ef` (#355) and is Done.

---

# KAN-316 malformed query-log lines (2026-11-25)

James approved gate `kan-316__query-log-malformed` in chat (commit, push, PR; James merges). `prune()` drops and counts only lines without a readable date (James narrowed this in chat from the gate's full schema check); dated lines stay until they expire, and `EnrichmentClient` logs the count, or a failed prune's code or name. KAN-286 is Done (#352, #353). KAN-315 step one merged as `e643f73` (#354); its check is still open.

---

# KAN-315 IO graph timing test (2026-11-25)

James approved gate `kan-315__io-graph-timing` in chat (commit, push, PR; James merges). The chart formats x coordinates once for all series, and `e2e/io-graph.spec.ts` logs a fixed reference workload. The 16.7 ms limit is unchanged; changing the check needs James's further yes, after CI logs show how the reference moves.

---

# KAN-286 query log writes (2026-11-24)

James approved gate `kan-286__query-log-writes` in chat (commit, push, PR; James merges). `QueryLog` append, prune and clear run one at a time, and prune writes nothing when there is no log (an existing log is always rewritten: James chose this in chat over the skip #352 merged). Follow-ups filed: KAN-315 (io-graph timing test), KAN-316 (malformed log line), KAN-317 (`enrich clear` leftovers), KAN-318 (unhandled append failure). KAN-309 merged as `481519a` (#351) and is Done.

---

# KAN-309 vite upgrade (2026-11-24)

James approved gate `kan-309__vite-upgrade` in chat ("approve, commit and push"; James merges). Lockfile only: vite 8.3.5 to 8.3.8, which brings rolldown 1.2.16 to 1.2.19. The fix for AIKIDO-2026-137384 is in rolldown. Also moved: postcss 8.5.31 to 8.5.33 (the app's CSS build uses it), @rolldown/pluginutils 1.1.1, @napi-rs/wasm-runtime 1.2.6, and new optional WebAssembly packages including beta @emnapi 2.0.0-beta.2. KAN-131 merged as `8384bfd` (#350) and is Done.

---

# KAN-131 Bounded rollups — implementation (2026-11-24)

James approved code gate `kan-131__rollup-bounds` in chat ("approve all": all seven tasks, commit, push, PR; James merges). Worktree `.worktrees/rollup-bounds`, branch `KAN-131-rollup-bounds`. Seven tasks done and reviewed. P9 failed at `36949c3` (10.4 ms vs 5.7 ms at 50,000); James approved one faster attempt, which passed on AC at `25e936d` (1.1 vs 7.5 ms; the pre-registered scan shape gate also passed). Rollups are sent last in each tick, with James's approval, because above about 1,000 live flows the 1,024-event queue dropped them. Security review: no findings. Independent whole-branch review: docs and comment fixes only. PR review fixes then changed code: bounded test reads, enrichment updates, shared sort values, and etherparse 0.20.4 (RUSTSEC-2026-0596, James approved it in #350). Follow-ups filed: KAN-313 (process-name cap), KAN-314 (event queue and stale rows). PR #350 merged as `8384bfd`.

---

# KAN-131 Bounded rollups — implementation plan (2026-11-23)

James approved gate `kan-131__rollup-bounds-plan` in chat (plan only), then the plan, P1–P9, its Task 3 re-measurement, and commit, push and PR, also in chat. Execution when the code gate is approved: subagent-driven. Spec merged as `7fe5f29` (PR #348). Worktree `.worktrees/rollup-bounds-plan`, branch `KAN-131-rollup-bounds-plan`. Plan `docs/superpowers/plans/2026-11-23-rollup-bounds.md`, seven tasks, one PR for the code. No code. Next: independent review and merge; the code needs its own gate.

---

# KAN-131 Bounded rollups — design spec (2026-11-23)

James assigned KAN-131 to Claude and approved gate `kan-131__rollup-bounds-spec` (spec only; commit, push and PR authorized) in chat. Worktree `.worktrees/rollup-bounds-spec`, branch `KAN-131-rollup-bounds-spec`. Draft `docs/superpowers/specs/2026-11-23-rollup-bounds-design.md`, with benchmark numbers (throwaway, not committed). No code. PR #348. James approved all five decisions in chat, then the fixes for ten review findings (including new event names) and keeping D6 as is. Next: independent review and merge, then a plan with its own gate. All remaining KAN-110 work is assigned to Codex.

---

# KAN-110 Task 3c-2 — Codex continuation (2026-11-20)

James requested review and continuation in this worktree. PR #346 is the only open PR; #342–#345 are merged. Published head `9e91028` passes Rust/Web/Playwright/fuzz/Sonar/Snyk, but CodeQL blocks on replay-test deserialization before size validation (alert 26). Follow-up fixes bound and validate the replay line before parsing, add a regression, and share the remaining duplicated PCAP writer with `io_graph_replay`. Verification: 964 Rust tests pass serially (15 ignored), clippy clean; independent code/security reviews found no actionable defect. Explicit cancellation/write-failure zeroization-observer coverage remains incomplete. James authorized commit/push in live chat. Next: publish and recheck CodeQL/Sonar. James owns merge. Task 4 remains next after this PR.

---

# KAN-110 Follow Stream Task 3c-2: answer get_stream (2026-11-20)

James's standing instruction (2026-11-20): work through every KAN issue in order. Worktree `.worktrees/follow-stream-reply`, branch `KAN-110-follow-stream-reply`. `serve_connection` answers `get_stream` inline from the store; `tests/follow_replay.rs` through the real binary; `follow_store` fuzz pages the response builder. Next: PR, reviews; then KAN-110 Task 4 (relay route).

---

# KAN-110 Follow Stream Task 3c-1: feed the store (2026-11-20)

James's standing instruction (2026-11-20): work through every KAN issue in order. Worktree `.worktrees/follow-stream-feed`, branch `KAN-110-follow-stream-feed`. `main.rs` allocates `FollowStore` only with `FOLLOW_STREAM=1`, feeds it after flow observation, notifies snaplen cuts, ticks it from the emitter with `FlowTable`'s removals, resets it on a successful interface switch. Next: PR, reviews; then 3c-2 (reply writer, budget, `follow_replay.rs`, fuzz).

---

# KAN-110 Follow Stream Task 3b: wire contract and bounded response (2026-11-20)

James approved Task 3b in chat ("approved all"). Worktree `.worktrees/follow-stream-response`, branch `KAN-110-follow-stream-response`. `follow_response.rs` builds `stream_data` (192 KiB bounded writer, page/metadata/turn limits, P2 port check); `wire.rs` decodes `get_stream`; `lib/types.ts`/`lib/agent-mapping.ts` map it from an encoder-generated fixture. `main.rs` ignores `get_stream` until Task 3c. PR open. Next: reviews, CI; James merges.

---

# KAN-294 Follow Stream front-door exclusion (2026-11-19)

James chose option (a). Worktree `.worktrees/follow-stream-front-door`, branch `KAN-294-follow-stream-front-door`. With `FOLLOW_STREAM=1` the agent also reads `FRONT_DOOR_PORT` (default 8443) and excludes that port with the relay port: on loopback pairs, and between this host's own address and itself; another host's front-door session is kept. PR open. Next: reviews, CI; James merges.

---

# KAN-130 Task 4 — flow ladder UI (2026-11-20)

James approved gate `kan-130__flow-ladder-ui` in chat. Worktree `.worktrees/flow-ladder-ui`. `components/FlowLadderView.tsx`; `TcpGraphsView` Graphs | Ladder tabs (`tab`/`onTab`/`ladder`, one poller); Ladder button in `ConnectionsView`; `PacketStreamView` `focusPacketId`/`onFocusHandled` (P7); `app/page.tsx` wiring and `openLadderFrame` (missing / hidden-by-display-filter notices). e2e `flow-ladder.spec.ts`: production live poll median 8.8 ms; no sideways scroll at 320/1280 px. docs/usage.md Flow ladder section; 'never payload' corrected. Vitest 1,167, tsc, lint pass. Next: PR, CI; James merges; then KAN-130 Done.

---

# KAN-130 Task 3 — ladder model `lib/flow-ladder.ts` (2026-11-20)

James approved gate `kan-130__flow-ladder-model` in chat. Worktree `.worktrees/flow-ladder-model`. Pure `buildLadder` (spec D3 gap/interesting/run/row-cap), `arrowText`, `sampleKey`/`packetKey`/`linkSamples` (spec D4; ambiguity fails closed; endpoints split at the last colon, brackets/case normalised). 22 tests in `lib/__tests__/flow-ladder.test.ts`, written first (16 failed against a stub). tsc, lint, 1,149 Vitest pass. No UI yet. Next: PR, CI; James merges; Task 4 needs its own gate.

---

# KAN-130 Task 2 — tcp_samples head and labels on the wire (2026-11-20)

James approved gate `kan-130__flow-ladder-wire` in chat. Worktree `.worktrees/flow-ladder-wire`. `wire.rs` page gains `head` (P2 rule) and `labels` `[index, kind, text]`; measured worst-case line 226,620 B (cap 3,072 stands). TS: `TcpSamplesPage.head/labels`, mapper validates labels (bad ones dropped), `accumulate` keeps head + labels and pins trimmed indices < 16 client-side. Replay tests cover a 4,206-sample TLS flow and an HTTP flow. cargo test/clippy, tsc, lint, 1,127 Vitest pass. Next: PR, CI; James merges; Task 3 needs its own gate.

---

# KAN-130 Task 1 — agent labels, ServerHello check, pinned head (2026-11-20)

James approved gate `kan-130__flow-ladder-agent-labels` in chat. Worktree `.worktrees/flow-ladder-agent-labels`. Plan `docs/superpowers/plans/2026-11-20-flow-sequence-diagram.md` Task 1: `tcp_samples.rs` label table (32/ring, head labels pinned), `label_for`, `is_tls_server_hello_start`, 16-sample head, `RingView.head/head_start_index/labels`; `display_text.rs` (moved from `transaction.rs`); `FlowTable::observe_inner` records labels. No wire change. Worst case now 17,978,368 B (140,456/ring). `cargo test --locked` and clippy pass locally (needed `libpcap-dev` in this container). Next: PR, CI; James merges; Task 2 needs its own gate.

---

# KAN-130 Flow sequence diagram — implementation plan (2026-11-20)

Spec merged (PR #336). James chose D2 (a)+(b) and D5 (out) and approved gate `kan-130__flow-sequence-diagram-plan` in chat. Worktree `.worktrees/flow-sequence-diagram-plan`. Plan `docs/superpowers/plans/2026-11-20-flow-sequence-diagram.md` in four tasks (agent labels/head; wire; `lib/flow-ladder.ts`; UI), decisions P1–P8; spec status, D2/D5 and §7 (P5) updated. James said skip Codex review for KAN-130. Next: plan PR; James merges; each task needs its own gate.

---

# KAN-130 Flow sequence diagram — design spec (2026-11-20)

James approved gate `kan-130__flow-sequence-diagram-spec` in chat (spec only). Worktree `.worktrees/flow-sequence-diagram-spec`, branch `KAN-130-flow-sequence-diagram-spec`. Draft `docs/superpowers/specs/2026-11-20-flow-sequence-diagram-design.md`: the ladder reads KAN-129's sample ring via the existing `/api/tcp-samples` poller (shared panel tab); exact collapse/row-cap rules; best-effort client-side link to the packet view. Open for James: D2 (label table + pinned 16-sample head, a wire change) and D5 (host-pair mode; recommended out). No code. Next: James's decisions, commit/PR on request, then the plan.

---

# KAN-110 Follow Stream Task 3a — bounded control-line reader (2026-11-19)

James split plan Task 3 into 3a/3b/3c and chose Claude for 3a (gate `kan-110__follow-stream-control-reader`, approved in chat). Worktree `.worktrees/follow-stream-control-reader`, branch from `new-task.sh`. Scope: `capture-agent/src/control_line.rs` and its use in `serve_connection`; docs. PR #334 merged (e2f9e45); its /code-review fixes are PR #335 (security review: no findings). Next: CI on #335; James merges. 3b (response builder, wire types, P2) and 3c (main.rs integration, replay test, fuzz) are unassigned; KAN-294 option (a) chosen, unassigned.

---

# KAN-293 review fixes (2026-11-19)

/code-review on #331 (merged as 22b51a1) found two regressions it introduced and a missed tail gap; James: "go ahead". Worktree `.worktrees/rst-anchor-resync`, branch `KAN-293-rst-review-fixes`. The ACK-push resync is replaced by a vouched resync: a side's own segment landing where the confirmed peer last acknowledged confirms it or moves it forward. An accepted RST also records the sender's missed tail as a gap. Next: PR, review; James merges.

---

# KAN-110 Follow Stream Task 2 — startup ports and pre-pipeline exclusion (2026-11-19)

James approved P2 and chose Claude in chat (gate `kan-110__follow-stream-startup-ports`, delegated in-session). Worktree `.worktrees/follow-stream-startup-ports`, branch `KAN-110-follow-stream-startup-ports`. New `capture-agent/src/follow_config.rs` (`follow_enabled`, `parse_relay_port`, `resolve_relay_port`); `exclude_live_control_capture` takes `relay_port: Option<u16>`, read once in `main`. P2's `relayPort` request field and `ack_number` feeding are Task 3. Next: PR, reviews; James merges.

---

# KAN-293 Follow Stream RST anchor resync + gap at RST (2026-11-19)

James chose Claude for KAN-293, the RST-over-a-hole gap, and Follow Stream Task 2 (P2 approved). Worktree `.worktrees/rst-anchor-resync`, branch `KAN-293-rst-anchor-resync`. Design (option a): a trusted segment from a confirmed side carries its peer's `seq_hi` forward to its ACK, or replaces an unconfirmed peer's anchors; an accepted RST first turns open holes into gaps. Tuple reuse deliberately not resynced (a forger can produce a self-consistent SYN pair for free). Next: PR, reviews; then Task 2 in its own worktree.

---

# KAN-292 review fixes (2026-11-19)

/code-review on merged PR #329 (James: "go ahead"). Worktree `.worktrees/rst-review-fixes`, branch `KAN-292-rst-review-fixes`. The ACK-only RST clause now applies only to a sender that is not confirmed, so at most two windows apply to any RST (≥ 2,048 blind guesses); a SYN|RST no longer creates an entry; `open_cleartext` sends ACK-bearing data; `ahead` replaced by `tcp_samples::seq_after`. Anchor resync after >1 MiB capture loss, tuple reuse and lagging ACKs is KAN-293 (needs a design choice). Next: PR, review; James merges.

---

# KAN-292 Follow Stream RST sequence validation (2026-11-19)

James chose to do KAN-292 before Follow Stream Task 2. Worktree `.worktrees/follow-rst-window`, branch `KAN-292-follow-rst-window`. `FollowEntry::ingest` now believes an RST only at or up to `RST_WINDOW_BYTES` (1 MiB) past its sender's tracked position or the receiver's last ACK, or, with ACK set, when it acknowledges at or behind the other side's position (option B, chosen by James). Positions (`seq_hi`, `last_ack`) are tracked on every trusted segment, independent of storage, so TLS/capped flows still close. A rejected RST changes nothing, not even activity or `seen`. `FollowSegment` gains `ack_number`. Store still not wired into `main.rs`. Next: PR, reviews; James merges. Task 2 still awaits James's P2 approval and an implementer choice.

---

# KAN-110 Follow Stream Task 1 — bounded store (2026-11-18)

James chose Claude for Task 1 of `docs/superpowers/plans/2026-11-05-follow-stream.md` (gate `jam-17__follow-stream-bounded-store`, delegated in-session). Worktree `.worktrees/follow-stream-bounded-store`, branch `KAN-110-follow-stream-bounded-store`. Scope: `capture-agent/src/follow.rs` (store, D3 classifier, D7 scanner, D7a zeroization), `follow_store` fuzz target and CI wiring. Not hooked into `main.rs`; no wire change. PR #327 merged (security review: no findings). /code-review then found an infinite loop and four other defects in the merged code; fixes approved by James are on branch `KAN-110-follow-stream-review-fixes` (follow-up PR). The RST sequence check is KAN-292. Next: CI, Codex review on the follow-up PR; James merges.

---

# KAN-280 — PR #320 review update (2026-11-17)

PR https://github.com/usjbro/network_monitor/pull/320 is open; Jira is In Review. Claude's only blocking finding (raw floating-point tooltip precision) is fixed with at most two decimal places and a red/green regression. Full 1,031 tests, lint and build pass; final independent code and security reviews found no actionable issues. Push this update, confirm CI at the new head and request Claude re-review. James owns merge. Test-harness duplication is tracked separately as KAN-281; KPI metrics and the reported Next.js advisory remain separate follow-ups.

---

# KAN-280 — dashboard bandwidth histogram (2026-11-16)

Resumed the stopped Codex session in `.worktrees/dashboard-bandwidth-histogram`, branch `KAN-280-dashboard-bandwidth-histogram`, after James confirmed it stopped and said to continue. Gate reclaimed and delegated; existing implementation preserved and verified. History now consumes measured system_stats ticks, retains 60 samples, and clears on interface_changed. Histogram has zero-height idle bars, decimal Mbps tooltips and a waiting state.

Implementation and local verification complete; publish PR and inspect CI/review. James owns merge. See TEST_STATUS and HANDOFF for evidence.

---

# Linear → Jira KAN cutover (2026-11-10)

The tracker is now Jira project KAN (https://theantimeridian.atlassian.net/browse/KAN). Linear is frozen and read-only. `coordination/migration/jam-to-kan.tsv` maps every old `JAM-n` to its `KAN-m`. The records below predate the switch and keep their JAM ids. Their keys now:

- JAM-18 IO graph → KAN-111 (In Progress; PR #306 merged, Task 4 not started)
- JAM-17 Follow Stream → KAN-110
- JAM-256 / JAM-186 docs → KAN-126 / KAN-114
- JAM-261 WHOIS test → KAN-49
- JAM-169 (gate awaiting approval) → KAN-270

The next work item is the next KAN `To Do` issue. Gate files keep their `jam-n__<slug>.md` names and now carry `issue_key`.

---

# JAM-256 + JAM-186 — combined documentation verification (2026-11-06)

User authorised one coordinated branch/PR for both issues in live chat. Branch `jamesmbrownjr/jam-256-docs-task-oriented-analysis-guide-querying-packets-and`, worktree `.worktrees/docs-task-oriented-analysis-guide-querying-packets-and`, base `6066372`. Both local gates recorded/approved/claimed; no Slack credentials in this cloud checkout, so required statuses reported in chat. Separate read-only source audits and independent review found no blocking findings; documentation and tests only, no application changes.

New analysis guide and reconciled usage/README/getting-started/replay/security guidance are verified against source. Both Linear issues remain In Progress pending PR publication, CI and James's merge. Do not mark Done before merge. See TEST_STATUS and HANDOFF for evidence/limits. Earlier task records below are preserved as historical context, not instructions to resume unrelated work.

---

# Current Task

JAM-261 — test-only WHOIS reset/lifecycle correction verified locally; publish PR and inspect CI/reviews.

James approved JAM-17 plan then JAM-261 directly in chat on 2026-11-05. Plan PR #295 is now up and under code/security/Claude review. This task's existing approved gate has been claimed and delegated in-session. Worktree `.worktrees/whois-test-econnreset`; branch `jamesmbrownjr/jam-261-whois-client-tests-emit-unhandled-econnreset-on-macos`, base e78fd32.

Use Linear issue acceptance criteria: instrument accepted and client sockets, reproduce before correcting, deterministic regression, unexpected errors still fail, 20 focused passes and both ordinary/single-worker full Vitest pass. Keep timeout/size/refused-connection assertions. Test-fixture scope unless production defect demonstrated. No global suppression. Preserve unrelated worktrees and main changes; monitor Slack. Original report Node 25.4.0/Vitest 5.0.1; current Node 26.12.1/Vitest 5.0.5 on macOS 26.6.2; one fresh full-suite pass does not disprove intermittent failure.

JAM-17 — Follow Stream implementation plan only.

James approved JAM-17's plan then JAM-261's WHOIS test investigation directly in chat on 2026-11-05 ("yes"). Gate `jam-17__follow-stream-plan` is approved and claimed for this session. Base: main e78fd32. Worktree `.worktrees/follow-stream-plan`; branch matches Linear: `jamesmbrownjr/jam-17-follow-stream-read-a-conversation-as-reassembled-text`.

Deliver `docs/superpowers/plans/2026-11-05-follow-stream.md` in its own PR against the merged revision 7 spec. Verify current source before choosing interfaces; settle PR sequence, acceptance tests, RELAY_PORT setup/mismatch semantics, fuzz CI, safe rendering, and off-by-default rollout. Claude reviews against `docs/security-plan-review-checklist.md`. No feature code; implementation requires James's plan approval. Continue Slack monitoring. After the plan PR is up, investigate JAM-261 in its own worktree. Preserve original dirty JAM-258 and PR291 test worktrees.
