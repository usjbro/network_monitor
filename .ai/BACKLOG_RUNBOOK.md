# Backlog Runbook (Claude Code)

How Claude Code works the KAN backlog, one issue at a time, and the current order. James set this up in chat (2026-11-26 standing instruction; 2026-11-30 updates). **Update this file at the end of every issue**: tick it, record the PR, and re-check the order against Jira.

Jira is the source of truth for status. If this file and Jira disagree, Jira wins and this file is wrong; fix it.

## Rules

- **Approval.** James's merge of one PR approves the next issue in the queue, end to end: plan, code, commit, push, PR. Still stop and ask on anything ambiguous, a security-design choice or anything irreversible. James merges; never merge.
- **Order.** Epic order, then the order in the queue below. An issue with an open Blocks link is not ready; take the next ready one and say so.
- **Codex.** Don't wait for Codex coordination (James, 2026-11-30). Issues whose description routes them to Codex are worked by Claude Code while Codex is unavailable.
- **Slack.** Don't post (James, 2026-11-30). Report in chat instead.
- **Push early.** Commit and push the branch as soon as a step is verified, so no work sits only in a local worktree. Push at once on any usage-limit warning, or when about 5% of the 5-hour or weekly window is left (James, 2026-11-30). A new session resumes from the pushed branch and this file.
- **Handoff.** Each time a Jira issue is completed and its PR is merged, write a handoff that a new chat can start from (James, 2026-12-02). See step 9 below.
- **Review loop.** After opening a PR, run `/code-review` and `/security-review`, then fix every review comment, Snyk finding, SonarCloud issue (gate and open issues on the PR) and CI failure before reporting the PR ready. Check SonarCloud with `curl "https://sonarcloud.io/api/issues/search?componentKeys=usjbro_network_monitor&pullRequest=<N>&issueStatuses=OPEN,CONFIRMED"` and CodeQL with `gh api "repos/usjbro/network_monitor/code-scanning/alerts?ref=refs/pull/<N>/head&state=open"`.

## Per-issue cycle

1. Fast-forward local `main` (`git fetch origin && git merge --ff-only origin/main` in the main checkout).
2. Gate: `create-gate.sh` → `approve-gate.sh` (citing the standing instruction) → `claim-gate-delegation.sh` → `new-task.sh <slug> claude-code "<goal>" <KAN-key>` → `mark-gate-delegated.sh <key> <slug> in-session`. Move the issue to In Progress (Jira connector: `transitionJiraIssue` with `transitionId` 21 In Progress, 31 In Review, 41 Done). With Slack off, export `SLACK_BOT_TOKEN= SLACK_WEBHOOK_URL= SLACK_CHANNEL_ID=` before the scripts so they don't post.
3. Read the issue, its links and the code. Write the failing test first and show it fails.
4. Make the smallest correct change. Run the checks in CLAUDE.md §4 that apply.
5. Commit, push, open the PR (body ends with the Claude Code footer). Comment the PR link on the issue; move it to In Review.
6. Review loop (above) until CI, SonarCloud, Snyk and CodeQL are clean and every review comment is answered.
7. Tell James the PR is ready, with evidence.
8. After James merges: check main CI on the merge commit, comment and move the issue to Done, `complete-task.sh <slug> done`, remove the worktree and branch, **update this file**.
9. **Write the handoff**, then start the next issue. Add it at the top of `.ai/HANDOFF.md` (newest first) as the first commit on the next issue's branch, and push it at once. If no issue is next, open a docs-only PR with it. A new chat reads it, then this file, then the branch. Keep it short, and only verified facts:
   - **Heading:** `# <KAN-key> done — <date>`.
   - **Shipped:** the PR(s) and merge commit(s), and what changed in a line or two.
   - **Checks:** what was run, with results, and what wasn't run and why.
   - **Left open:** follow-ups, filed or not; questions waiting on James; known failures (such as the 5 macOS `follow-replay-audit` tests).
   - **Next:** the next issue in the queue, its worktree and branch if started, and the first command to run.

   For an issue delivered in several PRs, write one at each merge as well, naming the PR that comes next.

## Order across runbooks

Four tracks are open: protocol coverage (KAN-22, spec #405), active scanning (KAN-400, spec #406), security findings (KAN-295, spec #408 plus specs 2–5) and the dashboard (KAN-325, `.ai/DASHBOARD_RUNBOOK.md`). One agent works them, so they share one order. Built from Jira Blocks links on 2026-12-14.

**Dashboard first (James, 2026-12-21).** KAN-215 is done, so the dashboard path comes before any new producer: every producer that lands after it shows up in a gadget at once. Each producer issue's acceptance includes its dashboard gadget. This replaces the 2026-12-14 wave table (in git history).

| # | Work, in order | Track | Unblocked by |
|---|---|---|---|
| 1 | KAN-418 configuration model | dashboard | nothing (KAN-326 done) |
| 2 | KAN-331 layout engine (`react-grid-layout`, approved) | dashboard | KAN-418 |
| 3 | KAN-422 client data layer, KAN-424 extension registry | dashboard | KAN-418 |
| 4 | KAN-327 capture catalog → KAN-328 query service | dashboard | KAN-215 (done), KAN-326 |
| 5 | KAN-421 gadget engine → KAN-449 themes (KAN-450 to KAN-457; James, 2026-12-23) → KAN-431 visualizations | dashboard | KAN-328, KAN-418; KAN-421 blocks KAN-450 and KAN-454 |
| 6 | KAN-423 existing views as gadgets, plus the Network Operations system dashboard | dashboard | KAN-421, KAN-422 |
| 7 | Gadgets for data with no UI yet: KAN-415 Security panel, KAN-412 scan UI, a measurement-sessions gadget | security, scanning | KAN-421, KAN-422 |
| 8 | KAN-354 capture health, with its gadget (James approved it as next after KAN-215; placed here so it lands in a gadget) | dashboard | KAN-421 |
| 9 | New producers, each with its gadget: KAN-404 → KAN-410 scanning; security spec 2 detectors | scanning, security | KAN-401, KAN-402, KAN-414 |
| 10 | KAN-419/KAN-420 management and navigation; KAN-329, KAN-330, KAN-341, KAN-342 live, historical and filters; then the first-release check | dashboard | KAN-418, KAN-328 |
| 11 | Security specs 3 and 4; KAN-425 ingestion → security spec 5 with KAN-427 syslog; dashboard phases 8–10 | all | KAN-425 for spec 5 |
| Filler | KAN-365 description format, KAN-368 redaction and fuzz | protocols | nothing |
| Long | KAN-194 → KAN-201 → KAN-366 → KAN-143 → KAN-367; KAN-255 → KAN-258; then the KAN-370 pilot and every protocol family | protocols | Wireshark parity baseline |

**Still true:** specs go early (draft one while other work is in review); small independent work fills gaps.

**Chains to know about:**
- **The protocol description engine is the slowest track.** The KAN-370 pilot, which gates every protocol family, waits on the parity baseline (KAN-194) and the tshark differential harness (KAN-255). Naming (KAN-362 to KAN-364) doesn't, so it ships first.
- **72-hour retention enforcement** (KAN-233, dashboard Phase 6) is blocked by KAN-227, which is blocked by the fleet spike KAN-115. Phase 6 can't finish until that chain moves or the link changes.
- **Security spec 5** (log ingestion) shares the syslog receiver with KAN-427, so it waits for KAN-425.
- **KAN-413**, the privileged scan helper, needs its own spec and James's approval. It isn't scheduled.

## Queue

Status: ✅ done · 🔄 in progress · ⏳ next · ⏸ needs James · ⛔ blocked

### KAN-27 Security and CI hardening

| # | Issue | Status | Notes |
|---|---|---|---|
| 1 | KAN-177 cargo fmt + CI check | ✅ #365 | Merged as `05f0299`, now in `.git-blame-ignore-revs`. James dismissed the re-fingerprinted test-only CodeQL alerts #33–#36. |
| 2 | KAN-182 Dependabot alerts (minimatch, postcss-selector-parser) | ✅ #366 | Removed the unused `@tailwindcss/typography`: it pins `postcss-selector-parser` 6.0.10 exactly (alert #31). Re-adding it brings the alert back; use an `overrides` entry then. | Ask first if a fix means adding or bumping a dependency beyond a patch. |
| 3 | KAN-290 eight unchecked fetches in `app/page.tsx` | ✅ #367 | Added before KAN-58 (James, 2026-11-30). |
| — | npm advisory GHSA-25mm-r35j-6hgm (`tar`), no Jira issue | ✅ #377 | Broke the Web job's audit step on every PR (first seen on #376), 2026-12-01. James chose Tailwind 4.1.11 → 4.3.5 (oxide no longer uses `tar`) over a `tar` 8 override. Computed styles of 6,646 class tokens compared: 3 invisible differences. |
| 4 | KAN-58 last S9383 finding (`bin/osi-inspect.js` `main()`) | ✅ #368 | S9383 on main confirmed after merge (see KAN-58 comment). |
| 5 | KAN-281 shared page EventSource test helper | ✅ #369 | Test-only. 11 files, not 10: page-rollup-handling was added after the issue was filed. |
| 6 | KAN-45 SonarCloud cleanup | ⏸ #370 | Code fixes merged (`e4d56ad`). Waiting on James to mark the 14 no-code findings in SonarCloud (list in #370); then move KAN-45 to Done. |
| 7 | KAN-38 keyboard accessibility (S6848) | ✅ #371 | Merged `cd60323`; S6848 is 0 on main. S6845 ×2 (graph panels) wait for James to mark Accepted (list in #371). #372 fixed the cross-spawn npm advisory that had broken CI. |
| 8 | KAN-287 blocking `SyncSender::send` in the relay task | ✅ #373 | Merged `9524a71`. Stop is never dropped and only one is in flight; Start answers "busy" on a full queue. CI's newer toolchain deprecates `fetch_update` (warnings are errors). |
| 9 | KAN-105 relay caller authentication | ✅ #392–#399 | Done 2026-12-12: all seven tasks merged, checked against the acceptance criteria (Jira comment), KAN-105 moved to Done. Not checked live: the macOS app against a flag-on relay. Task 5 merged #399 (`3d79a5e`). Task 6 (flag-on e2e suite, security docs) merged #398 (`fc23e8d`). Task 7 (agent capture exclusion, D9) merged #397 (`c8aa9d5`), with the serde_json advisory bump. Task 6 started 2026-12-09. Task 4 (browser sign-in, fetch-based feed) merged #396 (`b7b203f`). Task 3 (local clients) merged #394 (`c93db45`), with follow-up #395 (`404cdc3`) for spec D10, the relay proving itself before clients send the token. #394 was merged before its last commits, which is why #395 exists. Task 1 (auth core) merged #392 (`5d8067a`). Task 2 (every route guarded, session routes) merged #393 (`e1be4f1`). James chose option A (authenticate loopback callers) and approved the spec's decisions in chat (2026-12-03), and chose Claude to implement. Spec merged #389 (`c3144c5`); plan merged #390 (`97b9fc3`), seven tasks, one PR each. Task 5 edits `deploy/Caddyfile`: ask James first. Task 7 (agent capture exclusion, spec D9) must merge before Task 6. |
| — | KAN-361 slow rollup_replay line-reader test | ✅ #391 | Filed 2026-12-03 after it timed out #390's Rust job twice. Test-only; merged `dc232be` (74 s → 0.5 s). |

### KAN-6 Internet path, ASN and GeoIP (enrichment follow-ups)

| # | Issue | Status | Notes |
|---|---|---|---|
| 9 | KAN-356 geoip.test.ts temp files | ✅ #374 | Test-only. Locally on macOS, `follow-replay-audit.test.ts` fails 5 tests on main too (`/var` → `/private/var` symlink trips its realpath check); CI on Linux is unaffected. |
| 10 | KAN-337 reverse-DNS timer never cleared | ✅ #375 | Cleared in `finally` and unref'd. Shared helper with `clear()` skipped (resolve vs reject shapes). |
| 11 | KAN-324 wrong-shaped bootstrap cache file | ✅ #376 | Same pattern as KAN-322. Cached URLs are re-checked against the host allowlist too. |
| 12 | KAN-323 `enrich clear` leaves results on screen | ✅ #378 | Checked in a real browser against the live agent (a second dev server on 3001, its own `.data/`). |

### KAN-18 Analysis surfaces

| # | Issue | Status | Notes |
|---|---|---|---|
| 13 | KAN-283 dashboard KPI cards ~8.4× too high | ✅ #379 | Header bar had the same bug; fixed in the same PR. Total removed (no measured producer). |
| 14 | KAN-313 cap process-name length | ✅ #380 | 32 bytes; worst-case rollup line 3,896,501 B with 32 control bytes. |
| 15 | KAN-314 agent event queue drops on busy links | ✅ #388 | Spec approved by James in chat (2026-12-02, all six decisions), merged #381. Plan merged #383; James approved its two spec departures (capture_config stream-only, two ticks per tab). PR 1 (agent delivery) merged #384 (`55e1eac`). PR 2 (connections_snapshot, Tasks 5-7) merged #385 (`0ea86ef`). PR 3 (per-tab relay delivery, Task 8) merged #387 (`1f79946`). PR 4 (UI and docs, Tasks 9-10) merged #388 (`1138ddc`). Closed out 2026-12-03. |
| — | KAN-359 flaky follow-stream-route overload test | ✅ #382 | Filed at James's request (2026-12-02) after it failed #381's CI. Test-only; merged `822210e`. |
| — | KAN-360 flaky query-log-stall unheld-clear test | ✅ #386 | Filed at James's request (2026-12-02) after it failed #384's CI. Test-only: the unheld clear's timeout goes from 50 ms to 5 s. |

### KAN-22 Protocol coverage (spec #405)

| # | Issue | Status | Notes |
|---|---|---|---|
| 15 | Spec: name every IANA protocol and port, decode through descriptions | ✅ #405 | Merged 2026-12-14 (`329d33c`). The catalog (`docs/protocols/*.csv`) puts 136 IP protocol numbers and 11,739 port entries as unsupported. 38 issues, KAN-362 to KAN-399, are filed under KAN-22, and KAN-201/143/258/142/140/139/223/255 are reused. Blocks links are set. |
| 16 | KAN-362 to KAN-364 naming, then KAN-365 description format | ✅ naming | KAN-362 ✅ #412 (`09cdb9a`). KAN-363 ✅ #413 (`2709603`). KAN-364 ✅ #414 (`976dcf6`). KAN-365 is filler work in the cross-track order (wave 3). KAN-201 blocks KAN-366, and the KAN-370 pilot gates every family and port range. |

### KAN-400 Active scanning (spec #406)

| # | Issue | Status | Notes |
|---|---|---|---|
| 17 | Spec: device discovery, port scanning, continuous monitoring | ✅ #406 | Merged 2026-12-14. Policy file plus `ACTIVE_SCAN=1`, enforced in the agent, with no new privilege in Phases 1–4. KAN-401 to KAN-413 are filed. It supersedes the scanning non-goals of KAN-244/247/252 for this capability only. |
| 18 | KAN-226 measurement framework, then KAN-401 policy and KAN-402 wire | 🔄 | KAN-226 ✅ #416–#418. KAN-401 ✅ #419 (`0ce4b32`), library only. KAN-402 ✅ #421 (`71075a3`): flag, wire and audit log; follow-ups in KAN-441 (before KAN-404). KAN-403 ✅ #423 (`b95816a`): scan store and list/get controls; follow-ups in KAN-442. The privileged helper (KAN-413) needs its own spec and James's approval. |

### Needs James first (not in the queue until decided)

| Issue | Decision needed |
|---|---|
| KAN-315 IO graph frame-budget flake | An approved timing method (with KAN-284's 20-run and deliberate-regression criteria). |
| KAN-308 control-connection timeouts | Which timeout(s) and their defaults. |
| KAN-106 agent socket auth follow-ups | Security design. |
| KAN-336 unlogged enrichment queries | Which queries are logged, and pre-send vs post-send. |
| KAN-295 children outside the security-monitoring specs | Scope. The 2026-11-30 freeze was lifted on 2026-12-14 for spec-series work only (KAN-414, KAN-415 and issues filed by specs 2–5). |

Out of scope for this queue: feature epics whose issues still need specs (KAN-5, 8, 9, 10, 28–36, the KAN-6 feature issues, KAN-325, KAN-338) and Codex's KAN-186.

## Log

- 2026-11-30: KAN-110 merged (#363) and closed out (#364, merged); KAN-110 Done. KAN-177 merged (#365); KAN-177 Done. KAN-358 (CodeQL advanced setup) dropped by James; test-only CodeQL alerts are dismissed in the GitHub UI instead. KAN-357 Done. Backlog links reviewed; parents set for 14 issues; KAN-284 closed as a duplicate; KAN-315 back to To Do. KAN-310/311/312 (Project-Mercury, not this project) deleted by James. James removed the KAN-221 → KAN-265 Blocks link; a Relates link replaces it.
- 2026-12-03: KAN-314 closed out (all four PRs merged; Done). KAN-105 decided by James and moved into the queue: spec #389 and plan #390 merged; Task 1 started. KAN-361 filed and merged (#391). This session posted to Slack against the 2026-11-30 rule; it has stopped.
- 2026-12-03: KAN-105 Task 1 merged (#392, `5d8067a`); Task 2 started.
- 2026-12-03: KAN-105 Task 2 merged (#393, `e1be4f1`); Task 3 started.
- 2026-12-04: KAN-105 Task 3 merged (#394, #395 for spec D10); Task 4 started. Lesson: check that a PR is still open before pushing more to its branch.
- 2026-12-08: KAN-105 Task 4 merged (#396, `b7b203f`, 2026-12-04); the session ended before this record. Task 7 started ahead of Task 5, which waits on James's Caddyfile approval.
- 2026-12-09: KAN-105 Task 7 merged (#397, `c8aa9d5`; it also bumped serde_json for three RUSTSEC advisories); Task 6 started.
- 2026-12-12: KAN-105 Tasks 6 and 5 merged (#398, #399); KAN-105 closed out and moved to Done. Viewer fixes #401 and live-feed keepalive #402 merged. Old branch `KAN-105-relay-auth-clients` deleted after checking its commits were in main.
- 2026-12-13: Specs merged for protocol coverage (#405, 38 issues under KAN-22) and active scanning (#406, epic KAN-400, 13 issues). Codex review found and fixed: the catalog had marked HTTP/HTTPS over UDP and SCTP as decoded, target expansion was unbounded, and UDP silence was trusted under capture filters that hide the replies. 59 Blocks/Relates links were added. KAN-19 and KAN-12 are noted as duplicates of KAN-5 and KAN-28.
- 2026-12-14: Specs merged for security findings (#408, KAN-414/415 under KAN-295). Dashboard runbook and catalog written (KAN-418 to KAN-440). "Order across runbooks" added. James lifted the KAN-295 freeze for the security spec series and changed KAN-330 → KAN-331 from Blocks to Relates (the Blocks link still needs deleting in the Jira UI).
- 2026-12-14: KAN-326 spec merged (#410, with Codex fixes in #411); KAN-326 Done. KAN-362 started.
- 2026-12-14: KAN-362 merged (#412) and Done. KAN-363 started.
- 2026-12-14: KAN-363 merged (#413) and Done. KAN-364 started.
- 2026-12-14: KAN-364 merged (#414) and Done; protocol naming complete. KAN-226 spec started.
- 2026-12-14: KAN-226 spec merged (#415) and PR 1 (model, store, runner) merged (#416). PR 2 (wire) started.
- 2026-12-15: KAN-226 PR 2 (wire) merged (#417). PR 3 (traceroute on the framework) started.
- 2026-12-15: KAN-226 PR 3 (traceroute) merged (#418); KAN-226 Done. KAN-401 started.
- 2026-12-15: KAN-401 plan approved (native) and implemented: the scan policy library, not wired in until KAN-402.
- 2026-12-15: KAN-401 merged (#419) and Done. KAN-402 started; plan goes to James first (wire change, new flag).
- 2026-12-15: KAN-402 merged (#421) and Done. Review findings deferred to KAN-441 (lands with or before KAN-404). KAN-403 started.
- 2026-12-15: KAN-186 (flaky control_auth fixture, Codex's unfinished work) taken by Claude at James's request; merged (#422) and Done.
- 2026-12-16: KAN-403 merged (#423) and Done. Follow-ups filed as KAN-442. KAN-414 (security finding model, wave 1) started; plan goes to James first (wire change, new flag).
- 2026-12-16: KAN-414 merged (#424) and Done; follow-ups in KAN-443. KAN-210 (data model, wave 2) started: spec first, to James.
- 2026-12-17: KAN-210 merged (#426) and Done; follow-ups in KAN-444. KAN-215 (provenance) started: James chose a provenance map on every wire event; spec first, to James.
- 2026-12-19: KAN-215 phase 1 merged (#427); follow-ups in KAN-445. Phase 2 (rollups and series) started. James: the dashboard-first reorder waits until all four KAN-215 phases are done.
- 2026-12-21: KAN-215 phase 2 merged (#428, `bdf62f2`); minors in KAN-445. Phase 3 (capture and coverage) started; plan to James first.
- 2026-12-21: KAN-215 phase 3 merged (#429, `a925e9d`); minors in KAN-445. Phase 4 (scan and security) started; plan to James first.
- 2026-12-21: KAN-215 phase 4 merged (#430, `c83c7e5`); minors in KAN-445, reply byte bound in KAN-406. Close-out PR: provenance shipped, off by default. Next: the dashboard-first reorder, to James first.
- 2026-12-21: James approved the dashboard-first order (above). Next: KAN-418.
- 2026-12-22: KAN-418 merged (#432, `a333b2b`) and Done; minors in KAN-446. parse5 audit fix #433. KAN-331 (layout engine) started; spec and plan to James first.
- 2026-12-22: KAN-331 merged (#434, `18ecb36`) and Done; minors in KAN-446. Next: KAN-422 (client data layer); spec and plan to James first.
- 2026-12-22: KAN-422 stage 1 (data layer core and feed) merged (#435, `cb11ef9`); minors in KAN-422 comment 10327. Next: stage 2 (Connections group).
- 2026-12-22: KAN-422 stage 2 (Connections group) merged (#436, `73655d8`); minors in KAN-422 comment 10328. Next: stage 3 (Packets group).
- 2026-12-23: KAN-422 stage 3 (Packets group) merged (#437, `88a01eb`); minors in KAN-422 comment 10329. Next: stage 4 (Rollups group).
- 2026-12-23: KAN-422 stage 4 (Rollups group) merged (#438, `6a057a2`); minors in KAN-422 comment 10330. Next: stage 5 (Overview group).
- 2026-12-23: KAN-422 stage 5 (Overview group) merged (#439, `392a830`); minors in KAN-422 comment 10331. Next: stage 6 (controls and finish).
- 2026-12-23: KAN-422 merged in 6 PRs (#435–#440, last `92adff5`) and Done. KAN-424 waits on KAN-421 (Jira Blocks; runbook row 3 said KAN-418). Next: KAN-327 capture catalog; spec to James first.
- 2026-12-23: KAN-447 stage 1 (feed credential) merged (#441, `5ee5513`). KAN-447 split from KAN-328 and blocks KAN-327/KAN-328. Next: KAN-447 stage 2; plan to James first.
- 2026-12-23: KAN-447 stage 2 (netmon-query, summary ingest) merged (#442, `e108c76`). Port-squatting risk tracked in KAN-448 (before stage 4). Next: KAN-447 stage 3; plan to James first.
- 2026-12-23: KAN-447 stage 3 (serving queries) merged (#443, `5538da8`); etherparse RUSTSEC bump merged (#444). Filed theme epic KAN-449 (KAN-450 to KAN-457), placed after KAN-421. Next: KAN-448 decision (port-9990 impostor), then KAN-447 stage 4; plan to James first.
- 2026-12-23: KAN-448 (feed handshake, challenge-response) merged (#445, `f377ce6`) and Done. Filed KAN-458 (same handshake for the relay control connection; James decides). Next: KAN-447 stage 4 plan to James.
- 2026-12-24: KAN-447 stage 4 (Linux installer, account boundary, CI boundary probes) merged (#446, `6560aa2`). Next: KAN-447 stage 5 (macOS installer); plan to James first.
- 2027-01-01: KAN-447 stage 5 (macOS installer, launchd daemon, `sandbox-exec` profile) merged (#447, `94a1afc`); KAN-447 Done (5 PRs, #441–#443, #446, #447). James's acceptance on his Mac passed all six steps (tier targets on an idle Mac). `js-yaml` advisory fixed in #450. Filed KAN-459 (flaky `tcp_samples_replay`) and KAN-460 (tier-targets CI timing; James decides). Next: KAN-327 capture catalog; spec drafted on its branch and reviewed in chat first (James, 2026-12-31).
- 2027-01-01: KAN-327 stage 1 (`capture_file_finalized` event) merged (#451, `3433648`); KAN-327 stays In Progress (stages 2–4 left). Codex finding fixed on `KAN-327-capture-drop-baseline`. Next: stage 2, the importer.
- 2027-01-02: KAN-327 stage 2 (preflight, importer, `packets.db`, `netmon_packet` crate) merged (#453, `8012dc8`); KAN-327 stays In Progress (stages 3–4 left). Index 110 bytes/frame after the approved schema shrink. Next: stage 3 (relay handover and UI); plan to James first.
- 2027-01-02: KAN-327 stage 3 (relay handover route, `recordings` query, Recordings panel) merged (#454, `d88cab9`); KAN-327 stays In Progress (stage 4 left). Next: stage 4 (Remove, 72-hour expiry, packet queries, load test); plan to James first.
