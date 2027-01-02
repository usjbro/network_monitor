# KAN-327 stage 3 merged — 2027-01-02

**Shipped:** #454 (`d88cab9`), stage 3 of 4 of the capture catalog; all 12 PR checks green. Plan: `docs/superpowers/plans/2027-01-02-capture-catalog-stage3-handover.md` (decisions A–D approved); as built in the spec.
- `netmon-query` answers a read-only `recordings` query (newest 256, or one `recordingId` with `announced`), plus `capBytes`/`usedBytes`.
- Relay route `POST /api/captures/index` takes `{runId, segment}` only, for a file finalized in this agent session (`lib/captures/finalized.ts`, at most 256, cleared on re-auth). `lib/captures/handover.ts` copies it into `inbox/` (source `O_NOFOLLOW`, `.part` `O_EXCL` 0640, fchown to the inbox group, hashed, fsynced, `link()` into place; stale own `.part` files swept after 10 min). Refusals: `already_indexed`, `not_announced`, `would_exceed_cap`, `source_changed`, `too_many_pending`, `inbox_unusable`.
- Recordings panel at the top of the Packets tab, behind `QUERY_SERVICE=1`, polls the catalog every 5 s.
- Reviews: /code-review 5 and Codex 3 (the same three), all fixed in `44b10e6`; security review no findings (optional hardening: open `inbox/` once and work relative to it). SonarCloud 0 issues.

**Left open:** KAN-460, KAN-458, KAN-449 questions, KAN-618, the `/dashboards` grey-box check. Locally, replay suites and Playwright can't run while James's agent holds 127.0.0.1:9990.

**Next:** stage 4 on `KAN-327-capture-retention` (`.worktrees/capture-retention`): Remove, the 72-hour expiry, packet queries and a load test. Plan first, to James.

---

# KAN-327 stage 2 merged — 2027-01-02

**Shipped:** #453 (`8012dc8`), stage 2 of 4 of the capture catalog; PR and main CI green. Plan: `docs/superpowers/plans/2027-01-01-capture-catalog-stage2-importer.md`; as built in the spec.
- New crate `capture-agent/packet-core/` (`netmon_packet`): pcapng reader/writer, BlockScanner, header parser. `capture_agent` re-exports `pcapng` and `parse`; `netmon-query` depends on it and not on `capture_agent`.
- `netmon-query` `src/catalog/`: preflight (refuses DSBs, unknown blocks, too many sections/interfaces), `query/packets.db` v1 keyed by integer `rec`, a checkpointed and resumable importer (5M frames, then `partial`; pauses at the shared cap, WAL included), and the inbox worker. The worker takes only feed-announced files, into a private 0600 copy in `query/captures/` whose size and SHA-256 match.
- Installers: `inbox/` read-write for the service, and the service account is in `netmon-clients` (to read the relay's 0640 handover files). Boundary probes on both platforms check both.
- Measured: 110 bytes/frame (James approved shrinking from 355), about 223k frames/s.
- Reviews: Codex 4, /code-review 5, security 6, SonarCloud 2, all fixed; replies posted on the Codex threads at James's request.

**Next:** stage 3 on `KAN-327-capture-handover` (`.worktrees/capture-handover`): the relay's `POST /api/captures/index`, the capture-panel "Index this recording" control, and the Recordings list. Plan first, to James. Carry into the plan: a `netmon-clients` member can delay an import by racing a bad file into the inbox (availability only). Open: KAN-618 (decoder label).

---

# KAN-327 drop-baseline follow-up merged — 2027-01-01

**Shipped:** #452 (`cea5586`): Codex's #451 finding fixed (the per-file drop baseline now moves on every rotation, even when the old file isn't reported). CI green; main's CI green except the macOS boundary job, which was cancelled twice (once on #452, once on main) without running a step after waiting 15 minutes for a macOS runner, and passed on rerun on #452. Worktrees `capture-catalog` and `capture-drop-baseline` removed.

**Next:** KAN-327 stage 2 on `KAN-327-capture-importer` (`.worktrees/capture-importer`). Plan: `docs/superpowers/plans/2027-01-01-capture-catalog-stage2-importer.md`. Two decisions go to James before code: A (move `pcapng.rs` and `parse.rs` into a new `netmon_packet` crate so `netmon-query` still doesn't depend on `capture_agent`) and B (leave the `l7.rs` decoder label out of stage 2).

---

# KAN-327 stage 1 merged — 2027-01-01

**Shipped:** #451 (`3433648`), stage 1 of 4 of the capture catalog. Spec (approved, all seven decisions): `docs/superpowers/specs/2027-01-01-capture-catalog-design.md`.
- The agent sends `capture_file_finalized` for each capture file it closes cleanly: run id (v4 UUID per start), segment, size, SHA-256 hashed while writing, packet count, first/last packet time, the file's own backpressure drops, and the reason (stopped, rotated, autostop, lowDisk). A torn file (any failed write) is kept on disk but not announced.
- The feed carries it with `path` removed; `netmon-query` parses it as a stream event and skips unknown types instead of dropping the connection. Upgrade `netmon-query` before or with the agent.

**Checks:** CI all green on `401257b` (live capture-file test and real-binary feed tests ran there); SonarCloud 0 issues; CodeQL and Snyk pass; security review no findings. main CI green on `3433648`. Locally, real-agent replay tests can't run while James's agent holds 127.0.0.1:9990.

**Follow-up on this branch:** Codex's second #451 finding: when a rotation opened the next file but the old one wasn't reported (torn or rename failed), the per-file drop baseline didn't move, so the next file's event counted both files' drops. `ring::Tick` now says `rotated`, and the writer resets the baseline. (Codex's first finding, failed writes, was already fixed in `401257b`.)

**Left open:** unchanged from the KAN-447 entry below (KAN-459, KAN-460, KAN-458, KAN-449, stale worktrees, ESLint 9). `lib/__tests__/fixtures/agent-wire-samples.jsonl` can be regenerated from a real agent once port 9990 is free.

**Next:** KAN-327 stage 2, the importer: `netmon-query` verifies inbox files against the size and hash from its own feed (keyed by run id and segment, never the file name or a sidecar), bounded preflight, resumable import into `packets.db`.

---

# KAN-447 done — 2027-01-01

**Shipped:** #447 (`94a1afc`), stage 5 of 5: the macOS installer. KAN-447 (query service part 1) landed in #441 (feed credential), #442 (summary ingest), #443 (serving queries), #446 (Linux installer) and #447. Operator guide: `capture-agent/query-service/packaging/macos/README.md`; acceptance checklist: `capture-agent/query-service/packaging/macos/ACCEPTANCE.md`.
- `install.sh` (run with sudo) creates the hidden `_netmon-query` account and the `netmon-query` and `netmon-clients` groups, lays out `/Library/Application Support/NetworkMonitor/`, and installs a launchd daemon that runs `netmon-query` inside a deny-by-default `sandbox-exec` profile. `--dry-run`, `--uninstall`, `--tier`, `--operator`.
- macOS doesn't enforce launchd's memory limit, so `netmon-query` checks its own RSS every 5 s and exits with code 3 over the tier budget; launchd restarts it.

**Checks:**
- CI all green on the final head: 21 macOS boundary probes (`service-is-sandboxed`, `no-network`, `no-control-token`, `watchdog-under-profile` and more) plus `nothing-left` and `operator-files-kept` after uninstall; the Linux probes; workspace tests; tier targets.
- James's acceptance on his M3 MacBook Air (macOS 26.6.2): uninstall, dry run, install, 21 probes, tier targets and uninstall all pass. Tier targets passed only on an idle Mac (home p95 109 ms, office 536, datacenter 890); under heavy load (Spotlight, load average 4–20) the office and datacenter series query hit the 5 s deadline. Details in `.ai/TEST_STATUS.md`.
- Reviews: SonarCloud gate passed, 0 open issues; CodeQL 0 alerts; Codex no findings.
- main CI on `94a1afc`: all jobs green. main on `d05b2c2` (#450) failed once on KAN-459 and passed on rerun.
- shellcheck not run (not installed).

**Left open:**
- KAN-459: `tcp_samples_replay` bulk-transfer test flakes (`tcpSampleRings` 0); failed on #447 and on main `d05b2c2`, passed on rerun.
- KAN-460 (James decides): the tier-targets CI step misses the office 1,000 ms p95 on slow runners (1,029 ms once); four options in the issue.
- Also waiting on James: KAN-458 (relay control handshake, wire change); KAN-449 open questions.
- Stale worktrees `.worktrees/clippy-rust-1-101` and `.worktrees/provenance`, and remote branch `KAN-447-stage4`, all merged; not removed.
- ESLint 9 is end-of-life (npm deprecation warning); no ticket yet.

**Next:** KAN-327, the capture catalog (opt-in durable index of finished, explicitly granted capture files). Worktree `.worktrees/capture-catalog`, branch `KAN-327-capture-catalog`. The spec is drafted on this branch and reviewed in chat before any code (James, 2026-12-31). First command: `cd .worktrees/capture-catalog && git log --oneline -3`.

---

# KAN-447 stage 4 merged — 2026-12-24

**Shipped:** #446 (`6560aa2`), the Linux installer and the account boundary, stage 4 of 5. Plan: `docs/superpowers/plans/2026-12-23-query-service-stage4-linux-installer.md`. Operator guide: `capture-agent/query-service/packaging/linux/README.md`.
- `install.sh` (run with sudo) creates the `netmon-query` account and the `netmon-clients` group, lays out `<root>/{query,run,feed,inbox}`, installs the binary and a sandboxed systemd unit, writes `config.json` as the account, and checks the service stayed up. Re-running it converges.
- Options: `--operator` (required), `--tier`, `--cap-bytes` (16 MiB or more), `--root` (must end in `network-monitor`), `--binary`, `--dry-run`, `--uninstall`.
- Hardening: every ancestor of the root is checked (root-owned, not group/other-writable; only root-owned symlinks); all actions use the resolved path. A re-install or uninstall takes the root from the installed unit.
- CI: every PR does a real install and runs 15 boundary probes (no control token, home, TLS key or capture device; the feed handshake; the relay UID answered and others refused; and more), then uninstalls and checks nothing is left.

**Checks:**
- Workspace 1,593 passed; CI all green on `23f3ddf`, all 15 probes passed.
- A negative run with the installer replaced failed every probe.
- Reviews, all findings fixed: three security-guidance rounds; the final review (a non-dedicated `--root` could make uninstall delete `/var/run`); `/code-review` 5 Important; SonarCloud 73 S7688 (`[[ ]]`), now 0. `/security-review`: no findings. Codex: no findings.
- shellcheck not run (not installed).

**Deferred minors:** uninstall can stop halfway if a process survives the stop (re-run finishes); a leftover `netmon-query` group without the user fails a re-install; a changed `--operator` leaves the old one in `netmon-clients`; `service-holds-feed` can flake on timing (never passes wrongly); the read-denied probes count "not found" as denied; agent-before-installer isn't probed.

**Watch:** the office-tier p95 test measured 1,009 ms once against 1,000 ms (passed on rerun). main's `live_loopback` failure on `f377ce6` passed on rerun, so it's intermittent.

**Waiting on James:** KAN-458 (relay control handshake, wire-protocol change); KAN-449 open questions (theme flag; pure black on terminal themes).

**Next:** KAN-447 stage 5, the macOS installer (launchd). The plan goes to James first.

---

# KAN-448 merged — 2026-12-23

**Shipped:** #445 (`f377ce6`), the feed handshake. James chose mutual challenge-response.
- **The exchange:**
  - `netmon-query` sends `feed_hello` with a random nonce.
  - The agent answers `feed_challenge` with its own nonce and an HMAC-SHA256 proof under the feed token.
  - `netmon-query` checks that proof before it sends `feed_proof`.
- **What it means:** the feed token never crosses the socket. A program of another user on port 9990 while the agent is down gets neither the token nor a proof, and nothing it sends is stored. `netmon-query` reports "agent did not prove the feed token".
- **Rules:** one 5 s deadline for the whole handshake; 256-byte handshake lines. A plain `authenticate` line with the feed token is refused.
- **Dependency:** `netmon-query` gained `ring`, already in the lockfile.
- **Docs:** `docs/wire-protocol.md` ("Feed credential"), `docs/security.md`, `THREAT_MODEL.md`.

**Checks:**
- Workspace 1,592 passed; real agent with `netmon-query` 3/3; CI all green.
- Mutation checks confirmed that the impostor tests catch a missing proof check.
- `/security-review`: no findings. `/code-review`: 2 minors, both fixed.
- CodeQL flagged two hard-coded test nonces; the tests now use `ring::rand::generate`.

**Filed:** KAN-458, the same handshake for the relay's control connection. It's a wire-protocol change, so James decides before work starts.

**Left over:** a program running as the agent's own user can read the token files, and a program holding the port can deny service. Both are documented.

**Next:** KAN-447 stage 4, the Linux installer and the account boundary. The plan goes to James first.

---

# KAN-447 stage 3 merged — 2026-12-23

**Shipped:** #443 (`5538da8`): query service part 1, stage 3 of 5. Plan: `docs/superpowers/plans/2026-12-23-query-service-stage3-serving-queries.md`. Protocol: `docs/query-protocol.md`.
- `netmon-query` serves read-only queries on `<root>/run/query.sock` (0660). It accepts only the peer UID in `config.json` `relayUid`; without one it serves no socket.
- Four kinds: series, top, findings and coverage. SQL is fixed, with bound parameters only.
- Limits:
  - 10,000 rows;
  - 64 MiB;
  - 5 s from the moment the request is read (time in the queue counts);
  - 2 s per statement;
  - 4 running and 32 waiting, then busy (also after 5 s in the queue).
- A client that closes its side cancels its query.
- The relay serves `POST /api/query` behind `QUERY_SERVICE=1`, for signed-in callers only. Its validation runs the same fixture as Rust, and a caller's abort closes the socket.
- No UI uses it yet.

**Checks:**
- Rust 1,576 passed; CI all green.
- Tier targets, release build, 72 h of history: p95 108, 532 and 544 ms against 500, 1,000 and 2,000 ms. RSS 22–26 MiB against 256, 512 and 1,024 MiB.
- Reviews, all findings fixed:
  - Opus final review: 0 Critical or Important; 2 minors re-graded and fixed.
  - `/code-review`: 2 Important.
  - Codex: 4 P2.
  - CodeQL: the UID in a log line.
  - SonarCloud: 22 duplicated lines, now 0.
- `/security-review`: no findings.

**Also merged:** #444 (`38733aa`), etherparse 0.20.5 for RUSTSEC-2026-0720 and -0721. These had failed CI's audit; the agent doesn't reach either code path. `Cargo.toml` now requires at least 0.20.5.

**Filed:** epic KAN-449, dashboard themes (KAN-450 to KAN-457), placed after KAN-421. Two open decisions for James: a feature flag for the new themes, and keeping pure black on the terminal themes.

**Left open:**
- **KAN-448**, the port-9990 impostor. Its text says "before stage 4 (the query API)", but the API was stage 3. Stage 4 (the installer) is what makes the service run for real, so the fix needs James's decision before stage 4.
- Deferred minors:
  - `bind` replaces a live second instance's socket;
  - no route test for cross-site 403 with zero socket connections;
  - the parity test compares validity, not error text.

**Next:** KAN-448 decision, then KAN-447 stage 4 (Linux installer and account boundary); plan to James first. Branch `KAN-447-stage4` in `.worktrees/dashboard-data-layer`.

---

# KAN-447 stage 2 merged — 2026-12-23

**Shipped:** #442 (`e108c76`): query service part 1, stage 2 of 5: Cargo workspace and the `netmon-query` crate, which reads the agent's read-only feed and keeps per-minute summary history in SQLite (`<root>/query/summaries.db`: WAL, 0600 in 0700, 72 h retention, 2 GiB cap, checked after each closed minute and hourly). Plan `docs/superpowers/plans/2026-12-23-query-service-stage2-summary-ingest.md`.
- Feed client rereads the token before every attempt; ticks assembled with the browser's tick and epoch rules; rollups stored as deltas per series (first row holds the full total); findings by capture minute unless more than 5 min from the tick; configuration epochs; gaps for disconnects, skipped ticks, an ingest that falls behind, oversized ticks and failed writes.
- A reopened minute merges into its stored row and is marked partial; a same-run reconnect keeps the open minute and the configuration.

**Checks:** cargo test 1,520 passed; real-agent replay 3/3; CI all green. Largest feed line 290 KB (datacenter), under 1/14 of the 4 MiB limit. Home load against the real agent: RSS 5.7–9.3 MB, about 1.3 GiB at 72 h. Opus review, `/code-review` (9 Important), security review and Codex (4 P2) findings all fixed.

**Left open:** KAN-448 (a local program holding 127.0.0.1:9990 while the agent is down can pose as the agent and forge history); decide before stage 4. `cargo audit` not run locally (CI runs it).

**Next:** KAN-447 stage 3 (serving queries: socket, request kinds, relay route behind `QUERY_SERVICE=1`); plan to James first. Branch `KAN-447-stage3` in `.worktrees/dashboard-data-layer`.

---

# KAN-447 stage 1 merged — 2026-12-23

**Shipped:** #441 (`5ee5513`): query service part 1, stage 1 of 5: the read-only agent feed credential, behind `AGENT_FEED_CREDENTIAL=1` (off). Spec `docs/superpowers/specs/2026-12-23-query-service-part1-design.md`, plan `docs/superpowers/plans/2026-12-23-query-service-stage1-feed-credential.md`.
- Second per-launch token in `<NETMON_QUERY_ROOT>/feed/` (dir 2750 setgid, group `netmon-query`; file 0640). A feed connection gets only the 12-type allowlist (`capture-agent/src/feed.rs`), with each finding's summary replaced by fixed per-code text; any input closes it, even mid-write; a write stalled 30 s closes it; one feed connection at a time.
- Order changed from the old runbook: KAN-447 (split from KAN-328) goes before KAN-327, and blocks both (James, 2026-12-23).

**Checks:** cargo test 1,435 passed; vitest 3,029 (5 known macOS `follow-replay-audit` failures); CI 10/10. Agent CPU with a feed client 0.98x without (limit 1.05). Opus review 2 Important fixed; `/code-review` 2 fixed; security review clean; Codex P2 (input during a blocked write) fixed.

**Left open (minors):** the tick path doesn't apply the finding rewrite (findings are stream-only); a new `FindingCode` is withheld silently; stderr checked for a token only on the failure path; `any_input_closes` doesn't check agent state; `control_auth::feed_credential_path()` unused by main.

**Carry forward:** stage 2 storage must choose field by field: `endpoint_rollup`/`conversation_rollup` carry host, observed DNS name, process name and JA3 label; `agent_status` the replay path; `capture_config` the BPF filter. Stage 4 installer (root) must create `feed/` as 2750.

**Next:** KAN-447 stage 2 (workspace, `netmon-query` crate, summary ingest into SQLite): plan to James first. Branch `KAN-447-stage2` in `.worktrees/dashboard-data-layer`.

---

# KAN-422 done — 2026-12-23

**Shipped:** client data layer (D5), 6 PRs: #435 (core and feed), #436 (Connections), #437 (Packets), #438 (Rollups), #439 (Overview), #440 (`92adff5`, controls and finish). Spec `docs/superpowers/specs/2026-12-22-client-data-layer-design.md`.
- Stage 6: `useControl` (one set per data layer), `parseCommand` + `useCommands`, `useDisplayFilter`, `useSignInSync`, `useStaleTimer`, `DataLayer.clearLiveBuffers`; `TabBar`, `AppHeader`, `EnrichmentDisclosure`. `app/page.tsx` 212 lines (about 1,300 before stage 1). `docs/architecture.md` §3 and the Project Map updated.
- No visible change apart from the `buffer` ceiling (10,000), by design.

**Checks:** vitest 3,028 passed (5 known macOS `follow-replay-audit` failures); Playwright production 12/12, relay-auth 5/5, dashboards 5/5; CI 10/10. Final memory: heap after gc 58.5 MB at 100,000 events, 51.7 MB after 1,000,000. Opus review's 2 Important findings fixed; `/code-review` and security review clean.

**Left open:** `docs/architecture.md` §3 still calls the header's CPU%/memory%/hostname/uptime static invented values (predates KAN-422). Earlier stage minors in KAN-422 comments 10327–10331.

**Order conflict:** KAN-424 (extension registry) is listed beside KAN-422 in `.ai/BACKLOG_RUNBOOK.md` row 3 ("unblocked by KAN-418"), but Jira has KAN-424 blocked by KAN-421 and its description says "Depends on D4". The runbook says Jira Blocks links hold, so KAN-424 waits for KAN-421.

**Next:** KAN-327 (opt-in capture catalog and durable packet index), `needs-spec`: spec to James first. Branch `KAN-327-capture-catalog` in `.worktrees/dashboard-data-layer`.

---

# KAN-422 stage 5 merged — 2026-12-23

**Shipped:** #439 (`392a830`): client data layer stage 5 of 6 (Overview group). Plan `docs/superpowers/plans/2026-12-23-client-data-layer-stage5.md`.
- `DashboardTab`, `LayerTab`, `IoTab` (with `sendIoSeries`, moved unchanged) and `FindingsTab` read their own slices; the views are unchanged.
- `components/StatusBanners.tsx`: mode, capture loss, delivery loss, decrypting and the four dismissible error banners, moved unchanged and in order. SignInNotice and the enrichment disclosure stay in the page.
- `app/page.tsx` 703 lines.

**Checks:** vitest 3,002 passed (5 known macOS `follow-replay-audit` failures); page tests 261/261; Playwright on production builds 12/12, relay-auth 5/5, dashboards 5/5. CI 10/10 after one rerun of the Rust job (`live_loopback` `authentication_rejects_without_feed_or_control_side_effects` flaked; no Rust change). Opus review 0 Critical/Important; `/code-review`, security review and Codex clean.

**Left open (minors, KAN-422 comment 10331):** `sendIoSeries` is a non-component export in a component file; no new test for a Findings flow link or an IO interval click through `IoTab`; `DashboardTab` and `LayerTab` each memoize `mergeLayerStats`.

**Next:** KAN-422 stage 6 (controls into `useControl`, page under 300 lines, final memory measurement, `docs/architecture.md`; retain `packets` in `usePacketNav`). Worktree `.worktrees/dashboard-data-layer`, branch `KAN-422-stage6-controls`.

---

# KAN-422 stage 4 merged — 2026-12-23

**Shipped:** #438 (`6a057a2`): client data layer stage 4 of 6 (Rollups group). Plan `docs/superpowers/plans/2026-12-23-client-data-layer-stage4.md`.
- `components/HostsTab.tsx` reads endpoints, conversations, interface loading, stale marker and enrichment from the layer; lookups are keyed by host.
- `components/TopologyTab.tsx` reads live layers, protocol hierarchy and service times; `EndpointsView`, `ProtocolMatrixView` and `ServiceTimeView` unchanged.
- `app/page.tsx` 901 lines; unused page enrichment fields and `interfaceLoading` removed.

**Checks:** vitest 2,992 passed (5 known macOS `follow-replay-audit` failures); Playwright on production builds 12/12, relay-auth 5/5, dashboards 4/5 then 5/5 three times (keyboard-arrange test flaky; no dashboards code changed). Opus review 0 Critical/Important; `/code-review` and security review clean. Codex did not review (usage limit).

**Left open (minors, KAN-422 comment 10330):** double blank line in `app/page.tsx`; hosts-tab test header names a stale marker it doesn't test; no end-to-end host-keyed lookup test; the page still subscribes to enrichment slices.

**Next:** KAN-422 stage 5 (Overview group: DashboardView, LayerDetailView, IoGraphView, FindingsPanel, capture status). Worktree `.worktrees/dashboard-data-layer`, branch `KAN-422-stage5-overview`.

---

# KAN-422 stage 3 merged — 2026-12-23

**Shipped:** #437 (`88a01eb`): client data layer stage 3 of 6 (Packets group). Plan `docs/superpowers/plans/2026-12-22-client-data-layer-stage3.md`.
- `components/PacketsTab.tsx` reads packets, decrypted segments, findings, capture stats and the packet buffer limit from the layer; `PacketStreamView` unchanged.
- `lib/datalayer/use-packet-nav.ts`: the IO drill (JAM-18 Task 4) and ladder-frame focus (KAN-130 P7), opened from other tabs; reads the layer at click time.
- `timed` and `DrillHeader` moved to `lib/io-graph.ts`; `lib/datalayer` imports no component (SonarCloud S7788). `app/page.tsx` 948 lines.
- The stage 1 clamp test (`page-command-bar-capture`, 10,050 packets) got a 30 s timeout: about 8 s on CI runners. It had also failed main's CI after #436.

**Checks:** vitest 2,986 passed (5 known macOS `follow-replay-audit` failures); Playwright on production builds 12/12, relay-auth 5/5, dashboards 5/5; CI 10/10 on `cd6a53d`. Opus review 0 Critical/Important; `/code-review` and security review clean. Codex did not review (usage limit).

**Left open (minors, KAN-422 comment 10329):** `usePacketNav` reads `packets` without retaining it (alive only through the page's F4 count; stage 6 must retain it); unused re-exports of `timed` and `DrillHeader`; packets-tab drill fixture cast `as never`.

**Next:** KAN-422 stage 4 (Rollups group: EndpointsView, ProtocolMatrixView, ServiceTimeView). Worktree `.worktrees/dashboard-data-layer`, branch `KAN-422-stage4-rollups`.

---

# KAN-422 stage 2 merged — 2026-12-22

**Shipped:** #436 (`73655d8`): client data layer stage 2 of 6 (Connections group). Plan `docs/superpowers/plans/2026-12-22-client-data-layer-stage2.md`.
- `layer.enrichment` (`EnrichmentController`: lookups with 25 s timeout, mode, disclosure, clear rules) and `layer.traceroute` (`TracerouteController`: start, restore the previous trace on refusal) replace page state; slice `controlError` holds the banner text.
- Hooks `useEnrichment`, `useTraceroute`, `useStaleSince`, `useTcpGraphs(live)`, `useFollowStream()`; pure `captureDegraded(stats)`.
- `components/ConnectionsTab.tsx` reads its own data; the existing views keep their props. `app/page.tsx` is 996 lines.
- `PanelTab` moved to `lib/tcp-graphs.ts` (SonarCloud S7788: `lib/` must not import `components/`).

**Checks:** vitest 2,974 passed (5 known macOS `follow-replay-audit` failures); Playwright on production builds 12/12, relay-auth 5/5, dashboards 5/5; Follow Stream acceptance 18/18 browser, 4/4 cargo (live recapture not run: Linux only). CI 10/10. Opus review 0 Critical/Important; `/code-review` and `/security-review` clean. Codex did not review (usage limit).

**Left open (minors, KAN-422 comment 10328):** failed-POST half of two lookups untested; hooks return new functions each render; two forwarding helpers in the page; `DataLayer.stop()` leaves lookup timers pending. `lib/datalayer/feed.ts` still imports `timed` from `components/IoGraphView` (same Sonar rule; move in stage 3).

**Next:** KAN-422 stage 3 (Packets group). Worktree `.worktrees/dashboard-data-layer`, branch `KAN-422-stage3-packets`.

---

# KAN-422 stage 1 merged — 2026-12-22

**Shipped:** #435 (`cb11ef9`): client data layer stage 1 of 6 (core and feed). Spec `docs/superpowers/specs/2026-12-22-client-data-layer-design.md`.
- `lib/datalayer/`: `Slice`, one slice per former page state (`slices.ts`), `DataLayer` registry (refcount, 5 s grace, only live data evicted, `EVICTABLE`), `useSlice`/`useDataLayer`, `<DataLayerProvider retainAll>`, `HistoricalSubscription` (latest answer wins, superseded requests aborted).
- `feed.ts` `startFeed(layer)`: the page's old feed effect, moved line for line (KAN-314 ticks, epochs, tombstones, restart reset, delivery loss, IO rAF, KAN-105 sign-in). Page-owned side effects use `layer.on` (`interface_changed` closes Follow Stream; `connection_enrichment` clears lookup timers).
- `app/page.tsx` reads its data from the layer (about 1,300 lines). `buffer` limits are capped at 10,000 and the cut is reported in the control error banner.
- No flag, no dependency, no wire change.

**Checks:** vitest 2,956 passed (5 known macOS `follow-replay-audit` failures); Playwright on production builds 12/12, relay-auth 5/5, dashboards 5/5. Memory test: 1,000,000 events, 20 subscribers, buffers at the ceiling, heap flat at 66.1–66.4 MB. Opus review 2 Important fixed; `/code-review` and `/security-review` clean.

**Left open (minors, KAN-422 comment 10327):** `setQuery` sync throw; `retainAll` change restarts the feed; updater throw skips listeners; provider test doesn't assert the single sign-in; each packet copies the whole buffer at the ceiling. `useFeedStatus()` deferred to stage 2.

**Next:** KAN-422 stage 2 (Connections group plus the Follow Stream acceptance checks). Worktree `.worktrees/dashboard-data-layer`, branch `KAN-422-stage2-connections`.

---

# KAN-331 done — 2026-12-22

**Shipped:** #434 (`18ecb36`): dashboard layout engine (D2–D3), behind `DASHBOARDS=1` (off by default).
- Pages `/dashboards` (list, new) and `/dashboards/<id>`. They render client-only because the CSP is `style-src 'self'`.
- Each dashboard is tabs of collapsible sections, and each section is a react-grid-layout 3.1.0 grid (pinned).
- View and edit modes.
- Keyboard move and resize: Enter picks up, arrows move, Shift+arrows resize, Alt+Up/Down moves within the tab, Escape cancels. Keyboard moves use the library's move and compaction, and screen-reader announcements cover each step.
- Manual Save. Back/Forward and links ask before dropping unsaved edits (`useNavigationGuard`, KAN-446 #8).
- One view-only column below 768 px.
- Saved format v2 (`lib/dashboards/schema.ts`). v1 files are upgraded on load, unplaced gadgets are placed, and `<id>.v1.json` is kept on the first save.
- Pure layout ops are in `lib/dashboards/layout-ops.ts`.
- Gadgets are placeholders. New gadgets have source `'none'`, which KAN-421 must treat as "no source yet".

**Checks:**
- CI 10/10 on `5576eea`.
- New browser suite `playwright.dashboards.config.ts` (port 3102, temp `DASHBOARD_DIR`) runs as a CI step. Its CSP assertion runs only with `E2E_PRODUCTION=1`.
- Reviews, all fixed: fresh Opus review (5), `/code-review` (3), Codex (1 new: sign-in recovery link), SonarCloud (1). `/security-review`: no findings.
- Known: the 5 macOS `follow-replay-audit` failures.

**Left open:** KAN-446 now also lists KAN-331's 8 deferred minors (comment 10326).

**Next:** KAN-422 D5 client data layer (per-gadget bounded subscriptions replacing `app/page.tsx` global state). Worktree `.worktrees/dashboard-data-layer`, branch `KAN-422-dashboard-data-layer`. Spec and plan to James first.

---

# KAN-418 done — 2026-12-22

**Shipped:** #432 (`a333b2b`): dashboard configuration model D1, behind `DASHBOARDS=1` (off by default). Schema v1 and validator (`lib/dashboards/schema.ts`), forward migrations with a read-only fallback, a relay file store in `.data/dashboards/` or `DASHBOARD_DIR` (0600 files, 0700 directory, atomic writes, revision-checked saves), `/api/dashboards` routes, and `useDashboardDraft` (draft, Save, Discard, leave prompt). Also #433 (`1acf825`): `parse5` 8.1.1 for GHSA-wp8c-jm64-5g84, which had turned CI's npm audit red on every branch. KAN-215 is Done (#431, `306a7c7`).

**Checks:** CI 10/10 on `6ced59a`, main CI green on `a333b2b`. Opus whole-branch review (2 Important, fixed), `/code-review` (4 Important, fixed), `/security-review` (no findings), SonarCloud (3 issues, fixed), Codex (1: the 16 KiB JSON cap counted UTF-16 units, now UTF-8 bytes; fixed). Known: the 5 macOS `follow-replay-audit` failures.

**Left open:** KAN-446 (KAN-418 minors). Its #8, blocking in-app route changes while a draft is dirty, belongs to KAN-331.

**Next:** KAN-331 layout engine (grid, view/edit modes, keyboard move and resize), worktree `.worktrees/dashboard-layout-engine`, branch `KAN-331-dashboard-layout-engine`. `react-grid-layout` is approved (2026-12-14, pin the version). Spec and plan to James first.

---

# KAN-215 phase 4 merged; provenance shipped, off by default — 2026-12-21

**Shipped:** #430 (`c83c7e5`): `fieldProvenance` on `scan_job`, `scan_result`, `scan_change` and `security_finding` (and in the list and detail replies), behind `PROVENANCE=1`. The scan and findings stores stay bare. With all four phases merged (#427–#430), `docs/feature-flags.md` now says "shipped, off by default"; turning it on by default is James's call.

**Checks:** CI 10/10 on `13b91cb`, main CI green on `c83c7e5`; SonarCloud gate passed (0% new duplication), CodeQL 0 alerts. Opus whole-branch review (1 Important: finding `summary` label, fixed), `/security-review` (no findings), `/code-review` (1 Important: `get_scan_job` reply can exceed the relay's 16 MiB line cap; flag-independent and unreachable today, so deferred to KAN-406, comment 10318), Codex clean.

**Left open:** KAN-445 (deferred minors from phases 1–4). James to decide: io_buckets `capture_drops` on every line of a batch (phase 2).

**Now:** James approved the dashboard-first order (`.ai/BACKLOG_RUNBOOK.md` "Order across runbooks"). Next: KAN-418, configuration model.

---

# KAN-215 phase 3 merged; phase 4 started — 2026-12-21

**Shipped:** #429 (`a925e9d`): `fieldProvenance` on `packet` (and every field row), `finding`, `capture_stats`, `delivery_status` (agent, and the relay's per-tab one) and `capture_config`, behind `PROVENANCE=1` (off by default; flag-off output byte-identical). Packet cost: labels add 56–66% to a packet line (`.ai/TEST_STATUS.md`).

**Checks:** CI 10/10 on `10d0b1c`, main CI green on `a925e9d`; SonarCloud gate passed (0 issues, 0% new duplication). Opus whole-branch review (1 Important: `ifDropped` off Linux, fixed), `/code-review` (1 Important: unanswered-request timestamp clock, fixed), `/security-review` (no findings), Codex clean on `19e2b6c`. Known: the 5 macOS `follow-replay-audit` failures.

**Left open:** KAN-445 (deferred minors from phases 1–3). James to decide: io_buckets `capture_drops` on every line of a batch (phase 2; a revert is `cecefdb`, `5676280`).

**Now:** phase 4 (`scan_job`, `scan_result`, `scan_change`, `security_finding`), worktree `.worktrees/provenance-phase4`, branch `KAN-215-provenance-phase4`. Plan to James first. Then the phase 5 close-out (`docs/feature-flags.md` to "shipped, off by default").

**After all four phases:** reorder the backlog dashboard-first (show James first); KAN-354 folds into that order.

---

# KAN-215 phase 2 merged; phase 3 started — 2026-12-21

**Shipped:** #428 (`bdf62f2`): `fieldProvenance` on `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `io_buckets`, `tcp_samples`, behind `PROVENANCE=1` (off by default; flag-off output byte-identical). io_buckets and tcp_samples line bounds still hold with labels on.

**Checks:** CI 10/10 on `5676280` and main CI green on `bdf62f2`; SonarCloud gate passed (0 new issues). Opus whole-branch review (1 Important, fixed), `/security-review` (no findings), `/code-review` (1 Important, fixed), Codex (one P2, already fixed; re-review clean). Known: the 5 macOS `follow-replay-audit` failures.

**Left open:** KAN-445 (phase 1 P2 plus deferred minors from both phases). James to decide: io_buckets `capture_drops` marks every line of a batch, and carried pieces keep it. The plan said first line only; a revert is two commits (`cecefdb`, `5676280`).

**Now:** phase 3 (`packet`, `finding`, `capture_stats`, `delivery_status`, `capture_config`), worktree `.worktrees/provenance-phase3`, branch `KAN-215-provenance-phase3`. The spec requires measuring `packet` size against the delivery budget and reporting it to James before merging. Phase 4 after.

**After all four phases:** reorder the backlog dashboard-first (show James first); KAN-354 folds into that order.

---

# KAN-215 phase 1 merged; phase 2 started — 2026-12-19

**Shipped:** #427 (`b3576ac`): per-field provenance (`fieldProvenance`) behind `PROVENANCE=1`, off by default; flag-off output byte-identical.
- Labelled: `connections_snapshot`, `measurement_session`/`state`/`sample`/`summary`, `traceroute_hop` (agent); `connection_enrichment`, `geo_hop_update` (relay).
- Core: Rust `capture-agent/src/model/provenance.rs`, `measurement/labels.rs`; TS `lib/model.ts` (`readFieldProvenance`, `uncovered`). Reference: `docs/data-model.md` "Field provenance".
- Checks: CI 10/10 on `0006bed`, SonarCloud gate passed (0 issues), CodeQL/Snyk passed. Opus whole-branch review, `/security-review`, `/code-review` and two Codex rounds addressed; see PR body.

**Follow-ups:** KAN-445: Codex's open P2 (a failed GeoIP lookup's `lookup_failed` entry never reaches traceroute state in `app/page.tsx`) and the 7 deferred review minors.

**Now:** phase 2 (rollups and series: `endpoint_rollup`, `conversation_rollup`, `protocol_hierarchy_update`, `service_time_update`, `io_buckets`, `tcp_samples`), worktree `.worktrees/provenance-phase2`. Phases 3–4 after.

**After all four phases (James, 2026-12-17/19):** reorder the backlog dashboard-first (show James first); KAN-354 folds into that order.

---

# KAN-215 phase 1 in review — 2026-12-17

**Branch** `KAN-215-provenance` (worktree `.worktrees/provenance`): per-field provenance behind `PROVENANCE=1` (agent and relay), off by default; flag-off output byte-identical.
- Rust: `model/provenance.rs` (labels, confidence rules, compact form = source `capture` only, `uncovered`), `measurement/labels.rs` (labels encoded measurement JSON; kinds label their own samples/summaries via `Measurement::label_sample`/`label_summary`), `flow.rs` `AppProtocolBasis`, `wire.rs` `connection_provenance`, `trace_route.rs` hop maps.
- TS: `lib/model.ts` mirror and `readFieldProvenance`; mappers keep maps; relay labels `connection_enrichment` and `geo_hop_update` (`lib/enrichment*.ts`, `lib/geoip*.ts`, `lib/stream-response.ts`).
- Docs: `docs/data-model.md` "Field provenance", wire/enrichment/geoip protocol docs, `docs/feature-flags.md`, `.env.example`.
- Checks: see `.ai/TEST_STATUS.md`. Rulings and 7 deferred minors are in the PR body.

**Next (James, 2026-12-17):** after KAN-215 is complete, reorder the backlog dashboard-first so each later issue's data flows into the dashboard as it lands; KAN-354 (approved next) folds into that order. Show James the order before working it. Phases 2–4 of KAN-215 are still to come.

---

# KAN-210 done; KAN-215 started — 2026-12-17

**Shipped:** #426 (`31e3ba2`): the shared data model, with no wire change.
- `capture-agent/src/model/`: `Subject`, `EvidenceRef`/`EvidenceKind` (from `security::model`) and `Completeness` (from `measurement::stats`) moved here, re-exported from the old paths; `RetentionClass` with a `RETENTION` constant on the measurement, scan, scan-audit and findings stores; `canonical_mac`, `canonical_ip`, `device_key`/`DeviceKey`, `AddressLink`/`LinkSource`.
- `lib/model.ts` mirrors it; `lib/types.ts` keeps the `Security*` names as aliases. Shared fixtures in `capture-agent/tests/fixtures/model/`.
- `docs/data-model.md` is the living reference, including the event-to-model table.
- Spec `docs/superpowers/specs/2026-12-16-unified-data-model-design.md`; plan `docs/superpowers/plans/2026-12-17-unified-data-model.md` (run natively).

**Checks:**
- CI 10/10 on the final head; main CI and CodeQL passed on `31e3ba2`. SonarCloud quality gate passed. Codex: no major issues.
- Fresh whole-branch reviewer (Opus): 0 Critical/Important, 4 Minor; its Rust-vs-TS differential of 450,103 IP/MAC inputs had 0 mismatches. `/security-review`, `/code-review`: none.

**Left open:**
- KAN-444: the 4 Minor findings (before KAN-247/KAN-404 produce address links).
- KAN-442: James decided items in chat 2026-12-17 (Jira comments): item 7, seed the scan job id counter past the store's newest id; `store_full` refusals write a `job_refused` audit line.
- Security spec 2 (passive detectors) has never been drafted; the runbook's "James approves spec 2" needs a draft first.
- The 5 known macOS `follow-replay-audit` failures remain.

**Next:** KAN-215 (provenance and confidence), design spec first. James's decisions (chat 2026-12-17): a `provenance` entry on every wire event; every field labelled; an additive parallel map behind a flag, off by default; confidence `high|medium|low|unknown` plus registered reason codes; phased PRs, mixed events first, flag off until all families are done; conflicts keep one value plus `alternatives` and `conflicting_sources`; producer marks `stale` from registered per-source max ages; wire and types only, no UI. Worktree `.worktrees/provenance`, branch `KAN-215-provenance`. First step: write the spec from these decisions, then to James.

# KAN-414 done; KAN-210 started — 2026-12-16

**Shipped:** #424 (`38d8bc8`): the security finding model behind `SECURITY_FINDINGS=1`. No detector produces findings yet (security spec 2 adds the first).
- `capture-agent/src/security/`:
  - `model` holds the six grades with minimum evidence enforced, and an empty code registry;
  - `findings` holds de-duplication, the 20-per-second-per-detector limit, the lifecycle and a 4,096-finding cap;
  - `store` is `~/.network-monitor/security/findings.jsonl` (16 MiB, 3 days). Repeats are coalesced, and it compacts when full;
  - `dispatch` handles `ack_security_finding`, `resolve_security_finding`, `list_security_findings` and `get_security_finding`.
- Findings are sent only when both the agent and the relay have caller auth.
- `delivery_status` gains `securityFindingsDropped`.
- `BoundedLog` moved to `capture-agent/src/bounded_log.rs` and gained `compact`.
- The product definition is now in `docs/architecture.md` and `README.md`.
- Plan: `docs/superpowers/plans/2026-12-16-security-findings.md`.

**Checks:**
- CI passed on `6aacea3`. SonarCloud: 0 issues, 0 hotspots.
- Codex: no major issues on `6aacea3`, after 7 P2 points over three rounds, all fixed.
- Reviews:
  - Fresh whole-branch reviewer: 2 Important (evidence trimming; one noisy finding filling the store), fixed.
  - The docs over-claimed that the relay gates findings. I re-graded that to Important and fixed it in code.
  - `/code-review`: 2 Important (recompaction on every finding; a write error stopping new findings), fixed.
  - `/security-review`: none.
- Main CI on `38d8bc8` was still running when this was written.

**Left open:**
- KAN-443 holds security findings follow-ups 1–12. None can trigger until a detector exists.
- KAN-442 holds the scan store follow-ups. Items 7 and 10 need James.
- KAN-441 holds the scan hardening due before KAN-404.
- The 5 known macOS `follow-replay-audit` failures remain.

**Next:** KAN-210 (unified observability data model, XL). Wave 2, item 6; it blocks KAN-215 and the dashboard critical path. The issue says design spec first, so the spec goes to James before any code. Worktree `.worktrees/kan-210-data-model`, branch `KAN-210-data-model`. First step: brainstorm the spec with James.

# KAN-403 done; KAN-414 started — 2026-12-16

**Shipped:** #423 (`b95816a`): the scan store and the read controls.
- `capture-agent/src/scan/jsonl.rs` `BoundedLog` is now shared by the audit log and the new `scan/store.rs`.
- The store is `~/.network-monitor/scan/store.jsonl`, 64 MiB. A start reserves room for the job's record; with none, it is refused with `store_full` and nothing is written to the audit log.
- The newest 256 ended jobs are reloaded at startup.
- New controls: `list_scan_jobs` and `get_scan_job`, replying `scan_job_list` and `scan_job_detail` (at most 1,000 results).
- `scan_job` gains `queuedAtMs` and `endedAtMs`.
- An hourly prune covers the store, the audit log and ended jobs held in memory. It uses the current policy's retention, or the last loaded one's while no policy is loaded. This closes KAN-441 item 4.
- Plan: `docs/superpowers/plans/2026-12-15-scan-store.md`.

**Checks:**
- CI passed on the final head (450950d). SonarCloud: 0 issues, 0 hotspots. CodeQL passed. Codex: no major issues on `3f98566`.
- Main CI on `b95816a` was still running when this was written.
- Reviews:
  - Fresh whole-branch reviewer: 1 Important (expired jobs stayed in memory), fixed.
  - `/security-review`: none.
  - `/code-review`: 2 fixed (a failed reload lengthened retention; an unavailable store said "no results").

**Left open:**
- KAN-442 holds the store follow-ups, items 1–12. Most matter from KAN-404/406. Two need James:
  - Item 10: should a `store_full` refusal write an audit `job_refused` line?
  - Item 7: job id reuse after a restart in the same millisecond.
- KAN-441 items other than 4 are still open (before KAN-404).
- The 5 known macOS `follow-replay-audit` failures remain.

**Next:** KAN-414 (security finding model). Spec `docs/superpowers/specs/2026-12-14-security-findings-design.md`, approved 2026-12-14. Worktree `.worktrees/kan-414-security-findings`, branch `KAN-414-security-findings`. It adds a wire event, a flag (`SECURITY_FINDINGS=1`) and two controls, so the plan goes to James before any code. First command: read the spec.

# KAN-402 done; KAN-403 started — 2026-12-15

**Shipped:** #421 (`71075a3`): `ACTIVE_SCAN=1` (off by default), the scan wire contract on both sides, and a fail-closed audit log.
- The agent module is `capture-agent/src/scan/` (config, policy_state, audit, jobs, dispatch, worker).
- Events are `scan_policy_status`, `scan_job` and `scan_error`. `scan_result`, `scan_change` and `scan_backoff` have a contract but no producer yet. The controls are `start_scan`, `cancel_scan` and `reload_scan_policy`.
- Shared fixtures are in `capture-agent/tests/fixtures/scan-wire/`.
- The relay requires `RELAY_CALLER_AUTH=1` and attaches `requestedBy`. Caddy forwards `X-Mtls-Subject`, and check 7 in `deploy/test-mtls-rejection.sh` covers it.
- No probe is sent: an authorized job fails `method_unavailable` until KAN-404.
- Plan: `docs/superpowers/plans/2026-12-15-scan-wire.md`.

**Checks:**
- CI 10/10 on the final head; SonarCloud 0 open; CodeQL 0; Codex had no findings on `e15b5c3`.
- `deploy/test-mtls-rejection.sh` 7/7 against a temporary local Caddy and relay.
- Reviews:
  - Fresh whole-branch reviewer: 2 Important findings plus 1 re-graded, all fixed.
  - `/code-review`: 2 Important, fixed.
  - Automated security checks: reservations, ending a job twice and evicting a live job, all fixed.
  - Codex: torn audit line, fixed.

**Left open:**
- KAN-441 holds the review findings deferred to before KAN-404: disconnect handling, a stopped lane's reply, who cancelled, a timer prune, a global limiter, paths in error details, `openat`, and a long certificate subject.
- The 5 known macOS `follow-replay-audit` failures remain.

**Watch out:** `next dev` (and Playwright's dev server) rewrites `AGENTS.md` and `next-env.d.ts`. Revert both and don't commit them.

**Next:** KAN-403 (S3, scan result store with 3-day retention). Spec §4 "Storage". Worktree `.worktrees/kan-403-scan-store`, branch `KAN-403-scan-store`. It writes under `~/.network-monitor/scan/` next to `audit.jsonl`, so reuse `scan/audit.rs`'s directory checks.

# KAN-401 done; KAN-402 started — 2026-12-15

**Shipped:** #419 (`0ce4b32`): `capture-agent/src/scan_policy/` (address syntax and interval sets, policy schema with hard ceilings, 0600/0700 file loading via `openat`, `authorize` producing an `AuthorizedJob` that only it can build). Schema in `docs/active-scanning-policy.md`, example in `docs/examples/scan-policy.json`, fuzz target `scan_targets` with a CI step. Library only: nothing loads the policy, and the agent's behaviour is unchanged.
- Plan: `docs/superpowers/plans/2026-12-15-scan-policy.md` (approved by James, run natively).

**Checks:** CI 10/10 on `448d3c2`; SonarCloud gate passed; CodeQL 0; security review clean; Codex: no findings. `/code-review`: 3 important findings fixed, each with a test shown failing first. Fuzz: 1,175,996 runs in 61 s locally, no crash.

**Left open:** the known macOS `follow-replay-audit` failures (5) are unchanged.

**Next:** KAN-402 (S2: `ACTIVE_SCAN=1`, scan wire events and controls, audit log). It changes the wire protocol and adds a flag, so its plan goes to James before any code. Worktree `.worktrees/kan-402-scan-wire`, branch `KAN-402-scan-wire`. Start by reading spec §6 and `capture-agent/src/measurement/dispatch.rs`.

# KAN-226 done; KAN-401 started — 2026-12-15

**Shipped:** PR 3 #418 (`5f62241`): traceroute is the framework's first kind. With `MEASUREMENTS=1`, `trace_route` runs as a session (validated, queued, 8/s budget), `traceroute_hop` carries `sessionId`, and an ended trace clears the UI's "tracing" state through the `trace_route:<target>` clientRef. Flag off: byte-identical hops.
- The interface switch now writes the interface name under the flow-table lock (`reset_flows_for_switch`), so a session never pairs the old name with the new epoch. James approved this change to the `set_interface` path in chat.
- Checks: CI 10/10; SonarCloud 0; CodeQL 0; security review clean; Codex: 1 fixed (the same race).
- KAN-226 is Done in Jira. Criterion "#132–#141 consume the contract" is met only by traceroute; the other kinds are their own issues, blocked by KAN-226.

**Known gaps:** no UI for session history; every tab sees every measurement reply (needs a request ID on the wire).

**Next:** KAN-401 (active scanning S1: scan policy file and agent-side enforcement). Spec `docs/superpowers/specs/2026-12-13-active-scanning-design.md`; no plan yet. Worktree `.worktrees/kan-401-scan-policy`, branch `KAN-401-scan-policy`.

# KAN-226 PR 2 merged; PR 3 started — 2026-12-15

**Shipped:** PR 2 #417 (`4dd5309`): measurement controls and events behind `MEASUREMENTS=1` (`capture-agent/src/measurement/dispatch.rs`, `wire.rs`), per-connection 8/s start limit, TypeScript mappers and `/api/control` validation. No kind is registered yet.
- Checks: CI green; SonarCloud gate passed (duplication 0 after `lib/__tests__/helpers/route-harness.ts`); CodeQL 0; security review clean; Codex: 1 fixed (empty `clientRef`).

**Known gap (follow-up):** the relay uses one agent connection for all browser tabs, so every tab sees every measurement reply (`get`, `list`, errors). Documented in `docs/wire-protocol.md`; the fix needs a request ID on the wire.

**Next:** PR 3 (Tasks 8–9: traceroute as a `Measurement`, `trace_route` through the framework when the flag is on). Same worktree, branch `KAN-226-measurement-traceroute`. Decide whether measurement targets may be loopback, RFC 1918 or link-local addresses (security review noted `validate_target` allows them).

# KAN-226 PR 1 merged; PR 2 started — 2026-12-14

**Shipped:** spec #415 (`3738b4d`), then PR 1 #416 (`c7f9a6a`): `capture-agent/src/measurement/` with the session model, statistics, the bounded store and the runner. No wire change yet.
- Plan: `docs/superpowers/plans/2026-12-14-measurement-framework.md` (3 PRs). Ledger with rulings: `.superpowers/sdd/2026-12-14-measurement-framework/progress.md` (gitignored, in this worktree).
- tokio `test-util` is enabled for dev only (no new crate, `Cargo.lock` unchanged). James accepted it by merging #416.

**Checks:** CI green (Rust rerun after a cargo-audit fetch error); SonarCloud 0; CodeQL 0. `/code-review`: 4 important findings fixed. Codex: 2 fixed.

**Watch out:** macOS has no `timeout`; use `perl -e 'alarm N; exec @ARGV' cargo test ...`.

**Next:** PR 2 (Tasks 5–7: wire controls/events behind `MEASUREMENTS=1`, agent dispatch with 8/s limit, TypeScript mapping). Same worktree `.worktrees/measurement-framework-plan`, branch `KAN-226-measurement-wire`. Then PR 3 (traceroute on the framework).

# KAN-364 done; protocol naming complete — 2026-12-14

**Shipped:** #414 (`976dcf6`). This completes protocol naming N1–N3 (KAN-362 to KAN-364).
- `docs/protocols/decoders.json` declares what the agent decodes.
- `capture-agent/tests/catalog_decoders.rs` proves each entry against the real parser. It rejects unknown decoders, wrong protocol numbers and ports where the decoder doesn't apply.
- `scripts/protocols/check-catalog.mjs` runs in the CI Web job and fails closed:
  - range rows can't claim decoding;
  - a declared value covered only by a range fails;
  - malformed cells fail;
  - every `needs-code` row needs a KAN issue.

**Checks**
- CI green on the last commit. Main CI green on `976dcf6`.
- `/code-review`: 6 findings, all fixed.
- Automated security review: 4 findings, all fixed. One run hit HTTP 429; see `~/.claude/security/log.txt`.

**Next:** KAN-226, measurement framework spec. Worktree `.worktrees/measurement-framework-spec`, branch `KAN-226-measurement-framework-spec`. It needs an approved spec before any code. KAN-210 (unified model) and KAN-215 (provenance), which were GitHub #154 and #155, reuse its identity and provenance fields.

# KAN-363 done — 2026-12-14

**Shipped:** #413 (`2709603`). With `PROTOCOL_NAMES=1` on the relay, the UI shows:
- `Other (GRE)` for undecoded IP protocols;
- "registered to: …" under ports;
- the registry name under a connection label when it names a different service.

Implementation:
- The code is in `lib/protocol-names.ts` and `components/ProtocolNamesContext.tsx`.
- The tables (`lib/protocol-names-data.ts`) load as a lazy chunk only when the flag is on, so the page bundle stays about 479 KB gzipped.
- The flag is set in `app/layout.tsx` and registered in `docs/feature-flags.md` and `.env.example`.

**Checks**
- CI green; SonarCloud 0; CodeQL 0.
- `/code-review`: 5 findings, all fixed. Codex: 1 finding (search), fixed.
- vitest: 2,514 passed, plus the 5 known macOS `follow-replay-audit` failures.

**Watch out:** `next build` locally rewrites `next-env.d.ts`. Don't commit it.

**Next:** KAN-364 (N3, CI catalog check). Worktree `.worktrees/protocol-catalog-check`, branch `KAN-364-protocol-catalog-check`. Then KAN-226.

# KAN-362 done — 2026-12-14

**Shipped:** #412 (`09cdb9a`).
- IANA registry snapshot in `lib/data/iana-protocol-numbers.json` and `lib/data/iana-service-names.json`.
- The hand-run `scripts/protocols/refresh-iana.mjs`, with its pure core in `iana.mjs`.
- `docs/protocols/README.md`.
- The catalog statuses now use the spec's vocabulary:
  - IP: 135 named, 8 reserved, 4 length-only, 4 decoded, 1 unassigned.
  - Ports: 11,739 named, 4 decoded.
- A refresh refuses to run if it would orphan curated rows, and every check runs before anything is written.

**Checks**
- CI green, SonarCloud 0 open, CodeQL 0 open.
- `/code-review`: 7 findings, all fixed. `/security-review`: none.
- Locally: vitest 2,494 passed, with the 5 known macOS `follow-replay-audit` failures. tsc and lint clean.

**Left open:** the same items as the KAN-326 handoff below.

**Next:** KAN-363 (N2, names in the UI behind `PROTOCOL_NAMES`). Worktree `.worktrees/protocol-names-ui`, branch `KAN-363-protocol-names-ui`. Then KAN-364, then KAN-226.

# KAN-326 done — 2026-12-14

**Shipped**
- #409 (`8b37c43`): the dashboard runbook (`.ai/DASHBOARD_RUNBOOK.md`), the catalog (`docs/dashboard-catalog.md`) and the cross-track order ("Order across runbooks" in `.ai/BACKLOG_RUNBOOK.md`).
- #408 (`a94a8f8`): security findings spec 1 (KAN-414, KAN-415).
- #410 (`7d20b8b`) and #411 (`88a416c`): the KAN-326 analytics architecture spec, `docs/superpowers/specs/2026-12-14-analytics-architecture-baseline-design.md`.
  - **James's choices:** a dedicated OS account for the query process; summaries always indexed, packets only on request.
  - **Approved with the spec:** opt-in recording; SQLite via `rusqlite`; 72 hours or 2 GiB; a feed-only agent credential with an event allowlist (a wire change, built in KAN-328).
  - #411 fixed six Codex findings that arrived after #410 merged.

**Jira**
- KAN-326 is Done.
- KAN-418 to KAN-440 were filed (the dashboard and catalog gaps).
- The KAN-295 freeze is lifted for the security spec series.
- KAN-330 now Relates to KAN-331.

**Checks:** CI green on #409, #410 and #411. All three were docs only.

**Left open**
- James to delete the "KAN-330 blocks KAN-331" link in the Jira UI; the connector can't delete links.
- James to approve security spec 2 (passive detectors).
- The flaky `live_loopback.rs` test, `authentication_rejects_without_feed_or_control_side_effects`, failed once more on #409 and passed on rerun. It has no ticket.
- KAN-45 still waits on James marking the SonarCloud findings.

**Next:** KAN-362 (protocol naming N1). Worktree `.worktrees/iana-registry-snapshot`, branch `KAN-362-iana-registry-snapshot`. Then KAN-363, KAN-364, then KAN-226.

# Protocol coverage and active scanning specs merged — 2026-12-13

**Shipped** (merged 2026-12-14 UTC)
- #404 (`f7f1e29`): KAN-105 close-out handoff and runbook. KAN-105 is Done.
- #405 (`329d33c`): protocol coverage spec and IANA catalog.
  - The spec is `docs/superpowers/specs/2026-12-13-protocol-coverage-design.md`.
  - Approach B, chosen by James: a bounded Rust interpreter running JSON descriptions compiled into the agent. Naming happens in the relay/UI (the KAN-144 pattern).
  - The catalog is `docs/protocols/*.csv`: 136 IP protocol numbers and 11,739 port entries unsupported. Only 4 port entries are decoded: DNS 53 tcp/udp, HTTP 80/tcp and HTTPS 443/tcp.
- #406: active scanning spec, `docs/superpowers/specs/2026-12-13-active-scanning-design.md`.
  - Two locks: `ACTIVE_SCAN=1` and a 0600 policy file the agent enforces. This is the first policy-file consumer (Standing Rule 8).
  - Phases 1–4 add no new privilege. Phase 5, the raw-packet helper, needs its own spec.
  - It covers home use and corporate or datacenter use: fragile profiles, windows, tickets, audit, SIEM export, scanner announcement.

**Jira**
- Protocol coverage: 38 issues, KAN-362 to KAN-399, under KAN-22. KAN-201, KAN-143, KAN-258, KAN-142, KAN-140, KAN-139, KAN-223 and KAN-255 were reused via comments.
- Active scanning: epic KAN-400 with 13 issues, KAN-401 to KAN-413.
  - KAN-226, KAN-247, KAN-251, KAN-162, KAN-250, KAN-295, KAN-297 and KAN-156 got comments.
  - KAN-244 and KAN-252 keep their limits; scope notes were added.
- 59 Blocks/Relates links encode the order:
  - KAN-201 → KAN-366;
  - KAN-365 → KAN-366 → KAN-143 → KAN-367 → KAN-370, which blocks all families and port ranges;
  - KAN-369 → KAN-377, KAN-379, KAN-380, KAN-385;
  - KAN-226 → KAN-401 and KAN-402, which block KAN-404 to KAN-409;
  - KAN-403 to KAN-407 → KAN-410.
- KAN-22 got a note that spike #91 unblocked it on 2026-09-19.
- KAN-19 and KAN-12 are noted as duplicates of KAN-5 and KAN-28. Both were already Done.

**Checks**
- #404, #405 and #406: CI green on their last commits.
- Codex found three real spec errors, all fixed before merge:
  - #405: HTTP/HTTPS over UDP and SCTP were marked decoded.
  - #406: target expansion before the size check was unbounded.
  - #406: UDP silence was trusted when the capture filter hid the replies.
- `/security-review` and `/code-review` were not run on #405 or #406. Both are docs only.

**Left open**
- An external "Network Manager" expansion proposal was reviewed on 2026-12-13. Its vulnerability intelligence, runtime module framework, software-version and active OS fingerprinting are deferred, not filed.
- Still open from before:
  - the flaky `live_loopback.rs:710` test (not ticketed);
  - HTTP/3 in `deploy/Caddyfile` (James to decide);
  - the `RELAY_PORT` mismatch check;
  - KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- Write the implementation plans for KAN-362 to KAN-365 (protocol naming and description format) and for KAN-226 followed by KAN-401/402 (scanning foundations).

---

# KAN-105 all tasks merged; viewer and live-feed fixes — 2026-12-11

**Shipped** (all merged 2026-12-12 UTC)
- KAN-105 Task 6, #398 (`fc23e8d`): flag-on Playwright suite in CI, sign-in notices kept apart (`nextSignInState`), the flag's threat model in `docs/security.md`.
- KAN-105 Task 5, #399 (`3d79a5e`): Caddy sends `X-Relay-Proxy-Auth` from `RELAY_PROXY_SECRET`, `admin off`, a log filter dropping that header, `deploy/write-proxy-secret.sh` (run by `setup-ca.sh`), and the updated `docs/security.md`/`docs/feature-flags.md`. Every KAN-105 task (1-7) is now merged.
- Ad hoc, from James's chat:
  - #401 (`426eef8`), macOS viewer: renews an expired 90-day client certificate at launch (the cause of a blank window), `run.sh --renew` for a rejected in-date one, retries while the front door isn't up, a status line, `https://localhost:8443` by default, and `macos-app/run.sh` (detects the team into gitignored `Local.xcconfig`, builds, launches, signs the CSR).
  - #402 (`fc217e2`), live feed: the page reopens a feed with no response or byte for 45 s (`FEED_IDLE_TIMEOUT_MS`); the relay sends `: keepalive` every 15 s.
- Dependabot #400 (`fcceba6`): `actions/setup-node` 7.2.0.

**Checks**
- All four PRs: CI green on their last commits; code review and security review run on each, findings fixed (no security findings). Main CI on `fc217e2`: passed; on `fcceba6`: running when this was written.
- #401 verified live on James's Mac: expired certificate dropped, new one signed and imported, dashboard loaded through Caddy. `--renew` not run live (would discard a working certificate). macos-app tests: 22 pass; `testGeneratesAP256SecureEnclaveKey` fails unsigned (known). CI doesn't build macos-app.
- #402: keepalive seen live every 15 s from a spare relay; the hung read itself not reproduced (unit tests only).
- Locally on macOS, `follow-replay-audit.test.ts` still fails 5 tests on main (known, see the runbook).

**Left open**
- #403 (Dependabot `minimatch` 11.0.12, fixes alert #42): CI green, behind main after #400; needs "Update branch", then merge.
- Flaky: `authentication_rejects_without_feed_or_control_side_effects` (`capture-agent/tests/live_loopback.rs:710`) failed once on #403 (the excess connection wasn't closed within 2 s) and passed on rerun. Not ticketed yet; James to decide.
- Why the viewer's feed froze before #402 is unexplained. The connection that drops ~33 s after launch is the page's first connection going idle after the switch to HTTP/3, not the feed. Turning off HTTP/3 in `deploy/Caddyfile` is a possible follow-up; needs James's approval.
- Still open from before: the remote branch `KAN-105-relay-auth-clients` (James can delete it); no check that the agent's `RELAY_PORT` matches the relay's port (James to decide).
- KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- Close KAN-105 against its acceptance criteria (this branch, `.worktrees/closeout`): check each criterion on main, comment on the Jira issue, move it to Done once James agrees.

---

# KAN-105 Task 6 merged; Task 5 ready — 2026-12-11

**Shipped**
- KAN-105 Task 6, #398 (`fc23e8d`, merged 2026-12-12 UTC): the flag-on Playwright suite (`playwright.relay-auth.config.ts`, `e2e/relay-auth.spec.ts`) in CI, the reused-link and signed-out notices kept apart (`nextSignInState`), and the flag's threat model in `docs/security.md`.

**In review**
- KAN-105 Task 5, #399: Caddy sends `X-Relay-Proxy-Auth` from `RELAY_PROXY_SECRET` (approved by James), `admin off`, a log filter dropping that header, `deploy/write-proxy-secret.sh`, and the `docs/security.md`/`docs/feature-flags.md` updates held back until #398 merged. KAN-105 closes after it merges.
- Ad hoc, from James's chat: #401 (macOS viewer: renews an expired 90-day client certificate, retries until the front door is up, status line, `https://localhost:8443` default, `macos-app/run.sh`) and #402 (live feed: reopen a feed silent for 45 s, relay keepalive every 15 s). Both reviewed; findings fixed.

**Checks**
- #398's last commit: all CI passed. #399, #401, #402 were brought up to date with main on 2026-12-11; CI re-running.
- Locally on macOS, `follow-replay-audit.test.ts` still fails 5 tests on main (known, see the runbook).

**Left open**
- The remote branch `KAN-105-relay-auth-clients` still exists; James can delete it.
- James to decide: nothing checks that the agent's `RELAY_PORT` matches the relay's port.
- Dependabot alert #42 (`minimatch`, low) and PR #400 (`actions/setup-node` 7.2.0) untouched.
- Why the viewer's feed froze before #402 is unexplained; turning off HTTP/3 in `deploy/Caddyfile` is a possible follow-up and needs James's approval.

**Next**
- Merge order: #402, #401, #399 (each needs "Update branch" after the one before merges), #400 any time. After #399 merges, close KAN-105 against its acceptance criteria.

---

# KAN-105 Task 7 merged; Task 6 started — 2026-12-09

**Shipped**
- KAN-105 Task 7, #397 (`c8aa9d5`, merged 2026-12-09): with `RELAY_CALLER_AUTH=1` the agent leaves the relay and front-door ports out of live capture (spec D9), via `follow_config::resolve_excluded_ports`. The Follow Stream store still depends only on `FOLLOW_STREAM`. Docs: `docs/security.md`, `docs/feature-flags.md`, `.env.example` (the flag is now shared by both processes).
- #397 also bumped `serde_json` 1.0.151 → 1.0.157 (lockfile only) for RUSTSEC-2026-0649/0650/0659, which had failed `cargo audit` on every PR. James chose to put it on #397.

**Checks**
- #397's last commit (`595f28b`): all CI passed (Web, Rust with `cargo audit`, fuzz, E2E, CodeQL, SonarCloud, Snyk). No review comments.
- Local: `cargo test --locked` 1,036 passed, 0 failed; clippy clean. The ignored live test `relay_auth_traffic_is_not_recorded` passed on macOS (`lo0`) and failed with "relay-port traffic reached the raw capture" when the wiring was broken on purpose.
- Security review: no findings. Code review: 4 nits, 3 fixed in `ab39fc0`, all answered on the PR.
- Main CI on `c8aa9d5`: passed.

**Left open**
- The remote branch `KAN-105-relay-auth-clients` still exists; James can delete it.
- Task 5 (`deploy/Caddyfile`: `header_up X-Relay-Proxy-Auth {env.RELAY_PROXY_SECRET}`) still waits on James's approval in chat. Until it merges, the flag works on loopback only.
- James to decide: nothing checks that the agent's `RELAY_PORT` matches the relay's port, so a mismatch lets relay credentials into capture. Documented only; a runtime check would need a wire change, which D9 rules out.
- Dependabot alert #42: low-severity `minimatch` advisory in `package-lock.json` (fixed in 11.0.10). Not touched.
- KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- KAN-105 Task 6 (flag-on Playwright suite, security docs), in `.worktrees/relay-auth-e2e`, branch `KAN-105-relay-auth-e2e`. Start from `playwright.follow-real.config.ts` as the model for `playwright.relay-auth.config.ts`.
- KAN-105 closes only after Task 5 merges too.

---

# KAN-105 Task 4 merged; Task 7 started — 2026-12-08

**Shipped**
- KAN-105 Task 4, #396 (`b7b203f`, merged 2026-12-04): browser sign-in from the `#auth=` fragment (`lib/relay-session.ts`), `relayFetch` on every API call, a fetch-based SSE reader replacing `EventSource` (`lib/sse-reader.ts`), the InstallModal flag-on commands (token read at run time, sent on stdin), and Follow Stream e2e observation through `e2e/feed-observer.ts`.
- The session that merged it ended before writing this handoff. This entry was written on 2026-12-08 from GitHub and the branch.

**Checks**
- #396's last commit (`da001c9`): all CI passed (Web, Rust, fuzz, E2E, CodeQL), the SonarCloud gate passed with 0 open issues, CodeQL had 0 open alerts, and Snyk passed.
- Codex reviewed `d106334` and raised two P2s: the sign-in exchange under Strict Mode, and recovery when another tab replaces a rejected session. Both were fixed in `f806661`, each with a test that fails without the fix. The threads are answered but not marked resolved.
- PR evidence: `npx vitest run` passed 2,456 and failed 5 (the known macOS-only `follow-replay-audit` tests, which also fail on `main`). The Playwright default suite passed 10; the real-agent Follow Stream suite passed 18/18. A live flag-on check in Chromium against `next start` behaved as specified.
- Main CI on `b7b203f`: passed.

**Left open**
- The remote branch `KAN-105-relay-auth-clients` (an empty resync commit; PR #394 is merged) still exists. The permission check blocked deleting it; James can delete it in GitHub.
- Task 5 edits `deploy/Caddyfile` (it adds `header_up X-Relay-Proxy-Auth {env.RELAY_PROXY_SECRET}`). It waits on James's approval in chat.
- Task 4 didn't cover pause, resume or Follow Stream with the flag on; Task 6 covers those.
- KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- KAN-105 Task 7 (spec D9: with `RELAY_CALLER_AUTH=1`, the agent leaves relay and front-door traffic out of live capture), in `.worktrees/relay-capture-exclusion`, branch `KAN-105-relay-capture-exclusion`. First command: `(cd capture-agent && cargo test --locked follow_config)`.
- Then Task 5, after James approves the Caddyfile line. Then Task 6, which needs Task 7 merged first.

---

# KAN-105 Task 3 merged; Task 4 started — 2026-12-04

**Shipped**
- KAN-105 Task 3, #394 (`c93db45`): `npm run open` (`bin/open-ui.js`); `osi-inspect` and `osi-mon` send the relay token, only to `http://127.0.0.1`, with `localhost` connected as `127.0.0.1`; shared reader `bin/relay-token.js`.
- Follow-up #395 (`404cdc3`), spec D10: an unguarded `POST /api/session/prove` returns HMAC(relay token, nonce plus `127.0.0.1:<listening port>`), and every client sends the token only on a matching proof. James chose this design on 2026-12-04, after review found the clients didn't pin the port.

**Checks**
- #395's last commit (`9b80a83`): CI all passed; SonarCloud 0; CodeQL 0; Codex found nothing (it reviewed `4b23164`). Security re-review: no findings, confirmed against Next's `initURL`. All code-review findings fixed; two automated-scanner findings fixed, and one High kept with its reasoning in the code.
- Against a dev relay: a server on 3128 forwarding challenges to the relay on 3127 got no token.
- Main CI on `404cdc3`: running when this was written.

**Left open**
- The remote branch `KAN-105-relay-auth-clients` still holds an empty commit after the merge. It isn't needed; delete it with the branch.
- KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- KAN-105 Task 4 (browser sign-in, `relayFetch`, a fetch-based SSE reader replacing `EventSource`, the InstallModal flag-on command, Follow Stream e2e observation) in `.worktrees/relay-auth-browser`, branch `KAN-105-relay-auth-browser`. First command: `npx vitest run lib/__tests__/sse-reader.test.ts`.

---

# KAN-105 Task 2 merged; Task 3 started — 2026-12-03

**Shipped**
- KAN-105 Task 2, #393 (`e1be4f1`): with `RELAY_CALLER_AUTH=1`, all nine relay API routes run the caller guard first. New `POST /api/session/bootstrap` (relay token only, returns a one-time code) and `POST /api/session/exchange` (cross-site checked, 256-byte body, returns the session token). `instrumentation.ts` writes the token file at startup.

**Checks**
- On #393's last commit (`db54515`): CI all passed; SonarCloud 0; CodeQL 0; Snyk passed; Codex found nothing (it reviewed `9b86d51`). Security review: no findings. Six review points fixed.
- The route-coverage test caught all three deliberate breaks. A flag-on dev relay on port 3127 behaved as specified (results in #393's description).
- Main CI on `e1be4f1`: running when this was written.

**Left open**
- KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- KAN-105 Task 3 (`npm run open`, `osi-inspect`, `osi-mon`, install docs) in `.worktrees/relay-auth-clients`, branch `KAN-105-relay-auth-clients`. First command: `npx vitest run bin/__tests__/open-ui.test.ts`.

---

# KAN-105 Task 1 merged; Task 2 started — 2026-12-03

**Shipped**
- KAN-105 Task 1, #392 (`5d8067a`): `lib/relay-auth/` (flag, token file, one-time codes, state, guard) behind `RELAY_CALLER_AUTH=1`. No route calls the guard yet. Also registered the flag in `docs/feature-flags.md` and the names in `.env.example`.

**Checks**
- On #392's last commit (`df075b1`): CI all passed; SonarCloud gate passed with 0 issues; CodeQL 0 open; Snyk passed; Codex found nothing. Security review: no findings. All six code-review findings fixed.
- Locally: 39 relay-auth tests pass; `tsc` and lint clean. The 5 macOS `follow-replay-audit` failures are known and fail on `main` too.
- Main CI on `5d8067a`: running when this was written.

**Left open**
- KAN-45 and KAN-38 still wait on James in SonarCloud.

**Next**
- KAN-105 Task 2 (guard every route, plus `/api/session/{bootstrap,exchange}`) in `.worktrees/relay-auth-routes`, branch `KAN-105-relay-auth-routes`. First command: `npx vitest run lib/__tests__/relay-auth-route-coverage.test.ts`.

---

# KAN-314 and KAN-361 done; KAN-105 Task 1 started — 2026-12-03

**Shipped**
- KAN-314 PR 4 (#388, `1138ddc`) was the last plan task; KAN-314 is closed out and Done.
- KAN-105: spec #389 (`c3144c5`) and plan #390 (`97b9fc3`) merged. James chose option A and approved every decision; Claude implements. The plan has seven tasks, one PR each.
- KAN-361 (#391, `dc232be`): the rollup_replay line-reader test drops from 74 s to 0.5 s. It had timed out the Rust CI job twice.

**Checks**
- Main CI on `1138ddc`: passed. Main CI on `dc232be`: running when this was written.
- SonarCloud and CodeQL: 0 open on #390 and #391.

**Left open**
- KAN-45 and KAN-38 still wait on James marking findings in SonarCloud (see the queue).
- This session posted to Slack against the 2026-11-30 rule; it has stopped.

**Next**
- KAN-105 Task 1 (auth core) in `.worktrees/relay-auth-core`, branch `KAN-105-relay-auth-core`. First command: `npx vitest run lib/__tests__/relay-auth-` (expect failures until Task 1 Step 3).

---

# KAN-105 spec merged; plan written — 2026-12-03

**Shipped**
- KAN-105 relay caller authentication spec: #389, merged as `c3144c5`. On 2026-12-03 James chose option A (authenticate loopback callers) and approved all four recommended decisions.

**Next**
- Plan: `docs/superpowers/plans/2026-12-03-relay-caller-auth.md`, with six tasks, one PR each. James chose Claude to implement KAN-105 (2026-12-03, in chat).
- Task 5 edits `deploy/Caddyfile`. Ask James in chat before that edit.
- The spec's route table lists `/api/follow-stream` as GET, but the handler is POST. The plan records this. The guard doesn't depend on the method.

**Not run**
- `/code-review` on #389. `/security-review` ran and found nothing, since the change is docs only.

---

# KAN-314 PR 3 merged; PR 4 started — 2026-12-02

**Shipped**
- KAN-314 PR 3 (per-tab delivery in the relay): #387, merged `1f79946`.
  - A tab that falls behind holds at most the newest complete tick it hasn't started, the tick it is sending, and 1,024 stream events (`lib/tab-delivery.ts`). It writes only while its SSE stream has room.
  - Each tab gets its own `delivery_status`, at most once a second; the agent's is no longer forwarded.
  - `connection_status`, `capture_config` and `io_series_status` are never dropped. `connection_enrichment` and `connection_closed` wait for the ticks the tab holds or is assembling.
  - The runbook now says to write a handoff like this one after each completed issue and merged PR (per-issue cycle step 9).
- Earlier: #384 (`55e1eac`) and #385 (`0ea86ef`), KAN-314 PRs 1 and 2; #386 (`f07cffa`), KAN-360.

**Checks on #387's last commit (`ec071f3`)**
- CI: all passed. CodeQL and SonarCloud: 0 open. Snyk: passed.
- Local: Vitest passed except the 5 macOS `follow-replay-audit` tests that also fail on `main`. `tsc` and lint clean. Playwright: 10 passed, 1 skipped. Real-agent follow-stream suite: 18 passed.
- `main`'s CI on `1f79946` was still running when this was written.

**Left open**
- The page still ignores `delivery_status`; that is PR 4.
- Code-review finding 7 on #387 is documented, not fixed: a new tab's baseline can include up to a second of earlier agent loss.
- Never touch James's agent on 127.0.0.1:9990 or his dev server on :3000. Ask before stopping his agent for the 10,000-flow check.

**Next: KAN-314 PR 4 (plan Tasks 9-10)**
- Branch `KAN-314-event-delivery-ui`, worktree `.worktrees/event-delivery-ui`.
- Task 9: per-tab banner, stale marker after 5 s, Connections and Hosts "loading" on `interface_changed`, histogram gaps.
- Task 10: docs, and the 10,000-flow real-agent check.
- First command: `cd .worktrees/event-delivery-ui && grep -n "^### Task 9" -A40 docs/superpowers/plans/2026-12-02-event-delivery.md`.
- After PR 4 merges, close KAN-314 in Jira with links to all four PRs.

---

# KAN-360 done; KAN-314 PR 3 open — 2026-12-02

**Shipped**
- KAN-360 (flaky `query-log-stall` unheld-clear test): #386, merged `f07cffa`. Test only: that clear's timeout went from 50 ms to 5 s. Jira is Done.
- KAN-314 PR 1 (agent tick delivery): #384, merged `55e1eac`.
- KAN-314 PR 2 (`connections_snapshot`, the page applies whole ticks): #385, merged `0ea86ef`.

**In progress: KAN-314 PR 3 (#387), per-tab delivery in the relay**
- Branch `KAN-314-event-delivery-relay`, worktree `.worktrees/event-delivery-relay`.
- `07a3e96` fixes the `/code-review` findings, and the next commit fixes Codex's. The security review found nothing.
- Code-review finding 7 (a new tab's baseline can include up to a second of earlier agent loss) is documented in `docs/wire-protocol.md`, not fixed: the agent reports its counts at most once a second.
- CI, SonarCloud, CodeQL, Snyk and Codex had not been rechecked on `07a3e96` when this was written.

**Checks on the Codex-fix commit**
- Vitest: all pass except the 5 `follow-replay-audit` tests that also fail on `main` on macOS.
- `tsc` and lint: clean.
- Playwright: 10 passed, 1 skipped.
- Real-agent follow-stream suite, after `npm run build`: 18 passed.

**Left open**
- The page doesn't show `delivery_status` yet; the banner and stale marker are PR 4 (plan Task 9).
- The 10,000-flow real-agent measurement (Task 10) needs port 9990 free. Ask James before stopping his agent.
- Never touch James's agent on 127.0.0.1:9990 or his dev server on :3000. Use port 3001 for a dev server.

**Next**
1. Finish the #387 review loop: `gh pr checks 387`, plus the SonarCloud and CodeQL queries in `.ai/BACKLOG_RUNBOOK.md`.
2. After James merges #387, start PR 4: plan Tasks 9 and 10 in `docs/superpowers/plans/2026-12-02-event-delivery.md`.
3. After PR 4 merges, close KAN-314 with links to all four PRs.

---

# KAN-110 closeout — 2026-11-30

PR #364: details in `.ai/CURRENT_TASK.md`. Checks for this change: the full real-agent replay suite (`playwright.follow-real.config.ts`) on macOS, tsc, lint, Standing Rules sync. Not rerun locally, because no agent or web source changed: Vitest, cargo test and live recapture (live recapture last passed in CI at `3e0aef2`). Next: KAN-110 to Done after merge, then the queue in `.ai/BACKLOG_RUNBOOK.md`.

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

# KAN-110 Follow Stream Tasks 4–7 — local handoff (2026-11-27)

The requested implementation is present as uncommitted local changes. Acceptance remains open for the privileged live matrix and the plan's explicit retention decision. Nothing was committed, pushed, published, merged or changed in Slack.

**Delivery:** `/workspace/network-monitor-review/.worktrees/follow-stream-current` on `KAN-110-follow-stream-current`, base `2c119404f9c5e40e1b62a71be0b4eaa63fbb2a6f`. Original `.worktrees/follow-stream-end-to-end` at `a6db720` is preserved. Jira: https://theantimeridian.atlassian.net/browse/KAN-110 (In Progress). The four `kan-110__follow-stream-{relay,renderer,ui,docs}` gates under the coordination root remain approved, delegated and claimed by this session under James's live-chat instruction.

Implemented behavior:

- Requester-specific `/api/follow-stream` uses the existing process-wide agent client/correlation/admission infrastructure. It validates byte framing, caller transport policy, body/query/actual socket port and reply privacy metadata before serialization. Four output reservations survive correlation until HTTP finish/close/error/deadline; slow/disconnected clients, drain pressure, cancellation and fixed errors are covered. Private replies are excluded from generic/SSE paths.
- Text preserves invalid UTF-8 and visibly escapes hostile controls/Unicode; Hex has absolute offsets and printable ASCII. Direction/endpoint labels, indexed turn order, masking and honest gaps/truncation/TLS notices share the renderer. The CLI uses the same character-policy source.
- Explicit selected-flow Open/Load more bounds accumulation, paging and generation lifetime. Selection/filter/removal closes old content and cancels pending work. Save downloads only fetched masked bytes, with fixed names and a partial/gap warning; no decrypted store is imported.
- Native reply allocation wipes before reuse on success, writer error, disconnect and cancellation; four actual Tokio observer tests cover the seam. Real-agent replay/browser and ignored live recapture fixtures, Linux exact-fragment observation, artifact-specific capability commands and operator/wire/security docs are present.

Current-main integration applied cleanly and preserved the new bounded rollups/historyComplete, enrichment clear behavior and startup pruning. Dependency manifests/lockfiles, Next webpack/flags, Caddy and existing decrypted gate/export sources/tests are unchanged. Production type declarations were regenerated after the dev fallback test, retaining the compatibility reference.

Latest verification:

| Check | Actual result |
|---|---|
| Full Vitest | 123 files / 2,077 passed |
| TypeScript, lint, production build, Standing Rules | Passed; final typecheck after production-path normalization passed |
| Full Rust | Isolated rerun: 1,004 passed, 20 ignored; first attempt had one `ConnectionRefused` in existing tcp_samples replay startup |
| All-target Clippy / release build | Passed |
| Production Playwright | 11 passed, including gzip, shared connection/SSE exclusion, guard parity and real dev fallback to 3001; existing performance gates unchanged and passed |
| Real-agent Chromium replay | 16 passed across fast/realtime, including actual masked downloads and bounded response-output audits |
| Python live runner tests / actual artifact selection | 6 passed / selection passed |
| follow_store fuzz | 3,388 runs in 31 seconds, passed on current sources; ignored fuzz lock aligned to current etherparse 0.20.4; tracked dependencies unchanged |
| Paired flag production replay supplement | Unset: HTTP 200, disabled/content-free; enabled: HTTP 200, exact masked directions. Authenticated SSE readiness, private credentials and owned-process cleanup observed |

The no-disk probe observed the exact unique raw/base64 synthetic marker absent from Next stdout/stderr and only its explicitly named outputs, after the content response and after Next shutdown at both replay speeds. Each check read `.next/trace` (52,943 bytes); named response artifacts/cache/log outputs were absent. Work bounds were 256 directory entries and 8 MiB each for file and process-output scanning. This is not a whole-filesystem or transient-file absence claim. Detailed observations: `/workspace/network-monitor-review/.superpowers/sdd/follow-stream-tasks4-7/current-runtime-output-audit.json`.

The first Rust failure is consistent with an inherited readiness race: the unchanged helper waits for replay EOF before a one-shot connection, while the listener can bind afterward. That log discards child stderr, so exact causation is unproven. The first standalone flag probe also failed before response verification without logging an assertion reason; the corrected external probe waits for actual authenticated SSE status and passed both cases. No production code was changed to hide either failure. Original failed logs are retained.

Review artifacts are retained under `/workspace/network-monitor-review/.superpowers/sdd/follow-stream-tasks4-7/`: task-specific reports/reviews, `final-review.md`, `final-fix-rereview.md`, `current-main-integration-review.md`, `current-acceptance-map.md`, and the final source/evidence manifest. All recorded Critical/Important source findings are closed in their reviewed scopes. The correction tests' baseline failures are preserved; runtime passes are not inferred from those tests.

Concrete remaining limits:

1. The host is UID 1000, with zero permitted/effective capabilities, no sudo and raw sockets denied. The ignored live test was compiled, not executed. Run CONTRIBUTING's exact agent/test capability grants and live runner at ports 3126 and 3000 on a suitable host, recording IPv4/IPv6, exact fragments, mismatch and interface-switch outcomes/skips. Source: `docs/superpowers/plans/2026-11-05-follow-stream.md` Task 6 and CONTRIBUTING “Follow Stream acceptance.”
2. The complete documented live/clean-worktree/macOS operator walkthrough was not performed. An initially clean isolated current-main checkout, locked npm install, production/replay paired flag supplement and documented build/test targets were exercised; these do not substitute for live capture or every documented command.
3. Plan line 47 explicitly requires James's acceptance of replay-EOF frozen retention. The implementation checklist now labels it a known limitation requiring acceptance, not a pass. No universal wall-time expiry, memory locking or V8 zeroization is claimed.
4. No Aikido scan tool or Claude runtime is available, and this uncommitted snapshot has no remote CI/scanner result. Independent source/security reviews are recorded without relabeling them those services.

Feature stays `FOLLOW_STREAM=1` opt-in; loopback/mTLS boundaries and the no-LAN-before-KAN-105 policy are preserved. Current-main `.ai` histories below are retained. Read-only Slack/Jira/GitHub refresh through 2026-11-27 14:44Z found no new authorized development or changed Follow feedback; its checkpoint preserves prior alerts without notifying again.

---

# KAN-173 flaky enrichment-client tests (2026-11-27)

- Worktree `.worktrees/enrichment-client-flake`, branch `KAN-173-enrichment-client-flake`.
- Not done: the four enrichment test files each carry the same drain-then-remove afterEach (could move into the helper); two older tests still sleep 50 ms to show nothing starts; geoip.test.ts leaks temp files (KAN-356). The issue's planning note credits KAN-286 for the ENOTEMPTY fix; it was the test-cleanup race fixed in #361 and here.

---

# KAN-319 query-log stall (2026-11-26)

- Worktree `.worktrees/query-log-stall`, branch `KAN-319-query-log-stall`.
- Not done: repeated clears during a stall each queue their own wipe (merging would skip writes queued since); unlogged outbound queries (referral, bootstrap, PTR; logged after send) are KAN-336; the reverse-DNS timer leak is KAN-337.

---

# KAN-322 cache shape (2026-11-26)

- Worktree `.worktrees/cache-shape`, branch `KAN-322-cache-shape`.
- Not covered: bootstrap cache files of the wrong shape (KAN-324). Next: KAN-319 with James's approved decisions.

---

# KAN-317 enrich clear (2026-11-26)

- Worktree `.worktrees/enrich-clear-complete`, branch `KAN-317-enrich-clear-complete`. Slack posts resumed.
- Changed a JAM-258 UI decision: a clear the server reports as `clear failed` (500) now shows enrichment off, since the server has turned it off; any other failure keeps the mode.
- Not covered: ownership results already on screen stay after a clear (KAN-323); a failed cache wipe empties memory but leaves the file; queued cache writes each rewrite the whole file; KAN-319, KAN-322. Not checked in a real browser (jsdom only for the UI path).

---

# KAN-318 cached lookup with an unwritable query log (2026-11-25)

- Worktree `.worktrees/cached-lookup-log-failure`, branch `KAN-318-cached-lookup-log-failure`. Slack posts paused by James; no gate, started or review posts were made.
- Not covered: a network lookup whose log write fails is still discarded and not cached; KAN-317, KAN-319, KAN-322.

---

# KAN-321 and KAN-320 query-log retention (2026-11-25)

- Worktree `.worktrees/query-log-retention`, branch `KAN-321-query-log-retention`.
- Not covered: KAN-317 (except the temp file of a failed prune), KAN-318, KAN-319; far-future dates; the retention period itself. Two servers sharing one directory can lose each other's appends during a prune.

---

# KAN-316 malformed query-log lines (2026-11-25)

- Worktree `.worktrees/query-log-malformed`, branch `KAN-316-query-log-malformed`.
- Not covered: prune runs once per server process, at the first request that uses enrichment, so a server that keeps running keeps entries past 30 days; far-future timestamps are kept; KAN-317, KAN-318, KAN-319.

---

# KAN-315 IO graph timing test (2026-11-25)

- Worktree `.worktrees/io-graph-timing`, branch `KAN-315-io-graph-timing`. Open question: do slow CI runs have a slow reference? Compare "reference" with "key update" in CI logs before proposing a check.
- Reusing the sum object in `query()` saved only about 0.1 ms; not kept.

---

# KAN-286 query log writes (2026-11-24)

- Worktree `.worktrees/query-log-writes`, branch `KAN-286-query-log-repairs` (follow-up to #352, merged as `b2e81a7`). Independent code and security review: no Critical or Important findings.
- Serialization is per `QueryLog` instance; two processes sharing a data directory can still overlap.

---

# KAN-309 vite upgrade (2026-11-24)

- Worktree `.worktrees/vite-upgrade`, branch `KAN-309-vite-upgrade`; `package-lock.json` and `.ai` only. Existing checkouts need `npm ci` to pick it up.

---

# KAN-131 implementation (2026-11-24)

- Branch `KAN-131-rollup-bounds` in `.worktrees/rollup-bounds`; PR #350 merged as `8384bfd`. Seven tasks done, reviewed, security review clean; final review fixes were docs and comments only; PR review fixes then changed code and etherparse (0.20.4).
- Not verified: Linux, live-load memory, slow client, production-build timing, unreadable/unkeyed notices and live evictions in a browser.
- An earlier `control_auth` test flake was seen once and not reproduced (likely KAN-186's race, unconfirmed).
- Follow-ups: KAN-313 (process-name cap), KAN-314 (event queue and stale rows).

---

# KAN-131 plan (2026-11-23)

- Spec re-check found the benchmark's "Tick" figures do not cover the merged D3 (recent came from the recency list, rate was an integer sum). Plan Task 3 re-measures and stops if it fails its limit (P9).
- High-effort review of PR #349: ten findings, all addressed in the plan; the fixes are not independently reviewed (Codex usage limit). The earlier claim that rollups may count fragments twice was wrong: the test at `reassembly.rs:1868` shows a fragmented datagram counted once.
- Nothing implemented; no tests run beyond the docs-sync check.

---

# KAN-131 spec (2026-11-23)

- Draft spec only (PR #348); nothing implemented. Decided by James (yes to all, 2026-11-23): default caps and N, union of four top-N lists, clearing rollups on interface switch, no feature flag, plain LRU under flooding.
- Found while reading: `flow_count` is incremented only on a flow's first packet, so a host evicted and re-added on a live flow would show 0 flows (spec D5); `FlowTable::reset` does not clear rollups today (D6).
- High-effort review: ten findings, all addressed in the spec. New events `endpoint_rollup`/`conversation_rollup`; an old open tab stops updating without a notice until reloaded (D4). Aikido's D6 finding is declined by James's decision and may still fail its check.
- Not verified: Linux, live traffic, resident memory, browser render time, lock hold including row building.

---

# KAN-110 Task 3c-2 — Codex review continuation (2026-11-20)

- Reviewed published head `9e91028`, the complete task Slack thread, GitHub reviews and CI. No additional production-code blocker found; inline-writer backpressure and store-lock contention remain the documented trade-offs. Cleanup relies on `Zeroizing` on task cancellation; this continuation did not add a release-observer test.
- CodeQL alert 26 identifies `tests/follow_replay.rs` parsing a socket line before validating length. Local fix caps reads at 256 KiB + 1, rejects oversized/incomplete lines before serde, retains the tighter 192 KiB stream-data assertion, and adds a boundary regression (failed before fix).
- Sonar PR 346: follow_replay.rs 0 new duplicated lines; fixtures/replay_agent.rs 17 lines / 22.67%, copied from io_graph_replay.rs. Both now use fixtures/classic_pcap.rs; byte-identical writer bodies checked before extraction. New Sonar/CodeQL results require publication.
- James subsequently instructed: skip further Slack posts and Claude PR review requests; run our own code/security reviewer agents. Final local serial suite: 964 passed, 15 ignored; clippy and diff checks pass. Independent code and security reviewers found no actionable defect/vulnerability. Security checklist remains incomplete for explicit failed-write/disconnect/cancellation zeroization-observer tests; source inspection confirms release_output/Zeroizing paths.
- James authorized committing and pushing these fixes in live chat. Merge remains unauthorized. Preserve the pre-existing main-checkout next-env.d.ts modification. Existing gate and task are continued, not reclaimed (there is real progress and an open PR).

---

# KAN-110 Task 3c-2 (2026-11-20)

- Change: `ConnectionShared` gains `follow_store` and `relay_port`; `serve_connection` encodes under the store lock into a lazily allocated 192 KiB zeroizing buffer and writes inline, then `follow_response::release_output`. Deviation from the plan's writer-owner design: inline writing (as `tcp_samples`) means at most one unflushed reply per connection, so the 512 KiB/four budget holds by construction and `busy` is never sent; a blocked relay stalls only its own connection.
- Tests: duplex tests in `tcp_samples_reply_path_tests`; `tests/follow_replay.rs` (fast and realtime, fragments, gap, TLS, tuple reuse, stale, disabled, empty working dir); fuzz `check_pages` (op 8).

---

# KAN-110 Task 3c-1 review fixes (2026-11-20)

- /code-review on merged #344: the store is fed inside the `FlowTable` observation lock (one lock order everywhere, no orphan after a capacity sweep) and locked only when there is work; the emitter drops evictions and ticks under the `FlowTable` lock (ticking after release, tried first, used a stale replay clock); snaplen stamps only from TCP, TCP-fragment or unparsed cut frames, never excluded relay/front-door traffic; `apply_interface_switch_request` resets the store inside the `FlowTable::reset` lock; `flow::random_epoch` reused; helpers moved out of `exclude_live_control_capture`'s doc comment; the no-key fragment guard was added then removed (unreachable). Left: ingest runs under the FlowTable lock (the cost of no orphans); unparsed cut frames still stamp (may be TCP).

---

# KAN-110 Task 3c-1 (2026-11-20)

- Change: `main.rs` `follow_segment`, `feed_follow_store`, `tick_follow_store`, `follow_epoch`; store is `Option<Arc<Mutex<FollowStore>>>` (no lock at all when off; the plan sketched `Arc<Mutex<Option<_>>>`). Lock order FlowTable then FollowStore (emitter); the capture thread never holds both. `flow.rs` `ObserveResult.closed_key`, and `observe_reassembled_inner` keeps a first fragment's tuple closure (it was discarded, so that reused flow got no `connection_closed` either).
- Not yet: the control task does not receive the store; `get_stream` still ignored (3c-2).

---

# KAN-110 Task 3b (2026-11-20)

- Change: new `capture-agent/src/follow_response.rs` (`encode_stream_data`, `encode_stream_busy`, `new_output`, pure `plan_page`); `wire.rs` `ControlMessage::GetStream(StreamRequest)`, `parse_generation`, `StreamDataJson` and parts; `main.rs` matches `GetStream` and sends nothing; TS `FOLLOW_LIMITS`/Follow types in `lib/types.ts`, `mapStreamData` in `lib/agent-mapping.ts`; fixture `lib/__tests__/fixtures/stream-data-samples.jsonl` regenerated by `UPDATE_STREAM_FIXTURE=1 cargo test --lib the_typescript_fixture`.
- /code-review on #343: a gap at the stored end now belongs to the empty page that starts there (it was sent twice); a short copy fails closed (`ShortCopy`); the mapper rejects gaps/ranges outside their page; connection IDs are 1 to 128 UTF-8 bytes on both sides; only the previous line is zeroized per call. Not changed: encoding happens inside `with_entry` (plan allows; Task 3c holds the lock for it), a malformed generation gets no reply (plan), duplicated TS validation helpers, turn lengths covering withheld bytes (packet events already show segment lengths).
- Decisions: a bad requestId/connectionId/generation/offset/turnsFrom fails decode (no reply); only `relayPort` is tolerant. Equal-offset gaps merge in the builder (the store does not merge; no current path makes two, but nothing forbids it). A gap at the stored end is sent only once the direction is closed or stopped with nothing withheld.
- Task 3c: share `Arc<Mutex<Option<FollowStore>>>`, feed it, answer `GetStream` on the requesting connection with the 512 KiB/four writer budget and `encode_stream_busy`, `tests/follow_replay.rs`, fuzz extension.

---

# KAN-294 (2026-11-19)

- Change: `follow_config.rs` `resolve_relay_port` became `resolve_follow_ports` returning `FollowPorts { relay, front_door }`; errors name their variable. `main.rs` `exclude_live_control_capture` takes `Option<FollowPorts>`; a non-loopback packet is excluded only when both IPs are equal and a follow port matches (TCP).
- /code-review on #342: front-door UDP (Caddy's HTTP/3) excluded; same-address pairs get the loopback fragment/undecoded rules; startup logs the excluded ports; errors say what the port is for; `deploy/README.md` step 5 says to set `FRONT_DOOR_PORT=443`. Accepted: the same-address rule trusts addresses (a forged src==dst packet on a follow port is hidden); with no front door, a local app on 8443 is hidden.
- Not covered: a browser on this host using a different own address at each end (e.g. two interfaces) is kept; another LAN client's front-door session is kept by design.

---

# KAN-110 Task 3a (2026-11-19)

- Change: `control_line::ControlLines` replaces `BufReader::lines()` in `serve_connection`; the cap is checked before the buffer grows; `TooLong` closes the connection with a fixed log line and no body; EOF-without-LF and non-UTF-8 behave as `Lines` did. The 256-byte auth first line (`control_auth::verify_peer`) is unchanged.
- /code-review on #334: buffer grows by `Vec`'s own doubling (the per-read `reserve_exact` is gone); trailing CR stripped as `Lines` did; an unterminated EOF line counts its missing LF; `NotUtf8` logs a fixed reason. Not done: no per-line or idle timeout on authenticated connections (pre-existing with `Lines`; a peer can hold a permit and 128 KiB indefinitely); the cap does not bound `serde_json::Value` parse cost.
- Deliberate deviation (also in DECISIONS.md): cap is 128 KiB, not the plan's 32 KiB. `set_io_series` at the relay's own bounds (8 × 2,048-unit filters, six-byte escapes) is 99,692 bytes; 32 KiB would refuse legitimate non-ASCII filter sets.

---

# KAN-293 review fixes (2026-11-19)

- Change: `FollowEntry::track` drops the ACK push; `vouched` (peer confirmed, segment at or within one window past the peer's `last_ack`) replaces an unconfirmed side's anchors, or moves a confirmed side forward when the segment is more than a window ahead of it, never back. `DirState::gap_to` declares each direction's missed tail at an RST (see the #333 line below). `expire_holes`'s flag is `flush`; the RST branch's duplicate turn-limit check is gone (`settle` does it).
- /code-review on #333: a vouched segment now takes the in-window path for a confirmed side (both anchors forward-only, so `last_ack` is never cleared or moved back); `gap_to` takes the confirmed peer's `last_ack` as evidence instead of the RST's own seq, for both directions, with no window bound (a gap is only a record), via `hole_end`.
- Residual, open for James: an unconfirmed side whose segment is vouched has its anchors replaced even if the segment is a retransmit behind its own position (on a link with more than a window in flight it then stays untracked until the peer's ACKs catch up); needed so a real segment can displace an anchor a forger planted first.
- Residual, accepted: a blind forger with ~2,048 guesses (a client segment in window carrying a far ACK, then a free server segment there) can still move the server's anchor and stall its close; the same cost already forges an RST. Any resync past a window of loss has this exposure.

---

# KAN-110 Follow Stream Task 2 (2026-11-19)

- Change: `follow_config.rs`; `main.rs` reads `FOLLOW_STREAM`/`RELAY_PORT` once after the packet source (panics on a bad port only when opted in) and passes `follow_relay_port` to `exclude_live_control_capture`. With it on: relay-port TCP on any loopback pair (IPv4/IPv6) is excluded both ways; every loopback IPv4 TCP fragment; every loopback packet (IPv4 or IPv6) with an undecoded transport, which covers IPv6 fragments and AH-carrying IPv4 fragments (review fix on #332). With it off: byte-for-byte the old rule. Exclusion still runs before reassembly, flow events and the only `WriterCommand::Packet` producer.
- Deliberate deviation: IPv6 fragments are matched as "loopback IPv6 with transport `Other`", because `parse.rs` records no IPv6 fragment state and adding a `ParsedPacket` field touches 42 constructors. Wider than strictly needed (any undecodable loopback IPv6 packet), never narrower.
- Not here: the full sentinel recapture test (Task 6), P2's `relayPort` check (Task 3).
- Open, not this PR: the mTLS front door (Caddy on 8443) proxies the relay over loopback on another port; a browser launched through `osi-inspect` could see relay content decrypted. Filed separately.

---

# KAN-293 (2026-11-19)

- Change: `capture-agent/src/follow.rs` `FollowEntry::track` resyncs a peer from a confirmed side's ACK; the RST branch of `FollowEntry::ingest` calls `expire_holes(.., now = true, ..)` before closing each direction. Forgery cost unchanged: moving an anchor needs a trusted segment (two-sided 1 MiB window, ≥ 2,048 guesses), the same as the existing forward-only `last_ack` update.
- Not fixed, by design: a reused 4-tuple whose old entry stayed open keeps the old entry until eviction (no idle timeout exists in the store yet; spec D2 eviction tied to `FlowTable` is Task 2+).

---

# KAN-292 review fixes (2026-11-19)

- Change: `capture-agent/src/follow.rs` `rst_acceptable` rewritten as three named clauses; the ACK clause is gated on `!sender.confirmed`; `FollowStore::ingest` never creates an entry from an RST; `RST_WINDOW_BYTES` doc states the corrected bound. `tcp_samples::seq_after` is `pub(crate)` and shared.
- `FollowStore::ingest` clears SYN on a SYN|RST before anything branches on it, so it never creates, replaces or erases an entry.
- Accepted trade-offs: a confirmed sender no longer gets the ACK-only fallback, so after >1 MiB loss its RST|ACK matching the peer is dropped (folded into KAN-293); the side that creates an entry is trusted by `first` (doc says so).
- Open: KAN-293 (confirmed anchor never resyncs). Still not addressed: an accepted RST over an open hole records no gap.

---

# KAN-292 Follow Stream RST sequence validation (2026-11-19)

- Change: `capture-agent/src/follow.rs` (`rst_acceptable`, `DirState::track` with `seq_hi`/`last_ack`, `RST_WINDOW_BYTES`, `FollowSegment::ack_number`); fuzz target derives `ack_number` from the peer cursor. Anchors judge an RST only once their direction is confirmed (created the entry, or mutually acknowledged with a confirmed peer), so a forged first segment on a silent side plants nothing usable. A segment more than 1 MiB from the tracked position is untrusted (doesn't move it or record its ACK); a capture loss over 1 MiB in one direction therefore leaves that side's RST unbelieved until idle eviction.
- Deliberate choice: fixed 1 MiB acceptance bound instead of RFC 5961's receive window, which a passive monitor cannot see. Out-of-window RSTs are ignored (the flow ends later by FIN or idle eviction).
- Not addressed: an accepted RST that closes a direction with an open hole still records no gap (noted on #327).

---

# KAN-110 Follow Stream Task 1 — bounded store (2026-11-18)

Uncommitted in `.worktrees/follow-stream-bounded-store`: new `src/follow.rs` (API per plan, plus `FollowEntry::direction()` metadata view, `flow_count()`, `audit()` under `cfg(any(test, fuzzing))`), `redact::looks_like_bearer_token` widened to `pub(crate)`, `fuzz/fuzz_targets/follow_store.rs` + bin, CI fuzz path regex and step, `[lints.rust] check-cfg` for `cfg(fuzzing)` in `capture-agent/Cargo.toml`. Deliberate deviations for the PR description: (1) metadata vectors grow by budget-charged doubling, not allocated at cap size on first use, because 256 × 4 096 turns × 24 B = 24 MiB exceeds the 16 MiB global cap; they hold no payload; (2) an upgrade is also confirmed by a ClientHello/ServerHello header at the suspect offset, not only a chain; (3) uncertain masks include the CR before LF, credential masks exclude it (spec wording for each); (4) at `redaction_limit` the store cuts at the start of the line whose mask failed; (5) a pending direction that stops (cap) or closes is classified at once; a suspect at close is released, as the spec says for the partial-header holdback. Noticed, not changed: fuzz target `tls_record_stream` is registered but CI never runs it. Next: commit/PR when James asks; run security-review on the diff before pushing.

---

# KAN-288 — Karn discard: spec amended to match the agent (2026-11-18)

James chose option 1 in chat. Spec D3 (and its acceptance row), the plan's Task 1 test list and as-implemented note, the `discard_from` comment and `docs/wire-protocol.md` now state the agent's rule: a retransmission discards every outstanding entry ending after its `seq`, later in-flight entries included. No behaviour change. Test `karn_a_retransmission_discards_the_entries_it_overlaps` renamed `..._the_entry_it_overlaps`; new `karn_discards_entries_sent_after_the_retransmitted_range` pins the suffix rule. `docs/usage.md` already matched. Uncommitted in `.worktrees/karn-discard-spec`. Next: James asks for commit/PR; James merges.

---

# KAN-129 Task 4 — plots and entry point (2026-11-17; review fixes 2026-11-18)

PR #324. /code-review raised 10 findings; James approved fixing 1–8 (follow-up commit on the PR branch): re-click keeps the open panel's state; throughput counts whole aligned bins and omits partly covered ones (no edge dips, pan-stable); zero-window shading stops at gaps and an open span runs to the newest sample; polling also stops off the Sockets tab; fit uses the min/max time (replays can step back); tick steps down to 1 ms. Codex's 4 inline findings: 3 are the same as above; the 4th (y-extent ignored a step held across the view) fixed with `heldValues`. Sonar S6848 fixed (`role="region"`, as IoGraphView); S6845 (tabIndex on a region) left as on IoGraphView:441 on main, James to accept or ask for another pattern. Not changed: poller try/catch (fetchTcpSamples never rejects) and fake-agent responder errors (test-only). #324 was merged before the push, so the fixes are PR #325. /code-review of #325: dropping partly covered bins also hid real data at the flow's ends; fixed (first bin kept when captured from SYN at index 0, last kept once ended: FIN both ways, RST, or found:false). Off-tab polling stop kept (James asked for 1–3 only, not the revert; costs a gap for busy flows while away). Minor items left: 1–3 ms ticks, reordered-capture edge cases, double timeRange scan. Next: Codex review of #325, James merges.


Claude implemented Task 4 (James chose Claude; gate `kan-129__tcp-graphs-task4` approved in chat), uncommitted in `.worktrees/tcp-graphs-task4`. New: `lib/tcp-graphs.ts` (accumulate/series/throughput, pure), `lib/tcp-samples-poll.ts` (1 s poll, ≤4 `more`/stale follow-ups per tick, one request in flight, stop aborts), `lib/time-axis.ts` (ticks/clock/zoom/plotFraction moved from io-graph, re-exported), `components/TcpGraphsView.tsx` (4 SVGs = spec D6's 5 items; steps, never interpolation), "TCP graphs" button on TCP flows next to Trace Route, polling only while open and agent connected and not paused, `docs/usage.md` section. No agent or wire changes. Source disagreement: agent Karn discard (`discard_from`) drops every later outstanding entry, not only overlapping ones as spec D3 says (documented as costing samples, never wrong) — the real-agent check lost exactly one RTT to it. Next: James asks for commit/PR; then Slack pr-opened + Codex review, Jira In Review. James merges.

---

# KAN-129 Task 3 — wire contract and agent handler (2026-11-17)

Claude implemented Task 3 per plan amendments A1–A5 (#318), James-approved gate `kan-129__tcp-graphs-task3`. `get_tcp_samples` decodes with A3 limits; `tcp_samples` replies (≤ 3 072 samples, signed `tUs` deltas, capped at 2^53 − 1) are written inline to the requesting connection only, via `serve_connection` (loop moved out of `main()` unchanged). `FlowKey::from_connection_id` is exact-canonical. `capture_stats` gains three ring-cost fields. TS `mapTcpSamplesReply`; docs in `docs/wire-protocol.md`. Next: Task 4 (plots/entry point) needs James's choice of implementer. James merges.

---

# KAN-280 — PR #320 review update (2026-11-17)

PR https://github.com/usjbro/network_monitor/pull/320 is open; Jira is In Review. Claude's only blocking finding (raw floating-point tooltip precision) is fixed with at most two decimal places and a red/green regression. Full 1,031 tests, lint and build pass; final independent code and security reviews found no actionable issues. Push this update, confirm CI at the new head and request Claude re-review. James owns merge. Test-harness duplication is tracked separately as KAN-281; KPI metrics and the reported Next.js advisory remain separate follow-ups.

---

# KAN-280 — resumed histogram fix (2026-11-16)

James confirmed the previous session stopped, then instructed continuation. Reclaimed the gate and resumed its existing worktree; no duplicate branch. Six source/test files implement and cover measured 60-tick RX/TX history, interface reset, zero-height idle bars, Mbps tooltips and waiting state. No wire, agent, dependency or config changes.

Fresh full Vitest (1,030), lint, production build and real-agent browser validation pass; independent Codex review found no findings. TEST_STATUS records regression mutation evidence and commands. Next.js emitted a security advisory on the first build; the retry passed, but the advisory warrants a separate dependency follow-up.

Task contract records commit/push/PR authorization; James merges. Publish PR, request Claude review in task Slack thread, check CI, update Jira to In Review. Do not mark Done before merge.

---

# Linear → Jira KAN cutover (2026-11-10)

Migration and cutover: PR #309. All 275 JAM issues are in KAN, and the delta sync found no Linear changes after the run. Open gate and task files carry `issue_key: KAN-m`. Still to do (James): merge #309, disable the Linear plugin, give Codex a Jira connector, and swap the GitHub integration. Use KAN keys from here on; old JAM ids resolve through `coordination/migration/jam-to-kan.tsv`.

---

# JAM-256 + JAM-186 — documentation ready for combined PR (2026-11-06)

One user-authorised goal, one branch: `jamesmbrownjr/jam-256-docs-task-oriented-analysis-guide-querying-packets-and`, base main `6066372`. New docs/analysis-guide.md covers implemented packet/socket/host/service-time workflows, measurements, recording/replay/export and failures. Usage reconciles stale #28/#29 notes, missing views, search, exports and replay. Capture examples use literal absolute paths plus directory preparation; command bar is explicitly not a shell. Nearby replay/security claims corrected narrowly. New tests extract/compile display examples and drive documented capture commands through the real UI router.

Independent review: both issues' documentation criteria pass; 18 focused checks, links and source claims independently verified. Full Vitest663, lint, tsc, build, npm audit and Playwright1 pass; see TEST_STATUS. Local cargo execution blocked by dependency HTTP403; await CI Rust evidence. No macOS live walkthrough claimed. No runtime changes.

Next: publish one PR for JAM-256/JAM-186, inspect required/security CI and reviews, link each issue with independent acceptance evidence and set In Review. James owns merge (ADR-005); do not merge or close issues until authorised and actually merged. Slack unavailable (no bot/webhook credentials); statuses reported in chat. Preserve unrelated historical task records below.

---

# JAM-261 — corrected WHOIS fixture lifecycle, ready for PR (2026-11-05)

James explicitly approved JAM-17 plan then JAM-261. Plan PR #295 is published at7903094 with code/security and Claude rechecks clear; do not implement Follow Stream or merge own PR. JAM-261 worktree `.worktrees/whois-test-econnreset`, branch `jamesmbrownjr/jam-261-whois-client-tests-emit-unhandled-econnreset-on-macos`, base e78fd32.

Confirmed accepted peer reset in oversized-response fixture: 8/20 baseline failures on current macOS, all assertions passed but late ECONNRESET was unhandled. Test-only helper now scopes the expected reset, rejects unexpected errors on teardown, and destroys/awaits all accepted sockets/server. Meaningful real-reset and cleanup regressions plus error-rejection cases added; no production/dependency/config change. All 20 corrected focused runs, full657 normal/single-worker, tsc/lint/diff pass; mutation proves deterministic regression catches missing handling. See TEST_STATUS.md for exact evidence.

Independent code and security reviews clear; each reviewer independently passed the 11 focused tests. Publish authorized task PR, request Claude/code/security reviews, inspect final-head CI and hand off without merging. Update Linear InReview only after publication; do not claim CI or tracker closure before actual verification. Preserve all unrelated worktrees/main changes; continue Slack monitoring.

# JAM-17 plan ready for independent review (2026-11-05)

James approved writing JAM-17's plan, then investigating JAM-261 after the plan PR is up. Worktree `.worktrees/follow-stream-plan`; branch `jamesmbrownjr/jam-17-follow-stream-read-a-conversation-as-reassembled-text`; base main e78fd32. Deliverable `docs/superpowers/plans/2026-11-05-follow-stream.md`: seven independently reviewed PRs; exact contracts/limits; full D3/D4/D4a/D7/D10 and acceptance mapping; actual-port mismatch guard; no default enablement. No feature source changes.

Claude confirmed HTTP producer-close/egress and missing port-mismatch detection gaps. Plan labels proposed Pages API finish/close transport and get_stream relayPort/unavailable amendments for explicit James approval before implementation. Throwaway production probe reproduced eager release; zero-prefetch delayed release under backpressure but does not prove full finish semantics. See TEST_STATUS.md and plan for limits.

Publish plan PR under the approved sequence, request Claude's full security checklist review, resolve findings, and wait for James's plan approval before Follow Stream implementation. JAM-17 remains In Progress as feature work is incomplete. Proceed with separately authorized JAM-261 only after plan PR publication. Keep original dirty JAM-258 and PR291 test worktrees intact; monitor Slack.

---

# JAM-258 — verified main refresh for PR #291 (2026-11-05)

James explicitly authorized bringing main's dependency fix into this PR and pushing the branch. Existing gate/claim/worktree retained; no takeover, own-PR merge or Slack post is authorized by this refresh.

Branch `jamesmbrownjr/jam-258-floating-promises-control-errors`, worktree `.worktrees/floating-promises-control-errors`, prior head f11ad5f. This merge imports main `ace0d401592587c1fcb3e3c8945c6616e5834a0e`, including JAM-262 #294 dependency fixes and Follow Stream spec #290. Main changed only manifests, task evidence, spec and its contract. Exact-byte checks preserve all reviewed JAM-258 code/tests and main's manifests/spec/contract; no application/agent source changes were introduced by the refresh.

Only `.ai/CURRENT_TASK.md`, HANDOFF and TEST_STATUS conflicted. JAM-258 remains active; both prior JAM-258 and imported JAM-262 records plus identical older historical tails are retained below. Separate JAM-262 worktree and three uncommitted handoff documents are untouched.

Fresh local validation passed on the merged dependency tree: `npm ci --ignore-scripts --no-audit --no-fund`; usable online audit through the unchanged checker (0 high/critical,10moderate); TypeScript; lint; all83files/652Vitest tests; production build;1Chromium Playwright smoke test. The first browser attempt could not launch because the executable was absent; downloading the pinned headless browser into an external workspace cache and rerunning passed. Generated AGENTS/next-env side effects were restored. Independent staged review is clear. Full logs are outside the repository at `/workspace/pr291-refresh-evidence/`.

The previous head's CI41273133268 failed npm audit and skipped downstream web checks. Publish this reviewed merge under James's explicit authorization, then inspect the actual new PR head and its CI; no new remote CI pass is claimed at commit creation. Retain real-agent browser verification and Linear sync as separate outstanding conditions. Do not merge PR #291 or send background Slack messages.

---

# JAM-258 — PR #291 review follow-up (2026-10-31)

PR: https://github.com/usjbro/network_monitor/pull/291
Branch: `jamesmbrownjr/jam-258-floating-promises-control-errors` (base `f4239b6`).

James approved takeover and publication in this chat. Original Mac checkout was not modified. No merge is authorized.

Controls show fixed failure messages and HTTP status, preserve enrichment state on failure, and confirm clipboard writes only after success. Clipboard completion/timer races are guarded. Unexpected background GeoIP rejections are contained; CLI PID-registration ordering is unchanged.

Review follow-up addresses [the header race](https://github.com/usjbro/network_monitor/pull/291#discussion_r4430338056): a synchronous pending guard serializes header pause/resume, with deferred-response tests for success, rejection and non-OK responses. The CLI unreachable-relay regression now verifies the failed-registration warning after stdio closes. Scratch state was removed and test evidence separated from this handoff.

Validation: the prior full suite passed 649 tests and lint/build/typecheck. The correction passes 59 focused tests, lint and TypeScript, with independent review clear. Fresh full tests and build encountered runtime restrictions; no final full-suite/build pass is claimed. See TEST_STATUS.md for commands and results.

Remaining: real-agent browser verification was blocked by occupied port9990; no browser pass is claimed. CI's Web audit gate fails on18 high/critical advisories tracked separately as JAM-262; downstream web checks are skipped, while prior-head Rust and Playwright passed. Linear authentication prevented confirmed tracker sync.

Publication: correction `b4978d4` is on the existing PR; the retained local branch matches it. The [existing review thread reply](https://github.com/usjbro/network_monitor/pull/291#discussion_r4434385619) records the fix and evidence. Code-head CI passed Rust and Playwright, but Web still stops at the audit gate.

Next: re-run full tests, CLI regression and build where loopback listeners and child-process output work, then obtain external review/CI. Background Slack writes remain prohibited; the earlier publication reply was a specific user-requested exception. Do not merge or start another issue without applicable approval/claim.

---

# JAM-262 — draft PR #294 published; verification pending (2026-11-02)

James approved implementation directly in this live chat on 2026-11-01 and explicitly instructed "Commit the change push it open a PR" on 2026-11-02. Gate `jam-262__audit-gate-advisories` remains approved, claimed and delegated in-session. Worktree `.worktrees/audit-gate-advisories`, branch `jamesmbrownjr/jam-262-audit-gate-advisories`, base `dc698aa`. JAM-258's separate worktree and claim are preserved. No further task or publication approval is needed.

Published [draft PR #294](https://github.com/usjbro/network_monitor/pull/294) from code commit `8b94b152ba5d7e82e6b12c779534491e88714f7e`; actual remote branch and PR head were verified. Code-head [CI run41458131362](https://github.com/usjbro/network_monitor/actions/runs/41458131362) was in progress at publication; no CI pass is claimed.

This branch contains the npm-generated dependency candidate: exact PR293 inputs followed by `npm update zod --package-lock-only --offline --ignore-scripts --no-fund --no-audit --cache /workspace/.npm-cache`. Versions: Next16.4.1, Vitest/mocker5.0.5, undici7.30.1 and Zod4.6.7. Existing Zod ranges permit the update; there is no new direct dependency or override. Audit checker/allowlist, scripts, Webpack configuration/flags, binds, application/agent/wire and deployment are unchanged.

Fresh verification on2026-11-02: manifest/lock root consistency, expected versions, unchanged scripts/dependency keysets, no overrides, exact five-file scope and `git diff --cached --check` pass. Independent publication review found no MUST source finding. No candidate audit, install, build, lint, TypeScript, full Vitest or Playwright pass is claimed.

**Remaining source concern:** npm11.9's serializer removes14 native `libc` selectors relative to PR293, six already present on main. OS/CPU filters remain, but GNU/musl optional-package filtering/downloads may change. Regenerate from exact PR293 inputs using official npm12.2.1 (supports Node24.19 and preserves `libc`) when execution works, inspect and re-review the delta. Do not hand-edit the lockfile or patch the CLI.

**Validation blocker:** network-enabled npm audit/install requests previously failed to return execution results; no candidate `node_modules` or audit report was created. A prior GitHub tree request likewise did not return and its expected tree GET was404. These are execution stalls, not an explicit automatic approval-review denial. The user explicitly authorized publication with these limitations. Git push succeeded and the connector subsequently created draft PR #294; the previous publication blocker is resolved. Validation remains unverified.

Baseline [CI run41200617279](https://github.com/usjbro/network_monitor/actions/runs/41200617279) on current-main `dc698aa` fails the unchanged audit gate. Offline npm audit returned an empty report on that known-vulnerable baseline and is explicitly excluded as security evidence.

Resume: preserve this implementation/claim, inspect actual CI on draft PR #294, resolve the native metadata concern, obtain fresh usable online baseline/final audit through the unchanged checker, clean scripts-disabled install and all required web checks. Draft status must remain until readiness is verified. Do not merge. Slack writes remain prohibited; Linear sync is unavailable.

---

# JAM-257 — prepared implementation (2026-10-13)

Claimed existing approved gate `jam-257__ci-pin-actions-and-npx` under James's direct chat instruction; delegated to Codex. Linear In Progress. Worktree `.worktrees/ci-pin-actions-and-npx`; exact Linear branch `jamesmbrownjr/jam-257-p3-ci-supply-chain-pin-github-actions-to-commit-shas-and-pin`; fresh base `c73a0b0`.

Changes: CI Action refs all full SHAs; existing major-version release comments, with a truthful master-history/date comment for dtolnay (no invented action release). Both Rust steps use durable master-history SHA e2a55d2ffb04f378e9626c28d38b36d230d1e12f, following upstream requirements; generated channel candidate SHAs were replaced. Rust stable/nightly explicitly selected via toolchain input. Four CI tool invocations now use ./node_modules/.bin directly and fail when absent. Both npm ci commands explicitly disable lifecycle scripts, matching existing .npmrc policy. Added optional weekly github-actions Dependabot configuration. Same jobs/checks/coverage/conditions/timeouts/permissions and audit/capture setup; no app/dependency/wire/deployment edits.

Verification: baseline static check failed, edited check passes; upstream tags/commits/action inputs verified; YAML semantic comparison passes; missing-binary probes fail closed. Fresh install --ignore-scripts, native bindings/in-memory Sharp PNG, typecheck, lint, build and all 602 tests pass. Initial sandbox-only EPERM test failures were resolved by approved unsandboxed rerun; no test changes or suppression. Existing audit gate passes its unchanged allowlist. No Linux/E2E CI evidence yet. Local Node 25 warns outside Vitest engine support; CI remains Node22.

Independent review found no regression; its unresolved durability check was addressed by verified master-history Rust pins and a passing narrow re-review.

James approved commit/push/PR publication directly in chat on 2026-10-13. PR #283 published at 801be0b; code review caught historical test-status loss, now restored with only a new JAM-257 evidence entry. Obtain final-head CI/review evidence. The complete task Slack thread was read and early Claude notes addressed. PR must prove full CI with --ignore-scripts and verify main Sonar findings after reviewer merge. Do not commit/push/merge without authorization; do not merge own branch. No scope expansion to JAM-258/259/260/261. Temporary check/provenance scripts/data are /private/tmp/jam257-* and not committed. Main checkout untouched.

---

# JAM-255 — publication handoff (2026-10-13)

Worktree `.worktrees/spike-local-query-service-between-the-web-ui-and-recorded`, branch `jamesmbrownjr/jam-255-spike-local-query-service-between-the-web-ui-and-recorded`, source baseline `fce195e0d87dac6fb3d14cec5b459ab3b7efc141`. James authorized finishing publication/closeout in chat after the draft was reviewed. Existing gate remains approved/delegated; do not merge your own branch.

Deliverable: decision record, companion method/measurement/validation record, three raw JSON results. Compares four process options; recommends an isolated worker and proposed patched SQLite index for opt-in finalized incident captures. Raw-cleartext storage, missing provenance/auth, filter parity, query bounds, plaintext-at-rest and high-rate limitations are explicit. Five James adoption decisions remain future work. Benchmark harness/generated artifacts stay `/private/tmp/jam255-bench`, outside repository; clean-clone non-reproducibility is documented. No service, dependency or recording-policy change.

Independent source/security review passed with at-rest disclosure corrected; Claude approved all three review corrections at 11:50 EDT (`1791906618.440619`) in task Slack thread `1791755482.718159`. Affected JAM-17/18/19/20/28/29/117 have proposal-impact comments; JAM-18/19/117 have high-rate follow-up; JAM-196 has caller-auth evidence.

Validation: 88 focused Vitest pass; 487 full Rust pass/10 ignored. Full local Vitest fails with unhandled WHOIS ECONNRESET despite 602 passing assertions; separately filed JAM-261. Evidence identity/math/checksum/link and final scope/diff checks pass. This local failure is disclosed, not suppressed; PR CI still must be verified.

Next: publish the docs PR, request Claude/Codex review, wait for clean required checks and final approval, then ask a human/reviewer to merge per the no-own-merge rule. Once merge is verified, mark JAM-255 Done and complete coordination. No implicit authorization to implement the proposed service or adopt its privacy/store/default choices. Leave pre-existing node_modules symlink and main-checkout changes alone.

---

# JAM-165 / JAM-192 — non-IP parse-failure classification (PR #281, 2026-10-11)

Branch `jamesmbrownjr/jam-165-unparsed-frames-non-ip-and-counter`, worktree `.worktrees/unparsed-frames-non-ip-and-counter`. `parse_packet_result` separates decode failures from successfully framed unsupported non-IP Ethernet; the capture loop excludes the latter from `unparseableFrames` and malformed-frame findings. Wire shape unchanged. Decoder limits, malformed ARP sizes, opaque MACsec, short 802.3 payloads, and IP-capable encapsulations (PPPoE session, MPLS, PBB, E-tag, IP-over-SNAP) remain failures; inner decoding is JAM-253, non-IP capture-file recording JAM-254.

Claude review follow-ups landed on the PR: CI now runs the ignored `non_ip_replay` test; PBB/E-tag/SNAP guards and named EtherType constants added. Original live capture is unavailable, so the fixture does not establish its failure distribution or reassembly root cause. Merge not authorized. See TEST_STATUS.

---

# JAM-250 — CI job timeouts and bounded apt retries

JAM-250 completed: PR #278 squash-merged at `9dd6b678532c486ad92572c9279333fbe5642969`; Linear is Done. The unreachable-mirror acceptance probe logged all three attempts and failed as intended in about 24 seconds, then its test-only change was reverted. Final PR CI passed. See `TEST_STATUS.md`.

# JAM-173 — fragment-completing packet event consistency

Active work in `.worktrees/fragment-completing-packet-consistency` on `jamesmbrownjr/jam-173-p2-fragment-completing-packet-event-shows-contradictory`. Gate approved and delegated in-session; Linear is In Progress. The two-fragment DNS regression reproduced a layer-7 event built from a physical IPv4 fragment with `protocol=OTHER` and no ports. `packet_osi_layer` now reports the deepest layer supported by the physical protocol, while reassembled L7 remains available for flow analysis and is omitted from fragment byte fields. Wire docs clarify that packet event identity stays physical. Full Rust tests, warnings-denied Clippy, release build, and `git diff --check` pass. Next: independent review, CI, and PR handoff.

# JAM-168 — reassembled L7 field offsets

Implementation is ready for PR in `.worktrees/p2-keep-reassembled-l7-field-offsets-tied-to-packet-bytes` on `jamesmbrownjr/jam-168-p2-keep-reassembled-l7-field-offsets-tied-to-packet-bytes`. The capture loop now calls `fields::build_packet_fields`, which preserves decoded packet/header fields but suppresses application byte ranges when the L7 result came from reassembly. Regression tests cover a split ClientHello (no invalid SNI range) and an unsplit ClientHello (SNI range still points to `example.com`). Full Rust tests, strict Clippy, release build, diff check, and independent Codex review passed. `cargo fmt --check` reports existing formatting across unrelated files; no broad reformat was retained. PR #277 is open and attached to JAM-168, which is In Review. Cross-review was requested in the task Slack thread; CI is pending. Wait for clean checks and reviewer approval before squash merge.

# JAM-204 — TLS 1.3 record-layer implementation verified locally, 2026-10-07

Implementation and local verification are complete in `.worktrees/tls-decrypt-record-layer` on `jamesmbrownjr/jam-204-tls-decrypt-record-layer`. Added bounded per-direction TCP/TLS framing, handshake parsing and epoch/sequence transitions, bounded early-data trials and late-key waiting, PID-scoped zeroizing key-log secrets, directional HTTP/2 state and decrypted ring tags, additive decryption status events, protocol/security documentation, regression tests, and a `tls_record_stream` fuzz target. Review findings on snaplen propagation, timer expiry, cleartext Finished, retransmissions, HPACK allocation zeroization/accounting, parser termination/desynchronization cleanup, and malformed decode temporaries have been addressed. Full Rust tests (serialized due an existing fixture-name collision), standalone HPACK tests (59 unit/6 doc), single-worker Vitest (82 files/602 tests), lint, release build, warnings-denied Clippy, targeted rustfmt and the prior 1,000-run fuzz smoke passed; see `TEST_STATUS.md`. CI initially found three outdated TypeScript test fixtures missing the new direction field; `07ac312` fixes them and local `npx tsc --noEmit` plus the focused four-test Vitest file pass. GitHub CodeQL subsequently flagged the nonce test's fixed IV fixture, not production key handling; the deterministic test now generates its bytes at runtime and the focused Rust test passes. Latest CI and review rerun are pending. Nine default Rust tests remain environment-gated (live capture privileges or exclusive port 9990).

Next: complete final independent re-review, refresh `git diff --check`, then prepare the PR and tracker handoff. No PR has been opened yet.

# JAM-189 — replay flow-aging clock implemented, 2026-10-06

Worktree: `.worktrees/flow-table-replay-clock`; branch: `jamesmbrownjr/jam-189-p2-flow-table-ages-flows-on-wall-clock-time-during-replay`. The capture loop now feeds replay-clock milliseconds to replay flow observation, and the periodic emitter reads the latest replay timestamp for idle eviction and flow snapshots. The replay observe path expires only the matching stale tuple on arrival in O(1), returning its close ID for a `connection_closed` event; this handles fast replay that processes both connections before a periodic tick. Live mode continues to use agent elapsed time and its existing periodic-only expiry behavior, including during quiet capture; emitter scheduling remains wall-clock driven.

Clock choice: packet/finding rate limiters and packet-event `relative_time_ms` remain on agent elapsed time. This preserves real-time throttling during fast replay and existing UI-relative packet timeline behavior. Flow duration/age/snapshot math follows traffic time as required. The design spec records that replay EOF leaves final flows visible until the running agent is restarted; corrupt far-future timestamp handling remains the separate JAM-190 follow-up.

Regression tests cover UDP tuple reuse after 60.001 seconds of replay time before any periodic sweep (old flow evicted, close id returned, second flow observed) and confirm live observation still relies on the periodic sweep. Release build, full default `cargo test --locked`, and warnings-denied Clippy pass. Crate-wide rustfmt check reports substantial existing differences in untouched files, so formatting was not run across the crate. See TEST_STATUS.md for full results.

Independent pre-PR review found the fragment-result propagation concern (the physical-fragment case is unreachable with the parser's no-ports representation), a single-future-timestamp clock issue, and the stale main base. The fragment-result concern is unreachable with current parser output (fragment packets have no transport ports). A proposed >24-hour confirmation guard was rejected after review showed it corrupts valid long-gap replay; corrupt far-future timestamp handling is explicitly out of scope for JAM-189 and tracked by JAM-190. A fresh Codex review found a snapshot race between replay-clock publication and flow counter updates. `with_flow_observation` now publishes the clock under the flow-table mutex, and the emitter reads it under that mutex; the flow-aging regression exercises this path. Branch is rebased onto PR #271/#272 current main; full Rust tests, release build, and Clippy pass. EOF persistence is documented, and the main-loop composition was checked beside JAM-167. PR #273 needs this fix pushed, CI rerun, and reviewer recheck before merge. The full JAM-189 Slack thread was read. Gate claimed and delegated in-session after James's direct chat approval. No wire/API changes.

---

# JAM-167 — implementation underway, verified locally, 2026-10-06

Claimed and started in `.worktrees/feed-fragment-reassembled-tcp` on `jamesmbrownjr/jam-167-p2-feed-fragment-reassembled-tcp-through-stream-reassembly`. Reconstructed TCP datagrams now resolve their flow key through the capture loop's `FlowTable::key_for` and pass through the existing sequence-aware TCP reassembler; original fragment packet and flow accounting are retained. Added a regression for an HTTP request line split between a fragment-reassembled TCP segment and a later ordinary segment, plus the design-spec note.

The regression was observed failing before implementation and passing after. `cargo test --locked` (422 passed, 8 ignored), release build and strict Clippy pass. Repository-wide rustfmt check reports existing differences across untouched files; no formatter is enforced in CI. Local `codex review --uncommitted` found no actionable regressions and checked both fragment arrival orders. No commit or PR yet; complete the security-focused review before publication.

# JAM-189 — end-to-end replay-aging coverage, 2026-10-07

In `.worktrees/flow-table-replay-clock` on the existing PR #273 branch, added an opt-in authenticated binary replay test. It generates a classic-pcap with two equal UDP tuples 61 seconds apart and verifies a periodic connection snapshot observed after replay EOF reports only the second packet's bytes. The fixed-port replay tests share a mutex so Cargo's default parallel runner cannot race them. A negative-control run with replay observation temporarily changed to the live path failed with 142 bytes instead of 71; the production code was restored.

Verified: both ignored `replay_compatibility` integration tests passed; `cargo test --locked` passed (339 library, 67 binary, 12 control-auth, 2 disk-invariant, 4 pcapng, 1 protocol-regression; 8 ignored); release build and warnings-denied Clippy passed. The test is ignored by default because it needs exclusive `127.0.0.1:9990`. Change is currently uncommitted and not yet included in PR #273.

# JAM-184 — review fix verified, publication next, 2026-10-05

James invoked epic-task-cycle JAM-184 and approved BOTH feed/controls, the revised spec, implementation plan and Native execution directly in this session. Existing gate is approved/delegated; Linear In Progress. All edits remain in `.worktrees/capture-agent-control-token` on `jamesmbrownjr/jam-184-authenticate-the-capture-agent-control-socket-with-a-per`.

Implemented private random per-launch credentials, directory-FD publication after bind, bounded authentication/ACK before subscription/control dispatch, separate 16-pending/64-authenticated caps, relay auth-first/reconnect rotation and safe lifecycle reset. Test doubles and actual live/replay observers authenticate using isolated private token files. Updated protocol/security/setup/troubleshooting/architecture docs. No dependencies, binds, deployment or TLS opt-in changes. Relay HTTP auth remains JAM-196.

Validation: default Rust 419 passed/8 ignored; all five live-loopback tests passed; binary replay compatibility (3 scenarios) and truncation (8 scenarios) passed. Release build/clippy passed. Vitest 600 passed; typecheck/lint/build passed; authenticated Playwright smoke passed. Rust dependency audit clean (isolated cargo-audit CLI installed in /private/tmp); npm audit only the existing allowlisted lint-only braces advisory. See TEST_STATUS.md for commands, red evidence and limitations.

James approved temporarily stopping the main-checkout release agent PID73161. Original process used en0, capturing:true, no file recording, filter:null, snaplen65535. It was restored using the same original binary/cwd and saved launch settings as PID18299; startup/port verified. Temporary stop/restart authorization was exercised only for the live/replay tests; the original agent is running again. Test-only live interface selection fixed to macOS lo0/Linux lo after actual macOS failures; production interface behavior unchanged.

Plan/ledger: `docs/superpowers/plans/2026-10-05-agent-control-authentication.md`; `.superpowers/sdd/2026-10-05-agent-control-authentication/progress.md`. Task 1 e9b746f, Task 2 a1e1ec1, Task 3 4410450. Task 4 fixture/docs and verification ready; independent whole-branch review completed; an Important raw loopback capture leak was fixed before publication. Unit full/split-auth and fragment exclusions plus actual raw-recording regression were observed RED→GREEN; full Rust/live/replay/TS suites and release/clippy passed afterward. Conservative omission applies only to live IPv4 loopback control traffic and unclassifiable TCP fragments involving 127.0.0.1; replay is preserved. Publication/CI/published review and merge remain. No PR yet. Keep unrelated worktrees and operator token files untouched.

Claude Code branch review reported five low observations. Deferred separate connect-error diagnostics and bounded agent-side rejection telemetry; retained the approved 5-second admission deadline. Node documentation already states its narrower file-FD validation; E2E intentionally fails on occupied port3100 rather than reuse an operator server. Published Claude Code code/security review and cloud Codex review covered the final privacy fix: no blockers. Corrected the low regeneration-recipe finding and clarified signal-termination stale-file cleanup; diagnostic enhancements remain deferred. PR #266 is open; consult GitHub/Linear for final publication state. Consult GitHub/Linear for publication state.

Previous handoff follows.

---

# JAM-194 — 2026-10-05

Approved scope implemented in `.worktrees/third-party-pcapng-replay`, branch `jamesmbrownjr/jam-194-p2-pcapng-replay-rejects-valid-third-party-blocks-sections`, based on JAM-174 merge5399704.

Reader now honors section byte order/version, section-local interfaces and per-packet link type/timestamp units; skips validated unknown/nonpacket blocks; rejects unsupported packet blocks explicitly. Replay read failures have distinct diagnostics; native RAW datalink identity maps correctly. Writer, wire, dependencies and TLS ingestion unchanged. Embedded DSB secrets are ignored.

Validation: 405 default Rust tests passed,6ignored; release/clippy clean; opt-in binary tests passed all3compatibility+8truncation scenarios; seeded reader fuzz1,150,653runs/41s clean; independent code/security review clean. Negative binary control caught wrong interface decoding before restoration. See TEST_STATUS.md and approved implementation plan for commands and limitations.

James invoked epic-task-cycle and approved the scope directly in chat, authorizing publication through PR/CI/merge. Consult GitHub/Linear for the publication state. Offset/FCS/interface-address fallback remain follow-ups; no next issue is claimed.

Historical handoff follows.

---

# JAM-174 — 2026-10-05

Worktree: `.worktrees/replay-capture-truncation`; branch: `jamesmbrownjr/jam-174-snap-length-truncation-detector-is-dead-during-pcappcapng`. Implementation is verified. James approved this scope directly in chat; the local gate is approved/delegated.

- `pcapng::ParsedPacket` preserves EPB original length; live/classic libpcap sources preserve `packet.header.len` in `SourceFrame`.
- `note_capture_truncation` checks actual captured bytes < original length before parsing, counts each cut, and preserves reassembly gap attribution. Complete packets at snaplen do not trigger.
- New real-file source tests and gap-attribution tests run by default; opt-in binary replay regression covers both formats, unparseable/decodable cuts, complete frames and warning latching. Fixtures live in `tests/fixtures/replay_capture.rs`.
- `cargo test --locked`: 392 passed, 5 ignored. Release build, warnings-denied clippy, and 40s + seeded 30s reader fuzz checks passed. Independent review's only finding (fixed-port dependency in default tests) was fixed by making the binary test opt-in and adding socket-free source coverage.
- Final verification on 2026-10-05: `cargo test --locked --test replay_truncation -- --ignored` passed across eight classic-pcap/pcapng scenarios; default suite rerun: 392 passed, 5 ignored; clippy rerun clean. The default suite ignores the binary test because it needs exclusive port9990.
- James approved a temporary agent stop in chat; PID94514 had already exited, so no process was stopped or restarted. Binary tests clean up their own child agents.
- The initial raw-IP classic-pcap fixture exposed a separate macOS startup bug: system libpcap returns DLT_RAW12, but the crate's RAW constant is101. Recorded on JAM-194. JAM-174 now uses Ethernet fixtures for portable truncation tests; the test-only change passed independent review.
- Implementation and verification complete. James invoked `epic-task-cycle JAM-174` to authorize publication through commit, PR, CI and merge. Check Linear/GitHub for publication state.
- Independent security review before publication: no introduced findings; original length is scalar metadata, no new allocations/exposure/secrets behavior. Three focused tests rerun by reviewer passed.
- Reader compatibility remains JAM-194; no wire, writer, TLS or deployment changes.

The previous handoff below is historical and is not the current task.

---

# Session Handoff

## JAM-130 remaining issues (JAM-8, JAM-163, JAM-180, JAM-181) — 2026-10-04, merged

Worked JAM-130's open children under James's `/loop` in chat. Each PR had an independent review against source, and the review findings were fixed before merge. All four Linear issues are Done, and every JAM-130 child is now Done.

| PR | Merge | Issue | Change |
|---|---|---|---|
| #253 | `76ec774` | JAM-8 | `docs/security.md`: operator guidance on capture sensitivity, storage and the law (promiscuous mode, snap length, deletion, legal note), linked from `getting-started.md`. Corrected the old claim that ring rotation overwrites the oldest file: it never deletes any file. |
| #254 | `7650794` | JAM-163 | `CONTRIBUTING.md` names Linear as the task source of truth. `docs/wire-protocol.md` describes the real packet-event limiter (100/s, no burst), separately from aggregate accounting, and the per-code finding budgets. |
| #255 | `3afc68e` | JAM-180 | `ring duration` rotation measures from the current file's start. Before, it measured from run start, so it rotated every ~1 s after the first rotation. Found by the #253 review. |
| #256 | `6ac15a7` | JAM-181 | `validate_capture_file_path` rejects `..` and compares symlink-resolved paths, so a capture can't be placed inside the agent's working directory. Found by the #253 review. |

Decided by James on 2026-10-04:
- JAM-130 epic stays open. Two of its "Done when" items are unmet, and both are owner actions in repo Settings → Code security: JAM-187 (record the decision on the `github-advanced-security` check from GitHub #67, whose decision PR #106 was never merged) and JAM-188 (confirm and record the secret scanning and push protection state).
- Filed as JAM-186: `docs/usage.md`'s `capture ~/captures/…` example doesn't work, because nothing expands `~`.

## Security review fixes (JAM-175 to JAM-179) — 2026-10-04, merged

A repo-wide review found two High and three Low issues. They were filed under JAM-130, fixed one PR each, and squash-merged in severity order. All five Linear issues are Done:

| PR | Merge | Issue | Fix |
|---|---|---|---|
| #247 | `fed1e1e` | JAM-175 | The agent's control socket closes a connection on its first non-JSON line, which blocks browser cross-protocol POSTs to `127.0.0.1:9990`. |
| #248 | `664472c` | JAM-176 | `middleware.ts` returns 421 unless `Host` is a loopback name or listed in `ALLOWED_HOSTS` (blocks DNS rebinding). Malformed entries are skipped with one warning. |
| #249 | `bbd7ed4` | JAM-177 | `/api/install` JSON-encodes the Host-derived origin in the generated script. |
| #250 | `8b444fc` | JAM-178 | `/api/enrichment/lookup` rejects cross-site requests. |
| #251 | `b0a866a` | JAM-179 | CSV export prefixes formula-like string cells with `'` and quotes them, and quotes fields that contain `;` or tab. |

Dependency audits were clean apart from the allowlisted lint-only `braces` advisory.

Operator impact: a step-5 LAN deployment that uses a real hostname must start the relay with `ALLOWED_HOSTS=<mac-hostname>.local`. Otherwise those requests get 421.

Follow-ups, now filed: JAM-184 (a per-launch token on the agent socket) and JAM-185 (the fake throughput and uptime figures that `/api/install`'s `osi-mon` prints).

## JAM-172 fix and JAM-16 merge — 2026-10-04, merged

JAM-16 (#239) merged to `main` as `886d4b4`. CI passed on the PR head `cfc8c19` and on `main`. Two more Codex findings on #239 were confirmed in the merged code and filed under JAM-16: JAM-182 `[P1]` (replay reassembly uses wall-clock time) and JAM-183 `[P2]` (an interface switch doesn't reset reassembly). JAM-130 stays open for JAM-187 and JAM-188. New issues: JAM-184 (agent socket token), JAM-185 (`osi-mon` made-up metrics) and JAM-186 (`~` in `docs/usage.md`).


JAM-172 is fixed in #257 (squash `276ec80`, merged into this branch). A last fragment whose declared end conflicts with the group's known end, or ends before bytes already held, is dropped before any of it is written, and counted in `conflicting_terminal_fragments`. James approved merging #239 with JAM-167, JAM-168 and JAM-170 left as follow-ups. `main` was merged into this branch; only the `.ai/` notes conflicted.

## Verified State — 2026-09-28

JAM-16 (stream reassembly: IP fragments and TCP segments) was dispatched to an Opus-backed agent given its security-sensitive-design profile (this repo's own Model Routing guidance). It wrote a design spec, implemented both reassemblers, ran its own security review (found and fixed two robustness issues), and verified build/test/clippy/fuzz/TS locally — all real command output, reproduced independently by the orchestrating session with matching results (see `TEST_STATUS.md`).

## What Shipped

- `capture-agent/src/reassembly.rs` (new): `FragmentReassembler` (IP, keyed on src/dst/id/protocol) and `StreamReassembler` (TCP, keyed on the flow table's own `FlowKey` + direction via newly-public `FlowTable::key_for`). Overlap policy: first-seen-bytes-win (documented security rationale: prevents an attacker from retroactively rewriting bytes already reported). Caps: 8 MiB worst case combined; enforced inside `feed`, not only at eviction.
- `capture-agent/src/l7.rs`: `sniff_l7_desegmenting`/`L7Sniff` (Decided/NeedMoreBytes/Undecided) alongside the unchanged `sniff_l7`. `sniff_http`/`sniff_http_response` now require a terminated start line — fixes a real bug where a truncated request line (e.g. `GET /index.h` with no segment boundary yet) decoded as a complete, wrong request.
- `capture-agent/src/parse.rs`: two new internal `ParsedPacket` fields (`ip_declared_payload_len`, `ip_fragment`) — no wire exposure.
- `capture-agent/fuzz/fuzz_targets/stream_reassembly.rs` (new) + CI wiring (`.github/workflows/ci.yml`, hand-listed fuzz steps + path filter).
- `docs/superpowers/specs/2026-09-28-stream-reassembly-design.md`: the reviewable record of the overlap-policy, cap-size, and desegmentation-interface decisions.

## Two Real Bugs Found While Implementing (Not JAM-16's Own Scope)

1. **`parse_packet` silently drops any frame shorter than its declared IP header length** — meaning a narrowed `snaplen` today makes affected frames disappear entirely rather than show as truncated, so JAM-16's `incomplete — frames truncated at capture` status is correct-but-currently-unreachable from the live capture loop for that specific case (it does fire via a separate signal: the capture loop knows when pcap itself cut a frame at the active snap length, and attributes gaps to that for 5s). Root-causing this needs a separate, larger change to how `parse_packet` handles truncation, with its own wire-surface questions. This is direct, concrete evidence for **JAM-165** ("confirm whether JAM-16 explains the climbing 'frames could not be parsed' counter"), already filed and blocked on this task — added as a comment there rather than filing a duplicate issue.
2. Fixed directly as part of this task (not filed separately, since it's a precondition for the desegmentation hand-off): the truncated-start-line detector bug above.

## Independent Verification (Orchestrating Session)

Reproduced, not just trusted: `cargo build --release --locked`, `cargo test --locked` (315 passing, matches reported counts exactly), `cargo clippy --all-targets --locked -- -D warnings` (clean), `npx vitest run` (497/497). Spot-checked `first_complete_line`/`unterminated_http_start_line` in `l7.rs` directly — bounded (2048-byte probe cap), no panics, correct method-token-boundary handling. Read the full design spec.

## Review Findings and Resolution Status — 2026-10-03

PR #239's independent review found 5 issues required before merge, each filed as a Linear sub-issue of JAM-16:

- **JAM-166 `[P1]`** — reconstructed transport identity lost for flow tracking. **Fixed and merged** via PR #242 (squashed into this branch as commit `1dd1999`, verified independently: `cargo test --locked` 318 passed/0 failed, clippy clean).
- **JAM-169 `[P1]`** — TCP overlap policy can be bypassed by a standalone L7 decision on an already-held stream (`reassembly.rs:1029-1033` at review time). Not started.
- **JAM-167 `[P2]`** — IP-reassembled TCP segments bypass TCP stream reassembly (`reassembly.rs:999-1002`). Not started.
- **JAM-168 `[P2]`** — reassembled L7 field offsets attached to the wrong packet bytes (`main.rs:1611-1613`). Not started.
- **JAM-170 `[P2]`** — stated memory budget omits `filled: Vec<bool>` coverage-map storage (`reassembly.rs:770-772`). Not started.
- **JAM-172 `[P1]`** — found on a second independent review pass (2026-10-03), not part of the original 5: `IpFragmentReassembler::feed` unconditionally overwrites `group.total_len` on any fragment with `more_fragments=false` (`reassembly.rs:441-448`), with no first-seen-wins protection on that field. A single forged last-fragment packet can retroactively truncate an already-buffered datagram to an attacker-chosen length (`take_group` emits `prefix_len.min(total)`) — the same evasion class the data-byte overlap policy defends against, except this field isn't covered by it. Verified directly against the code, not just the subagent's report. **Fixed in #257 (`276ec80`).**
- **JAM-169 `[P1]`** — **fixed and merged** via PR #246 (3 commits squashed onto this branch): `StreamReassembler::sniff`'s standalone-decision fast path now only fires when `TcpReassembler::has_buffer` (entry existence, not `!finished`) reports no buffer at all. Two further gaps were found and fixed during two independent review rounds on that PR itself: (1) a `finished`-but-not-yet-released stream (hit cap) still has real `data`, so checking `!finished` alone reopened the bypass — fixed by checking entry existence; (2) that fix then caused a *new* regression — `feed()` released a finished stream's buffer in place without removing the entry, so a busy, long-lived connection's `has_buffer` kept reporting true forever (idle eviction never fires on live traffic), permanently blinding that direction to all future decisions after any single cap/timeout event — fixed by having `feed()` remove the entry outright on the finished branch. Two novel, non-blocking findings from the same review rounds filed separately: JAM-173 (fragment-completing packet event shows contradictory layer/protocol fields) and JAM-174 (snap-length truncation detector dead during replay, pre-existing).

A separate, already-fixed finding (TCP `rebase()` truncation, commit `1b925ab`) predates this list and is not one of the 5 (now 6, with JAM-172).

Branch rebased onto `main` at `539f055` on 2026-10-03 to clear PR #239's merge conflict — `.ai/` state-file conflicts (resolved by keeping this branch's own entries). `capture-agent/src/main.rs` auto-merged **without a CONFLICT marker but produced broken code**: the `use capture_agent::{...}` import list silently lost its `l7` import (still needed by `packet_osi_layer`), caught by `cargo build` (`error[E0433]`), not by git. Fixed by re-adding `l7` to the import list; re-verified clean (see `TEST_STATUS.md`'s "Post-rebase re-verification" entry — 320 passed, 0 failed, clippy clean). Don't trust a rebase/merge that reports success for a file touched by multiple commits without rebuilding.

## Publication and Continuation

PR #239 is open. Do not merge until JAM-169/167/168/170 are resolved (JAM-169 is the highest-severity remaining item — a documented security guarantee, first-seen-bytes-win, that can currently be silently bypassed). Push the rebase (`git push --force-with-lease`, safe since nothing unmerged is lost — the only non-rebased commits were already squash-merged via #242) before further work. Independent code-review and security-review passes run before merge, per this repo's standing convention.

## Known Limits and Follow-ups

- Live capture against a real interface was not exercised (no `CAP_NET_RAW` in this environment).
- Wire-visible reassembly status (a `reassembly-incomplete` finding code) is deliberately deferred — needs the Rust + TS + docs + both-sides-test treatment this repo requires for any wire change.
- The `parse_packet`-truncation bug above needs its own tracked follow-up if JAM-165 (already filed, blocked on this task) doesn't fully cover it once re-diagnosed post-merge.

## JAM-166 Follow-on — Reconstructed Flow Attribution

JAM-166 adds the parsed transport packet to `SniffOutcome` when an IP fragment group completes. The capture loop now calls `FlowTable::observe_reassembled`: each physical fragment contributes once to the protocol hierarchy, while the completed TCP/UDP datagram contributes once to its correctly keyed flow and L7 classification. The packet event and capture-file writer continue to use the original captured frame. Regression coverage verifies two physical fragments are counted as two frames while the flow and endpoint rollup count one reconstructed datagram. Full verification on the child branch based on PR #239 head `1b925abd`: `cargo test --locked` (318 passed, 2 live-loopback ignored), clippy clean, release build clean; independent Codex review found no actionable regressions. The child PR targets the PR #239 branch, and JAM-166 remains a blocker until that fix is integrated.

## JAM-193 — Capture-file rejection UI

Implemented in `.worktrees/p2-capture_file_error-sse-event-has-no-ui-handler-rejected` on `jamesmbrownjr/jam-193-p2-capture_file_error-sse-event-has-no-ui-handler-rejected`. The page now consumes the existing `capture_file_error` SSE event and displays its rejection message in a dismissible banner. A new `start_capture_file` request clears a previous rejection so a retry does not leave stale error UI; a fresh error event displays again. Tests cover rejected start, malformed non-string message, display, retry, repeat rejection and dismissal. No wire/agent changes.

Verified: focused Vitest 12/12; full Vitest 82 files / 601 tests; `npm run lint`; `npm run build`; `git diff --check`. One intermediate full Vitest run hit existing timing-related teardown errors in unrelated enrichment tests; rerunning the standard suite passed all 601 tests. PR #268 CI passed before this final retry refinement; a refreshed CI run is required after the next push. Independent code/security reviews found no blocking issue. James declined Chrome automation and said he can perform the required real-browser check; merge is waiting for that result. The final build after rebase showed the existing middleware deprecation warning.

## JAM-170 — reassembly coverage accounting

Implemented in `.worktrees/reassembly-coverage-memory-accounting` on `jamesmbrownjr/jam-170-p2-account-for-reassembly-coverage-storage-in-memory-limits`. The memory counter includes retained capacities of the data and coverage vectors; regression tests and fuzz checks verify aggregate and per-direction bounds. PR #269 is open. JAM-198 merged as PR #270 at `13695b5`, and the post-merge `main` CI run 37410349067 passed, resolving the npm-audit blocker. PR #269 is being updated to the new main base; its checks must pass again before merge.

## JAM-198 — npm audit source-map-js fix

Updated `.worktrees/npm-audit-source-map-js` on `jamesmbrownjr/jam-198-p1-ci-npm-audit-gate-fails-on-source-map-js-ghsa-68fv-2mgg`. `package-lock.json` now resolves `source-map-js` 1.2.2, the patched version for GHSA-68fv-2mgg-jv7q. No manifest range or application code change. Lockfile dependency paths include the root `postcss` and Next.js's nested `postcss`, in addition to development tooling; patching the transitive dependency is preferable to suppressing the advisory.

Verified the npm audit gate using `npm audit --json` plus `.github/scripts/check-npm-audit.mjs`: no `source-map-js` finding remains; the only reported high-severity item is the repository's pre-existing allowlisted GHSA-vfj7-8cjw-p6xm. `npm run lint`, `npm run build`, and `npx vitest run` passed (82 files, 601 tests). Build emitted the existing middleware and Edge Runtime warnings. PR and CI/review state are recorded in the coordination task contract.

## JAM-199 — sharp advisory

JAM-199 was implemented in `.worktrees/npm-audit-sharp` on `jamesmbrownjr/jam-199-p1-ci-npm-audit-gate-fails-on-sharp-ghsa-wq5f-xc86-pv6w-new` and merged as PR #272 (`b4744a8`). Next's existing optional `sharp` dependency now resolves to patched 0.35.5 via `^0.35.4`; no manifest or application-code change was needed. The audit gate, lint, build, all 601 Vitest tests, and PR checks passed. Codex and Claude Code reviews found no findings. Decision recorded: keep fixable high/critical advisories as immediate blockers; do not add a grace period. PR #271 is being updated to the merged main base and needs fresh CI.

## JAM-203 — replay finding timestamps

Implementation and focused/full Rust verification are complete in `.worktrees/replay-capture-time-timestamps`. Replay packet events and packet-triggered findings now use the source frame timestamp; unanswered findings use the expiry timestamp already passed by capture-time replay expiry. Live packet and idle-expiry behavior remain wall-clock based. JAM-190 still owns replay timer clamping. Relative time remains agent elapsed time.

Codex and Claude Code independently reviewed the uncommitted diff and found no blocking issues. Claude noted that a timestamp saturating at `u64::MAX` microseconds can expire all pending transactions; the conversion comment now records this extreme-value behavior and leaves timer hardening with JAM-190. The opt-in replay test asserts fast/realtime finding timestamps and transaction outcomes; only realtime emits the rate-limited target packet event, which is called out for the PR. The worktree is ready for commit and PR; it has not been merged.

## JAM-204 — TLS record-layer review fixes (2026-10-08)

PR #276 is open in `.worktrees/tls-decrypt-record-layer` on `jamesmbrownjr/jam-204-tls-decrypt-record-layer`. Actionable reviewer findings were fixed: plaintext sequence advancement now uses the length before zeroization; periodic key polling replays queued TLS records before expiry; retained ring allocations count against the aggregate TLS buffer budget and are zeroized on eviction; header strings are formatted in zeroizing storage; key-log polling is bounded and consumes only newline-terminated records; and handshake parsing caps messages at 64 KiB and compacts once while zeroing stale bytes. Review follow-up and the reason unused-key TTL remains monotonic wall time are in the implementation plan. Full Rust (serialized), vendored HPACK, full Vitest, TypeScript, lint, strict Clippy, release build, targeted rustfmt, and diff checks pass. Push these changes, request fresh PR/security review, then merge only after required checks and review gates are green. See `.ai/TEST_STATUS.md` for exact commands.

## JAM-173 — packet-event builder regression follow-up (2026-10-08)

PR #279 merged as `00ef54f`; James authorized a follow-up PR after the reviewer asked for the test to exercise actual event construction. In `.worktrees/fragment-packet-event-builder-test` on `jamesmbrownjr/jam-173-fragment-packet-event-builder-test`, extracted `PacketJson` assembly to `build_packet_json` and changed the two-fragment DNS regression to assert the returned event's physical fields and absence of reassembled `dns.*` fields. Full locked Rust tests, the split and unsplit ClientHello regressions, warnings-denied Clippy, release build, and `git diff --check` pass. Follow-up PR review and CI are pending.
