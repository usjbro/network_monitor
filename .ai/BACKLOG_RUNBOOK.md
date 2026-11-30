# Backlog Runbook (Claude Code)

How Claude Code works the KAN backlog, one issue at a time, and the current order. James set this up in chat (2026-11-26 standing instruction; 2026-11-30 updates). **Update this file at the end of every issue**: tick it, record the PR, and re-check the order against Jira.

Jira is the source of truth for status. If this file and Jira disagree, Jira wins and this file is wrong; fix it.

## Rules

- **Approval.** James's merge of one PR approves the next issue in the queue, end to end: plan, code, commit, push, PR. Still stop and ask on anything ambiguous, a security-design choice or anything irreversible. James merges; never merge.
- **Order.** Epic order, then the order in the queue below. An issue with an open Blocks link is not ready; take the next ready one and say so.
- **Codex.** Don't wait for Codex coordination (James, 2026-11-30). Issues whose description routes them to Codex are worked by Claude Code while Codex is unavailable.
- **Slack.** Don't post (James, 2026-11-30). Report in chat instead.
- **Push early.** Commit and push the branch as soon as a step is verified, so no work sits only in a local worktree. Push at once on any usage-limit warning, or when about 5% of the 5-hour or weekly window is left (James, 2026-11-30). A new session resumes from the pushed branch and this file.
- **Review loop.** After opening a PR, run `/code-review` and `/security-review`, then fix every review comment, Snyk finding, SonarCloud issue (gate and open issues on the PR) and CI failure before reporting the PR ready. Check SonarCloud with `curl "https://sonarcloud.io/api/issues/search?componentKeys=usjbro_network_monitor&pullRequest=<N>&issueStatuses=OPEN,CONFIRMED"` and CodeQL with `gh api "repos/usjbro/network_monitor/code-scanning/alerts?ref=refs/pull/<N>/head&state=open"`.

## Per-issue cycle

1. Fast-forward local `main` (`git fetch origin && git merge --ff-only origin/main` in the main checkout).
2. Gate: `create-gate.sh` → `approve-gate.sh` (citing the standing instruction) → `claim-gate-delegation.sh` → `new-task.sh <slug> claude-code "<goal>" <KAN-key>` → `mark-gate-delegated.sh <key> <slug> in-session`. Move the issue to In Progress.
3. Read the issue, its links and the code. Write the failing test first and show it fails.
4. Make the smallest correct change. Run the checks in CLAUDE.md §4 that apply.
5. Commit, push, open the PR (body ends with the Claude Code footer). Comment the PR link on the issue; move it to In Review.
6. Review loop (above) until CI, SonarCloud, Snyk and CodeQL are clean and every review comment is answered.
7. Tell James the PR is ready, with evidence.
8. After James merges: check main CI on the merge commit, comment and move the issue to Done, `complete-task.sh <slug> done`, remove the worktree and branch, **update this file**, start the next issue.

## Queue

Status: ✅ done · 🔄 in progress · ⏳ next · ⏸ needs James · ⛔ blocked

### KAN-27 Security and CI hardening

| # | Issue | Status | Notes |
|---|---|---|---|
| 1 | KAN-177 cargo fmt + CI check | ⏳ | Formats all of capture-agent; touch nothing else in the same commit. |
| 2 | KAN-182 Dependabot alerts (minimatch, postcss-selector-parser) | | Ask first if a fix means adding or bumping a dependency beyond a patch. |
| 3 | KAN-290 eight unchecked fetches in `app/page.tsx` | | Added before KAN-58 (James, 2026-11-30). |
| 4 | KAN-58 last S9383 finding (`bin/osi-inspect.js` `main()`) | ⛔ by KAN-290 | Then confirm S9383 is 0. |
| 5 | KAN-281 shared page EventSource test helper | | Test-only. |
| 6 | KAN-45 SonarCloud cleanup | | |
| 7 | KAN-38 keyboard accessibility (S6848) | | UI: check in a real browser. |
| 8 | KAN-287 blocking `SyncSender::send` in the relay task | | Settle its listed questions from the code first; ask if the Stop semantics need a choice. |

### KAN-6 Internet path, ASN and GeoIP (enrichment follow-ups)

| # | Issue | Status | Notes |
|---|---|---|---|
| 9 | KAN-356 geoip.test.ts temp files | | Test-only. |
| 10 | KAN-337 reverse-DNS timer never cleared | | |
| 11 | KAN-324 wrong-shaped bootstrap cache file | | Same pattern as KAN-322. |
| 12 | KAN-323 `enrich clear` leaves results on screen | | UI: check in a real browser. |

### KAN-18 Analysis surfaces

| # | Issue | Status | Notes |
|---|---|---|---|
| 13 | KAN-283 dashboard KPI cards ~8.4× too high | | |
| 14 | KAN-313 cap process-name length | | |
| 15 | KAN-314 agent event queue drops on busy links | | High priority; likely needs a design. Ask before building. |

### Needs James first (not in the queue until decided)

| Issue | Decision needed |
|---|---|
| KAN-315 IO graph frame-budget flake | An approved timing method (with KAN-284's 20-run and deliberate-regression criteria). |
| KAN-308 control-connection timeouts | Which timeout(s) and their defaults. |
| KAN-105 relay caller authentication | Security design. |
| KAN-106 agent socket auth follow-ups | Security design. |
| KAN-336 unlogged enrichment queries | Which queries are logged, and pre-send vs post-send. |
| KAN-295 and children | Scope (frozen 2026-11-30). |
| KAN-221 → KAN-265 | Remove the old Blocks link by hand (a Relates link replaces it). |

Out of scope for this queue: feature epics whose issues still need specs (KAN-5, 8, 9, 10, 28–36, the KAN-6 feature issues, KAN-325, KAN-338) and Codex's KAN-186. Not this project: KAN-310, KAN-311 and KAN-312 (Aikido findings for Project-Mercury, labelled `not-network-monitor`; James, 2026-11-30). Never work them here.

## Log

- 2026-11-30: KAN-110 merged (#363); closeout PR #364 open and clean (CI, SonarCloud, Snyk, CodeQL), awaiting merge, then KAN-110 to Done. KAN-357 Done. Backlog links reviewed; parents set for 14 issues; KAN-284 closed as a duplicate; KAN-315 back to To Do. KAN-310/311/312 labelled `not-network-monitor` (Project-Mercury; James).
