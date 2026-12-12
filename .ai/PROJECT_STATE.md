# Network Monitor Project State

## Follow Stream shipped (2026-11-30)

KAN-110 merged in #363 (`3e0aef2`) and closed out after a both-local browser test and record fixes. `FOLLOW_STREAM` stays off by default; LAN enablement waits for KAN-105 (`RELAY_CALLER_AUTH=1`; loopback side shipped, Caddy proxy secret in Task 5 still pending). The sections below are history.

## Follow Stream publication preparation (2026-11-30)

James authorized commit/push/PR publication. The local implementation now includes unified both-local conversations and a five-minute monotonic replay-EOF/read-failure payload deadline. macOS live IPv4/IPv6 checks passed on ports 3126 and 3000, including interface reset; Linux acceptance is excluded by James. Independent review is clear. See CURRENT_TASK and TEST_STATUS for exact local results and scope. Prior cloud-era acceptance limitations below are historical; CI/security checks at the published head remain to be verified. No merge is authorized.

## Local Follow Stream work (2026-11-27)

KAN-110 Tasks 4–7 are implemented and independently source-reviewed as uncommitted changes on `KAN-110-follow-stream-current`, based on `2c11940`. Latest-main rollup/enrichment work is preserved; the original `a6db720` feature worktree remains available. Current verification passed 2,077 web tests, 1,004 Rust tests (20 ignored), 27 production/real-replay browser cases, six Python tests, tsc/lint/build/Clippy/release, paired flag production replay and 3,388 fuzz runs. Failed attempts and bounded response-output observations are recorded in `.ai/TEST_STATUS.md`. Privileged live capture/full operator acceptance and explicit replay-retention acceptance remain outstanding. No commit, push, PR, merge or Slack mutation occurred. Follow Stream stays off; loopback/mTLS and decrypted-content guards remain unchanged. This does not update the historical project-wide audit below.

## Last Verified

2026-09-26 UTC. GitHub merge/check state, the merged coordination implementation and tests, and Linear JAM-155 were inspected. This is a scoped coordination update, not a project-wide completeness audit.

## Recent Landed Work

| PR | Verified outcome |
| --- | --- |
| #218 | Field model merged as `8ded0cac`. |
| #219 | Display filters merged as `96afc18d`. |
| #220 / #222 | Coordination scripts and shared guidance/state merged as `1f186679` / `85577046`. |
| #223 | Critical-invariants guidance merged as `b4bdc558`. |
| #224 | Shared agent coordination guidance merged as `eb37a25b`; JAM-155 is Done. |
| #225 | Slack approval gate merged as `e42aeaf7` at 2026-09-26 00:16:31 UTC. |

Evidence: GitHub merged-PR metadata and [PR #225](https://github.com/usjbro/network_monitor/pull/225). Merge status establishes integration, not feature completeness beyond the inspected implementation/tests.

## Current Work

The approved five-file `.ai/` documentation refresh is published as [PR #227](https://github.com/usjbro/network_monitor/pull/227), on a fresh branch from `e42aeaf7`. Its publication snapshot has CI running; use GitHub for its live lifecycle status. PR #225 has no dedicated Linear issue identified; JAM-155 is only the related, completed PR #224 issue. No next epic/task has been selected in this session.

## Verified Coordination Behavior

Local, gitignored gate state uses validated `<issue-key>__<slug>` filenames (Jira `kan-n`, or legacy `jam-n`). Approval and delegation are separate transitions; an atomic claim prevents duplicate dispatch, and incomplete claims require human-confirmed recovery. Lock metadata records owner PID/start time when available; explicit recovery refuses matching live owners. Shell tests cover creation, parsing, transitions, races, and recovery (65 passing assertions).

There is no background/cloud approval resolver. A live session may poll, and a later live session with the same persistent checkout may manually pick up a gate. Historical spec diagrams/prose should be read alongside the current scripts and `coordination/watcher-prompt.md`.

## Architecture Orientation

`capture-agent/` (Rust) → `lib/agent-client.ts` relay → Next.js SSE/control routes → `app/page.tsx` and `components/`. Source/test files exist for capture, field mapping, ownership enrichment, traceroute/GeoIP, TLS visibility, and capture files. These application subsystems were not re-audited by this documentation task.

## Known Limits / Source Disagreements

- Broader project phase, roadmap completeness, and active epic statuses were not queried. Do not infer them from JAM-155 being Done.
- The tracker is Jira `KAN` (ADR-007). Linear `JAM` and the earlier GitHub-issue roadmap are history; resolve old ids through `coordination/migration/jam-to-kan.tsv`.
- The prior September 24 source audit flagged stale host-metrics descriptions in `README.md` and `docs/architecture.md`. That finding was not re-audited here; current code/tests remain authoritative.
- `AGENTS.md` says `coordination/` is not copied into worktrees, but the tracked scripts/docs are present in this fresh worktree. Runtime gate state and webhook lookup resolve to the main repository root through `lib.sh`.
- Legacy `new-task.sh` path-component validation remains a separate follow-up; approval-gate validation does not fix that call site.

See `TEST_STATUS.md` for the precise scope of current local testing and historical CI evidence.
