---
task: follow-stream
owner: claude-code
status: done
branch: jamesmbrownjr/jam-17-follow-stream
linear_id: JAM-17
issue_key: KAN-110
depends_on: []
created: 2026-10-31
slack_ts:
---

## Goal

JAM-17: write the Follow Stream design spec (docs/superpowers/specs) deciding the seven open points from the 2026-10-11 spec-readiness review; no wire/UI code until the spec is approved

## Owned files

- `docs/superpowers/specs/2026-10-31-follow-stream-design.md` (this task: the spec only).

## Do not edit

- Not applicable now; the task is closed.

## Validation

- Spec approved and merged in #290 (revision 7); plan in #295.

## Handoff

- **Files changed:** the spec (#290). Implementation followed under KAN-110: agent side #327–#346, relay, renderer, UI and docs #363 (`3e0aef2`), closeout #364.
- **Test results:** CI on main at `3e0aef2` passed, including real-agent replay in Chromium and Linux live recapture (run 46496848290).
- **Risks / follow-ups:** LAN enablement waits for KAN-105; Linux exact-fragment acceptance was excluded by James (2026-11-28).
- **Branch:** `jamesmbrownjr/jam-17-follow-stream` (spec; merged).
