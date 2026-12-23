# Contributing

## Project structure

See [docs/architecture.md](docs/architecture.md) for how the pieces fit together before making changes. Broadly:

- `capture-agent/` — Rust, the privileged capture agent. Own `Cargo.toml`, own test suite (`cargo test`), three fuzz targets (`cargo fuzz run parse_packet`, `cargo fuzz run http2_reassembly`, `cargo fuzz run pcapng_reader`) — CI now runs all three (30s each) on every push to `main` and on any PR touching `capture-agent/src/parse.rs`, `capture-agent/src/http2.rs`, `capture-agent/src/pcapng.rs`, or `capture-agent/fuzz/**` (issue #66).
- `app/`, `components/`, `lib/` — Next.js/React/TypeScript, the relay and UI. Own test suite (`npx vitest run` / `npm test`).
- `docs/` — user-facing documentation (this file's sibling).
- `docs/superpowers/specs/` and `docs/superpowers/plans/` — design specs and implementation plans for each sub-project, written before implementation. If you're planning substantial new work, look at the existing ones for the expected shape and level of detail.

## Running tests

```bash
# Rust
cd capture-agent
cargo fmt --all --check && (cd fuzz && cargo fmt --check)   # CI fails on unformatted code; fix with cargo fmt --all
cargo test --workspace                                 # the agent and the query crate (netmon-query)
cargo fuzz run parse_packet -- -max_total_time=30      # if touching parse.rs
cargo fuzz run http2_reassembly -- -max_total_time=30  # if touching http2.rs
cargo fuzz run pcapng_reader -- -max_total_time=30     # if touching pcapng.rs
cargo audit                                            # checks Cargo.lock against RustSec advisory-db

# TypeScript
npm audit --json | node .github/scripts/check-npm-audit.mjs /dev/stdin  # checks package-lock.json against the npm advisory database, minus a small documented allowlist (see the script) for advisories with no patch available upstream
npx vitest run        # or: npm test
npx tsc --noEmit
npm run lint
npm run build
npx playwright test   # real-browser tests against `next dev` — see e2e/; CI runs them as `E2E_PRODUCTION=1 npx playwright test` (production build, enforces the IO graph frame budget)
npx playwright test -c playwright.relay-auth.config.ts   # the same against a relay with RELAY_CALLER_AUTH=1 (KAN-105): sign-in link, notices, every route refusing a caller without a credential; run it after the default suite, since both use the fake agent on 127.0.0.1:9990
```

All checks above should pass before opening a PR. CI enforces the three `cargo fuzz` commands, `cargo audit`, and `npm audit` above itself now (issues #66, #111, #112) — it's no longer only the honour system — so a PR that touches `parse.rs`, `http2.rs`, `pcapng.rs`, or `capture-agent/fuzz/**` will fail CI if any fuzz target finds a crash, and any PR at all will fail CI if `Cargo.lock`/`package-lock.json` carries a dependency with a known advisory (RustSec for Rust, `high` severity or above for npm) not already in `.github/scripts/check-npm-audit.mjs`'s allowlist (reserved for advisories with no patched version published upstream — see JAM-171), same as running these locally would show.

### Infrastructure failures on `main`

Failed runs on `main` use GitHub's normal notifications; the repository does not automatically rerun them. A maintainer checks the failing job and logs first. When evidence points to a transient runner, network, or package-mirror failure rather than a code/test failure, the maintainer may manually rerun the affected job or workflow and note the infrastructure cause. Do not rerun a failure merely to replace a red status with green: investigate and fix code or test failures normally.

### Live-loopback packet-capture integration test (issue #114)

`cargo test` above never opens a real `pcap::Capture` handle — every existing Rust test (including the fixture corpus in `tests/protocol_regression.rs`) passes fixture bytes straight to `parse_packet`/`sniff_l7`. `tests/live_loopback.rs` closes that gap: it spawns the actual compiled `capture-agent` binary against the real `lo` interface, drives real TCP traffic across it, and asserts on the resulting wire events.

Opening a live capture needs `CAP_NET_RAW`/`CAP_NET_ADMIN` (or root), so this test is `#[ignore]`d by default — a plain `cargo test` never needs elevated privilege, and neither does any other check in this list. To run it locally:

```bash
cd capture-agent
cargo test --locked --test live_loopback --no-run        # build only, no privilege needed yet
sudo setcap cap_net_raw,cap_net_admin=eip target/debug/capture-agent
cargo test --locked --test live_loopback -- --ignored --test-threads=1
```

CI runs the same three steps (`.github/workflows/ci.yml`'s `rust` job) — granting the capability to the built test binary via `setcap` rather than running all of `cargo test` under `sudo`, so the elevated privilege stays scoped to exactly the one binary that needs it.

### Follow Stream acceptance (KAN-110)

The ordinary Playwright suite uses a fake authenticated TCP agent. It
checks real App/Pages bundles, requester isolation, actual socket-port
reporting and guard parity, but is not real capture acceptance. The
separate replay suite starts the real agent on documentation-address
fixtures, then a production Next process on a reserved loopback port:

```bash
npm run build
python3 .github/scripts/test_follow_stream_live.py
cd capture-agent
cargo test --locked --test follow_replay -- --test-threads=1
cargo test --locked --test follow_loopback --no-run
cd ..
./node_modules/.bin/playwright test --config playwright.follow-real.config.ts
```

`FOLLOW_TEST_AGENT` can select an already-built agent binary for the
browser suite. Its default is `capture-agent/target/debug/capture-agent`.
Fixtures explicitly enable retention and set the matching relay port;
ordinary application and smoke defaults remain unchanged. Tests run one
worker with exclusive agent control port 9990, bounded readiness and
process cleanup. Fast and realtime runs assert masked bidirectional
content, honest holes, pending/TLS/upgrade states, inert hostile markup,
and no Follow response on another viewer's SSE stream.

For live recapture on Linux, grant the agent its usual `live_loopback`
capture capabilities. Grant the exact compiled integration test only
`CAP_NET_RAW` for its fragment sender and observer. After the build above:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip capture-agent/target/debug/capture-agent
test_binary="$(python3 .github/scripts/run-follow-stream-live.py --print-test-executable)"
sudo setcap cap_net_raw=ep "$test_binary"
python3 .github/scripts/run-follow-stream-live.py --port 3126
python3 .github/scripts/run-follow-stream-live.py --port 3000
```

Rebuilds can replace these files, so grant the
capabilities after compiling. The runner starts an isolated `next start` on
IPv4 loopback with a private credential path; the ignored Rust test starts its own real agent. Do not
run another capture agent or fake-agent suite concurrently. The test
positively observes its harmless source marker, then checks only newly
generated relay transport for packet events, retained flows and raw
capture frames. It tests default/nondefault ports, port mismatch, and
runtime interface switching where another address-bearing device is
available. A same-port IPv6 test fixture forwards real IPv4 Next response
bytes without widening Next's bind. It is an IPv6 transport-exclusion
check, not an IPv6 Next listener. On Linux, the test also injects two
checksummed IPv6 TCP fragments carrying a real masked HTTP response, with
the sentinel in the noninitial fragment. An independent inbound observer
must see both exact frames. The recording filter includes their unique
fragment ID, and absence checks do not require decoded ports. Both IPv4
and IPv6 positive controls must appear in events, storage and recording.
The fragment case is skipped on other platforms; pure construction and
BPF tests and existing production exclusion/replay tests complement it.
Record every skipped live matrix item or unavailable capture capability.

Run `cargo +nightly fuzz run follow_store -- -max_total_time=30` from
`capture-agent/` after changing storage or response paging. CI includes
that target and its path filters (`follow.rs`, `follow_response.rs`,
redaction and fuzz sources). Keep the existing decrypted gate/export
tests unchanged. Record actual commands/results in task evidence; a
green fake-agent smoke, compiled ignored test or plan checkbox does not
prove the real replay/live checks ran.

## Project roadmap

**Jira is the source of truth for tasks and workflow status.** Use project `KAN` at theantimeridian.atlassian.net. `AGENTS.md` ("Sources of truth"), `coordination/agent-conventions.md` ("Continuous Work Queue") and the `epic-task-cycle` skill describe how work is picked, gated and closed there. GitHub holds the implementation evidence: branches, pull requests, CI runs and review. A Jira status alone doesn't prove anything shipped. Check the merged PR and its CI.

Historical: from September to November 2026 work was tracked in Linear (team `JAM`); every issue moved to Jira on the cutover recorded in ADR-007, labelled `linear-jam-<n>`, and `coordination/migration/jam-to-kan.tsv` maps each `JAM-n` to its `KAN-m`. Before Linear, the roadmap was tracked as GitHub issues in this repo. Those issues were migrated to Linear (each migrated issue's description links its original, e.g. "Migrated from GitHub #75"). The list below is the pre-migration record and isn't kept up to date:

- Issue #26 — top-level roadmap, links every epic
- Epic #13 — Live Capture Core (done)
- Epic #22 — Secure LAN Access (mTLS, reverse proxy, native app) — done (see `deploy/`, `macos-app/`, `docs/security.md`)
- Epic #23 — Ownership Enrichment (WHOIS/RDAP) — done (see `lib/enrichment/`, `docs/enrichment-protocol.md`)
- Epic #24 — Network Path Visualization (traceroute + geoIP) — done (see `capture-agent/src/traceroute.rs`, `docs/geoip-protocol.md`)
- Epic #25 — TLS Visibility (JA3 fingerprinting + opt-in per-process decryption) — done. Landed as a narrower, lower-risk design than originally scoped: not a MITM proxy — no CA install, no traffic redirection, no certificate pinning broken. Decryption only happens for a process explicitly launched via `bin/osi-inspect.js`, which points `SSLKEYLOGFILE` at a fresh ephemeral file and registers that one PID as decrypt-eligible with the agent. See `docs/superpowers/specs/2026-08-29-tls-interception-design.md`.
- Issues #27, #28, #29 — done (fixed via PR #34): the packet-event stream is capped and `Lagged` no longer disconnects a slow client, `FlowTable` expires idle flows and emits `connection_closed`, and `headerBreakdown` reaches the wire.

Labels: `epic` (tracking issues), `rust`, `web`, `security`, `not-speced` (blocked on a design pass before it can be broken into real tasks — none of the current epics carry this label).

## Design process for new work

This project uses a spec-then-plan-then-implement workflow for anything nontrivial, rather than jumping straight to code:

1. **Design spec** (`docs/superpowers/specs/YYYY-MM-DD-<topic>-design.md`) — architecture, components, data flow, security model, explicitly out-of-scope items.
2. **Implementation plan** (`docs/superpowers/plans/YYYY-MM-DD-<topic>.md`) — task-by-task breakdown with concrete file paths, interfaces, and (for TDD-suited work) the actual test code, so each task is independently reviewable.
3. Implementation, with a review after each task and a final whole-branch review before merge.

You don't have to follow this exact process for a small fix, but for anything that changes the architecture (a new wire event type, a new privileged capability, a new external dependency touching security) — write the spec first. The existing specs under `docs/superpowers/specs/` show the expected depth: what problem is being solved, what alternatives were considered and why they were rejected, what the security model is, and what's explicitly deferred.

## Wire protocol changes

If you change anything in `capture-agent/src/wire.rs`, you must also update `lib/agent-mapping.ts` and `lib/types.ts` to match, field-for-field, in `camelCase`. There's no compiler check across this language boundary — see [docs/wire-protocol.md](docs/wire-protocol.md) for the full contract and the "adding a new field" checklist.

## Security-sensitive changes

Anything touching the capture agent's privilege model, the network binding of either process, authentication, or dependency additions in security-adjacent areas should be treated with extra scrutiny — see [docs/security.md](docs/security.md) for the current posture, including the residual risks called out for the mTLS/LAN-access design (epic #22) and the newer TLS-visibility and ownership-enrichment opt-in features. Do not casually expose either process beyond loopback.

For designs and PRs that parse untrusted bytes or handle key material (decoders, reassembly, decryption, authentication), review against [docs/security-plan-review-checklist.md](docs/security-plan-review-checklist.md): once on the plan before code, once on the diff.

### Repository security settings

These are repo settings, not files, so they're recorded here. James confirmed them under Settings → Advanced Security on 2026-10-04:

- **Enabled:** dependency graph and automatic dependency submission; Dependabot alerts, malware alerts and security updates. A Dependabot rule auto-dismisses low-impact alerts for development-scoped dependencies. Package malware alerts are not auto-dismissed.
- **CodeQL:** default setup. Its `Analyze (...)` jobs run on PRs that target `main` or another protected branch. GitHub doesn't schedule them for PRs from forks, so a fork PR without them is expected, not a misconfiguration. Code-scanning check runs fail on any security alert severity and any standard alert severity.
- **Disabled: AI scan for pull requests and Copilot Autofix (GitHub #67, JAM-187).** The `github-advanced-security` check failed on almost every PR before analysis started, with `CAPIError: 400 The requested model is not supported`. It couldn't be re-run from a PR, and a check that's always red teaches people to ignore real failures. This is an accepted coverage trade-off. AI Scan is meant to cover languages CodeQL doesn't analyse, including the repo's shell scripts (`coordination/scripts/`, `deploy/*.sh`, the agent hooks), so that coverage is lost. In practice the check never got as far as analysing anything, so turning it off removed no coverage the repo was actually getting. Review shell-script changes by hand with that in mind.
- **Enabled: secret protection and push protection (GitHub #118, JAM-188).** A push that contains a recognised secret pattern is blocked before it reaches GitHub. This is a backstop: key logs, mTLS material and `coordination/.env` must still never be committed.

If you change any of these, update this section in the same PR as the decision.

## Commit and PR conventions

- Commit messages: imperative mood, explain *why* not just *what* where the reasoning isn't obvious from the diff.
- If a change fixes a defect found during review (yours or someone else's), say so in the commit message — this repo's history deliberately preserves that trail rather than squashing it away, so future readers can see what was tried and why it changed.
- PRs should list what was verified (tests run, manual checks performed) — see recent PR descriptions in this repo for the expected format.

### PR checklist

`.github/pull_request_template.md` fills in automatically. Every PR states:

- **Tests:** which tests were added or updated, and the commands run with their results.
- **Docs:** user-facing and protocol docs updated, or why not needed.
- **Rollback:** how to undo the change.
- **Flag status:** new features are behind a flag, off by default, and listed in [`docs/feature-flags.md`](docs/feature-flags.md).
- **Agent instructions:** if the PR changes a rule, a file location or a required check, `CLAUDE.md` and `AGENTS.md` are updated in the same PR. Their Standing Rules blocks must stay identical; CI runs `node .github/scripts/check-agent-docs-sync.mjs`.
- **Protocol coverage:** a PR that ships or removes a decoder or description updates `docs/protocols/decoders.json` and the catalog's `status` in the same PR. CI runs `node scripts/protocols/check-catalog.mjs`, and `capture-agent/tests/catalog_decoders.rs` proves each declared entry against the real parser.
