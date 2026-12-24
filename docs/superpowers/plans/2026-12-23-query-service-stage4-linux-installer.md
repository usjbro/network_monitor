# KAN-447 stage 4: the Linux installer and the account boundary — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An admin-run Linux installer puts `netmon-query` under its own account and a systemd sandbox, an uninstaller removes every trace, and CI proves the rejection cases against the real installed service.

**Architecture:** One bash script, `install.sh`, with four modes:
- install, run as root;
- `--uninstall`, run as root;
- `--print-unit`, which needs no root and prints the systemd unit it would install;
- `--dry-run`, which needs no root and prints every action it would take.

The two print modes let the unit, the paths, the owners and the modes be checked on any machine, macOS included, and a Rust test checks that the `config.json` the script writes is accepted by `netmon-query`. CI's Linux job then:
1. installs for real;
2. runs the agent on a replay;
3. starts probes under the account, inside the installed unit's own sandbox properties;
4. uninstalls and checks that nothing is left.

**Tech Stack:** bash (POSIX tools: `useradd`, `groupadd`, `install`, `systemctl`, `systemd-run`, `findmnt`, `lsblk`), systemd, Rust (`netmon-query` and its tests). CI probes use `python3` from the runner's standard library; this is test tooling only, not a product dependency.

**Spec:** `docs/superpowers/specs/2026-12-23-query-service-part1-design.md`, "Stage 4" (and the baseline `2026-12-14-analytics-architecture-baseline-design.md`, "Threat model for this boundary" and "Tests that must pass before Phase 2 starts").

## Global Constraints

- Installer: `capture-agent/query-service/packaging/linux/install.sh`, run with `sudo`, idempotent, with `--uninstall`.
- Account: system account `netmon-query`, no login shell, no home. Groups: `netmon-query` (the account) and `netmon-clients` (the operator, named with `--operator <user>`).
- `QUERY_ROOT` defaults to `/var/lib/network-monitor`. The agent and the relay already use this default. Paths under it:

  | Path | Owner and group | Mode | Note |
  |---|---|---|---|
  | `query/` | `netmon-query:netmon-query` | 0700 | spec |
  | `run/` | `netmon-query:netmon-clients` | **2750** | spec says 0750; decision 2 |
  | `feed/` | `<operator>:netmon-query` | **2750** | spec says 0750; decision 1 |
  | `inbox/` | `netmon-query:netmon-clients` | 1770 | sticky, group-writable |

- The unit has exactly:
  - `User=netmon-query`
  - `ProtectHome=yes`
  - `PrivateTmp=yes`
  - `NoNewPrivileges=yes`
  - `ProtectSystem=strict`
  - `ReadWritePaths=` `query/` and `run/` only
  - `RestrictAddressFamilies=AF_UNIX AF_INET`
  - `IPAddressAllow=127.0.0.1`
  - `IPAddressDeny=any`
  - `CapabilityBoundingSet=` (empty)
  - `MemoryMax=` 256M (home), 512M (office) or 1G (datacenter)
- `config.json` gets `relayUid` (the operator's UID). The installer warns, never fails, when LUKS isn't detected under `QUERY_ROOT`.
- `--uninstall` removes the unit, the account, the groups, `query/`, `inbox/`, `run/` and `feed/`. It never touches the operator's recordings or `~/.network-monitor/`.
- Standing Rule 3: nothing new listens on TCP. The only network access the unit gets is loopback IPv4 for the feed.
- No new dependencies: no package, no crate.
- Stage scope: Linux only. macOS is stage 5.

## Decisions for James (Claude's calls, listed for approval with this plan)

1. **`feed/` is 2750, not 0750.** Stage 1 as built refuses a `feed/` that isn't exactly 2750 (`docs/wire-protocol.md`, "Feed credential"). The setgid bit gives the token file the group `netmon-query`, which the operator isn't in and couldn't set.
2. **`run/` is 2750 with group `netmon-clients`.** The socket is created 0660 (`server.rs` `bind`). Setgid makes its group `netmon-clients`, so the relay can connect without the operator joining `netmon-query`. With plain 0750 the socket's group would be `netmon-query`, and the relay couldn't connect.
3. **How the probes run.** The baseline says "nothing in CI runs as root afterwards". Probes are *started* with `sudo systemd-run --uid=netmon-query` (or `sudo -u` for the third user), because no unprivileged user can start a process as another user. Every probe process itself runs as the account, inside the installed unit's own sandbox properties, or as the third user, and never as root.
4. **The installer owns `config.json`.** Every install run rewrites it from its flags: `--tier` (default `home`), `--cap-bytes` (optional) and the operator's UID. Hand edits are replaced, and the script says so in its output.
5. **`--operator` must be an existing non-root user.** The agent and the relay both run as that user. The relay's UID is the operator's UID, and `feed/` is owned by the operator.
6. **Paths:** the binary is installed at `/usr/local/lib/network-monitor/netmon-query` (root, 0755), and the unit at `/etc/systemd/system/netmon-query.service`. `--binary <path>` names the build to install, and `--root <dir>` overrides `QUERY_ROOT`. Both have defaults.
7. **CI placement:** new steps at the end of the existing Rust job, which already builds release binaries and owns port 9990. The agent replays a one-frame pcap written by `python3`, because the repo has no checked-in pcap and replay needs no capture privilege.

## Review Focus

1. **Re-running install, including with a different `--tier`:** this must converge. It updates the unit's `MemoryMax` and `config.json`, restarts the service, and never duplicates groups or fails on existing paths. Test: `boundary.sh` runs install twice, the second time with `--tier office`, and checks `MemoryMax` and the config.
2. **An unsafe `--root` (relative, `/`, or not ending in a dedicated directory):** install and uninstall must refuse it before any action, because uninstall removes directories under it. Test: `render.sh` checks that `--dry-run --root /` and `--root relative` exit non-zero and print no actions.
3. **Uninstall when the operator has files in `~/.network-monitor/`:** those files must survive. Test: `boundary.sh` creates a marker file there before uninstalling and checks it afterwards.
4. **The agent running before the installer created `feed/`:** the agent logs one line and runs without the feed. After the install, an agent restart publishes the token. Test: `boundary.sh` starts the agent only after the install, and `README.md` says to restart the agent after installing.
5. **The sandbox hiding a file instead of denying it:** a probe for "can't read X" would pass for the wrong reason if X simply doesn't exist inside the sandbox. Test: every denial probe in `boundary.sh` first shows the file exists and is readable by its owner, outside the sandbox.

---

### Task 1: Unit and config rendering, with a contract test

**Files:**
- Create: `capture-agent/query-service/packaging/linux/install.sh` (argument parsing, validation, `--print-unit`, `--print-config`)
- Create: `capture-agent/query-service/packaging/linux/tests/render.sh`
- Create: `capture-agent/query-service/tests/installer_config.rs`

**Interfaces:**
- Produces:
  - `install.sh [--operator USER] [--tier home|office|datacenter] [--cap-bytes N] [--root DIR] [--binary PATH] (--print-unit | --print-config --relay-uid N | --dry-run | --uninstall)`.
  - `--print-unit` writes the full unit to stdout.
  - `--print-config` writes one JSON line.
  - Exit codes: 0 on success, 2 on bad arguments, and 1 on any failed action.
  - Shell functions: `render_unit`, `render_config`, `validate_root`. Task 2 reuses them.

- [ ] **Step 1: Write `tests/render.sh`.** Plain bash with `set -euo pipefail`; it fails on the first mismatch, naming it. It asserts:
  - `install.sh --print-unit --tier home` contains, each as an exact line:
    - `User=netmon-query`
    - `ProtectHome=yes`
    - `PrivateTmp=yes`
    - `NoNewPrivileges=yes`
    - `ProtectSystem=strict`
    - `ReadWritePaths=/var/lib/network-monitor/query /var/lib/network-monitor/run`
    - `RestrictAddressFamilies=AF_UNIX AF_INET`
    - `IPAddressAllow=127.0.0.1`
    - `IPAddressDeny=any`
    - `CapabilityBoundingSet=`
    - `MemoryMax=256M`
    - `ExecStart=/usr/local/lib/network-monitor/netmon-query`
    - `UMask=0077`
  - `--tier office` gives `MemoryMax=512M`, and `--tier datacenter` gives `MemoryMax=1G`.
  - `--root /srv/nm` changes `ReadWritePaths` to `/srv/nm/query /srv/nm/run`, and adds `Environment=NETMON_QUERY_ROOT=/srv/nm`, which is absent with the default root.
  - These all exit 2 with no stdout: `--tier huge`, `--root relative`, `--root /`, `--root /srv/nm/`, and `--print-config` without `--relay-uid`.
  - `--print-config --relay-uid 1001` prints `{"tier":"home","relayUid":1001}`. With `--tier office --cap-bytes 4294967296` it prints `{"tier":"office","capBytes":4294967296,"relayUid":1001}`.
- [ ] **Step 2: Write `tests/installer_config.rs`.** `#[test] fn installer_config_is_accepted_by_netmon_query()`:
  - It runs `bash packaging/linux/install.sh --print-config ...` through `std::process::Command`, once for each tier, with and without `--cap-bytes`.
  - It writes the output to a temporary `config.json` and loads it with `netmon_query::config::Config::load(&path)`, the function `main.rs` uses.
  - It asserts the tier, `cap_bytes` (the default when absent) and `relay_uid == Some(1001)`.
- [ ] **Step 3: Run both tests and watch them fail.**
  - Run: `bash capture-agent/query-service/packaging/linux/tests/render.sh` and `cargo test --locked -p netmon-query --test installer_config`.
  - Expected: both fail because `install.sh` doesn't exist yet.
- [ ] **Step 4: Implement argument parsing, `validate_root`, `render_unit` and `render_config` in `install.sh`.**
  - `validate_root` accepts only an absolute path, other than `/`, with no trailing slash, no `..` and no whitespace.
  - The unit is a heredoc inside the script, so the installer is one file.
  - The `[Service]` section holds the Global Constraints list plus `Type=simple`, `Restart=on-failure`, `RestartSec=5` and `UMask=0077`.
  - `[Install]` has `WantedBy=multi-user.target`.
- [ ] **Step 5: Run both tests and watch them pass.** Expected: `render.sh` prints `render: ok`, and the Rust test passes.
- [ ] **Step 6: Commit:** `KAN-447: installer unit and config rendering, checked against netmon-query's config parser`.

### Task 2: Install, uninstall and dry run

**Files:**
- Modify: `capture-agent/query-service/packaging/linux/install.sh`
- Modify: `capture-agent/query-service/packaging/linux/tests/render.sh`

**Interfaces:**
- Consumes: Task 1's `render_unit`, `render_config` and `validate_root`.
- Produces: the install, `--uninstall` and `--dry-run` modes. Each action prints one line: `create group netmon-clients`, `dir /var/lib/network-monitor/feed alice:netmon-query 2750`, and so on. A dry run prints the same lines without acting, and needs no root. Task 3 relies on the real modes, and on the unit name `netmon-query.service`.

- [ ] **Step 1: Extend `render.sh` with dry-run assertions.** Run with `--operator "$(id -un)" --binary /bin/true`; `--dry-run` must not need root.
  - **A fresh install prints, in order:**
    - the account and group lines: `create user netmon-query (system, nologin, no home)`, `create group netmon-clients`, `add <op> to netmon-clients`;
    - the four `dir` lines, with exactly the owners and modes in the Global Constraints table;
    - `install binary /usr/local/lib/network-monitor/netmon-query 0755`;
    - `write unit /etc/systemd/system/netmon-query.service`;
    - `write config /var/lib/network-monitor/query/config.json netmon-query 0600`;
    - `enable and restart netmon-query.service`.
  - **`--uninstall --dry-run` prints:**
    - `stop and disable netmon-query.service`, `remove /etc/systemd/system/netmon-query.service`, `remove /usr/local/lib/network-monitor/netmon-query`;
    - `remove dir` for `query`, `inbox`, `run` and `feed` under the root;
    - `remove root dir if empty`, `delete user netmon-query`, `delete group netmon-query`, `delete group netmon-clients`;
    - and no line that mentions `.network-monitor`.
  - **Refusals:** `--operator root` exits 2 with no actions, and so does a user that doesn't exist.
- [ ] **Step 2: Run `render.sh` and watch it fail.** Expected: FAIL at the first dry-run assertion.
- [ ] **Step 3: Implement the modes.** One `act()` helper prints the line and, unless this is a dry run, runs the command. The install and uninstall modes require EUID 0 and exit 1 with `run with sudo` otherwise.
  - **Idempotency:** each step checks `getent`, the path or the unit first, and reports `ok` lines for things already in place.
  - **Account:** `useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin netmon-query`.
  - **Directories:** created with `install -d -o … -g … -m …`. On a re-run, `chown` and `chmod` restore the mode and ownership.
  - **Service:** `systemctl daemon-reload`, then `enable`, then `restart`.
  - **LUKS check:** the source is `findmnt -no SOURCE --target "$root"`, or the root's parent if the root doesn't exist yet. If `lsblk -s -no TYPE "$source"` contains no `crypt`, print `warning: <root> is not on an encrypted (LUKS) volume; stored history is readable by anyone with the disk` and carry on.
  - **Uninstall:**
    - it doesn't care whether things exist, and only reports what it removed;
    - `rm -rf` only on the four named directories;
    - `rmdir` on the root, which is skipped if it isn't empty.
- [ ] **Step 4: Run `render.sh` and watch it pass, then lint.**
  - Run: `bash -n install.sh`, then `render.sh`.
  - Also run `shellcheck install.sh tests/*.sh` if `shellcheck` is installed. If it isn't, record that it wasn't run.
  - Expected: `render: ok`.
- [ ] **Step 5: Commit:** `KAN-447: install, uninstall and dry run for the Linux query service`.

### Task 3: CI: install for real, run the rejection probes, uninstall

**Files:**
- Create: `capture-agent/query-service/packaging/linux/tests/boundary.sh`
- Modify: `.github/workflows/ci.yml` (new steps at the end of the `rust` job, before Clippy)

**Interfaces:**
- Consumes: Task 2's install and uninstall modes; `target/release/netmon-query` and `target/release/capture-agent`, from the job's Build step.
- Produces: `boundary.sh install-and-probe` and `boundary.sh uninstall-and-check`. Each prints `PASS <name>` or `FAIL <name>: <why>` for every check, and exits non-zero on any failure.

- [ ] **Step 1: Write `boundary.sh install-and-probe`.** Run as the runner user; it uses `sudo` only where noted. In order:
  1. **Fixtures.** Create the TLS fixture key `/opt/netmon-boundary/server.key`: runner-owned, 0600, in a 0755 directory, outside `/tmp` because `PrivateTmp` would hide it. Create the third user `netmon-boundary-other` and add it to `netmon-clients` after the install, so it reaches the socket file and only the peer check stops it.
  2. **Install, then install again.** `sudo install.sh --operator "$USER" --binary target/release/netmon-query`, then the same with `--tier office`. Checks:
     - `PASS rerun-converges`: `systemctl show -p MemoryMax netmon-query` gives `536870912`, and `config.json` has `"tier":"office"`, read through `sudo cat`, which is a check not a probe.
     - `PASS layout`: the four directories have exactly the table's owners and modes (`stat -c '%U:%G %a'`).
  3. **Start the agent as the runner.** Use `target/release/capture-agent` with `AGENT_FEED_CREDENTIAL=1` and `REPLAY_FILE=<one-frame pcap>`. The pcap is written by `python3`: the classic pcap header and one Ethernet/IPv4/UDP frame. Wait up to 10 s for `feed/agent-feed-token`.
  4. **The account helper.** `as_account` runs `sudo systemd-run --quiet --wait --pipe --collect -p` with every `[Service]` property of the installed unit except `ExecStart`, `Type`, `Restart*` and `UMask` (read from `/etc/systemd/system/netmon-query.service`), then `-- python3 -`, with the probe on stdin.
  5. **Denial probes.** Each first shows, outside the sandbox, that the target exists and that its owner can read it (Review Focus 5). Then it shows that the account can't read it:
     - `PASS no-control-token`: `~/.network-monitor/agent-control-token`;
     - `PASS no-home`: listing `$HOME`;
     - `PASS no-tls-key`: `/opt/netmon-boundary/server.key`;
     - `PASS no-capture-device`: `socket(AF_PACKET, SOCK_RAW)` raises.

     Each also runs once more with plain `sudo -u netmon-query`, outside the sandbox: the control token and the key must still be unreadable on file permissions alone.
  6. **Control line on the feed.** Stop the service, then run an `as_account` probe that reads `feed/agent-feed-token` and does the KAN-448 handshake. Labels and layout are in `docs/wire-protocol.md`, "Feed credential". The probe gets the feed acknowledgement, sends `{"type":"pause"}`, and must then see end of stream within 2 s (`PASS feed-control-line-closes`). Start the service again.
  7. **The service holds the feed.** Within 15 s, an `as_account` probe doing the same handshake gets end of stream with no acknowledgement. That's the one-feed limit, so the service is connected (`PASS service-holds-feed`). `journalctl -u netmon-query` must have no `feed unavailable` line.
  8. **Socket, right peer.** The runner, the relay's UID, sends a `coverage` request for the last 5 minutes to `run/query.sock`, using `sudo -u "$USER"` so the new group membership applies. The answer's `status` must be neither `unavailable` nor missing (`PASS relay-uid-answered`).
  9. **Socket, wrong peer.** `sudo -u netmon-boundary-other` sends the same request. It must see end of stream with no answer, and the journal must gain `refused a query socket peer that isn't relayUid` (`PASS wrong-uid-refused`).
  10. **Stop the agent.**
- [ ] **Step 2: Write `boundary.sh uninstall-and-check`.**
  - Before uninstalling, create `~/.network-monitor/boundary-marker`.
  - Run `sudo install.sh --uninstall --operator "$USER"`, then check:
    - `getent passwd netmon-query` is empty;
    - `getent group netmon-query` and `getent group netmon-clients` are empty;
    - the unit file and binary are gone, and `systemctl status netmon-query` reports not found;
    - the four directories are gone;
    - the marker survives (`PASS nothing-left`, `PASS operator-files-kept`).
  - Then delete `netmon-boundary-other` and `/opt/netmon-boundary`.
- [ ] **Step 3: Show the probes fail with no install.** Add the CI steps, run `boundary.sh install-and-probe` once with the install command replaced by `true`, and push.
  - Expected: CI shows FAIL lines for `layout`, `service-holds-feed` and `relay-uid-answered`.
  - Record the run's URL in the ledger, then restore the install command.
- [ ] **Step 4: Add the CI steps** after "Query tier targets":
  - `Query service boundary: install and probe (KAN-447 stage 4)` runs `query-service/packaging/linux/tests/boundary.sh install-and-probe`;
  - `Query service boundary: uninstall` runs `… uninstall-and-check` with `if: ${{ !cancelled() }}`, so a failed probe still uninstalls.
  - Add a comment saying sudo starts the probes, but the probes run as the account or as the third user.
  - Also run `render.sh` in the job, right after Build: it needs no root and catches unit drift early.
- [ ] **Step 5: Push and confirm CI passes.** Expected: every check above prints PASS, and the job is green.
- [ ] **Step 6: Commit:** `KAN-447: CI installs the query service and proves the account boundary`.

### Task 4: Operator docs, threat model, project map

**Files:**
- Create: `capture-agent/query-service/packaging/linux/README.md`
- Modify:
  - `docs/query-protocol.md` (link to the README)
  - `THREAT_MODEL.md` (the baseline's boundary table, as implemented)
  - `CLAUDE.md` and `AGENTS.md` (Project Map line)
  - `docs/superpowers/specs/2026-12-23-query-service-part1-design.md` (a "Stage 4 as built" line)
  - `.ai/TEST_STATUS.md`

- [ ] **Step 1: README.**
  - Install, upgrade and uninstall commands.
  - Run the agent and the relay as the operator.
  - Restart the agent after the first install, so it publishes the feed token.
  - Set `AGENT_FEED_CREDENTIAL=1` on the agent, and `RELAY_CALLER_AUTH=1` and `QUERY_SERVICE=1` on the relay.
  - The operator must log in again (or use `newgrp netmon-clients`) before the relay can reach the socket.
  - What the LUKS warning means.
  - Where the logs are: `journalctl -u netmon-query`.
  - What uninstall removes and keeps.
  - Decision 4: `config.json` is rewritten on every install.
- [ ] **Step 2: `THREAT_MODEL.md`.** Replace "(KAN-326, planned, not built yet)" with "Linux: built (KAN-447 stage 4); macOS: stage 5". Add the baseline's seven-row table, with a fourth column, "Status". That column names the stage 4 probe or the earlier test that covers each row, or "not yet" (packet rows: KAN-327).
- [ ] **Step 3: `CLAUDE.md` and `AGENTS.md`.** In the Project Map's query-service line, replace "No account or installer yet" with "Linux installer and systemd sandbox: `capture-agent/query-service/packaging/linux/` (stage 4); macOS not yet". Make the identical edit in both files, then run `node .github/scripts/check-agent-docs-sync.mjs`. Expected: pass.
- [ ] **Step 4: Spec "Stage 4 as built" line and `TEST_STATUS` entry.** Record the CI run's PASS lines, and note any check that wasn't run (for example, shellcheck).
- [ ] **Step 5: Full local checks.** Run:
  - `(cd capture-agent && cargo fmt --all --check && cargo test --locked --workspace && cargo clippy --workspace --all-targets --locked -- -D warnings)`
  - `bash capture-agent/query-service/packaging/linux/tests/render.sh`
  - the exposure grep from `CLAUDE.md` §4

  Expected: all pass, and the grep prints nothing.
- [ ] **Step 6: Commit:** `KAN-447: stage 4 docs, threat model and project map`.
