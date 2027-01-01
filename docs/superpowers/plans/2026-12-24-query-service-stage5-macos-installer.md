# KAN-447 stage 5: the macOS installer, launchd daemon and sandbox profile — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An admin-run macOS installer puts `netmon-query` under its own hidden account, a launchd daemon and a deny-by-default `sandbox-exec` profile. An uninstaller removes every trace. CI proves the rejection cases on a real macOS runner, and James accepts the install on his own Mac.

**Architecture:** `packaging/macos/install.sh` mirrors the Linux installer's modes and checks:
- install and `--uninstall`, both run as root;
- `--print-plist`, `--print-profile`, `--print-config` and `--dry-run`, which need no root.

Pure helpers both installers use move into `packaging/common.sh`: argument checks, config rendering, path safety and the dry-run printer. Linux CI re-proves the Linux installer after the move.

`netmon-query` gains memory self-accounting, because launchd can't enforce a memory cap on current macOS. A new `macos` CI job on `macos-latest`:
1. installs for real;
2. replays a pcap through the agent;
3. runs the rejection probes under the installed profile;
4. uninstalls and checks nothing is left.

**Tech Stack:** bash (bash 3.2 compatible), `dscl`, `launchctl`, `sandbox-exec`, `fdesetup`, Rust (`netmon-query`, `libc`, already a dependency). CI probes use the runner's `python3` standard library; this is test tooling only.

**Spec:** `docs/superpowers/specs/2026-12-23-query-service-part1-design.md`, "Stage 5: macOS" (and the Stage 4 section and as-built note, which this stage mirrors).

## Global Constraints

- Account `_netmon-query`: hidden, UID below 500, created with `dscl`, no login shell (`/usr/bin/false`), home `/var/empty`. Groups (the spec's "same groups"): `netmon-query` (the account's primary group) and `netmon-clients` (the operator). The agent finds `netmon-query` by name, so it needs no new setting.
- `QUERY_ROOT` defaults to `/Library/Application Support/NetworkMonitor`. The agent and `netmon-query` already use this default (`control_auth.rs`, `root.rs`). The layout matches Linux, with the modes stage 1 and stage 4 require:

  | Path | Owner and group | Mode |
  |---|---|---|
  | root | `root:wheel` | 0755 |
  | `query/` | `_netmon-query:netmon-query` | 0700 |
  | `run/` | `_netmon-query:netmon-clients` | 2750 |
  | `feed/` | `<operator>:netmon-query` | 2750 (the agent refuses anything else) |
  | `inbox/` | `_netmon-query:netmon-clients` | 1770 |

- Launchd daemon: `/Library/LaunchDaemons/com.network-monitor.netmon-query.plist`, root:wheel 0644, with:
  - `UserName` `_netmon-query` and `GroupName` `netmon-query`;
  - `Umask` 63 (0077);
  - `RunAtLoad` true, and `KeepAlive` with `SuccessfulExit` false;
  - `ThrottleInterval` 5;
  - `ProgramArguments`: `/usr/bin/sandbox-exec -f <profile> -D ROOT=<root> -D BINARY=<binary> <binary>`;
  - `EnvironmentVariables` `NETMON_QUERY_ROOT` only when the root isn't the default;
  - `HardResourceLimits` `ResidentSetSize` set to the tier budget (see decision 3).
- Binary at `/usr/local/lib/network-monitor/netmon-query`, and profile at `/usr/local/lib/network-monitor/netmon-query.sb`. Both root:wheel; the binary 0755, the profile 0644.
- Sandbox (spec): deny by default. Allow only:
  - reads of the binary;
  - read/write of `query/` and `run/`;
  - read of `feed/agent-feed-token`;
  - an outbound connection to `127.0.0.1:9990`;
  - binding and accepting on `run/query.sock`;
  - the system reads that any process needs to start (dyld, `/usr/lib`, `/System`). These are never user files, `/Users`, `/Library/Application Support` outside `ROOT`, or `/private/etc/ssl`.
- If `sandbox-exec` can't enforce these denials, stage 5 stops and comes back to James. There is no unsandboxed fallback.
- Memory budgets by tier: 256 MiB (home), 512 MiB (office), 1 GiB (datacenter), as on Linux.
- FileVault: warn when `fdesetup status` doesn't say "FileVault is On.", never fail.
- `--uninstall` removes the daemon, the binary, the profile, the account, both groups, `query/`, `inbox/`, `run/` and `feed/`, and the root if it's empty. It never touches the operator's recordings or `~/.network-monitor/`.
- `--root` must end in `NetworkMonitor` (decision 2). Its whitespace rule allows the space in "Application Support".
- Standing Rule 3: nothing new listens on TCP.
- No new dependencies: no package, no crate.
- Linux behaviour must not change. Linux CI's 15 probes must still pass after the `common.sh` move.

## Decisions for James (Claude's calls, listed for approval with this plan)

1. **CI proves macOS too, before your Mac.** A new `macos` job on GitHub's `macos-latest` runner (free: the repo is public) does the real install and runs the probes on every PR. Your acceptance run stays the final gate, as the spec says. If the runner can't run `sandbox-exec`, the job is dropped, I report that, and your Mac becomes the only proof.
2. **The macOS root must be named `NetworkMonitor`.** This matches the spec's default. Linux requires `network-monitor`. Each rule exists so that uninstall only ever deletes folders made for this app.
3. **Memory: self-accounting enforces the cap; launchd's is declared but unenforced.** launchd's `ResidentSetSize` limit hasn't been enforced by the kernel for years. Every 5 s, `netmon-query` reads its own resident memory:
   - macOS: `proc_pidinfo` with `PROC_PIDTASKINFO`;
   - Linux: `/proc/self/statm`.

   Over the tier budget, it logs one line and exits with code 3, and launchd restarts it after `ThrottleInterval`. This mirrors `MemoryMax` on Linux, where it also runs as a second guard. The plist still carries `ResidentSetSize`, and the README says the kernel doesn't enforce it.
4. **A test-only budget override.** `NETMON_QUERY_MEMORY_BUDGET_BYTES` lets an integration test prove the exit with a tiny budget. It follows the pattern of `NETMON_QUERY_ROOT`, and neither installer ever sets it.
5. **Shared helpers move into `packaging/common.sh`,** sourced by both installers: `is_decimal`, `valid_cap`, `render_config`, `act`, `owner_and_mode`, `check_path` and `ensure_dir`. This avoids duplicated security-critical code (and SonarCloud's duplication gate). The Linux installer changes only by sourcing the file, and Linux CI re-proves it. The shared Python probes move into `packaging/tests/probes.py`, used by both `boundary.sh` scripts.
6. **Logs:** `/Library/Logs/NetworkMonitor/netmon-query.log`. The folder is root:wheel 0755. The installer pre-creates the file as root:netmon-query 0620, so the account can't swap it for a link. The log never holds tokens, parameters or rows (stage 2's rule).
7. **IDs:** the installer picks the lowest UID and GID free in 400–499 (checked with `dscl . -list`), and reuses existing IDs on a re-run.

## Review Focus

1. **The sandbox hiding a file instead of denying it:** a "can't read X" probe would pass for the wrong reason if X didn't exist. Test: each denial probe first shows X exists and its owner can read it, then requires the sandboxed attempt to fail with "Operation not permitted" (EPERM, the sandbox's error), not "No such file".
2. **The service running unsandboxed** (for example, a plist that runs the binary directly): every file probe would still pass on permissions alone. Test: the probe `service-is-sandboxed` calls `sandbox_check(pid, NULL, 0)` through `ctypes` on the running `netmon-query` and requires 1. It also checks `ps -o user=` is `_netmon-query`.
3. **Re-running install with a different `--tier`:** this must converge, and must not create a second account or new IDs. Test: `boundary.sh` installs twice, the second time with `--tier office`, then checks one `_netmon-query` record, an unchanged UID, the plist's `ResidentSetSize` (536870912) and the config.
4. **The space in the default root** reaching the plist, the profile's `-D ROOT=` and `dscl`/`chown` arguments: a split path would sandbox the wrong folder. Test: `render.sh` checks the plist's `ProgramArguments` array holds `ROOT=/Library/Application Support/NetworkMonitor` as one string, and CI installs at the default root.
5. **Memory growth while idle with a big database:** the self-accounting must not fire at normal load. Test: the stage 3 tier-target run on James's Mac records peak RSS (23–26 MiB in stage 3) against each budget, and the macOS CI service survives the whole probe run, checked by its PID being unchanged at the end.

---

### Task 1: Memory self-accounting in `netmon-query`

**Files:**
- Create: `capture-agent/query-service/src/memory.rs`
- Modify: `capture-agent/query-service/src/lib.rs`, `capture-agent/query-service/src/main.rs`, `capture-agent/query-service/src/config.rs` (only if `Tier` lacks a budget accessor)
- Test: `capture-agent/query-service/src/memory.rs` (unit tests), `capture-agent/query-service/tests/memory_budget.rs`

**Interfaces:**
- Produces:
  - `pub fn budget_bytes(tier: Tier) -> u64`: 268435456, 536870912 or 1073741824.
  - `pub fn resident_bytes() -> Option<u64>`: macOS `proc_pidinfo(getpid(), PROC_PIDTASKINFO, …)`, `pti_resident_size`; Linux `/proc/self/statm` field 2 × page size; `None` elsewhere or on error.
  - `pub fn over_budget(resident: u64, budget: u64) -> bool`: strictly greater.
  - `pub const EXIT_OVER_BUDGET: u8 = 3`.
- `main.rs` spawns a task that checks every 5 s. The budget is `NETMON_QUERY_MEMORY_BUDGET_BYTES` if set and decimal, else `budget_bytes(config.tier)`. When over budget it prints `netmon-query: resident memory <N> MiB is over the <tier> budget of <M> MiB; exiting` and exits 3. When `resident_bytes()` is `None` it prints one line and stops checking.

- [ ] **Step 1: Write the failing unit tests:** `budget_bytes` for all three tiers with the exact values above; `over_budget(10, 10) == false` and `over_budget(11, 10) == true`; `resident_bytes()` is `Some(n)` with `n > 1_000_000` on macOS and Linux.
- [ ] **Step 2: Run them.** `cargo test -p netmon-query memory` → FAIL (module missing).
- [ ] **Step 3: Implement `memory.rs`** with the signatures above. The `unsafe` call has a `// SAFETY:` comment, like `control_auth.rs`.
- [ ] **Step 4: Run them.** Same command → PASS.
- [ ] **Step 5: Write the failing integration test `over_budget_exits_with_code_3`** in `tests/memory_budget.rs`. It starts the `netmon-query` binary with a temp `NETMON_QUERY_ROOT` (layout as in `binary_query.rs`) and `NETMON_QUERY_MEMORY_BUDGET_BYTES=1048576`, then asserts it exits within 15 s with code 3 and stderr containing `is over the` and `budget`. A second test, `normal_budget_keeps_running`, asserts the binary is still running after 7 s without the override.
- [ ] **Step 6: Run it.** `cargo test -p netmon-query --test memory_budget` → FAIL (still running; no exit).
- [ ] **Step 7: Wire the task into `main.rs`.**
- [ ] **Step 8: Run it, then the whole workspace check from CLAUDE.md §4 (Rust).** → PASS, clippy clean.
- [ ] **Step 9: Commit:** `KAN-447: netmon-query enforces its tier memory budget itself (launchd can't)`.

### Task 2: `common.sh`, and the macOS plist, profile and config rendering

**Files:**
- Create: `capture-agent/query-service/packaging/common.sh`, `capture-agent/query-service/packaging/macos/install.sh` (100755), `capture-agent/query-service/packaging/macos/netmon-query.sb.in`, `capture-agent/query-service/packaging/macos/tests/render.sh` (100755)
- Modify: `capture-agent/query-service/packaging/linux/install.sh` (source `../common.sh`, delete the moved functions), `.github/workflows/ci.yml` (run `macos/tests/render.sh` in the Rust job after Linux's `render.sh`)
- Test: `packaging/macos/tests/render.sh`, `packaging/linux/tests/render.sh` (unchanged, must still pass), `capture-agent/query-service/tests/installer_config.rs` (extend to the macOS script)

**Interfaces:**
- `common.sh` holds the decision 5 functions, with the same names and behaviour they have in `linux/install.sh` today. Each installer finds it with `"$(cd "$(dirname "$0")/.." && pwd -P)/common.sh"` and refuses to run if the file is missing or isn't root-owned when run as root.
- `macos/install.sh` modes are `--print-plist`, `--print-profile`, `--print-config --relay-uid N`, `--dry-run` and `--uninstall`. Its options are `--operator`, `--tier`, `--cap-bytes`, `--root` and `--binary`, with Linux's meanings and exit 2 for bad arguments.
- `validate_root_macos`: absolute; basename `NetworkMonitor`; refuses `/`, a trailing slash, `//`, `..`, tabs and newlines. Spaces are allowed.
- The profile is rendered from `netmon-query.sb.in`. `ROOT` and `BINARY` stay `(param "ROOT")` and `(param "BINARY")`, passed by `-D`, so the profile file itself doesn't change with the root.

- [ ] **Step 1: Write the failing `macos/tests/render.sh`.** It checks:
  - the script is executable;
  - `--print-plist` passes `plutil -lint -`, and `plutil -extract` returns `UserName` `_netmon-query`, `GroupName` `netmon-query`, `Umask` 63, `ThrottleInterval` 5, `ProgramArguments.0` `/usr/bin/sandbox-exec`, an argument exactly `ROOT=/Library/Application Support/NetworkMonitor`, and `HardResourceLimits.ResidentSetSize` 268435456, 536870912 or 1073741824 per tier;
  - no `EnvironmentVariables` at the default root, and `NETMON_QUERY_ROOT` with `--root /srv/NetworkMonitor`;
  - `--print-profile` contains `(deny default)` and never `(allow default)`, `(subpath "/Users")` or `(subpath "/")`;
  - refusals that exit 2 with no stdout: a bad tier, a relative root, `/`, a trailing slash, `..`, `/srv/nm`, and `--uninstall --root /Library`;
  - `--print-config` output is byte-identical to the Linux script's for the same flags.

  Use `plutil` when present, and skip those checks with a printed `SKIP` line when it isn't (Linux CI).
- [ ] **Step 2: Run it.** `bash capture-agent/query-service/packaging/macos/tests/render.sh` → FAIL (no script).
- [ ] **Step 3: Move the helpers into `common.sh`;** `linux/install.sh` sources it.
- [ ] **Step 4: Run Linux `render.sh`.** → `render: ok` (unchanged).
- [ ] **Step 5: Implement the macOS print modes, `validate_root_macos` and the profile template.** Draft the profile from the Global Constraints. The exact rules are finished in Task 4 against real denials.
- [ ] **Step 6: Run both `render.sh` scripts and `cargo test -p netmon-query --test installer_config`,** extended to run the macOS script's `--print-config` for every tier through `Config::load`. → PASS.
- [ ] **Step 7: Commit:** `KAN-447: shared installer helpers; macOS plist, profile and config rendering`.

### Task 3: macOS install, uninstall and dry run

**Files:**
- Modify: `capture-agent/query-service/packaging/macos/install.sh`, `packaging/macos/tests/render.sh`

**Interfaces:**
- Consumes: Task 2's functions and print modes.
- Install order:
  1. `safe_root` (Linux's ancestor walk, from `common.sh`);
  2. `require_root`;
  3. groups and account with `dscl . -create`: `RealName`, `UniqueID`, `PrimaryGroupID`, `UserShell /usr/bin/false`, `NFSHomeDirectory /var/empty`, `IsHidden 1`, and `dscl . -append /Groups/netmon-clients GroupMembership <operator>`, each with an "ok" line when it already exists;
  4. the folders from the Global Constraints table;
  5. the binary and the profile (`install -m`);
  6. the log file (decision 6);
  7. `config.json`, written as the account through a temp file and a rename, never following a link the account controls, and never giving an account process root's terminal (Linux's `setsid` rule; use `sudo -u _netmon-query` with stdin from the pipe and stdout/stderr to `/dev/null`, and no tty);
  8. the plist;
  9. `launchctl bootout system/com.network-monitor.netmon-query` (ignore "not loaded"), then `launchctl bootstrap system <plist>`;
  10. after 2 s, `launchctl print system/com.network-monitor.netmon-query` must show `state = running`, or the install fails;
  11. the FileVault check.
- Uninstall order: `safe_root`, `require_root`, `bootout`, remove the folders, the root if empty, the plist, the binary, the profile and `/Library/Logs/NetworkMonitor`, then delete the account and both groups. The root comes from the installed plist's `-D ROOT=` when `--root` isn't given, and a different `--root` is refused, as on Linux.

- [ ] **Step 1: Extend `macos/tests/render.sh` with dry-run checks** (failing). Check that the actions print in the order above for install and uninstall, then the refusals: root as operator, a missing operator, a missing binary, an unsafe user-owned root, a missing ancestor, and a fake plist (through `NETMON_QUERY_PLIST_PATH`, test-only like Linux's `NETMON_QUERY_UNIT_PATH`) whose root is reused and whose different `--root` is refused.
- [ ] **Step 2: Run it.** → FAIL at the first dry-run check.
- [ ] **Step 3: Implement install and uninstall.**
- [ ] **Step 4: Run both `render.sh` scripts.** → `render: ok`.
- [ ] **Step 5: Commit:** `KAN-447: macOS install, uninstall and dry run`.

### Task 4: CI on `macos-latest`: install for real, probe, uninstall

**Files:**
- Create: `capture-agent/query-service/packaging/tests/probes.py`, `capture-agent/query-service/packaging/macos/tests/boundary.sh` (100755)
- Modify: `capture-agent/query-service/packaging/linux/tests/boundary.sh` (use `probes.py`), `capture-agent/query-service/packaging/macos/netmon-query.sb.in`, `.github/workflows/ci.yml` (new `macos` job, `timeout-minutes: 30`)

**Interfaces:**
- `probes.py <probe> [args]`, with probes `feed` (the real HMAC handshake), `query <socket>` (returns `answered`, `refused` or `no-answer`) and `sandboxed <pid>` (`sandbox_check` through `ctypes`). Exit 0 means the expected result; the result is printed on one line.
- `boundary.sh` modes are `install-and-probe` and `uninstall-and-check`, as on Linux. Denial probes run `sudo -u _netmon-query /usr/bin/sandbox-exec -f /usr/local/lib/network-monitor/netmon-query.sb -D ROOT=… -D BINARY=/bin/cat /bin/cat <file>`: the installed profile, with only `BINARY` changed. Each must fail with "Operation not permitted".
- The `macos` job: checkout, the Rust toolchain, `cargo build --release --locked -p capture-agent -p netmon-query`, then `macos/tests/render.sh`, the boundary install-and-probe, and uninstall (`if: ${{ !cancelled() }}`).

- [ ] **Step 1: Move the Python probes into `probes.py`,** and point Linux `boundary.sh` at it. Push. → Linux CI's 15 probes pass unchanged.
- [ ] **Step 2: Write `macos/tests/boundary.sh` and the job.** Probes:
  - `config-symlink-not-followed`;
  - `rerun-converges` (Review Focus 3);
  - `layout` (every row of the table);
  - `service-is-sandboxed` (Review Focus 2);
  - denials with an existence check first (Review Focus 1): `no-control-token`, `no-home` (`~/.network-monitor/boundary-marker`), `no-tls-key` (a 0600 fixture key), `no-outside-root` (a file in `/Library/Application Support` outside `ROOT`), `no-network` (`/usr/bin/nc -z 1.1.1.1 443` under the profile, which must fail) and `no-capture-device` (`/dev/bpf0`);
  - `feed-control-line-closes`, `service-holds-feed`, `relay-uid-answered` and `wrong-uid-refused` (a third user, `netmon-boundary-other`, made with `dscl`);
  - `service-survived` (Review Focus 5).

  Uninstall checks `nothing-left` (the account, both groups, the plist, the binary, the profile, the logs and the folders) and `operator-files-kept`.
- [ ] **Step 3: Prove the probes can fail.** Run the job once with `BOUNDARY_INSTALLER=/usr/bin/true`. → every probe FAILS. Then remove the knob from the workflow.
- [ ] **Step 4: Run the real job.** Fix the profile only by adding rules the sandbox denial log shows the service needs (`log show --last 5m --predicate 'sender == "Sandbox"'`, printed by `boundary.sh` on failure). Never add a rule that grants a forbidden path. → every probe passes.
- [ ] **Step 5: Commit** each change, push, and record the passing run's ID.

### Task 5: The acceptance checklist and docs

**Files:**
- Create: `capture-agent/query-service/packaging/macos/README.md`, `capture-agent/query-service/packaging/macos/ACCEPTANCE.md`
- Modify: `THREAT_MODEL.md` (macOS status), `docs/query-protocol.md` (macOS paths), the spec (a "Stage 5 as built" paragraph), `CLAUDE.md` and `AGENTS.md` (Project Map: "macOS not yet" becomes the macOS path), `.ai/TEST_STATUS.md`

- [ ] **Step 1: Write the README,** like Linux's: install, options, re-run, after install (restart the agent; `QUERY_SERVICE=1`), layout, sandbox (and that `sandbox-exec` is deprecated but enforced), memory (decision 3), FileVault, logs, and uninstall.
- [ ] **Step 2: Write `ACCEPTANCE.md`:** James's checklist, starting with the uninstall command, as the spec says. Then:
  1. `--dry-run`;
  2. build, then install with his `--operator`;
  3. `macos/tests/boundary.sh install-and-probe` (the same probes);
  4. the tier-target command from `tier_targets.rs`;
  5. paste the outputs back;
  6. uninstall, or keep it installed, his choice.

  Each step says what it changes and how to undo it.
- [ ] **Step 3: Docs and project map.** Run `node .github/scripts/check-agent-docs-sync.mjs` → OK.
- [ ] **Step 4: Run the full checks** from CLAUDE.md §4 (Rust, agent docs sync, exposure grep). Then commit: `KAN-447 stage 5: macOS operator guide, acceptance checklist and records`.
- [ ] **Step 5: Hand the checklist to James.** The PR stays open until his results are in `.ai/TEST_STATUS.md` and the spec's as-built paragraph. If `sandbox-exec` fails to enforce on his macOS version (26.6.2 today), stop and report, as the spec requires.
