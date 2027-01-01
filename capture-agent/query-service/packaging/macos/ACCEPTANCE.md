# Stage 5 acceptance on James's Mac

The spec accepts stage 5 on James's own Mac. This is that checklist. Each step says what it changes and how to undo it. Run it from the PR's branch in a terminal, from the repository's `capture-agent/` folder. Paste every step's output back into the chat.

**Before you start:** stop the capture agent and the relay. Step 4 runs its own replay agent on `127.0.0.1:9990`, and it needs that port free.

## 1. Start clean: uninstall

```sh
sudo query-service/packaging/macos/install.sh --uninstall
```

This removes anything an earlier attempt left, and it's safe when nothing is installed. It never touches `~/.network-monitor/`.

## 2. Dry run

```sh
cargo build --release --locked -p capture-agent -p netmon-query
query-service/packaging/macos/install.sh --dry-run --operator "$USER"
```

This changes nothing; it prints every action the install would take. Expect a FileVault warning only if FileVault is off.

## 3. Install

```sh
sudo query-service/packaging/macos/install.sh --operator "$USER"
```

This creates:
- the hidden `_netmon-query` account and the `netmon-query` and `netmon-clients` groups (adding you to `netmon-clients`);
- `/Library/Application Support/NetworkMonitor/`;
- `/usr/local/lib/network-monitor/`;
- the daemon `/Library/LaunchDaemons/com.network-monitor.netmon-query.plist`;
- `/Library/Logs/NetworkMonitor/`.

It ends with `installed.` Undo it with step 6.

## 4. The boundary probes

```sh
bash query-service/packaging/macos/tests/boundary.sh install-and-probe
```

These are the same probes CI runs. The script re-runs the installer twice (once with `--tier office`, to check a re-run converges), so the service ends on the office tier. It creates three test fixtures, which step 6's checks remove:
- `/Users/Shared/netmon-boundary/`;
- the file `/Library/Application Support/netmon-boundary-outside`;
- a test user, `netmon-boundary-other`, with no login.

Expect `boundary: ok` at the end, after one `PASS` line per check. Any `FAIL` line, and the sandbox log the script prints after it, is what I need.

If any denial fails because the sandbox didn't enforce it, stage 5 stops here, as the spec requires. Run step 6 to remove everything.

## 5. Tier targets on this Mac

```sh
cargo test --release --locked -p netmon-query --test tier_targets -- --ignored --test-threads=1 --nocapture
```

This changes nothing outside a temporary folder. It takes a few minutes and prints each tier's query p95 and peak memory against its target. Stage 3 measured 108, 532 and 544 ms on an M3. I'll record these numbers in `.ai/TEST_STATUS.md`.

## 6. Uninstall, and check nothing is left

```sh
bash query-service/packaging/macos/tests/boundary.sh uninstall-and-check
```

This uninstalls and checks every created item is gone. It keeps your files and removes the test fixtures. Expect `PASS nothing-left`, `PASS operator-files-kept` and `boundary: ok`.

To keep the service instead, skip this step, then run step 3 again with your real `--tier`. You can uninstall any time with step 1. (In that case, remove the fixtures yourself: `sudo rm -rf /Users/Shared/netmon-boundary "/Library/Application Support/netmon-boundary-outside"` and `sudo dscl . -delete /Users/netmon-boundary-other`.)
