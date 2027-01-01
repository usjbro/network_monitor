# netmon-query on macOS (KAN-447 stage 5)

`install.sh` runs the query service (`netmon-query`) under its own hidden account, `_netmon-query`, as a launchd daemon inside a `sandbox-exec` profile. The service keeps 72 hours of per-minute summary history from the capture agent's read-only feed, and answers the relay's history queries (`docs/query-protocol.md`). Linux: `../linux/README.md`.

## Install

Build first, then run the installer as root and name the operator: the ordinary user the capture agent and the relay run as.

```sh
cd capture-agent && cargo build --release --locked -p netmon-query
sudo query-service/packaging/macos/install.sh --operator "$USER"
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--tier home\|office\|datacenter` | `home` | Sets the service's memory budget (256 MiB, 512 MiB or 1 GiB) and `tier` in its config |
| `--cap-bytes N` | 2 GiB | Storage cap for the summary history; at least 16777216 (16 MiB) |
| `--binary PATH` | `capture-agent/target/release/netmon-query` | The build to install |
| `--root DIR` | `/Library/Application Support/NetworkMonitor` | Where the service keeps its data. Its last component must be `NetworkMonitor`. The agent and the relay use the same default; with another root, set `NETMON_QUERY_ROOT` for them too |

Run `install.sh --dry-run --operator "$USER"` first to see every action without taking any. `--print-plist` shows the launchd daemon and `--print-profile` the sandbox profile.

**Re-running** the installer is safe and is how you upgrade or change the tier. It rewrites `query/config.json` from its options each time, so hand edits there are replaced. A re-run keeps the installed root and the account's IDs; to move the root, uninstall first. The installer fails if the service isn't running two seconds after it starts.

## After installing

1. **Log out and in again as the operator.** The installer adds the operator to the `netmon-clients` group, which the relay needs to reach the service's socket.
2. **Restart the capture agent with `AGENT_FEED_CREDENTIAL=1`.** The agent publishes the feed token only into a `feed/` folder that already exists, so an agent started before the install has no feed.
3. **Start the relay with `RELAY_CALLER_AUTH=1` and `QUERY_SERVICE=1`** to serve `POST /api/query`.

Check the service with `sudo launchctl print system/com.network-monitor.netmon-query` and its log, `/Library/Logs/NetworkMonitor/netmon-query.log` (readable with `sudo`; it never holds tokens, query parameters or rows). `feed unavailable: agent not reachable` means the agent isn't running. `agent did not prove the feed token` means something other than the agent holds port 9990.

## What it creates

| Path | Owner and group | Mode | What it is |
|---|---|---|---|
| `/Library/Application Support/NetworkMonitor/` | `root:wheel` | 0755 | The root |
| `query/` | `_netmon-query:netmon-query` | 0700 | The summary database and `config.json` |
| `run/` | `_netmon-query:netmon-clients` | 2750 | The query socket (`query.sock`, 0660) |
| `feed/` | operator:`netmon-query` | 2750 | The agent writes its feed token here |
| `inbox/` | `_netmon-query:netmon-clients` | 1770 | Capture files handed over for indexing (KAN-327): the operator's, group `netmon-clients`, 0640. The service account is also in `netmon-clients` so it can read them (the group grants it nothing else); it deletes refused ones |

Also:
- the binary and the sandbox profile, `/usr/local/lib/network-monitor/netmon-query` and `netmon-query.sb`;
- the daemon, `/Library/LaunchDaemons/com.network-monitor.netmon-query.plist`;
- the log folder, `/Library/Logs/NetworkMonitor/` (root's; the log file is `root:netmon-query` 0660, because launchd opens it for reading and writing as the account);
- the account `_netmon-query` and the groups `netmon-query` and `netmon-clients`, with the lowest free IDs between 400 and 499.

## The sandbox

launchd starts the service through `sandbox-exec` with a profile that denies everything by default. On top of Apple's standard daemon base (`system.sb`, which allows the system libraries and frameworks any process needs, never user files), it allows only:
- reading the binary;
- reading and writing `query/`, `run/` and `inbox/` (capture files handed over, KAN-327);
- reading `feed/agent-feed-token`;
- the file metadata (owner, mode, type, never contents) of the root and its parent folders, which SQLite checks;
- serving `run/query.sock`;
- one outbound connection: the agent on `127.0.0.1:9990`.

The account can't read the operator's control token, home folder or TLS keys, can't connect anywhere else, and can't open a capture device. CI checks each of these on a macOS runner on every PR. Each denial must be the sandbox's own error ("Operation not permitted"), on a file the operator can read.

`sandbox-exec` is deprecated by Apple but still enforced; this was checked on macOS 26.6.2. If a future macOS stops enforcing it, CI's probes fail. There is no unsandboxed fallback.

## Memory

macOS no longer enforces launchd's memory limit. The daemon declares it (`ResidentSetSize`), and `netmon-query` enforces the same budget itself. Every 5 seconds it reads its own resident memory, and over the tier's budget it logs one line and exits with code 3. launchd restarts it after 5 seconds.

**The installer warns, without failing, when FileVault is off**: stored history is then readable by anyone who has the disk.

## Uninstall

```sh
sudo query-service/packaging/macos/install.sh --uninstall
```

Uninstall finds the root from the installed daemon, so `--root` isn't needed; if you pass one that differs, it refuses. It removes:
- the service and its daemon;
- the binary, the profile and the logs;
- the `_netmon-query` account and both groups;
- the `query/`, `inbox/`, `run/` and `feed/` folders, with the stored history.

It removes the root only if it is then empty. It never touches `~/.network-monitor/` or any recording you keep yourself.

## Safety checks

The installer refuses to run when:
- `--root` isn't named `NetworkMonitor`, or contains a tab, a newline or any of `< > & " ' \ |`;
- `--root` is itself a symlink, or any existing folder on its path isn't owned by root or is writable by group or others;
- the binary, log or LaunchDaemons folders, or any folder above them, aren't root's and closed to others (Homebrew owns `/usr/local` on some Intel Macs);
- one of its folders has been replaced by a symlink or a file;
- `--operator` is root or doesn't exist.

It writes `config.json` as root into a temporary file in the root-owned root folder, then renames it into `query/`. The rename replaces a symlink rather than following it, so a compromised account can't redirect the write.
