# netmon-query on Linux (KAN-447 stage 4)

`install.sh` runs the query service (`netmon-query`) under its own system account, `netmon-query`, inside a systemd sandbox. The service keeps 72 hours of per-minute summary history from the capture agent's read-only feed, and answers the relay's history queries (`docs/query-protocol.md`).

For macOS, see `../macos/README.md` (stage 5).

## Install

Build first, then run the installer as root and name the operator: the ordinary user the capture agent and the relay run as.

```sh
cd capture-agent && cargo build --release --locked -p netmon-query
sudo query-service/packaging/linux/install.sh --operator "$USER"
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--tier home\|office\|datacenter` | `home` | Sets the service's memory limit (256M, 512M or 1G) and `tier` in its config |
| `--cap-bytes N` | 2 GiB | Storage cap for the summary history; at least 16777216 (16 MiB) |
| `--binary PATH` | `capture-agent/target/release/netmon-query` | The build to install |
| `--root DIR` | `/var/lib/network-monitor` | Where the service keeps its data. Its last component must be `network-monitor` (for example `/srv/network-monitor`). The agent and the relay use the same default; with another root, set `NETMON_QUERY_ROOT` for them too |

Run `install.sh --dry-run --operator "$USER"` first to see every action without taking any, and `install.sh --print-unit` to see the systemd unit.

**Re-running** the installer is safe and is how you upgrade or change the tier. It rewrites `query/config.json` from its options each time, so hand edits there are replaced. A re-run keeps the installed root; to move it, uninstall first. The installer fails if the service doesn't stay up after the restart.

## After installing

1. **Log in again as the operator**, or run `newgrp netmon-clients`. The installer adds the operator to the `netmon-clients` group, which the relay needs to reach the service's socket.
2. **Restart the capture agent with `AGENT_FEED_CREDENTIAL=1`.** The agent publishes the feed token only into a `feed/` directory that already exists, so an agent started before the install has no feed.
3. **Start the relay with `RELAY_CALLER_AUTH=1` and `QUERY_SERVICE=1`** to serve `POST /api/query`.

Check the service with `systemctl status netmon-query` and `journalctl -u netmon-query`. A line like `feed unavailable: agent not reachable` means the agent isn't running. `agent did not prove the feed token` means something other than the agent holds port 9990.

## What it creates

| Path | Owner and group | Mode | What it is |
|---|---|---|---|
| `/var/lib/network-monitor/` | `root:root` | 0755 | The root |
| `query/` | `netmon-query:netmon-query` | 0700 | The summary database and `config.json` |
| `run/` | `netmon-query:netmon-clients` | 2750 | The query socket (`query.sock`, 0660) |
| `feed/` | operator:`netmon-query` | 2750 | The agent writes its feed token here |
| `inbox/` | `netmon-query:netmon-clients` | 1770 | Capture files handed over for indexing (KAN-327): the operator's, group `netmon-clients`, 0640. The service account is also in `netmon-clients` so it can read them (the group grants it nothing else); it deletes refused ones |

Plus the binary at `/usr/local/lib/network-monitor/netmon-query` and the unit at `/etc/systemd/system/netmon-query.service`.

The unit runs as `netmon-query` with no capabilities, no new privileges, a read-only system (`ProtectSystem=strict`), no access to home directories (`ProtectHome=yes`), a private `/tmp`, write access only to `query/`, `run/` and `inbox/`, and network access only to `127.0.0.1` (the agent's feed). The account can't read the operator's control token, home directory or TLS keys, and can't open a capture device. CI checks each of these on every PR.

**The installer warns, without failing, when the data isn't on an encrypted (LUKS) volume**: stored history is then readable by anyone who has the disk.

## Uninstall

```sh
sudo query-service/packaging/linux/install.sh --uninstall
```

Uninstall finds the root from the installed service, so `--root` isn't needed; if you pass one that differs, it refuses. It stops and removes the service, the unit, the binary, the `netmon-query` account and both groups, and the `query/`, `inbox/`, `run/` and `feed/` directories (with the stored history). It removes the root only if it is then empty. It never touches `~/.network-monitor/` or any recording you keep yourself.

## Safety checks

The installer refuses to run when:
- `--root` isn't named `network-monitor`, so it never removes directories under `/var`, `/usr/local` or `/home`;
- `--root` is itself a symlink, or any existing folder on its path isn't owned by root or is writable by group or others. A symlinked folder higher up, such as `/var` on macOS, is allowed only if root owns it; the path it leads to is checked the same way, and a symlink that leads nowhere is refused;
- one of its directories has been replaced by a symlink or a file;
- `--operator` is root or doesn't exist.

It then works on the path with every symlink resolved.

It writes `config.json` as the `netmon-query` account, so a compromised account can't redirect the root installer's write.
