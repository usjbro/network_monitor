#!/usr/bin/env bash
# KAN-447 stage 4: installs netmon-query for real on a Linux CI runner and
# proves the account boundary, then uninstalls and checks nothing is left.
#
#   boundary.sh install-and-probe     run as the runner user (uses sudo)
#   boundary.sh uninstall-and-check
#
# sudo is used only to install, uninstall, read root-owned state for checks,
# and START probes. Every probe process runs as the netmon-query account,
# inside the installed unit's own sandbox properties (systemd-run), or as an
# ordinary user; none runs as root. Each check prints PASS or FAIL; the
# script exits non-zero if any check failed.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# BOUNDARY_INSTALLER replaces the installer only to show the probes fail
# without an install (the plan's negative run); CI never sets it otherwise.
installer="${BOUNDARY_INSTALLER:-$here/../install.sh}"
crate="$(cd "$here/../../../.." && pwd)" # capture-agent/, the workspace with target/
root=/var/lib/network-monitor
unit=/etc/systemd/system/netmon-query.service
state="${RUNNER_TEMP:-/tmp}/netmon-boundary"
other=netmon-boundary-other
key_dir=/opt/netmon-boundary
control_token="$HOME/.network-monitor/agent-control-token"

failures=0
pass() { echo "PASS $1"; }
fail() {
  echo "FAIL $1: $2"
  failures=$((failures + 1))
}
finish() {
  if [[ "$failures" -gt 0 ]]; then
    echo "boundary: $failures check(s) failed"
    exit 1
  fi
  echo "boundary: ok"
}

# as_account ARGS...: runs `python3 - ARGS` as netmon-query with every
# [Service] sandbox property of the installed unit; probes.py comes on stdin.
as_account() {
  local props=() line
  while IFS= read -r line; do
    case "$line" in
      ExecStart=* | Type=* | Restart* | UMask=* | Environment=*) ;;
      *=*) props+=(-p "$line") ;;
    esac
  done < <(sed -n '/^\[Service\]/,/^\[/p' "$unit" | grep -v '^\[' | grep -v '^#' | grep -v '^$')
  sudo systemd-run --quiet --wait --pipe --collect "${props[@]}" -- python3 - "$@"
}

# The probes (shared with macOS), fed to `python3 -` on stdin.
probes="$here/../../tests/probes.py"

stop_agent() {
  if [[ -f "$state/agent.pid" ]]; then
    kill "$(cat "$state/agent.pid")" 2>/dev/null || true
    rm -f "$state/agent.pid"
  fi
}

install_and_probe() {
  mkdir -p "$state"
  trap stop_agent EXIT

  # Fixtures: a runner-owned 0600 key outside /tmp (PrivateTmp would hide
  # it) and a third user who may reach the socket file but isn't relayUid.
  sudo install -d -m 0755 "$key_dir"
  sudo install -m 0600 -o "$USER" -g "$(id -gn)" /dev/null "$key_dir/server.key"
  echo "fixture key material" >"$key_dir/server.key"
  getent passwd "$other" >/dev/null ||
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$other"

  local bin="$crate/target/release/netmon-query"
  sudo bash "$installer" --operator "$USER" --binary "$bin" || fail install "first install failed"
  # A compromised account swaps config.json for a symlink to a root-owned
  # file; the root re-install must replace the link, never write through it.
  sudo install -m 0644 /dev/null "$key_dir/victim"
  echo victim | sudo tee "$key_dir/victim" >/dev/null
  sudo -u netmon-query ln -sfn "$key_dir/victim" "$root/query/config.json"
  sudo bash "$installer" --operator "$USER" --binary "$bin" --tier office || fail install "second install failed"
  if [[ "$(cat "$key_dir/victim")" = victim ]] && sudo test -f "$root/query/config.json" && ! sudo test -L "$root/query/config.json"; then
    pass config-symlink-not-followed
  else
    fail config-symlink-not-followed "victim now: $(cat "$key_dir/victim")"
  fi
  sudo usermod -aG netmon-clients "$other"

  if [[ "$(systemctl show -p MemoryMax --value netmon-query)" = 536870912 ]] &&
    sudo grep -q '"tier":"office"' "$root/query/config.json"; then
    pass rerun-converges
  else
    fail rerun-converges "MemoryMax=$(systemctl show -p MemoryMax --value netmon-query), config=$(sudo cat "$root/query/config.json" 2>&1)"
  fi

  local layout ok=1 entry path want got
  layout="query netmon-query:netmon-query:700
run netmon-query:netmon-clients:2750
feed $USER:netmon-query:2750
inbox netmon-query:netmon-clients:1770"
  while read -r path want; do
    got="$(stat -c '%U:%G:%a' "$root/$path" 2>&1)"
    if [[ "$got" != "$want" ]]; then
      ok=0
      entry="$path is $got, want $want"
    fi
  done <<<"$layout"
  if [[ "$ok" -eq 1 ]]; then pass layout; else fail layout "$entry"; fi

  # The agent, as the operator, replaying one frame with the feed on.
  install -d -m 0700 "$HOME/.network-monitor"
  python3 - pcap "$state/one.pcap" <"$probes"
  AGENT_TOKEN_FILE="$control_token" AGENT_FEED_CREDENTIAL=1 \
    REPLAY_FILE="$state/one.pcap" REPLAY_SPEED=fast REPLAY_LOCAL_ADDRS=192.0.2.1 \
    "$crate/target/release/capture-agent" >"$state/agent.log" 2>&1 &
  echo $! >"$state/agent.pid"
  local i
  for i in $(seq 1 50); do
    [[ -e "$root/feed/agent-feed-token" ]] && [[ -e "$control_token" ]] && break
    sleep 0.2
  done
  [[ -e "$root/feed/agent-feed-token" ]] || fail agent-started "no feed token; agent log: $(cat "$state/agent.log")"

  # Denials. Each target is first shown to exist and be readable by its
  # owner, so a probe can't pass because the file simply isn't there.
  local name target
  for name in no-control-token no-home no-tls-key; do
    case "$name" in
      no-control-token) target=$control_token ;;
      no-home) target=$HOME ;;
      no-tls-key) target=$key_dir/server.key ;;
    esac
    if ! { [[ -e "$target" ]] && { [[ -d "$target" ]] && ls "$target" >/dev/null || head -c1 "$target" >/dev/null; }; }; then
      fail "$name" "$target isn't readable by its owner, so the probe proves nothing"
      continue
    fi
    if as_account read-denied "$target" <"$probes"; then pass "$name"; else fail "$name" "the account read $target in the sandbox"; fi
  done
  for target in "$control_token" "$key_dir/server.key"; do
    if (cd / && sudo -u netmon-query python3 - read-denied "$target" <"$probes") >/dev/null; then
      pass "no-read-by-permissions $target"
    else
      fail "no-read-by-permissions" "the account read $target without the sandbox"
    fi
  done
  if as_account capture-denied <"$probes"; then pass no-capture-device; else fail no-capture-device "the account opened AF_PACKET"; fi
  # KAN-327: the service can read, and delete, a file handed over in inbox/.
  if as_account inbox-rw "$root/inbox" <"$probes"; then pass inbox-usable; else fail inbox-usable "the account couldn't use $root/inbox in the sandbox"; fi
  # ...and reads and deletes a handover file as the relay leaves it: the
  # operator's, group netmon-clients, 0640.
  local handover="$root/inbox/boundary-handover-$$.pcapng"
  sudo install -m 0640 -o "$USER" -g netmon-clients /dev/null "$handover"
  if as_account read-delete "$handover" <"$probes"; then pass inbox-reads-handover; else fail inbox-reads-handover "the account couldn't read an operator-owned 0640 handover file"; fi
  sudo rm -f "$handover"

  # A control line on the feed closes it (service stopped: the feed slot is free).
  sudo systemctl stop netmon-query
  if as_account feed "$root/feed/agent-feed-token" control-line-closes <"$probes"; then
    pass feed-control-line-closes
  else
    fail feed-control-line-closes "see the probe output above"
  fi

  # The service takes the one feed slot.
  local since
  since="$(date +%s)"
  sudo systemctl start netmon-query
  local held=0
  for i in $(seq 1 15); do
    sleep 1
    if as_account feed "$root/feed/agent-feed-token" no-ack <"$probes" >/dev/null 2>&1; then
      held=1
      break
    fi
  done
  if [[ "$held" -eq 1 ]] && ! sudo journalctl -u netmon-query --since "@$since" --no-pager | grep -q "feed unavailable"; then
    pass service-holds-feed
  else
    fail service-holds-feed "journal: $(sudo journalctl -u netmon-query --since "@$since" --no-pager | tail -5)"
  fi

  # The socket: the relay's UID gets answers, another user doesn't.
  local status
  status="$(sudo -u "$USER" python3 - query "$root/run/query.sock" <"$probes" 2>&1)"
  case "$status" in
    complete | partial) pass relay-uid-answered ;;
    *) fail relay-uid-answered "got: $status" ;;
  esac
  status="$(cd / && sudo -u "$other" python3 - query "$root/run/query.sock" <"$probes" 2>&1)"
  if [[ "$status" = no-answer ]] &&
    sudo journalctl -u netmon-query --since "@$since" --no-pager | grep -q "refused a query socket peer that isn't relayUid"; then
    pass wrong-uid-refused
  else
    fail wrong-uid-refused "got: $status"
  fi

  stop_agent
  finish
}

uninstall_and_check() {
  mkdir -p "$HOME/.network-monitor"
  echo kept >"$HOME/.network-monitor/boundary-marker"
  sudo bash "$installer" --uninstall || fail uninstall "uninstaller failed"

  local left=""
  getent passwd netmon-query >/dev/null && left="$left user"
  getent group netmon-query >/dev/null && left="$left group:netmon-query"
  getent group netmon-clients >/dev/null && left="$left group:netmon-clients"
  [[ -e "$unit" ]] && left="$left unit"
  [[ -e /usr/local/lib/network-monitor/netmon-query ]] && left="$left binary"
  systemctl cat netmon-query >/dev/null 2>&1 && left="$left systemd-knows-unit"
  local sub
  for sub in query inbox run feed; do
    [[ -e "$root/$sub" ]] && left="$left $root/$sub"
  done
  if [[ -z "$left" ]]; then pass nothing-left; else fail nothing-left "still there:$left"; fi
  if [[ "$(cat "$HOME/.network-monitor/boundary-marker" 2>/dev/null)" = kept ]]; then
    pass operator-files-kept
  else
    fail operator-files-kept "~/.network-monitor/boundary-marker is gone"
  fi

  rm -f "$HOME/.network-monitor/boundary-marker"
  getent passwd "$other" >/dev/null && sudo userdel "$other"
  sudo rm -rf "$key_dir"
  finish
}

case "${1:-}" in
  install-and-probe) install_and_probe ;;
  uninstall-and-check) uninstall_and_check ;;
  *)
    echo "usage: boundary.sh install-and-probe | uninstall-and-check" >&2
    exit 2
    ;;
esac
