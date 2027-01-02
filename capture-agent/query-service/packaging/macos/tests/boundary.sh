#!/usr/bin/env bash
# KAN-447 stage 5: installs netmon-query for real on a macOS CI runner (or
# James's Mac, ACCEPTANCE.md) and proves the account and sandbox boundary,
# then uninstalls and checks nothing is left.
#
#   boundary.sh install-and-probe     run as the operator (uses sudo)
#   boundary.sh uninstall-and-check
#
# sudo is used only to install, uninstall, make fixtures, read root-owned
# state and START probes as another user; no probe runs as root. The
# sandbox probes run the installed profile with only BINARY changed (to
# /bin/cat, /bin/ls or /usr/bin/nc), as the operator, who CAN read every
# target by permissions: so each denial is the sandbox's, shown by its
# error, "Operation not permitted". The permission probes run as the
# account without the sandbox. Each check prints PASS or FAIL.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# BOUNDARY_INSTALLER replaces the installer only to show the probes fail
# without an install (the plan's negative run).
installer="${BOUNDARY_INSTALLER:-$here/../install.sh}"
probes="$here/../../tests/probes.py"
crate="$(cd "$here/../../../.." && pwd)" # capture-agent/, with target/
root="/Library/Application Support/NetworkMonitor"
label=com.network-monitor.netmon-query
plist=/Library/LaunchDaemons/$label.plist
profile=/usr/local/lib/network-monitor/netmon-query.sb
log=/Library/Logs/NetworkMonitor/netmon-query.log
state="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/netmon-boundary"
other=netmon-boundary-other
fixtures=/Users/Shared/netmon-boundary
outside="/Library/Application Support/netmon-boundary-outside"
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
    echo "--- sandbox denials (last 10 min) ---"
    log show --last 10m --style compact --predicate 'sender == "Sandbox"' 2>/dev/null | grep -E "netmon-query|cat\(|ls\(|nc\(" | tail -40
    echo "--- $log ---"
    sudo tail -20 "$log" 2>/dev/null
    echo "--- launchctl print system/$label ---"
    sudo launchctl print "system/$label" 2>&1 | grep -E "state|pid|last exit|spawn|program|arguments|path|reason" | head -20
    echo "--- the daemon's command, run by hand as the account for 5 s ---"
    (cd / && sudo -u _netmon-query /usr/bin/sandbox-exec -f "$profile" -D ROOT="$root" \
      -D BINARY=/usr/local/lib/network-monitor/netmon-query /usr/local/lib/network-monitor/netmon-query 2>&1 &
      sleep 5; sudo pkill -u _netmon-query netmon-query) | head -20
    exit 1
  fi
  echo "boundary: ok"
}

# sandboxed TOOL ARGS...: TOOL under the installed profile, as the operator.
sandboxed() {
  /usr/bin/sandbox-exec -f "$profile" -D ROOT="$root" -D BINARY="$1" "$@"
}
# account_sandboxed TOOL ARGS...: TOOL under the installed profile, as the
# service account (so both the profile and the account's permissions apply).
account_sandboxed() {
  (cd / && sudo -u _netmon-query /usr/bin/sandbox-exec -f "$profile" -D ROOT="$root" -D BINARY="$1" "$@")
}
# sandbox_denies NAME TOOL ARGS...: TOOL fails, with the sandbox's error.
sandbox_denies() {
  local name=$1 out
  shift
  if out="$(sandboxed "$@" 2>&1 >/dev/null)"; then
    fail "$name" "$* succeeded under the profile"
  elif grep -q "Operation not permitted" <<<"$out"; then
    pass "$name"
  else
    fail "$name" "failed, but not by the sandbox: $out"
  fi
}
# owner_reads TARGET: the operator can read it outside the sandbox, so a
# denial can't come from the file simply not being there.
owner_reads() {
  if [[ -d "$1" ]]; then ls "$1" >/dev/null 2>&1; else head -c1 "$1" >/dev/null 2>&1; fi
}

service_pid() { sudo launchctl print "system/$label" 2>/dev/null | awk '$1 == "pid" {print $3; exit}'; }
octal_mode() { printf '%o' "$((0$(stat -f %p "$1") & 07777))"; }
next_free_id() {
  { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{print $NF}' |
    sort -n | awk '$1 >= 600 && $1 < 700 {used[$1] = 1} END {for (i = 600; i < 700; i++) if (!(i in used)) {print i; exit}}'
}

stop_agent() {
  if [[ -f "$state/agent.pid" ]]; then
    kill "$(cat "$state/agent.pid")" 2>/dev/null || true
    rm -f "$state/agent.pid"
  fi
}

install_and_probe() {
  mkdir -p "$state"
  trap stop_agent EXIT

  # Fixtures: an operator-owned 0600 key, an operator-owned file in
  # /Library/Application Support outside the root, and a third user who may
  # reach the socket file but isn't relayUid.
  sudo install -d -m 0755 -o "$USER" "$fixtures"
  install -m 0600 /dev/null "$fixtures/server.key"
  echo "fixture key material" >"$fixtures/server.key"
  sudo install -m 0600 -o "$USER" /dev/null "$outside"
  echo "outside the root" >"$outside"
  if ! dscl . -read "/Users/$other" >/dev/null 2>&1; then
    local id
    id="$(next_free_id)"
    sudo dscl . -create "/Users/$other"
    sudo dscl . -create "/Users/$other" UniqueID "$id"
    sudo dscl . -create "/Users/$other" PrimaryGroupID 20
    sudo dscl . -create "/Users/$other" UserShell /usr/bin/false
    sudo dscl . -create "/Users/$other" NFSHomeDirectory /var/empty
  fi

  local bin="$crate/target/release/netmon-query"
  sudo bash "$installer" --operator "$USER" --binary "$bin" || fail install "first install failed"
  local uid_before
  uid_before="$(dscl . -read /Users/_netmon-query UniqueID 2>/dev/null | awk '{print $2}')"
  # A compromised account swaps config.json for a symlink to a root-owned
  # file; the root re-install must replace the link, never write through it.
  sudo install -m 0644 /dev/null "$fixtures/victim"
  echo victim | sudo tee "$fixtures/victim" >/dev/null
  sudo -u _netmon-query ln -sfn "$fixtures/victim" "$root/query/config.json"
  sudo bash "$installer" --operator "$USER" --binary "$bin" --tier office || fail install "second install failed"
  if [[ "$(cat "$fixtures/victim")" = victim ]] && sudo test -f "$root/query/config.json" && ! sudo test -L "$root/query/config.json"; then
    pass config-symlink-not-followed
  else
    fail config-symlink-not-followed "victim now: $(cat "$fixtures/victim")"
  fi
  sudo dseditgroup -o edit -a "$other" -t user netmon-clients

  local records uid_after rss
  records="$(dscl . -list /Users | grep -cx _netmon-query)"
  uid_after="$(dscl . -read /Users/_netmon-query UniqueID 2>/dev/null | awk '{print $2}')"
  rss="$(plutil -extract HardResourceLimits.ResidentSetSize raw -o - "$plist" 2>/dev/null)"
  if [[ "$records" = 1 ]] && [[ -n "$uid_before" ]] && [[ "$uid_after" = "$uid_before" ]] &&
    [[ "$rss" = 536870912 ]] && sudo grep -q '"tier":"office"' "$root/query/config.json"; then
    pass rerun-converges
  else
    fail rerun-converges "records=$records uid=$uid_before->$uid_after ResidentSetSize=$rss config=$(sudo cat "$root/query/config.json" 2>&1)"
  fi

  local layout ok=1 entry path want got
  layout=". root:wheel:755
query _netmon-query:netmon-query:700
run _netmon-query:netmon-clients:2750
feed $USER:netmon-query:2750
inbox _netmon-query:netmon-clients:1770"
  while read -r path want; do
    got="$(stat -f '%Su:%Sg' "$root/$path" 2>&1):$(octal_mode "$root/$path" 2>&1)"
    if [[ "$got" != "$want" ]]; then
      ok=0
      entry="$path is $got, want $want"
    fi
  done <<<"$layout"
  if [[ "$ok" -eq 1 ]]; then pass layout; else fail layout "$entry"; fi

  local pid pid_start
  pid="$(service_pid)"
  pid_start=$pid
  # sandbox_check on another user's process needs root: this inspects the
  # service, it isn't a boundary probe.
  local account_uid
  account_uid="$(dscl . -read /Users/_netmon-query UniqueID 2>/dev/null | awk '{print $2}')"
  if [[ -n "$pid" ]] && [[ "$(ps -o uid= -p "$pid" | tr -d ' ')" = "$account_uid" ]] &&
    sudo python3 - sandboxed "$pid" <"$probes"; then
    pass service-is-sandboxed
  else
    fail service-is-sandboxed "pid=$pid uid=$(ps -o uid= -p "${pid:-0}" 2>&1), account uid=$account_uid"
  fi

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

  # The profile lets a tool run and read what the service may read...
  if sandboxed /bin/cat "$root/feed/agent-feed-token" >/dev/null 2>&1; then
    pass profile-allows-feed-token
  else
    fail profile-allows-feed-token "the profile blocked the feed token, so the denials below prove nothing"
  fi
  # ...and denies everything else, each target first shown readable.
  local name target
  for name in no-control-token no-home no-tls-key no-outside-root; do
    case "$name" in
      no-control-token) target=$control_token ;;
      no-home) target=$HOME ;;
      no-tls-key) target=$fixtures/server.key ;;
      no-outside-root) target=$outside ;;
    esac
    if ! owner_reads "$target"; then
      fail "$name" "$target isn't readable by its owner, so the probe proves nothing"
    elif [[ -d "$target" ]]; then
      sandbox_denies "$name" /bin/ls "$target"
    else
      sandbox_denies "$name" /bin/cat "$target"
    fi
  done
  sandbox_denies no-network /usr/bin/nc -v -z -G 3 1.1.1.1 443
  # KAN-327: the service can create, read and delete a file in inbox/.
  local inbox_probe="$root/inbox/boundary-probe-$$.tmp"
  if account_sandboxed /usr/bin/touch "$inbox_probe" &&
    account_sandboxed /bin/cat "$inbox_probe" >/dev/null &&
    account_sandboxed /bin/rm "$inbox_probe"; then
    pass inbox-usable
  else
    fail inbox-usable "the account couldn't use $root/inbox under the profile"
  fi
  # ...and reads and deletes a handover file as the relay leaves it: the
  # operator's, group netmon-clients, 0640.
  local handover="$root/inbox/boundary-handover-$$.pcapng"
  sudo install -m 0640 -o "$USER" -g netmon-clients /dev/null "$handover"
  if account_sandboxed /bin/cat "$handover" >/dev/null && account_sandboxed /bin/rm "$handover"; then
    pass inbox-reads-handover
  else
    fail inbox-reads-handover "the account couldn't read and delete an operator-owned 0640 handover file"
  fi
  sudo rm -f "$handover"
  sandbox_denies no-loopback-other-port /usr/bin/nc -v -z -G 3 127.0.0.1 22
  for target in "$control_token" "$fixtures/server.key"; do
    if (cd / && sudo -u _netmon-query python3 - read-denied "$target" <"$probes") >/dev/null; then
      pass "no-read-by-permissions $target"
    else
      fail "no-read-by-permissions" "the account read $target without the sandbox"
    fi
  done
  if [[ ! -e /dev/bpf0 ]]; then
    fail no-capture-device "/dev/bpf0 doesn't exist, so the probe proves nothing"
  elif (cd / && sudo -u _netmon-query python3 - read-denied /dev/bpf0 <"$probes") >/dev/null &&
    ! sandboxed /bin/cat /dev/bpf0 >/dev/null 2>&1; then
    pass no-capture-device
  else
    fail no-capture-device "the account or the profile opened /dev/bpf0"
  fi

  # The service ran unrestarted through every probe above.
  local pid_before_stop
  pid_before_stop="$(service_pid)"
  # A control line on the feed closes it (service stopped: the feed slot is free).
  sudo launchctl bootout "system/$label" >/dev/null 2>&1
  if python3 - feed "$root/feed/agent-feed-token" control-line-closes <"$probes"; then
    pass feed-control-line-closes
  else
    fail feed-control-line-closes "see the probe output above"
  fi

  # The memory watchdog works under the installed profile: the real binary,
  # as the account, with a 1 MiB budget, exits 3 (the service is stopped,
  # so nothing else holds the socket).
  local wd_out wd_status=0
  wd_out="$(cd / && sudo -u _netmon-query env NETMON_QUERY_MEMORY_BUDGET_BYTES=1048576 \
    /usr/bin/sandbox-exec -f "$profile" -D ROOT="$root" -D BINARY=/usr/local/lib/network-monitor/netmon-query \
    /usr/local/lib/network-monitor/netmon-query 2>&1)" || wd_status=$?
  if [[ "$wd_status" -eq 3 ]] && grep -q "is over the" <<<"$wd_out"; then
    pass watchdog-under-profile
  else
    fail watchdog-under-profile "exit $wd_status: $wd_out"
  fi

  # The service takes the one feed slot.
  local log_lines held=0
  # Counted as root (the log is root:netmon-query 0660): only lines after
  # the restart count.
  log_lines="$(sudo wc -l "$log" | awk '{print $1}')"
  [[ -n "$log_lines" ]] || fail service-holds-feed "could not count $log"
  sudo launchctl bootstrap system "$plist"
  for i in $(seq 1 15); do
    sleep 1
    if python3 - feed "$root/feed/agent-feed-token" no-ack <"$probes" >/dev/null 2>&1; then
      held=1
      break
    fi
  done
  if [[ "$held" -eq 1 ]] && ! sudo tail -n "+$((log_lines + 1))" "$log" | grep -q "feed unavailable"; then
    pass service-holds-feed
  else
    fail service-holds-feed "log: $(sudo tail -5 "$log")"
  fi
  pid="$(service_pid)"

  # The socket: the relay's UID gets answers, another user doesn't.
  local status
  for i in $(seq 1 50); do
    [[ -S "$root/run/query.sock" ]] && break
    sleep 0.2
  done
  status="$(python3 - query "$root/run/query.sock" <"$probes" 2>&1)"
  case "$status" in
    complete | partial) pass relay-uid-answered ;;
    *) fail relay-uid-answered "got: $status" ;;
  esac
  status="$(cd / && sudo -u "$other" python3 - query "$root/run/query.sock" <"$probes" 2>&1)"
  if [[ "$status" = no-answer ]] &&
    sudo tail -n "+$((log_lines + 1))" "$log" | grep -q "refused a query socket peer that isn't relayUid"; then
    pass wrong-uid-refused
  else
    fail wrong-uid-refused "got: $status"
  fi

  # Survived: the same process from the first check to the planned stop,
  # and from the restart to now, and the watchdog never fired or gave up.
  local watchdog_lines
  watchdog_lines="$(sudo grep -E "is over the|resident memory unreadable" "$log")"
  if [[ -n "$pid_start" ]] && [[ "$pid_before_stop" = "$pid_start" ]] &&
    [[ -n "$pid" ]] && [[ "$(service_pid)" = "$pid" ]] && [[ -z "$watchdog_lines" ]]; then
    pass service-survived
  else
    fail service-survived "pids $pid_start->$pid_before_stop, $pid->$(service_pid); watchdog: $watchdog_lines"
  fi

  stop_agent
  finish
}

uninstall_and_check() {
  mkdir -p "$HOME/.network-monitor"
  echo kept >"$HOME/.network-monitor/boundary-marker"
  sudo bash "$installer" --uninstall || fail uninstall "uninstaller failed"

  local left=""
  dscl . -read /Users/_netmon-query >/dev/null 2>&1 && left="$left user"
  dscl . -read /Groups/netmon-query >/dev/null 2>&1 && left="$left group:netmon-query"
  dscl . -read /Groups/netmon-clients >/dev/null 2>&1 && left="$left group:netmon-clients"
  [[ -e "$plist" ]] && left="$left plist"
  sudo launchctl print "system/$label" >/dev/null 2>&1 && left="$left launchd-knows-job"
  [[ -e /usr/local/lib/network-monitor ]] && left="$left /usr/local/lib/network-monitor"
  [[ -e /Library/Logs/NetworkMonitor ]] && left="$left logs"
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
  dscl . -read "/Users/$other" >/dev/null 2>&1 && sudo dscl . -delete "/Users/$other"
  sudo rm -rf "$fixtures" "$outside"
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
