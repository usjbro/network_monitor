#!/usr/bin/env bash
# KAN-447 stage 5: checks the macOS install.sh's rendered launchd plist,
# sandbox profile, config and dry run against the spec's values. Needs no
# root. The plist checks need plutil (macOS) and are skipped without it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
installer="$here/../install.sh"
linux="$here/../../linux/install.sh"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

fail() { echo "render(macos): FAIL: $*" >&2; exit 1; }
[[ -x "$installer" ]] || fail "install.sh is not executable"

has() { grep -qF -- "$2" <<<"$1" || fail "missing: $2"; }
lacks() { if grep -qF -- "$2" <<<"$1"; then fail "unexpected: $2"; fi; }
refused() {
  local out status=0
  out="$(bash "$installer" "$@" 2>/dev/null)" || status=$?
  [[ "$status" -eq 2 ]] || fail "expected exit 2 for: $* (got $status)"
  [[ -z "$out" ]] || fail "expected no stdout for: $*"
}

# key PLIST KEYPATH: the raw value, or a failure.
key() { plutil -extract "$2" raw -o - "$1" 2>/dev/null || fail "no $2 in plist"; }

if command -v plutil >/dev/null 2>&1; then
  bash "$installer" --print-plist >"$work/home.plist"
  plutil -lint "$work/home.plist" >/dev/null || fail "plist does not lint"
  p="$work/home.plist"
  [[ "$(key "$p" Label)" = com.network-monitor.netmon-query ]] || fail Label
  [[ "$(key "$p" UserName)" = _netmon-query ]] || fail UserName
  [[ "$(key "$p" GroupName)" = netmon-query ]] || fail GroupName
  [[ "$(key "$p" Umask)" = 63 ]] || fail Umask
  [[ "$(key "$p" ThrottleInterval)" = 5 ]] || fail ThrottleInterval
  [[ "$(key "$p" RunAtLoad)" = true ]] || fail RunAtLoad
  [[ "$(key "$p" KeepAlive.SuccessfulExit)" = false ]] || fail KeepAlive
  [[ "$(key "$p" ProgramArguments.0)" = /usr/bin/sandbox-exec ]] || fail "ProgramArguments.0"
  [[ "$(key "$p" ProgramArguments.1)" = -f ]] || fail "ProgramArguments.1"
  [[ "$(key "$p" ProgramArguments.2)" = /usr/local/lib/network-monitor/netmon-query.sb ]] || fail "ProgramArguments.2"
  [[ "$(key "$p" ProgramArguments.4)" = "ROOT=/Library/Application Support/NetworkMonitor" ]] || fail "ROOT is not one argument"
  [[ "$(key "$p" ProgramArguments.6)" = BINARY=/usr/local/lib/network-monitor/netmon-query ]] || fail "ProgramArguments.6"
  [[ "$(key "$p" ProgramArguments.7)" = /usr/local/lib/network-monitor/netmon-query ]] || fail "ProgramArguments.7"
  [[ "$(key "$p" StandardErrorPath)" = /Library/Logs/NetworkMonitor/netmon-query.log ]] || fail StandardErrorPath
  [[ "$(key "$p" HardResourceLimits.ResidentSetSize)" = 268435456 ]] || fail "home budget"
  if plutil -extract EnvironmentVariables raw -o - "$p" >/dev/null 2>&1; then
    fail "EnvironmentVariables at the default root"
  fi
  bash "$installer" --print-plist --tier office >"$work/office.plist"
  [[ "$(key "$work/office.plist" HardResourceLimits.ResidentSetSize)" = 536870912 ]] || fail "office budget"
  bash "$installer" --print-plist --tier datacenter >"$work/dc.plist"
  [[ "$(key "$work/dc.plist" HardResourceLimits.ResidentSetSize)" = 1073741824 ]] || fail "datacenter budget"
  bash "$installer" --print-plist --root /srv/NetworkMonitor >"$work/custom.plist"
  [[ "$(key "$work/custom.plist" EnvironmentVariables.NETMON_QUERY_ROOT)" = /srv/NetworkMonitor ]] || fail "custom root env"
  [[ "$(key "$work/custom.plist" ProgramArguments.4)" = ROOT=/srv/NetworkMonitor ]] || fail "custom root arg"
else
  echo "SKIP plist checks (no plutil)"
fi

profile="$(bash "$installer" --print-profile)"
has "$profile" "(version 1)"
has "$profile" "(deny default)"
has "$profile" '(param "ROOT")'
has "$profile" '(param "BINARY")'
has "$profile" '(allow file-read-metadata (literal "/Library/Application Support/NetworkMonitor") (literal "/Library/Application Support") (literal "/Library") (literal "/"))'
has "$(bash "$installer" --print-profile --root /srv/NetworkMonitor)" '(allow file-read-metadata (literal "/srv/NetworkMonitor") (literal "/srv") (literal "/"))'
has "$profile" '(subpath (under-root "/inbox"))'
lacks "$profile" "(allow default)"
lacks "$profile" '(subpath "/Users")'
lacks "$profile" '(subpath "/")'

refused --print-plist --tier huge
refused --print-plist --root relative
refused --print-plist --root /
refused --print-plist --root /srv/NetworkMonitor/
refused --print-plist --root /srv/../etc/NetworkMonitor
refused --print-plist --root /srv/nm
refused --print-plist --root /srv/network-monitor
refused --print-plist --root "$(printf '/srv/a\tb/NetworkMonitor')"
refused --dry-run --uninstall --root /Library
refused --print-profile --root '/srv/a\b/NetworkMonitor'
refused --print-profile --root '/srv/a|b/NetworkMonitor'

for args in "--relay-uid 501" "--relay-uid 501 --tier office --cap-bytes 4294967296" "--relay-uid 0 --tier datacenter"; do
  # shellcheck disable=SC2086
  [[ "$(bash "$installer" --print-config $args)" = "$(bash "$linux" --print-config $args)" ]] \
    || fail "config differs from Linux for: $args"
done
refused --print-config --relay-uid 501 --cap-bytes 1
refused --print-config

# The shared helpers run for real, as this user, on a scratch folder: a dry
# run never reaches chown or chmod, whose argument order differs between
# BSD and GNU.
(
  # shellcheck source=../../common.sh
  . "$here/../../common.sh"
  ensure_dir "$work/helper" "$(id -un)" "$(id -gn)" 2750
) || fail "ensure_dir failed on this system"
mode="$(stat -f '%p' "$work/helper" 2>/dev/null)" && mode="$(printf '%o' "$((0$mode & 07777))")" ||
  mode="$(stat -c '%a' "$work/helper")"
[[ "$mode" = 2750 ]] || fail "ensure_dir left mode $mode, not 2750"

# in_order OUTPUT LINE...: each LINE is a whole line of OUTPUT, in this order.
in_order() {
  local out=$1 prev=0 n line
  shift
  for line in "$@"; do
    n="$(grep -nxF -- "$line" <<<"$out" | head -1 | cut -d: -f1 || true)"
    [[ -n "$n" ]] || fail "missing line: $line"
    [[ "$n" -gt "$prev" ]] || fail "out of order: $line"
    prev=$n
  done
}

# Run where the account doesn't exist yet (this Mac, a CI runner): the plan
# creates it. The default root has no symlinks, so it is used as given.
if command -v dscl >/dev/null 2>&1 && ! dscl . -read /Users/_netmon-query >/dev/null 2>&1; then
  op="$(id -un)"
  r="/Library/Application Support/NetworkMonitor"
  b=/usr/local/lib/network-monitor
  plist=/Library/LaunchDaemons/com.network-monitor.netmon-query.plist
  plan="$(bash "$installer" --dry-run --operator "$op" --binary /bin/sh)"
  in_order "$plan" \
    "create group netmon-query" \
    "create group netmon-clients" \
    "create user _netmon-query (hidden, no login, no home)" \
    "add $op to netmon-clients" \
    "dir $r root:wheel 0755" \
    "dir $r/query _netmon-query:netmon-query 0700" \
    "dir $r/run _netmon-query:netmon-clients 2750" \
    "dir $r/feed $op:netmon-query 2750" \
    "dir $r/inbox _netmon-query:netmon-clients 1770" \
    "install binary $b/netmon-query 0755, profile $b/netmon-query.sb 0644" \
    "log /Library/Logs/NetworkMonitor/netmon-query.log root:netmon-query 0660" \
    "write config $r/query/config.json _netmon-query 0600" \
    "write plist $plist" \
    "restart com.network-monitor.netmon-query"

  gone="$(bash "$installer" --dry-run --uninstall)"
  in_order "$gone" \
    "stop com.network-monitor.netmon-query" \
    "remove dir $r/query" \
    "remove dir $r/inbox" \
    "remove dir $r/run" \
    "remove dir $r/feed" \
    "remove root dir if empty" \
    "remove $plist" \
    "remove $b/netmon-query and $b/netmon-query.sb" \
    "remove /Library/Logs/NetworkMonitor" \
    "delete user _netmon-query" \
    "delete group netmon-query" \
    "delete group netmon-clients"
  lacks "$gone" "/.network-monitor"

  refused --dry-run --operator root --binary /bin/sh
  refused --dry-run --operator netmon-no-such-user-kan447 --binary /bin/sh
  refused --dry-run --binary /bin/sh
  refused --dry-run --operator "$op" --binary /nonexistent/netmon-query

  user_dir="$(mktemp -d)"
  refused --dry-run --operator "$op" --binary /bin/sh --root "$user_dir/NetworkMonitor"
  refused --dry-run --uninstall --root "$user_dir/NetworkMonitor"
  refused --dry-run --operator "$op" --binary /bin/sh --root "$user_dir/not/NetworkMonitor"
  # The binary, profile and log folders must be root's all the way up (on
  # Intel Macs Homebrew may own /usr/local): otherwise their owner could
  # swap the binary or the sandbox profile.
  mkdir "$user_dir/lib"
  NETMON_QUERY_BIN_DIR="$user_dir/lib" refused --dry-run --operator "$op" --binary /bin/sh
  NETMON_QUERY_BIN_DIR="$user_dir/lib" refused --dry-run --uninstall
  rmdir "$user_dir/lib"
  rmdir "$user_dir"

  # Install and uninstall keep to the installed daemon's root.
  bash "$installer" --print-plist --root /srv/NetworkMonitor >"$work/fake.plist"
  gone_custom="$(NETMON_QUERY_PLIST_PATH="$work/fake.plist" bash "$installer" --dry-run --uninstall)"
  has "$gone_custom" "remove dir /srv/NetworkMonitor/query"
  NETMON_QUERY_PLIST_PATH="$work/fake.plist" refused --dry-run --uninstall --root "$r"
  again="$(NETMON_QUERY_PLIST_PATH="$work/fake.plist" bash "$installer" --dry-run --operator "$op" --binary /bin/sh)"
  has "$again" "dir /srv/NetworkMonitor/query _netmon-query:netmon-query 0700"
  NETMON_QUERY_PLIST_PATH="$work/fake.plist" refused --dry-run --operator "$op" --binary /bin/sh --root "$r"
else
  echo "SKIP dry-run checks (no dscl, or _netmon-query already exists)"
fi

echo "render(macos): ok"
