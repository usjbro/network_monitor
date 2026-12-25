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

for args in "--relay-uid 501" "--relay-uid 501 --tier office --cap-bytes 4294967296" "--relay-uid 0 --tier datacenter"; do
  # shellcheck disable=SC2086
  [[ "$(bash "$installer" --print-config $args)" = "$(bash "$linux" --print-config $args)" ]] \
    || fail "config differs from Linux for: $args"
done
refused --print-config --relay-uid 501 --cap-bytes 1
refused --print-config

echo "render(macos): ok"
