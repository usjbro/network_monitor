#!/usr/bin/env bash
# KAN-447 stage 5: installs netmon-query on macOS under its own hidden
# account, a launchd daemon and a sandbox-exec profile, or removes it
# (--uninstall). Run with sudo. Idempotent.
#
#   sudo install.sh --operator USER [--tier home|office|datacenter]
#                   [--cap-bytes N] [--root DIR] [--binary PATH]
#   sudo install.sh --uninstall [--root DIR]
#
# Needing no root:
#   install.sh --print-plist [--tier T] [--root DIR]     the daemon it installs
#   install.sh --print-profile                           the sandbox profile
#   install.sh --print-config --relay-uid N [--tier T] [--cap-bytes N]
#   install.sh --dry-run [--uninstall] --operator USER ...  every action, none taken
#
# Exit codes: 0 done, 2 bad arguments, 1 an action failed.
# See README.md next to this script.
set -euo pipefail
umask 022

here="$(cd "$(dirname "$0")" && pwd -P)"
# shellcheck source=../common.sh
. "$here/../common.sh" || { echo "install.sh: missing $here/../common.sh" >&2; exit 1; }

readonly ACCOUNT=_netmon-query
readonly GROUP=netmon-query
readonly CLIENTS=netmon-clients
readonly DEFAULT_ROOT="/Library/Application Support/NetworkMonitor"
readonly BIN_DIR=/usr/local/lib/network-monitor
readonly BIN_PATH=$BIN_DIR/netmon-query
readonly PROFILE_PATH=$BIN_DIR/netmon-query.sb
readonly LABEL=com.network-monitor.netmon-query
# NETMON_QUERY_PLIST_PATH exists for render.sh's dry runs only; sudo resets
# the environment, so a real install always uses the default.
readonly PLIST_PATH=${NETMON_QUERY_PLIST_PATH:-/Library/LaunchDaemons/$LABEL.plist}
readonly LOG_DIR=/Library/Logs/NetworkMonitor
readonly LOG_PATH=$LOG_DIR/netmon-query.log

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

mode=install
dry_run=0
operator=""
tier=home
cap_bytes=""
root=$DEFAULT_ROOT
root_given=0
binary=""
relay_uid=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print-plist) mode=print-plist ;;
    --print-profile) mode=print-profile ;;
    --print-config) mode=print-config ;;
    --uninstall) mode=uninstall ;;
    --dry-run) dry_run=1 ;;
    --operator) [[ $# -ge 2 ]] || usage; operator=$2; shift ;;
    --tier) [[ $# -ge 2 ]] || usage; tier=$2; shift ;;
    --cap-bytes) [[ $# -ge 2 ]] || usage; cap_bytes=$2; shift ;;
    --root) [[ $# -ge 2 ]] || usage; root=$2; root_given=1; shift ;;
    --binary) [[ $# -ge 2 ]] || usage; binary=$2; shift ;;
    --relay-uid) [[ $# -ge 2 ]] || usage; relay_uid=$2; shift ;;
    -h | --help) usage ;;
    *) bad "unknown argument: $1" ;;
  esac
  shift
done

# The root must be a dedicated absolute directory named NetworkMonitor:
# uninstall removes query/, inbox/, run/ and feed/ under it. Spaces are
# allowed ("Application Support"); characters that would need escaping in
# the plist's XML are not.
validate_root_macos() {
  [[ "$(basename "$1")" = NetworkMonitor ]] || return 1
  case "$1" in
    /) return 1 ;;
    /*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    */ | *//* | *..* | *"	"* | *"
"* | *[\<\>\&\"\']*) return 1 ;;
  esac
  return 0
}

# budget_bytes TIER: netmon-query's memory budget (memory.rs budget_bytes).
budget_bytes() {
  case "$1" in
    home) echo 268435456 ;;
    office) echo 536870912 ;;
    datacenter) echo 1073741824 ;;
    *) return 1 ;;
  esac
}

budget_bytes "$tier" >/dev/null || bad "--tier must be home, office or datacenter"
# Install and uninstall keep to the installed daemon's root, as on Linux.
if { [[ "$mode" = uninstall ]] || [[ "$mode" = install ]]; } && [[ -f "$PLIST_PATH" ]]; then
  plist_root="$(plutil -extract ProgramArguments.4 raw -o - "$PLIST_PATH" 2>/dev/null | sed -n 's/^ROOT=//p')"
  [[ -n "$plist_root" ]] || bad "cannot read the root from $PLIST_PATH"
  if [[ "$root_given" -eq 0 ]]; then
    root=$plist_root
  elif [[ "$root" != "$plist_root" ]]; then
    bad "the installed service uses $plist_root, not $root; run --uninstall (without --root) first to move it"
  fi
fi
validate_root_macos "$root" || bad "--root must be an absolute directory named NetworkMonitor, with no trailing slash, '..', tabs or XML special characters"
if [[ -n "$cap_bytes" ]]; then
  valid_cap "$cap_bytes" || bad "--cap-bytes must be a whole number of bytes from 16777216 (16 MiB) up, with no leading zero"
fi

render_plist() {
  local env=""
  if [[ "$root" != "$DEFAULT_ROOT" ]]; then
    env="	<key>EnvironmentVariables</key>
	<dict>
		<key>NETMON_QUERY_ROOT</key>
		<string>$root</string>
	</dict>
"
  fi
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Installed by netmon-query's install.sh (KAN-447). Re-run the installer
     rather than editing this file. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$LABEL</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/sandbox-exec</string>
		<string>-f</string>
		<string>$PROFILE_PATH</string>
		<string>-D</string>
		<string>ROOT=$root</string>
		<string>-D</string>
		<string>BINARY=$BIN_PATH</string>
		<string>$BIN_PATH</string>
	</array>
${env}	<key>UserName</key>
	<string>$ACCOUNT</string>
	<key>GroupName</key>
	<string>$GROUP</string>
	<key>Umask</key>
	<integer>63</integer>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>StandardErrorPath</key>
	<string>$LOG_PATH</string>
	<!-- Declared, but not enforced by current macOS kernels: netmon-query
	     enforces the same budget itself (memory.rs). -->
	<key>HardResourceLimits</key>
	<dict>
		<key>ResidentSetSize</key>
		<integer>$(budget_bytes "$tier")</integer>
	</dict>
</dict>
</plist>
PLIST
}

case "$mode" in
  print-plist)
    render_plist
    exit 0
    ;;
  print-profile)
    cat "$here/netmon-query.sb"
    exit 0
    ;;
  print-config)
    is_decimal "$relay_uid" || bad "--print-config needs --relay-uid N"
    render_config "$relay_uid"
    exit 0
    ;;
esac

echo "install.sh: install and uninstall are not built yet" >&2
exit 1
