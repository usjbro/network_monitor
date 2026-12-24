#!/usr/bin/env bash
# KAN-447 stage 4: installs netmon-query on Linux under its own account and a
# systemd sandbox, or removes it (--uninstall). Run with sudo. Idempotent.
#
#   sudo install.sh --operator USER [--tier home|office|datacenter]
#                   [--cap-bytes N] [--root DIR] [--binary PATH]
#   sudo install.sh --uninstall --operator USER [--root DIR]
#
# Needing no root:
#   install.sh --print-unit [--tier T] [--root DIR]      the unit it installs
#   install.sh --print-config --relay-uid N [--tier T] [--cap-bytes N]
#   install.sh --dry-run [--uninstall] --operator USER ...  every action, none taken
#
# Exit codes: 0 done, 2 bad arguments, 1 an action failed.
# See README.md next to this script.
set -euo pipefail

readonly ACCOUNT=netmon-query
readonly CLIENTS=netmon-clients
readonly DEFAULT_ROOT=/var/lib/network-monitor
readonly BIN_DIR=/usr/local/lib/network-monitor
readonly BIN_PATH=$BIN_DIR/netmon-query
readonly UNIT_NAME=netmon-query.service
readonly UNIT_PATH=/etc/systemd/system/$UNIT_NAME

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}
bad() {
  echo "install.sh: $*" >&2
  exit 2
}

mode=install
dry_run=0
operator=""
tier=home
cap_bytes=""
root=$DEFAULT_ROOT
binary=""
relay_uid=""

while [ $# -gt 0 ]; do
  case "$1" in
    --print-unit) mode=print-unit ;;
    --print-config) mode=print-config ;;
    --uninstall) mode=uninstall ;;
    --dry-run) dry_run=1 ;;
    --operator) [ $# -ge 2 ] || usage; operator=$2; shift ;;
    --tier) [ $# -ge 2 ] || usage; tier=$2; shift ;;
    --cap-bytes) [ $# -ge 2 ] || usage; cap_bytes=$2; shift ;;
    --root) [ $# -ge 2 ] || usage; root=$2; shift ;;
    --binary) [ $# -ge 2 ] || usage; binary=$2; shift ;;
    --relay-uid) [ $# -ge 2 ] || usage; relay_uid=$2; shift ;;
    -h | --help) usage ;;
    *) bad "unknown argument: $1" ;;
  esac
  shift
done

# The root must be a dedicated absolute directory: uninstall removes
# directories under it.
validate_root() {
  case "$1" in
    /) return 1 ;;
    /*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    */ | *//* | *..* | *" "* | *"	"*) return 1 ;;
  esac
  return 0
}

is_decimal() {
  case "$1" in
    "" | *[!0-9]*) return 1 ;;
  esac
  return 0
}

memory_max() {
  case "$1" in
    home) echo 256M ;;
    office) echo 512M ;;
    datacenter) echo 1G ;;
    *) return 1 ;;
  esac
}

memory_max "$tier" >/dev/null || bad "--tier must be home, office or datacenter"
validate_root "$root" || bad "--root must be an absolute directory other than /, with no trailing slash, '..' or spaces"
if [ -n "$cap_bytes" ]; then
  is_decimal "$cap_bytes" || bad "--cap-bytes must be a whole number of bytes"
fi

render_unit() {
  # netmon-query defaults to $DEFAULT_ROOT; only another root needs the
  # variable. The placeholder line is dropped below.
  local env_line="@@no-env@@"
  if [ "$root" != "$DEFAULT_ROOT" ]; then
    env_line="Environment=NETMON_QUERY_ROOT=$root"
  fi
  cat <<UNIT | grep -vx '@@no-env@@'
# Installed by netmon-query's install.sh (KAN-447). Re-run the installer
# rather than editing this file.
[Unit]
Description=Network Monitor query service (summary history)
After=network.target

[Service]
Type=simple
ExecStart=$BIN_PATH
${env_line}
User=$ACCOUNT
Restart=on-failure
RestartSec=5
UMask=0077
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$root/query $root/run
RestrictAddressFamilies=AF_UNIX AF_INET
IPAddressAllow=127.0.0.1
IPAddressDeny=any
CapabilityBoundingSet=
MemoryMax=$(memory_max "$tier")

[Install]
WantedBy=multi-user.target
UNIT
}

render_config() {
  if [ -n "$cap_bytes" ]; then
    printf '{"tier":"%s","capBytes":%s,"relayUid":%s}\n' "$tier" "$cap_bytes" "$1"
  else
    printf '{"tier":"%s","relayUid":%s}\n' "$tier" "$1"
  fi
}

case "$mode" in
  print-unit)
    render_unit
    exit 0
    ;;
  print-config)
    is_decimal "$relay_uid" || bad "--print-config needs --relay-uid N"
    render_config "$relay_uid"
    exit 0
    ;;
esac

bad "install and uninstall come in the next step"
