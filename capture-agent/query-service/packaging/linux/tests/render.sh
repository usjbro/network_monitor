#!/usr/bin/env bash
# KAN-447 stage 4: checks install.sh's rendered unit, config and dry run
# against the spec's values. Needs no root; runs on Linux and macOS.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
installer="$here/../install.sh"

fail() { echo "render: FAIL: $*" >&2; exit 1; }

# has_line OUTPUT LINE: OUTPUT contains LINE as a whole line.
has_line() { grep -qxF -- "$2" <<<"$1" || fail "missing line: $2"; }
lacks() { if grep -qF -- "$2" <<<"$1"; then fail "unexpected: $2"; fi; }

# refused ARGS...: exits 2 and prints nothing on stdout.
refused() {
  local out status=0
  out="$(bash "$installer" "$@" 2>/dev/null)" || status=$?
  [ "$status" -eq 2 ] || fail "expected exit 2 for: $* (got $status)"
  [ -z "$out" ] || fail "expected no stdout for: $*"
}

unit="$(bash "$installer" --print-unit --tier home)"
for line in \
  "User=netmon-query" \
  "ProtectHome=yes" \
  "PrivateTmp=yes" \
  "NoNewPrivileges=yes" \
  "ProtectSystem=strict" \
  "ReadWritePaths=/var/lib/network-monitor/query /var/lib/network-monitor/run" \
  "RestrictAddressFamilies=AF_UNIX AF_INET" \
  "IPAddressAllow=127.0.0.1" \
  "IPAddressDeny=any" \
  "CapabilityBoundingSet=" \
  "MemoryMax=256M" \
  "ExecStart=/usr/local/lib/network-monitor/netmon-query" \
  "UMask=0077"; do
  has_line "$unit" "$line"
done
lacks "$unit" "NETMON_QUERY_ROOT"

has_line "$(bash "$installer" --print-unit --tier office)" "MemoryMax=512M"
has_line "$(bash "$installer" --print-unit --tier datacenter)" "MemoryMax=1G"

custom="$(bash "$installer" --print-unit --root /srv/nm)"
has_line "$custom" "ReadWritePaths=/srv/nm/query /srv/nm/run"
has_line "$custom" "Environment=NETMON_QUERY_ROOT=/srv/nm"

refused --print-unit --tier huge
refused --print-unit --root relative
refused --print-unit --root /
refused --print-unit --root /srv/nm/
refused --print-unit --root /srv/../etc
refused --print-config

[ "$(bash "$installer" --print-config --relay-uid 1001)" = '{"tier":"home","relayUid":1001}' ] \
  || fail "default config"
[ "$(bash "$installer" --print-config --relay-uid 1001 --tier office --cap-bytes 4294967296)" \
  = '{"tier":"office","capBytes":4294967296,"relayUid":1001}' ] || fail "office config"
refused --print-config --relay-uid abc
refused --print-config --relay-uid 1001 --cap-bytes 12x

echo "render: ok"
