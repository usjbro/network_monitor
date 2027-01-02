#!/usr/bin/env bash
# KAN-447 stage 4: checks install.sh's rendered unit, config and dry run
# against the spec's values. Needs no root; runs on Linux and macOS.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
installer="$here/../install.sh"

fail() { echo "render: FAIL: $*" >&2; exit 1; }
# The README runs it directly with sudo.
[[ -x "$installer" ]] || fail "install.sh is not executable"


# has_line OUTPUT LINE: OUTPUT contains LINE as a whole line.
has_line() { grep -qxF -- "$2" <<<"$1" || fail "missing line: $2"; }
lacks() { if grep -qF -- "$2" <<<"$1"; then fail "unexpected: $2"; fi; }

# refused ARGS...: exits 2 and prints nothing on stdout.
refused() {
  local out status=0
  out="$(bash "$installer" "$@" 2>/dev/null)" || status=$?
  [[ "$status" -eq 2 ]] || fail "expected exit 2 for: $* (got $status)"
  [[ -z "$out" ]] || fail "expected no stdout for: $*"
}

unit="$(bash "$installer" --print-unit --tier home)"
for line in \
  "User=netmon-query" \
  "ProtectHome=yes" \
  "PrivateTmp=yes" \
  "NoNewPrivileges=yes" \
  "ProtectSystem=strict" \
  "ReadWritePaths=/var/lib/network-monitor/query /var/lib/network-monitor/run /var/lib/network-monitor/inbox" \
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

custom="$(bash "$installer" --print-unit --root /srv/network-monitor)"
has_line "$custom" "ReadWritePaths=/srv/network-monitor/query /srv/network-monitor/run /srv/network-monitor/inbox"
has_line "$custom" "Environment=NETMON_QUERY_ROOT=/srv/network-monitor"

refused --print-unit --tier huge
refused --print-unit --root relative
refused --print-unit --root /
refused --print-unit --root /srv/network-monitor/
refused --print-unit --root /srv/../etc/network-monitor
# Uninstall removes query/, inbox/, run/ and feed/ under the root, so the
# root must be a directory named for this software: never /var (whose run/
# is the /run link), /usr/local or /home.
refused --print-unit --root /srv/nm
refused --dry-run --uninstall --root /var
refused --dry-run --uninstall --root /usr/local
refused --dry-run --uninstall --root /home
refused --print-config

[[ "$(bash "$installer" --print-config --relay-uid 1001)" = '{"tier":"home","relayUid":1001}' ]] \
  || fail "default config"
[[ "$(bash "$installer" --print-config --relay-uid 1001 --tier office --cap-bytes 4294967296)" \
  = '{"tier":"office","capBytes":4294967296,"relayUid":1001}' ]] || fail "office config"
refused --print-config --relay-uid abc
refused --print-config --relay-uid 1001 --cap-bytes 12x
# netmon-query refuses a cap under 16 MiB or past u64, and 0123 isn't JSON.
refused --print-config --relay-uid 1001 --cap-bytes 0
refused --print-config --relay-uid 1001 --cap-bytes 16777215
refused --print-config --relay-uid 1001 --cap-bytes 0123
refused --print-config --relay-uid 1001 --cap-bytes 18446744073709551616
refused --print-config --relay-uid 1001 --cap-bytes 99999999999999999999
[[ "$(bash "$installer" --print-config --relay-uid 1001 --cap-bytes 16777216)" = '{"tier":"home","capBytes":16777216,"relayUid":1001}' ]] || fail "minimum cap"
bash "$installer" --print-config --relay-uid 1001 --cap-bytes 18446744073709551615 >/dev/null || fail "maximum cap"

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

op="$(id -un)"
# Install and uninstall act on the root with every symlink resolved (macOS:
# /var is /private/var; Linux: unchanged), so nothing they do follows a link.
r="$(cd -P /var && pwd -P)/lib/network-monitor"
plan="$(bash "$installer" --dry-run --operator "$op" --binary /bin/sh)"
in_order "$plan" \
  "create user netmon-query (system, nologin, no home)" \
  "create group netmon-clients" \
  "add $op to netmon-clients" \
  "dir $r/query netmon-query:netmon-query 0700" \
  "dir $r/run netmon-query:netmon-clients 2750" \
  "dir $r/feed $op:netmon-query 2750" \
  "dir $r/inbox netmon-query:netmon-clients 1770" \
  "install binary /usr/local/lib/network-monitor/netmon-query 0755" \
  "write unit /etc/systemd/system/netmon-query.service" \
  "write config $r/query/config.json netmon-query 0600" \
  "enable and restart netmon-query.service"

gone="$(bash "$installer" --dry-run --uninstall)"
in_order "$gone" \
  "stop and disable netmon-query.service" \
  "remove dir $r/query" \
  "remove dir $r/inbox" \
  "remove dir $r/run" \
  "remove dir $r/feed" \
  "remove root dir if empty" \
  "remove /etc/systemd/system/netmon-query.service" \
  "remove /usr/local/lib/network-monitor/netmon-query" \
  "delete user netmon-query" \
  "delete group netmon-query" \
  "delete group netmon-clients"
lacks "$gone" ".network-monitor"

refused --dry-run --operator root --binary /bin/sh
refused --dry-run --operator netmon-no-such-user-kan447 --binary /bin/sh
refused --dry-run --binary /bin/sh
refused --dry-run --operator "$op" --binary /nonexistent/netmon-query
refused --dry-run --operator "$op" --binary /bin/sh --root /

# A root that exists but isn't root-owned, or is writable by others, is
# refused before any action: the installer chowns and writes under it.
user_dir="$(mktemp -d)"
refused --dry-run --operator "$op" --binary /bin/sh --root "$user_dir/network-monitor"
refused --dry-run --uninstall --root "$user_dir/network-monitor"
# Missing components don't pass on their own: the nearest existing ancestor
# (here a user-owned temp dir) is checked, and every ancestor above it.
refused --dry-run --operator "$op" --binary /bin/sh --root "$user_dir/not/network-monitor"
rmdir "$user_dir"

# Uninstall finds a custom root in the installed unit, and refuses a --root
# that contradicts it, so stored history is never silently left behind.
fake_unit="$(mktemp)"
printf '[Service]\nEnvironment=NETMON_QUERY_ROOT=/srv/network-monitor\n' >"$fake_unit"
gone_custom="$(NETMON_QUERY_UNIT_PATH="$fake_unit" bash "$installer" --dry-run --uninstall)"
has_line "$gone_custom" "remove dir /srv/network-monitor/query"
NETMON_QUERY_UNIT_PATH="$fake_unit" refused --dry-run --uninstall --root /var/lib/network-monitor
# Install, too, keeps to the installed unit's root: a re-run without --root
# uses it, and a different --root is refused (uninstall first), so the old
# root's history is never orphaned.
again="$(NETMON_QUERY_UNIT_PATH="$fake_unit" bash "$installer" --dry-run --operator "$op" --binary /bin/sh)"
has_line "$again" "dir /srv/network-monitor/query netmon-query:netmon-query 0700"
NETMON_QUERY_UNIT_PATH="$fake_unit" refused --dry-run --operator "$op" --binary /bin/sh --root /var/lib/network-monitor
rm -f "$fake_unit"

echo "render: ok"
