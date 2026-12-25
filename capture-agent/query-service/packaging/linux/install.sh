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
# Folders created here (a custom root's missing parents) must be traversable
# by the account and the operator, whatever root's own umask is.
umask 022

readonly ACCOUNT=netmon-query
readonly CLIENTS=netmon-clients
readonly DEFAULT_ROOT=/var/lib/network-monitor
readonly BIN_DIR=/usr/local/lib/network-monitor
readonly BIN_PATH=$BIN_DIR/netmon-query
readonly UNIT_NAME=netmon-query.service
# NETMON_QUERY_UNIT_PATH exists for render.sh's uninstall dry run only;
# sudo resets the environment, so a real install always uses the default.
readonly UNIT_PATH=${NETMON_QUERY_UNIT_PATH:-/etc/systemd/system/$UNIT_NAME}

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
root_given=0
binary=""
relay_uid=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print-unit) mode=print-unit ;;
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

# The root must be a dedicated absolute directory, named network-monitor:
# uninstall removes query/, inbox/, run/ and feed/ under it, which under
# /var, /usr/local or /home would be system or user directories.
validate_root() {
  [[ "$(basename "$1")" = network-monitor ]] || return 1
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
# Install and uninstall keep to the installed unit's root: without --root
# they use it, and a --root that differs is refused, so stored history is
# never orphaned under a root nothing points at any more.
if { [[ "$mode" = uninstall ]] || [[ "$mode" = install ]]; } && [[ -f "$UNIT_PATH" ]]; then
  unit_root="$(sed -n 's/^Environment=NETMON_QUERY_ROOT=//p' "$UNIT_PATH" | head -1)"
  [[ -n "$unit_root" ]] || unit_root=$DEFAULT_ROOT
  if [[ "$root_given" -eq 0 ]]; then
    root=$unit_root
  elif [[ "$root" != "$unit_root" ]]; then
    bad "the installed service uses $unit_root, not $root; run --uninstall (without --root) first to move it"
  fi
fi
validate_root "$root" || bad "--root must be an absolute directory named network-monitor, with no trailing slash, '..' or spaces"
# valid_cap N: what netmon-query accepts (16 MiB to u64::MAX), written as
# JSON allows (no leading zero). Compared as strings: bash arithmetic stops
# at 2^63.
valid_cap() {
  local max=18446744073709551615
  is_decimal "$1" || return 1
  case "$1" in 0*) return 1 ;; esac
  [[ "${#1}" -lt "${#max}" ]] || { [[ "${#1}" -eq "${#max}" ]] && [[ ! "$1" > "$max" ]]; } || return 1
  [[ "${#1}" -gt 8 ]] || [[ "$1" -ge 16777216 ]]
}
if [[ -n "$cap_bytes" ]]; then
  valid_cap "$cap_bytes" || bad "--cap-bytes must be a whole number of bytes from 16777216 (16 MiB) up, with no leading zero"
fi

render_unit() {
  # netmon-query defaults to $DEFAULT_ROOT; only another root needs the
  # variable. The placeholder line is dropped below.
  local env_line="@@no-env@@"
  if [[ "$root" != "$DEFAULT_ROOT" ]]; then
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
  if [[ -n "$cap_bytes" ]]; then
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

# --- install, uninstall and dry run -----------------------------------------

# act LINE COMMAND...: prints LINE, then runs COMMAND unless this is a dry run.
act() {
  echo "$1"
  shift
  if [[ "$dry_run" -eq 0 ]]; then
    "$@"
  fi
}

has_user() { getent passwd "$1" >/dev/null 2>&1; }
has_group() { getent group "$1" >/dev/null 2>&1; }

# ensure_dir PATH OWNER GROUP MODE: creates it, or restores its owner and
# mode. A symlink or a non-directory in its place is refused, never followed.
# Its parent is the root-owned, non-writable root (checked by safe_root), so
# no other user can swap the entry between this check and the chown.
ensure_dir() {
  if [[ -L "$1" ]] || { [[ -e "$1" ]] && [[ ! -d "$1" ]]; }; then
    echo "install.sh: $1 is not a plain directory; refusing" >&2
    exit 1
  fi
  mkdir -p -- "$1"
  chown -h "$2:$3" -- "$1"
  chmod "$4" -- "$1"
}

# owner_and_mode PATH: "<uid> <octal mode>", on Linux or macOS.
owner_and_mode() {
  stat -c '%u %a' -- "$1" 2>/dev/null || stat -f '%u %Lp' -- "$1"
}

# check_path DIR ALLOW_LINKS: every existing component of DIR, up to /, is
# owned by root and not writable by group or others. A missing component is
# skipped, but its nearest existing ancestor and all above it are checked.
# With ALLOW_LINKS, a component may be a symlink owned by root (its parent,
# also checked, means only root could have made it); otherwise it must be a
# real directory.
check_path() {
  local dir=$1 uid mode
  while :; do
    if [[ -L "$dir" ]]; then
      [[ "$2" = links ]] || bad "$dir must be a plain directory, not a symlink"
      [[ -d "$dir" ]] || bad "$dir is a symlink to nothing"
      read -r uid mode <<<"$(owner_and_mode "$dir")"
      [[ "$uid" -eq 0 ]] || bad "$dir is a symlink not owned by root"
    elif [[ -e "$dir" ]]; then
      [[ -d "$dir" ]] || bad "$dir must be a directory"
      read -r uid mode <<<"$(owner_and_mode "$dir")"
      [[ "$uid" -eq 0 ]] || bad "$dir must be owned by root"
      [[ $((8#$mode & 8#022)) -eq 0 ]] || bad "$dir must not be writable by group or others"
    fi
    [[ "$dir" = / ]] && break
    dir="$(dirname "$dir")"
  done
}

# safe_root: the installer creates, chowns and writes under the root as
# root, so only root may have been able to shape the path to it. The root
# itself is never a symlink. Ancestors may be root-owned symlinks (/var on
# macOS, /var/run on Linux); the path they resolve to is checked as well,
# and the root is then replaced by that resolved path, so no later mkdir,
# chown or rm follows a link.
safe_root() {
  local near=$root suffix="" resolved
  if [[ -L "$root" ]]; then
    bad "$root must be a plain directory, not a symlink"
  fi
  check_path "$root" links
  while [[ ! -e "$near" ]]; do
    suffix="/$(basename "$near")$suffix"
    near="$(dirname "$near")"
  done
  resolved="$(cd -P -- "$near" && pwd -P)" || bad "cannot resolve $near"
  check_path "$resolved" no-links
  root="${resolved%/}$suffix"
}

write_unit() {
  local tmp
  tmp="$(mktemp)"
  render_unit >"$tmp"
  install -m 0644 -o root -g root "$tmp" "$UNIT_PATH"
  rm -f -- "$tmp"
}

# Written AS the account, into its own directory, through a freshly created
# temporary file, then renamed over the old one: rename replaces a symlink
# there instead of following it, and the account can't be made to write
# anywhere it couldn't already. setsid and the redirects detach the child
# from root's terminal, so it can't push input into root's session.
write_config() {
  render_config "$1" | setsid --wait runuser -u "$ACCOUNT" -- sh -c \
    'umask 077 && t="$(mktemp "$1.XXXXXX")" && cat >"$t" && mv -f -- "$t" "$1"' \
    sh "$root/query/config.json" >/dev/null 2>&1 ||
    { echo "install.sh: could not write $root/query/config.json" >&2; exit 1; }
}

install_binary() {
  install -d -m 0755 -o root -g root "$BIN_DIR"
  install -m 0755 -o root -g root "$binary" "$BIN_PATH"
}

restart_service() {
  systemctl daemon-reload
  systemctl enable "$UNIT_NAME" >/dev/null
  systemctl restart "$UNIT_NAME"
}

# Warns, never fails, when the root isn't on a LUKS (dm-crypt) volume.
check_encryption() {
  local target=$root source
  [[ -d "$target" ]] || target="$(dirname "$target")"
  if ! command -v findmnt >/dev/null 2>&1 || ! command -v lsblk >/dev/null 2>&1; then
    echo "warning: could not check disk encryption (findmnt or lsblk missing)"
    return 0
  fi
  source="$(findmnt -no SOURCE --target "$target" 2>/dev/null || true)"
  if [[ -z "$source" ]] || ! lsblk -s -no TYPE "$source" 2>/dev/null | grep -qx crypt; then
    echo "warning: $root is not on an encrypted (LUKS) volume; stored history is readable by anyone with the disk"
  fi
}

require_root() {
  if [[ "$dry_run" -eq 0 ]] && [[ "$(id -u)" -ne 0 ]]; then
    echo "install.sh: run with sudo" >&2
    exit 1
  fi
}

do_install() {
  [[ -n "$operator" ]] || bad "--operator USER is required: the user the agent and the relay run as"
  local op_uid
  op_uid="$(id -u "$operator" 2>/dev/null)" || bad "no such user: $operator"
  [[ "$op_uid" -ne 0 ]] || bad "--operator must not be root: the agent and the relay run as an ordinary user"
  [[ -n "$binary" ]] || binary="$(cd "$(dirname "$0")/../../.." && pwd)/target/release/netmon-query"
  [[ -f "$binary" ]] && [[ -x "$binary" ]] || bad "no netmon-query binary at $binary (build it, or pass --binary)"
  safe_root
  require_root

  if has_user "$ACCOUNT"; then
    echo "ok user $ACCOUNT"
  else
    act "create user $ACCOUNT (system, nologin, no home)" \
      useradd --system --user-group --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin "$ACCOUNT"
  fi
  if has_group "$CLIENTS"; then
    echo "ok group $CLIENTS"
  else
    act "create group $CLIENTS" groupadd --system "$CLIENTS"
  fi
  if id -nG "$operator" 2>/dev/null | tr ' ' '\n' | grep -qx "$CLIENTS"; then
    echo "ok $operator in $CLIENTS"
  else
    act "add $operator to $CLIENTS" usermod -aG "$CLIENTS" "$operator"
  fi

  act "dir $root root:root 0755" ensure_dir "$root" root root 0755
  act "dir $root/query $ACCOUNT:$ACCOUNT 0700" ensure_dir "$root/query" "$ACCOUNT" "$ACCOUNT" 0700
  act "dir $root/run $ACCOUNT:$CLIENTS 2750" ensure_dir "$root/run" "$ACCOUNT" "$CLIENTS" 2750
  act "dir $root/feed $operator:$ACCOUNT 2750" ensure_dir "$root/feed" "$operator" "$ACCOUNT" 2750
  act "dir $root/inbox $ACCOUNT:$CLIENTS 1770" ensure_dir "$root/inbox" "$ACCOUNT" "$CLIENTS" 1770

  act "install binary $BIN_PATH 0755" install_binary
  act "write unit $UNIT_PATH" write_unit
  act "write config $root/query/config.json $ACCOUNT 0600" write_config "$op_uid"
  echo "note: config.json is rewritten from these options on every install; hand edits are replaced"
  check_encryption
  act "enable and restart $UNIT_NAME" restart_service
  if [[ "$dry_run" -eq 0 ]]; then
    # Type=simple: restart returns before netmon-query has read its config.
    sleep 2
    if ! systemctl is-active --quiet "$UNIT_NAME"; then
      echo "install.sh: $UNIT_NAME did not stay up; see journalctl -u $UNIT_NAME" >&2
      exit 1
    fi
  fi
  if [[ "$dry_run" -eq 0 ]]; then
    echo "installed. Restart the agent (AGENT_FEED_CREDENTIAL=1) so it publishes the feed token, and log in again as $operator so the relay can reach $root/run/query.sock."
  fi
}

stop_service() {
  if [[ -e "$UNIT_PATH" ]]; then
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
  fi
}
remove_unit() {
  rm -f -- "$UNIT_PATH"
  systemctl daemon-reload
}
remove_binary() {
  rm -f -- "$BIN_PATH"
  rmdir -- "$BIN_DIR" 2>/dev/null || true
}
remove_root_if_empty() { rmdir -- "$root" 2>/dev/null || true; }
delete_user() { if has_user "$ACCOUNT"; then userdel "$ACCOUNT"; fi; }
delete_group() { if has_group "$1"; then groupdel "$1"; fi; }

do_uninstall() {
  safe_root
  require_root
  act "stop and disable $UNIT_NAME" stop_service
  # The data goes before the unit: the unit is the only record of a custom
  # root, so an uninstall stopped part way can be re-run and find it.
  # Only these four, by name: never the operator's own files.
  local sub
  for sub in query inbox run feed; do
    act "remove dir $root/$sub" rm -rf -- "${root:?}/$sub"
  done
  act "remove root dir if empty" remove_root_if_empty
  act "remove $UNIT_PATH" remove_unit
  act "remove $BIN_PATH" remove_binary
  act "delete user $ACCOUNT" delete_user
  act "delete group $ACCOUNT" delete_group "$ACCOUNT"
  act "delete group $CLIENTS" delete_group "$CLIENTS"
}

case "$mode" in
  install) do_install ;;
  uninstall) do_uninstall ;;
esac
