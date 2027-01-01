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
# NETMON_QUERY_BIN_DIR exists for render.sh's dry runs only, like
# NETMON_QUERY_PLIST_PATH below.
readonly BIN_DIR=${NETMON_QUERY_BIN_DIR:-/usr/local/lib/network-monitor}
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
# the plist's XML, the profile's strings or its sed rendering are not.
validate_root_macos() {
  [[ "$(basename "$1")" = NetworkMonitor ]] || return 1
  case "$1" in
    /) return 1 ;;
    /*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    */ | *//* | *..* | *"	"* | *"
"* | *[\<\>\&\"\'\\\|]*) return 1 ;;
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

# render_profile: the sandbox profile, with read-metadata for the root and
# each of its parents (the root has no quotes or backslashes).
render_profile() {
  local d=$root lits=""
  while :; do
    lits="$lits (literal \"$d\")"
    [[ "$d" = / ]] && break
    d="$(dirname "$d")"
  done
  sed "s|^@@ANCESTORS@@\$|(allow file-read-metadata$lits)|" "$here/netmon-query.sb"
}

case "$mode" in
  print-plist)
    render_plist
    exit 0
    ;;
  print-profile)
    render_profile
    exit 0
    ;;
  print-config)
    is_decimal "$relay_uid" || bad "--print-config needs --relay-uid N"
    render_config "$relay_uid"
    exit 0
    ;;
esac

# --- install, uninstall and dry run -----------------------------------------

has_user() { dscl . -read "/Users/$1" >/dev/null 2>&1; }
has_group() { dscl . -read "/Groups/$1" >/dev/null 2>&1; }

# free_id: the lowest ID in 400-499 that no local user or group uses (macOS
# keeps IDs below 500 for hidden system accounts).
free_id() {
  local used id
  used="$({ dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{print $NF}')"
  for ((id = 400; id < 500; id++)); do
    if ! grep -qx "$id" <<<"$used"; then
      echo "$id"
      return 0
    fi
  done
  echo "install.sh: no free ID in 400-499" >&2
  exit 1
}

create_group() {
  local gid
  gid="$(free_id)"
  dscl . -create "/Groups/$1"
  dscl . -create "/Groups/$1" PrimaryGroupID "$gid"
  dscl . -create "/Groups/$1" RealName "$2"
  dscl . -create "/Groups/$1" Password '*'
}

create_user() {
  local uid gid
  uid="$(free_id)"
  gid="$(dscl . -read "/Groups/$GROUP" PrimaryGroupID | awk '{print $2}')"
  is_decimal "$gid" || { echo "install.sh: cannot read the $GROUP group's ID" >&2; exit 1; }
  dscl . -create "/Users/$ACCOUNT"
  dscl . -create "/Users/$ACCOUNT" UniqueID "$uid"
  dscl . -create "/Users/$ACCOUNT" PrimaryGroupID "$gid"
  dscl . -create "/Users/$ACCOUNT" UserShell /usr/bin/false
  dscl . -create "/Users/$ACCOUNT" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$ACCOUNT" RealName "Network Monitor query service"
  dscl . -create "/Users/$ACCOUNT" Password '*'
  dscl . -create "/Users/$ACCOUNT" IsHidden 1
}

in_clients() { dsmemberutil checkmembership -U "$1" -G "$CLIENTS" 2>/dev/null | grep -q "is a member"; }

install_binary() {
  install -d -m 0755 -o root -g wheel "$BIN_DIR"
  install -m 0755 -o root -g wheel "$binary" "$BIN_PATH"
  local tmp
  tmp="$(mktemp)"
  render_profile >"$tmp"
  install -m 0644 -o root -g wheel "$tmp" "$PROFILE_PATH"
  rm -f -- "$tmp"
}

# The log folder is root's, so the account can write its log but can't
# replace the file with a link. launchd opens the file as the account for
# reading and writing (a write-only file fails the job with EX_CONFIG), so
# its group, which holds only the account, gets both.
prepare_log() {
  ensure_dir "$LOG_DIR" root wheel 0755
  if [[ -L "$LOG_PATH" ]] || { [[ -e "$LOG_PATH" ]] && [[ ! -f "$LOG_PATH" ]]; }; then
    echo "install.sh: $LOG_PATH is not a plain file; refusing" >&2
    exit 1
  fi
  touch -- "$LOG_PATH"
  chown -- root:"$GROUP" "$LOG_PATH"
  chmod -- 0660 "$LOG_PATH"
}

# Written by root into a temporary file in the root-owned root folder, then
# renamed into query/ with rename(2): that replaces a symlink the account
# put there instead of following it, and fails on a directory. No process
# runs as the account while root's terminal is attached.
write_config() {
  local tmp
  tmp="$(mktemp "$root/.config.json.XXXXXX")"
  render_config "$1" >"$tmp"
  chown -- "$ACCOUNT:$GROUP" "$tmp"
  chmod -- 0600 "$tmp"
  perl -e 'rename($ARGV[0], $ARGV[1]) or die "$!\n"' "$tmp" "$root/query/config.json" ||
    { rm -f -- "$tmp"; echo "install.sh: could not write $root/query/config.json" >&2; exit 1; }
}

write_plist() {
  local tmp
  tmp="$(mktemp)"
  render_plist >"$tmp"
  install -m 0644 -o root -g wheel "$tmp" "$PLIST_PATH"
  rm -f -- "$tmp"
}

restart_service() {
  launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
  launchctl bootstrap system "$PLIST_PATH"
}

# Warns, never fails, when FileVault is off.
check_encryption() {
  if ! fdesetup status 2>/dev/null | grep -q "FileVault is On"; then
    echo "warning: FileVault is not on; stored history is readable by anyone with the disk"
  fi
}

# safe_system_paths: the binary, profile and log folders, and the launchd
# folder, are root's all the way up, with no links (Homebrew may own
# /usr/local on Intel Macs). Otherwise their owner could swap the binary or
# the sandbox profile the daemon runs.
safe_system_paths() {
  check_path "$BIN_DIR" no-links
  check_path "$LOG_DIR" no-links
  if [[ -z "${NETMON_QUERY_PLIST_PATH:-}" ]]; then
    check_path "$(dirname "$PLIST_PATH")" no-links
  fi
}

do_install() {
  [[ -n "$operator" ]] || bad "--operator USER is required: the user the agent and the relay run as"
  local op_uid
  op_uid="$(id -u "$operator" 2>/dev/null)" || bad "no such user: $operator"
  [[ "$op_uid" -ne 0 ]] || bad "--operator must not be root: the agent and the relay run as an ordinary user"
  [[ -n "$binary" ]] || binary="$(cd "$here/../../.." && pwd)/target/release/netmon-query"
  [[ -f "$binary" ]] && [[ -x "$binary" ]] || bad "no netmon-query binary at $binary (build it, or pass --binary)"
  safe_root
  safe_system_paths
  require_root

  local g
  for g in "$GROUP" "$CLIENTS"; do
    if has_group "$g"; then
      echo "ok group $g"
    else
      act "create group $g" create_group "$g" "Network Monitor ($g)"
    fi
  done
  if has_user "$ACCOUNT"; then
    echo "ok user $ACCOUNT"
  else
    act "create user $ACCOUNT (hidden, no login, no home)" create_user
  fi
  if in_clients "$operator"; then
    echo "ok $operator in $CLIENTS"
  else
    act "add $operator to $CLIENTS" dseditgroup -o edit -a "$operator" -t user "$CLIENTS"
  fi
  # KAN-327: the relay's handover files in inbox/ are the operator's, group
  # $CLIENTS, 0640. The service reads them through this group; it grants
  # nothing else (run/ is the service's own).
  if in_clients "$ACCOUNT"; then
    echo "ok $ACCOUNT in $CLIENTS"
  else
    act "add $ACCOUNT to $CLIENTS" dseditgroup -o edit -a "$ACCOUNT" -t user "$CLIENTS"
  fi

  act "dir $root root:wheel 0755" ensure_dir "$root" root wheel 0755
  act "dir $root/query $ACCOUNT:$GROUP 0700" ensure_dir "$root/query" "$ACCOUNT" "$GROUP" 0700
  act "dir $root/run $ACCOUNT:$CLIENTS 2750" ensure_dir "$root/run" "$ACCOUNT" "$CLIENTS" 2750
  act "dir $root/feed $operator:$GROUP 2750" ensure_dir "$root/feed" "$operator" "$GROUP" 2750
  act "dir $root/inbox $ACCOUNT:$CLIENTS 1770" ensure_dir "$root/inbox" "$ACCOUNT" "$CLIENTS" 1770

  act "install binary $BIN_PATH 0755, profile $PROFILE_PATH 0644" install_binary
  act "log $LOG_PATH root:$GROUP 0660" prepare_log
  act "write config $root/query/config.json $ACCOUNT 0600" write_config "$op_uid"
  echo "note: config.json is rewritten from these options on every install; hand edits are replaced"
  act "write plist $PLIST_PATH" write_plist
  check_encryption
  act "restart $LABEL" restart_service
  if [[ "$dry_run" -eq 0 ]]; then
    sleep 2
    if ! launchctl print "system/$LABEL" 2>/dev/null | grep -q "state = running"; then
      echo "install.sh: $LABEL did not stay up; see $LOG_PATH and launchd's view:" >&2
      launchctl print "system/$LABEL" 2>&1 | grep -E "state =|last exit|reason" >&2 || true
      exit 1
    fi
    echo "installed. Restart the agent (AGENT_FEED_CREDENTIAL=1) so it publishes the feed token, and log in again as $operator so the relay can reach $root/run/query.sock."
  fi
}

stop_service() { launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true; }
remove_root_if_empty() { rmdir -- "$root" 2>/dev/null || true; }
remove_binary() {
  rm -f -- "$BIN_PATH" "$PROFILE_PATH"
  rmdir -- "$BIN_DIR" 2>/dev/null || true
}
delete_user() { if has_user "$ACCOUNT"; then dscl . -delete "/Users/$ACCOUNT"; fi; }
delete_group() { if has_group "$1"; then dscl . -delete "/Groups/$1"; fi; }

do_uninstall() {
  safe_root
  safe_system_paths
  require_root
  act "stop $LABEL" stop_service
  # The data goes before the plist: the plist is the only record of a
  # custom root, so an uninstall stopped part way can be re-run and find it.
  local sub
  for sub in query inbox run feed; do
    act "remove dir $root/$sub" rm -rf -- "${root:?}/$sub"
  done
  act "remove root dir if empty" remove_root_if_empty
  act "remove $PLIST_PATH" rm -f -- "$PLIST_PATH"
  act "remove $BIN_PATH and $PROFILE_PATH" remove_binary
  act "remove $LOG_DIR" rm -rf -- "$LOG_DIR"
  act "delete user $ACCOUNT" delete_user
  act "delete group $GROUP" delete_group "$GROUP"
  act "delete group $CLIENTS" delete_group "$CLIENTS"
}

case "$mode" in
  install) do_install ;;
  uninstall) do_uninstall ;;
esac
