# KAN-447: helpers shared by the Linux and macOS installers (sourced, not
# run). They read the installer's globals: root, tier, cap_bytes, dry_run.
# Both installers are bash, and the macOS one runs under macOS's bash 3.2.

bad() {
  echo "install.sh: $*" >&2
  exit 2
}

is_decimal() {
  case "$1" in
    "" | *[!0-9]*) return 1 ;;
  esac
  return 0
}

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

render_config() {
  if [[ -n "$cap_bytes" ]]; then
    printf '{"tier":"%s","capBytes":%s,"relayUid":%s}\n' "$tier" "$cap_bytes" "$1"
  else
    printf '{"tier":"%s","relayUid":%s}\n' "$tier" "$1"
  fi
}

# act LINE COMMAND...: prints LINE, then runs COMMAND unless this is a dry run.
act() {
  echo "$1"
  shift
  if [[ "$dry_run" -eq 0 ]]; then
    "$@"
  fi
}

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

require_root() {
  if [[ "$dry_run" -eq 0 ]] && [[ "$(id -u)" -ne 0 ]]; then
    echo "install.sh: run with sudo" >&2
    exit 1
  fi
}
