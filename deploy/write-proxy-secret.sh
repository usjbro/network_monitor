#!/usr/bin/env bash
# KAN-105: creates the relay proxy secret that Caddy sends to the relay as
# X-Relay-Proxy-Auth (deploy/Caddyfile), so a relay running with
# RELAY_CALLER_AUTH=1 can tell a request that passed mTLS from a local
# process claiming it did. 32 random bytes as 64 hex characters plus a
# newline, 0600, in a 0700 directory owned by you: the relay refuses the file
# otherwise (lib/relay-auth/token-file.ts).
#
# Never overwrites an existing secret. To rotate it, delete the file, run
# this again, then restart the relay and Caddy (deploy/README.md).
# The secret itself is never printed.
set -euo pipefail

SECRET_FILE="${RELAY_PROXY_SECRET_FILE:-$HOME/.network-monitor/relay-proxy-secret}"
case "$SECRET_FILE" in
  /*) ;;
  *) echo "RELAY_PROXY_SECRET_FILE must be an absolute path" >&2; exit 1 ;;
esac
SECRET_DIR="$(dirname "$SECRET_FILE")"

if [ ! -d "$SECRET_DIR" ]; then
  mkdir -p "$(dirname "$SECRET_DIR")"
  mkdir -m 700 "$SECRET_DIR"
fi
if [ -L "$SECRET_DIR" ]; then
  echo "$SECRET_DIR is a symlink; the relay needs a real directory" >&2
  exit 1
fi
# Mode and owner uid of $1. GNU stat first: GNU's -f means --file-system
# and would print a report before failing, while BSD/macOS stat rejects -c
# without printing anything.
mode_owner() {
  stat -c '%a %u' "$1" 2>/dev/null || stat -f '%Lp %u' "$1"
}

read -r DIR_MODE DIR_OWNER < <(mode_owner "$SECRET_DIR")
if [ "$DIR_MODE" != "700" ] || [ "$DIR_OWNER" != "$(id -u)" ]; then
  echo "$SECRET_DIR must be mode 0700 and owned by you (it is $DIR_MODE, owner uid $DIR_OWNER); fix it with: chmod 700 '$SECRET_DIR'" >&2
  exit 1
fi

# An existing secret is kept, but only if the relay would accept it.
if [ -e "$SECRET_FILE" ] || [ -L "$SECRET_FILE" ]; then
  if [ -L "$SECRET_FILE" ] || [ ! -f "$SECRET_FILE" ]; then
    echo "$SECRET_FILE is not a regular file; the relay will refuse it. Remove it and run this again." >&2
    exit 1
  fi
  read -r FILE_MODE FILE_OWNER < <(mode_owner "$SECRET_FILE")
  if [ "$FILE_MODE" != "600" ] || [ "$FILE_OWNER" != "$(id -u)" ]; then
    echo "$SECRET_FILE must be mode 0600 and owned by you (it is $FILE_MODE, owner uid $FILE_OWNER); fix it with: chmod 600 '$SECRET_FILE'" >&2
    exit 1
  fi
  # 64 lowercase hex characters and one newline: 65 bytes, one matching line.
  if [ "$(wc -c <"$SECRET_FILE" | tr -d ' ')" != "65" ] || ! grep -qxE '[0-9a-f]{64}' "$SECRET_FILE"; then
    echo "$SECRET_FILE is not 64 lowercase hex characters and a newline; the relay will refuse it. Remove it and run this again." >&2
    exit 1
  fi
  echo "Relay proxy secret already exists at $SECRET_FILE; kept it."
  exit 0
fi

# noclobber: fail rather than overwrite if the file appeared meanwhile.
(
  umask 077
  set -o noclobber
  openssl rand -hex 32 >"$SECRET_FILE"
)
echo "Wrote a new relay proxy secret to $SECRET_FILE (0600)."
