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

if [ -e "$SECRET_FILE" ] || [ -L "$SECRET_FILE" ]; then
  echo "Relay proxy secret already exists at $SECRET_FILE; kept it."
  exit 0
fi

if [ ! -d "$SECRET_DIR" ]; then
  mkdir -p "$(dirname "$SECRET_DIR")"
  mkdir -m 700 "$SECRET_DIR"
fi
if [ -L "$SECRET_DIR" ]; then
  echo "$SECRET_DIR is a symlink; the relay needs a real directory" >&2
  exit 1
fi
# stat -f is BSD/macOS, stat -c is GNU/Linux.
read -r DIR_MODE DIR_OWNER < <(stat -f '%Lp %u' "$SECRET_DIR" 2>/dev/null || stat -c '%a %u' "$SECRET_DIR")
if [ "$DIR_MODE" != "700" ] || [ "$DIR_OWNER" != "$(id -u)" ]; then
  echo "$SECRET_DIR must be mode 0700 and owned by you (it is $DIR_MODE, owner uid $DIR_OWNER); fix it with: chmod 700 '$SECRET_DIR'" >&2
  exit 1
fi

# noclobber: fail rather than overwrite if the file appeared meanwhile.
(
  umask 077
  set -o noclobber
  openssl rand -hex 32 >"$SECRET_FILE"
)
echo "Wrote a new relay proxy secret to $SECRET_FILE (0600)."
