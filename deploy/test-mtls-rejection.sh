#!/usr/bin/env bash
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="${CADDY_CERT_DIR:-$DEPLOY_DIR/certs}"
ADDR="${CADDY_LISTEN_ADDR:-localhost:8443}"

# Check 3 mints a throwaway cert + key. A private directory (rather than
# two `mktemp` files) keeps them off a world-readable path and makes
# cleanup a single unconditional rm -rf, so nothing outlives this run --
# including on an early `set -e` exit or a Ctrl+C.
TMPDIR_IMPOSTOR="$(mktemp -d -t osinetstriker-mtls)"
trap 'rm -rf "$TMPDIR_IMPOSTOR"' EXIT INT TERM
IMPOSTOR_CERT="$TMPDIR_IMPOSTOR/untrusted-client.pem"
IMPOSTOR_KEY="$TMPDIR_IMPOSTOR/untrusted-client-key.pem"

fail() { echo "FAIL: $1" >&2; exit 1; }

echo "1/7: connecting with NO client certificate (must be rejected)..."
if curl -sk --max-time 5 "https://$ADDR/" -o /dev/null; then
  fail "connection without a client cert succeeded -- mTLS is NOT enforced"
fi
echo "  OK: rejected as expected"

CLIENT_CERT="$(ls "$CERTS_DIR"/client-*.pem 2>/dev/null | grep -v -- '-key.pem' | head -1 || true)"
[ -n "$CLIENT_CERT" ] || fail "no client cert found in $CERTS_DIR -- run deploy/setup-ca.sh first"
CLIENT_KEY="${CLIENT_CERT%.pem}-key.pem"

echo "2/7: connecting WITH a valid client certificate (must succeed)..."
if ! STATUS="$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' \
  --cert "$CLIENT_CERT" --key "$CLIENT_KEY" \
  "https://$ADDR/")"; then
  fail "connection WITH a valid client cert failed at the transport/TLS layer"
fi
[ "$STATUS" = "200" ] || fail "connection WITH a valid client cert returned HTTP $STATUS, expected 200"
echo "  OK: accepted as expected (HTTP 200)"

# Checks 1 and 2 together only prove "a cert is required" -- they pass
# just as happily against `client_auth { mode require }`, which demands a
# certificate but never verifies who signed it, and would therefore accept
# ANY self-signed cert an attacker on the LAN generated for themselves.
# This check is what distinguishes require from require_and_verify.
echo "3/7: connecting with an UNTRUSTED self-signed client certificate (must be rejected)..."
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$IMPOSTOR_KEY" -out "$IMPOSTOR_CERT" \
  -days 1 -subj "/CN=untrusted-imposter" 2>/dev/null \
  || fail "could not mint the throwaway untrusted client cert (openssl failed)"
if curl -sk --max-time 5 --cert "$IMPOSTOR_CERT" --key "$IMPOSTOR_KEY" \
  "https://$ADDR/" -o /dev/null; then
  fail "connection with a client cert NOT signed by the trusted CA succeeded -- Caddy is requiring a cert but not verifying its issuer (check that client_auth uses mode require_and_verify, with trusted_ca_cert_file set)"
fi
echo "  OK: rejected as expected"

# KAN-105: Caddy's admin API would let any local user rewrite its config,
# and so pass for this front door; the Caddyfile turns it off.
echo "admin: Caddy's admin API on 127.0.0.1:2019 must be off..."
if curl -s --max-time 3 -o /dev/null "http://127.0.0.1:2019/config/"; then
  fail "something answers on 127.0.0.1:2019 -- Caddy's admin API must be off (admin off in deploy/Caddyfile)"
fi
echo "  OK: nothing listening"

# Checks 4-7 (KAN-105 Task 5, KAN-402): with RELAY_CALLER_AUTH=1 the relay trusts a
# proxied request only when it carries Caddy's proxy secret. /api/stream
# never closes, so these read just the response headers: curl exits 28 at
# --max-time once they have arrived, which counts as success here.
RELAY_URL="http://127.0.0.1:${RELAY_PORT:-3000}"
HEADERS="$TMPDIR_IMPOSTOR/headers"

# Prints the status code of the first response in $HEADERS; fails unless a
# status line arrived.
stream_status() {
  : >"$HEADERS"
  local rc=0
  curl -s -D "$HEADERS" -o /dev/null --max-time 3 "$@" || rc=$?
  [ "$rc" = 0 ] || [ "$rc" = 28 ] || return 1
  awk 'NR == 1 && /^HTTP\// { print $2; found = 1 } END { exit !found }' "$HEADERS"
}

is_event_stream() {
  grep -qi '^content-type: *text/event-stream' "$HEADERS"
}

PROBE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X POST "$RELAY_URL/api/session/exchange" || true)"
if [ "$PROBE" = "404" ]; then
  echo "SKIP: relay not running with RELAY_CALLER_AUTH=1 (checks 4-7)"
  echo
  echo "mTLS verification passed: rejects missing and untrusted certs, accepts a valid one."
  exit 0
fi
[ "$PROBE" != "000" ] || fail "relay not reachable at $RELAY_URL (set RELAY_PORT if it isn't 3000)"
[ "$PROBE" != "503" ] || fail "the relay's caller auth is unavailable (HTTP 503): check the relay's log for an unsafe RELAY_TOKEN_FILE or RELAY_PROXY_SECRET_FILE"

echo "4/7: valid client certificate with a forged X-Relay-Proxy-Auth (Caddy must overwrite it)..."
STATUS="$(stream_status -k --cert "$CLIENT_CERT" --key "$CLIENT_KEY" \
  -H 'X-Relay-Proxy-Auth: forged' "https://$ADDR/api/stream")" \
  || fail "no response headers from /api/stream through Caddy"
[ "$STATUS" = "200" ] && is_event_stream \
  || fail "/api/stream through Caddy returned HTTP $STATUS, expected 200 text/event-stream -- is Caddy started with RELAY_PROXY_SECRET, matching the relay's RELAY_PROXY_SECRET_FILE?"
echo "  OK: accepted (HTTP 200, text/event-stream)"

echo "5/7: straight to the relay with a forged X-Mtls-Verified (must be refused)..."
STATUS="$(stream_status -H 'X-Mtls-Verified: true' "$RELAY_URL/api/stream")" \
  || fail "no response headers from $RELAY_URL/api/stream"
[ "$STATUS" = "401" ] || fail "a forged X-Mtls-Verified got HTTP $STATUS from the relay, expected 401"
echo "  OK: refused (HTTP 401)"

echo "6/7: straight to the relay with the relay token (must succeed)..."
RELAY_TOKEN_PATH="${RELAY_TOKEN_FILE:-$HOME/.network-monitor/relay-token}"
[ -r "$RELAY_TOKEN_PATH" ] || fail "cannot read the relay token at $RELAY_TOKEN_PATH (set RELAY_TOKEN_FILE as the relay has it)"
# The token goes to curl on stdin, never on its command line.
STATUS="$(printf 'Authorization: Bearer %s\n' "$(tr -d '\n' <"$RELAY_TOKEN_PATH")" \
  | stream_status -H @- "$RELAY_URL/api/stream")" \
  || fail "no response headers from $RELAY_URL/api/stream"
[ "$STATUS" = "200" ] && is_event_stream \
  || fail "the relay token got HTTP $STATUS from the relay, expected 200 text/event-stream"
echo "  OK: accepted (HTTP 200, text/event-stream)"

# KAN-402: Caddy must replace a client's X-Mtls-Subject with the verified
# certificate's subject. The forged value here is 600 bytes, over the
# relay's 512-byte limit, so a relay that received it answers 400; one that
# received Caddy's subject accepts the control (200, or 503 with no agent).
# cancel_scan of a job that can't exist changes nothing on the agent.
echo "7/7: valid client certificate with a forged X-Mtls-Subject (Caddy must overwrite it)..."
FORGED_SUBJECT="$(printf 'x%.0s' $(seq 1 600))"
STATUS="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -k --cert "$CLIENT_CERT" --key "$CLIENT_KEY" \
  -H "X-Mtls-Subject: $FORGED_SUBJECT" -H 'Sec-Fetch-Site: same-origin' -H 'Content-Type: application/json' \
  -X POST --data '{"type":"cancel_scan","id":"sj-0-0"}' "https://$ADDR/api/control" || true)"
[ "$STATUS" = "200" ] || [ "$STATUS" = "503" ] \
  || fail "/api/control through Caddy returned HTTP $STATUS for a forged X-Mtls-Subject, expected 200 or 503 (400 means Caddy passed the client's header through)"
echo "  OK: accepted with Caddy's subject (HTTP $STATUS)"

echo
echo "mTLS and relay caller auth verification passed: rejects missing and untrusted certs, accepts a valid one; Caddy's proxy secret and certificate subject override forged ones, and the relay refuses a forged X-Mtls-Verified."
