#!/usr/bin/env bash
# KAN-447 stage 4: installs netmon-query for real on a Linux CI runner and
# proves the account boundary, then uninstalls and checks nothing is left.
#
#   boundary.sh install-and-probe     run as the runner user (uses sudo)
#   boundary.sh uninstall-and-check
#
# sudo is used only to install, uninstall, read root-owned state for checks,
# and START probes. Every probe process runs as the netmon-query account,
# inside the installed unit's own sandbox properties (systemd-run), or as an
# ordinary user; none runs as root. Each check prints PASS or FAIL; the
# script exits non-zero if any check failed.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# BOUNDARY_INSTALLER replaces the installer only to show the probes fail
# without an install (the plan's negative run); CI never sets it otherwise.
installer="${BOUNDARY_INSTALLER:-$here/../install.sh}"
crate="$(cd "$here/../../../.." && pwd)" # capture-agent/, the workspace with target/
root=/var/lib/network-monitor
unit=/etc/systemd/system/netmon-query.service
state="${RUNNER_TEMP:-/tmp}/netmon-boundary"
other=netmon-boundary-other
key_dir=/opt/netmon-boundary
control_token="$HOME/.network-monitor/agent-control-token"

failures=0
pass() { echo "PASS $1"; }
fail() {
  echo "FAIL $1: $2"
  failures=$((failures + 1))
}
finish() {
  if [[ "$failures" -gt 0 ]]; then
    echo "boundary: $failures check(s) failed"
    exit 1
  fi
  echo "boundary: ok"
}

# as_account ARGS...: runs `python3 - ARGS` as netmon-query with every
# [Service] sandbox property of the installed unit; the probe comes on stdin.
as_account() {
  local props=() line
  while IFS= read -r line; do
    case "$line" in
      ExecStart=* | Type=* | Restart* | UMask=* | Environment=*) ;;
      *=*) props+=(-p "$line") ;;
    esac
  done < <(sed -n '/^\[Service\]/,/^\[/p' "$unit" | grep -v '^\[' | grep -v '^#' | grep -v '^$')
  sudo systemd-run --quiet --wait --pipe --collect "${props[@]}" -- python3 - "$@"
}

# The probes. Each prints one word and exits 0 when the expectation holds.
read -r -d '' READ_DENIED <<'PY'
import os, sys
path = sys.argv[1]
try:
    if os.path.isdir(path):
        os.listdir(path)
    else:
        open(path, "rb").read(1)
except OSError as e:
    print("denied", e.__class__.__name__)
    sys.exit(0)
print("READABLE")
sys.exit(1)
PY

read -r -d '' CAPTURE_DENIED <<'PY'
import socket, sys
try:
    socket.socket(17, socket.SOCK_RAW, socket.htons(3))  # AF_PACKET
except OSError as e:
    print("denied", e.__class__.__name__)
    sys.exit(0)
print("OPENED")
sys.exit(1)
PY

# argv: token path, expect ("control-line-closes" | "no-ack").
read -r -d '' FEED_PROBE <<'PY'
import hashlib, hmac, json, secrets, socket, sys
token = bytes.fromhex(open(sys.argv[1]).read().strip())
expect = sys.argv[2]
s = socket.create_connection(("127.0.0.1", 9990), timeout=3)
f = s.makefile("rb")
client = secrets.token_bytes(32)
s.sendall(json.dumps({"type": "feed_hello", "nonce": client.hex()}).encode() + b"\n")
challenge = json.loads(f.readline())
agent = bytes.fromhex(challenge["nonce"])
def proof(label):
    return hmac.new(token, label + client + agent, hashlib.sha256).hexdigest()
if not hmac.compare_digest(challenge["proof"], proof(b"network-monitor-feed-agent-v1")):
    print("AGENT-PROOF-WRONG"); sys.exit(1)
s.sendall(json.dumps({"type": "feed_proof", "proof": proof(b"network-monitor-feed-client-v1")}).encode() + b"\n")
ack = f.readline()
if expect == "no-ack":
    print("no-ack" if ack == b"" else "GOT-ACK"); sys.exit(0 if ack == b"" else 1)
if json.loads(ack).get("role") != "feed":
    print("NOT-FEED-ACK"); sys.exit(1)
s.sendall(b'{"type":"pause"}\n')
s.settimeout(2)
try:
    while f.readline():
        pass
except socket.timeout:
    print("STILL-OPEN"); sys.exit(1)
print("closed")
PY

# argv: socket path. Prints the answer's status, or "no-answer".
read -r -d '' QUERY_PROBE <<'PY'
import json, socket, sys, time
now = int(time.time() * 1000)
req = {"requestId": "boundary", "caller": "session",
       "query": {"kind": "coverage", "range": {"fromMs": now - 300000, "toMs": now}}}
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect(sys.argv[1])
# The service closes a refused peer's connection unread; with our request
# already sent, Linux reports that as a reset rather than end of input.
try:
    s.sendall(json.dumps(req).encode() + b"\n")
    line = s.makefile("rb").readline()
except (ConnectionResetError, BrokenPipeError):
    line = b""
print(json.loads(line).get("status") if line else "no-answer")
PY

write_pcap() {
  python3 - "$1" <<'PY'
import struct, sys
eth = bytes.fromhex("020000000002" "020000000001" "0800")
udp_payload = b"boundary"
udp = struct.pack("!HHHH", 40000, 53, 8 + len(udp_payload), 0) + udp_payload
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                 bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
frame = eth + ip + udp
with open(sys.argv[1], "wb") as out:
    out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    out.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame)
PY
}

stop_agent() {
  if [[ -f "$state/agent.pid" ]]; then
    kill "$(cat "$state/agent.pid")" 2>/dev/null || true
    rm -f "$state/agent.pid"
  fi
}

install_and_probe() {
  mkdir -p "$state"
  trap stop_agent EXIT

  # Fixtures: a runner-owned 0600 key outside /tmp (PrivateTmp would hide
  # it) and a third user who may reach the socket file but isn't relayUid.
  sudo install -d -m 0755 "$key_dir"
  sudo install -m 0600 -o "$USER" -g "$(id -gn)" /dev/null "$key_dir/server.key"
  echo "fixture key material" >"$key_dir/server.key"
  getent passwd "$other" >/dev/null ||
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$other"

  local bin="$crate/target/release/netmon-query"
  sudo bash "$installer" --operator "$USER" --binary "$bin" || fail install "first install failed"
  # A compromised account swaps config.json for a symlink to a root-owned
  # file; the root re-install must replace the link, never write through it.
  sudo install -m 0644 /dev/null "$key_dir/victim"
  echo victim | sudo tee "$key_dir/victim" >/dev/null
  sudo -u netmon-query ln -sfn "$key_dir/victim" "$root/query/config.json"
  sudo bash "$installer" --operator "$USER" --binary "$bin" --tier office || fail install "second install failed"
  if [[ "$(cat "$key_dir/victim")" = victim ]] && sudo test -f "$root/query/config.json" && ! sudo test -L "$root/query/config.json"; then
    pass config-symlink-not-followed
  else
    fail config-symlink-not-followed "victim now: $(cat "$key_dir/victim")"
  fi
  sudo usermod -aG netmon-clients "$other"

  if [[ "$(systemctl show -p MemoryMax --value netmon-query)" = 536870912 ]] &&
    sudo grep -q '"tier":"office"' "$root/query/config.json"; then
    pass rerun-converges
  else
    fail rerun-converges "MemoryMax=$(systemctl show -p MemoryMax --value netmon-query), config=$(sudo cat "$root/query/config.json" 2>&1)"
  fi

  local layout ok=1 entry path want got
  layout="query netmon-query:netmon-query:700
run netmon-query:netmon-clients:2750
feed $USER:netmon-query:2750
inbox netmon-query:netmon-clients:1770"
  while read -r path want; do
    got="$(stat -c '%U:%G:%a' "$root/$path" 2>&1)"
    if [[ "$got" != "$want" ]]; then
      ok=0
      entry="$path is $got, want $want"
    fi
  done <<<"$layout"
  if [[ "$ok" -eq 1 ]]; then pass layout; else fail layout "$entry"; fi

  # The agent, as the operator, replaying one frame with the feed on.
  install -d -m 0700 "$HOME/.network-monitor"
  write_pcap "$state/one.pcap"
  AGENT_TOKEN_FILE="$control_token" AGENT_FEED_CREDENTIAL=1 \
    REPLAY_FILE="$state/one.pcap" REPLAY_SPEED=fast REPLAY_LOCAL_ADDRS=192.0.2.1 \
    "$crate/target/release/capture-agent" >"$state/agent.log" 2>&1 &
  echo $! >"$state/agent.pid"
  local i
  for i in $(seq 1 50); do
    [[ -e "$root/feed/agent-feed-token" ]] && [[ -e "$control_token" ]] && break
    sleep 0.2
  done
  [[ -e "$root/feed/agent-feed-token" ]] || fail agent-started "no feed token; agent log: $(cat "$state/agent.log")"

  # Denials. Each target is first shown to exist and be readable by its
  # owner, so a probe can't pass because the file simply isn't there.
  local name target
  for name in no-control-token no-home no-tls-key; do
    case "$name" in
      no-control-token) target=$control_token ;;
      no-home) target=$HOME ;;
      no-tls-key) target=$key_dir/server.key ;;
    esac
    if ! { [[ -e "$target" ]] && { [[ -d "$target" ]] && ls "$target" >/dev/null || head -c1 "$target" >/dev/null; }; }; then
      fail "$name" "$target isn't readable by its owner, so the probe proves nothing"
      continue
    fi
    if as_account "$target" <<<"$READ_DENIED"; then pass "$name"; else fail "$name" "the account read $target in the sandbox"; fi
  done
  for target in "$control_token" "$key_dir/server.key"; do
    if (cd / && sudo -u netmon-query python3 - "$target" <<<"$READ_DENIED") >/dev/null; then
      pass "no-read-by-permissions $target"
    else
      fail "no-read-by-permissions" "the account read $target without the sandbox"
    fi
  done
  if as_account <<<"$CAPTURE_DENIED"; then pass no-capture-device; else fail no-capture-device "the account opened AF_PACKET"; fi

  # A control line on the feed closes it (service stopped: the feed slot is free).
  sudo systemctl stop netmon-query
  if as_account "$root/feed/agent-feed-token" control-line-closes <<<"$FEED_PROBE"; then
    pass feed-control-line-closes
  else
    fail feed-control-line-closes "see the probe output above"
  fi

  # The service takes the one feed slot.
  local since
  since="$(date +%s)"
  sudo systemctl start netmon-query
  local held=0
  for i in $(seq 1 15); do
    sleep 1
    if as_account "$root/feed/agent-feed-token" no-ack <<<"$FEED_PROBE" >/dev/null 2>&1; then
      held=1
      break
    fi
  done
  if [[ "$held" -eq 1 ]] && ! sudo journalctl -u netmon-query --since "@$since" --no-pager | grep -q "feed unavailable"; then
    pass service-holds-feed
  else
    fail service-holds-feed "journal: $(sudo journalctl -u netmon-query --since "@$since" --no-pager | tail -5)"
  fi

  # The socket: the relay's UID gets answers, another user doesn't.
  local status
  status="$(sudo -u "$USER" python3 - "$root/run/query.sock" <<<"$QUERY_PROBE" 2>&1)"
  case "$status" in
    complete | partial) pass relay-uid-answered ;;
    *) fail relay-uid-answered "got: $status" ;;
  esac
  status="$(cd / && sudo -u "$other" python3 - "$root/run/query.sock" <<<"$QUERY_PROBE" 2>&1)"
  if [[ "$status" = no-answer ]] &&
    sudo journalctl -u netmon-query --since "@$since" --no-pager | grep -q "refused a query socket peer that isn't relayUid"; then
    pass wrong-uid-refused
  else
    fail wrong-uid-refused "got: $status"
  fi

  stop_agent
  finish
}

uninstall_and_check() {
  mkdir -p "$HOME/.network-monitor"
  echo kept >"$HOME/.network-monitor/boundary-marker"
  sudo bash "$installer" --uninstall || fail uninstall "uninstaller failed"

  local left=""
  getent passwd netmon-query >/dev/null && left="$left user"
  getent group netmon-query >/dev/null && left="$left group:netmon-query"
  getent group netmon-clients >/dev/null && left="$left group:netmon-clients"
  [[ -e "$unit" ]] && left="$left unit"
  [[ -e /usr/local/lib/network-monitor/netmon-query ]] && left="$left binary"
  systemctl cat netmon-query >/dev/null 2>&1 && left="$left systemd-knows-unit"
  local sub
  for sub in query inbox run feed; do
    [[ -e "$root/$sub" ]] && left="$left $root/$sub"
  done
  if [[ -z "$left" ]]; then pass nothing-left; else fail nothing-left "still there:$left"; fi
  if [[ "$(cat "$HOME/.network-monitor/boundary-marker" 2>/dev/null)" = kept ]]; then
    pass operator-files-kept
  else
    fail operator-files-kept "~/.network-monitor/boundary-marker is gone"
  fi

  rm -f "$HOME/.network-monitor/boundary-marker"
  getent passwd "$other" >/dev/null && sudo userdel "$other"
  sudo rm -rf "$key_dir"
  finish
}

case "${1:-}" in
  install-and-probe) install_and_probe ;;
  uninstall-and-check) uninstall_and_check ;;
  *)
    echo "usage: boundary.sh install-and-probe | uninstall-and-check" >&2
    exit 2
    ;;
esac
