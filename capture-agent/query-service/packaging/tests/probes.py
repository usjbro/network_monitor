"""KAN-447: boundary probes shared by the Linux and macOS boundary.sh.

Read from stdin by `python3 - PROBE ARGS...`, because the sandboxed account
may not be able to read this file where the checkout lives. Each probe
prints one line and exits 0 when its expectation holds.

  read-denied PATH                 PATH can't be read (or listed)
  capture-denied                   an AF_PACKET socket can't be opened (Linux)
  feed TOKEN control-line-closes   a control line on the feed closes it
  feed TOKEN no-ack                the agent refuses a second feed connection
  query SOCKET                     prints the answer's status, or no-answer
  sandboxed PID                    the process is sandboxed (macOS)
  pcap OUT                         writes a one-frame pcap for the agent
  inbox-rw DIR                     creates, reads and deletes a file in DIR
  read-delete PATH                 reads PATH (someone else's) and deletes it
"""
import hashlib, hmac, json, os, secrets, socket, struct, sys, time


def read_denied(path):
    try:
        if os.path.isdir(path):
            os.listdir(path)
        else:
            open(path, "rb").read(1)
    except OSError as e:
        print("denied", e.__class__.__name__)
        return 0
    print("READABLE")
    return 1


def capture_denied():
    try:
        socket.socket(17, socket.SOCK_RAW, socket.htons(3))  # AF_PACKET
    except OSError as e:
        print("denied", e.__class__.__name__)
        return 0
    print("OPENED")
    return 1


def feed(token_path, expect):
    token = bytes.fromhex(open(token_path).read().strip())
    s = socket.create_connection(("127.0.0.1", 9990), timeout=3)
    f = s.makefile("rb")
    client = secrets.token_bytes(32)
    s.sendall(json.dumps({"type": "feed_hello", "nonce": client.hex()}).encode() + b"\n")
    challenge = json.loads(f.readline())
    agent = bytes.fromhex(challenge["nonce"])

    def proof(label):
        return hmac.new(token, label + client + agent, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(challenge["proof"], proof(b"network-monitor-feed-agent-v1")):
        print("AGENT-PROOF-WRONG")
        return 1
    s.sendall(json.dumps({"type": "feed_proof", "proof": proof(b"network-monitor-feed-client-v1")}).encode() + b"\n")
    ack = f.readline()
    if expect == "no-ack":
        print("no-ack" if ack == b"" else "GOT-ACK")
        return 0 if ack == b"" else 1
    if json.loads(ack).get("role") != "feed":
        print("NOT-FEED-ACK")
        return 1
    s.sendall(b'{"type":"pause"}\n')
    s.settimeout(2)
    try:
        while f.readline():
            pass
    except socket.timeout:
        print("STILL-OPEN")
        return 1
    print("closed")
    return 0


def query(path):
    now = int(time.time() * 1000)
    req = {"requestId": "boundary", "caller": "session",
           "query": {"kind": "coverage", "range": {"fromMs": now - 300000, "toMs": now}}}
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    # The service closes a refused peer's connection unread; with our request
    # already sent, that can show up as a reset rather than end of input.
    try:
        s.sendall(json.dumps(req).encode() + b"\n")
        line = s.makefile("rb").readline()
    except (ConnectionResetError, BrokenPipeError):
        line = b""
    print(json.loads(line).get("status") if line else "no-answer")
    return 0


def sandboxed(pid):
    import ctypes
    lib = ctypes.CDLL("/usr/lib/libSystem.dylib")
    lib.sandbox_check.restype = ctypes.c_int
    lib.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    result = lib.sandbox_check(int(pid), None, 0)
    print("sandboxed" if result == 1 else "NOT-SANDBOXED (%d)" % result)
    return 0 if result == 1 else 1


def pcap(out_path):
    eth = bytes.fromhex("020000000002" "020000000001" "0800")
    udp_payload = b"boundary"
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(udp_payload), 0) + udp_payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
    frame = eth + ip + udp
    with open(out_path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        out.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame)
    return 0


def inbox_rw(directory):
    """KAN-327: the service can take a handed-over capture file: read it,
    and delete a refused one."""
    path = os.path.join(directory, "boundary-probe-%d.tmp" % os.getpid())
    try:
        with open(path, "xb") as out:
            out.write(b"probe")
        with open(path, "rb") as f:
            ok = f.read() == b"probe"
        os.remove(path)
    except OSError as e:
        print("DENIED", e.__class__.__name__)
        return 1
    print("inbox usable" if ok else "READ-MISMATCH")
    return 0 if ok else 1


def read_delete(path):
    """KAN-327: the service reads a handover file the operator owns
    (group netmon-clients, 0640) and can delete it."""
    try:
        with open(path, "rb") as f:
            f.read(1)
        os.remove(path)
    except OSError as e:
        print("DENIED", e.__class__.__name__)
        return 1
    print("read and deleted")
    return 0


PROBES = {"inbox-rw": inbox_rw, "read-delete": read_delete, "read-denied": read_denied, "capture-denied": capture_denied, "feed": feed,
          "query": query, "sandboxed": sandboxed, "pcap": pcap}

if __name__ == "__main__":
    sys.exit(PROBES[sys.argv[1]](*sys.argv[2:]))
