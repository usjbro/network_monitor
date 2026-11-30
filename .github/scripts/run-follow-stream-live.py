#!/usr/bin/env python3
"""Run the ignored real-agent recapture test against an isolated Next process.

The agent needs the same capture capabilities as live_loopback. The exact
integration test executable additionally needs CAP_NET_RAW for its synthetic
IPv6 fragment sender. No credentials or captured content are printed.
"""
import argparse
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

LOOPBACK = "127.0.0.1"
AGENT_PORT = 9990
NEXT_READY = b"Ready in "


def select_test_executable(output, target_directory):
    candidates = set()
    for line in output.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        target = message.get("target", {})
        if not isinstance(target, dict):
            continue
        if (message.get("reason") == "compiler-artifact"
                and target.get("name") == "follow_loopback"
                and target.get("kind") == ["test"]
                and isinstance(message.get("executable"), str)):
            candidates.add(Path(message["executable"]).resolve())
    if len(candidates) != 1:
        raise RuntimeError("expected exactly one compiled Follow Stream test executable")
    executable = candidates.pop()
    if (not executable.is_relative_to(Path(target_directory).resolve())
            or not executable.is_file() or not os.access(executable, os.X_OK)):
        raise RuntimeError("Follow Stream test executable is outside the Cargo build output or not executable")
    return executable


def build_test_executable(root):
    directory = root / "capture-agent"
    metadata = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"],
        cwd=directory, check=True, stdout=subprocess.PIPE, text=True,
    )
    target = json.loads(metadata.stdout)["target_directory"]
    built = subprocess.run(
        ["cargo", "test", "--locked", "--test", "follow_loopback", "--no-run", "--message-format=json"],
        cwd=directory, check=True, stdout=subprocess.PIPE, text=True,
    )
    return select_test_executable(built.stdout, target)


def check_port(port):
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((LOOPBACK, port))
        except OSError as error:
            raise RuntimeError(f"fixture needs free loopback port {port}") from error


def responds(port):
    connection = HTTPConnection(LOOPBACK, port, timeout=1)
    try:
        connection.request("GET", "/")
        return connection.getresponse().status == 200
    except (OSError, HTTPException):
        return False
    finally:
        connection.close()


def wait_for_next(process, output, port):
    deadline = time.monotonic() + 30
    tail = b""
    listening = False
    while time.monotonic() < deadline:
        if (status := process.poll()) is not None:
            raise RuntimeError(f"isolated Next process exited before readiness ({status})")
        # Wait for this child's listener before probing. A concurrent server
        # on the same port cannot satisfy the HTTP check on its own.
        if not listening:
            text = tail + output.read(4096)
            listening = NEXT_READY in text
            tail = text[-(len(NEXT_READY) - 1):]
        if listening and responds(port) and process.poll() is None:
            return
        time.sleep(0.1)
    raise RuntimeError("isolated Next readiness timeout")


def stop(process):
    # Each fixture owns a session. Its descendants can outlive a leader
    # already reaped by wait(), so signal the group on both exit paths.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    finally:
        # Also terminate any agent descendant surviving the test process.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3126)
    parser.add_argument("--print-test-executable", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.port == AGENT_PORT:
        parser.error("the relay port must differ from the agent port")
    root = Path(__file__).resolve().parents[2]
    executable = build_test_executable(root)
    if args.print_test_executable:
        print(executable)
        return 0
    check_port(args.port)
    check_port(AGENT_PORT)

    with tempfile.TemporaryDirectory(prefix="follow-live-") as directory:
        private = Path(directory)
        token = private / "token"  # The agent publishes it after binding.
        env = os.environ.copy()
        for setting in (
            "NETWORK_MONITOR_E2E_TOKEN_FILE", "CAPTURE_INTERFACE",
            "REPLAY_FILE", "REPLAY_SPEED", "REPLAY_LOCAL_ADDRS", "REPLAY_WAIT_FOR_IO_SERIES",
            "FOLLOW_STREAM", "RELAY_PORT", "FRONT_DOOR_PORT", "MAX_FLOWS", "MAX_OBSERVED_DNS_NAMES",
        ):
            env.pop(setting, None)
        env["AGENT_TOKEN_FILE"] = str(token)
        # The Next process is the real production server. Retention is enabled
        # only in the agent spawned by the Rust test, never as a new default.
        log_path = private / "next.log"
        with log_path.open("wb") as log, log_path.open("rb") as output:
            next_process = subprocess.Popen(
                ["node", str(root / "node_modules/next/dist/bin/next"), "start",
                 "-H", LOOPBACK, "-p", str(args.port)],
                cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                wait_for_next(next_process, output, args.port)
                # The Next server started above on LOOPBACK; spelled out so the
                # URL is visibly loopback-only.
                env["FOLLOW_TEST_RELAY_URL"] = f"http://127.0.0.1:{args.port}"
                env["FOLLOW_TEST_TOKEN_FILE"] = str(token)
                live_test = subprocess.Popen(
                    [str(executable), "--ignored", "--test-threads=1"],
                    cwd=root / "capture-agent", env=env, start_new_session=True,
                )
                try:
                    return live_test.wait(timeout=300)
                except subprocess.TimeoutExpired as error:
                    raise RuntimeError("live Follow Stream test timed out") from error
                finally:
                    stop(live_test)
            finally:
                stop(next_process)


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    raise SystemExit(main())
