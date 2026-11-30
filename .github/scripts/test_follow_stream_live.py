import importlib.util
import json
import os
import select
import signal
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "follow_live", Path(__file__).with_name("run-follow-stream-live.py")
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class TestProcessCleanup(unittest.TestCase):
    def test_stops_descendant_after_leader_exits(self):
        # Only the sleeping descendant holds the pipe writer after wait().
        # EOF observes its actual exit, even if init hasn't reaped it yet.
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe:
            try:
                leader = subprocess.Popen(
                    [sys.executable, "-c",
                     "import subprocess,sys; "
                     "subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'],"
                     "pass_fds=(int(sys.argv[1]),))", str(writer)],
                    pass_fds=(writer,), start_new_session=True,
                )
            finally:
                os.close(writer)
            try:
                self.assertEqual(leader.wait(timeout=3), 0)
                self.assertFalse(select.select([pipe], [], [], 0)[0])
                runner.stop(leader)
                self.assertTrue(select.select([pipe], [], [], 3)[0], "descendant still running")
                self.assertEqual(pipe.read(1), b"")
            finally:
                try:
                    os.killpg(leader.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                leader.wait(timeout=3)


class TestExecutableSelection(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.target = self.root / "target"
        self.binary = self.target / "debug/deps/follow_loopback-test"
        self.binary.parent.mkdir(parents=True)
        self.binary.touch(mode=0o700)

    def artifact(self, executable=None, name="follow_loopback"):
        return json.dumps({
            "reason": "compiler-artifact",
            "target": {"name": name, "kind": ["test"]},
            "executable": str(executable or self.binary),
        })

    def test_selects_only_the_exact_test_target(self):
        output = "progress\n" + self.artifact(name="other_test") + "\n" + self.artifact()
        self.assertEqual(runner.select_test_executable(output, self.target), self.binary.resolve())

    def test_rejects_artifacts_outside_the_build_directory(self):
        outside = self.root / "outside"
        outside.touch(mode=0o700)
        with self.assertRaises(RuntimeError):
            runner.select_test_executable(self.artifact(outside), self.target)

    def test_rejects_a_symlink_outside_the_build_directory(self):
        outside = self.root / "outside"
        outside.touch(mode=0o700)
        self.binary.unlink()
        self.binary.symlink_to(outside)
        with self.assertRaises(RuntimeError):
            runner.select_test_executable(self.artifact(), self.target)

    def test_rejects_a_missing_or_nonexecutable_artifact(self):
        for exists in (True, False):
            if exists:
                self.binary.chmod(0o600)
            else:
                self.binary.unlink()
            with self.assertRaises(RuntimeError):
                runner.select_test_executable(self.artifact(), self.target)

    def test_rejects_missing_and_ambiguous_targets(self):
        other = self.binary.with_name("follow_loopback-other")
        other.touch(mode=0o700)
        for output in ("", self.artifact() + "\n" + self.artifact(other)):
            with self.assertRaises(RuntimeError):
                runner.select_test_executable(output, self.target)


if __name__ == "__main__":
    unittest.main()
