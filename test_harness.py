import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from harness import run, verify, replay, bounded_process, PolicyError


@unittest.skipUnless(os.name == "posix", "POSIX reference")
class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "hello.txt").write_text("hello")

    def plan(self, actions, **kwargs):
        it = iter(actions)
        return run(self.root, lambda _: next(it, {"tool": "done"}), **kwargs)

    def test_read_and_done(self):
        t = self.plan([{"tool": "read", "path": "hello.txt"}])
        self.assertEqual(t["entries"][0]["result"]["value"], "hello")
        self.assertEqual(t["stop_reason"], "done")
        self.assertTrue(verify(t))

    def test_deny_write_default(self):
        t = self.plan([{"tool": "write", "path": "hello.txt", "text": "bad"}])
        self.assertFalse(t["entries"][0]["result"]["ok"])
        self.assertEqual((self.root / "hello.txt").read_text(), "hello")

    def test_explicit_write_and_offline_replay(self):
        t = self.plan([{"tool": "write", "path": "hello.txt", "text": "new"}], allow=("write",))
        self.assertTrue(t["entries"][0]["result"]["ok"])
        (self.root / "hello.txt").write_text("changed")
        self.assertEqual(len(replay(t)), 1)
        self.assertEqual((self.root / "hello.txt").read_text(), "changed")

    def test_path_denials(self):
        for value in ("../x", "/etc/passwd", ".git/config", ".env", "a/../hello.txt", "a\\b", ""):
            t = self.plan([{"tool": "read", "path": value}])
            self.assertFalse(t["entries"][0]["result"]["ok"], value)

    def test_symlink_and_hardlink_denied(self):
        (self.root / "link").symlink_to("hello.txt")
        os.link(self.root / "hello.txt", self.root / "hard")
        for value in ("link", "hard"):
            t = self.plan([{"tool": "read", "path": value}])
            self.assertFalse(t["entries"][0]["result"]["ok"])
        t = self.plan([{"tool": "write", "path": "link", "text": "x"}], allow=("write",))
        self.assertFalse(t["entries"][0]["result"]["ok"])

    def test_limits(self):
        (self.root / "large").write_text("x" * 20001)
        t = self.plan([{"tool": "read", "path": "large"}])
        self.assertFalse(t["entries"][0]["result"]["ok"])
        t = self.plan([{"tool": "write", "path": "new", "text": "x" * 20001}], allow=("write",))
        self.assertFalse(t["entries"][0]["result"]["ok"])
        self.assertFalse((self.root / "new").exists())

    def test_budget(self):
        t = run(self.root, lambda _: {"tool":"read","path":"hello.txt"}, steps=2)
        self.assertEqual(len(t["entries"]), 2)
        self.assertEqual(t["stop_reason"], "budget")
        self.assertTrue(verify(t))

    def test_history_isolated(self):
        def plan(history):
            if not history:
                return {"tool": "read", "path": "hello.txt"}
            history[0]["result"]["value"] = "forged"
            return {"tool": "done"}
        t = run(self.root, plan)
        self.assertTrue(verify(t))
        self.assertEqual(t["entries"][0]["result"]["value"], "hello")

    def test_bad_action(self):
        t = self.plan([{"tool": "read", "path": "hello.txt", "extra": True}])
        self.assertEqual(t["stop_reason"], "invalid_planner")
        self.assertTrue(verify(t))

    def test_trace_tamper_and_anchor(self):
        t = self.plan([{"tool": "read", "path": "hello.txt"}])
        head = t["final_hash"]
        self.assertTrue(verify(t, head))
        altered = copy.deepcopy(t)
        altered["entries"][0]["result"]["value"] = "corrupt"
        self.assertFalse(verify(altered))
        truncated = copy.deepcopy(t)
        truncated["entries"].pop()
        self.assertFalse(verify(truncated))
        self.assertFalse(verify(self.plan([]), head))
        with self.assertRaises(PolicyError):
            replay(altered)

    def test_process_output_cap(self):
        with self.assertRaisesRegex(PolicyError, "output limit"):
            bounded_process([sys.executable, "-c", "print('x'*100000)"], limit=1000)

    def test_process_timeout(self):
        with self.assertRaisesRegex(PolicyError, "timeout"):
            bounded_process([sys.executable, "-c", "import time; time.sleep(10)"], timeout=.1)

    def test_process_io(self):
        rc, out, err = bounded_process([sys.executable, "-c", "import sys; print(sys.stdin.read()); print('err',file=sys.stderr)"], input_data=b"yes")
        self.assertEqual((rc, out, err), (0, b"yes\n", b"err\n"))


if __name__ == "__main__":
    unittest.main()
