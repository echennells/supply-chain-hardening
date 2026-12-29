#!/usr/bin/env python3
"""Unit tests for tests/fuzz/judge.py (run: python3 tests/fuzz/test_judge.py).

The fixtures in testdata/ are real go test outputs:
  ci-48473078875-*      go.yml run 48473078875 attempt 1 (jobs 148901892982
                        FuzzMerge, 148901892996 FuzzLinkTarget as root,
                        148901893066 FuzzMergeRemoveBefore) and attempt 2 (job
                        148908110767 FuzzCredentialKeys, passed)
  ci-48587593144-*      go.yml run 48587593144, job 149298275890
  local-*               the false failure reproduced on the eric box: run 131
                        of 150 3-second runs of FuzzCredentialKeys
  plant-*               planted targets (eric box, Go 1.25.14, -fuzztime 10s):
                        FuzzCrash panics on an input starting "Zq", FuzzHang
                        sleeps forever on one, FuzzSlowLate fails after 8s
The CI ones are the fuzz step's output with the runner's timestamps taken off.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import judge  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "testdata", name), encoding="utf-8") as f:
        return f.read()


DEADLINE = (("FuzzMerge", "ci-48473078875-FuzzMerge-deadline.log"),
            ("FuzzLinkTarget", "ci-48473078875-FuzzLinkTarget-deadline.log"),
            ("FuzzCredentialKeys", "ci-48587593144-FuzzCredentialKeys-deadline.log"))
PASS_LOG = ("FuzzCredentialKeys", "ci-48473078875-FuzzCredentialKeys-pass.log")


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def flatten_end(text, seconds):
    """The log with every execs line in the last `seconds` before 600s set
    to the count before them: a stall at the end."""
    out, keep = [], None
    for l in text.split("\n"):
        m = judge.STAT.match(l)
        if m and judge.seconds(m.group(1)) <= 600 - seconds:
            keep = m.group(2)
        elif m and keep is not None:
            l = l.replace("execs: %s " % m.group(2), "execs: %s " % keep, 1)
        out.append(l)
    return "\n".join(out)


class Judge(unittest.TestCase):
    def test_false_deadline_failures_accepted(self):
        # CONTROL: each of these failed its CI job (go test exit 1).
        for target, name in DEADLINE:
            with self.subTest(name):
                ok, why = judge.judge(target, 600, 1, fixture(name), set())
                self.assertTrue(ok, why)
                self.assertIn("accepted", why)

    def test_local_reproduction_has_the_false_failure_shape(self):
        # 3 s runs are too short for the stall window; the shape alone.
        lines = fixture("local-FuzzCredentialKeys-3s-deadline.log").rstrip("\n").split("\n")
        execs = [(judge.seconds(m.group(1)), int(m.group(2))) for m in map(judge.STAT.match, lines) if m]
        self.assertIsNone(judge.false_failure_mismatch("FuzzCredentialKeys", 3, lines, execs))

    def test_pass_passes(self):
        ok, why = judge.judge(PASS_LOG[0], 600, 0, fixture(PASS_LOG[1]), set())
        self.assertTrue(ok, why)

    def test_saved_input_fails_whatever_the_exit(self):
        for rc in (0, 1):
            for target, name in DEADLINE + (PASS_LOG,):
                with self.subTest(name=name, rc=rc):
                    ok, why = judge.judge(target, 600, rc, fixture(name),
                                          {"internal/npmrc/testdata/fuzz/%s/1061af5d2eda819e" % target})
                    self.assertFalse(ok)
                    self.assertIn("saved 1 input", why)

    def test_real_failures_fail(self):
        # A crash Go minimized and saved (CI), and the planted crash and late
        # failure: failed by their shape even if the saved file went unseen.
        for target, name, fuzztime in (("FuzzMergeRemoveBefore", "ci-48473078875-FuzzMergeRemoveBefore-crash.log", 600),
                                       ("FuzzCrash", "plant-FuzzCrash.log", 10),
                                       ("FuzzSlowLate", "plant-FuzzSlowLate.log", 10)):
            with self.subTest(name):
                ok, why = judge.judge(target, fuzztime, 1, fixture(name), set(), window=6)
                self.assertFalse(ok, why)
                self.assertIn("not as Go's false deadline failure", why)

    def test_planted_hang_fails(self):
        # Go passed it (exit 0) with every worker stuck from 3s on.
        ok, why = judge.judge("FuzzHang", 10, 0, fixture("plant-FuzzHang.log"), set(), window=6)
        self.assertFalse(ok, why)
        self.assertIn("stalled", why)

    def test_stall_at_the_end_fails(self):
        # The 120 s window: a flat end of 120 s fails, in a pass and in the
        # false failure; one of 90 s (3x the longest flat stretch seen in a
        # healthy CI run, 30 s) does not.
        for target, name, rc in ((DEADLINE[0][0], DEADLINE[0][1], 1), (PASS_LOG[0], PASS_LOG[1], 0)):
            with self.subTest(name=name, flat=120):
                ok, why = judge.judge(target, 600, rc, flatten_end(fixture(name), 120), set())
                self.assertFalse(ok, why)
                self.assertIn("stalled", why)
            with self.subTest(name=name, flat=90):
                ok, why = judge.judge(target, 600, rc, flatten_end(fixture(name), 90), set())
                self.assertTrue(ok, why)

    def test_no_fuzzing_before_the_window_fails(self):
        # Fuzzing that started (or showed progress) only in the last 120 s:
        # the execs lines before then removed, as a baseline that took 8 min.
        for target, name, rc in ((DEADLINE[0][0], DEADLINE[0][1], 1), (PASS_LOG[0], PASS_LOG[1], 0)):
            text = "\n".join(l for l in fixture(name).split("\n")
                             if not (judge.STAT.match(l) and judge.seconds(judge.STAT.match(l).group(1)) <= 480))
            with self.subTest(name):
                ok, why = judge.judge(target, 600, rc, text, set())
                self.assertFalse(ok, why)
                self.assertIn("did not fuzz through its time", why)

    def test_healthy_logs_have_no_long_flat_stretch(self):
        # The window's margin, measured on the CI logs (rule 2).
        for target, name in DEADLINE + (PASS_LOG,) + (("x", "ci-48473078875-FuzzMergeRemoveBefore-crash.log"),):
            pts = [(judge.seconds(m.group(1)), int(m.group(2)))
                   for m in map(judge.STAT.match, fixture(name).split("\n")) if m]
            longest, j = 0, 0
            for i in range(1, len(pts)):
                if pts[i][1] != pts[i - 1][1]:
                    j = i
                elif pts[i][0] < 600:
                    longest = max(longest, pts[i][0] - pts[j][0])
            with self.subTest(name):
                self.assertLessEqual(longest, 30)

    def test_anything_else_in_a_failure_fails(self):
        target, name = DEADLINE[0]
        base = fixture(name)
        lines = base.rstrip("\n").split("\n")
        i = next(n for n, l in enumerate(lines) if l.startswith("--- FAIL"))
        cases = {
            "an extra line": "\n".join(lines[:5] + ["    fuzz_test.go:41: unexpected"] + lines[5:]),
            "a panic": "\n".join(lines[:i] + ["panic: test timed out after 15m0s",
                                               "running tests:", "\tFuzzMerge (15m0s)"] + lines[i:]),
            "another target": base.replace("--- FAIL: FuzzMerge (", "--- FAIL: FuzzMergeX ("),
            "a subtest failure": "\n".join(lines[:i + 1] + ["    --- FAIL: FuzzMerge (0.00s)"] + lines[i + 1:]),
            "another error": base.replace("    context deadline exceeded", "    context canceled"),
            "extra text": base.replace("    context deadline exceeded", "    context deadline exceeded: x"),
            "before the deadline": base.replace("(601.05s)", "(599.99s)"),
            "minimizing": "\n".join(lines[:i] + ["fuzz: elapsed: 10m1s, minimizing"] + lines[i:]),
            "a written input": "\n".join(lines[:i + 2] + ["    Failing input written to testdata/fuzz/FuzzMerge/ab"] + lines[i + 2:]),
            "text after": base.rstrip("\n") + "\nok  \tgithub.com/x\t1.0s\n",
        }
        for label, text in cases.items():
            with self.subTest(label):
                ok, why = judge.judge(target, 600, 1, text, set())
                self.assertFalse(ok, why)
        for rc in (2, 124, 137):
            with self.subTest(rc=rc):
                ok, why = judge.judge(target, 600, rc, base, set())
                self.assertFalse(ok, why)
        with self.subTest("cut before the deadline"):
            ok, why = judge.judge(target, 600, 1, "\n".join(l for l in lines if not re.search(r"elapsed: 10m", l)), set())
            self.assertFalse(ok, why)

    def test_cli_and_corpus(self):
        target, name = DEADLINE[2]
        with tempfile.TemporaryDirectory() as d:
            corpus = os.path.join(d, "testdata", "fuzz", target)
            os.makedirs(corpus)
            seed = os.path.join(corpus, "seed1")
            write(seed, "go test fuzz v1\n")
            before = os.path.join(d, "before.txt")
            write(before, seed + "\n")
            log = os.path.join(d, "fuzz.log")
            write(log, fixture(name))
            cmd = [sys.executable, "-I", os.path.join(HERE, "judge.py"), "--target", target, "--fuzztime", "600",
                   "--rc", "1", "--log", log, "--corpus", corpus, "--before", before]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(r.stdout.startswith("::notice::FuzzCredentialKeys: "), r.stdout)
            write(os.path.join(corpus, "5c5883496976e0c4"), "go test fuzz v1\n")
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertTrue(r.stdout.startswith("::error::"), r.stdout)
            r = subprocess.run(cmd[:-6] + ["--rc", "0", "--log", os.path.join(d, "missing"),
                                          "--corpus", corpus, "--before", before], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            r = subprocess.run(cmd[:4] + ["--fuzztime", "60"] + cmd[6:], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            # POL1-8: a corpus that cannot be walked is an error, not an
            # empty corpus; a corpus directory that does not exist is empty.
            r = subprocess.run(cmd[:-4] + ["--corpus", seed, "--before", before], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            r = subprocess.run(cmd[:-4] + ["--corpus", os.path.join(d, "none"), "--before", before], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
