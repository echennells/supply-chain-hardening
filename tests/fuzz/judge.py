#!/usr/bin/env python3
"""tests/fuzz/judge.py: the verdict on one `go test -fuzz` run in CI (go.yml, job fuzz).

usage: judge.py --target NAME --fuzztime SECONDS --rc N --log FILE --corpus DIR --before FILE

  --log     go test's output (stdout and stderr), as the fuzz step tees it
  --corpus  the target's corpus directory, <pkg>/testdata/fuzz/<target>
  --before  the files in it before the run, one path per line (as `find DIR -type f` prints them)

Exit status: 0 the run passes; 1 it fails; 2 bad usage or an unreadable input.

Why: Go 1.25's fuzz coordinator can fail a run that found nothing with
`--- FAIL: <target> (<fuzztime>s)` / `context deadline exceeded` (go.yml runs
48473078875 attempt 1: FuzzMerge, FuzzLinkTarget; 48587593144: FuzzCredentialKeys).
In src/internal/fuzz/fuzz.go, CoordinateFuzzing makes ctx with the
-fuzztime deadline and fuzzCtx := context.WithCancel(ctx), and on ctx.Done()
calls stop(ctx.Err()), which drops the error only when it equals
fuzzCtx.Err(). When the deadline fires, context's cancel closes ctx's done
channel before it cancels the children, so the coordinator can read
fuzzCtx.Err() == nil and report context.DeadlineExceeded as the failure. The
-timeout of go test has nothing to do with it. Reproduced (MEASURED, see
reports/v3/2d-polish-round-1.md): 1 such failure in 150 3-second runs.

The rules, in order:
1. A file in --corpus that is not in --before fails the run, whatever go test
   exited: Go writes a failing input there (a crash or failure, a worker that
   died or hung while minimizing, a crash still being minimized at the
   deadline).
2. A stall fails the run: the execs count did not grow in the last
   STALL_WINDOW seconds before the deadline, or no execs line came at least
   that long before it. Go's fuzz worker panics on an input that runs for
   10 s (src/internal/fuzz/worker.go), and rule 1 then sees the input Go
   saves; but a hang that starts within the last 10 s before the deadline is
   still running at it, and go test can pass that run (MEASURED with a
   planted hang).
   Flat stretches of up to 30 s happen in healthy runs (FuzzMerge in run
   48473078875: execs 131423 from 1m15s to 1m45s), hence the window. Not
   caught: a hang in some workers but not all, or one that starts within the
   window. Nor a log cut off in a run go test exited 0 (Go passed it too).
3. A run that exited 0 passes.
4. A run that exited 1 passes only as the false failure above, with a
   notice: every line is a progress line (STAT, BASELINE, WARN) and the run
   ends exactly with TAIL; the --- FAIL time is at least --fuzztime; the last
   execs line is at or after the deadline.
5. Anything else fails.
"""
import argparse
import os
import re
import sys

STALL_WINDOW = 120

DUR = r"((?:\d+h)?(?:\d+m)?\d+s)"
STAT = re.compile(r"^fuzz: elapsed: " + DUR + r", execs: (\d+) \((\d+)/sec\), new interesting: \d+ \(total: \d+\)$")
BASELINE = re.compile(r"^fuzz: elapsed: " + DUR + r", gathering baseline coverage: \d+/\d+ completed"
                      r"(?:, now fuzzing with \d+ workers)?$")
WARN = re.compile(r"^warning: starting with empty corpus$")


def tail_res(target):
    t = re.escape(target)
    return [re.compile(r"^--- FAIL: " + t + r" \((\d+\.\d+)s\)$"),
            re.compile(r"^    context deadline exceeded$"),
            re.compile(r"^FAIL$")]


TAIL_OPTIONAL = [re.compile(r"^exit status 1$"), re.compile(r"^FAIL\t\S+\t\d+\.\d+s$")]


def seconds(d):
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(\d+)s", d)
    h, mi, s = (int(x or 0) for x in m.groups())
    return h * 3600 + mi * 60 + s


def judge(target, fuzztime, rc, log_text, saved, window=STALL_WINDOW):
    """(passes, reason) for one run. saved: the corpus files the run added;
    window: the stall window in seconds (rule 2)."""
    if saved:
        return False, "the run saved %d input(s) in the corpus: %s" % (len(saved), ", ".join(sorted(saved)[:3]))
    if rc not in (0, 1):
        return False, "go test exited %d" % rc
    lines = log_text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    execs = []                      # (elapsed seconds, execs)
    for l in lines:
        m = STAT.match(l)
        if m:
            execs.append((seconds(m.group(1)), int(m.group(2))))
    if rc == 1:
        why = false_failure_mismatch(target, fuzztime, lines, execs)
        if why:
            return False, "go test failed (exit 1), and not as Go's false deadline failure: " + why
    early = [n for t, n in execs if t <= fuzztime - window]
    if not early:
        return False, ("no execs line came %ds or more before the deadline: the run did not fuzz through "
                       "its time" % window)
    if execs[-1][1] == early[-1]:
        return False, ("the execs count stayed at %d for the last %ds or more before the deadline: every "
                       "worker stalled (a hang Go does not report)" % (early[-1], window))
    if rc == 0:
        return True, "go test passed"
    return True, ("go test failed only with Go's false `context deadline exceeded` at the %ds deadline "
                  "(nothing saved, no stall, progress lines only): accepted" % fuzztime)


def false_failure_mismatch(target, fuzztime, lines, execs):
    """None when an exit-1 run's output is exactly Go's false deadline
    failure (rule 4), else why not."""
    tail = tail_res(target)
    end = len(lines)
    for opt in reversed(TAIL_OPTIONAL):
        if end > 0 and opt.match(lines[end - 1]):
            end -= 1
    if end < len(tail):
        return "its output is too short"
    first = end - len(tail)
    for i, rx in enumerate(tail):
        if not rx.match(lines[first + i]):
            return "line %d is %r" % (first + i + 1, lines[first + i][:120])
    for n, l in enumerate(lines[:first], 1):
        if not (STAT.match(l) or BASELINE.match(l) or WARN.match(l)):
            return "line %d is not a progress line: %r" % (n, l[:120])
    took = float(tail[0].match(lines[first]).group(1))
    if took < fuzztime:
        return "it failed after %.2fs, before the %ds fuzz time ran out" % (took, fuzztime)
    if not execs or execs[-1][0] < fuzztime:
        return "its last execs line is before the deadline"
    return None


def main(argv):
    ap = argparse.ArgumentParser(prog="judge.py", add_help=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--fuzztime", required=True, type=int)
    ap.add_argument("--rc", required=True, type=int)
    ap.add_argument("--log", required=True)
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--before", required=True)
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    if a.fuzztime <= STALL_WINDOW:
        print("judge.py: --fuzztime must be above %ds (the stall window)" % STALL_WINDOW, file=sys.stderr)
        return 2
    try:
        with open(a.log, encoding="utf-8", errors="replace") as f:
            text = f.read()
        with open(a.before, encoding="utf-8", errors="surrogateescape") as f:
            before = {l.rstrip("\n") for l in f if l.strip()}
    except OSError as e:
        print("judge.py: %s" % e, file=sys.stderr)
        return 2
    now = set()
    unread = []

    def walk_error(e):
        # No corpus directory is no saved input; one that cannot be read
        # could hide one (review 2d-polish-1, POL1-8).
        if not (isinstance(e, FileNotFoundError) and e.filename == a.corpus):
            unread.append(e)

    for root, _dirs, files in os.walk(a.corpus, onerror=walk_error):
        for name in files:
            now.add(os.path.join(root, name))
    if unread:
        print("judge.py: the corpus cannot be read: %s" % unread[0], file=sys.stderr)
        return 2
    ok, why = judge(a.target, a.fuzztime, a.rc, text, now - before)
    prefix = "::error::" if not ok else ("::notice::" if a.rc != 0 else "")
    print("%s%s: %s" % (prefix, a.target, why))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
