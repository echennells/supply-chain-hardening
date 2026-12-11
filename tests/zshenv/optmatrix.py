"""Every zsh option on and off, and each single-letter flag, for zsh -c, -i -c
and -l -c: status, output and stderr, run once on a stock /etc/zshenv and once
with sch's block in it (ZSH1-1; adapted from review 2E-zshenv-1's probe).

  optmatrix.py run [kept]       print one run's results as JSON
  optmatrix.py compare A B [kept]

A plain run starts each zsh with none of the env layer's variables: with
sch's block it must see sch's values. A kept run starts it with the
session's own GOPROXY and GOPRIVATE and an empty NPM_CONFIG_IGNORE_SCRIPTS,
which the block must keep (decision 35). compare fails unless every
invocation has the stock status and stderr and the expected values, the
tracing options (verbose, xtrace, sourcetrace, -v, -x) excepted, whose
stderr shows the block's lines.
"""
import concurrent.futures as cf
import json
import subprocess
import sys

ZSH = "/bin/zsh"
PR = 'print -r -- "IGN=${NPM_CONFIG_IGNORE_SCRIPTS-unset} GOP=${GOPROXY-unset} PRIV=${GOPRIVATE-unset} MARK"'
TRACING = ("verbose", "xtrace", "sourcetrace")


def env(kept):
    e = {"HOME": "/nonexistent", "PATH": "/usr/bin:/bin", "TERM": "dumb"}
    if kept:
        e.update({"GOPROXY": "https://goproxy.example.invalid", "GOPRIVATE": "corp.example.invalid", "NPM_CONFIG_IGNORE_SCRIPTS": ""})
    return e


def want(kept):
    if kept:
        return "IGN= GOP=https://goproxy.example.invalid PRIV=corp.example.invalid MARK"
    return "IGN=true GOP=https://proxy.golang.org,direct PRIV= MARK"


def run(kept):
    e = env(kept)

    def one(args):
        try:
            p = subprocess.run([ZSH] + args, env=e, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, cwd="/")
            return [p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")]
        except subprocess.TimeoutExpired:
            return ["timeout", "", ""]

    names = subprocess.run([ZSH, "-fc", "zmodload zsh/parameter; print -l ${(ok)options}"], capture_output=True, text=True, check=True).stdout.split()
    jobs = {}
    for o in names:
        for s in ("-o", "+o"):
            for inter in ([], ["-i"], ["-l"]):
                jobs["%s %s %s" % (s, o, "".join(inter))] = [s, o] + inter + ["-c", PR]
    for f in "euxvnkfyprC":
        jobs["-" + f] = ["-" + f, "-c", PR]
    jobs["-u -e"] = ["-u", "-e", "-c", PR]
    jobs["plain"] = ["-c", PR]
    with cf.ThreadPoolExecutor(6) as ex:
        return dict(zip(jobs, ex.map(one, jobs.values())))


def tracing(k):
    return k in ("-v", "-x") or any(" %s " % t in " %s " % k for t in TRACING)


def compare(a, b, kept):
    w = want(kept)
    n = same = 0
    odd, traced = [], []
    for k in sorted(b):
        n += 1
        ra, rb = a[k], b[k]
        ok = rb[0] == ra[0] and rb[2] == ra[2] and ("MARK" not in ra[1] or w in rb[1])
        if ok:
            same += 1
        elif tracing(k) and rb[0] == ra[0] and ("MARK" not in ra[1] or w in rb[1]):
            traced.append(k)
        else:
            odd.append((k, ra, rb))
    print("invocations %d, as expected %d, tracing (stderr shows the block) %d, not as expected %d" % (n, same, len(traced), len(odd)))
    print("  tracing:", ", ".join(traced))
    for k, ra, rb in odd:
        print("  ", k, "| stock rc %s err %r out %r | sch rc %s err %r out %r" % (ra[0], ra[2][:80], ra[1][:60], rb[0], rb[2][:160], rb[1][:100]))
    return n > 1000 and not odd


def main():
    kept = sys.argv[-1] == "kept"
    if sys.argv[1] == "run":
        json.dump(run(kept), sys.stdout)
        return 0
    if sys.argv[1] == "compare":
        with open(sys.argv[2]) as fa, open(sys.argv[3]) as fb:
            return 0 if compare(json.load(fa), json.load(fb), kept) else 1
    return 2


sys.exit(main())
