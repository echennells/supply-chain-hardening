# apply, apply with another wait, remove: many times, with whatever real-time scanner the machine runs
import os, sys, time, re
sys.path.insert(0, os.path.dirname(__file__))
from lib import *

title("real-time protection on: apply, apply with another wait, remove, over and over")
h, env = home("loop")
userfiles(h)
orig = state(h)
bad = {}
rounds = runs = 0
t0 = time.time()
while time.time() - t0 < float(sys.argv[1]):
    rounds += 1
    for args in (("apply",), ("apply", "--release-age-hours", "72"), ("remove",)):
        c, out = run(env, *args, show=False)
        runs += 1
        print("      run %d %s exit %d at %.0f s" % (runs, args[0], c, time.time() - t0), flush=True) if runs <= 3 or runs % 15 == 0 else None
        if time.time() - t0 > float(sys.argv[1]) + 60:
            break
        if c != 0 or (h / ".sch-apply-pending").exists() or [n for n in odd(h) if "sch-tmp" in n]:
            for l in out.splitlines():
                if re.search(r"refused|being used|pending", l):
                    key = re.sub(r"sch-tmp-[0-9a-f]+|\d{4}-\d\d-\d\d@[\d-]+|\.\d+\.", "X", l.strip())[:300]
                    bad[key] = bad.get(key, 0) + 1
            bad["run %s exit %d" % (args[0], c)] = bad.get("run %s exit %d" % (args[0], c), 0) + 1
            h, env = home("loop")
            userfiles(h)
            orig = state(h)
            break
    else:
        now = state(h)
        if any(now.get(n) != orig[n] for n in orig):
            bad["user files differ after remove"] = bad.get("user files differ after remove", 0) + 1
print("rounds:", rounds, "runs of sch:", runs, "trouble:", len(bad))
for k_, v in sorted(bad.items(), key=lambda x: -x[1])[:12]:
    print(f"   {v} x {k_}")
