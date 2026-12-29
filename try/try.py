from lib import *
import random
from concurrent.futures import ThreadPoolExecutor
random.seed(5)
ONLY = set(sys.argv[1:])
def part(f):
    if ONLY and f.__name__ not in ONLY: return
    title(f.__doc__); t = time.time()
    try: reset(); f()
    except Exception as e:
        import traceback; traceback.print_exc(file=sys.stdout)
    print(f"[{time.time()-t:.0f} s]"); sys.stdout.flush()
MINE = {ROAM/"go/env": "GOFLAGS=-v\n", HOME/".gemrc": "gem: --no-document\n", HOME/".npmrc": "fund=false\n//r.example.test/:_authToken=synthetic\n"}
def mine():
    for p, t in MINE.items(): put(p, t)
def back(): return all(p.exists() and p.read_bytes().decode() == t for p, t in MINE.items())
CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

@part
def h():
    "H: a program that opens each new file without FILE_SHARE_DELETE for a moment, as a scanner does"
    print(run(CSC, "/nologo", r"/out:C:\sch\scan.exe", "try\\scan.cs"))
    node = shutil.which("npm.cmd") or shutil.which("npm")
    for ms in (5, 50, 300):
        bad = {"apply": 0, "remove": 0}; marker = 0; stuck = 0; lines = []; left = []
        for i in range(6):
            reset(); mine()
            s = subprocess.Popen([r"C:\sch\scan.exe", str(HOME), str(ms)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); s.stdout.readline()
            c, o = sch("apply", show=False)
            if c: bad["apply"] += 1; lines += [l[:260] for l in o.splitlines() if "refused " in l][:3]
            if MARK.exists(): marker += 1; rm(MARK)
            left += [x for x in leftovers() if "tmp" in x]
            c, o = sch("remove", show=False)
            if c: bad["remove"] += 1; lines += [l[:260] for l in o.splitlines() if "refused " in l][:3]
            if MARK.exists(): marker += 1; rm(MARK)
            s.stdin.write("\n"); s.stdin.flush(); seen = s.stdout.readline().strip(); s.wait()
            c, o = sch("remove", show=False)
            if c or not back(): stuck += 1
            left += [x for x in leftovers() if "tmp" in x]
        print(f"{ms} ms: failed of 6: {bad}, markers left {marker}, not put back by a quiet remove afterwards {stuck}, last run {seen}, temporary files left {len(left)}")
        for l in lines[:6]: print("    " + l)
    for ms in (50, 300):
        s = subprocess.Popen([r"C:\sch\scan.exe", str(HOME), str(ms)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); s.stdout.readline()
        codes = [run(node, "config", "set", f"fund={'true' if i % 2 else 'false'}", "--location=user")[0] for i in range(6)]
        s.stdin.write("\n"); s.stdin.flush(); s.wait(); print(f"npm config set with the same program at {ms} ms: exit codes {codes}")

@part
def i():
    "I: several at once"
    mine(); before = tree()
    for what in ("apply", "remove", "mix"):
        with ThreadPoolExecutor(8) as ex: rs = list(ex.map(lambda n: sch("remove" if what == "remove" or what == "mix" and n % 2 else "apply", show=False), range(8)))
        print(what, "exit codes", [c for c, _ in rs], "leftovers", leftovers())
        for l in sorted({l[:300] for c, o in rs if c for l in o.splitlines() if "refused" in l}): print("    " + l)
    print("marker:", MARK.exists()); sch("remove", only="refused|sch:"); print("as before:", tree() == before, set(tree()) ^ set(before))

@part
def j():
    "J: killed while it writes"
    mine(); t0 = tree(); sch("apply", show=False); done = tree(); sch("remove", show=False); print("as before", tree() == t0)
    print("files written:", len([x for x in done if done[x] != t0.get(x)]))
    for what in ("apply", "remove"):
        res = []
        for n in range(16):
            reset(); mine()
            if what == "remove": sch("apply", show=False)
            pr = subprocess.Popen([SCH, what], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            while not MARK.exists() and pr.poll() is None: pass
            time.sleep(random.random() * 0.12); pr.kill(); pr.wait(); now = tree()
            odd = [x for x in now if x in done and now[x] not in (done[x], t0.get(x)) and "record.json" not in x]
            tmp = [x for x in now if "sch-tmp" in x]; res.append((len([x for x in now if x in done and now[x] == done[x]]), MARK.exists(), REC.exists(), len(odd), len(tmp)))
            for x in tmp: print("   left:", x, (HOME/x).stat().st_size, sddl(HOME/x))
            if odd: print("   ODD", odd)
            if n < 2: sch("remove" if n else "apply", only="refused|sch:|unfinished")
        print(what, "(files as applied, marker, record, odd, temporary):", res)

@part
def kk():
    "K: no room on the disk"
    for leave in (0, 30_000, 120_000, 400_000):
        reset(); mine(); free = shutil.disk_usage("C:\\").free
        c, o = run("fsutil", "file", "createnew", r"C:\big.bin", str(free - leave)); print(leave, c, o[:80], "free now", shutil.disk_usage("C:\\").free)
        c, o = sch("apply", show=False); f2 = shutil.disk_usage("C:\\").free; os.unlink(r"C:\big.bin")
        print("  exit", c, "free after", f2, [l[:230] for l in o.splitlines() if "refused" in l][:4], "marker", MARK.exists(), "record", REC.exists(), "empty files", [x for x in tree() if (HOME/x).stat().st_size == 0], "leftovers", leftovers())
        if MARK.exists(): sch("remove", only="refused|sch:"); rm(MARK)
        sch("remove", only="refused|sch:"); print("  mine back:", back())

@part
def l():
    "L: a folder in which the account may do all but delete what others own, and a file it may only read"
    d = ROAM/"go"; d.mkdir(parents=True); me = os.environ["USERNAME"]
    put(d/"env", MINE[ROAM/"go/env"]); icacls(d, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)M"); icacls(d/"env", "/inheritance:r", "/grant:r", f"{me}:R")
    for n in range(2): sch("apply", only="refused|go.env|sch:"); print(os.listdir(d))
    for x in os.listdir(d): print("   ", x, sddl(d/x))
    icacls(d, "/reset", "/T"); sch("remove", only="refused|sch:")

@part
def m():
    "M: the same folder named in another case, and by its short name"
    cg = HOME/"cargo home for tests"; rm(cg); cg.mkdir(); put(cg/"config.toml", "[alias]\nzz = 'version'\n"); put(cg/"cooldown.toml", "# mine\n"); s0 = {p.name: p.read_bytes() for p in cg.iterdir()}
    short = run("cmd", "/c", f'for %I in ("{cg}") do @echo %~sI')[1]; print("short:", short)
    for n, name in enumerate([str(cg), str(cg).upper(), str(cg).lower(), short]):
        sch("apply", "--accept-user-overwrite", "--release-age-hours", str(48 + 24 * n), env={**os.environ, "CARGO_HOME": name}, only="refused|argo home|ARGO HOME|CARGOH|sch:")
    print("record:", [x for x in json.loads(REC.read_bytes())["files"] if "argo" in x.lower()]); print(os.listdir(cg))
    sch("remove", env={**os.environ, "CARGO_HOME": str(cg)}, only="refused|argo home|ARGO HOME|CARGOH|sch:")
    print("as before:", {p.name: p.read_bytes() for p in cg.iterdir()} == s0, os.listdir(cg)); rm(cg)
