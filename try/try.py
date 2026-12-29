from lib import *
import lib
MINE = {ROAM/"go/env": "GOFLAGS=-v\n", HOME/".gemrc": "gem: --no-document\n", HOME/".npmrc": "fund=false\n//r.example.test/:_authToken=synthetic\n"}
def mine():
    for p, t in MINE.items(): put(p, t)
def back(): return all(p.exists() and p.read_bytes().decode() == t for p, t in MINE.items())
me = os.environ["USERNAME"]; NOW, NEW = r"C:\sch\sch.exe", r"C:\sch2\sch.exe"
print(run(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "/nologo", r"/out:C:\sch\scan.exe", "try\\scan.cs"))
def part(f):
    title(f.__doc__); t = time.time()
    try: reset(); f()
    except Exception as e:
        import traceback; traceback.print_exc(file=sys.stdout)
    lib.SCH = NOW; print(f"[{time.time()-t:.0f} s]"); sys.stdout.flush()

@part
def h():
    "H: a program that opens each new file (or only each renamed one) for a moment without FILE_SHARE_DELETE; the build as it is, and one with DELETE from the start and a second try"
    for exe in (NOW, NEW):
        lib.SCH = exe
        for ms, only in ((20, 0), (300, 0), (20, 1), (300, 1)):
            n = 4; bad = {"apply": 0, "remove": 0}; marker = 0; stuck = 0; lines = []; left = 0; took = 0
            for i in range(n):
                reset(); mine()
                s = subprocess.Popen([r"C:\sch\scan.exe", str(HOME), str(ms)] + ["renamed"] * only, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); s.stdout.readline(); t0 = time.time()
                for what in ("apply", "remove"):
                    c, o = sch(what, show=False)
                    if c: bad[what] += 1; lines += [f"{what}: {l[:330]}" for l in o.splitlines() if "refused  " in l or "remove: refused" in l][:3]
                    marker += MARK.exists(); left += len([x for x in leftovers() if "tmp" in x])
                took += time.time() - t0; s.stdin.write("\n"); s.stdin.flush(); seen = s.stdout.readline().strip(); s.wait()
                m = MARK.exists(); c, o = sch("remove", show=False)
                if c or not back() or m: stuck += 1
            print(f"{exe} {ms} ms{' renamed files only' if only else ''}, {n} rounds: not well {bad}, marker there after a command {marker}, cannot be undone by a quiet remove {stuck}, temporary files seen {left}, last run {seen}, {took/n:.1f} s a round")
            for l in sorted(set(re.sub(r"tmp-\w+|\.\d+\.2026\S+", "*", l) for l in lines))[:5]: print("    " + l)
        sys.stdout.flush()

@part
def e():
    "E: the record held for 0.6 s after the first change on the disk, both builds; then held the other way: DELETE asked for, everything shared"
    for exe in (NOW, NEW):
        lib.SCH = exe
        for what in ("apply", "remove"):
            reset(); mine(); sch("apply", show=False); hs = []
            def watch():
                while not MARK.exists(): pass
                hx = hold(REC); hs.append(hx); time.sleep(0.6); close(hx)
            t = threading.Thread(target=watch); t.start(); c, o = sch(*([what, "--release-age-hours", "72"] if what == "apply" else [what]), show=False); t.join()
            print(exe, what, "exit", c, "held", bool(hs and hs[0]), "marker", MARK.exists(), [l[:200] for l in o.splitlines() if "refused  " in l]); rm(MARK)
            c, o = sch("remove", show=False); print("   remove afterwards: exit", c, "mine back", back(), "refused lines", len([l for l in o.splitlines() if "refused  " in l]))
    lib.SCH = NOW; reset(); mine(); sch("apply", show=False); hx = hold(REC, share=7, access=0x00010080)
    try: open(REC).close(); print("open() in Python works")
    except OSError as x: print("open() in Python while a handle with DELETE is open:", x)
    c, o = sch("remove", show=False); print("sch remove meanwhile: exit", c, back(), REC.exists()); close(hx)

@part
def m():
    "M: CARGO_HOME written in two ways, in turn"
    cg = HOME/"cargo home"; rm(cg); cg.mkdir(); put(cg/"config.toml", "[alias]\nzz = 'version'\n"); s0 = {p.name: p.read_bytes() for p in cg.iterdir()}
    for name, hours in ((str(cg), "48"), (str(cg).lower(), "72"), (str(cg), "72"), (str(cg), "96")):
        print(name, hours); sch("apply", "--accept-user-overwrite", "--release-age-hours", hours, env={**os.environ, "CARGO_HOME": name}, only="refused|argo home|sch:")
    sch("remove", env={**os.environ, "CARGO_HOME": str(cg)}, only="refused|argo home|sch:")
    print("as before:", {p.name: p.read_bytes() for p in cg.iterdir()} == s0, os.listdir(cg)); rm(cg)

@part
def kk():
    "K: no room on the disk"
    for leave in (0, 100_000):
        reset(); mine(); sch("apply", show=False); a = tree(); free = shutil.disk_usage("C:\\").free
        for i in range(6):
            c, o = run("fsutil", "file", "createnew", rf"C:\big{i}.bin", str(max(shutil.disk_usage("C:\\").free - leave, 0) // 4096 * 4096))
        f1 = shutil.disk_usage("C:\\").free; c, o = sch("apply", "--release-age-hours", "72", show=False); c2, o2 = sch("remove", show=False); f2 = shutil.disk_usage("C:\\").free
        for i in range(6): rm(rf"C:\big{i}.bin")
        print("free", f1, f2, "| apply exit", c, [l[:260] for l in o.splitlines() if "refused  " in l][:3], "| remove exit", c2, o2[:200], "| marker", MARK.exists(), "changed", len([x for x in a if tree().get(x) != a[x]]), "empty", [x for x in tree() if (HOME/x).stat().st_size == 0], "temporary", [x for x in tree() if "tmp" in x])
        rm(MARK); sch("remove", only="sch:"); print("  mine back:", back())

@part
def l():
    "L: a folder in which the account may do all but delete what is there against its list, and a file it may only read"
    d = ROAM/"go"; d.mkdir(parents=True); put(d/"env", MINE[ROAM/"go/env"])
    for x in (d, d/"env"): icacls(x, "/inheritance:r"); icacls(x, "/remove:g", "*S-1-5-18", "*S-1-5-32-544"); 
    icacls(d, "/grant:r", f"{me}:(OI)(CI)(RX,W,WDAC)"); icacls(d/"env", "/grant:r", f"{me}:R"); print(sddl(d), sddl(d/"env"))
    for n in range(2): sch("apply", only="refused|go.env|sch:"); print(os.listdir(d))
    for x in os.listdir(d): print("   ", x, sddl(d/x))
    run("icacls", d, "/reset", "/T")
