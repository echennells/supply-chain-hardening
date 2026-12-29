from lib import *
def part(f):
    title(f.__doc__)
    try: reset(); f()
    except Exception as e:
        import traceback; traceback.print_exc(file=sys.stdout)
    sys.stdout.flush()

NUGET = '<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <packageSources>\n    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />\n  </packageSources>\n</configuration>'
MINE = {ROAM/"go/env": "GOFLAGS=-v\n", ROAM/"NuGet/NuGet.Config": NUGET, ROAM/"pip/pip.ini": "[global]\ntimeout = 60\n", ROAM/"uv/uv.toml": "native-tls = true\n", ROAM/"npm/etc/npmrc": "fund=false\n", HOME/".gemrc": "gem: --no-document\n", HOME/".npmrc": "fund=false\n//r.example.test/:_authToken=synthetic\n"}

@part
def a():
    "A: plain apply, for the list of files"
    sch("apply"); print(json.dumps(tree(), indent=1)); sch("remove", only="sch:|refused"); print(tree())

@part
def b():
    "B: files with the list of a folder in which other accounts may read"
    dirs = [ROAM/"go", ROAM/"NuGet", ROAM/"pip", ROAM/"uv", ROAM/"npm/etc"]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True); icacls(d, "/grant", "*S-1-5-32-545:(OI)(CI)RX")
    for p, t in MINE.items(): put(p, t)
    s0 = {p: sddl(p) for p in MINE}
    sch("apply", "--accept-user-overwrite", only="go|NuGet|pip|uv|npmrc|gemrc|sch:")
    s1 = {p: sddl(p) for p in MINE if p.exists()}
    for p in MINE: print(p.name, "\n   before ", s0[p], "\n   applied", s1.get(p))
    sch("remove", only="refused|sch:")
    for p in MINE: print(p.name, "same bytes", p.read_bytes().decode() == MINE[p], "\n   removed", sddl(p), "" if sddl(p) == s0[p] else "  <<< DIFFERENT")

@part
def c():
    "C: files with an entry of their own for a service account (LOCAL SERVICE:R), and one that gives the owner nothing but read"
    for p, t in MINE.items(): put(p, t); icacls(p, "/grant", "*S-1-5-19:R")
    icacls(ROAM/"uv/uv.toml", "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:R")
    s0 = {p: sddl(p) for p in MINE}
    sch("apply", "--accept-user-overwrite", only="refused|sch:")
    s1 = {p: sddl(p) for p in MINE if p.exists()}
    sch("remove", only="refused|sch:")
    for p in MINE:
        s2 = sddl(p); print(p.name, "same bytes", p.read_bytes().decode() == MINE[p], "\n   before ", s0[p], "\n   applied", s1[p], "" if s1[p] == s0[p] else "  <<< DIFFERENT", "\n   removed", s2, "" if s2 == s0[p] else "  <<< DIFFERENT")
    print(leftovers())

@part
def d():
    "D: a file that the person had Windows encrypt (EFS), one compressed, one with a second stream, a second name, an old creation time, another case"
    for p, t in MINE.items(): put(p, t)
    print(run("cipher", "/e", "/a", HOME/".npmrc")); print(run("compact", "/c", ROAM/"pip/pip.ini")[0])
    with open(str(ROAM/"uv/uv.toml") + ":note", "w") as f: f.write("mine")
    os.link(ROAM/"go/env", ROAM/"go/second")
    rm(ROAM/"NuGet/NuGet.Config"); put(ROAM/"NuGet/nuget.config", NUGET)
    run("powershell", "-NoProfile", "-Command", f"(Get-Item -Force '{HOME/'.gemrc'}').CreationTime = '2020-01-01'")
    def look(t):
        print(t)
        for q in [HOME/".npmrc", ROAM/"pip/pip.ini"] + list(HOME.glob(".npmrc.*~")): print("   ", q.name, attrs(q), "encrypted" if int(attrs(q), 16) & 0x4000 else "", "compressed" if int(attrs(q), 16) & 0x800 else "")
        print("    stream:", os.path.exists(str(ROAM/"uv/uv.toml") + ":note"), " names of go env:", os.stat(ROAM/"go/env").st_nlink, " created:", time.strftime("%Y", time.localtime(os.stat(HOME/".gemrc").st_birthtime)), " NuGet:", os.listdir(ROAM/"NuGet"))
    look("before"); sch("apply", "--accept-user-overwrite", only="refused|sch:"); look("applied"); sch("remove", only="refused|sch:"); look("removed")
    print("same bytes:", {p.name: p.read_bytes().decode() == t for p, t in MINE.items()})

@part
def e():
    "E: another program holds the record open without FILE_SHARE_DELETE while apply runs a second time"
    put(HOME/".npmrc", MINE[HOME/".npmrc"]); put(ROAM/"go/env", MINE[ROAM/"go/env"])
    sch("apply", only="sch:"); h = hold(REC); print("held", bool(h))
    sch("apply", "--release-age-hours", "72", only="refused|sch:|note"); close(h)
    print("released; left:", leftovers())
    sch("apply", "--release-age-hours", "72"); sch("verify", only="sch|record|unfinished"); sch("remove")
    rm(MARK); print("marker taken away by hand"); sch("remove"); print(tree())

@part
def f():
    "F: another program holds the record open without FILE_SHARE_DELETE while remove runs"
    for p in (HOME/".npmrc", ROAM/"go/env", ROAM/"NuGet/NuGet.Config"): put(p, MINE[p])
    t0 = tree(); sch("apply", only="sch:"); h = hold(REC); print("held", bool(h))
    sch("remove"); close(h); print("released; left:", leftovers(), "restored:", all(tree().get(k_) == v for k_, v in t0.items()))
    sch("remove"); sch("apply"); print(json.dumps(tree(), indent=1))

@part
def g():
    "G: another program holds one settings file open without FILE_SHARE_DELETE"
    for p in (HOME/".npmrc", ROAM/"go/env"): put(p, MINE[p])
    h = hold(HOME/".npmrc"); sch("preflight", only="refused|sch:|npmrc"); sch("apply", only="refused|sch:|npmrc"); close(h); print(leftovers())
    sch("apply", only="refused|sch:|npmrc"); print(leftovers())
    h = hold(HOME/".npmrc"); h2 = hold(ROAM/"go/env"); sch("remove", only="refused|sch:|npmrc|record"); close(h); close(h2); sch("remove", only="refused|sch:|npmrc|record")
    print("same bytes:", (HOME/".npmrc").read_bytes().decode() == MINE[HOME/".npmrc"], leftovers())
