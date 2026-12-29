from lib import *
def part(f):
    title(f.__doc__); t = time.time()
    try: reset(); f()
    except Exception as e:
        import traceback; traceback.print_exc(file=sys.stdout)
    print(f"[{time.time()-t:.0f} s]"); sys.stdout.flush()
MINE = {ROAM/"go/env": "GOFLAGS=-v\n", HOME/".gemrc": "gem: --no-document\n", HOME/".npmrc": "fund=false\n//r.example.test/:_authToken=synthetic\n"}
def mine():
    for p, t in MINE.items(): put(p, t)
def back(): return {p.name: p.exists() and p.read_bytes().decode() == t for p, t in MINE.items()}
me = os.environ["USERNAME"]
USERS = "*S-1-5-32-545"

@part
def n():
    "N: how usual programs open a file they read (may another program rename over it meanwhile?)"
    p = HOME/"zz.txt"; put(p, "x"); f = open(p)
    print("open in Python:", run("cmd", "/c", f'echo y> "{HOME}\\zz2.txt" & move /y "{HOME}\\zz2.txt" "{p}"')); f.close()
    ps = subprocess.Popen(["powershell", "-NoProfile", "-Command", f"$f=[IO.File]::OpenRead('{p}'); 'ready'; Start-Sleep 5"], stdout=subprocess.PIPE, text=True); ps.stdout.readline()
    try: os.replace(HOME/"zz2.txt", p); print("File.OpenRead in .NET: replaced")
    except OSError as e: print("File.OpenRead in .NET:", e)
    ps.wait(); rm(p); rm(HOME/"zz2.txt")
    mine(); sch("apply", show=False)
    with open(REC) as f: f.read(1); sch("remove", only="record|sch:")
    sch("remove", only="refused|sch:"); print(back())

@part
def o1():
    "O1: encrypted files: what npm does with one, and an encrypted folder"
    mine(); npm = shutil.which("npm.cmd"); enc = lambda p: "encrypted" if int(attrs(p), 16) & 0x4000 else "plain"
    run("cipher", "/e", "/a", HOME/".npmrc"); print("before npm:", enc(HOME/".npmrc")); print(run(npm, "config", "set", "audit=false", "--location=user")); print("after npm config set:", enc(HOME/".npmrc"))
    run("cipher", "/e", ROAM/"go"); run("cipher", "/e", "/a", ROAM/"go/env"); print("folder of go: env", enc(ROAM/"go/env")); sch("apply", only="refused|sch:"); print({q.name: enc(q) for q in (ROAM/"go").iterdir()}); sch("remove", only="refused|sch:"); print({q.name: enc(q) for q in (ROAM/"go").iterdir()})

@part
def p():
    "P: who may change the record and the copies"
    for what in ("record", "copy", "folder", "copy read"):
        reset(); mine(); sch("apply", show=False); c = next(HOME.glob(".npmrc.*~"))
        if what == "record": icacls(REC, "/grant", USERS + ":M")
        if what == "copy": icacls(c, "/grant", USERS + ":M")
        if what == "copy read": icacls(c, "/grant", USERS + ":R")
        if what == "folder": icacls(REC.parent, "/grant", USERS + ":(OI)(CI)M")
        print("==", what); sch("remove", only=r"refused|sch:|\\.npmrc")
        icacls(REC.parent, "/reset", "/T") if REC.parent.exists() else None

@part
def q():
    "Q: a record with other entries in it"
    mine(); sch("apply", show=False); raw = REC.read_bytes(); rec = json.loads(raw); base = "/C" + str(HOME).replace("\\", "/")[2:]
    v = HOME/"victim.txt"; empty = HOME/"empty folder"; empty.mkdir(exist_ok=True)
    def entry(p): return {"sha256": hashlib.sha256(v.read_bytes()).hexdigest(), "prior": "absent"}
    for name in ("/victim.txt", "/VICTIM.TXT", "/victim.txt.", "/victim.txt ", "/victim.txt::$DATA", "/x\\..\\victim.txt", "/../" + HOME.name + "/victim.txt", "/victim.txt:s", "\\victim.txt"):
        put(v, "victim"); r = json.loads(raw); r["files"] = {base + name: entry(v)}; r["created_dirs"] = [base + "/empty folder"]; r.pop("order", None); REC.write_bytes(json.dumps(r).encode())
        c, o = sch("remove", show=False); print(repr(name), "exit", c, "file there:", v.exists(), "|", [l[:200] for l in o.splitlines() if "victim" in l.lower() or "record" in l][:2])
        REC.parent.mkdir(parents=True, exist_ok=True)
    print("keys of the record:", list(rec), "| an entry:", next(iter(rec["files"].items())))
    for x in (v, empty): rm(x) if x.is_file() else (x.exists() and os.rmdir(x))

@part
def r():
    "R: a terminal stands in a folder that sch made"
    sch("apply", show=False); h = hold(ROAM/"uv"); sch("remove", only="refused|uv|record|sch:"); close(h); sch("remove"); print("folder left:", (ROAM/"uv").exists())

@part
def s():
    "S: a folder with no entry for new files; and a mark of integrity"
    d = ROAM/"uv"; d.mkdir(); icacls(d, "/inheritance:r", "/grant:r", f"{me}:F"); mine(); icacls(HOME/".gemrc", "/setintegritylevel", "H")
    print(run("icacls", HOME/".gemrc")[1].splitlines()[-3:]); sch("apply", only="refused|sch:|uv.toml"); print(sddl(d/"uv.toml")); print(run("icacls", HOME/".gemrc")[1]); sch("remove", only="refused|sch:"); print(run("icacls", HOME/".gemrc")[1])

def cargo(at, env=None):
    at = Path(at); e = {**os.environ, "CARGO_HOME": str(at)}
    put(at/"config.toml", "[alias]\nzz = 'version'\n"); os.chmod(at/"config.toml", stat.S_IREAD); s0 = {p.name: p.read_bytes() for p in at.iterdir()}
    f = open(at/"config.toml") if env == "open" else None
    sch("apply", "--accept-user-overwrite", env=e, only=r"refused|config\.toml|cooldown|sch:|share|network"); 
    print("   ", os.listdir(at)); sch("remove", env=e, only=r"refused|config\.toml|cooldown|sch:"); print("    as before:", {p.name: p.read_bytes() for p in at.iterdir()} == s0, os.listdir(at), "read-only", not os.access(at/"config.toml", os.W_OK))
    rm(at)

@part
def t():
    "T: other file systems for CARGO_HOME"
    def disk(letter, fs, size, extra=""):
        txt = f'create vdisk file="C:\\{letter}.vhdx" maximum={size} type=expandable\nselect vdisk file="C:\\{letter}.vhdx"\nattach vdisk\nconvert gpt\ncreate partition primary\nassign letter={letter}\n'
        put(r"C:\dp.txt", txt); c, o = run("diskpart", "/s", r"C:\dp.txt"); print(letter, fs, c, o.splitlines()[-1:])
        print("   ", run("powershell", "-NoProfile", "-Command", f"Format-Volume -DriveLetter {letter} -FileSystem {fs} {extra} -Force -Confirm:$false | Select -Expand FileSystemType", env={k_: v for k_, v in os.environ.items() if k_.upper() != 'PSMODULEPATH'}))
    disk("R", "ReFS", 60000); disk("X", "exFAT", 300); disk("N", "NTFS", 300)
    for L in "RNX":
        m = Path(L + ":\\mine"); print("== " + L)
        try: m.mkdir()
        except OSError as e_: print(e_); continue
        icacls(L + ":\\", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", USERS + ":RX"); icacls(m, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F")
        cargo(m/"cargo")
    print(run("net", "use", "H:", r"\\localhost\C$")); at = Path(r"H:\zznet"); at.mkdir(); icacls(at, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F"); print("== mapped drive"); cargo(at/"cargo"); print(leftovers(), MARK.exists()); rm(at)
