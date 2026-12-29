from lib import *
import lib
MINE = {ROAM/"go/env": "GOFLAGS=-v\n", HOME/".gemrc": "gem: --no-document\n", HOME/".npmrc": "fund=false\n//r.example.test/:_authToken=synthetic\n"}
def mine():
    for p, t in MINE.items(): put(p, t)
def back(): return all(p.exists() and p.read_bytes().decode() == t for p, t in MINE.items())
me = os.environ["USERNAME"]; USERS = "*S-1-5-32-545"
env0 = {k_: v for k_, v in os.environ.items() if k_.upper() != 'PSMODULEPATH'}
run(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "/nologo", r"/out:C:\sch\scan.exe", "try\\scan.cs")
def part(f):
    title(f.__doc__); t = time.time()
    try: reset(); f()
    except Exception as e:
        import traceback; traceback.print_exc(file=sys.stdout)
    print(f"[{time.time()-t:.0f} s]"); sys.stdout.flush()

@part
def h():
    "H: a program that opens each new file for a moment without FILE_SHARE_DELETE; the build as it is, and one whose new files are opened with DELETE from the start"
    for exe in (r"C:\sch\sch.exe", r"C:\sch\sch2.exe"):
        lib.SCH = exe
        for ms in (10, 200):
            n = 4; bad = {"apply": 0, "remove": 0}; marker = 0; stuck = 0; lines = []; left = 0
            for i in range(n):
                reset(); mine()
                s = subprocess.Popen([r"C:\sch\scan.exe", str(HOME), str(ms)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); s.stdout.readline()
                for what in ("apply", "remove"):
                    c, o = sch(what, show=False)
                    if c: bad[what] += 1; lines += [f"{what}: {l[:330]}" for l in o.splitlines() if "refused  " in l][:3]
                    if MARK.exists(): marker += 1; rm(MARK)
                    left += len([x for x in leftovers() if "tmp" in x])
                s.stdin.write("\n"); s.stdin.flush(); seen = s.stdout.readline().strip(); s.wait()
                c, o = sch("remove", show=False)
                if c or not back(): stuck += 1
            print(f"{exe} {ms} ms, {n} rounds: not well {bad}, marker left {marker}, not put back by a quiet remove afterwards {stuck}, temporary files seen {left}, last run {seen}")
            for l in lines[:5]: print("    " + l)
        sys.stdout.flush()
    lib.SCH = r"C:\sch\sch.exe"

@part
def b():
    "B: a file with nothing but the list of its folder, in which Users may read; both builds"
    for exe in (r"C:\sch\sch.exe", r"C:\sch\sch2.exe"):
        lib.SCH = exe; reset(); mine(); d = ROAM/"go"; icacls(d, "/grant", USERS + ":(OI)(CI)RX"); icacls(d/"env", "/reset")
        print(exe, "\n  before ", sddl(d/"env")); sch("apply", show=False); print("  applied", sddl(d/"env")); sch("remove", show=False); print("  removed", sddl(d/"env"), MINE[d/"env"] == (d/"env").read_bytes().decode()); print("  .gemrc ", sddl(HOME/".gemrc"))
    lib.SCH = r"C:\sch\sch.exe"

@part
def t():
    "T: a second drive, and a mapped one"
    txt = 'create vdisk file="C:\\n.vhdx" maximum=300 type=expandable\nselect vdisk file="C:\\n.vhdx"\nattach vdisk\nconvert gpt\ncreate partition primary\nassign letter=N\n'
    put(r"C:\dp.txt", txt); run("diskpart", "/s", r"C:\dp.txt"); print(run("powershell", "-NoProfile", "-Command", "Format-Volume -DriveLetter N -FileSystem NTFS -Force -Confirm:$false | Select -Expand FileSystemType", env=env0))
    print("fresh root:", sddl("N:\\")); at = Path("N:\\mine"); at.mkdir(); icacls(at, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F")
    def cargo(at):
        put(at/"config.toml", "[alias]\nzz = 'version'\n"); e = {**os.environ, "CARGO_HOME": str(at)}
        for a in ("apply", "remove"):
            sch(*([a, "--accept-user-overwrite"] if a == "apply" else [a]), env=e, only=r"refused|config\.toml|cooldown"); print("   ", os.listdir(at))
    cargo(at/"a"); print(run("icacls", "N:\\", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", USERS + ":RX")); print("root now:", sddl("N:\\")); cargo(at/"b")
    print(run("net", "use", "H:", r"\\localhost\C$")); n = Path(r"H:\zznet"); n.mkdir(); icacls(n, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F"); cargo(n/"plain")
    c = n/"readonly"; put(c/"config.toml", "[alias]\nzz = 'version'\n"); os.chmod(c/"config.toml", stat.S_IREAD); e = {**os.environ, "CARGO_HOME": str(c)}
    for i in range(2): sch("apply", "--accept-user-overwrite", env=e, only=r"refused|config\.toml|cooldown"); print("   ", os.listdir(c))
    for x in c.iterdir():
        if "tmp" in x.name: print(x.name, attrs(x), x.stat().st_size, sddl(x))
