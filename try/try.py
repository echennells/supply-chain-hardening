import ctypes
from lib import *
env0 = {k_: v for k_, v in os.environ.items() if k_.upper() != 'PSMODULEPATH'}
def ps(x): return run("powershell", "-NoProfile", "-Command", x, env=env0)
def dp(txt): put(r"C:\dp.txt", txt); return run("diskpart", "/s", r"C:\dp.txt")
def part(f):
    title(f.__doc__); t = time.time()
    try: reset(); f()
    except Exception as e:
        import traceback; traceback.print_exc(file=sys.stdout)
    print(f"[{time.time()-t:.0f} s]"); sys.stdout.flush()
me = os.environ["USERNAME"]

def own():
    "Who owns the top of a new drive, by the program that formatted it; and does apply take a private folder there?"
    print("D:", sddl("D:\\"))
    for i, how in enumerate(("diskpart", "format", "Format-Volume")):
        L = "KLM"[i]; fmt = "format fs=ntfs quick\n" if how == "diskpart" else ""
        dp(f'create vdisk file="C:\\{L}.vhd" maximum=100 type=expandable\nselect vdisk file="C:\\{L}.vhd"\nattach vdisk\ncreate partition primary\n{fmt}assign letter={L}\n')
        if how == "format": print(run("cmd", "/c", f"echo y| format {L}: /fs:ntfs /q /v:x")[0])
        if how == "Format-Volume": print(ps(f"Format-Volume -DriveLetter {L} -FileSystem NTFS -Force -Confirm:$false | Out-Null"))
        at = Path(f"{L}:\\mine"); at.mkdir(); icacls(at, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F"); print(how, "root:", sddl(f"{L}:\\"))
        sch("preflight", env={**os.environ, "CARGO_HOME": str(at)}, only=r"refused  .*|would.*cooldown")

@part
def power():
    "Power cut: what is on the disk itself, without what Windows still has in memory, right after a command or in the middle of it"
    OLD = "[alias]\nzz = 'version'\n" + "# old line\n" * 400
    def attach(f): c, o = dp(f'select vdisk file="{f}"\nattach vdisk\nselect partition 1\nassign letter=P\n'); return c
    def detach(f): dp(f'select vdisk file="{f}"\ndetach vdisk\n')
    V = r"C:\p.vhd"; C = r"C:\p2.vhd"
    dp(f'create vdisk file="{V}" maximum=48 type=fixed\nselect vdisk file="{V}"\nattach vdisk\ncreate partition primary\nformat fs=ntfs quick\nassign letter=P\n')
    at = Path("P:\\mine"); at.mkdir(); icacls(at, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F"); e = {**os.environ, "CARGO_HOME": str(at)}
    def image():
        n = ps("(Get-Partition -DriveLetter P).DiskNumber")[1]
        fd = os.open(rf"\\.\PhysicalDrive{n}", os.O_RDONLY | os.O_BINARY); size = os.path.getsize(V) - 512
        def shot():
            os.lseek(fd, 0, 0); b = bytearray()
            while len(b) < size: b += os.read(fd, min(1 << 20, size - len(b)))
            return bytes(b)
        return fd, shot
    import random; random.seed(3)
    def start(): 
        for x in at.iterdir(): rm(x)
        put(at/"config.toml", OLD); put(at/"note.txt", "a" * 6000); run("fsutil", "volume", "flush", "P:")
    def look(data, t):
        foot = None; detach(V)
        with open(V, "rb") as f: f.seek(-512, 2); foot = f.read()
        with open(C, "wb") as f: f.write(data); f.write(foot)
        c = attach(C); r = {}
        for x in sorted(at.iterdir()):
            b = x.read_bytes(); r[re.sub(r"\.\d+\.2026\S+", ".copy~", x.name)] = "old" if b == OLD.encode() else ("as sch writes it" if b in NEW.values() else f"OTHER {len(b)} bytes, zero {b.count(0)}, {b[:30]}")
        print("  ", t, "attach", c, r); detach(C); attach(V)
    start(); sch("apply", "--accept-user-overwrite", env=e, only="refused  |sch:"); NEW = {x.name: x.read_bytes() for x in at.iterdir() if not x.name.endswith("~")}; sch("remove", env=e, show=False); reset()
    # Control: a program that does not flush.
    start(); fd, shot = image(); (at/"tmp").write_bytes(b"n" * 6000); os.replace(at/"tmp", at/"note.txt"); d = shot(); os.close(fd); look(d, "control, written and renamed without a flush:")
    for what in ("apply", "remove"):
        for cut in (None, .0, .003, .006, .01, .015, .02, .025, .03, .035, .04, .05, .06, .08, .1, .13):
            reset(); start()
            if what == "remove": sch("apply", "--accept-user-overwrite", env=e, show=False); run("fsutil", "volume", "flush", "P:")
            fd, shot = image(); p = subprocess.Popen([SCH, what] + (["--accept-user-overwrite"] if what == "apply" else []), env=e, stdout=subprocess.DEVNULL)
            if cut is None: p.wait()
            else:
                while not MARK.exists() and p.poll() is None: pass
                time.sleep(cut)
                stopped = ctypes.windll.ntdll.NtSuspendProcess(ctypes.c_void_p(int(p._handle)))
                if stopped: print("not stopped", stopped)
            d = shot(); same = shot() == d
            if not same: print("the disk changed between two pictures")
            if cut is not None: ctypes.windll.ntdll.NtResumeProcess(ctypes.c_void_p(int(p._handle)))
            p.wait(); os.close(fd); look(d, f"{what}, {'at its end' if cut is None else f'{cut} s after its first write'}:")
