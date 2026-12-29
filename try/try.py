import os, sys, subprocess, shutil
sys.path.insert(0, os.path.dirname(__file__))
from lib import *

W = Path(r"C:\t")
W.mkdir(exist_ok=True)
ME = os.environ["USERNAME"]


def cmd(*a, quiet=False):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, errors="replace")
    if p.returncode and not quiet:
        print("    !", " ".join(map(str, a))[:200], "->", p.returncode, (p.stdout + p.stderr).strip()[-300:])
    return (p.stdout + p.stderr).strip()


def ps(text):
    env = {n: v for n, v in os.environ.items() if n.upper() != "PSMODULEPATH"}
    p = subprocess.run(["powershell", "-NoProfile", "-Command", text], capture_output=True, text=True, errors="replace", env=env)
    return (p.stdout + p.stderr).strip()


def diskpart(*lines):
    put(W / "dp.txt", "\r\n".join(lines) + "\r\n")
    return cmd("diskpart", "/s", W / "dp.txt")


def lock(d, *grants):
    Path(d).mkdir(parents=True, exist_ok=True)
    cmd("icacls", d, "/inheritance:r", "/grant:r", *(grants or (ME + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")))


vhd = W / "m.vhd"
diskpart(f'create vdisk file="{vhd}" maximum=64 type=fixed', f'select vdisk file="{vhd}"', "attach vdisk", "create partition primary", "format fs=ntfs quick", "assign letter=M")

title("W3 who owns the top folder of a drive, by the way it was formatted")
print("    C:", ps("(Get-Acl C:\\).Sddl"))
print("    D:", ps("(Get-Acl D:\\).Sddl"))
ways = (("diskpart", None), ("format.com", lambda: cmd("cmd", "/c", "format M: /FS:NTFS /Q /Y /V:x")),
        ("Format-Volume", lambda: print(ps("Format-Volume -DriveLetter M -FileSystem NTFS -Force -Confirm:$false | Out-Null"))),
        ("Format-Volume, owner then set to SYSTEM", lambda: cmd("icacls", "M:\\", "/setowner", "*S-1-5-18")))
for n, (label, do) in enumerate(ways):
    if do:
        do()
    print(f"  {label}: M: ", ps("(Get-Acl M:\\).Sddl"))
    lock(r"M:\mine")
    h, env = home(f"w3{n}")
    run(envfor(h, CARGO_HOME=r"M:\mine"), "preflight", keep=r"M:\\|^\S*\d+ files", limit=4)

title("W6 a picture of the disk right after sch ended, then attached as another disk")

diskpart(f'select vdisk file="{vhd}"', "select partition 1", "format fs=ntfs quick")
cmd("icacls", "M:\\", "/setowner", "*S-1-5-18", quiet=True)
disk = ps("(Get-Partition -DriveLetter M).DiskNumber")
lock(r"M:\mine")


def picture(out):
    with open(r"\\.\PhysicalDrive%s" % disk, "rb", buffering=0) as d, open(out, "wb") as o:
        left = 64 * 1024 * 1024
        while left > 0:
            b = d.read(min(left, 1 << 20))
            if not b:
                break
            o.write(b)
            left -= len(b)


def flush():
    ps("Write-VolumeCache -DriveLetter M")


taken = []
for i in range(3):
    for p in Path(r"M:\mine").iterdir():
        p.unlink()
    put(r"M:\mine\config.toml", "[net]\nretry = 3\n")
    h, env = home(f"w6{i}")
    env = envfor(h, CARGO_HOME=r"M:\mine")
    flush()
    c, _ = run(env, "apply", show=False)
    picture(W / f"apply{i}.raw")
    live = {p.name: p.stat().st_size for p in Path(r"M:\mine").iterdir()}
    taken.append((f"apply{i}", c, live))
    flush()
    c, _ = run(env, "remove", show=False)
    picture(W / f"remove{i}.raw")
    live = {p.name: p.stat().st_size for p in Path(r"M:\mine").iterdir()}
    taken.append((f"remove{i}", c, live))
    flush()
diskpart(f'select vdisk file="{vhd}"', "detach vdisk")
with open(vhd, "rb") as f:
    f.seek(-512, 2)
    foot = f.read(512)
for name, code, live in taken:
    raw = W / f"{name}.raw"
    with open(raw, "ab") as f:
        f.write(foot)
    img = W / f"{name}.vhd"
    os.replace(raw, img)
    diskpart(f'select vdisk file="{img}"', "attach vdisk")
    letter = ps(f"(Get-DiskImage -ImagePath '{img}' | Get-Disk | Get-Partition | Where-Object DriveLetter).DriveLetter")
    if len(letter) != 1:
        diskpart(f'select vdisk file="{img}"', "select partition 1", "assign letter=N")
        letter = "N"
    d = Path(letter + r":\mine")
    seen = {p.name: p.stat().st_size for p in d.iterdir()} if d.exists() else "no folder"
    print(f"  {name}: sch exit {code}\n      as Windows showed it then: {live}\n      on the disk below:         {seen}")
    diskpart(f'select vdisk file="{img}"', "detach vdisk")
    img.unlink()

title("W10 no room left on the drive that holds the home folder, first apply")
diskpart(f'select vdisk file="{vhd}"', "attach vdisk")
diskpart(f'select vdisk file="{vhd}"', "select partition 1", "assign letter=M") if not Path("M:\\").exists() else None
diskpart(f'select vdisk file="{vhd}"', "select partition 1", "format fs=ntfs quick")
cmd("icacls", "M:\\", "/setowner", "*S-1-5-18", quiet=True)
lock("M:\\home")
h, env = home("w10", base=Path("M:\\home"))
userfiles(h)
orig = state(h)
with open(r"M:\fill", "wb", buffering=0) as f:
    for size in (1 << 20, 1 << 16, 4096, 512):
        while True:
            try:
                if f.write(b"x" * size) != size:
                    break
            except OSError:
                break
print("    free bytes:", shutil.disk_usage("M:\\").free)
run(env, "apply", limit=12)
rec = h / ".config/supply-chain-hardening/record.json"
now = state(h)
print("    files written or changed:", sum(1 for n in now if now[n] != orig.get(n)), "marker:", (h / ".sch-apply-pending").exists(), "record:", rec.exists())
if (h / ".sch-apply-pending").exists():
    os.remove(h / ".sch-apply-pending")
os.remove(r"M:\fill")
print("  room made again, marker deleted by hand:")
run(env, "remove", limit=6, keep=r"refused|^\S*\d+ files|nothing")
now = state(h)
print("    user files as before sch:", all(now.get(n) == orig[n] for n in orig), "copies left:", [n for n in odd(h) if n.endswith("~")])


def listing(d):
    return {p.name: hex(k.GetFileAttributesW(str(p))) for p in Path(d).iterdir()}


title("W7 a read-only config.toml on a mapped network drive, and the same on a local folder")
lock(r"C:\v")
print("   ", cmd("net", "use", "H:", r"\\localhost\C$"))
for label, via, real in (("mapped H:", r"H:\v\mine", r"C:\v\mine"), ("local C:", r"C:\v\mine2", r"C:\v\mine2")):
    Path(real).mkdir(exist_ok=True)
    put(real + r"\config.toml", "[net]\nretry = 3\n")
    cmd("attrib", "+r", real + r"\config.toml")
    h, env = home("w7" + label[0])
    env = envfor(h, CARGO_HOME=via)
    print("  " + label)
    run(env, "preflight", keep=r"mine|^\S*\d+ files", limit=4)
    for _ in range(2):
        run(env, "apply", keep=r"mine|^\S*\d+ files", limit=5)
    print("    in the folder:", listing(real))

title("W8 a folder where the account may write and may not delete")
d = Path(r"C:\v\nodel")
lock(d, ME + ":(OI)(CI)(RX,W)", "*S-1-5-18:(OI)(CI)F")
put(d / "config.toml", "[net]\nretry = 3\n")
h, env = home("w8")
env = envfor(h, CARGO_HOME=str(d))
for _ in range(2):
    run(env, "apply", keep=r"nodel|tmp|^\S*\d+ files", limit=6)
    print("    in the folder:", {p.name: p.stat().st_size for p in d.iterdir()})
