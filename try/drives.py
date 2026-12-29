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

title("W3 with the change: a drive as Format-Volume leaves it")
print(ps("Format-Volume -DriveLetter M -FileSystem NTFS -Force -Confirm:$false | Out-Null"))
print("    M: ", ps("(Get-Acl M:\\).Sddl"))
lock(r"M:\mine")
h, env = home("w3")
run(envfor(h, CARGO_HOME=r"M:\mine"), "preflight", keep=r"M:\\|^\S*\d+ files", limit=4)

title("W6 with the change: a picture of the disk right after sch ended, then attached as another disk")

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

