import json, os, re, shutil, subprocess, sys, time
from pathlib import Path
SCH = sys.argv[1]
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir|JAVA_HOME)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}


def run(*cmd, cwd=None, input=None, **more):
    p = subprocess.run(cmd, cwd=cwd or HOME, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, input=input)
    return p.returncode, (p.stdout + p.stderr).strip()


def ps(text):
    e = {k: v for k, v in env.items() if k != "PSMODULEPATH"}
    p = subprocess.run(["powershell", "-NoProfile", "-Command", "$ProgressPreference='SilentlyContinue'; " + text], env=e, capture_output=True, text=True, errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


def disk(letter, size, fs, extra=""):
    f = rf"C:\{letter}.vhdx"
    script = f'create vdisk file="{f}" maximum={size} type=expandable\nselect vdisk file="{f}"\nattach vdisk\ncreate partition primary\nassign letter={letter}\n'
    rc, out = run("diskpart", input=script)
    print(f"-- {letter}: diskpart {rc}", out.splitlines()[-1:])
    rc, out = ps(f"Format-Volume -DriveLetter {letter} {fs} -Force -Confirm:$false | Format-List DriveLetter,FileSystem,Size | Out-String" if fs.startswith("-") else f"Format-Volume -DriveLetter {letter} -FileSystem {fs} -Force -Confirm:$false | Format-List DriveLetter,FileSystem,Size | Out-String")
    print(f"-- {letter}: format {fs} {rc}", " ".join(out.split())[:300])


disk("F", 300, "FAT32")
disk("X", 300, "exFAT")
disk("R", 3000, "ReFS")
disk("V", 60000, "-DevDrive")
disk("N", 300, "NTFS")
print(ps("Get-Volume | Format-Table DriveLetter,FileSystem,FileSystemType,Size | Out-String")[1])
os.makedirs(r"C:\shared", exist_ok=True)
print(run("icacls", r"C:\shared", "/inheritance:r", "/grant", os.environ["USERNAME"] + ":(OI)(CI)F", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F"))
print(ps(r"New-SmbShare -Name shared -Path C:\shared -FullAccess Everyone | Out-String")[1][:300])
print(run("net", "use", "Z:", r"\\localhost\shared"))
print(run("subst", "S:", r"C:\shared"))
os.makedirs(r"C:\mnt", exist_ok=True)
print(ps(r"$p = Get-Partition -DriveLetter N; Add-PartitionAccessPath -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -AccessPath C:\mnt")[1][:300])
(rc, out) = run("icacls", "Z:\\", )
print("icacls Z:", rc, out[:300])
for d in "FXRVN":
    if os.path.exists(d + ":\\"):
        Path(d + ":\\f.txt").write_text("x")
        print("icacls", d, run("icacls", d + ":\\f.txt")[1][:200], run("icacls", d + ":\\")[1][:400])


def session(home, appdata=None, local=None, **more):
    e = {"USERPROFILE": home, "APPDATA": appdata or home.rstrip("\\") + r"\AppData\Roaming", "LOCALAPPDATA": local or home.rstrip("\\") + r"\AppData\Local"}
    os.makedirs(e["APPDATA"], exist_ok=True)
    os.makedirs(e["LOCALAPPDATA"], exist_ok=True)
    return {**e, **more}


def tree(d):
    out = {}
    for p in Path(d).rglob("*"):
        if p.is_file():
            try:
                out[str(p.relative_to(d))] = p.stat().st_size
            except OSError as x:
                out[str(p.relative_to(d))] = str(x)
    return out


def go(title, cwd=None, keep=None, exe=SCH, **e):
    print(f"\n######## {title}  {e}", flush=True)
    for cmd in (["preflight"], ["apply"], ["apply"], ["verify"], ["verify", "--json"], ["remove"]):
        t = time.time()
        try:
            rc, out = run(exe, *cmd, cwd=cwd, **e)
        except Exception as x:
            print("!!", cmd, x); continue
        if cmd[-1] == "--json":
            try:
                d = json.loads(out[out.index("{"):])
            except ValueError:
                print("no json", out[:200]); continue
            print("   rows:", {s: sum(r["status"] == s for r in d["rows"]) for s in ("OK", "WEAK", "GAP", "N/A")}, "warnings", str(d.get("warnings"))[:600])
            for r in d["rows"]:
                if r["protection"] in ("npm age gate", "pip native age gate", "cargo publish-age gate", "bundler cooldown", "uv age gate", "npm lifecycle scripts blocked", "bundler age gate", "rubygems age gate"):
                    print("     ", r["status"], r["protection"], "|", r["detail"][:260])
            continue
        lines = out.splitlines()
        if cmd == ["preflight"]:
            lines = lines[-3:]
        elif cmd == ["verify"]:
            lines = lines[-6:]
        elif len(lines) > 22:
            lines = [l for l in lines if not re.match(r"\s*(created|unchanged|would|removed)", l)][-22:]
        print(f"--- {' '.join(cmd)} exit {rc}, {time.time() - t:.1f} s\n   " + "\n   ".join(l[:330] for l in lines), flush=True)


go("usual")
for title, h in (("mapped", r"Z:\ann"), ("fat", r"F:\ann"), ("exfat", r"X:\ann"), ("refs", r"R:\ann"), ("dev", r"V:\ann"), ("unc", r"\\localhost\shared\bob"), ("subst", r"S:\carl"), ("mounted", r"C:\mnt\dora")):
    if title != "unc" and not os.path.exists(h[:3]):
        continue
    os.makedirs(h, exist_ok=True)
    Path(h, ".npmrc").write_text("; mine\nfund=false\n")
    if title in ("refs", "dev", "mounted"):
        print(run("icacls", h, "/inheritance:r", "/grant", os.environ["USERNAME"] + ":(OI)(CI)F", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F")[1][-100:])
    before = tree(h)
    go("home on " + title, **session(h))
    after = tree(h)
    print("   left:", {k: v for k, v in after.items() if before.get(k) != v}, "gone:", [k for k in before if k not in after])
    go("HOME on " + title, HOME=h)
    print("   left:", {k: v for k, v in tree(h).items() if after.get(k) != v})
