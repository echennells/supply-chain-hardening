import json, os, re, shutil, subprocess, sys, time
from pathlib import Path
SCH = sys.argv[1]
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir|JAVA_HOME)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}


def run(*cmd, cwd=None, input=None, **more):
    e = {**env, **more}
    p = subprocess.run(cmd, cwd=cwd or HOME, env={k: v for k, v in e.items() if v is not None}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600, input=input)
    return p.returncode, (p.stdout + p.stderr).strip()


def ps(text):
    e = {k: v for k, v in env.items() if k != "PSMODULEPATH"}
    p = subprocess.run(["powershell", "-NoProfile", "-Command", "$ProgressPreference='SilentlyContinue'; " + text], env=e, capture_output=True, text=True, errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()


def disk(letter, size, fs):
    f = rf"C:\{letter}.vhdx"
    run("diskpart", input=f'create vdisk file="{f}" maximum={size} type=expandable\nselect vdisk file="{f}"\nattach vdisk\ncreate partition primary\nassign letter={letter}\n')
    print(ps(f"Format-Volume -DriveLetter {letter} -FileSystem {fs} -Force -Confirm:$false | Format-List DriveLetter,FileSystem | Out-String")[1].split())


disk("F", 300, "FAT32")
disk("X", 300, "exFAT")
disk("R", 3000, "ReFS")
disk("N", 300, "NTFS")
me = os.environ["USERNAME"]
os.makedirs(r"C:\shared", exist_ok=True)
run("icacls", r"C:\shared", "/inheritance:r", "/grant", me + ":(OI)(CI)F", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F")
print(ps(r"New-SmbShare -Name shared -Path C:\shared -FullAccess Everyone | Out-String")[0])
print(run("net", "use", "Z:", r"\\localhost\shared"))
print(run("subst", "S:", r"C:\shared"))
os.makedirs(r"C:\mnt", exist_ok=True)
print(ps(r"$p = Get-Partition -DriveLetter N; Add-PartitionAccessPath -DiskNumber $p.DiskNumber -PartitionNumber $p.PartitionNumber -AccessPath C:\mnt")[0])
for d in ("R:\\", "N:\\"):
    run("icacls", d, "/inheritance:r", "/grant:r", me + ":(OI)(CI)F", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F", "/remove", "Users", "Everyone", "CREATOR OWNER")
newer = HOME / "newer"
npm = shutil.which("npm")
for cmd in ([sys.executable, "-m", "venv", str(newer)], [str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1", "uv==0.13.15"],
            [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "npm@12.2.3", "pnpm@11.29.1", "yarn@1.22.22"]):
    print(run(*cmd)[1][-300:])
no_py = os.pathsep.join(d for d in env["PATH"].split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
env["PATH"] = str(newer / "Scripts") + os.pathsep + str(HOME / "programs") + os.pathsep + no_py
ROWS = ("npm age gate", "npm lifecycle scripts blocked", "pnpm age gate", "pip native age gate", "uv age gate", "cargo publish-age gate", "bundler publish-age gate", "rubygems publish-age gate", "gradle HTTPS-only repos", "composer plugin execution blocked", "go toolchain pinned to local")
base = {}


def rows(cwd=None, exe=SCH, **more):
    rc, out = run(exe, "verify", "--json", cwd=cwd, **more)
    if not out.startswith("{"):
        print("   verify:", rc, out[:500])
        return None, {}
    d = json.loads(out)
    return d, {r["protection"]: r for r in d["rows"]}


def show(title, cwd=None, exe=SCH, **more):
    d, r = rows(cwd, exe, **more)
    print(f"\n### {title}", flush=True)
    if d is None:
        return r
    print("   files:", [f.get("path") for f in d.get("project_files") or []], [f.get("path") for f in d.get("project_sources") or []], {k: v for k, v in d.items() if k not in ("rows", "project_files", "project_sources", "result", "scope", "generated", "surface")})
    for n, x in r.items():
        b = base.get(n)
        if b is None or (b["status"], b["detail"]) != (x["status"], x["detail"]):
            print("    ", (b or {}).get("status"), "->", x["status"], n, "|", x["detail"][:300])
    return r


def sch(*args, lines=12, **more):
    rc, out = run(SCH, *args, **more)
    keep = [l for l in out.splitlines() if not re.match(r"\s*(created|unchanged|would create|removed|== |note: (npm |The pip|A pip|sch finds))", l)]
    print(f"--- sch {' '.join(args)} -> {rc}\n    " + "\n    ".join(l[:420] for l in keep[:lines]), flush=True)
    return rc, out
