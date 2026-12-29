import json, os, re, shutil, subprocess, sys, time
from pathlib import Path
SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}

def head(s): print("\n== " + s, flush=True)

def run(*cmd, cwd=HOME, **more):
    e = {**env, **more}
    e = {k: v for k, v in e.items() if v is not None}
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)

def must(*cmd, **kw):
    p = run(*cmd, **kw)
    if p.returncode: print("cannot:", cmd, (p.stdout + p.stderr)[-700:], flush=True)
    return p

def rows(cwd=HOME, **more):
    p = run(SCH, "verify", "--json", cwd=cwd, **more)
    if not p.stdout.startswith("{"):
        print("no JSON:", p.stdout[-500:], p.stderr[-800:]); return {}
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}

def diff(base, found, long=330):
    n = 0
    for k, r in found.items():
        b = base.get(k)
        if not b or b["status"] != r["status"]:
            n += 1
            print(f"   {b and b['status']} -> {r['status']}  {k}: {r['detail'][:long]}")
    for k in base:
        if k not in found: print("   gone:", k); n += 1
    print(f"   {n} rows differ", flush=True)

def show(found, *names, long=400):
    for k, r in found.items():
        if any(k.startswith(n) for n in names): print(f"   {r['status']}  {k}: {r['detail'][:long]}", flush=True)

def cmdline(line, cwd=HOME, **more):
    p = run(env["COMSPEC"], "/d", "/c", line, cwd=cwd, **more)
    return (p.stdout + p.stderr).strip()

def ps(line, cwd=HOME, **more):
    p = run("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", line, cwd=cwd, **more)
    return (p.stdout + p.stderr).strip()

def setup(extra=()):
    npm = shutil.which("npm")
    newer = HOME / "newer"
    must(sys.executable, "-m", "venv", str(newer))
    must(str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1", "uv==0.13.15")
    must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "pnpm@11.29.1", *extra)
    path = env["PATH"]
    no_py = os.pathsep.join(d for d in path.split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
    env["PATH"] = str(newer / "Scripts") + os.pathsep + str(HOME / "programs") + os.pathsep + no_py
    return npm, newer, path, no_py

EARLIER = str(Path(SCH).parent / "earlier" / "sch.exe")
def both(what, names, cwd=HOME, long=230, **more):
    global SCH
    for label, exe in (("earlier", EARLIER), ("now", SCH)):
        p = run(exe, "verify", "--json", cwd=cwd, **more)
        if not p.stdout.startswith("{"): print("no JSON", label, p.stdout[-300:], p.stderr[-300:]); continue
        for r in json.loads(p.stdout)["rows"]:
            if r["protection"] in names: print(f"   {label:8}{r['status']:5}{r['protection']}: {r['detail'][:long]}", flush=True)
def counts(label, cwd=HOME, **more):
    for name, exe in (("earlier", EARLIER), ("now", SCH)):
        p = run(exe, "verify", "--json", cwd=cwd, **more)
        c = {}
        for r in json.loads(p.stdout)["rows"]: c[r["status"]] = c.get(r["status"], 0) + 1
        print(f"   {label}: {name:8}{dict(sorted(c.items()))}", flush=True)
