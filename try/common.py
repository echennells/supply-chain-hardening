"""Helpers for trials of sch on a Windows machine that is thrown away."""
import json, os, re, shutil, subprocess, sys, time
from pathlib import Path
SCH, BASE = r"C:\sch\sch.exe", r"C:\schbase\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
NPM = "npm lifecycle scripts blocked"

def run(*cmd, cwd=HOME, timeout=300, **more):
    try:
        return subprocess.run([str(c) for c in cmd], cwd=cwd, env={k: str(v) for k, v in {**env, **more}.items()}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, -99, "TIMEOUT", "")

def report(cwd=HOME, exe=SCH, **more):
    p = run(exe, "verify", "--json", cwd=cwd, **more)
    if not p.stdout.startswith("{"):
        print("no report:", p.returncode, p.stdout[-800:], p.stderr[-800:]); return {"rows": [], "project_files": []}
    return json.loads(p.stdout)

def rows(cwd=HOME, exe=SCH, **more):
    return {r["protection"]: r for r in report(cwd, exe, **more)["rows"]}

def status(found): return {n: r["status"] for n, r in found.items()}

def diff(a, b): return {n: (a.get(n, {}).get("status"), b.get(n, {}).get("status"), b.get(n, {}).get("detail", "")[:230]) for n in sorted(a.keys() | b.keys()) if a.get(n, {}).get("status") != b.get(n, {}).get("status")}

def link(name, target, *kind):
    p = subprocess.run(f'cmd /d /c mklink {" ".join(kind)} "{name}" "{target}"', capture_output=True, text=True, errors="replace")
    if p.returncode: print("mklink:", name, target, p.stdout, p.stderr)

def say(*a): print(*a, flush=True)
