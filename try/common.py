"""Compares what two versions of sch verify say in the same session."""
import json, os, re, shutil, subprocess, sys, time, traceback
from pathlib import Path

NEW, OLD = r"C:\sch\sch.exe", r"C:\schold\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP, DENO, NPM, GRADLE, PNPM = "pip native age gate", "deno publish-age gate", "npm lifecycle scripts blocked", "gradle HTTPS-only repos", "pnpm age gate"
MARK = HOME / "started.txt"


def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=400)


def must(*cmd, **kw):
    p = run(*cmd, **kw)
    if p.returncode:
        print("   failed:", cmd, (p.stdout + p.stderr)[-600:])
    return p


def rows(sch, cwd=HOME, **more):
    t = time.time()
    p = run(sch, "verify", "--json", cwd=cwd, **more)
    took = time.time() - t
    if took > 45:
        print(f"   slow: {took:.0f} s")
    if not p.stdout.startswith("{"):
        print("   no rows:", p.returncode, (p.stdout + p.stderr)[-600:])
        return {}
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}


def both(what, *names, cwd=HOME, **more):
    """Prints the named rows of both versions, and every other row that differs."""
    out = {}
    for label, sch in (("old", OLD), ("new", NEW)):
        MARK.unlink(missing_ok=True)
        out[label] = rows(sch, cwd, **more)
        out[label + "ran"] = MARK.exists()
        MARK.unlink(missing_ok=True)
    print(f"-- {what}")
    for label in ("old", "new"):
        if out[label + "ran"]:
            print(f"   {label}: VERIFY STARTED THE MARKED PROGRAM")
        for n in names:
            r = out[label].get(n, {})
            print(f"   {label}: {r.get('status')} {n}: {r.get('detail', '')[:330]}")
    for n in out["new"] if out["old"] else ():
        a, b = out["old"].get(n, {}).get("status"), out["new"][n]["status"]
        if a != b and n not in names:
            print(f"   differs: {n}: old {a}, new {b}: {out['new'][n]['detail'][:200]}")
    sys.stdout.flush()
    return out


def part(f):
    print(f"\n==== {f.__name__}: {f.__doc__}", flush=True)
    try:
        f()
    except Exception:
        traceback.print_exc(file=sys.stdout)
    sys.stdout.flush()


def marker():
    d = HOME / "mark"
    d.mkdir(exist_ok=True)
    (d / "main.go").write_text(f'package main\n\nimport "os"\n\nfunc main() {{ os.WriteFile(`{MARK}`, nil, 0o600) }}\n')
    must("go", "build", "-o", str(d / "mark.exe"), str(d / "main.go"), GOCACHE=str(HOME / "gocache"))
    return d / "mark.exe"
