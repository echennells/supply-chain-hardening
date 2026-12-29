"""A HOME that sch cannot read, and a project on a share, seen by two builds. For a machine that is thrown away."""
import json, os, re, shutil, subprocess, sys
from pathlib import Path
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
HOME = Path(env["USERPROFILE"])
OLD, NEW = r"C:\t\before\sch.exe", r"C:\t\now\sch.exe"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
def say(c, **more):
    p = run(env["COMSPEC"], "/d", "/c", c, **more)
    return (p.stdout + p.stderr).strip().replace("\n", " / ")[:300]
def both(label, *watch, **more):
    print("--", label)
    for sch in (OLD, NEW):
        p = run(sch, "verify", "--json", **more)
        for r in json.loads(p.stdout)["rows"]:
            if r["protection"] in watch:
                print(f"   [{Path(sch).parent.name}] {r['protection']}: {r['status']} | {r['detail'][:400]}", flush=True)
NPM, PIP = "npm lifecycle scripts blocked", "pip native age gate"
npm = shutil.which("npm")
print("apply", run(NEW, "apply").returncode)
both("the usual session", NPM, PIP)
for h in (r"\\localhost\C$\ann", r"Z:\ann", r"C:\Program Files"):
    print(h, "ignore-scripts:", say("npm config get ignore-scripts", HOME=h))
    both("HOME=" + h, NPM, HOME=h)
venv = HOME / "clone" / ".venv"
venv.parent.mkdir()
run(sys.executable, "-m", "venv", str(venv))
run(str(venv / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1")
env["PATH"] = r"C:\Windows\System32;C:\Windows"
share = r"\\localhost\C$" + str(venv.parent)[2:]
for cwd in (venv.parent, share):
    for v in (".venv", str(venv), r"Q:.venv", "C:.venv"):
        p = subprocess.run([r"C:\Windows\py.exe", "-m", "pip", "--version"], cwd=cwd, env={**env, "VIRTUAL_ENV": v}, capture_output=True, text=True)
        print("py in", cwd, "VIRTUAL_ENV=" + v, (p.stdout + p.stderr).strip()[:150])
        both("verify", PIP, cwd=cwd, VIRTUAL_ENV=v)
