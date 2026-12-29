"""trial.py BEFORE NOW: the same sessions, judged by two builds of sch, beside what the tools do."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

BUILDS = {"before": sys.argv[1], "now": sys.argv[2]}
SCH = sys.argv[2]
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP, NPM, NPMAGE = "pip native age gate", "npm lifecycle scripts blocked", "npm age gate"
UNC = lambda p: r"\\localhost\C$" + str(p)[2:]
SLASH = lambda p: UNC(p).replace("\\", "/")


def run(*cmd, cwd=HOME, **more):
    try:
        return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, -1, "", repr(e))


def one(*cmd, **more):
    p = run(*cmd, **more)
    return (p.stdout + p.stderr).strip().replace("\n", " | ")[:300]


def head(text):
    print("\n==", text, flush=True)


def both(label, *names, cwd=HOME, **more):
    names = names or (PIP,)
    out = {}
    for build, sch in BUILDS.items():
        start = time.time()
        p = run(sch, "verify", "--json", cwd=cwd, **more)
        took = time.time() - start
        if not p.stdout.startswith("{"):
            print(f"  {label}: {build}: no JSON:", (p.stdout + p.stderr)[-400:])
            continue
        doc = json.loads(p.stdout)
        out[build] = doc
        rows = {r["protection"]: r for r in doc["rows"]}
        for n in names:
            r = rows.get(n)
            print(f"  {label} [{build:6} {took:4.0f}s] {n}: " + (f"{r['status']}  {r['detail'][:330]}" if r else "no such row"), flush=True)
    if len(out) == 2:
        a, b = ({r["protection"]: r["status"] for r in out[k]["rows"]} for k in ("before", "now"))
        diff = {n: (a.get(n), b.get(n)) for n in {**a, **b} if a.get(n) != b.get(n)}
        print("    differ:", diff or "nothing")
    return out


def python_of(name, **more):
    return one(env["COMSPEC"], "/d", "/c", f"{name} -m pip --version", **more)


newer, older = HOME / "newer", HOME / "older"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    for cmd in ([sys.executable, "-m", "venv", str(d)], [str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v]):
        if (p := run(*cmd)).returncode:
            sys.exit(p.stdout + p.stderr)
usual = env["PATH"]
no_py = os.pathsep.join(d for d in usual.split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
with_py = no_py + r";C:\Windows"
FIRST = str(newer / "Scripts") + ";"
env["PATH"] = FIRST + no_py
print(run(SCH, "apply").stdout[-300:])
clone = HOME / "clone"
clone.mkdir()
(HOME / "mark").mkdir()
mark = HOME / "started.txt"
(HOME / "mark/main.go").write_text(f'package main\n\nimport "os"\n\nfunc main() {{ os.WriteFile(`{mark}`, nil, 0o600) }}\n')
print(one("go", "build", "-o", str(HOME / "mark/mark.exe"), str(HOME / "mark/main.go"), GOCACHE=str(HOME / "gocache"), GOPATH=str(HOME / "gopath")))

head("5. starters of Python's install manager")
import hashlib
import urllib.request  # noqa
MANAGER = ("https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi", "6df62e8acfb84b6a2b5a6c4d19ff6fdafab7e63f346304e9a6caed3554b4995c")
msi = HOME / "manager.msi"
urllib.request.urlretrieve(MANAGER[0], msi)
if hashlib.sha256(msi.read_bytes()).hexdigest() != MANAGER[1]:
    sys.exit("another file than expected")
print("msiexec:", run("msiexec", "/i", str(msi), "/qn").returncode)
for key in (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python"):
    run("reg", "delete", key, "/f")
print(one(r"C:\Program Files\PyManager\pymanager.exe", "install", "3.14")[-200:])
own = HOME / "AppData/Local/Python"
starter = own / "bin/python.exe"
target = Path(str(starter) + ".__target__")
print("  there:", sorted(x.name for x in (own / "bin").iterdir())[:20], repr(target.read_bytes()))
MGR = r"C:\Program Files\PyManager;C:\Windows\System32"
p = f"{own}\\bin;{MGR}"
who = lambda c, **more: one(env["COMSPEC"], "/d", "/c", f"{c} -c \"import sys; print(sys.executable)\"", **more)


def ask(label, **more):
    more.setdefault("PATH", p)
    print(" ", label, "| python:", who("python", **more), "| python3:", who("python3", **more), "| py:", who("py", **more))
    both(label, PIP, NPM, **more)


ask("usual")
core = Path(target.read_text().strip()).parent
ask("in its folder", cwd=own)
ask("in the folder of the Python", cwd=core)
ask("active, old pip", VIRTUAL_ENV=str(older))
ask("active, new pip", VIRTUAL_ENV=str(newer))
ask("activated, old pip", VIRTUAL_ENV=str(older), PATH=f"{older}\\Scripts;{p}")
ask("activated, new pip", VIRTUAL_ENV=str(newer), PATH=f"{newer}\\Scripts;{p}")
ask("active, gone", VIRTUAL_ENV=str(HOME / "gone"))
ask("active, on a share", VIRTUAL_ENV=UNC(older))
ask("no py", PATH=f"{own}\\bin;C:\\Windows\\System32")
ask("no py, in the folder of the Python", PATH=f"{own}\\bin;C:\\Windows\\System32", cwd=core)
usual_target = target.read_bytes()
print(one(str(core / "python.exe"), "-m", "venv", str(clone / ".venv")), one(str(clone / ".venv/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"))
target.write_text(str(clone / ".venv/Scripts/python.exe"))
ask("a starter for the Python of the project", cwd=clone)
target.write_text(UNC(older / "Scripts/python.exe"))
ask("a starter for one on another machine")
target.write_text(str(HOME / "gone/python.exe"))
ask("a starter for one that is gone")
target.write_bytes(usual_target)
letters = HOME / "Jörg"
letters.mkdir()
config = HOME / "AppData/Roaming/Python/pymanager.json"
config.parent.mkdir(parents=True, exist_ok=True)
config.write_text(json.dumps({"install_dir": str(letters / "Python"), "global_dir": str(letters / "Python/bin"), "download_dir": str(letters / "dl")}))
print(one(r"C:\Program Files\PyManager\pymanager.exe", "install", "3.13")[-300:])
there = letters / "Python/bin/python.exe.__target__"
print("  there:", there.exists() and there.read_bytes())
q = f"{letters}\\Python\\bin;{MGR}"
print("  pip:", one(who("python", PATH=q), "-m", "pip", "--version"))
ask("in a folder with a letter outside ASCII", PATH=q)
config.unlink()

head("6. an activated environment with a letter outside ASCII, and py")
print(one(str(core / "python.exe"), "-m", "venv", str(letters / "newer")), one(str(letters / "newer/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"))
q = f"{letters}\\newer\\Scripts;{p}"
print("  python:", python_of("python", PATH=q), "| py:", python_of("py", PATH=q))
ask("on PATH only", PATH=q)
ask("activated", PATH=q, VIRTUAL_ENV=str(letters / "newer"))
print(one(str(core / "python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"))
print("  python:", python_of("python", PATH=q), "| py:", python_of("py", PATH=q))
ask("on PATH only, py has an old pip", PATH=q)
