"""trial.py BEFORE NOW: the same sessions, judged by two builds of sch, beside what the tools do."""
import json
import winreg
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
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


def rows_of(sch, cwd, more):
    start = time.time()
    p = run(sch, "verify", "--json", cwd=cwd, **more)
    at = p.stdout.find("{")
    try:
        return json.loads(p.stdout[at:]), time.time() - start
    except ValueError:
        return {"rows": [], "error": (p.stdout + p.stderr)[-300:]}, time.time() - start


def both(label, *names, cwd=HOME, **more):
    names = names or (PIP,)
    with ThreadPoolExecutor(2) as pool:
        got = {b: pool.submit(rows_of, sch, cwd, more) for b, sch in BUILDS.items()}
    out = {b: f.result() for b, f in got.items()}
    for b, (doc, took) in out.items():
        rows = {r["protection"]: r for r in doc["rows"]}
        for n in names:
            r = rows.get(n)
            print(f"  {label} [{b:6} {took:3.0f}s] {n}: " + (f"{r['status']}  {r['detail'][:300]}" if r else doc.get("error", "no such row")), flush=True)
    x, y = ({r["protection"]: r["status"] for r in out[b][0]["rows"]} for b in ("before", "now"))
    print("    differ:", {n: (x.get(n), y.get(n)) for n in {**x, **y} if x.get(n) != y.get(n)} or "nothing", flush=True)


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
(HOME / "which.py").write_text("import sys\nprint(ascii(sys.executable))\n")
who = lambda c, **more: one(env["COMSPEC"], "/d", "/c", f"{c} {HOME}\\which.py", **more)


def ask(label, **more):
    more.setdefault("PATH", p)
    print(" ", label, "| python:", who("python", **more), "| python3:", who("python3", **more), "| py:", who("py", **more))
    both(label, PIP, NPM, **more)



core = Path(target.read_text().strip()).parent
usual_target = target.read_bytes()
ask("usual")
ask("active, old pip", VIRTUAL_ENV=str(older))
print(one(str(core / "python.exe"), "-m", "venv", str(clone / ".venv")), one(str(clone / ".venv/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"))
target.write_text(str(clone / ".venv/Scripts/python.exe"))
ask("a starter for the Python of the project", cwd=clone)
target.write_text(UNC(older / "Scripts/python.exe"))
ask("a starter for one on another machine")
target.write_text(str(HOME / "gone/python.exe"))
ask("a starter for one that is gone")
target.write_bytes(usual_target)

# The manager puts its Pythons where a person says, here in the folder that is worked in.
place = Path("C:\\work")
place.mkdir()
config = HOME / "AppData/Roaming/Python/pymanager.json"
config.parent.mkdir(parents=True, exist_ok=True)
config.write_text(json.dumps({"install_dir": str(place / "pythons")}))
print(one(r"C:\Program Files\PyManager\pymanager.exe", "install", "3.13")[-160:])
print("  targets:", {x.name: x.read_text() for x in (own / "bin").glob("python*.__target__") if "w" not in x.name})
ask("its Pythons in the working folder", cwd=place)
ask("the same, no py", cwd=place, PATH=f"{own}\\bin;C:\\Windows\\System32")

letters = HOME / "Jörg"
letters.mkdir()
config.write_text(json.dumps({"install_dir": str(letters / "Python"), "global_dir": str(letters / "Python/bin")}))
print(one(r"C:\Program Files\PyManager\pymanager.exe", "install", "3.14")[-160:])
print("  py list:", one("py", "list", PATH=MGR)[:400])
ask("a letter outside ASCII, only the manager on PATH", PATH=MGR)
ask("a letter outside ASCII, starters first", PATH=f"{letters}\\Python\\bin;{MGR}")
ask("a letter outside ASCII, VIRTUAL_ENV, starters first", PATH=f"{letters}\\Python\\bin;{MGR}", VIRTUAL_ENV=str(older))
