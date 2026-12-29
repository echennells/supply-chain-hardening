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

W = r";C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0"
(HOME / "which.py").write_text("import sys\nprint(sys.executable)\n")
default = one(env["COMSPEC"], "/d", "/c", f"py {HOME}\\which.py", PATH=W[1:])
print("py starts", default, one(default, "-m", "pip", "--version"))
node = str(Path(shutil.which("npm")).parent)
SAME = f"{Path(default).parent};{Path(default).parent}\\Scripts;{node}{W}"
run("cmd", "/c", "mklink", "/D", str(HOME / "linked"), UNC(HOME))
bash = r"C:\Program Files\Git\bin\bash.exe"


def in_bash(label, script, name=PIP, **more):
    for b, sch in BUILDS.items():
        posix = "/" + sch[0].lower() + sch[2:].replace("\\", "/")
        p = run(bash, "-lc", f"{script}; '{posix}' verify --json", **more)
        at = p.stdout.find("{\n")
        try:
            r = {r["protection"]: r for r in json.loads(p.stdout[max(at, 0):])["rows"]}[name]
            print(f"  {label} [{b}] {r['status']} {r['detail'][:260]}", flush=True)
        except (ValueError, KeyError):
            print(f"  {label} [{b}]", (p.stdout + p.stderr)[-300:])



head("A. python and py are the same; VIRTUAL_ENV names an environment on another machine")
both("not active", PATH=SAME)
for v in (UNC(older), SLASH(older), "/\\" + UNC(older)[2:], str(HOME / r"linked\older")):
    print(" ", v, "-> py is", python_of("py", VIRTUAL_ENV=v, PATH=SAME), "| python is", python_of("python", VIRTUAL_ENV=v, PATH=SAME))
    both(v[:24], VIRTUAL_ENV=v, PATH=SAME)
print(one(sys.executable, "-m", "venv", UNC(HOME / "shareenv")), one(str(HOME / "shareenv/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"))
act = f"source '{SLASH(HOME)}/shareenv/Scripts/activate'"
in_bash("activated in Git Bash", act, PATH=SAME)
in_bash("activated in Git Bash, npm", act, NPM, PATH=SAME)
in_bash("activated in Git Bash, then another folder first on PATH", act + "; export PATH=\"$(cygpath '" + str(Path(default).parent) + "'):$PATH\"", PATH=SAME)
in_bash("only VIRTUAL_ENV", "export VIRTUAL_ENV=//localhost/C$/Users/runneradmin/shareenv", PATH=SAME)

head("B. PATH")
for d in (SLASH(older / "Scripts"), str(HOME / r"linked\older\Scripts"), UNC(older / "Scripts")):
    p = f"{d};{SAME}"
    print(" ", d, "python is", python_of("python", PATH=p))
    both(d[:24], PIP, NPM, PATH=p)

head("C. the working folder")
(clone / "npm.cmd").write_text("@echo of the project\r\n")
cwd = HOME / r"linked\clone"
print(" ", cwd, "npm is", one(env["COMSPEC"], "/d", "/c", "npm --version", cwd=cwd, PATH=SAME))
both("linked", NPM, cwd=cwd, PATH=SAME)
(clone / "npm.cmd").unlink()

head("D. one program that is a link to another machine")
exes = {}
for v in ("2.8.0", "2.3.0"):
    print(one(shutil.which("npm"), "install", "-g", "--no-audit", "--no-fund", "--ignore-scripts=false", "--min-release-age=0", "--prefix", str(HOME / ("deno" + v)), "deno@" + v)[-200:])
    found = [x for x in (HOME / ("deno" + v)).rglob("deno.exe") if x.stat().st_size > 10_000_000]
    exes[v] = found[0] if found else None
print("  ", exes)
if all(exes.values()):
    (HOME / "bin").mkdir()
    (HOME / "deno-new").mkdir()
    shutil.copy(exes["2.8.0"], HOME / "deno-new/deno.exe")
    run("cmd", "/c", "mklink", str(HOME / "bin/deno.exe"), UNC(exes["2.3.0"]))
    p = f"{HOME}\\bin;{HOME}\\deno-new;{SAME}"
    print("  deno is", one(env["COMSPEC"], "/d", "/c", "deno --version", PATH=p))
    both("linked deno.exe", "deno publish-age gate", PATH=p)

head("I. HOME")
ann = HOME / "ann"
ann.mkdir()
ruby = next(Path(r"C:\hostedtoolcache\windows\Ruby").glob("3.4*"), None) or next(Path(r"C:\hostedtoolcache\windows\Ruby").glob("*"))
ruby = str(ruby / "x64/bin")
print(one(ruby + r"\gem.cmd", "install", "bundler", "-v", "4.1.0", "--no-document", PATH=f"{ruby};{SAME}")[-200:])
R = f"{ruby};{SAME}"
BUNDLE = "bundler publish-age gate"
print("  apply:", [l for l in run(SCH, "apply", HOME=UNC(ann), PATH=R).stdout.splitlines() if "HOME" in l])
for h in (str(HOME), UNC(ann), SLASH(ann)):
    print(" ", h, "bundle:", one(env["COMSPEC"], "/d", "/c", "bundle --version && bundle config get cooldown", cwd=clone, HOME=h, PATH=R), "|| npm:", one(env["COMSPEC"], "/d", "/c", "npm config get ignore-scripts", cwd=clone, HOME=h, PATH=R))
    both(h[:24], BUNDLE, NPM, cwd=clone, HOME=h, PATH=R)
(ann / ".npmrc").write_text("ignore-scripts=false\n")
print("  with a .npmrc there, npm:", one(env["COMSPEC"], "/d", "/c", "npm config get ignore-scripts", cwd=clone, HOME=UNC(ann), PATH=R))
both("with a .npmrc there", NPM, cwd=clone, HOME=UNC(ann), PATH=R)

head("J. a volume in a folder, a link from the top of the drive")
(HOME / "volume").mkdir()
one("mountvol", str(HOME / "volume"), one("mountvol", "C:\\", "/L"))
(HOME / "tools").mkdir()
both("at the end of PATH, a volume", PIP, NPM, PATH=f"{SAME};{HOME}\\volume{str(HOME)[2:]}\\tools")
one("mountvol", str(HOME / "volume"), "/D")
one("cmd", "/c", "mklink", "/D", str(HOME / "rooted"), str(HOME / "tools")[2:])
both("at the end of PATH, a link from the top of the drive", PIP, NPM, PATH=f"{SAME};{HOME}\\rooted")
