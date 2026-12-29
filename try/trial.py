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

head("0. ordinary")
both("newer first, no py", PIP, NPM)
env["PATH"] = FIRST + with_py
print("  py:", one("py", "-0p"), "||", python_of("py"))
both("newer first, with py")
both("active", VIRTUAL_ENV=str(newer))
both("active, forward slashes", VIRTUAL_ENV=str(newer).replace("\\", "/"))
both("active, a slash at the end", VIRTUAL_ENV=str(newer) + "\\")
both("active, that is gone", VIRTUAL_ENV=str(HOME / "gone"))

head("1a. VIRTUAL_ENV on another machine, in each spelling")
for v in (UNC(older), SLASH(older), "/\\" + UNC(older)[2:], "\\/" + UNC(older)[2:], r"\\?\UNC" + UNC(older)[1:], "\\\\?\\" + str(older), "\\\\.\\" + str(older)):
    print(" ", v, "-> py is", python_of("py", VIRTUAL_ENV=v))
    both(v[:14], VIRTUAL_ENV=v)

head("1b. Git Bash on a share")
bash = r"C:\Program Files\Git\bin\bash.exe"
share_env = HOME / "shareenv"
print(one(sys.executable, "-m", "venv", UNC(share_env)))
print(one(str(share_env / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"))
text = (share_env / "Scripts/activate").read_text(errors="replace")
print("  activate:", [l for l in text.splitlines() if "VIRTUAL_ENV=" in l])
for active in ("shareenv", "older", "newer"):
    script = f"cd '{SLASH(HOME)}' && source {active}/Scripts/activate; pwd; echo \"$VIRTUAL_ENV\"; cmd //d //c 'set VIRTUAL_ENV' 2>/dev/null; python -c 'import sys; print(sys.executable)'; python -m pip --version; py -m pip --version"
    print(" ", active, ":", run(bash, "-lc", script).stdout.strip().replace("\n", " | "))
    for build, sch in BUILDS.items():
        posix = "/" + sch[0].lower() + sch[2:].replace("\\", "/")
        p = run(bash, "-lc", f"cd '{SLASH(HOME)}' && source {active}/Scripts/activate; '{posix}' verify --json")
        if p.stdout.lstrip().startswith("{"):
            rows = {r["protection"]: r for r in json.loads(p.stdout)["rows"]}
            print(f"    [{build}]", rows[PIP]["status"], rows[PIP]["detail"][:300], "|| npm", rows[NPM]["status"], rows[NPM]["detail"][:200])
        else:
            print(f"    [{build}]", (p.stdout + p.stderr)[-300:])
script = "source newer/Scripts/activate; cmd //d //c 'set VIRTUAL_ENV' 2>/dev/null; '/c/sch/sch.exe' verify --json"
p = run(bash, "-lc", script)
at = p.stdout.find("{")
rows = {r["protection"]: r for r in json.loads(p.stdout[at:])["rows"]}
print("  at home, newer active:", p.stdout[:at].strip(), rows[PIP]["status"], rows[PIP]["detail"][:200])

head("1c. PATH through another machine")
run("cmd", "/c", "mklink", "/D", str(HOME / "linked"), UNC(HOME))
paths = {
    "link": str(HOME / r"linked\older\Scripts"), "slashes": SLASH(older / "Scripts"), "slash backslash": "/\\" + UNC(older / "Scripts")[2:],
    "backslashes": UNC(older / "Scripts"),
}
for label, d in paths.items():
    p = f"{d};{FIRST}{no_py}"
    print(" ", label, d, "-> python at the Command Prompt is", python_of("python", PATH=p), "|| PowerShell:",
          one("powershell", "-NoProfile", "-Command", "python -m pip --version", PATH=p))
    both(label, PIP, NPM, PATH=p)

head("1d. one program that is a link to another machine, in a local folder")
uvs = {}
for v in ("0.13.15", "0.8.0"):
    d = HOME / ("uv" + v)
    print(one(sys.executable, "-m", "venv", str(d)), one(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "uv==" + v))
    uvs[v] = d / "only"
    uvs[v].mkdir()
    shutil.copy(d / "Scripts/uv.exe", uvs[v])
bin_ = HOME / "bin"
bin_.mkdir()
print(one("cmd", "/c", "mklink", str(bin_ / "uv.exe"), UNC(uvs["0.8.0"] / "uv.exe")))
p = f"{bin_};{uvs['0.13.15']};{env['PATH']}"
print("  uv is", one(env["COMSPEC"], "/d", "/c", "uv --version", PATH=p))
both("linked uv.exe", "uv age gate", PATH=p)

head("1e. the working folder behind a link to another machine")
(clone / "npm.cmd").write_text("@echo of the project\r\n")
(clone / ".npmrc").write_text("min-release-age=0\n")
(clone / "package.json").write_text("{}")
for cwd in (clone, HOME / r"linked\clone", UNC(clone)):
    print(" ", cwd, "npm is", one(env["COMSPEC"], "/d", "/c", "npm --version", cwd=cwd))
    out = both(str(cwd)[-14:], NPM, NPMAGE, cwd=cwd)
    for b, doc in out.items():
        print("    ", b, "project files:", [f.get("path") for f in doc.get("project_files") or []], "sources:", doc.get("project_sources"))
text = run(SCH, "verify", cwd=HOME / r"linked\clone").stdout
print("  text for the linked one:", [l for l in text.splitlines() if "project" in l.lower() or "folder" in l.lower()][:8])
(clone / "npm.cmd").unlink()

head("1f. aliases of a project's environment")
print(one(sys.executable, "-m", "venv", str(clone / ".venv")))
shutil.copy(HOME / "mark/mark.exe", clone / ".venv/Scripts/python.exe")
run("cmd", "/c", "mklink", "/J", str(HOME / "alias"), str(clone))
short = subprocess.run(f'for %I in ("{clone}") do @echo %~sI', shell=True, capture_output=True, text=True).stdout.strip()
for v in (str(HOME / r"alias\.venv"), str(clone).upper() + r"\.VENV", short + r"\.venv", str(clone) + r".\.venv", str(clone) + r"\.venv\.", ".venv", r".\.venv", r"..\clone\.venv", str(clone) + r"\x\..\.venv", "/Users/" + str(clone)[9:].replace("\\", "/") + "/.venv"):
    mark.unlink(missing_ok=True)
    both(v[-24:], cwd=clone, VIRTUAL_ENV=v)
    print("    started:", mark.exists())
shutil.rmtree(clone / ".venv")

head("1g. a volume in a folder, links that start at the drive")
(HOME / "volume").mkdir()
volume = one("mountvol", "C:\\", "/L")
print(volume, one("mountvol", str(HOME / "volume"), volume))
inside = HOME / "volume" / str(newer)[3:]
print("  there:", inside.exists())
p = f"{inside}\\Scripts;{no_py}"
print("  python is", python_of("python", PATH=p))
both("volume on PATH", PIP, NPM, PATH=p)
both("volume active, with py", PIP, NPM, PATH=f"{inside}\\Scripts;{with_py}", VIRTUAL_ENV=str(inside))
print(one("mountvol", str(HOME / "volume"), "/D"))
print(one("cmd", "/c", "mklink", "/D", str(HOME / "rooted"), str(newer)[2:]))
both("a link from the top of the drive", PIP, NPM, PATH=f"{HOME}\\rooted\\Scripts;{no_py}")
print(one("cmd", "/c", "mklink", "/D", str(HOME / "relative"), "newer"))
both("a relative link", PIP, NPM, PATH=f"{HOME}\\relative\\Scripts;{no_py}")
print(one("cmd", "/c", "mklink", "/D", str(HOME / "dead"), r"\\203.0.113.7\share\bin"))
both("a link to a machine that is not there", PIP, NPM, PATH=f"{FIRST}{no_py};{HOME}\\dead")
both("the same, active", PIP, NPM, PATH=FIRST + with_py, VIRTUAL_ENV=str(HOME / "dead"))

head("2a. python in a folder with a letter outside ASCII, and another py")
letters = HOME / "Jörg"
letters.mkdir()
print(one(sys.executable, "-m", "venv", str(letters / "newer")), one(str(letters / "newer/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"))
p = f"{letters}\\newer\\Scripts;{with_py}"
print("  python:", python_of("python", PATH=p), "|| py:", python_of("py", PATH=p))
both("not active", PATH=p)

head("2b. a python.bat for one on another machine")
(HOME / "bat").mkdir()
(HOME / "bat/python.bat").write_text(f'@"{UNC(newer)}\\Scripts\\python.exe" %*\r\n')
p = f"{HOME}\\bat;{with_py}"
print("  python:", python_of("python", PATH=p), "|| py:", python_of("py", PATH=p))
both("python.bat", PATH=p)
(HOME / "bat/python.bat").write_text(f'@"{newer}\\Scripts\\python.exe" %*\r\n')
both("python.bat, local", PATH=p)

head("2c. uv python install --default")
u = str(HOME / "uv0.13.15/Scripts/uv.exe")
print(one(u, "python", "install", "--default", "3.14", UV_PYTHON_PREFERENCE="only-managed"))
p = f"{HOME}\\.local\\bin;{with_py}"
print("  py -0p:", one("py", "-0p", PATH=p))
print("  python:", one("python", "-c", "import sys; print(sys.executable)", PATH=p), python_of("python", PATH=p))
print("  py:", one("py", "-c", "import sys; print(sys.executable)", PATH=p), python_of("py", PATH=p))
both("uv's, and py", PATH=p)
both("uv's, and py for another", PATH=p, PY_PYTHON="3.12")

head("3. HOME elsewhere")
ann = HOME / "ann"
ann.mkdir()
GEM, BUNDLE = "rubygems publish-age gate", "bundler publish-age gate"
run("cmd", "/c", "mklink", "/D", str(HOME / "homelink"), UNC(ann))
for h in (UNC(ann), SLASH(ann), str(HOME / "homelink"), "ann", "%USERPROFILE%", str(HOME), str(HOME) + "\\", str(HOME).replace("\\", "/"), "C:"):
    for build, sch in BUILDS.items():
        p = run(sch, "apply", HOME=h)
        print(f"  apply with HOME={h} [{build}]: {p.returncode}", [l.strip()[:260] for l in (p.stdout + p.stderr).splitlines() if "HOME" in l][:3])
    print("    files there:", sorted(x.name for x in ann.iterdir()), "npm says", one(env["COMSPEC"], "/d", "/c", "npm config get min-release-age && npm config get userconfig", HOME=h))
    out = both(h[:20], NPM, NPMAGE, HOME=h)
    if out:
        print("    others:", {r["protection"]: r["status"] for r in out["now"]["rows"] if re.search("gem|bundler", r["protection"], re.I)})
print(one(SCH, "preflight", HOME=UNC(ann))[-300:])

head("4. a folder below Program Files")
base = {r["protection"]: r["status"] for r in json.loads(run(SCH, "verify", "--json").stdout)["rows"]}
me = os.environ["USERNAME"]
print(one("net", "localgroup", "makers", "/add"), one("net", "localgroup", "makers", me, "/add"))
for label, grants in {
    "nothing": [], "files only": [me + ":(OI)(IO)M"], "files only, write": [me + ":(OI)(IO)W"], "folders below": [me + ":(CI)(IO)M"], "read": [me + ":(OI)(CI)RX"],
    "all": [me + ":(OI)(CI)M"], "a group": ["makers:(OI)(CI)M"], "a group, files only": ["makers:(OI)(IO)M"], "one file": "file",
}.items():
    work = Path(r"C:\Program Files\work")
    work.mkdir()
    run("icacls", str(work), "/setowner", "SYSTEM")
    for g in grants if isinstance(grants, list) else []:
        run("icacls", str(work), "/grant", g)
    (work / "npm.cmd").write_text(f"@echo of the project>{mark}\r\n@echo of the project\r\n")
    if grants == "file":
        run("icacls", str(work / "npm.cmd"), "/grant", me + ":M")
    run("icacls", str(work), "/setowner", "SYSTEM", "/T")
    mark.unlink(missing_ok=True)
    print(" ", label, "|", one("icacls", str(work))[:200])
    both(label, NPM, cwd=work)
    print("    started:", mark.exists())
    shutil.rmtree(work)
for d in (r"C:\Program Files", r"C:\Program Files (x86)", r"C:\Program Files\nodejs", r"C:\Program Files\Git", r"C:\Windows", r"C:\Windows\System32"):
    now = {r["protection"]: r["status"] for r in json.loads(run(SCH, "verify", "--json", cwd=d).stdout)["rows"]}
    print("  in", d, {n: (base.get(n), s) for n, s in now.items() if base.get(n) != s} or "as usual")
