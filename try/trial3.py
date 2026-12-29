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
default = one(env["COMSPEC"], "/d", "/c", 'py -c "import sys; print(sys.executable)"', PATH=W[1:])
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
for v in (UNC(older), SLASH(older), "/\\" + UNC(older)[2:], str(HOME / r"linked\older"), str(older)):
    print(" ", v, "-> py is", python_of("py", VIRTUAL_ENV=v, PATH=SAME), "| python is", python_of("python", VIRTUAL_ENV=v, PATH=SAME))
    both(v[:24], VIRTUAL_ENV=v, PATH=SAME)
both("on a share, //", cwd=UNC(HOME), VIRTUAL_ENV=SLASH(older), PATH=SAME)
print(one(sys.executable, "-m", "venv", UNC(HOME / "shareenv")), one(str(HOME / "shareenv/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"))
act = f"source '{SLASH(HOME)}/shareenv/Scripts/activate'"
print("  in Git Bash:", run(bash, "-lc", act + "; cmd //d //c 'set VIRTUAL_ENV'; python -m pip --version; py -m pip --version", PATH=SAME).stdout.replace("\n", " | "))
in_bash("activated in Git Bash", act, PATH=SAME)
in_bash("activated in Git Bash, without its folder on PATH", 'OLD=$PATH; ' + act + '; PATH=$OLD', PATH=SAME)

head("B. PATH")
for d in (SLASH(older / "Scripts"), str(HOME / r"linked\older\Scripts")):
    p = f"{d};{SAME}"
    print(" ", d, "python is", python_of("python", PATH=p))
    both(d[:24], PIP, NPM, PATH=p)

head("C. the working folder")
(clone / "npm.cmd").write_text("@echo of the project\r\n")
for cwd in (clone, HOME / r"linked\clone"):
    print(" ", cwd, "npm is", one(env["COMSPEC"], "/d", "/c", "npm --version", cwd=cwd, PATH=SAME))
    both(str(cwd)[-14:], NPM, cwd=cwd, PATH=SAME)
(clone / "npm.cmd").unlink()

head("D. one program that is a link to another machine")
uvs = {}
for v in ("0.13.15", "0.8.0"):
    d = HOME / ("uv" + v)
    print(one(sys.executable, "-m", "venv", str(d)), one(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "uv==" + v))
    uvs[v] = d / "only"
    uvs[v].mkdir()
    shutil.copy(d / "Scripts/uv.exe", uvs[v])
(HOME / "bin").mkdir()
run("cmd", "/c", "mklink", str(HOME / "bin/uv.exe"), UNC(uvs["0.8.0"] / "uv.exe"))
print(run(SCH, "apply", PATH=f"{uvs['0.13.15']};{SAME}").returncode)
p = f"{HOME}\\bin;{uvs['0.13.15']};{SAME}"
print("  uv is", one(env["COMSPEC"], "/d", "/c", "uv --version", PATH=p))
print("  it says", one(env["COMSPEC"], "/d", "/c", "uv venv x && uv pip compile --no-header - <NUL", PATH=p)[:300])
both("linked uv.exe", "uv age gate", PATH=p)

head("E. a letter outside ASCII")
letters = HOME / "Jörg"
letters.mkdir()
three = Path(r"C:\hostedtoolcache\windows\Python")
old = next(three.glob("3.12*")) / "x64/python.exe"
print(one(str(old), "-m", "pip", "install", "-q", "pip==25.0.1"))
for name, v in (("newer", "26.3.1"), ("older", "25.0.1")):
    print(one(sys.executable, "-m", "venv", str(letters / name)), one(str(letters / name / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v))
p = f"{letters}\\newer\\Scripts;{node}{W}"
print("  python:", python_of("python", PATH=p, PY_PYTHON="3.12"), "| py:", python_of("py", PATH=p, PY_PYTHON="3.12"))
both("python there, py another", PATH=p, PY_PYTHON="3.12")
q = f"{newer}\\Scripts;{node}{W}"
both("the same without such a letter", PATH=q, PY_PYTHON="3.12")
print("  python:", python_of("python", PATH=q, VIRTUAL_ENV=str(letters / "older")), "| py:", python_of("py", PATH=q, VIRTUAL_ENV=str(letters / "older")))
both("VIRTUAL_ENV there, python another", PATH=q, VIRTUAL_ENV=str(letters / "older"))
both("the same without such a letter", PATH=q, VIRTUAL_ENV=str(older))

head("G. a folder below Program Files")
me = os.environ["USERNAME"]
one("net", "localgroup", "makers", "/add")
one("net", "localgroup", "makers", me, "/add")
DENO = "deno publish-age gate"
for label, grants in {"nothing": [], "files only": [me + ":(OI)(IO)M"], "a group, files only": ["makers:(OI)(IO)M"], "a group": ["makers:(OI)(CI)M"], "folders below": [me + ":(CI)(IO)M"], "one file": "file"}.items():
    work = Path(r"C:\Program Files\work")
    work.mkdir()
    run("icacls", str(work), "/setowner", "SYSTEM")
    for g in grants if isinstance(grants, list) else []:
        run("icacls", str(work), "/grant", g)
    shutil.copy(HOME / "mark/mark.exe", work / "deno.exe")
    if grants == "file":
        run("icacls", str(work / "deno.exe"), "/grant", me + ":M")
    run("icacls", str(work), "/setowner", "SYSTEM", "/T")
    for b, sch in BUILDS.items():
        mark.unlink(missing_ok=True)
        doc, _ = rows_of(sch, work, {"PATH": SAME})
        r = {r["protection"]: r for r in doc["rows"]}.get(DENO, {})
        print(f"  {label} [{b}] started: {mark.exists()}", r.get("status"), r.get("detail", "")[:160], flush=True)
    shutil.rmtree(work)

head("H. folders of the system")
for d in (r"C:\Program Files", r"C:\Program Files\Git", r"C:\Program Files\nodejs"):
    both(d, "env unvouched variables", NPM, cwd=d)
for d in (r"C:\Program Files\Git", r"C:\Program Files\Git\cmd", r"C:\Program Files\Git\usr\bin", r"C:\Program Files\PowerShell\7", r"C:\Program Files\OpenSSH", r"C:\Program Files\Git\bin"):
    print("  ", one("icacls", d)[:500])
    print("   owner:", one("powershell", "-NoProfile", "-Command", f"(Get-Acl '{d}').Owner"))
print("  PATH:", [d for d in env["PATH"].split(";") if "program files" in d.lower()])

head("I. HOME")
ann = HOME / "ann"
ann.mkdir()
(ann / ".npmrc").write_text("ignore-scripts=false\n")
print("  Git Bash hands on:", one(bash, "-c", "cmd //d //c 'set HOME'", HOME=SLASH(ann)), "||", one(bash, "-c", "cmd //d //c 'set HOME'", HOME=UNC(ann)))
for h in (UNC(ann), SLASH(ann), str(ann)):
    print(" ", h, "npm says ignore-scripts =", one(env["COMSPEC"], "/d", "/c", "npm config get ignore-scripts", HOME=h, PATH=SAME))
    both(h[:24], NPM, HOME=h, PATH=SAME)

head("J. a volume in a folder, a link from the top of the drive")
(HOME / "volume").mkdir()
volume = one("mountvol", "C:\\", "/L")
one("mountvol", str(HOME / "volume"), volume)
(HOME / "tools").mkdir()
both("at the end of PATH, a volume", PIP, NPM, PATH=f"{SAME};{HOME}\\volume{str(HOME)[2:]}\\tools")
both("active", PIP, NPM, PATH=f"{HOME}\\volume{str(newer)[2:]}\\Scripts;{node}{W}", VIRTUAL_ENV=f"{HOME}\\volume{str(newer)[2:]}")
one("mountvol", str(HOME / "volume"), "/D")
one("cmd", "/c", "mklink", "/D", str(HOME / "rooted"), str(HOME / "tools")[2:])
both("at the end of PATH, a link from the top of the drive", PIP, NPM, PATH=f"{SAME};{HOME}\\rooted")

head("K. uv python install --default, the only Python that py knows")
u = str(HOME / "uv0.13.15/Scripts/uv.exe")
print(one(u, "python", "install", "--default", "3.14", UV_PYTHON_PREFERENCE="only-managed")[-120:])
for key in (r"HKLM\SOFTWARE\Python", r"HKLM\SOFTWARE\WOW6432Node\Python", r"HKCU\Software\Python\PythonCore"):
    run("reg", "delete", key, "/f")
p = f"{HOME}\\.local\\bin;{node}{W}"
print("  py -0p:", one("py", "-0p", PATH=p))
for c in ("py", "python"):
    print(" ", c, one(env["COMSPEC"], "/d", "/c", c + ' -c "import sys; print(sys.executable)"', PATH=p), python_of(c, PATH=p))
both("uv's python and py", PATH=p)
