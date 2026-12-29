"""Sessions on Windows, seen by two builds of sch. For a machine that is thrown away."""
import hashlib, json, os, re, shutil, subprocess, sys, traceback, urllib.request
from pathlib import Path

NEW, OLD = sys.argv[1:3]
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP, NPM, GRADLE = "pip native age gate", "npm age gate", "gradle HTTPS-only repos"
MANAGER = ("https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi", "6df62e8acfb84b6a2b5a6c4d19ff6fdafab7e63f346304e9a6caed3554b4995c")
CMD = env["COMSPEC"]


def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)


def rows(sch, cwd=HOME, **more):
    p = run(sch, "verify", "--json", cwd=cwd, **more)
    if not p.stdout.startswith("{"):
        return {"no answer": {"status": str(p.returncode), "detail": (p.stdout + p.stderr)[-500:]}}
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}


def both(label, *watch, cwd=HOME, **more):
    a, b = rows(OLD, cwd, **more), rows(NEW, cwd, **more)
    print("--", label)
    for name in watch:
        r = b.get(name)
        print(f"   {name}: {r and r['status']} | {(r or {}).get('detail', '')[:330]}")
    for name in sorted(set(a) | set(b)):
        x, y = a.get(name, {}).get("status"), b.get(name, {}).get("status")
        if x != y:
            print(f"   CHANGED {name}: {x} -> {y} | {b.get(name, {}).get('detail', '')[:260]}")
    sys.stdout.flush()
    return b


def part(f):
    print("=====", f.__name__, flush=True)
    try:
        f()
    except Exception:
        traceback.print_exc(file=sys.stdout)


def say(c, **more):
    p = run(CMD, "/d", "/c", c, **more)
    return (p.stdout + p.stderr).strip().replace("\r\n", " / ").replace("\n", " / ")[:300]


npm = shutil.which("npm")
newer, older = HOME / "newer", HOME / "older"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    run(sys.executable, "-m", "venv", str(d))
    run(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v)
run(str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "uv==0.13.15")
usual = env["PATH"]
env["PATH"] = str(newer / "Scripts") + ";" + usual
p = run(NEW, "apply")
print(p.returncode, p.stdout[-300:], p.stderr[-300:])
clone = HOME / "clone"
clone.mkdir()
both("at home", PIP, NPM, "uv age gate", GRADLE)


def folders():
    here = HOME / "uv.exe"
    shutil.copy(newer / "Scripts/uv.exe", here)
    keep = env["PATH"]
    env["PATH"] = str(HOME) + ";" + keep
    both("the home folder is on PATH and has uv.exe", "uv age gate")
    env["PATH"] = keep
    here.unlink()
    nodejs = Path(npm).parent
    env["PATH"] = keep.replace(str(nodejs), r"C:\PROGRA~1\nodejs")
    print(say("where npm"))
    both("in the folder of node, which PATH names in its short form", NPM, cwd=nodejs)
    env["PATH"] = keep
    both("in the folder of node", NPM, cwd=nodejs)
    both("in C:\\Windows", PIP, cwd=r"C:\Windows")
    both("in C:\\", PIP, cwd="C:\\")
    share = r"\\localhost\C$" + str(clone)[2:]
    both("in a folder on a share", NPM, PIP, cwd=share)
    (clone / "java.bat").write_text("@echo of the project\r\n")
    both("java.bat only", GRADLE, cwd=clone)
    (clone / "java.exe.bat").write_text("@echo of the project\r\n")
    print(say("java.exe -version", cwd=clone))
    both("java.exe.bat", GRADLE, cwd=clone)
    for n in ("java.bat", "java.exe.bat"):
        (clone / n).unlink()
    (clone / "java.exe").mkdir()
    (clone / "java.exe.cmd").write_text("@echo of the project\r\n")
    print(say("java.exe -version", cwd=clone))
    both("a folder java.exe and java.exe.cmd", GRADLE, cwd=clone)
    shutil.rmtree(clone / "java.exe")
    (clone / "java.exe.cmd").unlink()


def far():
    r = both("APPDATA on a share", cwd=HOME, APPDATA=r"\\localhost\C$" + str(HOME / "AppData/Roaming")[2:])
    print({n: x["status"] for n, x in r.items()})
    r = both("LOCALAPPDATA on a share", cwd=HOME, LOCALAPPDATA=r"\\localhost\C$" + str(HOME / "AppData/Local")[2:])
    print({n: x["status"] for n, x in r.items()})


def homes():
    closed = HOME / "closed"
    closed.mkdir()
    print(say(f'icacls "{closed}" /deny *S-1-1-0:(W)'))
    print(say(r"net use Y: \\localhost\C$"))
    print(say(r"subst X: " + str(HOME)))
    for h in (r"Z:\ann", "Z:\\", "A:\\", "Y:" + str(HOME)[2:], "Y:\\ann", "X:\\", "X:\\new", str(closed), str(closed / "new"), r"C:\Program Files\nodejs", r"\\localhost\C$\ann", r"C:\Windows\explorer.exe", "D:\\"):
        out = []
        for sch in (OLD, NEW):
            for what in ("preflight", "apply"):
                p = run(sch, what, HOME=h)
                note = next((l for l in (p.stdout + p.stderr).splitlines() if "HOME names it" in l), "")
                bad = next((l for l in (p.stdout + p.stderr).splitlines() if p.returncode and re.search("(?i)refus|fail|error|cannot", l)), "")
                out.append(f"{what} {p.returncode}{' noted' if note else ''}{' ' + bad[:200] if bad else ''}")
        r = rows(NEW, HOME=h)
        p = run(NEW, "remove", HOME=h)
        out.append(f"remove {p.returncode}")
        print(f"HOME={h}: {out} npm {r.get(NPM, r)['status'] if NPM in r else r}", flush=True)
    say("subst X: /d")
    say("net use Y: /delete /y")
    p = run(NEW, "apply")
    print("apply", p.returncode)
    print([str(p) for p in (closed / "new", Path(r"D:\.npmrc")) if p.exists()])


def pythons():
    msi = HOME / "manager.msi"
    urllib.request.urlretrieve(MANAGER[0], msi)
    if hashlib.sha256(msi.read_bytes()).hexdigest() != MANAGER[1]:
        print("another file")
        return
    print("msiexec:", run("msiexec", "/i", str(msi), "/qn").returncode)
    man = r"C:\Program Files\PyManager"
    env["PATH"] = man + r";C:\Windows\System32"
    print(say("py list"), "|", say(r"C:\Windows\py.exe -0p"))
    print(p := run(man + r"\pymanager.exe", "install", "3.14", "3.13"), flush=True)
    own = HOME / "AppData/Local/Python"
    print(say("py list"), "|", say(r"C:\Windows\py.exe -0p"))
    print([x.name for x in (own / "bin").iterdir()])
    for f in (own / "bin").glob("*.__*"):
        print("  ", f.name, f.read_bytes()[:200])
    print(say("py -3.14 -m pip --version"), "|", say("py -3.13 -m pip --version"), "|", say("python -m pip --version"))
    print(say("py -3.14 -m pip install -q pip==26.3.1"), say("py -3.13 -m pip install -q pip==25.0.1"))
    paths = {
        "manager": man + r";C:\Windows\System32",
        "classic py first": r"C:\Windows\System32;C:\Windows;" + man,
        "starters only": str(own / "bin") + r";C:\Windows\System32",
        "starters and manager": str(own / "bin") + ";" + man + r";C:\Windows\System32",
        "starters and classic py": str(own / "bin") + r";C:\Windows\System32;C:\Windows",
    }
    for name, p in paths.items():
        env["PATH"] = p
        for more in ({}, {"VIRTUAL_ENV": str(older)}, {"VIRTUAL_ENV": str(newer)}, {"PYTHON_MANAGER_DEFAULT": "3.13"}, {"PYTHON_MANAGER_DEFAULT": "3.14"}, {"PY_PYTHON": "3.13"}):
            print("==", name, more, "|", " | ".join(c + ": " + say(c + " --version", **more)[:110] for c in ("python -m pip", "py -m pip", "pip")))
            both(name, PIP, **more)
    env["PATH"] = paths["starters and manager"]
    shutil.copytree(older, HOME / ".venv")
    both("a name that starts at the home folder", PIP, VIRTUAL_ENV=".venv")
    print(say("py -m pip --version", VIRTUAL_ENV=".venv"))
    both("an environment on a share", PIP, VIRTUAL_ENV=r"\\localhost\C$" + str(newer)[2:])
    both("in a folder on a share, by name", PIP, cwd=r"\\localhost\C$" + str(HOME)[2:], VIRTUAL_ENV=".venv")
    print(say(r"C:\Windows\py.exe -3.13 -m venv " + str(HOME / "own13")))
    # The usual session: an environment is active.
    env["PATH"] = str(newer / "Scripts") + ";" + paths["starters and manager"]
    both("an active environment", PIP, VIRTUAL_ENV=str(newer))
    env["PATH"] = str(newer / "Scripts") + ";" + usual
    both("an active environment, with the machine's PATH", PIP, VIRTUAL_ENV=str(newer))
    # Two Pythons with starters: does pip's belong to the default?
    env["PATH"] = paths["starters and manager"]
    print(run(man + r"\pymanager.exe", "uninstall", "-y", "3.14").returncode, say("py list"))
    both("the newer one is gone", PIP)
    print(say("pip --version"), "|", say("python -m pip --version"))
    for f in (own / "bin").glob("pip*.__*"):
        print("  ", f.name, f.read_bytes()[:200])


for f in (folders, far, homes, pythons):
    part(f)
