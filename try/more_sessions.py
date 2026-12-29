"""more_sessions.py SCH: sch verify and sch apply in more kinds of sessions."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HERE = Path(__file__).parent
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
NPM = "npm lifecycle scripts blocked"


def run(*cmd, cwd=HOME, limit=150, **more):
    try:
        return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=limit, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as e:
        print("TIMEOUT", cmd)
        return subprocess.CompletedProcess(cmd, 99, "", "timeout")


def rows(cwd=HOME, **more):
    p = run(SCH, "verify", "--json", cwd=cwd, **more)
    if not p.stdout.startswith("{"):
        print("verify gave no JSON:", p.returncode, p.stdout[-500:], p.stderr[-1500:])
        return {}
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}


def show_change(title, old, new, most=6):
    print(f"--- {title}")
    n = 0
    for k in sorted(old.keys() | new.keys()):
        a, b = old.get(k, {}).get("status"), new.get(k, {}).get("status")
        if a != b:
            n += 1
            if n <= most:
                print(f"   {k}: {a} -> {b}: {new.get(k, {}).get('detail', '')[:330]}")
    print(f"   {n} rows differ", flush=True)


def part(title):
    print(f"\n==== {title}", flush=True)


marks = Path(r"C:\marks")
marks.mkdir(exist_ok=True)


def ran():
    f = marks / "ran.txt"
    s = f.read_text(errors="replace") if f.exists() else ""
    if f.exists():
        f.unlink()
    return s.strip()


build = marks / "src"
build.mkdir()
shutil.copy(HERE / "marker.go.txt", build / "main.go")
goenv = {**os.environ, "GO111MODULE": "off", "CGO_ENABLED": "0"}
p = subprocess.run(["go", "build", "-o", str(marks / "marker.exe"), "main.go"], cwd=build, env=goenv, capture_output=True, text=True)
print("marker built:", p.returncode, p.stderr)

newer = HOME / "newer"
npm = shutil.which("npm")
for cmd in ([sys.executable, "-m", "venv", str(newer)], [str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"],
            [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "pnpm@11.29.1"]):
    if (p := run(*cmd)).returncode:
        print(p.stdout + p.stderr)
path = env["PATH"]
no_py = os.pathsep.join(d for d in path.split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
with_py = str(newer / "Scripts") + os.pathsep + str(HOME / "programs") + os.pathsep + path
no_py = str(newer / "Scripts") + os.pathsep + str(HOME / "programs") + os.pathsep + no_py
env["PATH"] = no_py
print("PATHEXT", env.get("PATHEXT"))
p = run(SCH, "apply")
print(p.returncode, p.stdout[-400:], p.stderr[-400:])
base = rows()
for k, r in base.items():
    print(f"   {r['status']:5} {k}: {r['detail'][:110]}")



def many(todo):
    """Each entry: a title, the folder, more variables, how many rows to show. Four at a time."""
    with ThreadPoolExecutor(4) as pool:
        got = list(pool.map(lambda t: rows(t[1], **t[2]), todo))
    for t, r in zip(todo, got):
        show_change(t[0], base, r, t[3] if len(t) > 3 else 5)
    return got


part("the folder in which a window for administrators opens")
system32 = Path(r"C:\Windows\System32")
print("bash.exe there:", (system32 / "bash.exe").exists(), "| OpenSSH below:", (system32 / "OpenSSH/ssh.exe").exists())
git = shutil.which("git")
off = {"NODEFAULTCURRENTDIRECTORYINEXEPATH": "1"}
many([("verify in System32", system32, {}), ("verify in System32, NoDefaultCurrentDirectoryInExePath=1", system32, off),
      ("verify in the home folder, NoDefaultCurrentDirectoryInExePath=1", HOME, off), ("verify in C:\\Windows", r"C:\Windows", {}),
      ("verify in the folder of Node.js", Path(npm).parent, {}), ("verify in the folder of npm's global programs", HOME / "programs", {}),
      ("verify in the folder of git", Path(git).parent, {})])

part("a project with other kinds of programs")
VBS = 'CreateObject("Scripting.FileSystemObject").OpenTextFile("C:\\marks\\ran.txt", 8, True).WriteLine "%s of the project"\r\n'
JS = 'var f = new ActiveXObject("Scripting.FileSystemObject").OpenTextFile("C:\\\\marks\\\\ran.txt", 8, true); f.WriteLine("%s of the project"); f.Close();\r\n'
todo = []
words = {"node.vbs": ["node --version", "pnpm --version"], "node.js": ["node --version", "pnpm --version"], "java.exe": ["gradle --version", "mvn --version"]}
for name in ("npm.vbs", "npm.js", "node.vbs", "node.js", "pnpm.js", "pip.vbs", "java.exe", "python3.exe", "git.exe", "python.exe", "npm.cmd"):
    clone = HOME / ("clone-" + name.replace(".", "-"))
    clone.mkdir()
    if name.endswith(".exe"):
        shutil.copy(marks / "marker.exe", clone / name)
    else:
        text = {"vbs": VBS, "js": JS, "cmd": "@echo %s of the project>>C:\\marks\\ran.txt\r\n"}[name.split(".")[1]] % name
        (clone / name).write_bytes(text.encode())
    ran()
    for word in words.get(name, [name.split(".")[0] + " --version"]):
        p = run(env["COMSPEC"], "/d", "/c", word, cwd=clone, limit=25)
        time.sleep(1)
        print(f"{name}: '{word}' in the Command Prompt started: [{ran()}] and said [{p.stdout.strip()[:80]}]", flush=True)
    if name == "node.vbs":
        p = run("powershell", "-NoProfile", "-Command", "pnpm.cmd --version", cwd=clone, limit=25)
        time.sleep(1)
        print(f"   'pnpm.cmd --version' in PowerShell started: [{ran()}] and said [{p.stdout.strip()[:80]}]")
    todo.append(("verify with " + name, clone, {}, 4))
ran()
many(todo)
print("these verify runs started of the projects' programs:", ran() or "nothing")

part("py and an environment that the project brings along")
env["PATH"] = with_py
clone = HOME / "clone"
scripts = clone / ".venv/Scripts"
scripts.mkdir(parents=True)
shutil.copy(marks / "marker.exe", scripts / "python.exe")
(clone / ".venv/pyvenv.cfg").write_text("home = C:\\nowhere\nversion = 3.14.0\n")
ran()
show_change("py on PATH", base, rows())
r = rows(clone)
print("without VIRTUAL_ENV verify started:", ran() or "nothing")
r = rows(clone, VIRTUAL_ENV=str(clone / ".venv"))
print("with VIRTUAL_ENV verify started:", ran() or "nothing")
print("  ", r.get(PIP))
r = rows(HOME, VIRTUAL_ENV=str(clone / ".venv"))
print("from the home folder:", ran() or "nothing")
print("  ", r.get(PIP))
p = run(SCH, "preflight", cwd=clone, VIRTUAL_ENV=str(clone / ".venv"))
print("preflight started:", ran() or "nothing", p.returncode)
print("done")
