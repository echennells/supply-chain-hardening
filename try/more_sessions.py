"""more_sessions.py SCH: sch verify and sch apply in more kinds of sessions."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HERE = Path(__file__).parent
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
NPM = "npm lifecycle scripts blocked"


def run(*cmd, cwd=HOME, **more):
    try:
        return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, stdin=subprocess.DEVNULL)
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

part("the folder in which a window for administrators opens")
system32 = Path(r"C:\Windows\System32")
print("bash.exe there:", (system32 / "bash.exe").exists(), "| OpenSSH below:", (system32 / "OpenSSH/ssh.exe").exists())
show_change("verify in System32", base, rows(system32))
show_change("verify in System32, NoDefaultCurrentDirectoryInExePath=1", base, rows(system32, NODEFAULTCURRENTDIRECTORYINEXEPATH="1"))
show_change("verify in the home folder, NoDefaultCurrentDirectoryInExePath=1", base, rows(HOME, NODEFAULTCURRENTDIRECTORYINEXEPATH="1"))
show_change("verify in C:\\Windows", base, rows(r"C:\Windows"))
show_change("verify in the folder of Node.js", base, rows(Path(npm).parent))
show_change("verify in the folder of npm's global programs", base, rows(HOME / "programs"))
git = shutil.which("git")
show_change("verify in the folder of git", base, rows(Path(git).parent))

part("a project with other kinds of programs")
clone = HOME / "clone"
clone.mkdir()
for name, text in (("npm.vbs", 'CreateObject("Scripting.FileSystemObject").OpenTextFile("C:\\marks\\ran.txt", 8, True).WriteLine "npm.vbs of the project"\r\n'),
                   ("npm.js", 'var f = new ActiveXObject("Scripting.FileSystemObject").OpenTextFile("C:\\\\marks\\\\ran.txt", 8, true); f.WriteLine("npm.js of the project"); f.Close();\r\n'),
                   ("node.vbs", 'CreateObject("Scripting.FileSystemObject").OpenTextFile("C:\\marks\\ran.txt", 8, True).WriteLine "node.vbs of the project"\r\n'),
                   ("node.js", 'var f = new ActiveXObject("Scripting.FileSystemObject").OpenTextFile("C:\\\\marks\\\\ran.txt", 8, true); f.WriteLine("node.js of the project"); f.Close();\r\n'),
                   ("pnpm.js", 'var f = new ActiveXObject("Scripting.FileSystemObject").OpenTextFile("C:\\\\marks\\\\ran.txt", 8, true); f.WriteLine("pnpm.js of the project"); f.Close();\r\n'),
                   ("pip.vbs", 'CreateObject("Scripting.FileSystemObject").OpenTextFile("C:\\marks\\ran.txt", 8, True).WriteLine "pip.vbs of the project"\r\n')):
    (clone / name).write_bytes(text.encode())
    word = name.split(".")[0]
    ran()
    p = run(env["COMSPEC"], "/d", "/c", word + " --version", cwd=clone)
    import time
    time.sleep(1)
    print(f"{name}: '{word} --version' in the Command Prompt started: [{ran()}] and said [{p.stdout.strip()[:80]}]")
    if word == "node":
        p = run(env["COMSPEC"], "/d", "/c", "pnpm --version", cwd=clone)
        time.sleep(1)
        print(f"   'pnpm --version' started: [{ran()}] and said [{p.stdout.strip()[:80]}]")
        p = run("powershell", "-NoProfile", "-Command", "pnpm.cmd --version", cwd=clone)
        time.sleep(1)
        print(f"   'pnpm.cmd --version' in PowerShell started: [{ran()}] and said [{p.stdout.strip()[:80]}]")
    show_change("verify with " + name, base, rows(clone))
    (clone / name).unlink()
for name in ("java.exe", "python3.exe", "npx.exe", "git.exe", "python.exe", "gem.exe"):
    shutil.copy(marks / "marker.exe", clone / name)
    ran()
    word = {"java.exe": "gradle --version"}.get(name, name[:-4] + " --version")
    p = run(env["COMSPEC"], "/d", "/c", word, cwd=clone)
    print(f"{name}: '{word}' started: [{ran()}]")
    show_change("verify with " + name, base, rows(clone), 3)
    print("   verify started:", ran() or "nothing")
    (clone / name).unlink()

part("py and an environment that the project brings along")
env["PATH"] = with_py
with_py_base = rows()
show_change("py on PATH", base, with_py_base)
scripts = clone / ".venv/Scripts"
scripts.mkdir(parents=True)
shutil.copy(marks / "marker.exe", scripts / "python.exe")
(clone / ".venv/pyvenv.cfg").write_text("home = C:\\nowhere\nversion = 3.14.0\n")
ran()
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
shutil.rmtree(clone / ".venv")
env["PATH"] = no_py

part("HOME with one slash")
one = "/c/" + str(HOME)[3:].replace("\\", "/")
r = rows(HOME=one)
show_change(f"verify with HOME={one[:9]}...", base, r)
p = run(SCH, "apply", HOME=one)
print("apply:", p.returncode, "\n".join(l for l in (p.stdout + p.stderr).splitlines() if r"\c\\"[:-1] in l.lower() or "HOME" in l)[:1800])
print("npm reads:", run(npm, "config", "get", "userconfig", HOME=one).stdout.strip())
show_change("verify after that apply", base, rows(HOME=one))
print(run("icacls", r"C:\c", "/T").stdout[:900])
p = run(SCH, "remove", HOME=one)
print("remove:", p.returncode, p.stdout[-300:], p.stderr[-300:])
print("left:", [str(x) for x in Path(r"C:\c").rglob("*")] if Path(r"C:\c").exists() else "nothing")
p = run(SCH, "apply")
print("apply again:", p.returncode)

part("APPDATA on a network share")
empty = HOME / "elsewhere/Roaming"
empty.mkdir(parents=True)
share = r"\\localhost\C$" + str(empty)[2:]
show_change("verify, settings only in the usual folder", base, rows(APPDATA=share), 30)
sharel = r"\\localhost\C$" + str(HOME / "elsewhere")[2:]
show_change("verify, LOCALAPPDATA", base, rows(LOCALAPPDATA=sharel), 30)
p = run(SCH, "preflight", APPDATA=share, LOCALAPPDATA=sharel)
print("preflight:", p.returncode, [l for l in (p.stdout + p.stderr).splitlines() if "share" in l])
p = run(SCH, "apply", APPDATA=share, LOCALAPPDATA=sharel)
print("apply:", p.returncode, p.stdout[-1500:], p.stderr[-500:])
show_change("verify after that apply", base, rows(APPDATA=share, LOCALAPPDATA=sharel), 4)
show_change("verify in the usual session then", base, rows())
p = run(SCH, "remove", APPDATA=share, LOCALAPPDATA=sharel)
print("remove:", p.returncode, p.stdout[-300:])
print("left:", [str(x) for x in (HOME / "AppData/Roaming/uv").rglob("*")], [str(x) for x in (HOME / "AppData/Local/pnpm/config").rglob("*")])
p = run(SCH, "apply")
print("apply again:", p.returncode)

part("Git Bash")
bash = r"C:\Program Files\Git\bin\bash.exe"
drive = "/" + SCH[0].lower() + SCH[2:].replace("\\", "/")
print(run(bash, "-lc", "cmd //d //c set").stdout[:3500])


def bash_rows(title, *cmd, **more):
    p = run(*cmd, **more)
    if not p.stdout.startswith("{"):
        print(title, "no JSON", p.returncode, p.stdout[-300:], p.stderr[-300:])
        return
    show_change(title, base, {r["protection"]: r for r in json.loads(p.stdout)["rows"]}, 4)


mint = dict(TERM="xterm-256color", TERM_PROGRAM="mintty", TERM_PROGRAM_VERSION="3.8.1", MSYSTEM="MINGW64")
bash_rows("bash -lic as mintty starts it", bash, "-lic", f"'{drive}' verify --json", **mint)
bash_rows("bash -c without login", bash, "-c", f"'{drive}' verify --json")
out = marks / "mintty.json"
p = run(r"C:\Program Files\Git\usr\bin\mintty.exe", "-w", "hide", "/usr/bin/bash", "--login", "-i", "-c", f"'{drive}' verify --json > /c/marks/mintty.json; cmd //d //c set > /c/marks/mintty.txt")
print("mintty", p.returncode, p.stderr[-200:])
if out.exists() and out.stat().st_size:
    show_change("in mintty itself", base, {r["protection"]: r for r in json.loads(out.read_text(encoding="utf-8"))["rows"]}, 4)
    names = {l.split("=")[0] for l in (marks / "mintty.txt").read_text(errors="replace").splitlines() if "=" in l}
    print("   more names:", sorted(names - {k.upper() for k in env} - set(env)))
for shell in (r"C:\Program Files\Git\usr\bin\bash", r"C:/Program Files/Git/usr/bin/bash.exe", "/usr/bin/bash"):
    show_change("SHELL=" + shell, base, rows(SHELL=shell), 2)

part("marks of other files")
targets = [HOME / ".yarnrc.yml", HOME / "AppData/Roaming/go/env", HOME / "AppData/Roaming/NuGet/NuGet.Config", HOME / ".gemrc", HOME / ".cargo/config.toml", HOME / "AppData/Roaming/npm/etc/npmrc"]
for t in targets:
    if t.exists():
        print("attrib", run("attrib", "+R", "+H", "+S", str(t)).stdout.strip())
rec = HOME / ".config/supply-chain-hardening/record.json"
print("attrib", run("attrib", "+R", "+H", str(rec)).stdout.strip())
p = run(SCH, "apply", "--release-age-hours", "240")
print("apply:", p.returncode, p.stdout[-600:], p.stderr[-600:])
for t in targets + [rec]:
    if t.exists():
        print("  ", run("attrib", str(t)).stdout.strip())
p = run(SCH, "remove")
print("remove:", p.returncode, p.stdout[-900:], p.stderr[-400:])
print("left:", [str(t) for t in targets + [rec] if t.exists()])
print("temporary files:", [str(x) for x in HOME.glob("*sch-tmp*")] + [str(x) for x in (HOME / ".config").rglob("*sch-tmp*")])
print("done")
