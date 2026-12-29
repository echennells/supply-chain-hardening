"""sessions.py SCH: sch verify and sch apply in sessions that differ from the usual one.

Each part makes a state in which a tool does something else than the usual, and
sch must say so, or in which nothing is wrong and sch must say nothing. For a
machine that is thrown away.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
ORDER = {"OK": 0, "WEAK": 1, "GAP": 2, "N/A": 3}
PIP = "pip native age gate"
failures = []


def check(ok, what, found=None):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        failures.append(what)
        if found:
            print("   ", found)


def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)


def rows(cwd=HOME, **more):
    p = run(SCH, "verify", "--json", cwd=cwd, **more)
    if not p.stdout.startswith("{"):
        sys.exit(p.stdout + p.stderr)
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}


def status(found):
    return {n: r["status"] for n, r in found.items()}


# One environment with a pip that knows the wait, first on PATH and not active.
newer = HOME / "newer"
npm = shutil.which("npm")
for cmd in ([sys.executable, "-m", "venv", str(newer)], [str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"],
            [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "pnpm@11.29.1"]):
    if (p := run(*cmd)).returncode:
        sys.exit(p.stdout + p.stderr)
path = env["PATH"]
no_py = os.pathsep.join(d for d in path.split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
path = str(HOME / "programs") + os.pathsep + path
no_py = str(HOME / "programs") + os.pathsep + no_py
env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py
p = run(SCH, "apply")
print(p.stdout[-300:] + p.stderr)
check(p.returncode == 0, "apply ends well")
base = rows()
NPM, PNPM = "npm lifecycle scripts blocked", "pnpm age gate"
for name in (NPM, PNPM, PIP):
    check(base[name]["status"] == "OK", f"{name} is OK at first", base[name])

print("== a project with programs of its own")
clone = HOME / "clone"
clone.mkdir()
(clone / "npm.cmd").write_text("@echo of the project\r\n")
ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=clone).stdout
check("of the project" in ran, "the Command Prompt runs the project's npm", ran)
found = rows(clone)[NPM]
check(found["status"] == "GAP" and "Command Prompt" in found["detail"], "verify says so", found)
found = rows(clone, NODEFAULTCURRENTDIRECTORYINEXEPATH="1")[NPM]
check(found["status"] == "OK", "not where cmd.exe does not look there", found)
(clone / "npm.cmd").rename(clone / "node.cmd")
ran = run(env["COMSPEC"], "/d", "/c", "npm.cmd --version", cwd=clone).stdout
print("npm.cmd with the project's node.cmd:", ran.strip())
ran = run(env["COMSPEC"], "/d", "/c", "pnpm.cmd --version", cwd=clone).stdout
check("of the project" in ran, "a pnpm that npm installed starts the project's node.cmd", ran)
all_rows = rows(clone)
check(all_rows[PNPM]["status"] == "GAP", "verify says so for pnpm", all_rows[PNPM])
found = all_rows[NPM]
check(found["status"] == "WEAK" and "PATH" in found["detail"], "verify does not vouch for PATH then: a node.exe beside npm.cmd goes first", found)
(clone / "node.cmd").unlink()
for name in ("pip.cmd", "py.cmd"):
    (clone / name).write_text("@echo of the project\r\n")
    ran = run(env["COMSPEC"], "/d", "/c", name[:-4] + " --version", cwd=clone).stdout
    check("of the project" in ran, f"the Command Prompt runs the project's {name}", ran)
    found = rows(clone)[PIP]
    check(found["status"] == "GAP" and "project directory" in found["detail"], "verify says so", found)
    (clone / name).unlink()
check(status(rows(clone)) == status(base), "a project without any changes no row")

print("== py")
env["PATH"] = str(newer / "Scripts") + os.pathsep + path
other = run("py", "-c", "import sys; print(sys.executable)").stdout.strip()
print("py starts", other)
found = rows()[PIP]
check(found["status"] == "WEAK" and "py -m pip" in found["detail"], "verify says that py starts another Python", found)
found = rows(VIRTUAL_ENV=str(newer))[PIP]
check(found["status"] == "OK", "not where the environment is active, which py takes then", found)
env["PATH"] = r"C:\Windows\System32;C:\Windows"
found = rows()[PIP]
version = run("py", "-m", "pip", "--version").stdout
check(found["status"] != "N/A" and (found["status"] == "GAP") == (int(version.split()[1].split(".")[0]) < 26), f"with only py on PATH, verify judges its pip {version.split()[1]}", found)
if (p := run("py", "-m", "venv", str(clone / ".venv"))).returncode:
    sys.exit(p.stdout + p.stderr)
found = rows(clone, VIRTUAL_ENV=str(clone / ".venv"))[PIP]
check(found["status"] == "GAP" and "project directory" in found["detail"], "py takes the active environment of the project, which verify does not run", found)
shutil.rmtree(clone / ".venv")
env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py

print("== a path with one slash at its start")
own = "/c/" + str(HOME / ".cargo")[3:].replace("\\", "/")
found = rows(CARGO_HOME=str(HOME / ".cargo"))["cargo publish-age gate"]
check(found["status"] == "WEAK", "CARGO_HOME as Windows writes it is fine", found)
found = rows(CARGO_HOME=own)["cargo publish-age gate"]
check(found["status"] == "GAP", f"cargo reads C:\\c\\... for {own[:9]}..., and verify too", found)

print("== Git Bash")
drive = "/" + SCH[0].lower() + SCH[2:].replace("\\", "/")
p = run(r"C:\Program Files\Git\bin\bash.exe", "-lc", f"'{drive}' verify --json")
found = {r["protection"]: r for r in json.loads(p.stdout)["rows"]}
for name, r in base.items():
    if r["status"] == "OK":
        check(found[name]["status"] == "OK", f"{name} stays OK", found[name])

print("== a hidden, read-only .npmrc")
p = run(SCH, "remove")
check(p.returncode == 0, "remove ends well")
npmrc = HOME / ".npmrc"
npmrc.write_bytes(b"fund=false\r\n")
run("attrib", "+R", "+H", str(npmrc))
marks = lambda: run("attrib", str(npmrc)).stdout.split(str(npmrc))[0].replace(" ", "")
print("attrib:", marks())
p = run(SCH, "apply")
check(p.returncode == 0 and b"min-release-age" in npmrc.read_bytes(), "apply writes it", p.stdout[-600:])
check({"R", "H"} <= set(marks()), "it stays hidden and read-only", marks())
p = run(SCH, "remove")
check(p.returncode == 0 and npmrc.read_bytes() == b"fund=false\r\n" and {"R", "H"} <= set(marks()), "remove puts it back", p.stdout[-600:])

print("== APPDATA on a network share")
share = r"\\localhost\C$" + str(HOME / "AppData/Roaming")[2:]
p = run(SCH, "apply", APPDATA=share)
note = next((l for l in (p.stdout + p.stderr).splitlines() if "network share" in l), "")
print(note)
check(p.returncode == 0 and "uv" in note and "nuget" in note, "apply leaves out what lies there, and says it", (p.stdout + p.stderr)[-900:])
check(b"min-release-age" in npmrc.read_bytes(), "and writes the rest")
p = run(SCH, "remove", APPDATA=share)
check(p.returncode == 0, "remove ends well", p.stdout[-600:])
print(f"{len(failures)} failed")
sys.exit(1 if failures else 0)
