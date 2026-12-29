"""sessions.py SCH [PART...]: sch verify and sch apply in sessions that differ from the usual one.

Each part makes a state in which a tool does something else than the usual, and
sch must say so, or in which nothing is wrong and sch must say nothing. For an
administrator, on a machine that is thrown away.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
ORDER = {"OK": 0, "WEAK": 1, "GAP": 2, "N/A": 3}
PIP = "pip native age gate"
GRADLE = "gradle HTTPS-only repos"
DENO = "deno publish-age gate"
MANAGER = ("https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi", "6df62e8acfb84b6a2b5a6c4d19ff6fdafab7e63f346304e9a6caed3554b4995c")
VSCODE = """#!/bin/sh
VSCODE_GIT_ASKPASS_PIPE=`mktemp`
ELECTRON_RUN_AS_NODE="1" VSCODE_GIT_ASKPASS_PIPE="$VSCODE_GIT_ASKPASS_PIPE" VSCODE_GIT_ASKPASS_TYPE="https" "$VSCODE_GIT_ASKPASS_NODE" "$VSCODE_GIT_ASKPASS_MAIN" $VSCODE_GIT_ASKPASS_EXTRA_ARGS $*
cat $VSCODE_GIT_ASKPASS_PIPE
rm $VSCODE_GIT_ASKPASS_PIPE
"""
me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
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
clone = HOME / "clone"
clone.mkdir()
mark = clone / "started.txt"
# A program that writes down that it ran.
(HOME / "mark").mkdir()
(HOME / "mark/main.go").write_text(f'package main\n\nimport "os"\n\nfunc main() {{ os.WriteFile(`{mark}`, nil, 0o600) }}\n')
if (p := run("go", "build", "-o", str(HOME / "mark/mark.exe"), str(HOME / "mark/main.go"))).returncode:
    sys.exit(p.stderr)


def projects():
    print("== a project with programs of its own")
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
    for name, row in (("npm.vbs", NPM), ("node.vbs", PNPM), ("pip.vbs", PIP)):
        (clone / name).write_text(f'CreateObject("Scripting.FileSystemObject").CreateTextFile("{mark}").Close\r\n')
        run(env["COMSPEC"], "/d", "/c", {"node.vbs": "pnpm"}.get(name, name[:-4]) + " --version", cwd=clone)
        for _ in range(50):
            if mark.exists():
                break
            time.sleep(0.1)
        check(mark.exists(), f"the Command Prompt runs the project's {name}")
        found = rows(clone)[row]
        check(found["status"] == "GAP" and "Command Prompt" in found["detail"], "verify says so", found)
        (clone / name).unlink()
        mark.unlink(missing_ok=True)
    for name in ("pip.cmd", "py.cmd", "python3.cmd"):
        (clone / name).write_text("@echo of the project\r\n")
        ran = run(env["COMSPEC"], "/d", "/c", name[:-4] + " --version", cwd=clone).stdout
        check("of the project" in ran, f"the Command Prompt runs the project's {name}", ran)
        found = rows(clone)[PIP]
        check(found["status"] == "GAP" and "project directory" in found["detail"], "verify says so", found)
        (clone / name).unlink()
    check(status(rows(clone)) == status(base), "a project without any changes no row")
    shutil.copy(HOME / "mark/mark.exe", clone / "java.exe")
    run(env["COMSPEC"], "/d", "/c", "gradle --version", cwd=clone)
    check(mark.exists(), "gradle without JAVA_HOME runs the project's java.exe")
    found = rows(clone)[GRADLE]
    check(found["status"] == "GAP" and "java.exe" in found["detail"], "verify says so", found)
    found = rows(clone, JAVA_HOME=os.environ["JAVA_HOME"])[GRADLE]
    check(found["status"] == base[GRADLE]["status"], "not with JAVA_HOME", found)
    (clone / "java.exe").rename(clone / "java.exe.exe")
    mark.unlink(missing_ok=True)
    run(env["COMSPEC"], "/d", "/c", "gradle --version", cwd=clone)
    check(mark.exists(), "gradle runs the project's java.exe.exe too")
    found = rows(clone)[GRADLE]
    check(found["status"] == "GAP" and "java.exe" in found["detail"], "verify says so", found)
    (clone / "java.exe.exe").unlink()
    mark.unlink(missing_ok=True)
    # A folder that another account made for this one, as an administrator would.
    given = HOME / "given"
    given.mkdir()
    shutil.copy(HOME / "mark/mark.exe", given / "npm.exe")
    print(run("icacls", str(given), "/setowner", "SYSTEM").stdout.splitlines()[-1])
    found = rows(given)[NPM]
    check(found["status"] == "GAP" and not mark.exists(), "a folder that is somebody else's is still a project", found)
    mark.unlink(missing_ok=True)
    (given / ".venv/Scripts").mkdir(parents=True)
    (given / "npm.exe").rename(given / ".venv/Scripts/python.exe")
    run("icacls", str(given), "/setowner", "SYSTEM", "/T")
    for name in (str(given / ".venv"), ".venv"):
        found = rows(given, VIRTUAL_ENV=name, PATH=env["PATH"] + r";C:\Windows")[PIP]
        check(found["status"] == "GAP" and not mark.exists(), f"verify starts no Python there with VIRTUAL_ENV={name}", found)
        mark.unlink(missing_ok=True)
    work = Path(r"C:\Program Files\work")
    work.mkdir()
    for name in ("deno.exe", "java.exe"):
        shutil.copy(HOME / "mark/mark.exe", work / name)
    run("icacls", str(work), "/grant", os.environ["USERNAME"] + ":(OI)(CI)M")
    run("icacls", str(work), "/setowner", "SYSTEM", "/T")
    here = rows(work)
    check(here[DENO]["status"] == "GAP" and not mark.exists(), "nor a program from a folder below Program Files that the account may change", here[DENO])
    check(here[GRADLE]["status"] == "GAP", "gradle has a GAP there", here[GRADLE])
    shutil.rmtree(work)
    mark.unlink(missing_ok=True)
    short = subprocess.run(f'for %I in ("{Path(npm).parent}") do @echo %~sI', shell=True, capture_output=True, text=True).stdout.strip()
    here = rows(Path(npm).parent, PATH=env["PATH"].replace(str(Path(npm).parent), short))
    check("~" in short and status(here) == status(base), f"{short} on PATH is the same folder", {n: r for n, r in here.items() if r["status"] != status(base).get(n)})
    shutil.copy(HOME / "mark/mark.exe", HOME / "deno.exe")
    here = rows(HOME, PATH=str(HOME) + ";" + env["PATH"])
    check(here[NPM]["status"] == "OK" and "project" not in here[DENO]["detail"], "the home folder on PATH is no project", (here[NPM], here[DENO]))
    (HOME / "deno.exe").unlink()
    mark.unlink(missing_ok=True)
    system = Path(r"C:\Windows\System32")
    if not (system / "bash.exe").exists():  # as with the Windows Subsystem for Linux
        shutil.copy(HOME / "mark/mark.exe", system / "bash.exe")
    for folder in (system, Path(npm).parent, HOME):
        here = rows(folder)
        check(status(here) == status(base), f"nor does {folder}", {n: r for n, r in here.items() if r["status"] != status(base).get(n)})

    print("== a folder of the system with another npm than PATH has first")
    if (p := run(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "npm12"), "npm@12.2.3")).returncode:
        sys.exit(p.stdout + p.stderr)
    usual, env["PATH"] = env["PATH"], str(HOME / "npm12") + os.pathsep + env["PATH"]
    shells = [run(*c, cwd=Path(npm).parent).stdout.strip() for c in ((env["COMSPEC"], "/d", "/c", "npm --version"), ("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "npm --version"))]
    found = rows(Path(npm).parent)["npm age gate"]
    check(shells[0] != shells[1] and found["status"] == "GAP" and "PowerShell" in found["detail"], f"npm is {shells[0]} at the Command Prompt and {shells[1]} in PowerShell, and verify says so", found)
    env["PATH"] = usual


def pythons():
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
    shutil.copy(HOME / "mark/mark.exe", clone / ".venv/Scripts/python.exe")
    found = rows(clone, VIRTUAL_ENV=str(clone / ".venv"))[PIP]
    check(not mark.exists(), "verify does not start it")
    check(found["status"] == "GAP" and "project directory" in found["detail"], "py takes the active environment of the project, which verify does not run", found)
    found = rows(clone, VIRTUAL_ENV=".venv")[PIP]
    check(found["status"] == "GAP" and not mark.exists(), "nor with a name that starts at the project", found)
    share = Path(r"\\localhost\C$" + str(clone)[2:])
    for folder, name in ((clone, "C:.venv"), (share, ".venv")):
        found = rows(folder, VIRTUAL_ENV=name)[PIP]
        check(found["status"] == "GAP" and "VIRTUAL_ENV" in found["detail"] and not mark.exists(), f"nor with {name} in {folder}", found)
    # The same environment through a link to another machine, not active and active.
    (clone / ".venv/Scripts/python.exe").unlink()
    run("cmd", "/c", "mklink", "/D", str(HOME / "linked"), r"\\localhost\C$" + str(clone)[2:])
    found = rows(VIRTUAL_ENV=str(HOME / r"linked\.venv"))[PIP]
    check(found["status"] == "GAP" and "VIRTUAL_ENV" in found["detail"], "an environment behind a link to another machine is not judged by another pip", found)
    found = rows(PATH=str(HOME / r"linked\.venv\Scripts") + ";" + env["PATH"])
    check(all(r["status"] != "OK" for n, r in found.items() if n in (PIP, NPM)), "nothing is OK behind such a folder on PATH", (found[PIP], found.get(NPM)))
    shutil.rmtree(clone / ".venv")
    found = rows(clone, VIRTUAL_ENV=str(clone / ".venv"))[PIP]
    check("VIRTUAL_ENV names" not in found["detail"], "an environment that is gone does not count", found)
    env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py


    print("== Python's install manager")
    msi = HOME / "manager.msi"
    urllib.request.urlretrieve(MANAGER[0], msi)
    if hashlib.sha256(msi.read_bytes()).hexdigest() != MANAGER[1]:
        sys.exit("another file than expected")
    print("msiexec:", run("msiexec", "/i", str(msi), "/qn").returncode)
    env["PATH"] = r"C:\Program Files\PyManager;C:\Windows\System32"
    (HOME / "which.py").write_text("import sys\nprint(sys.executable)\n")
    which = [run(env["COMSPEC"], "/d", "/c", f"{c} {HOME / 'which.py'}").stdout.strip() for c in ("py", "python")]
    print("py and python start", which)
    check(which[0] and which[0] == which[1], "py and python of the manager start the same Python")
    found = rows()[PIP]
    check(found["status"] != "N/A" and "another Python" not in found["detail"], "verify sees that", found)
    older = HOME / "older"
    if (p := run(sys.executable, "-m", "venv", str(older))).returncode or (p := run(str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1")).returncode:
        sys.exit(p.stdout + p.stderr)
    versions = [run(env["COMSPEC"], "/d", "/c", f"{c} -m pip --version", VIRTUAL_ENV=str(older)).stdout.split()[1] for c in ("py", "python")]
    found = rows(VIRTUAL_ENV=str(older))[PIP]
    check(versions == ["25.0.1"] * 2 and found["status"] == "GAP", f"with VIRTUAL_ENV they start pip {versions}, and verify says that it has no wait", found)
    found = rows(VIRTUAL_ENV=str(newer))[PIP]
    check(found["status"] == "OK", "an environment with a newer pip is OK", found)
    for key in (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python"):
        run("reg", "delete", key, "/f")
    own = HOME / "AppData/Local/Python"
    print("before:", own.exists())
    found = rows()[PIP]
    check(not own.exists(), "verify fetches no Python where there is none")
    check(found["status"] == "N/A", "and says that there is no pip", found)
    p = run(r"C:\Program Files\PyManager\pymanager.exe", "install", "3.14")
    env["PATH"] = str(own / "bin") + ";" + env["PATH"]
    starts = [run(env["COMSPEC"], "/d", "/c", c + " --version").stdout.split()[1:4] for c in ("pip", "python -m pip", "py -m pip")]
    print(starts)
    found = rows()[PIP]
    check(starts[0] == starts[1] == starts[2] and found["status"] == "OK", "with its folder of starters on PATH, all start the same pip, and the row is OK", found)
    for active in (older, newer):
        starts = [run(env["COMSPEC"], "/d", "/c", c + " --version", VIRTUAL_ENV=str(active)).stdout.split()[1:4] for c in ("pip", "python -m pip", "py -m pip")]
        print(starts)
        want = "GAP" if starts[1][0] == "25.0.1" else "OK" if starts[0] == starts[1] == starts[2] else "WEAK"
        found = rows(VIRTUAL_ENV=str(active))[PIP]
        check(found["status"] == want, f"with VIRTUAL_ENV={active.name} too, the row is {want}", found)


    print("== starters of other makers")
    older = HOME / "older25"
    for cmd in ([sys.executable, "-m", "venv", str(older)], [str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"]):
        if (p := run(*cmd)).returncode:
            sys.exit(p.stdout + p.stderr)
    # As py does with Python 2, which has no option -I.
    (HOME / "two").mkdir()
    (HOME / "two/main.go").write_text('package main\n\nimport ("os"; "os/exec"; "slices")\n\nfunc main() {\n if slices.Contains(os.Args, "-I") { os.Exit(2) }\n'
                                      f' c := exec.Command(`{older}\\Scripts\\python.exe`, os.Args[1:]...); c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr\n if c.Run() != nil {{ os.Exit(1) }}\n}}\n')
    if (p := run("go", "build", "-o", str(HOME / "two/py.exe"), str(HOME / "two/main.go"))).returncode:
        sys.exit(p.stderr)
    found = rows(PATH=str(newer / "Scripts") + ";" + str(HOME / "two") + ";" + no_py)[PIP]
    check(found["status"] == "WEAK" and "py -m pip" in found["detail"], "a py that starts a Python without the option -I is not passed over", found)
    # As pyenv-win does it.
    (HOME / "shims").mkdir()
    for venv, want in ((newer, "OK"), (older, "GAP")):
        for name in ("python", "pip", "pip3"):
            (HOME / f"shims/{name}.bat").write_text(f'@echo off\r\nchcp 1250 > NUL\r\ncall "{venv}\\Scripts\\{name}.exe" %*\r\n', newline="")
        found = rows(PATH=str(HOME / "shims") + ";" + no_py)[PIP]
        check(found["status"] == want, f"with a python.bat for the Python in {venv.name}, the row is {want}", found)


def shells():
    print("== a path with one slash at its start")
    own = "/c/" + str(HOME / ".cargo")[3:].replace("\\", "/")
    found = rows(CARGO_HOME=str(HOME / ".cargo"))["cargo publish-age gate"]
    check(found["status"] == "WEAK", "CARGO_HOME as Windows writes it is fine", found)
    found = rows(CARGO_HOME=own)["cargo publish-age gate"]
    check(found["status"] == "GAP", f"cargo reads C:\\c\\... for {own[:9]}..., and verify too", found)

    p = run(SCH, "apply", HOME="/c/" + str(HOME)[3:].replace("\\", "/"))
    note = next((l for l in (p.stdout + p.stderr).splitlines() if "HOME names it" in l), "")
    print(note)
    check(p.returncode == 0 and note, "apply leaves out a HOME where it cannot write, and says it", (p.stdout + p.stderr)[-900:])

    p = run(SCH, "apply", HOME="Z:\\ann")
    check(p.returncode == 0 and "HOME names it" in p.stdout + p.stderr, "nor does a drive that is not there stop it", (p.stdout + p.stderr)[-900:])

    share = r"\\localhost\C$" + str(clone)[2:]
    p = run(SCH, "apply", HOME=share)
    check(p.returncode == 0 and "HOME names it" in p.stdout + p.stderr, "apply says so for a HOME on a network share", (p.stdout + p.stderr)[-900:])

    print("== a terminal of VS Code")
    helper = HOME / "AppData/Roaming/Code/User/globalStorage/vscode.git/askpass/70789581cae28aa7"
    helper.mkdir(parents=True)
    (helper / "askpass.sh").write_bytes(VSCODE.encode())
    (helper / "askpass-main.js").write_text("")
    code = HOME / "AppData/Local/Programs/Microsoft VS Code/Code.exe"
    code.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(HOME / "mark/mark.exe", code)
    lower = lambda p: "c" + str(p)[1:]
    terminal = dict(TERM_PROGRAM="vscode", COLORTERM="truecolor", LANG="en_US.UTF-8", GIT_ASKPASS=lower(helper / "askpass.sh"), VSCODE_GIT_ASKPASS_MAIN=lower(helper / "askpass-main.js"),
                    VSCODE_GIT_ASKPASS_NODE=str(code), VSCODE_GIT_ASKPASS_EXTRA_ARGS="", VSCODE_GIT_IPC_HANDLE=r"\\.\pipe\vscode-git-897e56cce5-sock")
    found = rows(**terminal)
    check(status(found) == status(base), "changes no row", {n: r for n, r in found.items() if r["status"] != status(base).get(n)})
    (helper / "askpass.sh").write_bytes(VSCODE.encode() + b"echo\n")
    found = rows(**terminal)[NPM]
    check(found["status"] == "WEAK" and "GIT_ASKPASS" in found["detail"], "another text in its helper does", found)

    print("== Git Bash")
    drive = "/" + SCH[0].lower() + SCH[2:].replace("\\", "/")
    p = run(r"C:\Program Files\Git\bin\bash.exe", "-lc", f"'{drive}' verify --json")
    found = {r["protection"]: r for r in json.loads(p.stdout)["rows"]}
    for name, r in base.items():
        if r["status"] == "OK":
            check(found[name]["status"] == "OK", f"{name} stays OK", found[name])

    print("== settings on a network share")
    share = r"\\localhost\C$" + str(clone)[2:]
    ran = run("go", "env", "GOTOOLCHAIN", APPDATA=share).stdout.strip()
    found = rows(APPDATA=share)["go toolchain switching"]
    check(ran == "auto" and found["status"] == "GAP" and "APPDATA" in found["detail"], f"go says {ran} there, and verify knows that sch's file does not count", found)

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
    check("where APPDATA leads. The variable COMPOSER_POLICY_COOLDOWN_PERIOD = 172800 goes before them" in p.stdout + p.stderr, "and names the variable that goes before settings there", (p.stdout + p.stderr)[-900:])
    check(b"min-release-age" in npmrc.read_bytes(), "and writes the rest")
    p = run(SCH, "remove", APPDATA=share)
    check(p.returncode == 0, "remove ends well", p.stdout[-600:])


def link(name, target, *kind):
    run("cmd", "/c", "mklink", *kind, str(name), str(target))


def python_with(folder, pip):
    folder.parent.mkdir(exist_ok=True)
    if (p := run(sys.executable, "-m", "venv", str(folder))).returncode or (p := run(str(folder / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + pip)).returncode:
        sys.exit(p.stdout + p.stderr)


def pip_of(name, **more):
    return run(env["COMSPEC"], "/d", "/c", name + " -m pip --version", **more).stdout.split()[1]


def folders():
    python_with(HOME / "older", "25.0.1")
    env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py

    print("== other ways to write a folder on PATH")
    old = str(HOME / "older/Scripts")
    long = lambda d: "\\\\?\\" + d
    for name in (long(old), "//?/" + old.replace("\\", "/"), "C:older\\Scripts", old + ".", f'"{old}"', " " + old):
        starts = pip_of("python", PATH=name + ";" + env["PATH"])  # some Windows pass over it at the Command Prompt
        found = rows(PATH=name + ";" + env["PATH"])[PIP]
        check(found["status"] != "OK", f"python is pip {starts} from {name} on PATH, and the row is not OK", found)
    good, system = str(newer / "Scripts"), str(Path(env["SYSTEMROOT"]) / "System32")
    twice = lambda d: f'"{d}";"{d}"'  # as after set PATH="C:\\x";%PATH% done two times
    for write in (long, lambda d: f'"{d}"', lambda d: " " + d, twice, lambda d: d + " ", lambda d: d + "\\ ", lambda d: f'"{d[:-8]}"\\Scripts'):
        name = write(good)
        shell = str(Path(env["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")
        both = f"{name};{old};{system}"
        cmd = run(env["COMSPEC"], "/d", "/c", "python -m pip --version", PATH=both).stdout.split()[1:2]
        ps = run(shell, "-NoProfile", "-Command", "python -m pip --version", PATH=both).stdout.split()[1:2]
        found = rows(PATH=both)[PIP]
        check(cmd + ps != ["26.3.1"] * 2 and found["status"] == "GAP" or cmd + ps == ["26.3.1"] * 2, f"{name} before another Python: the Command Prompt starts pip {cmd}, PowerShell {ps}, and verify says so", found)
        if "26.3.1" in cmd + ps:
            found = rows(PATH=f"{name};{system}")[PIP]
            check(found["status"] == "OK", f"{name} as the only one is OK", found)
    link(HOME / "one; two", HOME / "older", "/J")
    for name in (f'"{HOME}\\one; two\\Scripts"', f'{HOME}\\"one; two"\\Scripts'):
        both = f"{name};{good};{system}"
        cmd = run(env["COMSPEC"], "/d", "/c", "python -m pip --version", PATH=both).stdout.split()[1:2]
        found = rows(PATH=both)[PIP]
        check(cmd == ["25.0.1"] and found["status"] == "GAP", f"the Command Prompt starts pip {cmd} from {name}, and verify says so", found)
    broken = f'C:\\none";{good};{system}'
    check(rows(PATH=broken)[PIP]["status"] == "OK", "a quote without its pair, after which the Command Prompt finds nothing, is no other program", rows(PATH=broken)[PIP])

    print("== a project below a folder that this account may only pass through")
    closed = HOME / "closed"
    for name in ("project", "tools"):
        (closed / name).mkdir(parents=True)
        (closed / name / "npm.cmd").write_text("@echo of the project\r\n")
        run("icacls", str(closed / name), "/inheritance:r", "/grant:r", me + ":(OI)(CI)F")
    # Not even an administrator is on its list, or owns it.
    run("icacls", str(closed), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F")
    print(run("icacls", str(closed), "/setowner", "*S-1-5-18").stdout.strip())
    check(run(env["COMSPEC"], "/d", "/c", f'dir "{closed}"').returncode != 0, "it is closed")
    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=closed / "project").stdout
    found = rows(closed / "project")[NPM]
    check("of the project" in ran and found["status"] != "OK", "the project's npm.cmd starts there, and npm is not OK", (ran, found))
    first = str(closed / "tools") + ";" + env["PATH"]
    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", PATH=first).stdout
    found = rows(PATH=first)[NPM]
    check("of the project" in ran and found["status"] != "OK", "nor is it with such a folder first on PATH", (ran, found))
    # CONTROL: folders on PATH that an ordinary session can have.
    apps = run("powershell", "-NoProfile", "-Command", "(Get-AppxPackage).InstallLocation").stdout.splitlines()
    apps = [a for a in apps if a.lower().startswith("c:\\program files\\windowsapps\\")][:3]
    check(apps, "there are apps of the store")
    for name in (str(closed / "gone"), *apps, r"C:\Program Files\WindowsApps\gone", r"C:\System Volume Information\x", "C:\\" + "x" * 300, "C:\\what?", "X:\\"):
        found = rows(PATH=env["PATH"] + ";" + name)
        check(status(found) == status(base), f"{name} at the end of PATH changes no row", {n: r for n, r in found.items() if r["status"] != status(base).get(n)})


def elsewhere():
    away = r"\\localhost\C$"
    there = lambda p: away + str(p)[2:]
    # `python` is the first pip 26.3.1. Each of these has another Python, with pip 25.0.1.
    named = HOME / "J\u00f6rg"
    other = HOME / "\u0141ukasz" / "newer"  # a letter that the code page of Windows does not have
    for folder, pip in ((HOME / "older", "25.0.1"), (named / "newer", "26.3.1"), (named / "older", "25.0.1"), (other, "26.3.1")):
        python_with(folder, pip)

    print("== an environment on another machine")
    env["PATH"] = str(newer / "Scripts") + os.pathsep + path
    for name in (there(HOME / "older"), there(HOME / "older").replace("\\", "/"), "/" + there(HOME / "older")[1:]):
        starts = pip_of("py", VIRTUAL_ENV=name)
        found = rows(VIRTUAL_ENV=name)[PIP]
        check(starts == "25.0.1" and found["status"] == "GAP", f"py starts pip {starts} with VIRTUAL_ENV={name}, and verify has a GAP", found)

    print("== a folder with a letter outside ASCII")
    found = rows(VIRTUAL_ENV=str(named / "older"))[PIP]
    check(pip_of("py", VIRTUAL_ENV=str(named / "older")) == "25.0.1" and found["status"] == "WEAK", "py starts another pip there, and verify says so", found)
    env["PATH"] = str(named / "newer/Scripts") + os.pathsep + path
    found = rows()[PIP]
    check(pip_of("python") == "26.3.1" and found["status"] == "WEAK" and "py -m pip" in found["detail"], "nor does python there stand for the one of py", found)
    found = rows(VIRTUAL_ENV=str(named / "newer"))[PIP]
    check(found["status"] == "OK", "active, it is OK", found)
    env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py
    found = rows(PATH=str(other / "Scripts") + ";" + env["PATH"])[PIP]
    check(found["status"] == "OK", "a pip that cannot write the name of its own folder is asked too", found)

    print("== PATH and the working folder on another machine")
    folder = there(HOME / "older/Scripts")
    for name in (folder, folder.replace("\\", "/"), "/" + folder[1:]):
        starts = pip_of("python", PATH=name + ";" + env["PATH"])
        found = rows(PATH=name + ";" + env["PATH"])
        check(starts == "25.0.1" and all(r["status"] != "OK" for n, r in found.items() if n in (PIP, NPM)), f"python is pip {starts} from {name} on PATH, and nothing is OK", (found[PIP], found[NPM]))
    (HOME / "one").mkdir()
    link(HOME / "one/npm.cmd", there(npm))
    found = rows(PATH=str(HOME / "one") + ";" + env["PATH"])[NPM]
    check(found["status"] == "WEAK" and "PATH" in found["detail"], "an npm.cmd that is a link to another machine is not passed over", found)
    (clone / "npm.cmd").write_text("@echo of the project\r\n")
    link(HOME / "linked", there(clone), "/D")
    ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=HOME / "linked").stdout
    found = rows(HOME / "linked")[NPM]
    check("of the project" in ran and found["status"] != "OK", "a project behind a link to another machine has an npm of its own, and npm is not OK", (ran, found))
    (clone / "npm.cmd").rename(HOME / "far.cmd")
    for name, target, ask, row in (("npm.cmd", HOME / "far.cmd", "npm", NPM), ("java.exe", HOME / "mark/mark.exe", "gradle", GRADLE)):
        link(clone / name, there(target))
        ran = run(env["COMSPEC"], "/d", "/c", ask + " --version", cwd=clone).stdout
        found = rows(clone)[row]
        check(("of the project" in ran or mark.exists()) and found["status"] == "GAP", f"a project's {name} that is a link to another machine starts, and verify says so", (ran, found))
        (clone / name).unlink()
        mark.unlink(missing_ok=True)
    (HOME / "three").mkdir()
    shutil.copy(HOME / "older/Scripts/pip.exe", HOME / "three/pip.exe")
    link(HOME / "linkedolder", there(HOME / "older"), "/D")
    (HOME / "three/pip.exe.__target__").write_text(str(HOME / "linkedolder/Scripts/python.exe"))
    found = rows(PATH=str(HOME / "three") + ";" + env["PATH"])[PIP]
    check(found["status"] == "WEAK" and "pip on PATH" in found["detail"], "a pip.exe whose Python is on another machine is another pip", found)
    run("subst", "X:", there(HOME))
    found = rows(r"X:\clone")
    check(status(found) == status(base), "a project on a share with a letter from subst changes no row", {n: r for n, r in found.items() if r["status"] != status(base).get(n)})
    (HOME / "far.cmd").rename(clone / "npm.cmd")
    found = rows(r"X:\clone")[NPM]
    check(found["status"] == "GAP", "but its npm.cmd does", found)
    (clone / "npm.cmd").unlink()
    run("subst", "X:", "/D")

    print("== links that sch does not follow to the end, and Windows does")
    (clone / "l00").write_text("@echo of the project\r\n")
    for i in range(1, 46):
        os.symlink(f"l{i - 1:02}", clone / f"l{i:02}")
    long = "\u6f22" * 100
    (clone / long).mkdir()
    for what, target in (("the last of 46 links", "l45"), ("a link with a long target", (long + "\\..\\") * 15 + "l00")):
        os.symlink(target, clone / "npm.cmd")
        os.symlink(target, clone / ".npmrc")
        ran = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=clone).stdout
        p = json.loads(run(SCH, "verify", "--json", cwd=clone).stdout)
        found = {r["protection"]: r for r in p["rows"]}[NPM]
        check("of the project" in ran and found["status"] == "GAP", f"a project's npm.cmd that is {what} starts, and verify says so", (ran, found))
        check(any(f["path"].endswith(".npmrc") for f in p["project_files"]), "and it names the .npmrc of the same kind", p["project_files"])
        (clone / "npm.cmd").unlink()
        (clone / ".npmrc").unlink()

    print("== other folders of this machine")
    link(HOME / "top", "\\Users", "/D")
    (HOME / "volume").mkdir()
    volume = run("mountvol", "C:", "/L").stdout.strip()
    check(run("mountvol", str(HOME / "volume"), volume).returncode == 0, "mountvol")
    inside = HOME / "volume" / str(HOME)[3:]
    for folder in (HOME / "top", inside):
        check(folder.exists(), f"{folder} is there")
        found = rows(PATH=env["PATH"] + ";" + str(folder))
        check(status(found) == status(base), f"{folder} at the end of PATH changes no row", {n: r for n, r in found.items() if r["status"] != status(base).get(n)})
    env["PATH"] = str(newer / "Scripts") + os.pathsep + path
    for name in ("older", "newer"):
        found = rows(VIRTUAL_ENV=str(inside / name))[PIP]
        check(found["status"] == "WEAK" and "py -m pip" in found["detail"], f"the environment {name} in a mounted volume is another one than python's", found)
    run("mountvol", str(HOME / "volume"), "/D")

    print("== a starter of Python's install manager that starts another Python")
    (clone / ".venv").mkdir()
    shutil.copytree(HOME / "older", clone / ".venv", dirs_exist_ok=True)
    (HOME / "bin").mkdir()
    shutil.copy(HOME / "mark/mark.exe", HOME / "bin/python.exe")
    for target in (clone / ".venv/Scripts/python.exe", there(HOME / "older/Scripts/python.exe"), HOME / r"linked\.venv\Scripts\python.exe"):
        (HOME / "bin/python.exe.__target__").write_text(str(target))
        found = rows(clone, PATH=str(HOME / "bin") + ";" + env["PATH"])[PIP]
        check(found["status"] == "GAP" and not mark.exists(), f"one for {target} is a GAP", found)
    shutil.rmtree(clone / ".venv")
    env["PATH"] = str(newer / "Scripts") + os.pathsep + no_py

    print("== HOME on another machine")
    (HOME / "far").mkdir()
    (HOME / "far/.npmrc").write_text("ignore-scripts=false\n")
    says = run(npm, "config", "get", "ignore-scripts", cwd=clone, HOME=there(HOME / "far")).stdout.strip()
    found = rows(clone, HOME=there(HOME / "far"))[NPM]
    link(clone / "uv.toml", there(HOME / "far/uv.toml"))
    named = json.loads(run(SCH, "verify", "--json", cwd=clone).stdout)["project_files"]
    umlaut = HOME / "J\u00f6rg" / "clone"
    umlaut.mkdir()
    (umlaut / ".npmrc").write_text("fund=false\n")
    ask = f"(& '{SCH}' verify --json | ConvertFrom-Json).project_files[0].path | Test-Path"
    says51 = run("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ask, cwd=umlaut).stdout.strip()
    check(says51 == "True", "Windows PowerShell reads a path with an umlaut from the JSON output", says51)
    check("uv.toml" in json.dumps(named), "a project's settings file that is a link to another machine is named", named)
    check(says == "false" and found["status"] == "GAP" and "HOME" in found["detail"], f"npm says ignore-scripts={says}, and verify does not say another thing", found)


for part in sys.argv[2:] or ("projects", "folders", "elsewhere", "pythons", "shells"):  # shells ends with sch remove
    {"projects": projects, "shells": shells, "folders": folders, "elsewhere": elsewhere, "pythons": pythons}[part]()
print(f"{len(failures)} failed")
sys.exit(1 if failures else 0)
