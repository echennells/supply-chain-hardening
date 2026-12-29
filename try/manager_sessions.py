"""manager_sessions.py SCH: sch verify beside the Python install manager, and with folders in C:\\."""
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
LOCAL = Path(os.environ["LOCALAPPDATA"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
full = env["PATH"]


def run(*cmd, cwd=HOME, **more):
    try:
        return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=150, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        print("TIMEOUT", cmd)
        return subprocess.CompletedProcess(cmd, 99, "", "timeout")
    except OSError as e:
        return subprocess.CompletedProcess(cmd, 98, "", str(e))


def rows(cwd=HOME, **more):
    p = run(SCH, "verify", "--json", cwd=cwd, **more)
    if not p.stdout.startswith("{"):
        print("verify gave no JSON:", p.returncode, p.stdout[-500:], p.stderr[-1500:])
        return {}
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}


def pip_row(title, **more):
    r = rows(**more).get(PIP, {})
    print(f"{title}: {r.get('status')}: {r.get('detail')}", flush=True)


def runtimes():
    d = LOCAL / "Python"
    return [x.name for x in d.iterdir()] if d.exists() else "no folder"


p = run(SCH, "apply")
print("apply", p.returncode, p.stdout[-200:])
print("\n==== folders in C:\\")
java = [d for d in os.environ["PATH"].split(";")]
MVN = "maven settings honored"


def mvn(title, cwd=HOME, **more):
    r = rows(cwd, **more).get(MVN, {})
    print(f"{title}: {r.get('status')}: {(r.get('detail') or '')[:260]}", flush=True)


mvn("no .mvn")
m = Path(r"C:\.mvn")
m.mkdir()
mvn("a new folder, which others can change")
run("icacls", str(m), "/inheritance:r", "/grant", "*S-1-5-32-544:(OI)(CI)F", "/grant", "*S-1-5-18:(OI)(CI)F", "/grant", "*S-1-5-32-545:(OI)(CI)RX")
print(run("icacls", str(m)).stdout.strip())
mvn("closed: only administrators can change it")
(m / "maven.config").write_text("--settings=C:\\x\\settings.xml\n")
run("icacls", str(m / "maven.config"), "/grant", "*S-1-5-32-545:M")
mvn("closed folder with an open file maven.config in it")
shutil.rmtree(m)
(HOME / "own").mkdir()
print(run(env["COMSPEC"], "/d", "/c", "mklink", "/J", r"C:\.mvn", str(HOME / "own")).stdout.strip())
mvn("a junction into the home folder")
os.rmdir(r"C:\.mvn")
if Path("D:\\").exists():
    Path(r"D:\work").mkdir(exist_ok=True)
    print(run("icacls", "D:\\").stdout.strip())
    Path(r"D:\.mvn").mkdir()
    mvn("D:\\.mvn, from D:\\work", cwd=r"D:\work")
    mvn("D:\\.mvn, from the home folder")
    os.rmdir(r"D:\.mvn")
print("MAVEN_ARGS", rows(MAVEN_ARGS="/x").get(MVN))

print("\n==== HOME=/c/... where the folder is open to others")
one = "/c/" + str(HOME)[3:].replace("\\", "/")
there = Path("C:\\c") / str(HOME)[3:]
there.mkdir(parents=True)
shutil.copy(HOME / ".npmrc", there / ".npmrc")
print(run("icacls", str(there)).stdout.strip())
r = rows(HOME=one)
for k in ("npm lifecycle scripts blocked", "npm age gate"):
    print(k, r.get(k))
shutil.rmtree("C:\\c")

print("\n==== APPDATA on a drive that stands for a network share")
far = HOME / "far/Roaming"
far.mkdir(parents=True)
print(run("net", "use", "R:", r"\\localhost\C$" + str(HOME / "far")[2:]).stdout.strip())
p = run(SCH, "apply", APPDATA="R:\\Roaming")
print("apply:", p.returncode, p.stdout[-900:], p.stderr[-500:])
print("written:", [str(x) for x in far.rglob("*")][:20])
r = rows(APPDATA="R:\\Roaming")
print({k: v["status"] for k, v in r.items()})
p = run(SCH, "remove", APPDATA="R:\\Roaming")
print("remove:", p.returncode, p.stdout[-300:], [str(x) for x in far.rglob("*")][:20])
run("net", "use", "R:", "/delete", "/y")
run(SCH, "apply")

print("\n==== the Python install manager")
index = urllib.request.urlopen("https://www.python.org/ftp/python/pymanager/").read().decode()
files = sorted(set(re.findall(r'href="(python-manager-[\d.]+\.(?:msi|msix))"', index)), key=lambda n: [int(x) for x in re.findall(r"\d+", n)])
print(files[-6:])
msix = [f for f in files if f.endswith(".msix")][-1]
msi = [f for f in files if f.endswith(".msi")][-1]
for f in (msix, msi):
    urllib.request.urlretrieve("https://www.python.org/ftp/python/pymanager/" + f, "C:\\" + f)

system = r"C:\Windows\System32"


def manager(where):
    env["PATH"] = where + ";" + system
    print("found:", [str(x) for x in Path(where).glob("*") if re.fullmatch(r"(?i)(py|python|pip|pymanager)[\w.-]*\.exe", x.name)][:12])
    print("runtimes before:", runtimes())
    p = run("py", "-c", "print(1)", PYTHON_MANAGER_AUTOMATIC_INSTALL="false")
    print("py with automatic install off:", p.returncode, (p.stdout + p.stderr).strip()[-300:])
    print("runtimes:", runtimes())
    pip_row("verify with no runtime")
    print("runtimes after verify:", runtimes(), flush=True)
    p = run(SCH, "preflight")
    print("runtimes after preflight:", p.returncode, runtimes(), flush=True)
    p = run("py", "install", "3.14")
    print("py install:", p.returncode, (p.stdout + p.stderr).strip()[-200:])
    print("runtimes:", runtimes())
    for c in ("py", "python"):
        p = run(env["COMSPEC"], "/d", "/c", c + ' -c "import sys; print(sys.executable, sys.version_info[:2])"')
        print(c, "->", p.stdout.strip(), p.stderr.strip()[-200:])
        p = run(env["COMSPEC"], "/d", "/c", c + " -m pip --version")
        print("  ", p.stdout.strip(), p.stderr.strip()[-200:])
    pip_row("verify, python and py are the same Python")
    pip_row("verify, py switched off", NODEFAULTCURRENTDIRECTORYINEXEPATH="1")
    bin_ = LOCAL / "Python/bin"
    if bin_.exists():
        print("bin:", [x.name for x in bin_.iterdir()][:12])
        env["PATH"] = str(bin_) + ";" + where + ";" + system
        pip_row("verify, with its folder bin first on PATH")
        env["PATH"] = where + ";" + str(bin_) + ";" + system
        pip_row("verify, with its folder bin on PATH")
    core = next(LOCAL.glob("Python/pythoncore-*"), None)
    if core:
        env["PATH"] = f"{core};{core}\\Scripts;{where};{system}"
        pip_row("verify, with the runtime's own folder first on PATH")
    env["PATH"] = where + ";" + system


p = run("powershell", "-NoProfile", "-Command", f"Add-AppxPackage C:\\{msix}")
print("msix:", p.returncode, p.stderr.strip()[-300:])
apps = LOCAL / "Microsoft/WindowsApps"
if (apps / "py.exe").exists():
    manager(str(apps))
    print(run("powershell", "-NoProfile", "-Command", "Get-AppxPackage *PythonManager* | Remove-AppxPackage").stderr[-200:])
    shutil.rmtree(LOCAL / "Python", ignore_errors=True)
else:
    print("no py.exe in WindowsApps")
p = run("msiexec", "/i", "C:\\" + msi, "/qn")
print("msi:", p.returncode)
found = next((d for d in (Path(r"C:\Program Files\PyManager"), LOCAL / "Programs/PyManager") if d.exists()), None)
print("folder:", found)
if found:
    manager(str(found))
print("done")
