"""last_sessions.py SCH: sch verify beside the Python install manager, and with folders in C:\\."""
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



import time

print("==== HOME=/c/... from the start")
one = "/c/" + str(HOME)[3:].replace("\\", "/")
p = run(SCH, "preflight", HOME=one)
print("preflight:", p.returncode, (p.stdout + p.stderr)[:600])
p = run(SCH, "apply", HOME=one)
print("apply:", p.returncode)
print((p.stdout + p.stderr)[:3800])
for f in (".npmrc", ".yarnrc.yml", ".cargo/config.toml", "AppData/Roaming/uv/uv.toml", "AppData/Roaming/go/env", ".config/supply-chain-hardening/record.json"):
    print("  ", f, (HOME / f).exists())
print("C:\\c:", Path("C:\\c").exists())
p = run(SCH, "remove", HOME=one)
print("remove:", p.returncode)
p = run(SCH, "apply")
print("apply without HOME:", p.returncode)

print("\n==== go with APPDATA on a share")
empty = HOME / "elsewhere/Roaming"
empty.mkdir(parents=True)
share = r"\\localhost\C$" + str(empty)[2:]
print("go env GOTOOLCHAIN, usual:", run("go", "env", "GOTOOLCHAIN").stdout.strip(), "| share:", run("go", "env", "GOTOOLCHAIN", "GOENV", APPDATA=share).stdout.split())
r = rows(APPDATA=share).get("go toolchain switching")
print("verify:", r)

print("\n==== files that WSH and Python run")
project = HOME / "project"
project.mkdir()
marks = Path(r"C:\marks")
marks.mkdir(exist_ok=True)
(project / "npm.js").write_text('var f = new ActiveXObject("Scripting.FileSystemObject").OpenTextFile("C:\\\\marks\\\\js.txt", 8, true); f.WriteLine("x"); f.Close();\r\n')
p = run(r"C:\Windows\System32\cscript.exe", "//nologo", str(project / "npm.js"))
print("cscript npm.js:", p.returncode, p.stdout.strip(), p.stderr.strip(), list(marks.glob("*")))
for f in marks.glob("js.txt"):
    f.unlink()
p = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=project)
time.sleep(8)
print("npm --version with npm.js there:", p.returncode, repr(p.stdout[:60]), list(marks.glob("*")))
(project / "npm.js").unlink()
(project / "npm.wsf").write_text('<job><script language="VBScript">CreateObject("Scripting.FileSystemObject").OpenTextFile("C:\\marks\\wsf.txt", 8, True).WriteLine "x"</script></job>')
p = run(env["COMSPEC"], "/d", "/c", "npm --version", cwd=project)
time.sleep(3)
print("npm --version with npm.wsf there:", p.returncode, repr(p.stdout[:60]), list(marks.glob("*")))
print("verify:", rows(project).get("npm lifecycle scripts blocked"))

print("\n==== the Python install manager, and no other Python known to Windows")
index = urllib.request.urlopen("https://www.python.org/ftp/python/pymanager/").read().decode()
files = sorted(set(re.findall(r'href="(python-manager-[\d.]+\.msi)"', index)), key=lambda n: [int(x) for x in re.findall(r"\d+", n)])
msi = files[-1]
urllib.request.urlretrieve("https://www.python.org/ftp/python/pymanager/" + msi, "C:\\" + msi)
print("msi:", run("msiexec", "/i", "C:\\" + msi, "/qn").returncode)
where = r"C:\Program Files\PyManager"
env["PATH"] = where + r";C:\Windows\System32"
word = HOME / "which.py"
word.write_text("import sys\nprint(sys.executable)\n")
for c in ("py", "python"):
    print(c, "is", run(env["COMSPEC"], "/d", "/c", c + " " + str(word)).stdout.strip())
pip_row("verify with both")
for key in (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python"):
    print("reg delete", key, run("reg", "delete", key, "/f").returncode)
p = run("pymanager", "list")
print("list:", p.returncode, (p.stdout + p.stderr).strip()[:300])
p = run("py", str(word), PYTHON_MANAGER_AUTOMATIC_INSTALL="false")
print("py, automatic install off:", p.returncode, (p.stdout + p.stderr).strip()[:300], "| runtimes:", runtimes())
t = time.time()
p = run(SCH, "preflight")
print("preflight:", p.returncode, f"{time.time() - t:.0f} s | runtimes:", runtimes())
t = time.time()
pip_row("verify")
print(f"{time.time() - t:.0f} s | runtimes after verify:", runtimes(), [str(x)[-60:] for x in LOCAL.glob("Python/*")][:8])
print("done")
