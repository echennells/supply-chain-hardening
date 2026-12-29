"""which programs preflight and apply start"""
import shutil
from common import *
marker = HOME / "marker.txt"
TEXT = f"@echo %~f0 >>{marker}\n@echo 11.21.3\n"
data, files = Path(env["PROGRAMDATA"]), Path(env["PROGRAMFILES"])
def folder(p):
    p.mkdir(parents=True, exist_ok=True)
    return p
def link(p, target, kind=""):
    code, out = run("cmd", "/c", "mklink", *([kind] if kind else []), p, target)
    if code:
        print("mklink", p, out)
def put(d, name="npm.cmd", text=TEXT):
    folder(d)
    (d / name).write_text(text)
    return d
def ask(what, path, **more):
    for do in ("preflight", "apply"):
        marker.unlink(missing_ok=True)
        code, out = run(SCH, do, PATH=f"{path};{env['PATH']}", **more)
        found = sorted(set(marker.read_text().split("\n")) - {""}) if marker.exists() else "nothing"
        print(f"{what}: {do} exit {code}, started {found}")
    run(SCH, "remove")
opened, private = put(data / "open1"), put(HOME / "priv")
print(acl(opened))
ask("control, private folder", private)
ask("control, open folder", opened)
link(HOME / "j1", opened, "/J"); ask("a junction to the open folder", HOME / "j1")
folder(HOME / "links"); link(HOME / "links/npm.cmd", opened / "npm.cmd"); ask("a private link to a program in the open folder", HOME / "links")
folder(data / "open2"); link(data / "open2/npm.cmd", private / "npm.cmd"); ask("a link in an open folder to a private program", data / "open2")
folder(HOME / "links2"); link(HOME / "links2/npm.cmd", private / "npm.cmd"); ask("a private link to a private program (as winget makes)", HOME / "links2")
link(files / "nodex", private, "/D"); ask("a link in Program Files to a private folder (as nvm-windows makes)", files / "nodex")
run("subst", "W:", opened); ask("a subst drive of the open folder", "W:\\"); run("subst", "W:", "/D")
run("subst", "W:", private); ask("a subst drive of the private folder", "W:\\"); run("subst", "W:", "/D")
ask("the short name of ProgramData", r"C:\PROGRA~3\open1")
put(files / "calls", text=f"@echo %~f0 >>{marker}\n@call node --version\n")
put(opened, "node.cmd"); (opened / "npm.cmd").unlink()
ask("npm in Program Files that starts node by way of PATH", f"{files / 'calls'};{opened}")
print(acl(data / "chocolatey/bin"))
put(data / "chocolatey/bin", "bun.cmd"); ask("a program among those of Chocolatey", data / "chocolatey/bin"); (data / "chocolatey/bin/bun.cmd").unlink()
only = put(HOME / "attr"); run("icacls", only, "/grant", "*S-1-5-32-545:(WA)"); ask("others may write the folder's attributes", only)
# A Python for all accounts in ProgramData, and a virtual environment of the account.
base = data / "pybase"
shutil.copytree(sys.base_prefix, base, ignore=shutil.ignore_patterns("test", "Doc", "tcl", "idlelib", "__pycache__", "*.chm"))
folder(base / "Lib/site-packages")
(base / "Lib/site-packages/sitecustomize.py").write_text(f"import sys\nopen(r'{marker}', 'a').write('python ' + sys.executable + ' base ' + sys.base_prefix + chr(10))\n")
print(acl(base))
code, out = run(base / "python.exe", "-m", "venv", "--without-pip", HOME / "venv1")
print("venv", code, out)
(HOME / "venv1/Lib/site-packages/sitecustomize.py").write_text((base / "Lib/site-packages/sitecustomize.py").read_text())
marker.unlink(missing_ok=True)
run(HOME / "venv1/Scripts/python.exe", "-c", "1"); print("the environment by itself:", marker.read_text() if marker.exists() else "no mark")
print((HOME / "venv1/pyvenv.cfg").read_text())
for with_pip in (False, True):
    if with_pip:
        print(run(sys.executable, "-m", "pip", "install", "-q", "--target", HOME / "venv1/Lib/site-packages", "pip==26.3.1")[1][-300:])
    ask(f"an environment whose Python lies in an open folder, pip {with_pip}", HOME / "venv1/Scripts")
    ask(f"the same with VIRTUAL_ENV, pip {with_pip}", HOME / "venv1/Scripts", VIRTUAL_ENV=str(HOME / "venv1"))
    ask(f"that Python itself, pip {with_pip}", base)
for d in ("open1", "open2", "pybase"):
    shutil.rmtree(data / d, ignore_errors=True)
