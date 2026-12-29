from common import *
import urllib.request, hashlib
msi = HOME / "manager.msi"
urllib.request.urlretrieve("https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi", msi)
if hashlib.sha256(msi.read_bytes()).hexdigest() != "6df62e8acfb84b6a2b5a6c4d19ff6fdafab7e63f346304e9a6caed3554b4995c": sys.exit("another file than expected")
print("msiexec:", run("msiexec", "/i", str(msi), "/qn").returncode)
bin_ = HOME / "AppData/Local/Python/bin"
env["PATH"] = rf"C:\Program Files\PyManager;{bin_};C:\Windows\System32"
for key in (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python"): run("reg", "delete", key, "/f")
head("no Python yet")
show(rows(), "pip ")
print("folder of the manager:", (HOME / "AppData/Local/Python").exists())
p = run(SCH, "preflight"); print("preflight", p.returncode, "folder:", (HOME / "AppData/Local/Python").exists())
p = run("py", "install", "3.14", "3.12"); print("py install", p.returncode, (p.stdout + p.stderr)[-500:])
print(cmdline("py list")[:600])
print(sorted(x.name for x in bin_.iterdir()) if bin_.exists() else "no bin")
for v in ("3.14", "3.12"): print(cmdline(f"py -{v} -m pip --version"), "|", cmdline(f"py -V:{v} -m pip --version"))
print(cmdline("py -V:3.14 -m pip install -q -U pip==26.3.1")[-300:])
p = run(SCH, "apply"); print("apply", p.returncode, p.stdout[-200:])
def look(what, **more):
    print("--", what)
    for c in ("python -m pip --version", "py -m pip --version", "pip --version"): print(f"   {c}: {cmdline(c, **more)[:160]}")
    print("   wait of python -m pip:", cmdline("python -m pip config list", **more).replace("\n", " | ")[:200])
    show(rows(**more), "pip native")
head("the manager's Python, one with a new pip and one with an old")
look("plain")
look("PYTHON_MANAGER_DEFAULT", PYTHON_MANAGER_DEFAULT="3.12")
look("PY_PYTHON", PY_PYTHON="3.12")
old = HOME / "oldenv"
print(cmdline(f"py -V:3.12 -m venv {old}"))
look("VIRTUAL_ENV", VIRTUAL_ENV=str(old))
look("without bin on PATH", PATH=r"C:\Program Files\PyManager;C:\Windows\System32")
clone = HOME / "clone2"; clone.mkdir()
print(cmdline(f"py -V:3.14 -m venv {clone}\\.venv"))
print("-- the project's own environment")
for v in (str(clone / ".venv"), str(clone / ".venv") + "\\", str(clone / ".venv").replace("\\", "/"), ".venv", str(clone / "gone")):
    print("  ", v, "| py starts:", cmdline('py -c "import sys;print(sys.executable)"', cwd=clone, VIRTUAL_ENV=v), "| python starts:", cmdline('python -c "import sys;print(sys.executable)"', cwd=clone, VIRTUAL_ENV=v))
    show(rows(clone, VIRTUAL_ENV=v), "pip native", long=250)
