"""Python's install manager: verify judges the pip that python and py start."""
from common import *
import hashlib, urllib.request

MANAGER = ("https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi", "6df62e8acfb84b6a2b5a6c4d19ff6fdafab7e63f346304e9a6caed3554b4995c")
SYS = r"C:\Windows\System32"
WINAPPS = str(HOME / "AppData/Local/Microsoft/WindowsApps")
usual = env["PATH"]
newer, older, bare = HOME / "newer", HOME / "older", HOME / "bare"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    must(sys.executable, "-m", "venv", str(d))
    must(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v)
must(sys.executable, "-m", "venv", "--without-pip", str(bare))
mark = marker()
env["PATH"] = str(newer / "Scripts") + ";" + SYS
print(run(NEW, "apply").stdout[-200:])
clone = HOME / "clone"
(clone / ".venv/Scripts").mkdir(parents=True)
shutil.copy(mark, clone / ".venv/Scripts/python.exe")
for key in (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python"):
    run("reg", "delete", key, "/f")
msi = HOME / "manager.msi"
urllib.request.urlretrieve(MANAGER[0], msi)
if hashlib.sha256(msi.read_bytes()).hexdigest() != MANAGER[1]:
    sys.exit("another file than expected")
own = HOME / "AppData/Local/Python"
PM = r"C:\Program Files\PyManager"
which = "import sys; print(sys.executable)"


def really(cwd=HOME, **more):
    for c in ("python", "py"):
        a = run(env["COMSPEC"], "/d", "/c", f'{c} -c "{which}"', cwd=cwd, **more)
        b = run(env["COMSPEC"], "/d", "/c", f"{c} -m pip --version", cwd=cwd, **more)
        print(f"   {c}: {(a.stdout + a.stderr).strip()[:160]} | {(b.stdout + b.stderr).strip()[:110]}")
    b = run(env["COMSPEC"], "/d", "/c", "pip --version", cwd=cwd, **more)
    print(f"   pip: {(b.stdout + b.stderr).strip()[:160]}")


def installer():
    "from the MSI"
    print("msiexec:", run("msiexec", "/i", str(msi), "/qn").returncode)
    p = run(PM + r"\pymanager.exe", "install", "3.14", "3.13")
    print((p.stdout + p.stderr)[-300:])
    for v in ("3.14", "3.13"):
        must(PM + r"\pymanager.exe", "exec", "-V:" + v, "-m", "pip", "install", "-q", "pip==" + {"3.14": "26.3.1", "3.13": "25.0.1"}[v])
    print("bin:", sorted(x.name for x in (own / "bin").iterdir())[:40])
    print("settings:", Path(PM + r"\pymanager.json").read_text(errors="replace")[:1800] if Path(PM + r"\pymanager.json").exists() else [x.name for x in Path(PM).iterdir()][:60])
    for what, path in (("starters", f"{own / 'bin'};{SYS}"), ("starters and manager", f"{own / 'bin'};{PM};{SYS}"), ("manager and starters", f"{PM};{own / 'bin'};{SYS}"), ("manager", f"{PM};{SYS}")):
        env["PATH"] = path
        for active in (None, newer, older, bare, clone / ".venv"):
            more = {} if active is None else {"VIRTUAL_ENV": str(active)}
            print(f"\n{what}, VIRTUAL_ENV={active}")
            if active != clone / ".venv":
                really(**more)
            both("", PIP, cwd=clone if active == clone / ".venv" else HOME, **more)


def choices():
    "other ways to choose a Python"
    env["PATH"] = f"{own / 'bin'};{PM};{SYS}"
    other = HOME / "other.json"
    other.write_text('{"default_tag": "3.13"}')
    for more in ({"PYTHON_MANAGER_DEFAULT": "3.13"}, {"PYTHON_MANAGER_CONFIG": str(other)}, {"PY_PYTHON": "3.13"}):
        env["PATH"] = f"{PM};{SYS}"
        print("\n", more)
        really(**more)
        both("", PIP, **more)
    settings = HOME / "AppData/Roaming/Python/pymanager.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text('{"default_tag": "3.13"}')
    print("\nthe account's pymanager.json")
    really()
    both("", PIP)
    settings.unlink()


def packaged():
    "from the Microsoft Store"
    print("msiexec:", run("msiexec", "/x", str(msi), "/qn").returncode, "left:", Path(PM).exists())
    p = run("powershell", "-NoProfile", "-Command", "winget install --id 9NQ7512CXL7T --source msstore --accept-package-agreements --accept-source-agreements --disable-interactivity | Select-Object -Last 1", PATH=usual)
    print((p.stdout + p.stderr).strip()[-300:])
    print(sorted(x.name for x in Path(WINAPPS).iterdir()))
    env["PATH"] = f"{WINAPPS};{SYS}"
    for active in (None, newer, older):
        more = {} if active is None else {"VIRTUAL_ENV": str(active)}
        print(f"\nVIRTUAL_ENV={active}")
        really(**more)
        both("", PIP, **more)
    env["PATH"] = f"{own / 'bin'};{WINAPPS};{SYS}"
    print("\nwith the starters")
    really()
    both("", PIP)


for f in (installer, choices, packaged):
    part(f)
