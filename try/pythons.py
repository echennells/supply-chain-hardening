"""py and python start the same Python: verify has nothing to say then."""
from common import *

WINAPPS = str(HOME / "AppData/Local/Microsoft/WindowsApps")
SYS = r"C:\Windows\System32;C:\Windows"
KEYS = (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python")
newer = HOME / "newer"
must(sys.executable, "-m", "venv", str(newer))
must(str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1", "uv==0.13.15")
mark = marker()
usual = env["PATH"]
env["PATH"] = str(newer / "Scripts") + ";" + SYS
print(run(NEW, "apply").stdout[-300:])
(HOME / "which.py").write_text("import sys\nprint(sys.executable)\n")


def starts(cwd=HOME, **more):
    for c in ("python", "py"):
        a, b = run(env["COMSPEC"], "/d", "/c", f"{c} {HOME / 'which.py'}", cwd=cwd, **more), run(env["COMSPEC"], "/d", "/c", f"{c} -m pip --version", cwd=cwd, **more)
        print(f"   {c}: {(a.stdout + a.stderr).strip()[:200]} | {(b.stdout + b.stderr).strip()[:200]}")


def uv():
    "python.exe of uv python install --default, and the launcher of python.org, with no other Python"
    for key in KEYS:
        run("reg", "delete", key, "/f")
    p = must(str(newer / "Scripts/uv.exe"), "python", "install", "--default", "3.13")
    print("  ", (p.stdout + p.stderr).strip()[-300:])
    b = HOME / ".local/bin"
    print("  ", [f"{x.name} {x.stat().st_size}" for x in b.iterdir()])
    env["PATH"] = f"{b};{SYS}"
    p = must("python", "-m", "pip", "install", "-q", "--break-system-packages", "pip==26.3.1")
    print("   py -0p:", run("py", "-0p").stdout.strip())
    starts()
    both("python of uv and py", PIP)
    env["PATH"] = str(b)
    both("python of uv alone", PIP)
    must(str(newer / "Scripts/uv.exe"), "python", "uninstall", "--all")
    run("reg", "delete", r"HKCU\Software\Python", "/f")


def neighbours():
    "names of an environment of a project that py follows; its pip 25.0.1 knows no wait"
    env["PATH"] = str(newer / "Scripts") + ";" + SYS
    both("no VIRTUAL_ENV", PIP)
    clone = HOME / "clone"
    must(sys.executable, "-m", "venv", str(clone / ".venv"))
    must(str(clone / ".venv/Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1")
    share = Path(r"\\localhost\C$" + str(clone)[2:])
    link = HOME / "linked"
    print("  ", run(env["COMSPEC"], "/d", "/c", f"mklink /D {link} {share}").stdout.strip())
    for what, cwd, name in (
        ("a link to a share", link, str(link / ".venv")),
        ("a path without a drive, on a share", share, str(clone)[2:] + r"\.venv"),
        ("a share", share, ".venv"),
        ("a letter without a slash", clone, "C:.venv"),
        ("on this machine", clone, str(clone / ".venv")),
    ):
        print(f"\n{what}: VIRTUAL_ENV={name} in {cwd}")
        if not str(cwd).startswith("\\\\"):
            starts(cwd, VIRTUAL_ENV=name)
        else:
            print("   py:", run("py", "-m", "pip", "--version", cwd=cwd, VIRTUAL_ENV=name).stdout.strip())
        both("", PIP, cwd=cwd, VIRTUAL_ENV=name)
    for what, d in (("a link to a share", link), ("this machine", clone)):
        more = dict(VIRTUAL_ENV=str(d / ".venv"), PATH=str(d / ".venv/Scripts") + ";" + env["PATH"])
        print(f"\nthe environment is active, by way of {what}")
        starts(d, **more)
        both("", PIP, cwd=d, **more)


def store():
    "Python from the Microsoft Store, and the launcher of python.org, with no other Python"
    p = run("powershell", "-NoProfile", "-Command", "winget install --id 9NCVDN91XZQP --source msstore --accept-package-agreements --accept-source-agreements --disable-interactivity | Select-Object -Last 1", PATH=usual)
    print("  ", (p.stdout + p.stderr).strip()[-200:])
    env["PATH"] = f"{WINAPPS};{SYS}"
    must("cmd", "/c", "python -m pip install -q --user pip==26.3.1")
    print("   py -0p:", run("py", "-0p").stdout.strip())
    starts()
    both("python of the Store and py", PIP)
    env["PATH"] = WINAPPS + r";C:\Windows\System32"
    both("python of the Store alone", PIP)


def homes():
    "HOME on a share: what apply says"
    env["PATH"] = str(newer / "Scripts") + ";" + usual
    own = HOME / "elsewhere"
    own.mkdir(exist_ok=True)
    h = r"\\localhost\C$" + str(own)[2:]
    for sch in (OLD, NEW):
        p = run(sch, "apply", HOME=h)
        print("exit", p.returncode)
        print(p.stdout + p.stderr)
    for tool in ("bundle", "gem", "npm"):
        print(tool, "present:", bool(shutil.which(tool)))
    print("npm reads", run("cmd", "/c", "npm config get userconfig", HOME=h).stdout.strip(), "; files there:", [x.name for x in own.iterdir()])
    r = rows(NEW, HOME=h)
    for n in r:
        if n.startswith(("npm", "bundler", "env")):
            print("  ", r[n]["status"], n, r[n]["detail"][:260])


def pyenv():
    "pyenv for Windows, its Python in the registry, and py"
    for key in KEYS:
        run("reg", "delete", key, "/f")
    top = HOME / ".pyenv"
    must("git", "clone", "-q", "--depth", "1", "https://github.com/pyenv-win/pyenv-win.git", str(top), PATH=usual)
    root = top / "pyenv-win"
    more = dict(PYENV=str(root) + "\\", PYENV_ROOT=str(root) + "\\", PYENV_HOME=str(root) + "\\")
    env["PATH"] = f"{root / 'bin'};{root / 'shims'};{SYS};" + r"C:\Windows\System32\WindowsPowerShell\v1.0;C:\Windows\System32\wbem"
    p = run(env["COMSPEC"], "/d", "/c", "pyenv install --register 3.13.1 && pyenv global 3.13.1 && python -m pip install -q pip==26.3.1", **more)
    print((p.stdout + p.stderr)[-500:])
    print("   py -0p:", run("py", "-0p").stdout.strip())
    starts(**more)
    both("pyenv and py", PIP, **more)


for f in (uv, neighbours, store, homes, pyenv):
    part(f)
