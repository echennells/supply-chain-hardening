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
which = "import sys; print(sys.executable)"


def starts():
    for c in ("python", "py"):
        a, b = run(env["COMSPEC"], "/d", "/c", f'{c} -c "{which}"'), run(env["COMSPEC"], "/d", "/c", f"{c} -m pip --version")
        print(f"   {c}: {a.stdout.strip()}{a.stderr.strip()[:200]} | {b.stdout.strip()}{b.stderr.strip()[:200]}")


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
    "names of an environment of a project that py follows"
    env["PATH"] = str(newer / "Scripts") + ";" + SYS
    both("no VIRTUAL_ENV", PIP)
    both("VIRTUAL_ENV is the one on PATH", PIP, VIRTUAL_ENV=str(newer))
    clone = HOME / "clone"
    (clone / ".venv/Scripts").mkdir(parents=True)
    (clone / ".venv/pyvenv.cfg").write_text("home = C:\\\n")
    shutil.copy(mark, clone / ".venv/Scripts/python.exe")
    share = Path(r"\\localhost\C$" + str(clone)[2:])
    link, junction = HOME / "linked", HOME / "joined"
    print("  ", run(env["COMSPEC"], "/d", "/c", f"mklink /D {link} {share}").stdout.strip())
    print("  ", run(env["COMSPEC"], "/d", "/c", f"mklink /J {junction} {clone}").stdout.strip())
    print("  ", run("net", "use", "Y:", r"\\localhost\C$").stdout.strip()[:80])
    mapped = Path("Y:" + str(clone)[2:])
    for what, cwd, name in (
        ("a link to a share, from the home folder", HOME, str(link / ".venv")),
        ("a link to a share, from there", link, str(link / ".venv")),
        ("a link to a share, by a short name", link, ".venv"),
        ("a path without a drive, on a share", share, str(clone)[2:].replace(r"\Users", r"\Users", 1) + r"\.venv"),
        ("a path without a drive, on this machine", clone, str(clone)[2:] + r"\.venv"),
        ("a mapped drive", mapped, str(mapped / ".venv")),
        ("a mapped drive, by a short name", mapped, ".venv"),
        ("a mapped drive, by its letter", mapped, "Y:.venv"),
        ("a junction", junction, str(junction / ".venv")),
        ("a junction, by a short name", junction, ".venv"),
        ("a long path", clone, "\\\\?\\" + str(clone / ".venv")),
        ("slashes", clone, str(clone / ".venv").replace("\\", "/")),
        ("a share", HOME, str(share / ".venv")),
    ):
        MARK.unlink(missing_ok=True)
        p = run("py", "-c", "pass", cwd=cwd, VIRTUAL_ENV=name)
        ran = MARK.exists()
        both(f"{what}: VIRTUAL_ENV={name} in {cwd}; py starts it: {ran} {p.stderr.strip()[:120]}", PIP, cwd=cwd, VIRTUAL_ENV=name)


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
    "HOME in places where sch may not write"
    env["PATH"] = str(newer / "Scripts") + ";" + usual
    Path(r"C:\open").mkdir(exist_ok=True)
    own = HOME / "elsewhere"
    own.mkdir(exist_ok=True)
    (HOME / "afile").write_text("x")
    for h in (r"\\localhost\C$" + str(own)[2:], "Y:" + str(own)[2:], r"C:\open", r"C:\open\not-there", str(HOME / "afile"), str(own), str(HOME / "linked"), "."):
        p = run(NEW, "apply", HOME=h)
        said = [l.strip()[:300] for l in (p.stdout + p.stderr).splitlines() if "HOME" in l]
        npm = run("cmd", "/c", "npm config get userconfig", HOME=h).stdout.strip()
        there = Path(npm).exists() if npm else None
        r = rows(NEW, HOME=h).get(NPM, {})
        print(f"-- HOME={h}: exit {p.returncode}; npm reads {npm}, there: {there}; said: {said}; verify: {r.get('status')} {r.get('detail', '')[:220]}")
        if p.returncode:
            print("  ", (p.stdout + p.stderr)[-500:])


for f in (uv, neighbours, store, homes):
    part(f)
