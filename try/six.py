from common import *

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
print("'now' is the changed build here, 'earlier' the one of this tree")
newer, older = HOME / "newer", HOME / "older"
venv(newer, "26.3.1")
venv(older, "25.0.1")
first = lambda *d: os.pathsep.join(str(x) for x in d)
tail = first(r"C:\Program Files\nodejs", r"C:\Windows\System32", r"C:\Program Files\Git\cmd")
env["PATH"] = first(newer / "Scripts", os.path.dirname(shutil.which("cargo")), os.path.dirname(shutil.which("gradle")), tail)
print(run(NOW, "apply").returncode)
W = ("npm l", "pip n", "cargo", "gradle", "env")
show("the usual session", W, short=120)
clone = HOME / "clone"
clone.mkdir()
(HOME / "side").mkdir()
(HOME / "side/npm.cmd").write_text("@echo of the project\r\n")


def session():
    for name, target in (("npm.cmd", HOME / "side/npm.cmd"), ("pip.cmd", HOME / "side/npm.cmd"), ("java.exe", shutil.which("cargo"))):
        link(clone / name, there(target))
        show(f"a project with {name}, a link to another machine", W, clone, short=120)
        (clone / name).unlink()
    show("the project without any", W, clone, short=120)
    inner = HOME / "inner"
    inner.mkdir()
    link(inner / "up", r"..\older", "/D")
    must("subst", "S:", inner)
    show(r"S:\up\Scripts first on PATH", W, PATH=first(r"S:\up\Scripts", env["PATH"]), short=120)
    must("subst", "S:", "/D")
    must("subst", "S:", HOME)
    a, b = Path(r"C:\topside"), HOME / "topside"
    for d in (a, b):
        d.mkdir()
    run("icacls", str(a), "/inheritance:r", "/grant:r", os.environ["USERNAME"] + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    link(HOME / "fromtop", "\\topside", "/D")
    more = dict(CARGO_HOME=r"S:\fromtop", RUSTUP_HOME=str(HOME / ".rustup"))
    p = run(NOW, "apply", **more)
    print("apply:", p.returncode, os.listdir(a), os.listdir(b))
    show(r"CARGO_HOME=S:\fromtop after it", W, short=120, **more)
    for n in ("\\\\?\\" + str(older / "Scripts"), "C:older\\Scripts"):
        show(f"PATH starts with {n}", W, PATH=first(n, env["PATH"]), short=120)


part(session)
