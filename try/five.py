from common import *

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
newer, older = HOME / "newer", HOME / "older"
venv(newer, "26.3.1")
venv(older, "25.0.1")
full = env["PATH"]
first = lambda *d: os.pathsep.join(str(x) for x in d)
tail = first(r"C:\Program Files\nodejs", r"C:\Windows\System32", r"C:\Program Files\Git\cmd")
env["PATH"] = first(newer / "Scripts", os.path.dirname(shutil.which("cargo")), tail)
p = run(NOW, "apply")
print(p.returncode)
show("the usual session", ("pip n", "cargo"), short=170)


def letter():
    inner = HOME / "inner"
    inner.mkdir()
    link(inner / "up", r"..\older", "/D")
    must("subst", "S:", inner)
    for n in (r"S:\up\Scripts", str(inner / "up/Scripts")):
        P = first(n, env["PATH"])
        print(n, "there:", os.path.exists(n), "| python -m pip:", shell("python -m pip --version", PATH=P)[:12])
        show(f"{n} first on PATH", ("pip n", "env"), PATH=P)
        show(f"VIRTUAL_ENV={n[:-8]}", ("pip n", "env"), PATH=first(env["PATH"], r"C:\Windows"), VIRTUAL_ENV=n[:-8])
    must("subst", "S:", "/D")
    must("subst", "S:", HOME)
    a, b = Path(r"C:\topside"), HOME / "topside"
    for d in (a, b):
        d.mkdir()
    run("icacls", str(a), "/inheritance:r", "/grant:r", os.environ["USERNAME"] + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    link(HOME / "fromtop", "\\topside", "/D")
    for exe in (EARLIER, NOW):
        p = run(exe, "apply", CARGO_HOME=r"S:\fromtop", RUSTUP_HOME=str(HOME / ".rustup"))
        print("\napply with CARGO_HOME=S:\\fromtop,", "now" if exe == NOW else "earlier", "exit", p.returncode, (p.stdout + p.stderr)[-500:])
        print("files where Windows and cargo look:", os.listdir(r"S:\fromtop"), "| in the folder of the letter:", os.listdir(b))
        show("verify after it", ("cargo",), CARGO_HOME=r"S:\fromtop", RUSTUP_HOME=str(HOME / ".rustup"))
    must("subst", "S:", "/D")


part(letter)
