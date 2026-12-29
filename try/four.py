from common import *
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
newer, older = HOME / "newer", HOME / "older"
venv(newer, "26.3.1")
venv(older, "25.0.1")
full = env["PATH"]
first = lambda *d: os.pathsep.join(str(x) for x in d)
tail = first(r"C:\Program Files\nodejs", r"C:\Windows\System32", r"C:\Program Files\Git\cmd")
PY = r"C:\Windows"
env["PATH"] = first(newer / "Scripts", tail)
p = run(NOW, "apply")
print(p.stdout[-200:] + p.stderr[-200:], p.returncode)
show("the usual session, no py", ("pip",), short=170)
W = ("pip n", "env")


def letters():
    for name in ("\u0141ukasz", "\u0391\u03bd\u03bd\u03b1", "a & 100% (x86)", "J\u00f6rg"):
        d = HOME / name
        d.mkdir()
        venv(d / "newer", "26.3.1")
        venv(d / "older", "25.0.1")
        p = run(d / "newer/Scripts/python.exe", "-I", "-m", "pip", "--version")
        print("\n----", ascii(name), "| pip --version to a pipe: exit", p.returncode, ascii((p.stdout + p.stderr).strip()[-120:]))
        p = run(d / "newer/Scripts/python.exe", "-X", "utf8", "-I", "-m", "pip", "--version")
        print("the same with -X utf8: exit", p.returncode)
        show(f"{name}: newer on PATH; want OK", W, PATH=first(d / "newer/Scripts", tail))
        show(f"{name}: older on PATH; want GAP, too old", W, PATH=first(d / "older/Scripts", tail))
        show(f"{name}: older active, python elsewhere; want WEAK", W, PATH=first(newer / "Scripts", tail, PY), VIRTUAL_ENV=str(d / "older"))


def old_python():
    msi = HOME / "p27.msi"
    urllib.request.urlretrieve("https://www.python.org/ftp/python/2.7.18/python-2.7.18.amd64.msi", msi)
    print("msiexec:", run("msiexec", "/i", str(msi), "/qn", "ALLUSERS=1").returncode)
    P = first(newer / "Scripts", tail, PY)
    print("py:", shell("py -m pip --version", PATH=P, PY_PYTHON="2.7"))
    show("py starts Python 2.7 by PY_PYTHON", W, PATH=P, PY_PYTHON="2.7")
    show("Python 2.7 alone, no other Python", ("pip",), PATH=first(tail, PY), PY_PYTHON="2.7")
    show("python is Python 2.7", ("pip",), PATH=first(r"C:\Python27", tail))
    show("py starts another Python 3 by PY_PYTHON", W, PATH=P, PY_PYTHON="3.11")


def uv():
    must(newer / "Scripts/python.exe", "-m", "pip", "install", "-q", "uv==0.13.15")
    exe = newer / "Scripts/uv.exe"
    must(exe, "venv", "-p", sys.executable, str(HOME / "uvbare"), UV_NO_CONFIG="1")
    P = first(HOME / "uvbare/Scripts", newer / "Scripts", tail, PY)
    print("py -m pip:", shell("py -m pip --version", PATH=P, VIRTUAL_ENV=str(HOME / "uvbare")))
    show("an environment without pip, active, with py", ("pip",), PATH=P, VIRTUAL_ENV=str(HOME / "uvbare"), short=400)
    show("the same, no py", ("pip",), PATH=first(HOME / "uvbare/Scripts", newer / "Scripts", tail), VIRTUAL_ENV=str(HOME / "uvbare"), short=400)


def starters():
    s = HOME / "starter"
    s.mkdir()
    shutil.copy(sys.executable, s / "python.exe")
    t = s / "python.exe.__target__"
    link(HOME / "linkedhome", there(HOME), "/D")
    for title, text in (("a Python that was removed", str(HOME / "gone/python.exe")), ("a relative name", r"..\older\Scripts\python.exe"), ("a share", there(older / "Scripts/python.exe")),
                        ("a link to another machine", str(HOME / "linkedhome/older/Scripts/python.exe")), ("newer", str(newer / "Scripts/python.exe"))):
        t.write_text(text, encoding="utf-8")
        show(f"a starter for {title}, newer behind it on PATH", W, PATH=first(s, newer / "Scripts", tail))
    # The folder that it is in cannot be entered.
    shut = HOME / "shut"
    venv(shut / "older", "25.0.1")
    t.write_text(str(shut / "older/Scripts/python.exe"), encoding="utf-8")
    must("icacls", str(shut / "older"), "/deny", os.environ["USERNAME"] + ":(RA,RC)")
    print("that one runs:", run(shut / "older/Scripts/python.exe", "-m", "pip", "--version").stdout[:12])
    show("a starter for a Python in a folder that does not tell its rights", W, PATH=first(s, newer / "Scripts", tail))
    show("VIRTUAL_ENV names that one, and py is there", W, PATH=first(newer / "Scripts", tail, PY), VIRTUAL_ENV=str(shut / "older"))


def pyenv():
    print(run("git", "clone", "-q", "--depth", "1", "https://github.com/pyenv-win/pyenv-win.git", str(HOME / ".pyenv")).stderr)
    root = HOME / ".pyenv/pyenv-win"
    more = dict(PYENV=str(root) + "\\", PYENV_ROOT=str(root) + "\\", PYENV_HOME=str(root) + "\\")
    P = first(root / "bin", root / "shims", tail)
    print(shell("pyenv install 3.13.5 & pyenv global 3.13.5 & pyenv version", PATH=P, **more))
    print("python -m pip there:", shell("python -m pip install -q pip==26.3.1 & python -m pip --version & pip --version", PATH=P, **more))
    print((root / "shims/python.bat").read_text() if (root / "shims/python.bat").exists() else "no python.bat")
    show("python of pyenv-win, no py", W, PATH=P, short=300, **more)
    show("python of pyenv-win and py", W, PATH=first(P, PY), short=300, **more)
    print(shell("python -m pip config get global.uploaded-prior-to & python -m pip config list", PATH=P, **more))


for f in (old_python,):
    print(f"\n======== {f.__name__}", flush=True)
    part(f)
