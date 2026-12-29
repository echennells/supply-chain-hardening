from common import *
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PIP = "pip native age gate"
newer, older = HOME / "newer", HOME / "older"
venv(newer, "26.3.1")
venv(older, "25.0.1")
usual = env["PATH"]
no_py = os.pathsep.join(d for d in usual.split(os.pathsep) if d.rstrip("\\").lower() != r"c:\windows")
no_python = os.pathsep.join(d for d in no_py.split(os.pathsep) if not (Path(d) / "python.exe").exists() and not (Path(d) / "pip.exe").exists())
first = lambda *d, rest=no_py: os.pathsep.join([str(x) for x in d] + [rest])
env["PATH"] = first(newer / "Scripts")
p = run(NOW, "apply")
print(p.stdout[-300:] + p.stderr[-300:], p.returncode)
base, _ = show("the usual session, no py", ("pip",), short=170)
with_py, _ = show("the usual session with py", ("pip",), short=170, PATH=first(newer / "Scripts", rest=usual))
print(shell("py -0p", PATH=usual))
clone = HOME / "clone"
clone.mkdir()
WHICH = 'python -c "import sys; print(ascii(sys.executable))"'


def letters():
    for name in ("J\u00f6rg", "\u65e5\u672c \U0001F40D (x86) & 100%", "a'b,c;d"):
        d = HOME / name
        d.mkdir()
        venv(d / "newer", "26.3.1")
        venv(d / "older", "25.0.1")
        print("\n----", ascii(name), shell("py -m pip --version", PATH=usual, VIRTUAL_ENV=str(d / "older"))[:12])
        P = first(newer / "Scripts", rest=usual)
        show(f"{name}: older active, python elsewhere; want WEAK", ("pip n",), PATH=P, VIRTUAL_ENV=str(d / "older"))
        show(f"{name}: newer active, python elsewhere; want WEAK", ("pip n",), PATH=P, VIRTUAL_ENV=str(d / "newer"))
        if ";" in name:
            continue
        show(f"{name}: newer active and on PATH; want OK", ("pip",), PATH=first(d / "newer/Scripts", rest=usual), VIRTUAL_ENV=str(d / "newer"))
        show(f"{name}: newer on PATH, no py; want OK", ("pip n",), PATH=first(d / "newer/Scripts"))
        show(f"{name}: older on PATH; want GAP", ("pip n",), PATH=first(d / "older/Scripts"))
        one = d / "one"
        one.mkdir()
        shutil.copy(d / "older/Scripts/pip.exe", one / "pip.exe")
        print("pip there:", shell("pip --version", PATH=first(one, newer / "Scripts"))[:12])
        show(f"{name}: only pip.exe is the one of older; want WEAK", ("pip n",), PATH=first(one, newer / "Scripts"))
        starter = d / "bin"
        starter.mkdir()
        shutil.copy(sys.executable, starter / "python.exe")
        (starter / "python.exe.__target__").write_text(str(d / "newer/Scripts/python.exe"), encoding="utf-8")
        show(f"{name}: a starter for newer; want OK", ("pip n",), PATH=first(starter, d / "newer/Scripts"))


def starters():
    s = HOME / "starter"
    s.mkdir()
    shutil.copy(sys.executable, s / "python.exe")
    t = s / "python.exe.__target__"
    for title, text in (("a Python that was removed", str(HOME / "gone/python.exe")), ("nothing", ""), ("a relative name", r"..\older\Scripts\python.exe"), ("a drive that is not there", r"Q:\python.exe"),
                        ("a name with quotes", f'"{older}\\Scripts\\python.exe"'), ("another one with \\\\?\\", "\\\\?\\" + str(newer / "Scripts/python.exe")),
                        ("a share", there(older / "Scripts/python.exe")), ("older", str(older / "Scripts/python.exe")), ("newer", str(newer / "Scripts/python.exe"))):
        t.write_text(text, encoding="utf-8")
        show(f"a starter for {title}, newer behind it on PATH", ("pip n",), PATH=first(s, newer / "Scripts"))
        if "removed" in title or "share" in title or title == "nothing":
            show(f"a starter for {title}, and only py besides", ("pip n",), PATH=first(s, rest=r"C:\Windows\System32;C:\Windows"))
    t.write_text(str(newer / "Scripts/python.exe"), encoding="utf-8")
    two = HOME / "pipstarter"
    two.mkdir()
    shutil.copy(older / "Scripts/pip.exe", two / "pip.exe")
    run("cmd", "/c", "mklink", "/D", str(HOME / "linkedhome"), there(HOME))
    for title, text in (("older", older), ("older through a link to another machine", HOME / "linkedhome/older"), ("older on a share", there(older)), ("a Python that was removed", HOME / "gone")):
        (two / "pip.exe.__target__").write_text(str(text) + r"\Scripts\python.exe", encoding="utf-8")
        show(f"a pip starter for {title}, python is newer; want WEAK", ("pip n",), PATH=first(two, newer / "Scripts"))


def old_python():
    msi = HOME / "p27.msi"
    urllib.request.urlretrieve("https://www.python.org/ftp/python/2.7.18/python-2.7.18.amd64.msi", msi)
    print("msiexec:", run("msiexec", "/i", str(msi), "/qn", "ALLUSERS=1").returncode, os.path.exists(r"C:\Python27\python.exe"))
    P = first(newer / "Scripts", rest=usual)
    print("py:", shell("py -m pip --version", PATH=P, PY_PYTHON="2.7"))
    show("py starts Python 2.7 by PY_PYTHON; its pip knows no wait", ("pip",), PATH=P, PY_PYTHON="2.7")


def uv():
    must(newer / "Scripts/python.exe", "-m", "pip", "install", "-q", "uv==0.13.15")
    exe = newer / "Scripts/uv.exe"
    print(must(exe, "python", "install", "3.13", "--default", UV_NO_CONFIG="1")[-300:], shell("dir /b " + str(HOME / ".local/bin")))
    bin = HOME / ".local/bin"
    P = first(bin, rest=no_python)
    print("python:", shell(WHICH, PATH=P), "| py:", shell("py -c \"import sys; print(sys.executable)\"", PATH=first(bin, rest=usual)))
    show("python of uv, no py", ("pip", "uv"), PATH=P, short=200)
    show("python of uv with py", ("pip",), PATH=first(bin, rest=no_python + r";C:\Windows"), short=200)
    run(exe, "venv", "--seed", "-p", "3.13", str(HOME / "uvenv"), UV_NO_CONFIG="1")
    print(must(HOME / "uvenv/Scripts/python.exe", "-m", "pip", "install", "-q", "pip==26.3.1"))
    show("an environment of uv, active, with py", ("pip",), PATH=first(HOME / "uvenv/Scripts", rest=usual), VIRTUAL_ENV=str(HOME / "uvenv"), VIRTUAL_ENV_PROMPT="uvenv", short=200)
    run(exe, "venv", "-p", "3.13", str(HOME / "uvbare"), UV_NO_CONFIG="1")
    show("one without pip, active, with py", ("pip",), PATH=first(HOME / "uvbare/Scripts", newer / "Scripts", rest=usual), VIRTUAL_ENV=str(HOME / "uvbare"), short=200)


def pyenv():
    print(run("git", "clone", "-q", "--depth", "1", "https://github.com/pyenv-win/pyenv-win.git", str(HOME / ".pyenv")).stderr)
    root = HOME / ".pyenv/pyenv-win"
    real = run("py", "-3.12", "-c", "import sys; print(sys.prefix)", PATH=usual).stdout.strip() or os.path.dirname(sys.executable)
    ver = run(Path(real) / "python.exe", "-c", "import platform; print(platform.python_version())").stdout.strip()
    (root / "versions").mkdir(exist_ok=True)
    run("cmd", "/c", "mklink", "/J", str(root / "versions" / ver), real)
    more = dict(PYENV=str(root) + "\\", PYENV_ROOT=str(root) + "\\", PYENV_HOME=str(root) + "\\")
    P = first(root / "bin", root / "shims", rest=no_python)
    print("rehash:", shell(f"pyenv rehash & pyenv global {ver} & pyenv version & dir /b {root}\\shims", PATH=P, **more).replace("\n", " | "))
    print("python:", shell(WHICH, PATH=P, **more), "| py:", real)
    must(Path(real) / "python.exe", "-m", "pip", "install", "-q", "pip==26.3.1")
    show("python of pyenv-win, no py", ("pip",), PATH=P, short=300, **more)
    show("python of pyenv-win with py, which starts the same", ("pip",), PATH=P + r";C:\Windows", short=300, PY_PYTHON="3.12", **more)
    show("python of pyenv-win with py, which starts another", ("pip",), PATH=P + r";C:\Windows", short=300, **more)


def conda():
    root = Path(os.environ.get("CONDA", r"C:\Miniconda"))
    print("conda", root, root.exists())
    dirs = [root, root / "Library/mingw-w64/bin", root / "Library/usr/bin", root / "Library/bin", root / "Scripts", root / "bin", root / "condabin"]
    print("pip:", shell("python -m pip --version & pip --version", PATH=first(*dirs)))
    more = dict(CONDA_PREFIX=str(root), CONDA_DEFAULT_ENV="base", CONDA_SHLVL="1", CONDA_EXE=str(root / "Scripts/conda.exe"), CONDA_PYTHON_EXE=str(root / "python.exe"), CONDA_PROMPT_MODIFIER="(base) ")
    show("conda, no py", ("pip",), PATH=first(*dirs), short=300, **more)
    show("conda with py", ("pip",), PATH=first(*dirs, rest=usual), short=300, **more)
    shutil.copytree(newer / "Lib/site-packages", HOME / "nothing", dirs_exist_ok=True)


def shells():
    bash = r"C:\Program Files\Git\bin\bash.exe"
    for title, more in (("Git Bash", {}), ("Git Bash, HOME on a share", {"HOME": "//localhost/C$" + str(HOME)[2:].replace("\\", "/")}), ("Git Bash, HOME with a letter", {"HOME": str(HOME)})):
        out = []
        for exe in (NOW, EARLIER):
            p = run(bash, "-lc", f"echo \"$HOME\" >&2; '/c{exe[2:]}' verify --json".replace("\\", "/"), **more)
            try:
                out.append({r["protection"]: r for r in json.loads(p.stdout)["rows"]})
            except ValueError:
                print("!!", (p.stdout + p.stderr)[-400:]); out.append({})
        print(f"\n## {title}", p.stderr.strip()[:200])
        for n in base:
            a, b = (o.get(n, {}) for o in out)
            if len({a.get("status"), b.get("status"), base[n]["status"]}) > 1:
                print("  ", n, "usual", base[n]["status"], "now", a.get("status"), "earlier", b.get("status"), "|", a.get("detail", "")[:200])


def values():
    """a settings file on a share, named with \\\\ and with //"""
    far = HOME / "farset"
    far.mkdir()
    (far / "pip.ini").write_text("[install]\nuploaded-prior-to = 2099-01-01\n")
    (far / "uv.toml").write_text('exclude-newer = "2099-01-01"\n')
    (far / "npmrc").write_text("ignore-scripts=false\nmin-release-age=0\n")
    (far / "config.toml").write_text("[registry]\nglobal-min-publish-age = '0 hours'\n")
    (far / "env").write_text("GOTOOLCHAIN=auto\nGOSUMDB=off\n")
    for name, file, want in (("PIP_CONFIG_FILE", "pip.ini", "pip"), ("UV_CONFIG_FILE", "uv.toml", "uv"), ("npm_config_userconfig", "npmrc", "npm "), ("npm_config_globalconfig", "npmrc", "npm "), ("CARGO_HOME", "", "cargo"),
                             ("GOENV", "env", "go "), ("APPDATA", "", "uv"), ("LOCALAPPDATA", "", "pnpm")):
        for v in (there(far / file), there(far / file).replace("\\", "/")):
            show(f"{name}={v}", (want,), short=150, **{name: v})


for f in (letters, starters, old_python, uv, pyenv, conda, shells, values):
    print(f"\n======== {f.__name__}", flush=True)
    part(f)
