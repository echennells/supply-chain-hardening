from common import *
import urllib.request, zipfile
def fetch(url, to):
    for i in range(3):
        try: urllib.request.urlretrieve(url, to); return True
        except Exception as e: say("fetch", url, e); time.sleep(3)
    return False
def ex(z, to): zipfile.ZipFile(z).extractall(to)
newer = HOME / "newer"
run(sys.executable, "-m", "venv", newer); run(newer / "Scripts/python.exe", "-m", "pip", "install", "-q", "pip==26.3.1")
full = env["PATH"]
no_py = ";".join(d for d in env["PATH"].split(";") if d.rstrip("\\").lower() != r"c:\windows")
env["PATH"] = str(newer / "Scripts") + ";" + no_py
p = run(SCH, "apply", "--block-source-builds"); say("apply", p.returncode, p.stderr[-300:])
base = rows(); say("base", {n: s for n, s in status(base).items() if "pip" in n or "poetry" in n})
def both(what, only="pip", **more):
    n, o = rows(**more), rows(exe=BASE, **more)
    for k in n:
        if only in k or n[k]["status"] != o.get(k, {}).get("status"):
            say("  ", what, "|", k, "| new", n[k]["status"], n[k]["detail"][:260], "| old", o.get(k, {}).get("status"), "" if n[k]["detail"] == o.get(k, {}).get("detail") else o.get(k, {}).get("detail", "")[:260])

say("== an older Python on PATH")
for v, pip in (("3.6.8", "21.3.1"), ("3.7.9", "24.0"), ("3.8.10", "25.0.1"), ("2.7.18", "20.3.4")):
    name = "python2" if v[0] == "2" else "python"
    z = HOME / f"py{v}.zip"
    if not fetch(f"https://www.nuget.org/api/v2/package/{name}/{v}", z): continue
    d = HOME / f"py{v}"; ex(z, d); t = d / "tools"
    p = run(t / "python.exe", "-m", "ensurepip"); q = run(t / "python.exe", "-m", "pip", "install", "-q", "pip==" + pip)
    say(v, "ensurepip", p.returncode, "pip", run(t / "python.exe", "-m", "pip", "--version").stdout.strip(), q.stderr[-200:])
    say("   config:", run(t / "python.exe", "-m", "pip", "config", "list").stdout.split("\n")[:6])
    both(f"python {v}", PATH=f"{t};{t}\\Scripts;" + no_py)
    e = HOME / f"env{v}"
    if v[0] == "3":
        run(t / "python.exe", "-m", "venv", e); run(e / "Scripts/python.exe", "-m", "pip", "install", "-q", "pip==" + pip)
        both(f"environment of {v}", PATH=f"{e}\\Scripts;" + no_py)

say("== py with Python 2.7 as its default")
say(run("py", "-0p").stdout)
t27 = HOME / "py2.7.18/tools"
for k, v in (("", str(t27) + "\\"), ("ExecutablePath", str(t27 / "python.exe"))):
    a = ["reg", "add", r"HKCU\Software\Python\PythonCore\2.7\InstallPath", "/f", "/d", v] + (["/ve"] if not k else ["/v", k])
    say(run(*a).stdout.strip())
say(run("py", "-0p").stdout)
say("py -V", run("py", "-V", PY_PYTHON="2.7").stdout, run("py", "-V", PY_PYTHON="2.7").stderr)
both("PY_PYTHON=2.7", PATH=str(newer / "Scripts") + ";" + full, PY_PYTHON="2.7")
both("PY_PYTHON=2.7, no python on PATH", PATH=r"C:\Windows\System32;C:\Windows", PY_PYTHON="2.7")

say("== pyenv-win")
z = HOME / "pyenv.zip"
if fetch("https://github.com/pyenv-win/pyenv-win/archive/refs/heads/master.zip", z):
    ex(z, HOME / "pz"); shutil.copytree(next((HOME / "pz").iterdir()), HOME / ".pyenv")
    P = HOME / ".pyenv/pyenv-win"; pe = dict(PATH=f"{P}\\bin;{P}\\shims;" + no_py, PYENV=str(P) + "\\", PYENV_ROOT=str(P) + "\\", PYENV_HOME=str(P) + "\\")
    lst = [l.strip() for l in run(env["COMSPEC"], "/d", "/c", "pyenv install -l", **pe).stdout.splitlines()]
    say(len(lst), lst[-3:])
    pick = [v for v in lst if re.fullmatch(r"3\.12\.\d+", v)][-1:] + [v for v in lst if re.fullmatch(r"3\.11\.\d+", v)][-1:]
    for v in pick:
        p = run(env["COMSPEC"], "/d", "/c", "pyenv install " + v, **pe); say(v, p.returncode, p.stdout[-300:], p.stderr[-300:])
    say(run(env["COMSPEC"], "/d", "/c", "pyenv global " + pick[0], **pe).stdout)
    say("shims", sorted(x.name for x in (P / "shims").iterdir()))
    say((P / "shims/python.bat").read_text())
    ask = lambda c, **m: run(env["COMSPEC"], "/d", "/c", c, **{**pe, **m}).stdout.strip()
    say(ask("python -m pip install -q pip==26.3.1")); say("python:", ask("python -m pip --version"), "| pip:", ask("pip --version"), "| where", ask("where python pip"))
    both("pyenv", **pe)
    say(ask("pyenv rehash"))
    bare = {k: v for k, v in pe.items() if k == "PATH"}
    both("pyenv without its variables", **bare)
    both("pyenv with the other release", PYENV_VERSION=pick[-1], **pe); say("   python is", ask("python -m pip --version", PYENV_VERSION=pick[-1]))
    both("pyenv in a folder with an environment", VIRTUAL_ENV=str(newer), **pe)
    say(run(env["COMSPEC"], "/d", "/c", "pyenv global --unset", **pe).stdout, (P / "version").exists())
    both("pyenv without a global release", **pe); say("   python says", ask("python -m pip --version"))

say("== a batch starter with other contents")
s = HOME / "own"; s.mkdir()
(s / "python.bat").write_text(f'@"{newer}\\Scripts\\python.exe" %*\r\n')
both("python.bat alone", PATH=f"{s};" + no_py)
(s / "pip.bat").write_text(f'@"{HOME}\\py3.8.10\\tools\\python.exe" -m pip %*\r\n')
say("  pip is", run(env["COMSPEC"], "/d", "/c", "pip --version", PATH=f"{s};" + no_py).stdout.strip())
both("pip.bat for another Python beside python.bat", PATH=f"{s};" + no_py)
os.unlink(s / "pip.bat"); (s / "pip.cmd").write_text(f'@"{newer}\\Scripts\\python.exe" -m pip %*\r\n')
both("python.bat and pip.cmd", PATH=f"{s};" + no_py)
os.unlink(s / "python.bat"); (s / "python.bat").write_text("@echo off\r\nexit /b 3\r\n")
both("python.bat that fails", PATH=f"{s};{newer}\\Scripts;" + no_py)
