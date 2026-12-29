from common import *
import urllib.request, hashlib, zipfile, traceback
npm, newer, path, no_py = setup()
PIP, NPM, GRADLE = ("pip native age gate",), ("npm lifecycle scripts blocked", "npm age gate"), ("gradle HTTPS-only repos",)
print("apply", run(SCH, "apply").returncode)
base = rows()


try:
    head("in the folder of a tool of the account")
    link = HOME / "current"
    print(run(env["COMSPEC"], "/d", "/c", "mklink", "/J", str(link), str(HOME / "programs")).stdout)
    counts("a link to it on PATH", cwd=link, PATH=env["PATH"].replace(str(HOME / "programs"), str(link)))
except Exception:
    traceback.print_exc()

try:
    head("java.exe.bat in a project")
    mark = HOME / "ran.txt"
    clone = HOME / "clone"; clone.mkdir()
    (clone / "java.exe.bat").write_text(f'@echo x> "{mark}"\r\n')
    print(cmdline("gradle --version", cwd=clone)[:100], "| it ran:", mark.exists()); mark.unlink(missing_ok=True)
    both("", GRADLE, cwd=clone)
    (clone / "java.exe.bat").unlink()
except Exception:
    traceback.print_exc()

try:
    head("a real copy of VS Code")
    z = HOME / "code.zip"
    req = urllib.request.Request("https://update.code.visualstudio.com/latest/win32-x64-archive/stable", headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req) as r, open(z, "wb") as f: shutil.copyfileobj(r, f)
    to = HOME / "AppData/Local/Programs/Microsoft VS Code"
    zipfile.ZipFile(z).extractall(to)
    dist = next(to.rglob("extensions/git/dist/askpass.sh")).parent
    lower = lambda p: "c" + str(p)[1:]
    common = dict(TERM_PROGRAM="vscode", TERM_PROGRAM_VERSION="1.151.1", COLORTERM="truecolor", LANG="en_US.UTF-8", VSCODE_GIT_ASKPASS_NODE=str(to / "Code.exe"), VSCODE_GIT_ASKPASS_EXTRA_ARGS="", VSCODE_GIT_IPC_HANDLE=r"\\.\pipe\vscode-git-897e56cce5-sock", VSCODE_INJECTION="1")
    print("the archive's own"); diff(base, rows(**common, GIT_ASKPASS=lower(dist / "askpass.sh"), VSCODE_GIT_ASKPASS_MAIN=lower(dist / "askpass-main.js")), 160)
    copy = HOME / "AppData/Roaming/Code/User/globalStorage/vscode.git/askpass/70789581cae28aa7"
    copy.mkdir(parents=True)
    icacls = lambda p: run("icacls", str(p), "/inheritance:r", "/grant:r", os.environ["USERNAME"] + ":F").returncode
    print("icacls", icacls(copy))
    for n in ("askpass.sh", "askpass-main.js", "ssh-askpass.sh", "askpass-empty.sh", "ssh-askpass-empty.sh"):
        shutil.copyfile(dist / n, copy / n); icacls(copy / n)
    print("a copy with the access list that VS Code gives it"); diff(base, rows(**common, GIT_ASKPASS=lower(copy / "askpass.sh"), VSCODE_GIT_ASKPASS_MAIN=lower(copy / "askpass-main.js")), 160)
    t = (dist / "main.js").read_text(encoding="utf-8", errors="replace")
    for m in re.finditer(r"getTerminalEnv\(\)\{", t): print("...", t[m.start():m.end() + 260])
    for m in re.finditer(r"SSH_ASKPASS", t): print("...", t[max(0, m.start() - 200):m.end() + 200])
except Exception:
    traceback.print_exc()

try:
    head("an older npm first on PATH, in the folder of a newer one")
    print(must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "npm10"), "npm@10.9.2").returncode)
    must(npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(Path(npm).parent), "npm@12.2.3")
    nodejs = Path(npm).parent
    print("owner:", ps(f"(Get-Acl '{nodejs}').Owner", PSMODULEPATH=None))
    two = str(HOME / "npm10") + os.pathsep + env["PATH"]
    print("PowerShell:", ps("npm --version", cwd=nodejs, PATH=two), "| Command Prompt:", cmdline("npm --version", cwd=nodejs, PATH=two))
    print("from home"); both("", NPM, PATH=two, long=130)
    print("from there"); both("", NPM, cwd=nodejs, PATH=two, long=130)
except Exception:
    traceback.print_exc()

try:
    head("the install manager")
    msi = HOME / "manager.msi"
    urllib.request.urlretrieve("https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi", msi)
    if hashlib.sha256(msi.read_bytes()).hexdigest() != "6df62e8acfb84b6a2b5a6c4d19ff6fdafab7e63f346304e9a6caed3554b4995c": sys.exit("another file than expected")
    print("msiexec:", run("msiexec", "/i", str(msi), "/qn").returncode)
    bin_ = HOME / "AppData/Local/Python/bin"
    env["PATH"] = r"C:\Program Files\PyManager;C:\Windows\System32"
    for key in (r"HKLM\SOFTWARE\Python", r"HKCU\Software\Python", r"HKLM\SOFTWARE\WOW6432Node\Python"): run("reg", "delete", key, "/f")
    print(cmdline("py install 3.14 3.12")[-120:]); print(cmdline("py list"))
    print(cmdline("py -V:3.14 -m pip install -q -U pip==26.3.1")[-100:])
    old = HOME / "oldenv"
    print(cmdline(f"py -V:3.12 -m venv {old}"))
    (HOME / "which.py").write_text("import sys\nprint(sys.executable)\n")
    which = HOME / "which.py"
    def look(what, cwd=HOME, **more):
        print("--", what)
        print("  ", " | ".join(cmdline(c, cwd=cwd, **more)[:150] for c in ("python -m pip --version", f"py {which}")))
        both("", PIP, cwd=cwd, long=300, **more)
    look("plain")
    look("PYTHON_MANAGER_DEFAULT=3.12", PYTHON_MANAGER_DEFAULT="3.12")
    look("VIRTUAL_ENV with an old pip", VIRTUAL_ENV=str(old))
    look("its folder of programs on PATH", PATH=rf"C:\Program Files\PyManager;{bin_};C:\Windows\System32")
    print(sorted(x.name for x in bin_.iterdir()) if bin_.exists() else "no bin")
    clone = HOME / "clone2"; clone.mkdir()
    print(cmdline(f"py -V:3.12 -m venv {clone}\\.venv"))
    look("a relative VIRTUAL_ENV of a project", cwd=clone, VIRTUAL_ENV=".venv")
    look("a VIRTUAL_ENV that is gone", cwd=clone, VIRTUAL_ENV=str(clone / "gone"))
except Exception:
    traceback.print_exc()
