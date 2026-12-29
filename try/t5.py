from lib import *
W = os.environ["SystemRoot"]
sysdirs = [W + r"\System32", W, W + r"\System32\Wbem", W + r"\System32\WindowsPowerShell\v1.0"]


def session(name, dirs, more=None, setup=(), ask=(), only=""):
    title(name)
    e = dict(env, PATH=";".join(list(map(str, dirs)) + sysdirs), **(more or {}))
    for s in setup:
        run(s, e, shell=True, n=500, timeout=600)
    for t in ("npm", "node", "python", "pip", "py", "uv", "bun"):
        w = shutil.which(t, path=e["PATH"])
        if w:
            print(f"  {t:7} {w}")
    code, out = run([SCH, "apply"], e, show=False)
    print("apply", code, "\n".join("   " + l[:260] for l in out.splitlines() if re.search(r"refused|npmrc|pip|note:|^sch:", l)))
    for a in ask:
        run(a, e, shell=True, n=400)
    show(rows(e), only=only or "npm|pip|uv|bun|env |on this shell|python", n=420)
    run([SCH, "remove"], e, n=100, show=False)
    return e


node = ["npm --version", "npm config get min-release-age", "npm config get ignore-scripts", "npm config get globalconfig"]
pip = ["python -m pip --version", "python -m pip config list", "pip --version"]
session("Scoop: uv and python", [HOME / "scoop/shims", HOME / "scoop/apps/python/current/Scripts", HOME / "scoop/apps/python/current"], ask=pip + ["uv --version"])
session("Scoop: nodejs", [HOME / "scoop/shims", HOME / "scoop/apps/nodejs-lts/current/bin", HOME / "scoop/apps/nodejs-lts/current"], ask=node)
fnm = str(HOME / "scoop/apps/fnm/current")
code, out = run([fnm + r"\fnm.exe", "install", "24"], show=False); print(out[-200:])
code, out = run([fnm + r"\fnm.exe", "env", "--shell", "cmd"], show=False); print(out[:900])
more = dict(re.findall(r"SET (\w+)=(.*)", out)); first = more.pop("PATH", "").split(";")[0]
session("fnm", [first, fnm], more, setup=["fnm use 24"], ask=node)
volta = r"C:\Program Files\Volta"
session("Volta", [volta, LOCAL / "Volta/bin"], setup=["volta install node@24 npm@11.10.0"], ask=node)
nvm = LOCAL / "nvm" if (LOCAL / "nvm").exists() else ROAMING / "nvm"
k = {n: subprocess.run(["powershell", "-NoProfile", "-Command", f"[Environment]::GetEnvironmentVariable('{n}','User') + [Environment]::GetEnvironmentVariable('{n}','Machine')"], capture_output=True, text=True).stdout.strip() for n in ("NVM_HOME", "NVM_SYMLINK")}
print(k)
session("nvm for Windows", [k["NVM_HOME"], k["NVM_SYMLINK"]], k, setup=["nvm install 24.11.0", "nvm use 24.11.0"], ask=node)
for f in (k["NVM_SYMLINK"], os.path.dirname(k["NVM_SYMLINK"] or "C:\\x")):
    if f: run(["icacls", f])
mise = str(HOME / "scoop/apps/mise/current"); mise = mise + r"\bin" if os.path.exists(mise + r"\bin\mise.exe") else mise
session("mise with shims", [LOCAL / "mise/shims", mise], setup=["mise use -g -y node@24 python@3.13 uv@0.9.17"], ask=node + pip + ["uv --version"])
p = HOME / ".pyenv/pyenv-win"
session("pyenv-win", [p / "bin", p / "shims"], {"PYENV": str(p) + "\\", "PYENV_ROOT": str(p) + "\\", "PYENV_HOME": str(p) + "\\"}, setup=["pyenv install 3.12.10", "pyenv global 3.12.10", "pyenv rehash"], ask=pip)
apps = LOCAL / "Microsoft/WindowsApps"
print(sorted(x.name for x in apps.iterdir()))
session("Python install manager", [apps, LOCAL / "Python/bin"], setup=["py install 3.14", "py list"], ask=pip + ["py -m pip --version", "python -m pip config debug | findstr /i exists"])
session("Python install manager, python only", [apps], ask=pip)
session("winget: bun and uv", [LOCAL / "Microsoft/WinGet/Links"], ask=["bun --version", "uv --version"])
