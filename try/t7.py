from lib import *
W = os.environ["SystemRoot"]
sysdirs = [W + r"\System32", W, W + r"\System32\Wbem", W + r"\System32\WindowsPowerShell\v1.0"]
nvm = str(LOCAL / "nvm") if (LOCAL / "nvm/nvm.exe").exists() else str(ROAMING / "nvm")
link = r"C:\nvm4w\nodejs"

title("nvm for Windows")
e = dict(env, PATH=";".join([nvm, link] + sysdirs), NVM_HOME=nvm, NVM_SYMLINK=link)
run("nvm install 24.11.0", e, shell=True, n=400, timeout=600); run("nvm install 22.21.1", e, shell=True, n=400, timeout=600); run("nvm use 24.11.0", e, shell=True, n=300)
for f in (r"C:\nvm4w", link, nvm): run(["icacls", f], n=700)
run("dir C:\\nvm4w", e, shell=True, n=500)
run("npm --version", e, shell=True)
code, out = run([SCH, "apply"], e, show=False); print("apply", code, "\n".join("   " + l[:400] for l in out.splitlines() if re.search(r"refused|npm|nvm|^sch:", l)))
for v in ("24.11.0", "22.21.1", "24.11.0"):
    run("nvm use " + v, e, shell=True, n=100)
    for t in ("npm --version", "npm config get min-release-age", "npm config get ignore-scripts", "npm config get globalconfig"): run(t, e, shell=True, n=200)
    show(rows(e), only="npm|env ", n=600)
run("npm install -g npm@11.10.0", e, shell=True, n=300)
show(rows(e), only="npm", n=400)
code, out = run([SCH, "remove"], e, show=False); print("remove", code)

title("Python from python.org as its setup installs it")
own = LOCAL / "Programs/Python"
print([str(p) for p in own.glob("*/*.exe")][:8])
e = dict(env, PATH=";".join([str(own / "Launcher"), r"C:\Program Files\Launcher"] + sysdirs + [str(LOCAL / "Microsoft/WindowsApps")]))
run("where python & where pip & where py", e, shell=True)
run("py -0p", e, shell=True); run("py -m pip --version", e, shell=True)
code, out = run([SCH, "apply"], e, show=False); print("apply", code, "\n".join("   " + l[:400] for l in out.splitlines() if re.search(r"refused|pip|ython|^sch:", l)))
run("py -m pip config list", e, shell=True)
show(rows(e), only="pip|ython", n=600)
for v in ("25.3", "26.0"):
    run(f"py -m pip install -q --force-reinstall --no-warn-script-location pip=={v}", e, shell=True, n=300)
    run("py -m pip --version", e, shell=True); run("py -m pip download --no-deps -d C:\\dl boto3", e, shell=True, n=500)
    show(rows(e), only="pip|ython", n=600)
run([SCH, "remove"], e, show=False)
