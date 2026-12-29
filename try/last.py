import sys
PART = sys.argv[2]
if PART == "2":
    import os
    _makedirs = os.makedirs
    os.makedirs = lambda p, *a, **k: _makedirs(p, exist_ok=True)
from base import *

BUILDS = (("as it is", SCH), ("without the question", r"C:\without\sch.exe"), ("stricter", r"C:\stricter\sch.exe"))
NPMISH = (r"npm install scripts", r"npm publish-age", r"npmrc", r"global config", r"refused", r"npm\b.*not start")


def normal_npm():
    "each build with the npm of the installer"
    for name, exe in BUILDS:
        home, e = fresh("normal " + name)
        code, out = run(exe, "preflight", **e)
        print(f"  {name}: exit {code}")
        show("preflight", out, r"note: npm")


def kinds():
    "each build with links as version managers make them"
    keep = r"C:\elsewhere\node"
    shutil.copytree(NODE, keep)
    for kind in ("junction per shell", "link in Program Files"):
        home, e = fresh("kinds " + kind)
        real = home + r"\AppData\Roaming\versions\v22"
        shutil.copytree(keep, real)
        link = home + r"\AppData\Local\shell_1" if kind.startswith("junction") else r"C:\Program Files\node-link"
        must("cmd", "/c", "mklink", "/J" if kind.startswith("junction") else "/D", link, real)
        e["PATH"] = link + r";C:\Windows\System32;C:\Windows"
        os.rename(NODE, NODE + "-away")
        try:
            for name, exe in BUILDS:
                code, out = run(exe, "preflight", **e)
                print(f"  {kind}, {name}: exit {code}")
                show("preflight", out, r"note: npm")
        finally:
            os.rename(NODE + "-away", NODE)
            os.rmdir(link)


def scripts_off():
    "npm 12, and ignore-scripts=true in the global file of the person's prefix"
    must("cmd", "/c", "npm", "pack", "npm@12", "--loglevel=error", cwd=r"C:\elsewhere", NPM_CONFIG_CACHE=r"C:\elsewhere\cache")
    must("tar", "-xf", str(next(Path(r"C:\elsewhere").glob("npm-12*.tgz"))), cwd=r"C:\elsewhere")
    shutil.copytree(NODE + r"\node_modules\npm", r"C:\elsewhere\npm-old")
    shutil.rmtree(NODE + r"\node_modules\npm")
    shutil.copytree(r"C:\elsewhere\package", NODE + r"\node_modules\npm")
    write(NODE + r"\node_modules\npm\npmrc", "prefix=${APPDATA}\\npm\n")
    print("  npm", run("cmd", "/c", "npm", "--version")[1].strip())
    n = 0
    for where in (r"C:\npm-global", r"C:\ProgramData\npm"):
        os.makedirs(where)
        write(where + r"\etc\npmrc", "ignore-scripts=true\n")
        print("  " + must("icacls", where).replace("\n", "\n  "))
        for name, exe in BUILDS[:2]:
            n += 1
            home, e = fresh(f"scripts{n}")
            write(home + r"\.npmrc", f"prefix={where}\n")
            e["PATH"] = where + ";" + env["PATH"]
            ask = lambda: run("cmd", "/c", "npm", "config", "get", "ignore-scripts", **e)[1].strip()
            print(f"  prefix {where}, {name}: before apply: {ask()}")
            code, out = run(exe, "apply", **e)
            print(f"    apply {code}; after it: {ask()}; ~/.npmrc:", [l for l in Path(home, ".npmrc").read_text().splitlines() if l and l[0] not in ";#"])
            show("apply", out, *NPMISH)
            print("    remove", run(exe, "remove", **e)[0], ask())
    shutil.rmtree(NODE + r"\node_modules\npm")
    shutil.copytree(r"C:\elsewhere\npm-old", NODE + r"\node_modules\npm")


def two_waits():
    "HOME with 14 days in its .npmrc: what verify and npm say in a new session"
    tools = r"C:\homes\tools"
    os.makedirs(tools)
    own(tools)
    must("cmd", "/c", "npm", "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", tools, "npm@11.21.3", NPM_CONFIG_CACHE=r"C:\elsewhere\cache")
    home, e = fresh("waits")
    other = r"C:\homes\h"
    os.makedirs(other)
    own(other)
    write(other + r"\.npmrc", "min-release-age=14\n")
    e["HOME"] = other
    print("  apply", run(SCH, "apply", **e)[0])
    e["PATH"] = tools + ";" + env["PATH"]
    for what, more in (("without the variables", {}), ("with them", stored())):
        p = subprocess.run([tools + r"\npm.cmd", "config", "list", "--json"], cwd=r"C:\elsewhere", env={k: v for k, v in {**env, **e, **more}.items() if v is not None}, capture_output=True, text=True)
        d = json.loads(p.stdout)
        print(f"  {what}: npm config list: min-release-age={d.get('min-release-age')} before={d.get('before')}")
        _, out = run(SCH, "verify", "--verbose", **{**e, **more})
        show("verify", out, r"npm age gate", r"env layer")
    print("  remove", run(SCH, "remove", **e)[0], stored())


def changed_npm():
    "apply after another account changed npm-cli.js in an open node_modules"
    for name, exe in BUILDS:
        Path(r"C:\t\mark.txt").unlink(missing_ok=True)
        home, e = fresh("changed " + name)
        code, out = run(exe, "apply", **e)
        mark = Path(r"C:\t\mark.txt")
        print(f"  {name}: apply {code};", mark.read_text().splitlines() if mark.exists() else "not started")
        show("apply", out, r"note: npm")
        run(exe, "remove", **e)


for f in ((normal_npm, kinds, scripts_off, two_waits) if PART == "1" else (changed_npm,)):
    part(f)
