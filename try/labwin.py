"""Tools and one resolution with each, on Windows."""
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fake import NAMES, Registry, stamp

KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|DriverData|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|" \
       r"OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
clean = {k: v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
ROOT = Path("C:/lab")
WORK = ROOT / "work"
count = 0


def install(tool, version):
    root = ROOT / "tools" / f"{tool}-{version}"
    root.mkdir(parents=True)
    if tool in ("pip", "uv", "poetry"):
        cmds = [[sys.executable, "-m", "venv", str(root)], [str(root / "Scripts/python.exe"), "-m", "pip", "install", "-q", f"{tool}=={version}"]]
        folder = root / "program"
    elif tool == "bundler":
        cmds, folder = [[shutil.which("gem"), "install", "bundler", "-v", version, "--no-document", "--install-dir", str(root)]], root / "bin"
    else:
        name = "@yarnpkg/cli-dist" if tool == "yarn" and version > "2" else tool
        cmds, folder = [[shutil.which("npm"), "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(root), f"{name}@{version}"]], root
    for cmd in cmds:
        p = subprocess.run(cmd, cwd=root, env=clean, capture_output=True, text=True, errors="replace", timeout=400)
        if p.returncode:
            raise RuntimeError(f"cannot install {tool} {version}: " + (p.stdout + p.stderr)[-600:])
    if tool in ("uv", "poetry"):
        folder.mkdir()
        shutil.copy(root / f"Scripts/{tool}.exe", folder)
    return folder


def run(cmd, cwd, env):
    exe = shutil.which(cmd[0], path=env["PATH"])
    p = subprocess.run([exe, *cmd[1:]], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    return p.returncode, p.stdout + p.stderr


def resolve(reg, tool, folder, files=None, env=None, args=(), spec="*", name="sch-example", user=None):
    """The version that TOOL takes in a new project with FILES of its own: (version or a word, output)."""
    global count
    count += 1
    work = WORK / f"{tool}-{count}"
    (work / "p").mkdir(parents=True)
    p, home = work / "p", work / "home"
    for d in ("AppData/Roaming", "AppData/Local/Temp"):
        (home / d).mkdir(parents=True)
    e = dict(clean, USERPROFILE=str(home), APPDATA=str(home / "AppData/Roaming"), LOCALAPPDATA=str(home / "AppData/Local"), TEMP=str(home / "AppData/Local/Temp"), TMP=str(home / "AppData/Local/Temp"))
    if folder:
        e["PATH"] = str(folder) + os.pathsep + e["PATH"]
    for f, text in (user or {}).items():
        (home / f).parent.mkdir(parents=True, exist_ok=True)
        (home / f).write_text(text)
    files = dict(files or {})

    def put(f, text):
        (p / f).parent.mkdir(parents=True, exist_ok=True)
        (p / f).write_text(text)

    npm = reg.url + "/npm/"
    if tool in ("npm", "pnpm", "yarn", "bun", "deno"):
        put("package.json", json.dumps({"name": "fixture", "private": True, "version": "1.0.0", "dependencies": {name: spec}}))
    if tool == "npm":
        put(".npmrc", f"registry={npm}\n" + files.pop(".npmrc", ""))
        cmd = ["npm", "install", "--no-audit", "--no-fund", *args]
    elif tool == "pnpm":
        put(".npmrc", f"registry={npm}\n" + files.pop(".npmrc", ""))
        put("pnpm-workspace.yaml", "packages: []\n" + files.pop("pnpm-workspace.yaml", ""))
        cmd = ["pnpm", "install", "--no-frozen-lockfile", *args]
    elif tool == "yarn":
        put(".yarnrc.yml", f"npmRegistryServer: {npm[:-1]}\nunsafeHttpWhitelist: [127.0.0.1]\nenableTelemetry: false\nnodeLinker: node-modules\nenableImmutableInstalls: false\n" + files.pop(".yarnrc.yml", ""))
        put("yarn.lock", "")
        cmd = ["yarn", "install", *args]
    elif tool == "bun":
        put("bunfig.toml", "[install]\n" + f'registry = "{npm}"\n' + files.pop("bunfig.toml", ""))
        cmd = ["bun", "install", *args]
    elif tool == "deno":
        put(".npmrc", f"registry={npm}\n" + files.pop(".npmrc", ""))
        put("deno.json", files.pop("deno.json", "{}"))
        cmd = ["deno", "install", "--node-modules-dir=auto", *args]
        e["DENO_NO_UPDATE_CHECK"] = "1"
    elif tool == "poetry":
        put("pyproject.toml", '[project]\nname="lab"\nversion="1.0"\nrequires-python=">=3.10"\n' + f'dependencies=["{name}{"==" + spec if spec != "*" else ">=1.0"}"]\n[[tool.poetry.source]]\nname="fixture"\nurl="{reg.url}/pypi/simple/"\npriority="primary"\n')
        cmd = ["poetry", "--no-plugins", "--no-interaction", "--no-cache", "lock", *args]
    elif tool == "uv":
        put("pyproject.toml", '[project]\nname="lab"\nversion="1.0"\nrequires-python=">=3.10"\n' + f'dependencies=["{name}{"==" + spec if spec != "*" else ">=1.0"}"]\n' + files.pop("pyproject.toml", ""))
        cmd = ["uv", "lock", "--index-url", reg.url + "/pypi/simple/", *args]
        e["UV_PYTHON_DOWNLOADS"] = "never"
    elif tool == "cargo":
        put("lib.rs", "")
        put("Cargo.toml", '[package]\nname="sample"\nversion="1.0.0"\nedition="2021"\n[lib]\npath="lib.rs"\n[dependencies]\n' + f'{name}="{spec}"\n')
        put(".cargo/config.toml", f'[source.crates-io]\nreplace-with="lab"\n[source.lab]\nregistry="sparse+{reg.url}/crates/"\n' + files.pop(".cargo/config.toml", ""))
        e["CARGO_HOME"] = str(home / ".cargo")
        for v in ("RUSTUP_HOME",):
            e[v] = os.environ.get(v) or str(Path(os.environ["USERPROFILE"]) / ".rustup")
        cmd = ["cargo", "generate-lockfile", *args]
    elif tool == "composer":
        packages = [dict(name=n.replace("sch-", "sch/"), type="metapackage", version=v, time=stamp(h)) for n in NAMES for v, h in {"1.0.0": 2400, "2.0.0": 1}.items()]
        doc = {"require": {name.replace("sch-", "sch/"): spec}, "repositories": [{"type": "package", "package": packages}, {"packagist.org": False}]}
        doc.update(json.loads(files.pop("composer.json", "{}")))
        put("composer.json", json.dumps(doc))
        e["COMPOSER_DISABLE_NETWORK"] = "1"
        cmd = ["composer", "--no-plugins", "--no-interaction", "--no-ansi", "update", *args]
    elif tool == "bundler":
        cmd = ["bundle", "lock", *args]
    for f, text in files.items():
        put(f, text)
    e.update(env or {})
    code, out = run(cmd, p, e)
    if tool in ("npm", "pnpm", "yarn", "bun", "deno"):
        got = p / "node_modules" / name / "package.json"
        chosen = json.loads(got.read_text())["version"] if got.exists() else None
    else:
        lock = p / {"poetry": "poetry.lock", "uv": "uv.lock", "cargo": "Cargo.lock", "composer": "composer.lock"}[tool]
        chosen = None
        if lock.exists():
            text = lock.read_text()
            if tool == "composer":
                chosen = next((x["version"] for x in json.loads(text)["packages"]), None)
            else:
                chosen = next((x["version"] for x in tomllib.loads(text).get("package", []) if x["name"] == name), None)
    if code:
        chosen = f"{chosen or 'nothing'} (exit {code})"
    return chosen, out


def side_by_side(jobs, n=4):
    with ThreadPoolExecutor(n) as pool:
        futures = [(label, pool.submit(f)) for label, f in jobs]
        for label, f in futures:
            try:
                chosen, out = f.result()
            except Exception as ex:
                chosen, out = "ERROR " + repr(ex)[:300], ""
            yield label, chosen, out


def warnings(out):
    return [l.strip()[:260] for l in out.splitlines() if re.search(r"(?i)warn|unknown|unrecogn|deprec|error|invalid|not allowed|fail", l)]


def table(title, jobs, show=False):
    print(f"== {title}", flush=True)
    for label, chosen, out in side_by_side(jobs):
        w = warnings(out)
        print(f"  {str(chosen):22} {label}" + "".join("\n" + " " * 26 + x for x in w[: 6 if show or "exit" in str(chosen) or "ERROR" in str(chosen) else 2]), flush=True)
