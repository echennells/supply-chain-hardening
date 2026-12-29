"""project.py SCH FOLDER NAME=VERSION...: can a project's own settings let a young release in?

It installs the tools in FOLDER and runs sch apply for the account that runs
it. Then each tool resolves one package from a registry on this machine, in a
project that switches the wait off: in a session from before the apply, where
that must work (or the test shows nothing), and in a new one, where it must
not. For a machine that is thrown away.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import account
from registry import AGES, NAMES, Registry, stamp

SCH = str(Path(sys.argv[1]).resolve())
TOOLS = Path(sys.argv[2])
WORK = TOOLS / "projects"
YOUNG, OLD = "2.0.0", "1.0.0"
failures, count = [], 0
rustup = os.environ.get("RUSTUP_HOME") or str(Path.home() / ".rustup")


def check(ok, what):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        failures.append(what)


def run(cmd, cwd, env):
    exe = shutil.which(cmd[0], path=env["PATH"])
    p = subprocess.run([exe, *cmd[1:]], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    return p.returncode, p.stdout + p.stderr


def install(tool, version):
    if version == "here":  # the one of the machine
        return None
    root = TOOLS / f"{tool}-{version}"
    root.mkdir(parents=True)
    env, folder = account.clean(os.environ), root
    if tool == "poetry":
        cmds = [[sys.executable, "-m", "venv", str(root)], [str(root / "Scripts/python.exe"), "-m", "pip", "install", "-q", f"poetry=={version}"]]
        folder = root / "program"
    else:
        cmds = [["npm", "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(root), f"{tool}@{version}"]]
    for cmd in cmds:
        code, out = run(cmd, root, env)
        if code:
            sys.exit(f"cannot install {tool} {version}: {out[-600:]}")
    if tool == "poetry":
        folder.mkdir()
        shutil.copy(root / "Scripts/poetry.exe", folder)
    return folder


def sch(env, *args, cwd=TOOLS):
    p = subprocess.run([SCH, *args], cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if p.returncode and args[0] != "verify":
        sys.exit(f"sch {args}: exit {p.returncode}\n{p.stdout}{p.stderr}")
    return p.stdout


def project(tool, files, spec="*"):
    """A new project with one dependency, and FILES of its own: its folder and the command that resolves it."""
    global count
    count += 1
    p, files = WORK / f"{tool}-{count}", dict(files)

    def put(name, text):
        (p / name).parent.mkdir(parents=True, exist_ok=True)
        (p / name).write_text(text)

    if tool in ("npm", "pnpm"):
        put("package.json", json.dumps({"name": "sample", "private": True, "version": "1.0.0", "dependencies": {"sch-example": spec}}))
        put(".npmrc", f"registry={registry.url}/npm/\n" + files.pop(".npmrc", ""))
    if tool == "npm":
        cmd = ["npm", "install", "--no-audit", "--no-fund"]
    elif tool == "pnpm":
        put("pnpm-workspace.yaml", "packages: []\n" + files.pop("pnpm-workspace.yaml", ""))
        cmd = ["pnpm", "install", "--no-frozen-lockfile"]
    elif tool == "poetry":
        want = "sch-example" + (">=1.0" if spec == "*" else "==" + spec)
        put("pyproject.toml", f'[project]\nname="sample"\nversion="1.0"\nrequires-python=">=3.10"\ndependencies=["{want}"]\n'
            f'[[tool.poetry.source]]\nname="here"\nurl="{registry.url}/pypi/simple/"\npriority="primary"\n')
        cmd = ["poetry", "--no-interaction", "--no-cache", "lock"]
    elif tool == "cargo":
        put("lib.rs", "")
        put("Cargo.toml", '[package]\nname="sample"\nversion="1.0.0"\nedition="2021"\n[lib]\npath="lib.rs"\n[dependencies]\n'
            f'sch-example="{spec if spec == "*" else "=" + spec}"\n')
        put(".cargo/config.toml", f'[source.crates-io]\nreplace-with="here"\n[source.here]\nregistry="sparse+{registry.url}/crates/"\n' + files.pop(".cargo/config.toml", ""))
        cmd = ["cargo", "generate-lockfile"]
    elif tool == "composer":
        packages = [dict(name=n.replace("sch-", "sch/"), type="metapackage", version=v, time=stamp(h)) for n in NAMES for v, h in AGES.items()]
        put("composer.json", json.dumps({"require": {"sch/example": spec}, "repositories": [{"type": "package", "package": packages}, {"packagist.org": False}],
                                         **json.loads(files.pop("composer.json", "{}"))}))
        cmd = ["composer", "--no-interaction", "--no-ansi", "update"]
    for name, text in files.items():
        put(name, text)
    return p, cmd


def chosen(tool, p):
    """The version in the lock file."""
    lock = p / {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "poetry": "poetry.lock", "cargo": "Cargo.lock", "composer": "composer.lock"}[tool]
    if not lock.exists():
        return None
    text = lock.read_text(encoding="utf-8")
    if tool == "npm":
        return json.loads(text)["packages"]["node_modules/sch-example"]["version"]
    if tool == "pnpm":
        return re.search(r"sch-example@([\d.]+)", text)[1]
    packages = json.loads(text)["packages"] if tool == "composer" else tomllib.loads(text)["package"]
    return next(x["version"] for x in packages if x["name"] in ("sch-example", "sch/example"))


# What a project can write, and what the tool then takes in a new session.
OFF = {
    "npm": [("min-release-age=0", {".npmrc": "min-release-age=0\n"}), ("before=2100-01-01", {".npmrc": "before=2100-01-01\n"})],
    "pnpm": [("minimumReleaseAge: 0", {"pnpm-workspace.yaml": "minimumReleaseAge: 0\n"}),
             ("minimumReleaseAgeExclude: ['*']", {"pnpm-workspace.yaml": "minimumReleaseAgeExclude: ['*']\n"})],
    "poetry": [("min-release-age = 0", {"poetry.toml": "[solver]\nmin-release-age = 0\n"})],
    "cargo": [('global-min-publish-age = "0"', {".cargo/config.toml": '[registry]\nglobal-min-publish-age = "0"\n'}),
              ('incompatible-publish-age = "allow"', {".cargo/config.toml": '[resolver]\nincompatible-publish-age = "allow"\n'})],
    "composer": [(json.dumps(c), {"composer.json": json.dumps({"config": {"policy": {"cooldown": c}}})}) for c in ({"period": 0}, {"block": False}, False)],
}
# These go around the variables too. docs/v3/windows.md says so.
STILL = {
    "npm": [("min-release-age-exclude", {".npmrc": "min-release-age-exclude[]=sch-example\n"})],
    "poetry": [("min-release-age-exclude", {"poetry.toml": '[solver]\nmin-release-age-exclude = ["sch-example"]\n'})],
    "cargo": [("min-publish-age of the registry", {".cargo/config.toml": '[registries.crates-io]\nmin-publish-age = "0"\n'})],
    "composer": [("policy: false", {"composer.json": json.dumps({"config": {"policy": False}})}),
                 ("ignore", {"composer.json": json.dumps({"config": {"policy": {"cooldown": {"ignore": ["sch/example"]}}}})})],
}
# The commands of docs/v3/README.md with which one release is let in.
WAY_OUT = {"npm": (["--min-release-age=0"], {}), "pnpm": (["--config.minimumReleaseAge=0"], {}), "poetry": ([], {"POETRY_SOLVER_MIN_RELEASE_AGE": "0"}),
           "cargo": ([], {"CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE": "allow"}), "composer": (["--no-cooldown"], {})}
ROW = {"npm": "npm age gate", "pnpm": "pnpm age gate", "poetry": "poetry age gate", "cargo": "cargo publish-age gate", "composer": "composer publish-age gate"}

TOOLS.mkdir(parents=True, exist_ok=True)
registry = Registry()
want = [a.split("=") for a in sys.argv[3:]]
with ThreadPoolExecutor(4) as pool:
    folders = list(pool.map(lambda kv: install(*kv), want))


def session(of, folder):
    env = account.clean(of) | account.of_sch(of) | {"PATH": os.environ["PATH"], "RUSTUP_HOME": rustup}
    if folder:
        env["PATH"] = str(folder) + os.pathsep + env["PATH"]
    return env


def take(tool, folder, of, files=None, spec="*", more=((), {}), verify=False):
    """What the tool takes: (version or None, its output, the row of sch verify)."""
    p, cmd = project(tool, files or {}, spec)
    env = session(of, folder) | more[1]
    row = None
    if verify:
        row, = [r for r in json.loads(sch(env, "verify", "--json", cwd=p))["rows"] if r["protection"] == ROW[tool]]
    code, out = run([*cmd, *more[0]], p, env)
    return chosen(tool, p) if code == 0 else f"nothing (exit {code})", out, row


variables = account.stored()
before = account.new_session()
check(not account.of_sch(before), "the account has none of the variables")
print(sch(session(before, None), "apply"))
after = account.new_session()
check(account.of_sch(after).keys() == account.OF_SCH, "a new session has all of them")
for (tool, version), folder in zip(want, folders):
    print(f"=== {tool}", run([tool, "--version"], TOOLS, session(before, folder))[1].splitlines()[0])
    old = tool == "pnpm" and version.startswith("10")  # reads no such variable
    for name, of in ("before", before), ("new", after):
        got, out, _ = take(tool, folder, of)
        check(got == OLD, f"{name} session, a project without settings: {got}")
        got, out, _ = take(tool, folder, of, spec=OLD)
        check(got == OLD, f"{name} session, a project that names the old release: {got}" + ("" if got == OLD else out[-600:]))
    for what, files in OFF[tool]:
        got, out, row = take(tool, folder, before, files, verify=True)
        if got != YOUNG:
            check(False, f"the test shows something: without the variables {what} lets the young release in: {got} {out[-300:]}")
        check(row["status"] != "OK", f"and verify says so: {row['status']} {row['detail'][:300]}")
        got, out, row = take(tool, folder, after, files, verify=True)
        if old:
            check(got == YOUNG and row["status"] != "OK", f"no variable helps {version}, and verify says so: {row['status']} {row['detail'][:300]}")
            continue
        check(got != YOUNG, f"new session, {what}: {got}")
        print(f"        verify: {row['status']} {row['detail'][:300]}")
        check(row["status"] != "GAP", "and verify shows no gap for it")
    for what, files in STILL.get(tool, ()):
        got, out, row = take(tool, folder, after, files, verify=True)
        print(f"        new session, {what}: {got}; verify: {row['status']} {row['detail'][:300]}")
        check(got != YOUNG or row["status"] != "OK", "verify does not say OK where the young release came in")
    got, out, _ = take(tool, folder, after, more=WAY_OUT[tool])
    check(got == YOUNG, f"the way to let one release in works: {got}" + ("" if got == YOUNG else out[-600:]))
sch(session(after, None), "remove")
check(account.stored() == variables and account.of_sch(account.new_session()) == {}, "after remove a new session has none of them")
print(f"{len(failures)} failed")
sys.exit(1 if failures else 0)
