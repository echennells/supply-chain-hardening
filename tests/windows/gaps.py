"""gaps.py SCH FOLDER NAME=VERSION...: does sch verify see each setting that is gone or weaker?

It installs the tools in FOLDER, runs sch apply for the account that runs it, and asks
sch verify with the real tools. After apply no row of a tool may be a gap that
is not in EXPECTED. Then the settings change in all files at once, in three
ways, and every row must say so. All that is in a session from before the
apply, without the variables of sch; one with them is looked at after that. For
a machine that is thrown away.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import account

SCH = str(Path(sys.argv[1]).resolve())
HOME = Path(os.environ["USERPROFILE"])
ROAMING, LOCAL = HOME / "AppData/Roaming", HOME / "AppData/Local"
TOOLS = Path(sys.argv[2])
want = dict(a.split("=") for a in sys.argv[3:])
versions = {k.removeprefix("corepack-"): v for k, v in want.items()}
# A window that a person opens has none of the names of this machine's image.
env = account.clean(os.environ)
failures = []


def check(ok, what):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        failures.append(what)


def install(tool, version):
    root = TOOLS / f"{tool}-{version}"
    root.mkdir(parents=True)
    if tool in ("pip", "uv", "poetry"):
        # pip runs in an environment, uv and Poetry from one of their own.
        cmds = [[sys.executable, "-m", "venv", str(root)], [str(root / "Scripts/python.exe"), "-m", "pip", "install", "-q", f"{tool}=={version}"]]
        folder = root / "Scripts"
        if tool != "pip":
            folder = root / "program"
    elif tool.startswith("corepack-"):
        tool = tool.removeprefix("corepack-")
        corepack = shutil.which("corepack")
        cmds, folder = [[corepack, "enable", "--install-directory", str(root), tool], [corepack, "install", "-g", f"{tool}@{version}"]], root
    elif tool == "bundler":
        cmds, folder = [[shutil.which("gem"), "install", "bundler", "-v", version, "--no-document"]], None
    else:
        name = "@yarnpkg/cli-dist" if tool == "yarn" and version > "2" else tool
        cmds, folder = [[shutil.which("npm"), "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(root), f"{name}@{version}"]], root
    for cmd in cmds:
        p = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, errors="replace", timeout=400)
        if p.returncode:
            sys.exit(f"cannot install {tool} {version}: " + (p.stdout + p.stderr)[-600:])
    if tool in ("uv", "poetry"):  # only the tool itself goes on PATH, not its Python
        folder.mkdir()
        shutil.copy(root / f"Scripts/{tool}.exe", folder)
    return folder


def sch(*args):
    start = time.time()
    p = subprocess.run([SCH, *args], cwd=HOME, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    print(f"--- sch {' '.join(args)}: exit {p.returncode}, {time.time() - start:.1f} s", flush=True)
    return p


def rows():
    p = sch("verify", "--json")
    if not p.stdout.startswith("{"):
        sys.exit(p.stdout + p.stderr)
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}


def show(found):
    for name, r in found.items():
        if r["status"] != "N/A":
            print(f"  {r['status']:5} {name}: {r['detail'][:600]}", flush=True)


# file, what stands there, and the row that must no longer be as good. In turn:
# the file is gone, the wait is shorter, a switch is the other way round.
P = {"npm": HOME / ".npmrc", "npm global": ROAMING / "npm/etc/npmrc", "pnpm": LOCAL / "pnpm/config/config.yaml", "pnpm rc": LOCAL / "pnpm/config/rc",
     "yarn": HOME / ".yarnrc.yml", "bun": HOME / ".bunfig.toml", "pip": ROAMING / "pip/pip.ini", "uv": ROAMING / "uv/uv.toml",
     "poetry": ROAMING / "pypoetry/config.toml", "bundler": HOME / ".bundle/config", "gem": HOME / ".gemrc", "cargo": HOME / ".cargo/config.toml",
     "composer": ROAMING / "Composer/config.json", "go": ROAMING / "go/env", "maven": HOME / ".m2/settings.xml",
     "gradle": HOME / ".gradle/init.d/supply-chain-security.gradle", "nuget": ROAMING / "NuGet/NuGet.Config"}
SHORT = {"npm": (r"min-release-age=\d+", "min-release-age=0"), "npm global": (r"min-release-age=\d+", "min-release-age=0"),
         "pnpm": (r"minimumReleaseAge: \d+", "minimumReleaseAge: 5"), "pnpm rc": (r"minimum-release-age=\d+", "minimum-release-age=5"),
         "yarn": (r"npmMinimalAgeGate: .*", "npmMinimalAgeGate: 5m"), "bun": (r"minimumReleaseAge = \d+", "minimumReleaseAge = 5"),
         "pip": (r"uploaded-prior-to = .*", "uploaded-prior-to = 2099-01-01"), "uv": (r"exclude-newer = .*", 'exclude-newer = "1 hour"'),
         "poetry": (r"min-release-age = \d+", "min-release-age = 0"), "bundler": (r'BUNDLE_COOLDOWN: "\d+"', 'BUNDLE_COOLDOWN: "0"'),
         "gem": (r"(?m)^(:?cooldown): .*", r"\1: 0"), "cargo": (r'global-min-publish-age = ".*"', 'global-min-publish-age = "1 hour"'),
         "composer": (r'"period": \d+', '"period": 60')}
SWITCH = {"npm": (r"min-release-age=", "min-release-age-exclude=*\nmin-release-age="),
          "pnpm": (r"blockExoticSubdeps: true", "blockExoticSubdeps: false"), "pnpm rc": (r"minimum-release-age=", "minimum-release-age-exclude[]=*\nminimum-release-age="),
          "yarn": (r"enableScripts: false", "enableScripts: true"),
          "composer": (r'"allow-plugins": \{\}', '"allow-plugins": true'), "go": (r"GOSUMDB=.*", "GOSUMDB=off"),
          "nuget": (r"signatureValidationMode\" value=\"require", 'signatureValidationMode" value="accept')}
# Older versions of npm run the scripts unless this is set.
SCRIPTS = {k: (r"(?m)^ignore-scripts=true", "ignore-scripts=false") for k in ("npm", "npm global")}
ROWS = {"npm": r"npm age", "pnpm": r"pnpm (age|exotic)", "yarn": r"yarn", "bun": r"bun install age", "pip": r"pip native",
        "uv": r"uv (?!source)", "poetry": r"poetry", "bundler": r"bundler", "cargo": r"cargo publish", "composer": r"composer (config|plugin|publish)", "go": r"go (checksum|toolchain)",
        "deno": r"deno", "maven": r"maven", "gradle": r"gradle", "nuget": r"nuget"}
ORDER = {"OK": 0, "WEAK": 1, "GAP": 2, "N/A": 0}


def weaken(what, change, tools):
    old = {k: p.read_bytes() for k, p in P.items() if p.exists()}
    changed = set()
    for k, data in old.items():
        if change is None:
            P[k].unlink()
            changed.add(k)
        elif k in change:
            new = re.sub(change[k][0], change[k][1], data.decode())
            if new.encode() != data:
                P[k].write_bytes(new.encode())
                changed.add(k)
    print(f"=== {what}: {', '.join(sorted(changed))}")
    found = rows()
    if "npm" in changed and what in ("no file", "a shorter wait"):
        changed.add("deno")  # it reads npm's file
    if "pnpm rc" in changed and versions.get("pnpm", "").startswith("10"):
        changed.add("pnpm")
    for k in sorted(changed & tools & ROWS.keys()):
        mine = {n: r for n, r in found.items() if re.match("npm lifecycle" if what == "scripts on" else ROWS[k], n) and n not in expected}
        if not mine:
            print(f"skipped {k}: this version has no such setting")
            continue
        worse = [n for n, r in mine.items() if ORDER[r["status"]] > ORDER[base[n]["status"]]]
        gap = [n for n, r in mine.items() if r["status"] == "GAP"]
        check(gap or worse, f"{what}: verify says it for {k} ({', '.join(gap or worse)})")
    show(found)
    for k, data in old.items():
        P[k].write_bytes(data)


TOOLS.mkdir(parents=True, exist_ok=True)
with ThreadPoolExecutor(4) as pool:
    folders = list(pool.map(lambda kv: install(*kv), [kv for kv in want.items() if kv[0] != "composer"]))
env["PATH"] = os.pathsep.join([str(f) for f in folders if f] + [env["PATH"]])
if "composer" in want:  # the one of the image, in a folder of the account
    php = Path(shutil.which("composer", path=env["PATH"])).parent
    print((php / "composer.bat").read_text())
    (TOOLS / "composer").mkdir()
    for name in ("composer.bat", "composer.phar"):
        shutil.copy(php / name, TOOLS / "composer")
    env["PATH"] = str(TOOLS / "composer") + os.pathsep + env["PATH"]
for tool in ("npm", "pnpm", "yarn", "bun", "deno", "python", "pip", "uv", "poetry", "go", "composer", "bundle", "cargo", "mvn", "gradle", "dotnet"):
    print(f"{tool:9} {shutil.which(tool, path=env['PATH'])}")
p = sch("apply")
print(p.stdout + p.stderr)
check(p.returncode == 0, "apply ends well")
base = rows()
show(base)
# What sch cannot give on Windows, or not to these versions.
expected = {n for n, r in base.items() if r["status"] == "GAP" and re.search(r"not active in this shell|does NOT implement|lacks|needs|ignores|has no waiting period|sch has no wrappers|none of the [0-9]+ variables", r["detail"])}
gaps = [n for n, r in base.items() if r["status"] == "GAP" and n not in expected]
print("gaps that this version or Windows explains:", "; ".join(sorted(expected)))
check(not gaps, "no gap after apply " + ", ".join(gaps))
have = {t for t in versions if t != "yarn" or versions[t] > "2"} | {"go", "composer", "cargo", "maven", "gradle", "nuget", "npm", "pip"}
weaken("no file", None, have)
weaken("a shorter wait", SHORT, have)
weaken("a switch the other way", SWITCH, have)
weaken("scripts on", SCRIPTS, have)
again = rows()
check({n: r["status"] for n, r in again.items()} == {n: r["status"] for n, r in base.items()}, "with the settings back, verify says what it said at first")
# A new session has the variables too. They may make no row worse.
env |= account.of_sch(account.new_session())
new = rows()
show({n: r for n, r in new.items() if r != base[n]})
check(new["env layer propagation"]["status"] == "OK", "a new session has the variables")
worse = [n for n, r in new.items() if ORDER[r["status"]] > ORDER[base[n]["status"]]]
check(not worse, "and no row is worse with them " + ", ".join(worse))
env = {k: v for k, v in env.items() if k not in account.OF_SCH}
# Git Bash can have another home than Windows, and some tools follow it.
env["HOME"] = str(HOME / "git-bash")
os.mkdir(env["HOME"])
found = rows()
show(found)
if "bundler publish-age gate" not in expected:  # npm also has the settings in its global file
    check(found["bundler publish-age gate"]["status"] == "GAP", "a HOME without settings is a gap")
p = sch("apply")
print("\n".join(l for l in (p.stdout + p.stderr).splitlines() if "git-bash" in l))
moved = rows()
show(moved)
check({n: r["status"] for n, r in moved.items()} == {n: r["status"] for n, r in base.items()}, "after apply with that HOME, verify says what it said at first")
p = sch("remove")
check(p.returncode == 0 and not list(Path(env["HOME"]).rglob("*.*")), "remove leaves nothing there")
print(f"{len(failures)} failed")
sys.exit(1 if failures else 0)
