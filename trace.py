"""trace.py GROUP: which files each package manager looks for on Windows.

Every command runs twice while Process Monitor records: with the runner's own
variables, and with the usual variables led to folders of their own. A path
under such a folder shows that the tool follows the variable. A path that stays
in the real profile shows that it asks Windows itself.
"""
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

WORK = Path("C:/m")
MOVED = {v: f"C:\\moved\\{v.lower()}" for v in
         ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME")}
PROJECTS = {
    "js": {"package.json": '{"name":"p","version":"1.0.0"}\n'},
    "py": {"pyproject.toml": '[project]\nname = "p"\nversion = "1.0.0"\nrequires-python = ">=3.12"\n'},
    "php": {"composer.json": "{}\n"},
    "ruby": {"Gemfile": 'source "https://rubygems.org"\n'},
    "rust": {"Cargo.toml": '[package]\nname = "p"\nversion = "1.0.0"\nedition = "2021"\n', "src/lib.rs": ""},
    "go": {"go.mod": "module example.com/p\n\ngo 1.24\n"},
    "java": {"pom.xml": '<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>p</artifactId>'
                        '<version>1</version><packaging>pom</packaging></project>\n',
             "settings.gradle": 'rootProject.name = "p"\n', "build.gradle": ""},
    "net": {"p.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0</TargetFramework>'
                        "</PropertyGroup></Project>\n"},
}
NPX = "C:/tools/js/{}/node_modules/.bin/{}.cmd"
# group: [(label, project, command)]
COMMANDS = {
    "js": [
        ("npm-image", "js", ["npm", "config", "list", "-l", "--json"]),
        ("npm-11.19.1", "js", [NPX.format("npm11", "npm"), "install", "--offline"]),
        ("npm-12.2.3", "js", [NPX.format("npm12", "npm"), "install", "--offline"]),
        ("pnpm-10.34.10", "js", [NPX.format("pnpm10", "pnpm"), "install", "--offline"]),
        ("pnpm-11.29.1", "js", [NPX.format("pnpm11", "pnpm"), "install", "--offline"]),
        ("pnpm-12.29.0", "js", [NPX.format("pnpm12", "pnpm"), "install", "--offline"]),
        ("yarn-1.22.22", "js", ["yarn", "config", "list"]),
        ("yarn-4.19.0", "js", ["node", "C:/tools/js/yarn4/node_modules/@yarnpkg/cli-dist/bin/yarn.js", "config"]),
        ("bun-1.4.5", "js", [NPX.format("bun", "bun"), "install"]),
        ("deno-2.9.9", "js", [NPX.format("deno", "deno"), "install"]),
    ],
    "py": [
        ("pip", "py", ["python", "-m", "pip", "config", "debug"]),
        ("pip-download", "py", ["python", "-m", "pip", "download", "--no-index", "nothing-here"]),
        ("uv-0.13.15", "py", ["C:/tools/uv/Scripts/uv.exe", "lock", "--offline"]),
        ("uv-pip", "py", ["C:/tools/uv/Scripts/uv.exe", "pip", "list", "--system"]),
        ("uv-tool", "py", ["C:/tools/uv/Scripts/uv.exe", "tool", "list"]),
        ("poetry-2.5.3", "py", ["C:/tools/poetry/Scripts/poetry.exe", "config", "--list"]),
    ],
    "more": [
        ("go", "go", ["go", "env"]),
        ("composer", "php", ["composer", "config", "--global", "--list"]),
        ("composer-install", "php", ["composer", "install", "--no-interaction"]),
        ("bundler", "ruby", ["bundle", "config"]),
        ("gem", "ruby", ["gem", "environment"]),
        ("cargo", "rust", ["cargo", "metadata", "--offline", "--format-version=1"]),
    ],
    "jvm": [
        ("maven", "java", ["mvn", "-B", "-o", "validate"]),
        ("gradle", "java", ["gradle", "--offline", "--no-daemon", "help"]),
        ("dotnet", "net", ["dotnet", "nuget", "list", "source"]),
        ("nuget", "net", ["nuget", "sources", "list"]),
    ],
}
NAMES = re.compile(r"""npmrc|yarnrc|\\\.yarn|bunfig|\\pnpm(\\config|\\rc|$)|config\.(ya?ml|toml|json|ini)$|auth\.(json|toml|ini)$
    |pip\.(ini|conf)$|uv\.toml$|uv-receipt|pypoetry|\\go\\env$|\\composer|gemrc|\\\.bundle|bundle\\config|settings(-security)?\.xml
    |maven\.config|jvm\.config|mavenrc|init\.gradle|\\init\.d|gradle\.properties|nuget[^\\]*\.config$|\\nuget\\config|\.cargo
    |cooldown|pyvenv\.cfg|\._pth$|(site|user)customize|php\.ini|operating_system\.rb|\\\.deno|deno\.jsonc?$""", re.I | re.X)
NOISE = re.compile(r"^C:\\(Windows|m\\|tools\\js\\[^\\]+\\node_modules\\(?!npm\\npmrc))", re.I)


def procmon(*args, wait=True):
    cmd = ["C:/tools/procmon/Procmon64.exe", "/AcceptEula", "/Quiet", "/Minimized", *args]
    return subprocess.run(cmd, check=False, timeout=400) if wait else subprocess.Popen(cmd)


def main(group):
    env = {k: v for k, v in os.environ.items() if not re.match(r"npm_|XDG_|HOME$|PIP_|UV_|GITHUB_|ACTIONS_|RUNNER_", k, re.I)}
    env.update(DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", CI="1")
    for d in MOVED.values():
        os.makedirs(d, exist_ok=True)
    pml, table = "C:\\trace.pml", "C:\\trace.csv"
    procmon("/BackingFile", pml, wait=False)
    procmon("/WaitForIdle")
    runs = []
    for label, project, cmd in COMMANDS[group]:
        exe = shutil.which(cmd[0], path=env["PATH"]) or cmd[0]
        for mode in ("own", "moved"):
            folder = WORK / f"{label}-{mode}"
            for name, text in PROJECTS[project].items():
                (folder / name).parent.mkdir(parents=True, exist_ok=True)
                (folder / name).write_text(text)
            start = time.time()
            try:
                p = subprocess.Popen([exe, *cmd[1:]], cwd=folder, env={**env, **(MOVED if mode == "moved" else {})},
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                out, _ = p.communicate(timeout=90)
                rc, pid = p.returncode, p.pid
            except (OSError, subprocess.TimeoutExpired) as e:
                out, rc, pid = repr(e).encode(), -1, 0
            runs.append(dict(label=label, mode=mode, rc=rc, pid=pid, start=start, end=time.time(),
                             out=out.decode("utf-8", "replace")[-1500:], paths={}))
            print(label, mode, "rc", rc, f"{time.time() - start:.1f}s", flush=True)
    procmon("/Terminate")
    procmon("/OpenLog", pml, "/SaveAs", table)
    read(table, runs)
    Path("C:/result.json").write_text(json.dumps(runs, indent=1))
    for r in runs:
        print(f"\n### {r['label']} ({r['mode']}) rc {r['rc']}")
        if r["rc"]:
            print("   output:", " | ".join(r["out"].splitlines()[-4:])[:500])
        for path, results in r["paths"].items():
            if NAMES.search(path) and not NOISE.match(path):
                print("  ", path, "->", ", ".join(results))


def read(table, runs):
    """Give each run the paths that its process and its children looked for."""
    owner = {str(r["pid"]): r for r in runs if r["pid"]}
    events = 0
    with open(table, encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            events += 1
            op, r = row["Operation"], owner.get(row["PID"])
            if r is None:
                continue
            if op == "Process Create":
                child = re.match(r"PID: (\d+)", row["Detail"])
                if child:
                    owner[child[1]] = r
            elif op in ("CreateFile", "QueryOpen", "QueryDirectory") or op == "RegOpenKey" and "Shell Folders" in row["Path"]:
                results = r["paths"].setdefault(row["Path"], [])
                if row["Result"] not in results:
                    results.append(row["Result"])
    print("events", events, flush=True)


main(sys.argv[1])
