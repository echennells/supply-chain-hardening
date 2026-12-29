"""same.py TOOL[:VERSION,VERSION]...: sch's offline tests on Windows, against the results on Linux.

Each version runs in a profile folder of its own, four at a time.
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
SUITE = Path(os.environ["SCH_SUITE"])
TOOLS = Path("C:/tools/same")
CLEAN = {k: v for k, v in os.environ.items()
         if not re.match(r"npm_|pnpm_|YARN_|BUN_|DENO_|PIP_|UV_|POETRY_|BUNDLE_|GEM_|RUBYOPT|XDG_|HOME$|GITHUB_|ACTIONS_|RUNNER_|CI$", k, re.I)}
expected = {tuple(f[:2]): f for f in (line.split() for line in (SUITE / "outcomes.txt").read_text().splitlines()) if f and f[0] != "#"}
# The newest Python of the image that is at least 3.13, which the projects of the test need.
found = sorted((tuple(map(int, Path(p).parts[-3].split("."))), p)
               for p in glob.glob("C:/hostedtoolcache/windows/Python/3.1[3-9].*/*/python.exe") if "t" not in Path(p).parts[-2])
PYTHON = next((p for v, p in found if v >= (3, 13)), sys.executable)


def prepare(tool, version):
    root = TOOLS / f"{tool}-{version}"
    root.mkdir(parents=True, exist_ok=True)
    if tool in ("pip", "uv", "poetry"):
        exe = root / "Scripts/python.exe"
        cmds = [[PYTHON, "-m", "venv", str(root)], [str(exe), "-m", "pip", "install", "-q", f"{tool}=={version}"]]
        extra, path = {"SCH_PYTHON": str(exe)}, root / "Scripts"
        if tool == "poetry":
            extra = {"SCH_PYTHON": PYTHON}
    elif tool == "bundler":
        cmds = [[shutil.which("gem"), "install", "bundler", "-v", version, "--no-document", "--install-dir", str(root)]]
        extra, path = {"GEM_HOME": str(root)}, root / "bin"
    else:
        name = "@yarnpkg/cli-dist" if tool == "yarn" and version > "2" else tool
        (root / "package.json").write_text("{}")
        cmds = [[shutil.which("npm"), "install", "--no-audit", "--no-fund", "--loglevel=error", f"{name}@{version}"]]
        extra, path = {}, root / "node_modules/.bin"
    for cmd in cmds:
        p = subprocess.run(cmd, cwd=root, env=CLEAN, capture_output=True, text=True, errors="replace", timeout=400)
        if p.returncode:
            raise RuntimeError("cannot prepare: " + (p.stdout + p.stderr)[-400:])
    return extra, path


def case(tool, version):
    start = time.time()
    extra, path = prepare(tool, version)
    home = Path("C:/p") / f"{tool}-{version}"
    (home / "AppData/Roaming").mkdir(parents=True)
    (home / "AppData/Local/Temp").mkdir(parents=True)
    env = dict(CLEAN, **extra, USERPROFILE=str(home), APPDATA=str(home / "AppData/Roaming"), LOCALAPPDATA=str(home / "AppData/Local"),
               TEMP=str(home / "AppData/Local/Temp"), TMP=str(home / "AppData/Local/Temp"),
               PATH=str(path) + os.pathsep + CLEAN["PATH"], PYTHONUTF8="1", SCH_TOOL=tool, SCH_VERSION=version,
               SCH_STATUS=expected[tool, version][6])
    if tool == "bundler":
        text = (SUITE / "bundle.rb").read_text(encoding="utf-8")
        for old, new in (('raise unless Process.euid == 1001 && Dir.children("/sys/class/net") == ["lo"]\n', ""),
                         ('raise unless Dir.home == Dir.pwd && Dir.home == "/home/lab"\n', ""),
                         ('"/opt/sch"', "ENV.fetch('SCH_HELPER')"),
                         # Text mode would write other line ends than the ones it read.
                         ('File.write(lock, File.read("control/Gemfile.lock"))', 'File.binwrite(lock, File.binread("control/Gemfile.lock"))'),
                         ("/suite/outcomes.txt", (SUITE / "outcomes.txt").as_posix())):
            assert old in text, old
            text = text.replace(old, new)
        (home / "bundle.rb").write_text(text, encoding="utf-8")
        cmd = [shutil.which("ruby"), "bundle.rb", version]
    else:
        cmd = [PYTHON, "-B", str(HERE / "shim.py"), "python_tools.py" if tool in ("pip", "uv", "poetry") else "js.py", tool, version]
    p = subprocess.run(cmd, cwd=home, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    out = (p.stdout + p.stderr).strip()
    ok = p.returncode == 0 and f"PASS {tool} {version} " in out
    return ok, time.time() - start, out


def main():
    cases = []
    for arg in sys.argv[1:]:
        tool, _, only = arg.partition(":")
        cases += [k for k in expected if k[0] == tool and (not only or k[1] in only.split(","))]
    failed = 0
    with ThreadPoolExecutor(4) as pool:
        for (tool, version), future in [(c, pool.submit(case, *c)) for c in cases]:
            try:
                ok, seconds, out = future.result()
            except Exception as e:
                ok, seconds, out = False, 0, repr(e)[:1500]
            failed += not ok
            print(f"{'SAME AS LINUX' if ok else 'DIFFERENT'}  {tool} {version}  {seconds:.0f}s", flush=True)
            if not ok:
                print("   | " + "\n   | ".join(out.splitlines()[-9:]), flush=True)
    print(f"{len(cases) - failed} of {len(cases)} the same as on Linux")
    sys.exit(failed > 0)


main()
