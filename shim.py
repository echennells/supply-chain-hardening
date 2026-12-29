"""shim.py TEST TOOL VERSION: run one of sch's offline tests for Linux on Windows.

The test itself stays as it is. Only what cannot work on Windows is replaced:
places, the shell commands in the test packages and how a command is found.
Every replacement has to find its text, so a changed test is noticed.
"""
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

SUITE = Path(os.environ["SCH_SUITE"])
NODE = "node -e \\\"require('fs').writeFileSync({}, 'x')\\\""
APPLY = os.environ["SCH_HELPER"]


def patched(name, changes):
    text = (SUITE / name).read_text(encoding="utf-8")
    for old, new in changes:
        if old not in text:
            sys.exit(f"{name} no longer has: {old[:80]}")
        text = text.replace(old, new)
    return compile(text, name, "exec")


def run(args, env, cwd=None, exits=(0,)):
    args = [str(a) for a in args]
    if args[0] == "/opt/sch":
        args[0] = APPLY
    elif args[0] == "python3":
        args[0] = os.environ.get("SCH_PYTHON", sys.executable)
    else:
        args[0] = shutil.which(args[0], path=env["PATH"]) or args[0]
    p = subprocess.run(args, cwd=cwd or os.environ["USERPROFILE"], env=env, stdin=subprocess.DEVNULL, text=True,
                       encoding="utf-8", errors="replace", capture_output=True, timeout=200)
    if p.returncode not in exits:
        raise RuntimeError(f"{args[0]} exit {p.returncode}: {(p.stdout + p.stderr)[-900:]}")
    return p


sys.path.insert(0, str(SUITE))
lab = types.ModuleType("lab")
sys.modules["lab"] = lab
exec(patched("lab.py", [
    ('HOME = Path("/home/lab")', 'HOME = Path(os.environ["USERPROFILE"])'),
    ('os.geteuid() != 1001 or Path.home() != HOME or Path.cwd() != HOME or\n        os.listdir("/sys/class/net") != ["lo"] or ', ""),
    ("/suite/outcomes.txt", (SUITE / "outcomes.txt").as_posix()),
    ('    return row["status"]', '    print("verify:", row["status"], row.get("detail"))\n    return row["status"]'),
]), lab.__dict__)
lab.run = run

test, tool, version = sys.argv[1:]
sys.argv = [test, tool, version]
roaming = 'Path(os.environ["APPDATA"])'
changes = {
    "js.py": [
        ('"touch $SCH_MARK"', '"' + NODE.format("process.env.SCH_MARK") + '"'),
        ('"touch root-marker"', '"' + NODE.format("'root-marker'") + '"'),
        ('PATH=f"/opt/tools/{tool}-{version}:" + os.environ["PATH"]', 'PATH=os.environ["PATH"]'),
    ],
    "python_tools.py": [
        ("/pip-fixture.py", (SUITE.parent.parent / "pip/offline.py").as_posix()),
        ("""PATH=f"{root if tool == 'uv' else root / 'bin'}:" + os.environ["PATH"]""", 'PATH=os.environ["PATH"]'),
        # The uv from PyPI names its commit and system as well.
        ('check_version([tool, "--version"], base, wanted)',
         'assert version in run([tool, "--version"], base).stdout.replace(")", " ").split()'),
        ('(HOME / ".config/uv/uv.toml")', f'({roaming} / "uv/uv.toml")'),
        ('(HOME / ".config/pip/pip.conf")', f'({roaming} / "pip/pip.ini")'),
    ],
}[test]
exec(patched(test, changes), {"__name__": "__main__"})
