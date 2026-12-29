"""real.py TOOL[:VERSION,VERSION]...: same.py with the real sch.

sch neither runs a program nor writes settings in a folder that every account
can change, as a new one in C:\\ is. So everything lies in the profile here.
"""
import os
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
KEEP = (r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|DriverData|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|"
        r"OS|PATH|PATHEXT|PROCESSOR_.*|SCH_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)")
text = (HERE / "same.py").read_text(encoding="utf-8")
for old, new in (('Path("C:/tools/same")', 'Path(os.environ["USERPROFILE"]) / "m/tools"'), ('Path("C:/p")', 'Path(os.environ["USERPROFILE"]) / "m/p"'),
                 # only what a window has that a person opens
                 ("CLEAN = {k: v for k, v in os.environ.items()\n         if not re.match(r\"", "KEEP = r\"" + KEEP + "\"\nCLEAN = {k: v for k, v in os.environ.items()\n         if re.fullmatch(KEEP, k) and not re.match(r\""),
                 ('            if not ok:\n', '            print(*("   . " + l for l in out.splitlines() if l.startswith("verify:")), sep="\\n", flush=True)\n            if not ok:\n'),
                 ('out.splitlines()[-9:]', '[l for l in out.splitlines() if "^^^" not in l][-14:]'),
                 # sch writes Poetry's settings where Windows says, in the one real profile.
                 ("ThreadPoolExecutor(4)", 'ThreadPoolExecutor(1 if "poetry" in str(cases) else 4)')):
    assert old in text, old
    text = text.replace(old, new)
assert text.endswith("\nmain()\n")
code = {"__name__": "same", "__file__": str(HERE / "same.py")}
exec(compile(text.removesuffix("main()\n"), str(HERE / "same.py"), "exec"), code)
# pip.exe names the Python that it starts, so verify can say OK here where the
# suite for Linux expects WEAK.
for (tool, version), f in code["expected"].items():
    if tool == "pip" and tuple(map(int, version.split(".")[:2])) >= (26, 1):
        assert f[6] == "WEAK", f
        f[6] = "OK"
if any(a.partition(":")[0] == "npm" for a in sys.argv[1:]):
    # The npm of Node itself would be a second one on the machine, and an older
    # one makes sch block the scripts for both. The machine for Linux has none.
    cases = []
    for arg in sys.argv[1:]:
        tool, _, only = arg.partition(":")
        cases += [k for k in code["expected"] if k[0] == tool and (not only or k[1] in only.split(","))]
    with ThreadPoolExecutor(4) as pool:
        ready = dict(zip(cases, pool.map(lambda c: code["prepare"](*c), cases)))
    code["prepare"] = lambda tool, version: ready[tool, version]
    node = Path(shutil.which("node")).parent
    for name in ("npm", "npm.cmd", "npm.ps1", "npx", "npx.cmd", "npx.ps1", "node_modules"):
        if (node / name).exists():
            (node / name).rename(node / ("away-" + name))
code["main"]()
