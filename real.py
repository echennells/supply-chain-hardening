"""real.py TOOL[:VERSION,VERSION]...: same.py with the real sch.

sch neither runs a program nor writes settings in a folder that every account
can change, as a new one in C:\\ is. So everything lies in the profile here.
"""
import os
from pathlib import Path

HERE = Path(__file__).parent
KEEP = (r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|DriverData|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|"
        r"OS|PATH|PATHEXT|PROCESSOR_.*|SCH_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)")
text = (HERE / "same.py").read_text(encoding="utf-8")
for old, new in (('Path("C:/tools/same")', 'Path(os.environ["USERPROFILE"]) / "m/tools"'), ('Path("C:/p")', 'Path(os.environ["USERPROFILE"]) / "m/p"'),
                 # only what a window has that a person opens
                 ("CLEAN = {k: v for k, v in os.environ.items()\n         if not re.match(r\"", "KEEP = r\"" + KEEP + "\"\nCLEAN = {k: v for k, v in os.environ.items()\n         if re.fullmatch(KEEP, k) and not re.match(r\""),
                 ('out.splitlines()[-9:]', '[l for l in out.splitlines() if "^^^" not in l][-14:]'),
                 # sch writes Poetry's settings where Windows says, in the one real profile.
                 ("ThreadPoolExecutor(4)", 'ThreadPoolExecutor(1 if "poetry" in str(cases) else 4)')):
    assert old in text, old
    text = text.replace(old, new)
exec(compile(text, str(HERE / "same.py"), "exec"))
