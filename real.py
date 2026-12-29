"""real.py TOOL[:VERSION,VERSION]...: same.py with the real sch.

sch neither runs a program nor writes settings in a folder that every account
can change, as a new one in C:\\ is. So everything lies in the profile here.
"""
import os
from pathlib import Path

HERE = Path(__file__).parent
text = (HERE / "same.py").read_text(encoding="utf-8")
for old, new in (('Path("C:/tools/same")', 'Path(os.environ["USERPROFILE"]) / "m/tools"'), ('Path("C:/p")', 'Path(os.environ["USERPROFILE"]) / "m/p"'),
                 # sch writes Poetry's settings where Windows says, in the one real profile.
                 ("ThreadPoolExecutor(4)", 'ThreadPoolExecutor(1 if "poetry" in str(cases) else 4)')):
    assert old in text, old
    text = text.replace(old, new)
exec(compile(text, str(HERE / "same.py"), "exec"))
