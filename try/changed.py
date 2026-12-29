"""changed.py NAME: a copy of the tree in C:\\changed with one thing different, built there."""
import re, shutil, subprocess, sys
from pathlib import Path
T = Path(r"C:\changed")
HOW = {
    "quiet": [("internal/winvars/store_windows.go", r"func \(store\) Tell\(\) \{\n", "func (store) Tell() {\n\tif true {\n\t\treturn\n\t}\n")],
    "raw": [("internal/verify/verify.go", r"c\.names = probe\.SessionEnv\(\)", "c.names = probe.UserEnv()")],
    "early": [("internal/verify/verify.go", r"\tif goosWindows \{\n\t\tc\.checkAccountVariables\(\)[^\n]*\n\t\}\n", ""),
              ("internal/verify/verify.go", r"\tc\.checkRecordedWindows\(\)\n", "\tc.checkRecordedWindows()\n\tif goosWindows {\n\t\tc.checkAccountVariables()\n\t}\n")],
    "unjudged": [("cmd/sch/variables.go", r"\t\tvs\.record\[v\.Name\] = kept\n", "\t\tif !kept.Left {\n\t\t\tvs.record[v.Name] = kept\n\t\t}\n")],
    "random": [("internal/probe/platform_windows.go", r"for _, k := range slices\.Sorted\(maps\.Keys\(env\)\) \{[^\n]*\n\t\tv := env\[k\]\n", "for k, v := range env {\n"), ("internal/probe/platform_windows.go", r"\t\"maps\"\n", ""),
               ("internal/probe/platform_windows.go", r"\t\tif _, twice := out\[k\]; twice \{\n\t\t\tcontinue\n\t\t\}\n", "")],
}
shutil.copytree(".", T, ignore=shutil.ignore_patterns(".git"))
for file, old, new in HOW[sys.argv[1]]:
    f = T / file; text = f.read_text(encoding="utf-8")
    text, n = re.subn(old, lambda m: new, text)
    assert n, (file, old)
    f.write_text(text, encoding="utf-8", newline="\n")
    print("changed", file, n)
subprocess.run(["go", "build", "-o", r"C:\changed\sch.exe", "./cmd/sch"], cwd=T, check=True)
