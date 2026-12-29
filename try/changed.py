"""changed.py NAME: a copy of the tree in C:\\changed with one thing different, built there."""
import re, shutil, subprocess, sys
from pathlib import Path
T = Path(r"C:\changed")
V, S = "cmd/sch/variables.go", "internal/winvars/store_windows.go"
HOW = {
    "quiet": [(S, r"func \(store\) Tell\(\) \{\n", "func (store) Tell() {\n\tif true {\n\t\treturn\n\t}\n")],
    "forgets": [("cmd/sch/verify.go", r"\t\trec\.Variables = prevRec\.Variables\n", "")],
    "unsaved": [("cmd/sch/verify.go", r"\t\tmaps\.EqualFunc\(prevRec\.Variables, rec\.Variables, root\.VariableEntry\.Equal\) &&\n", ""), ("cmd/sch/verify.go", r"\t\"maps\"\n", "")],
    "text": [(S, r"uintptr\(v\.Type\)", "uintptr(1)")],
    "expanded": [(V, r"entry\.Prior = now\n", "if entry.Prior = now; now != nil {\n\t\t\tx := winvars.Of(now.Name, now.Text())\n\t\t\tentry.Prior = &x\n\t\t}\n")],
    "capitals": [("internal/render/account.go", r"add\(\"pnpm_config_minimum_release_age\"", 'add("PNPM_CONFIG_MINIMUM_RELEASE_AGE"')],
    "nolist": [("internal/render/account.go", r"\tadd\(\"pnpm_config_minimum_release_age_exclude\"[^\n]*\n", "")],
    "says-ok": [("internal/verify/accountvars.go", r"missing = append\(missing, name\)", "_ = missing")],
}
shutil.copytree(".", T, ignore=shutil.ignore_patterns(".git"))
for file, old, new in HOW[sys.argv[1]]:
    f = T / file; text = f.read_text(encoding="utf-8")
    text, n = re.subn(old, lambda m: new, text)
    assert n, (file, old)
    f.write_text(text, encoding="utf-8", newline="\n")
    print("changed", file, n)
subprocess.run(["go", "build", "-o", r"C:\changed\sch.exe", "./cmd/sch"], cwd=T, check=True)
