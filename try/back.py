"""Each repair taken back for a moment: the tests must say so."""
import re, subprocess
CASES = [
    ("letters that change their length", "internal/verify/onwindows.go", "strings.Index(asciiLower(py)", "strings.Index(strings.ToLower(py)", "./internal/verify", "TestLauncherPython|FuzzLauncherPython"),
    ("text like /C/x", "internal/verify/onwindows.go", "py != text && pythonPath(py)", "pythonPath(py)", "./internal/verify", "TestLauncherPython|FuzzLauncherPython"),
    ("half a pair in a link", "internal/sys/sys_windows.go", "return windows.UTF16ToString(text), relative", 'return strings.ToValidUTF8(windows.UTF16ToString(text), "\\uFFFD"), relative', "./internal/sys", "."),
    ("a new file named .", "internal/sys/sys_windows.go", 'if name == "." && flags&O_CREAT == 0 {', 'if name == "." {', "./internal/sys", "."),
    ("short entries of a list", "internal/sys/sys_windows.go", "case kind == allow && names, kind == allowCallback && names:", "case kind == allow, kind == allowCallback:", "./internal/sys", "."),
    ("volumes without a letter", "internal/sys/sys_windows.go", "case volume.MatchString(name):", "case false:", "./internal/sys", "."),
    ("no owners", "internal/sys/sys_windows.go", 'if acl == nil && owner.String() == "S-1-1-0" {', "if false {", "./internal/sys ./internal/trust", "."),
    ("the home drive of a company", "internal/verify/onwindows.go", " && !c.ownFolder(home)", "", "./internal/verify", "TestHomeDriveOfCompany"),
    ("a project behind a link", "internal/probe/project.go", "		p.SearchFrom = wd\n", "		_ = wd\n", "./internal/probe ./internal/verify", "TestProjectBehindLink"),
    ("a home on a share", "cmd/sch/main.go", "if onWindows && farHome.MatchString(home) {", "if false {", "./cmd/sch", "."),
    ("HOME on a share", "cmd/sch/main.go", "configNotes = append(configNotes, farNote(name))", "_ = farNote(name)", "./cmd/sch", "."),
    ("GRADLE_USER_HOME on a share", "internal/verify/onwindows.go", ', "GRADLE_USER_HOME": {"gradle HTTPS-only repos"}', "", "./internal/verify", "Far|Share|Gradle|Drive"),
    ("root commands", "cmd/sch/main.go", 'if onWindows && (args[1] == "root-apply"', 'if false && (args[1] == "root-apply"', "./cmd/sch", "."),
    ("a drive that is away", "cmd/sch/remove.go", "if !onWindows || len(path) < 2 {", "if true {", "./cmd/sch", "."),
]
for name, file, new, old, packages, tests in CASES:
    text = open(file, encoding="utf-8", newline="").read()
    if text.count(new) != 1:
        print("NOT FOUND", name, text.count(new))
        continue
    open(file, "w", encoding="utf-8", newline="").write(text.replace(new, old))
    p = subprocess.run(["go", "test", "-count=1", "-run", tests, *packages.split()], capture_output=True, text=True, encoding="utf-8", errors="replace")
    open(file, "w", encoding="utf-8", newline="").write(text)
    out = p.stdout + p.stderr
    failed = re.findall(r"(?m)^\s*--- FAIL: (\S+)", out)
    print(f"{'found   ' if p.returncode else 'NOT SEEN'} {name}: {failed[:5] or out[-300:] if p.returncode else ''}", flush=True)
