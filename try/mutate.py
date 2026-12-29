"""Take back one guard at a time in a copy of the source, and see whether a test notices."""
import re
import subprocess
import sys
import time

SYS, MAIN, REMOVE = "internal/sys/sys_windows.go", "cmd/sch/main.go", "cmd/sch/remove.go"
VER = "internal/verify/"
LOW = ["./internal/sys", "./internal/trust", "./internal/safefs", "./internal/probe", "./cmd/sch"]
SINGLE = [
    ("nothing changed", []),
    ("NETWORK SERVICE counts in every folder", [(SYS, " && onVolume(h) == `\\` {", " {")]),
    ("NETWORK SERVICE counts for files too", [(SYS, "if uid == Other && dir && formattedBy(owner) && onVolume(h) == `\\` {", "if uid == Other && formattedBy(owner) {")]),
    ("any stranger may own the top of a drive", [(SYS, 'return sid.String() == "S-1-5-20" }', "return true }")]),
    ("a short entry of an unknown kind counts for nothing", [(SYS, "\t\tcase size < rights:\n\t\t\tmask |= windows.GENERIC_ALL\n", "\t\tcase size < rights:\n")]),
    ("folders on a drive that is away are dropped", [(REMOVE, 'if drive := awayDrive(r, pol, parent); drive != "" {', 'if drive := awayDrive(r, pol, parent); false {')]),
    ("the reason for a share as home", [(MAIN, "if onWindows && farHome.MatchString(home) {", "if false {")]),
]
TOGETHER = [
    (VER + "versionpin.go", "c.projects.SearchFrom", "c.projects.WorkDir"),
    (VER + "pnpmpin.go", "c.projects.SearchFrom", "c.projects.WorkDir"),
    (VER + "onwindows.go", "places = append(places, c.projects.SearchFrom)", "places = append(places, c.projects.WorkDir)"),
    (VER + "onwindows.go", "return err != nil && !errors.Is(err, fs.ErrPermission)", "return err != nil && !errors.Is(err, fs.ErrInvalid)"),
]


def change(edits):
    old = {}
    for file, a, b in edits:
        text = open(file, encoding="utf-8", newline="").read()
        old.setdefault(file, text)
        if a not in text:
            a, b = a.replace("\n", "\r\n"), b.replace("\n", "\r\n")
        if a not in text:
            print("NOT FOUND", file, a)
        open(file, "w", encoding="utf-8", newline="").write(text.replace(a, b))
    return old


def test(packages, *more):
    t = time.time()
    p = subprocess.run(["go", "test", "-count=1", "-timeout", "17m", *more, *packages], capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    keep = [l for l in out.splitlines() if re.match(r"(--- FAIL|FAIL|ok|panic|#)|.*\.go:\d+:\d+:", l)]
    print("  exit", p.returncode, f"{time.time() - t:.0f} s", *keep[:25], sep="\n    ", flush=True)


if sys.argv[1] == "single":
    for name, edits in SINGLE:
        print("==", name, flush=True)
        old = change(edits)
        test(LOW)
        for file, text in old.items():
            open(file, "w", encoding="utf-8", newline="").write(text)
else:
    change(TOGETHER)
    print(subprocess.run(["git", "diff", "--stat"], capture_output=True, text=True).stdout)
    test(["./internal/verify"])
