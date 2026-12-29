import sys
# A program that lacks one of its checks, to see that the test finds it. Not for use.
def edit(p, a, b, n=1):
    s = open(p, encoding="utf-8", newline="").read().replace("\r\n", "\n")
    assert s.count(a) == n, (p, s.count(a))
    open(p, "w", encoding="utf-8", newline="").write(s.replace(a, b))
SAFE, MAIN, SYS, PEND = "internal/safefs/safefs.go", "cmd/sch/main.go", "internal/sys/sys_windows.go", "internal/safefs/pending.go"
SIG, LOC = "cmd/sch/signals.go", "cmd/sch/location.go"
which = sys.argv[1]
if which == "inplace":  # an existing file is written where it is
    edit(SAFE, "\tcase replace:\n\t\terr = unix.Renameat(dir.Fd(), tmp, dir.Fd(), name)\n",
         "\tcase replace:\n\t\tif err = writeInPlace(dir, name, content, o, prev); err == nil {\n\t\t\treturn nil\n\t\t}\n")
elif which == "nosweep":  # temporary files stay
    edit(LOC, "\t\t\tsafefs.SweepTemps(h)\n", "")
elif which == "nomarker":  # no marker
    edit(PEND, "\tb := []byte(rand.Text() + \"\\n\")\n", "\tif true {\n\t\treturn func() error { return nil }, nil\n\t}\n\tb := []byte(rand.Text() + \"\\n\")\n")
elif which == "earlymarker":  # the marker goes before the record is written
    edit(MAIN, "\t\t// Record every successful step even if another was refused.\n", "\t\tif complete != nil {\n\t\t\tcomplete()\n\t\t}\n")
elif which == "signal":  # a stop signal ends the program at once
    edit(SIG, "\t\ts.got = <-s.c\n", "\t\ts.got = <-s.c\n\t\tos.Exit(1)\n")
elif which == "unlinkpath":  # a file is deleted by its path
    edit(SAFE, "\tif err := unix.Unlinkat(dir.Fd(), name, 0); err != nil {\n\t\tif errors.Is(err, unix.ENOENT) {\n\t\t\treturn Unchanged, nil\n",
         "\tif err := os.Remove(unix.Native(dir.Path() + \"/\" + name)); err != nil {\n\t\tif errors.Is(err, fs.ErrNotExist) {\n\t\t\treturn Unchanged, nil\n")
elif which == "renamepath":  # a file is put in its place by its path
    edit(SAFE, "\tcase replace:\n\t\terr = unix.Renameat(dir.Fd(), tmp, dir.Fd(), name)\n\tdefault:\n\t\terr = renameNoReplace(dir.Fd(), tmp, dir.Fd(), name)\n",
         "\tdefault:\n\t\tdata := content\n\t\tif err = os.WriteFile(unix.Native(dir.Path()+\"/\"+name), data, 0o600); err == nil {\n\t\t\treturn nil\n\t\t}\n")
elif which == "oldrights":  # the rights of a replaced file as the folder of the old one gives them
    edit(SYS, "\t\t\tace.Mask = windows.ACCESS_MASK(m &^ changesFile)\n", "\t\t\t_ = m\n")
else:
    sys.exit("which?")
