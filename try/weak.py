"""A program that lacks one of its checks, to see that a test finds it. Not for use."""
import sys


def edit(path, a, b, n=1):
    text = open(path, encoding="utf-8", newline="").read().replace("\r\n", "\n")
    if text.count(a) != n:
        sys.exit(f"{path}: {text.count(a)} times: {a}")
    open(path, "w", encoding="utf-8", newline="").write(text.replace(a, b))


SAFE, SYS, REMOVE = "internal/safefs/safefs.go", "internal/sys/sys_windows.go", "cmd/sch/remove.go"
which = sys.argv[1]
if which == "delete-by-path":
    edit(SAFE, "\tif err := unix.Unlinkat(dir.Fd(), name, 0); err != nil {\n\t\tif errors.Is(err, unix.ENOENT) {\n\t\t\treturn Unchanged, nil\n",
         "\tif err := os.Remove(unix.Native(dir.Path() + \"/\" + name)); err != nil {\n\t\tif errors.Is(err, fs.ErrNotExist) {\n\t\t\treturn Unchanged, nil\n")
elif which == "attributes":  # that others may write the attributes of a folder does not count
    edit(SYS, " | windows.FILE_WRITE_ATTRIBUTES // the last one turns an empty folder into a link", "")
    edit(SYS, "changesFile = takesOver | addsToDir | windows.FILE_WRITE_EA", "changesFile = takesOver | addsToDir | windows.FILE_WRITE_EA // and no attributes")
elif which == "no-record-refused":  # remove without a record is an error
    edit(REMOVE, "\t\t\treturn checkExtXDGRecord(r, pol, extXDG)\n", "\t\t\treturn []report.Result{{Index: 1, Op: \"record\", Dest: recPath, Outcome: report.Refused, Detail: \"is not there\"}}, true\n")
elif which == "no-record-deletes":  # and here it deletes what it takes for its own
    edit(REMOVE, "\t\t\treturn checkExtXDGRecord(r, pol, extXDG)\n", "\t\t\tos.Remove(unix.Native(homePath + \"/.gemrc\"))\n\t\t\treturn checkExtXDGRecord(r, pol, extXDG)\n")
else:
    sys.exit("which?")
