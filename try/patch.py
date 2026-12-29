import re
def sub(path, pairs):
    s = open(path, encoding="utf-8", newline="").read().replace("\r\n", "\n")
    for a, b in pairs:
        assert s.count(a) == 1, (path, a, s.count(a))
        s = s.replace(a, b)
    open(path, "w", encoding="utf-8", newline="").write(s)
sub("internal/sys/sys_windows.go", [
    ("	mask, err := others(acl, func(flags uint8) bool { return flags&inherits != 0 })\n",
     "	mask, err := allowed(acl, func(flags uint8) bool { return flags&inherits != 0 }, func(sid *windows.SID) bool {\n		return uidOf(sid) == Other && (!nobody(sid) || sid.String() == \"S-1-3-1\") // becomes the group None or Domain Users\n	})\n"),
    ("func KeepRights(dirfd int, name string, fd int) error {", "func KeepRights(dirfd int, name string, fd int, mode uint32) error {"),
    ("	own := control&windows.SE_DACL_PROTECTED != 0\n",
     "	if mask, err := others(acl, here); err != nil || beyond(permissions(mask, false), mode) {\n		return err // Fchmod would take it away again, but whoever opened the file before keeps what they got\n	}\n	own := control&windows.SE_DACL_PROTECTED != 0\n"),
    ("	if !own {\n		return nil\n	}\n", ""),
])
s = open("internal/sys/sys_windows.go", encoding="utf-8").read()
a = s.index("	own := control&windows.SE_DACL_PROTECTED != 0\n"); b = s.index("	h, err := reopen(fd, windows.READ_CONTROL|windows.WRITE_DAC)", a)
s = s[:a] + s[b:]
open("internal/sys/sys_windows.go", "w", encoding="utf-8", newline="").write(s)
sub("internal/safefs/newfile_windows.go", [
    ("func keepRights(dir *trust.Handle, name string, fd int) error {", "func keepRights(dir *trust.Handle, name string, fd int, mode uint32) error {"),
    ("return unix.KeepRights(dir.Fd(), name, fd)", "return unix.KeepRights(dir.Fd(), name, fd, mode)")])
sub("internal/safefs/safefs.go", [("keepRights(dir, name, int(f.Fd()))", "keepRights(dir, name, int(f.Fd()), uint32(o.Mode))")])
