from pathlib import Path

p = Path("internal/sys/sys_windows.go")
s = p.read_text(encoding="utf-8")


def change(old, new):
    global s
    assert s.count(old) == 1, old
    s = s.replace(old, new)


change("""	if err := keepAttributes(old, fd); err != nil {
		return err
	}
""", """	if err := keepAttributes(old, fd); err != nil {
		return err
	}
	if _, perm, err := rights(windows.Handle(old), false); err != nil {
		return err
	} else if perm&0o022 != 0 {
		return nil
	}
""")
change("""	mask, err := others(acl, func(flags uint8) bool { return flags&inherits != 0 })
""", """	mask, err := allowed(acl, func(flags uint8) bool { return flags&inherits != 0 }, func(sid *windows.SID) bool {
		return sid.String() == "S-1-3-1" || uidOf(sid) == Other && !nobody(sid)
	})
""")
p.write_text(s, encoding="utf-8", newline="\n")
