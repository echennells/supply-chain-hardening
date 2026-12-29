from pathlib import Path

p = Path("internal/sys/sys_windows.go")
s = p.read_text(encoding="utf-8")


def change(old, new):
    global s
    assert s.count(old) == 1, old
    s = s.replace(old, new)


change("""	mask, err := others(acl, here)
	if err != nil {
		return 0, 0, err
	}
	return ownerOf(owner), permissions(mask, dir), nil
}""", """	mask, err := others(acl, here)
	if err != nil {
		return 0, 0, err
	}
	if dir && volumeTop(h) {
		mask &^= windows.DELETE
	}
	return ownerOf(owner), permissions(mask, dir), nil
}

func volumeTop(h windows.Handle) bool {
	const noVolumeName = 4
	buf := make([]uint16, 8)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), noVolumeName)
	return err == nil && n == 1
}""")
p.write_text(s, encoding="utf-8", newline="\n")
