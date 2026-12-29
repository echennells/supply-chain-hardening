# Three small changes of the tree on this machine only, to see whether they are enough.
f = "internal/sys/sys_windows.go"
s = open(f, encoding="utf-8").read()


def sub(a, b):
    global s
    assert s.count(a) == 1, (a, s.count(a))
    s = s.replace(a, b)


# every replaced file gets the list of the file before it
sub("""	if !own {
		return nil
	}
	h, err := reopen(fd, windows.READ_CONTROL|windows.WRITE_DAC)""", """	_ = own
	h, err := reopen(fd, windows.READ_CONTROL|windows.WRITE_DAC)""")
# a folder is written out too
sub("""	if st.Mode&S_IFMT == S_IFDIR {
		return nil
	}
	return asUnix(windows.FlushFileBuffers(windows.Handle(fd)))""", """	if st.Mode&S_IFMT == S_IFDIR {
		h, err := reopen(fd, windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA)
		if err != nil {
			return err
		}
		defer Close(h)
		return asUnix(windows.FlushFileBuffers(windows.Handle(h)))
	}
	return asUnix(windows.FlushFileBuffers(windows.Handle(fd)))""")
# the top folder of a drive that NETWORK SERVICE owns
sub("""	return ownerOf(owner), permissions(mask, dir), nil
}""", """	if dir && owner.String() == "S-1-5-20" && TrueNameIsTop(h) {
		return 0, permissions(mask, dir), nil
	}
	return ownerOf(owner), permissions(mask, dir), nil
}

// TrueNameIsTop: h is the top folder of its volume.
func TrueNameIsTop(h windows.Handle) bool {
	buf := make([]uint16, 8)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0x4)
	return err == nil && n == 1 && buf[0] == '\\\\'
}""")
open(f, "w", encoding="utf-8", newline="\n").write(s)
