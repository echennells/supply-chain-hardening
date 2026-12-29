# A small change of the tree on this machine only, to see whether it is enough.
f = "internal/sys/sys_windows.go"
s = open(f, encoding="utf-8").read()


def sub(a, b):
    global s
    assert s.count(a) == 1, (a, s.count(a))
    s = s.replace(a, b)


sub("name, access|windows.WRITE_DAC, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)",
    "name, access|windows.WRITE_DAC|windows.DELETE, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)")
sub("""	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
""", """	err = busy(access&windows.DELETE != 0, func() error {
		return windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
			options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	})
""")
sub("""	err = windows.NtSetInformationFile(windows.Handle(fd), &iosb, (*byte)(unsafe.Pointer(&buf[0])), size, fileRenameInformationEx)
""", """	err = busy(true, func() error {
		e := windows.NtSetInformationFile(windows.Handle(fd), &iosb, (*byte)(unsafe.Pointer(&buf[0])), size, fileRenameInformationEx)
		if st, ok := e.(windows.NTStatus); ok && os.Getenv("SCH_TRACE") != "" {
			fmt.Fprintf(os.Stderr, "TRACE rename to %s: status %#x\\n", newname, uint32(st))
		}
		return e
	})
""")

sub("func rename(olddirfd", """// busy tries again for about 2 s while another program holds the entry without
// sharing its deletion, as a scanner or a reader of Python does.
func busy(again bool, try func() error) (err error) {
	for n := 0; ; n++ {
		if err = try(); !again || n == 40 || err != error(windows.STATUS_SHARING_VIOLATION) {
			return err
		}
		if os.Getenv("SCH_TRACE") != "" && n == 0 {
			fmt.Fprintln(os.Stderr, "TRACE busy, trying again")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func rename(olddirfd""")
sub('\t"io/fs"\n', '\t"fmt"\n\t"io/fs"\n\t"os"\n')
sub('\t"syscall"\n', '\t"syscall"\n\t"time"\n')
open(f, "w", encoding="utf-8", newline="\n").write(s)
