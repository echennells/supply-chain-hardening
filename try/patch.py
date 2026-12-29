f = "internal/sys/sys_windows.go"; s = open(f, encoding="utf-8").read()
def sub(a, b):
    global s
    assert s.count(a) == 1, (a, s.count(a)); s = s.replace(a, b)
sub("name, access|windows.WRITE_DAC, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)", "name, access|windows.WRITE_DAC|windows.DELETE, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)")
sub("func rename(olddirfd", "func again(do func() error) (err error) {\n\tfor n := 0; n < 40; n++ {\n\t\tif err = do(); err == nil || !strings.Contains(err.Error(), \"being used by another process\") {\n\t\t\treturn err\n\t\t}\n\t\ttime.Sleep(50 * time.Millisecond)\n\t}\n\treturn err\n}\n\nfunc rename(olddirfd int, oldname string, newdirfd int, newname string, flags uint32) error {\n\treturn again(func() error { return renameOnce(olddirfd, oldname, newdirfd, newname, flags) })\n}\n\nfunc renameOnce(olddirfd")
sub("func Unlinkat(dirfd int, name string, flags int) error {", "func Unlinkat(dirfd int, name string, flags int) error {\n\treturn again(func() error { return unlinkOnce(dirfd, name, flags) })\n}\n\nfunc unlinkOnce(dirfd int, name string, flags int) error {")
sub('\t"syscall"\n', '\t"syscall"\n\t"time"\n')
open(f, "w", encoding="utf-8", newline="\n").write(s)
