import sys
# A program that lacks one of its checks, to see that the test finds it. Not for use.
def edit(p, a, b):
    s = open(p, encoding="utf-8", newline="").read().replace("\r\n", "\n")
    assert s.count(a) == 1, (p, s.count(a))
    open(p, "w", encoding="utf-8", newline="").write(s.replace(a, b))
TRUST, SYS = "internal/trust/trust.go", "internal/sys/sys_windows.go"
which = sys.argv[1]
if which == "1":  # folders of others are as good as one's own
    edit(TRUST, "func (p Policy) Judge(path string, info Info) error {\n", "func (p Policy) Judge(path string, info Info) error {\n\tif info.IsDir() {\n\t\treturn nil\n\t}\n")
elif which == "2":  # a folder is opened a second time, by its path
    edit(TRUST, "func newHandle(r *Resolver, fd int, path string, info Info, p Policy) *Handle {\n", "func newHandle(r *Resolver, fd int, path string, info Info, p Policy) *Handle {\n\tif info.IsDir() {\n\t\tif again, err := syscall.Open(unix.Native(path), syscall.O_RDONLY, 0); err == nil {\n\t\t\tunix.Close(fd)\n\t\t\tfd = int(again)\n\t\t}\n\t}\n")
    edit(TRUST, '\t"sync"\n', '\t"sync"\n\t"syscall"\n')
elif which == "3":  # a new file has the list of its folder, whatever that allows
    edit(SYS, "\tif beyond(perm, mode) {\n\t\ttext +=", "\tif false && beyond(perm, mode) {\n\t\ttext +=")
elif which == "4":  # links of others are followed
    edit(TRUST, "\t\t\tif linksHaveRights && linfo.Mode&0o022 != 0 {", "\t\t\tif false && linksHaveRights && linfo.Mode&0o022 != 0 {")
    edit(TRUST, "\t\t\tif !p.owns(linfo.UID) {", "\t\t\tif false && !p.owns(linfo.UID) {")
