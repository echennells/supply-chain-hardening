package zzprobe

// What sch's walk reads through a name, beside what Windows reads through it.

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/windows"
)

var pol = trust.User(unix.Self)

func sys(t *testing.T) *trust.Resolver {
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func schRead(t *testing.T, p string) string {
	h, err := sys(t).OpenFile(unix.FromNative(p), pol)
	if err != nil {
		return "REFUSED " + err.Error()
	}
	defer h.Close()
	b, err := io.ReadAll(h.File())
	if err != nil {
		return "READ ERROR " + err.Error()
	}
	if len(b) > 80 {
		return fmt.Sprintf("%d bytes, sum %d at %s", len(b), sum(b), unix.Native(h.Path()))
	}
	return fmt.Sprintf("%q at %s", b, unix.Native(h.Path()))
}

func sum(b []byte) (n uint64) {
	for _, c := range b {
		n = n*131 + uint64(c)
	}
	return n
}

func schDir(t *testing.T, p string) string {
	h, err := sys(t).OpenDir(unix.FromNative(p), pol)
	if err != nil {
		return "REFUSED " + err.Error()
	}
	defer h.Close()
	return fmt.Sprintf("ACCEPTED at %s mode %o uid %d", unix.Native(h.Path()), h.Info().Mode, h.Info().UID)
}

func winRead(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "ERROR " + err.Error()
	}
	if len(b) > 80 {
		return fmt.Sprintf("%d bytes, sum %d", len(b), sum(b))
	}
	return fmt.Sprintf("%q", b)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func dir(t *testing.T, p ...string) string {
	t.Helper()
	d := filepath.Join(p...)
	must(t, os.MkdirAll(d, 0o700))
	return d
}

func file(t *testing.T, p, text string) {
	t.Helper()
	must(t, os.WriteFile(p, []byte(text), 0o600))
}

func base(t *testing.T, name string) string {
	b := filepath.Join(os.Getenv("USERPROFILE"), "zzprobe", name)
	os.RemoveAll(b)
	return dir(t, b)
}

// reparse writes a reparse point with exactly these units as its target.
func reparse(t *testing.T, path string, tag uint32, target []uint16, relative bool) {
	t.Helper()
	text := append(append(append([]uint16{}, target...), 0), append(append([]uint16{}, target...), 0)...)
	head := 8
	if tag == windows.IO_REPARSE_TAG_SYMLINK {
		head = 12
	}
	buf := make([]byte, 8+head+2*len(text))
	le := binary.LittleEndian
	le.PutUint32(buf, tag)
	le.PutUint16(buf[4:], uint16(head+2*len(text)))
	le.PutUint16(buf[10:], uint16(2*len(target)))
	le.PutUint16(buf[12:], uint16(2*len(target)+2))
	le.PutUint16(buf[14:], uint16(2*len(target)))
	if head == 12 && relative {
		le.PutUint32(buf[16:], 1)
	}
	for i, u := range text {
		le.PutUint16(buf[8+head+2*i:], u)
	}
	p, err := windows.UTF16PtrFromString(path)
	must(t, err)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 7, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	must(t, err)
	defer windows.CloseHandle(h)
	var n uint32
	must(t, windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &n, nil))
}

func u(s string) []uint16 { return utf16.Encode([]rune(s)) }

func fileLink(t *testing.T, path, target string, relative bool) {
	file(t, path, "")
	reparse(t, path, windows.IO_REPARSE_TAG_SYMLINK, u(target), relative)
}

func junction(t *testing.T, path, target string) {
	dir(t, path)
	reparse(t, path, windows.IO_REPARSE_TAG_MOUNT_POINT, u(`\??\`+target), false)
}

func say(t *testing.T, what, win, sch string) {
	fmt.Printf("CASE %-28s\n     windows: %s\n     sch:     %s\n", what, win, sch)
}

func both(t *testing.T, what, p string) { say(t, what, winRead(p), schRead(t, p)) }

// The paths in ZZDIR and ZZFILE, one each.
func TestGeneric(t *testing.T) {
	if p := os.Getenv("ZZDIR"); p != "" {
		say(t, p, "-", schDir(t, p))
	}
	if p := os.Getenv("ZZFILE"); p != "" {
		both(t, p, p)
	}
}

// A folder opened the way the walk opens one, where the entry is a junction by
// then, and a name looked up below that handle.
func TestBelowAJunctionHandle(t *testing.T) {
	b := base(t, "o")
	dir(t, b, "elsewhere", "inside")
	junction(t, filepath.Join(b, "j"), filepath.Join(b, "elsewhere"))
	root, err := unix.Open(unix.FromNative(b), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	must(t, err)
	fd, err := unix.Openat(root, "j", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	var st unix.Stat_t
	if err == nil {
		must(t, unix.Fstat(fd, &st))
	}
	say(t, "open j as a folder, O_PATH", "-", fmt.Sprintf("error %v, mode %o (link: %v)", err, st.Mode, st.Mode&unix.S_IFMT == unix.S_IFLNK))
	below, err := unix.Openat(fd, "inside", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	where := ""
	if err == nil {
		where = unix.TrueName(below, "inside")
		unix.Close(below)
	}
	say(t, "inside, below that handle", "-", fmt.Sprintf("error %v %s", err, where))
	say(t, "DirectoryAbsent(j\\nothing)", "-", fmt.Sprintf("%v", sys(t).DirectoryAbsent(unix.FromNative(filepath.Join(b, "j", "nothing")))))
}

func TestOtherTags(t *testing.T) {
	b := base(t, "p")
	dir(t, b, "sub")
	file(t, filepath.Join(b, "sub", "x.txt"), "in sub")
	fileLink(t, filepath.Join(b, "slashfile"), `sub\x.txt\`, true)
	both(t, "file target ending in \\", filepath.Join(b, "slashfile"))
	d := dir(t, b, "slashdir")
	reparse(t, d, windows.IO_REPARSE_TAG_SYMLINK, u(`sub\`), true)
	both(t, "folder target ending in \\", filepath.Join(d, "x.txt"))
}
