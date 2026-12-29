package zzprobe

// What sch's walk reads through a name, beside what Windows reads through it.

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestDotDotAfterALink(t *testing.T) {
	b := base(t, "a")
	here, deep := dir(t, b, "here"), dir(t, b, "far", "deep")
	junction(t, filepath.Join(here, "j"), deep)
	file(t, filepath.Join(here, "x.txt"), "beside the link")
	file(t, filepath.Join(b, "far", "x.txt"), "above the junction target")
	fileLink(t, filepath.Join(here, "L"), `j\..\x.txt`, true)
	both(t, "relative j\\..\\x.txt", filepath.Join(here, "L"))
	fileLink(t, filepath.Join(here, "M"), `\??\`+here+`\j\..\x.txt`, false)
	both(t, "absolute with ..", filepath.Join(here, "M"))
}

func TestSlashesAndRooted(t *testing.T) {
	b := base(t, "b")
	dir(t, b, "sub")
	file(t, filepath.Join(b, "sub", "x.txt"), "in sub")
	fileLink(t, filepath.Join(b, "fwd"), `sub/x.txt`, true)
	both(t, "relative with /", filepath.Join(b, "fwd"))
	fileLink(t, filepath.Join(b, "fwdabs"), `\??\`+strings.ReplaceAll(b, `\`, "/")+`/sub/x.txt`, false)
	both(t, "absolute with /", filepath.Join(b, "fwdabs"))
	fileLink(t, filepath.Join(b, "rooted"), strings.TrimPrefix(b, `C:`)+`\sub\x.txt`, true)
	both(t, "rooted, no drive", filepath.Join(b, "rooted"))
	fileLink(t, filepath.Join(b, "dot"), `sub.\x.txt`, true)
	both(t, "dot at end of a part", filepath.Join(b, "dot"))
}

func TestSurrogate(t *testing.T) {
	b := base(t, "c")
	lone := append(u("x"), 0xD800)
	// The folder with half a pair in its name, made through the NT path.
	name := append(append(u(b+`\`), lone...), 0)
	must(t, windows.CreateDirectory(&name[0], nil))
	f := append(append(append(u(b+`\`), lone...), u(`\x.txt`)...), 0)
	h, err := windows.CreateFile(&f[0], windows.GENERIC_WRITE, 7, nil, windows.CREATE_ALWAYS, 0, 0)
	must(t, err)
	var n uint32
	must(t, windows.WriteFile(h, []byte("the one Windows opens"), &n, nil))
	windows.CloseHandle(h)
	dir(t, b, "x\uFFFD")
	file(t, filepath.Join(b, "x\uFFFD", "x.txt"), "a twin with U+FFFD")
	p := filepath.Join(b, "L")
	file(t, p, "")
	reparse(t, p, windows.IO_REPARSE_TAG_SYMLINK, append(append([]uint16{}, lone...), u(`\x.txt`)...), true)
	both(t, "target with half a pair", p)
}

func TestWrongKindOfLink(t *testing.T) {
	b := base(t, "e")
	dir(t, b, "real")
	file(t, filepath.Join(b, "real", "f.txt"), "in the folder")
	fileLink(t, filepath.Join(b, "dl"), "real", true) // a file link to a folder
	both(t, "file link to a folder", filepath.Join(b, "dl", "f.txt"))
	d := dir(t, b, "dd")
	reparse(t, d, windows.IO_REPARSE_TAG_SYMLINK, u(`real\f.txt`), true) // a folder link to a file
	both(t, "folder link to a file", d)
}

func TestCaseSensitiveFolder(t *testing.T) {
	b := base(t, "h")
	out, err := exec.Command("fsutil", "file", "setCaseSensitiveInfo", b, "enable").CombinedOutput()
	fmt.Printf("fsutil: %s %v\n", strings.TrimSpace(string(out)), err)
	file(t, filepath.Join(b, "Name.ini"), "with a capital")
	both(t, "other case only", filepath.Join(b, "name.ini"))
	file(t, filepath.Join(b, "name.ini"), "small")
	file(t, filepath.Join(b, "NAME.INI"), "all capitals")
	both(t, "three spellings, small", filepath.Join(b, "name.ini"))
	both(t, "three spellings, Name", filepath.Join(b, "Name.ini"))
}

func TestAbsentThroughJunction(t *testing.T) {
	b := base(t, "k")
	dir(t, b, "real", "records")
	junction(t, filepath.Join(b, "j"), filepath.Join(b, "real"))
	_, err := os.Stat(filepath.Join(b, "j", "records"))
	say(t, "DirectoryAbsent(j\\records)", fmt.Sprintf("there (stat error %v)", err), fmt.Sprintf("DirectoryAbsent=%v", sys(t).DirectoryAbsent(unix.FromNative(filepath.Join(b, "j", "records")))))
}

func TestCompressed(t *testing.T) {
	b := base(t, "m")
	text := strings.Repeat("registry=https://example.test/ ; my own line\r\n", 4000)
	for _, alg := range []string{"xpress4k", "lzx"} {
		p := filepath.Join(b, alg+".ini")
		file(t, p, text)
		out, err := exec.Command("compact", "/c", "/exe:"+alg, p).CombinedOutput()
		last := strings.TrimSpace(string(out))
		fmt.Printf("compact %s: %v ...%s\n", alg, err, last[max(0, len(last)-160):])
		both(t, "compressed "+alg, p)
	}
}

func TestLongNames(t *testing.T) {
	b := base(t, "n")
	for _, name := range []string{strings.Repeat("é", 127), strings.Repeat("é", 140), strings.Repeat("中", 90)} {
		d := dir(t, b, name)
		file(t, filepath.Join(d, "f"), "ok")
		_, _, err := sys(t).Look(unix.FromNative(filepath.Join(d, "f")))
		say(t, fmt.Sprintf("%d chars, %d bytes", len([]rune(name)), len(name)), winRead(filepath.Join(d, "f")), fmt.Sprintf("walk: %.60s | Look error: %.120v", schRead(t, filepath.Join(d, "f")), err))
	}
}

func TestAliases(t *testing.T) {
	d := filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "WindowsApps")
	all, err := os.ReadDir(d)
	fmt.Printf("app execution aliases in %s: %d %v\n", d, len(all), err)
	for i, e := range all {
		if i > 3 {
			break
		}
		info, exec, err := sys(t).Look(unix.FromNative(filepath.Join(d, e.Name())))
		fmt.Printf("     %s: mode %o size %d exec %v err %v\n", e.Name(), info.Mode, info.Size, exec, err)
	}
}

// Made by try.ps1: C:\zzopen is new in C:\ (other accounts can change it),
// C:\zzopen\mine is for this account alone, and Q: is subst'ed to it.
func TestSubst(t *testing.T) {
	say(t, "the folder by its own name", `-`, schDir(t, `C:\zzopen\mine\bin`))
	say(t, "the same by a subst drive", `-`, schDir(t, `Q:\bin`))
	say(t, "file by subst", winRead(`Q:\bin\f.txt`), schRead(t, `Q:\bin\f.txt`))
}

// Made by try.ps1: a second volume as V: and at C:\Users\...\zzmnt.
func TestSecondVolume(t *testing.T) {
	mnt := filepath.Join(os.Getenv("USERPROFILE"), "zzmnt")
	say(t, "private folder on V:", winRead(`V:\private\f.txt`), schRead(t, `V:\private\f.txt`))
	say(t, "private folder on V: (folder)", "-", schDir(t, `V:\private`))
	say(t, "same volume mounted in home", winRead(filepath.Join(mnt, "private", "f.txt")), schRead(t, filepath.Join(mnt, "private", "f.txt")))
}

// Made by try.ps1: C:\zzlink is a junction made directly in C:\.
func TestJunctionOthersCanChange(t *testing.T) {
	say(t, "junction in C:\\", "-", schDir(t, `C:\zzlink`))
	say(t, "plain new folder in C:\\", "-", schDir(t, `C:\zzplain`))
}
