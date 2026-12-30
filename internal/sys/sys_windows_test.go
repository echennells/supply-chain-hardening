package sys

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The tests set access lists with icacls, and name groups by their number,
// since their names are translated. *S-1-5-32-545 is Users.
const users = "*S-1-5-32-545"

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %q: %v\n%s", args, err, out)
	}
}

// private is a folder for the account and the system alone.
func private(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	own, err := SID()
	if err != nil {
		t.Fatal(err)
	}
	icacls(t, dir, "/inheritance:r", "/grant:r", "*"+own+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	return dir
}

func openDir(t *testing.T, native string) int {
	t.Helper()
	fd, err := Open(FromNative(native), O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open %s: %v", native, err)
	}
	t.Cleanup(func() { Close(fd) })
	return fd
}

func stat(t *testing.T, dirfd int, name string) Stat_t {
	t.Helper()
	var st Stat_t
	if err := Fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatalf("Fstatat %s: %v", name, err)
	}
	return st
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPaths(t *testing.T) {
	for native, own := range map[string]string{
		`C:\Users\ann`: "/C/Users/ann", `C:\`: "/C", `D:\a b\c`: "/D/a b/c",
		`\\?\` + aVolume + `\`: "/" + aVolume, `\\?\` + aVolume + `\a\b`: "/" + aVolume + "/a/b",
	} {
		if got := FromNative(native); got != own {
			t.Errorf("FromNative(%q) = %q, want %q", native, got, own)
		}
		if got := Native(own); got != native {
			t.Errorf("Native(%q) = %q, want %q", own, got, native)
		}
	}
	for native, own := range map[string]string{
		`c:/x/../y/`: "/C/y", `c:\..\..\x`: "/C/x", `C:x`: `C:x`, `\\server\share`: `\\server\share`, `\x`: `\x`,
		`\\?\` + aVolume + `\a\..\b`: `\\?\` + aVolume + `\a\..\b`, `\\?\Volume{x}\a`: `\\?\Volume{x}\a`, `\\?\` + aVolume: "/" + aVolume,
		`\\?\C:\x`: `\\?\C:\x`, ``: ``, `C:`: `C:`, `x/y`: `x/y`,
	} {
		if got := FromNative(native); got != own {
			t.Errorf("FromNative(%q) = %q, want %q", native, got, own)
		}
	}
	for _, p := range []string{"", "/", "/etc/npmrc", "/dev/null", "/1/x", "a/b"} {
		if got := Native(p); got != p {
			t.Errorf("Native(%q) = %q, want no change", p, got)
		}
	}
}

func TestUnusableNames(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	for _, name := range []string{"", "..", "a:b", "a.", "a ", `a\b`, "a/b", "a*", "a?", "a\x01"} {
		if fd, err := Openat(d, name, O_WRONLY|O_CREAT|O_EXCL, 0o600); err == nil {
			Close(fd)
			t.Errorf("a file named %q was made", name)
		}
		if err := Mkdirat(d, name, 0o700); err == nil {
			t.Errorf("a folder named %q was made", name)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestModesFromAccessLists(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	for _, c := range []struct {
		name, grant string
		folder      bool
		want        uint32
	}{
		{"private", "", false, 0o600},
		{"read", users + ":R", false, 0o644},
		{"write", users + ":W", false, 0o622},
		{"modify", users + ":M", false, 0o666},
		{"owner", users + ":(WO)", false, 0o622},
		{"list", users + ":(WDAC)", false, 0o622},
		{"attributes", users + ":(RA,RC,S)", false, 0o600},
		{"everyone", "*S-1-1-0:F", false, 0o666},
		{"d-private", "", true, 0o700},
		{"d-read", users + ":RX", true, 0o755},
		{"d-add-folder", users + ":(AD)", true, 0o1702},
		{"d-add-file", users + ":(WD)", true, 0o1702},
		{"d-delete-child", users + ":(DC)", true, 0o722},
		{"d-modify", users + ":M", true, 0o777},
		// For what is made below only, not for the folder itself.
		{"d-inherit-only", users + ":(OI)(CI)(IO)M", true, 0o700},
	} {
		p := filepath.Join(dir, c.name)
		kind := uint32(S_IFREG)
		if c.folder {
			kind = S_IFDIR
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			write(t, p, "x")
		}
		if c.grant != "" {
			icacls(t, p, "/grant", c.grant)
		}
		if st := stat(t, d, c.name); st.Mode != kind|c.want || st.Uid != Self {
			t.Errorf("%s (%s): mode %o uid %d, want mode %o uid %d", c.name, c.grant, st.Mode, st.Uid, kind|c.want, Self)
		}
	}
	// A deny entry is not counted, and an account of its own is another account.
	write(t, filepath.Join(dir, "guest"), "x")
	icacls(t, filepath.Join(dir, "guest"), "/grant", "*S-1-5-32-546:M", "/deny", "*S-1-5-32-546:W")
	if st := stat(t, d, "guest"); st.Mode&0o022 == 0 {
		t.Errorf("guest: mode %o, want one that others can change", st.Mode)
	}
}

func TestOwners(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	for _, c := range []struct {
		name, owner string
		folder      bool
		want        uint32
	}{
		{"system", "*S-1-5-18", false, 0}, {"users", users, false, Other},
		// NETWORK SERVICE counts as the system at the top of a volume alone.
		{"network-service", "*S-1-5-20", false, Other}, {"network-service-folder", "*S-1-5-20", true, Other},
	} {
		p := filepath.Join(dir, c.name)
		if c.folder {
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			write(t, p, "x")
		}
		if out, err := exec.Command("icacls", p, "/setowner", c.owner).CombinedOutput(); err != nil {
			t.Skipf("only an administrator gives a file away: %s", out)
		}
		if st := stat(t, d, c.name); st.Uid != c.want {
			t.Errorf("%s: uid %d, want %d", c.name, st.Uid, c.want)
		}
	}
	// What the system made.
	win := openDir(t, os.Getenv("SystemRoot"))
	if st := stat(t, win, "System32"); st.Uid != 0 || st.Mode&0o022 != 0 {
		t.Errorf("System32: uid %d mode %o, want the system's, which nobody else can change", st.Uid, st.Mode)
	}
	if err := errors.Join(Fchown(win, 0, 0), Fchown(win, -1, -1)); err != nil {
		t.Errorf("Fchown to the owner it has: %v", err)
	}
	if err := Fchown(win, Self, -1); err == nil {
		t.Error("Fchown to another owner did nothing and said nothing")
	}
}

func TestGiven(t *testing.T) {
	own, err := SID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		grant string
		want  bool
	}{
		{"", false},
		{"*" + own + ":(OI)(CI)RX", false},
		{users + ":(OI)(CI)M", false}, // others can change it: rights says that
		{"*" + own + ":(OI)(CI)M", true},
		{"*" + own + ":(AD)", true},
		{"*" + own + ":(OI)(IO)M", true}, // the files in there
		{"*" + own + ":(CI)(IO)M", false},
	} {
		dir := t.TempDir()
		// /inheritance:r alone leaves the inherited entries as ones of the folder (MEASURED).
		icacls(t, dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
		icacls(t, dir, "/remove:g", "*"+own)
		icacls(t, dir, "/grant", "*"+own+":RX")
		if tc.grant != "" {
			icacls(t, dir, "/grant", tc.grant)
		}
		if got := Given(openDir(t, dir)); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.grant, got, tc.want)
		}
		icacls(t, dir, "/grant", "*"+own+":(OI)(CI)F") // to remove it again
	}
}

func TestNewEntries(t *testing.T) {
	for _, c := range []struct {
		name, grant string // for what is made in the folder
		mode, want  uint32
	}{
		{"private", "", 0o644, 0o600}, // a folder that gives nobody anything stays so
		{"readers", users + ":(OI)(CI)RX", 0o644, 0o644},
		{"readers, private file", users + ":(OI)(CI)RX", 0o600, 0o600},
		{"writers", users + ":(OI)(CI)M", 0o644, 0o600},
		{"writers, private file", users + ":(OI)(CI)M", 0o600, 0o600},
	} {
		dir := private(t)
		if c.grant != "" {
			icacls(t, dir, "/grant", c.grant)
		}
		d := openDir(t, dir)
		fd, err := Openat(d, "new", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, c.mode)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var st Stat_t
		if err := Fstat(fd, &st); err != nil || st.Mode != S_IFREG|c.want || st.Uid != Self {
			t.Errorf("%s: a new file with mode %o has %o, uid %d (%v), want %o", c.name, c.mode, st.Mode, st.Uid, err, c.want)
		}
		if err := Fchmod(fd, c.mode); err != nil {
			t.Errorf("%s: Fchmod: %v", c.name, err)
		}
		Close(fd)
		if _, err := Openat(d, "new", O_WRONLY|O_CREAT|O_EXCL, c.mode); !errors.Is(err, EEXIST) {
			t.Errorf("%s: a second new file: %v, want EEXIST", c.name, err)
		}
		if err := Mkdirat(d, "dir", 0o700); err != nil {
			t.Errorf("%s: Mkdirat: %v", c.name, err)
		} else if st := stat(t, d, "dir"); st.Mode&S_IFMT != S_IFDIR || st.Mode&0o022 != 0 || st.Uid != Self {
			t.Errorf("%s: a new folder has mode %o uid %d", c.name, st.Mode, st.Uid)
		}
	}
}

func TestFchmodTakesAway(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	p := filepath.Join(dir, "f")
	write(t, p, "text")
	icacls(t, p, "/grant", users+":M")
	fd, err := Openat(d, "f", O_RDONLY|O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(fd)
	for _, mode := range []uint32{0o666, 0o644, 0o600, 0o644} {
		if err := Fchmod(fd, mode); err != nil {
			t.Fatalf("Fchmod %o: %v", mode, err)
		}
		want := uint32(0o600) // not 0644: one account that could write does not mean that all may read
		if mode == 0o666 {
			want = mode
		}
		if st := stat(t, d, "f"); st.Mode != S_IFREG|want {
			t.Errorf("after Fchmod %o: %o, want %o", mode, st.Mode, want)
		}
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "text" {
		t.Errorf("the account can no longer read its file: %q %v", b, err)
	}
}

func TestKeepRights(t *testing.T) {
	dir, shared := private(t), private(t)
	icacls(t, shared, "/grant", users+":(OI)(CI)RX")
	own, err := SID()
	if err != nil {
		t.Fatal(err)
	}
	// Folders with entries for the folders in them, or for the files.
	listing, below, onlyFiles := private(t), private(t), private(t)
	icacls(t, listing, "/grant", users+":(CI)RX")
	icacls(t, below, "/grant", users+":(CI)(IO)M")
	icacls(t, onlyFiles, "/remove:g", "*"+own)
	icacls(t, onlyFiles, "/grant", "*"+own+":F", "*"+own+":(OI)(IO)F")
	for _, c := range []struct {
		dir, name  string
		args       []string
		mode, want uint32
		same       bool // the list is the one of the file before
	}{
		{dir, "own-entry", []string{"/grant", users + ":R"}, 0o644, 0o644, true},
		{dir, "own-entry-private", []string{"/grant", users + ":R"}, 0o600, 0o600, false},
		{dir, "nothing-of-its-own", nil, 0o644, 0o600, true},
		{dir, "open", []string{"/grant", users + ":M"}, 0o644, 0o600, false},
		{dir, "open-to-one", []string{"/grant", "*S-1-5-19:M"}, 0o644, 0o600, false},
		{listing, "folders-are-listed", nil, 0o600, 0o600, true},
		{listing, "folders-are-listed-0644", nil, 0o644, 0o600, true},
		{listing, "with-an-entry", []string{"/grant", "*S-1-5-19:R"}, 0o644, 0o644, true},
		{below, "folders-below-are-open", nil, 0o600, 0o600, true},
		{below, "with-an-entry", []string{"/grant", "*S-1-5-19:R"}, 0o644, 0o644, true},
		{onlyFiles, "own-by-an-entry-for-files", nil, 0o600, 0o600, true},
		{onlyFiles, "with-an-entry", []string{"/grant", "*S-1-5-19:R"}, 0o644, 0o644, true},
		{dir, "open-private", []string{"/grant", users + ":M"}, 0o600, 0o600, false},
		// These give no other account anything: the first is the account itself, and
		// its only entry here, the second counts together with the account's own.
		{dir, "owner-rights", []string{"/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-3-4:F"}, 0o600, 0o600, true},
		{dir, "owner-rights-0644", []string{"/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-3-4:F"}, 0o644, 0o600, true},
		{dir, "packaged-apps", []string{"/grant", "*S-1-15-2-1:M"}, 0o600, 0o600, true},
		{dir, "packaged-apps-0644", []string{"/grant", "*S-1-15-2-1:M"}, 0o644, 0o600, true},
		{shared, "from-the-folder", nil, 0o644, 0o644, true},
		{shared, "from-the-folder-private", nil, 0o600, 0o600, false},
		{shared, "own-entry-shared", []string{"/grant", "*S-1-5-19:R"}, 0o644, 0o644, true},
	} {
		dir := c.dir
		d := openDir(t, dir)
		p := filepath.Join(dir, c.name)
		write(t, p, "old")
		if c.args != nil {
			icacls(t, append([]string{p}, c.args...)...)
		}
		fd, err := Openat(d, "tmp", O_WRONLY|O_CREAT|O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		before := list(t, p)
		if err := KeepRights(d, c.name, fd, c.mode); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// At once, not only after Fchmod.
		var st Stat_t
		if err := Fstat(fd, &st); err != nil || beyond(st.Mode, c.mode) {
			t.Errorf("%s: %o (%v) goes beyond %o", c.name, st.Mode, err, c.mode)
		}
		Close(fd)
		if err := Renameat(d, "tmp", d, c.name); err != nil {
			t.Fatalf("%s: Renameat: %v", c.name, err)
		}
		if st := stat(t, d, c.name); st.Mode != S_IFREG|c.want {
			t.Errorf("%s: %o, want %o", c.name, st.Mode, c.want)
		}
		if after := list(t, p); c.same && after != before {
			t.Errorf("%s: the list was %s and is %s", c.name, before, after)
		}
		if f, err := os.OpenFile(p, os.O_RDWR, 0); err != nil {
			t.Errorf("%s: the account can no longer write in its file: %v", c.name, err)
		} else {
			f.Close()
		}
	}
}

func list(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(sd.String(), "D:AI", "D:", 1) // that mark is not the same everywhere
}

// A program that opens a file without sharing its deletion, as Python and many
// scanners do, stops nothing if it lets go soon.
func TestHeldForAMoment(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	hold := func(name string) (letGo func()) {
		p, err := windows.UTF16PtrFromString(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return func() { windows.CloseHandle(h) }
	}
	for _, c := range []struct {
		what string
		do   func() error
	}{
		{"replace", func() error { return Renameat(d, "new", d, "f") }},
		{"rename", func() error { return RenameNoReplace(d, "f", d, "g") }},
		{"delete", func() error { return Unlinkat(d, "f", 0) }},
		{"hold", func() error {
			fd, err := Hold(d, "f")
			if err == nil {
				Close(fd)
			}
			return err
		}},
	} {
		for _, soon := range []bool{true, false} {
			os.Remove(filepath.Join(dir, "g"))
			write(t, filepath.Join(dir, "f"), "old")
			write(t, filepath.Join(dir, "new"), "new")
			letGo := hold("f")
			if soon {
				time.AfterFunc(300*time.Millisecond, letGo)
			}
			if err := c.do(); (err == nil) != soon || !soon && !errors.Is(err, EACCES) {
				t.Errorf("%s, held for a moment %v: %v", c.what, soon, err)
			}
			if !soon {
				letGo()
			}
		}
	}
	// While sch holds it, nobody else can.
	write(t, filepath.Join(dir, "f"), "old")
	fd, err := Hold(d, "f")
	if err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(filepath.Join(dir, "f")); err == nil { // Go shares no deletion
		f.Close()
		t.Error("a file that sch holds was opened by a program that shares no deletion")
	}
	if err := Unlinkat(d, "f", 0); err != nil {
		t.Errorf("sch cannot delete what it holds: %v", err)
	}
	Close(fd)
}

func TestNewFileOfCreatorGroup(t *testing.T) {
	dir := private(t)
	icacls(t, dir, "/grant", "*S-1-3-1:(OI)(CI)(IO)F")
	d := openDir(t, dir)
	fd, err := Openat(d, "f", O_WRONLY|O_CREAT|O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(fd)
	var st Stat_t
	if err := Fstat(fd, &st); err != nil || st.Mode != S_IFREG|0o600 {
		t.Errorf("%o (%v), want 0600: the entry becomes one for all accounts", st.Mode, err)
	}
}

// Whoever can write a link can lead it elsewhere, and an empty folder can be
// made a link.
func TestRightsOnLinks(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	for i, c := range []struct {
		link  bool
		grant string
		want  uint32
	}{
		{true, "", S_IFLNK | JunctionBit | 0o600},
		{true, users + ":(M)", S_IFLNK | JunctionBit | 0o666},
		{true, users + ":(RA,WA,S)", S_IFLNK | JunctionBit | 0o622},
		{false, users + ":(RA,WA,S)", S_IFDIR | 0o1702},
		{false, users + ":(RX)", S_IFDIR | 0o755},
	} {
		name := string(rune('a' + i))
		p := filepath.Join(dir, name)
		if c.link {
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", p, t.TempDir()).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		} else if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if c.grant != "" {
			icacls(t, p, "/grant", c.grant, "/L")
		}
		if st := stat(t, d, name); st.Mode != c.want {
			t.Errorf("link %v, %q: %o, want %o", c.link, c.grant, st.Mode, c.want)
		}
	}
}

func TestReplaceMarkedFile(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	p := filepath.Join(dir, "f")
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	const marks = windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN
	write(t, p, "old")
	if err := windows.SetFileAttributes(name, marks); err != nil {
		t.Fatal(err)
	}
	fd, err := Openat(d, "tmp", O_WRONLY|O_CREAT|O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := windows.Write(windows.Handle(fd), []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := KeepRights(d, "f", fd, 0o600); err != nil {
		t.Fatal(err)
	}
	Close(fd)
	if err := Renameat(d, "tmp", d, "f"); err != nil {
		t.Fatalf("Renameat: %v", err)
	}
	b, _ := os.ReadFile(p)
	if got, err := windows.GetFileAttributes(name); err != nil || got&marks != marks || string(b) != "new" {
		t.Errorf("attributes %x (%v), text %q", got, err, b)
	}
	if err := Unlinkat(d, "f", 0); err != nil {
		t.Errorf("Unlinkat: %v", err)
	}
}

func TestRenameAndUnlink(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	at := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) string { b, _ := os.ReadFile(at(name)); return string(b) }
	write(t, at("a"), "a")
	write(t, at("b"), "b")
	if err := RenameNoReplace(d, "a", d, "b"); !errors.Is(err, EEXIST) || read("a") != "a" || read("b") != "b" {
		t.Errorf("RenameNoReplace onto a file: %v, a=%q b=%q", err, read("a"), read("b"))
	}
	if err := RenameNoReplace(d, "a", d, "c"); err != nil || read("c") != "a" {
		t.Errorf("RenameNoReplace: %v, c=%q", err, read("c"))
	}
	// A program that has the old file open (sharing it) does not stop a new one.
	name, _ := windows.UTF16PtrFromString(at("b"))
	h, err := windows.CreateFile(name, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := Renameat(d, "c", d, "b"); err != nil || read("b") != "a" {
		t.Errorf("Renameat onto an open file: %v, b=%q", err, read("b"))
	}
	windows.CloseHandle(h)
	// One that does not share it does, and nothing changes.
	h, err = windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	write(t, at("n"), "n")
	if err := Renameat(d, "n", d, "b"); !errors.Is(err, EACCES) {
		t.Errorf("Renameat onto a file that a program holds: %v, want EACCES", err)
	}
	if err := Unlinkat(d, "b", 0); !errors.Is(err, EACCES) {
		t.Errorf("Unlinkat of a file that a program holds: %v, want EACCES", err)
	}
	windows.CloseHandle(h)
	if read("b") != "a" || read("n") != "n" {
		t.Errorf("b=%q n=%q", read("b"), read("n"))
	}
	if err := os.MkdirAll(at(`dir\in`), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Unlinkat(d, "dir", 0); err == nil {
		t.Error("Unlinkat removed a folder as a file")
	}
	if err := Unlinkat(d, "dir", AT_REMOVEDIR); !errors.Is(err, ENOTEMPTY) {
		t.Errorf("Unlinkat of a full folder: %v, want ENOTEMPTY", err)
	}
	os.Remove(at(`dir\in`))
	if err := errors.Join(Unlinkat(d, "dir", AT_REMOVEDIR), Unlinkat(d, "b", 0)); err != nil {
		t.Error(err)
	}
	if err := Unlinkat(d, "b", 0); !errors.Is(err, ENOENT) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Unlinkat of nothing: %v, want ENOENT", err)
	}
	if _, err := Openat(d, "none", O_RDONLY, 0); !errors.Is(err, ENOENT) {
		t.Errorf("Openat of nothing: %v, want ENOENT", err)
	}
}

func TestLinks(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	at := func(name string) string { return filepath.Join(dir, name) }
	if err := os.Mkdir(at("real"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, at(`real\f`), "x")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", at("junction"), at("real")).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	links := map[string]string{"junction": FromNative(at("real"))}
	// The same folder by the name of its volume, as a volume without a letter has it.
	name := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(windows.StringToUTF16Ptr(dir[:3]), &name[0], uint32(len(name))); err != nil {
		t.Fatal(err)
	}
	byVolume := windows.UTF16ToString(name) + at("real")[3:]
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", at("volume"), byVolume).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	links["volume"] = FromNative(byVolume)
	write(t, at(`real\by-volume`), "x")
	stat(t, openDir(t, byVolume), "by-volume")
	if os.Symlink("real", at("rel")) == nil && os.Symlink(at(`real\f`), at("abs")) == nil {
		links["rel"], links["abs"] = "real", FromNative(at(`real\f`))
	} else {
		t.Log("this account may make no symbolic link: only the junction is tested")
	}
	for name, want := range links {
		if st := stat(t, d, name); st.Mode&S_IFMT != S_IFLNK {
			t.Errorf("%s: mode %o, want a link", name, st.Mode)
		}
		buf := make([]byte, 4096)
		if n, err := Readlinkat(d, name, buf); err != nil || !strings.EqualFold(string(buf[:max(n, 0)]), want) {
			t.Errorf("Readlinkat %s: %q %v, want %q", name, buf[:max(n, 0)], err, want)
		}
		for _, flags := range []int{O_RDONLY, O_RDONLY | O_DIRECTORY, O_RDONLY | O_NOFOLLOW} {
			if fd, err := Openat(d, name, flags, 0); err == nil {
				Close(fd)
				t.Errorf("Openat followed the link %s (flags %#x)", name, flags)
			}
		}
	}
	if err := Unlinkat(d, "junction", AT_REMOVEDIR); err != nil {
		t.Errorf("Unlinkat of a junction: %v", err)
	}
	if b, err := os.ReadFile(at(`real\f`)); err != nil || string(b) != "x" {
		t.Errorf("what the junction led to is gone: %v", err)
	}
}

func TestTrueName(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	write(t, filepath.Join(dir, "MixedCase.Txt"), "x")
	fd, err := Openat(d, "mixedcase.TXT", O_PATH|O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(fd)
	if got := TrueName(fd, "mixedcase.TXT"); got != "MixedCase.Txt" {
		t.Errorf("TrueName = %q", got)
	}
	c, err := Openat(Root, "c", O_PATH|O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(c)
	if got := TrueName(c, "c"); got != "C" {
		t.Errorf("TrueName of the drive = %q", got)
	}
}

func TestProgram(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	for name, want := range map[string]bool{"a.exe": true, "a.CMD": true, "a.bat": true, "a.com": true, "a.ps1": false, "a": false, "a.exe.txt": false} {
		if got := Faccessat(d, name, X_OK, AT_EACCESS) == nil; got != want {
			t.Errorf("Faccessat %s: %v, want %v", name, got, want)
		}
	}
}

func TestText(t *testing.T) {
	for text, want := range map[string]string{
		"created /C/Users/ann/.npmrc (npm)":       `created C:\Users\ann\.npmrc (npm)`,
		"see /C/a/b, (/D/c) or x=/E/f: done":      `see C:\a\b, (D:\c) or x=E:\f: done`,
		"https://example.test/C/x and /etc/npmrc": "https://example.test/C/x and /etc/npmrc",
		"/Cx/y, a/C/d and /C":                     "/Cx/y, a/C/d and /C",
	} {
		if got := Text(text); got != want {
			t.Errorf("%q is %q, want %q", text, got, want)
		}
	}
	if got, want := JSONText(`{"path": "/C/Users/ann"}`), `{"path": "C:\\Users\\ann"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestAccounts(t *testing.T) {
	for text, want := range map[string]uint32{
		"S-1-5-18": 0, "S-1-5-32-544": 0, "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": 0,
		"S-1-5-21-1-2-3-500": 0, "S-1-5-21-1-2-3-512": 0, "S-1-5-21-1-2-3-519": 0,
		"S-1-5-21-1-2-3-1500": Other, "S-1-5-21-1-2-3-513": Other, "S-1-1-0": Other, "S-1-5-32-545": Other, "S-1-5-80-1-2-3-500": Other, "S-1-5-19": Other, "S-1-5-20": Other,
	} {
		sid, err := windows.StringToSid(text)
		if err != nil {
			t.Fatal(err)
		}
		if got := uidOf(sid); got != want {
			t.Errorf("%s is %d, want %d", text, got, want)
		}
		// Nobody else formats drives, so the top of one is nobody else's.
		if got := formattedBy(sid); got != (text == "S-1-5-20") {
			t.Errorf("%s formats drives: %v", text, got)
		}
	}
}

// writeList gives path the owner and the list of an SDDL text, and is false where
// only an administrator can.
func writeList(t *testing.T, path, text string) bool {
	t.Helper()
	access := uint32(windows.READ_CONTROL | windows.WRITE_DAC)
	if strings.HasPrefix(text, "O:") {
		access |= windows.WRITE_OWNER
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	return giveList(t, h, text)
}

func giveList(t *testing.T, h windows.Handle, text string) bool {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(text)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	how := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	owner, _, _ := sd.Owner()
	if owner != nil {
		how |= windows.OWNER_SECURITY_INFORMATION
	}
	switch err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, how, owner, nil, acl, nil); {
	case errors.Is(err, windows.ERROR_INVALID_OWNER):
		return false
	case err != nil:
		t.Fatalf("%s: %v", text, err)
	}
	return true
}

// A file without a list lets everyone do everything. FAT32 and exFAT, which keep
// no owner either, are in tests/windows/drives.py.
func TestNoList(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	for _, c := range []struct {
		name, text string
		want       uint32
		open       bool
	}{{"nolist", "D:NO_ACCESS_CONTROL", Self, true}, {"nothing", "O:BAD:NO_ACCESS_CONTROL", Self, true}} {
		p := filepath.Join(dir, c.name)
		write(t, p, "x")
		if !writeList(t, p, c.text) {
			t.Logf("%s: only an administrator gives files away", c.name)
			continue
		}
		if st := stat(t, d, c.name); st.Uid != c.want || c.open != (st.Mode&0o022 == 0o022) {
			t.Errorf("%s: owner %d and mode %o, want owner %d", c.name, st.Uid, st.Mode, c.want)
		}
	}
}

// An entry whose account is cut off says nothing of the bytes behind it. Here
// these would make it an entry for SYSTEM, and what it allows would not count.
func TestShortEntry(t *testing.T) {
	behind := []byte{18, 0, 0, 0}
	for _, kind := range []byte{0, 9} {
		for size, want := range map[byte]uint32{16: 0x1f01ff, 20: 0} {
			list := append([]byte{2, 0, 28, 0, 1, 0, 0, 0, kind, 0, size, 0, 255, 1, 31, 0, 1, 1, 0, 0, 0, 0, 0, 5}, behind...)
			got, err := others((*windows.ACL)(guarded(list)), here)
			if err != nil || got != want {
				t.Errorf("kind %d, %d bytes: %#x, %v, want %#x", kind, size, got, err, want)
			}
		}
	}
}

func TestGivenByList(t *testing.T) {
	own, err := SID()
	if err != nil {
		t.Fatal(err)
	}
	for list, want := range map[string]bool{
		"(A;OICI;0x1301bf;;;" + own + ")": true, "(A;;WP;;;" + own + ")": false, "(A;;0x1200a9;;;" + own + ")": false, "(A;OICI;0x1301bf;;;BU)": false,
		"(A;OICIIO;FA;;;" + own + ")": true, "(A;CIIO;FA;;;" + own + ")": false, "(D;;FA;;;" + own + ")": false, "": false,
	} {
		dir := t.TempDir()
		fd := openDir(t, dir)
		// Open before the list is gone: with little in it, an ordinary account
		// cannot open the folder again, although it owns it.
		h, err := windows.CreateFile(windows.StringToUTF16Ptr(dir), windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatal(err)
		}
		giveList(t, h, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"+list)
		if got := Given(fd); got != want {
			t.Errorf("%q: %v, want %v", list, got, want)
		}
		giveList(t, h, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+own+")")
		windows.CloseHandle(h)
	}
}

// What the callers count on in the calls that have little to do here.
func TestSmallCalls(t *testing.T) {
	dir := private(t)
	d := openDir(t, dir)
	write(t, filepath.Join(dir, "f"), "text")
	if err := Fsync(d); err != nil {
		t.Errorf("Fsync of a folder: %v", err)
	}
	fd, err := Openat(d, "f", O_RDWR|O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(fd)
	if err := Fsync(fd); err != nil {
		t.Errorf("Fsync of a file: %v", err)
	}
	if err := Fchown(fd, Self, Self); err != nil {
		t.Errorf("Fchown to its owner: %v", err)
	}
	if err := Fchown(fd, Other, -1); !errors.Is(err, EPERM) {
		t.Errorf("Fchown to another: %v, want EPERM", err)
	}
	if err := Fsync(-1); err == nil {
		t.Error("Fsync of nothing went well")
	}
	same, err := Openat(d, ".", O_DIRECTORY|O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("Openat of the folder itself: %v", err)
	}
	Close(same)
	for name, flags := range map[string]int{".": O_CREAT | O_EXCL | O_WRONLY, "f": O_CREAT | O_WRONLY, "f/": O_RDONLY, "none": O_RDONLY} {
		if fd, err := Openat(d, name, flags, 0o600); err == nil {
			Close(fd)
			t.Errorf("Openat of %q with %#x went well", name, flags)
		}
	}
	if err := Faccessat(d, ".", W_OK|X_OK, AT_EACCESS); err != nil {
		t.Errorf("the account cannot write in its folder: %v", err)
	}
	if _, err := Readlinkat(d, "f", make([]byte, 10)); err == nil {
		t.Error("a file is read as a link")
	}
}

// "/" holds the drives and nothing else.
func TestRootOfDrives(t *testing.T) {
	fd, err := Open("/", O_DIRECTORY|O_NOFOLLOW, 0)
	if err != nil || fd != Root {
		t.Fatalf("Open: %d %v", fd, err)
	}
	drive := FromNative(os.Getenv("SystemRoot"))[1:2]
	c, err := Openat(fd, drive, O_DIRECTORY|O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("no drive %s: %v", drive, err)
	}
	defer Close(c)
	if got := TrueName(c, strings.ToLower(drive)); got != drive {
		t.Errorf("the drive is %q", got)
	}
	// Only there may NETWORK SERVICE own a folder that sch trusts.
	below := openDir(t, os.Getenv("SystemRoot"))
	if top, other := onVolume(windows.Handle(c)), onVolume(windows.Handle(below)); top != `\` || !strings.EqualFold(other, os.Getenv("SystemRoot")[2:]) {
		t.Errorf("the top of the drive is %q, and a folder there %q", top, other)
	}
	for _, name := range []string{"Windows", "1", "", "..", "CD"} {
		if fd, err := Openat(fd, name, O_DIRECTORY|O_NOFOLLOW, 0); !errors.Is(err, ENOENT) {
			Close(fd)
			t.Errorf("%q in /: %v, want ENOENT", name, err)
		}
	}
	if err := Mkdirat(fd, "Q", 0o700); err == nil {
		t.Error("a drive was made")
	}
	for _, p := range []string{"C:x", `\\server\share`, "x", ""} {
		if fd, err := Open(p, O_DIRECTORY, 0); err == nil {
			Close(fd)
			t.Errorf("Open(%q) went well", p)
		}
	}
}

// A letter can stand for a folder, a whole drive, or something that is no folder.
func TestLettersOfSubst(t *testing.T) {
	letter := ""
	for _, l := range "NMLKJI" { // another package's test takes them from the end
		if _, err := os.Stat(string(l) + `:\`); err != nil {
			letter = string(l)
			break
		}
	}
	name, _ := windows.UTF16PtrFromString(letter + ":")
	for target, want := range map[string]string{`C:`: "/C", `C:\`: "/C", `C:\Windows`: "/C/Windows", `C:\Windows\`: "/C/Windows", `UNC\server\share`: "", `GLOBALROOT\Device\x`: `GLOBALROOT\Device\x`} {
		to, _ := windows.UTF16PtrFromString(`\??\` + target)
		if err := windows.DefineDosDevice(1, name, to); err != nil { // DDD_RAW_TARGET_PATH
			t.Fatal(err)
		}
		got := DriveTarget(letter)
		if err := windows.DefineDosDevice(2, name, nil); err != nil { // DDD_REMOVE_DEFINITION
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
	if out, err := exec.Command("subst", letter+":", `C:\`).CombinedOutput(); err != nil {
		t.Fatalf("subst: %v %s", err, out)
	}
	defer exec.Command("subst", letter+":", "/D").Run()
	if got := DriveTarget(letter); got != "/C" {
		t.Errorf("a letter for the whole drive: %q", got)
	}
}

func TestErrors(t *testing.T) {
	for err, want := range map[error]error{
		windows.ERROR_FILE_NOT_FOUND: fs.ErrNotExist, windows.STATUS_DELETE_PENDING: fs.ErrNotExist, windows.STATUS_OBJECT_NAME_NOT_FOUND: fs.ErrNotExist,
		windows.ERROR_ALREADY_EXISTS: fs.ErrExist, windows.STATUS_OBJECT_NAME_COLLISION: fs.ErrExist, windows.ERROR_SHARING_VIOLATION: fs.ErrPermission,
		windows.ERROR_PRIVILEGE_NOT_HELD: fs.ErrPermission, windows.STATUS_FILE_IS_A_DIRECTORY: EISDIR, windows.STATUS_NOT_A_DIRECTORY: ENOTDIR,
		windows.STATUS_DIRECTORY_NOT_EMPTY: ENOTEMPTY, windows.ERROR_INVALID_NAME: EINVAL,
	} {
		if got := asUnix(err); !errors.Is(got, want) || got.Error() == "" {
			t.Errorf("%v became %v, want %v", err, got, want)
		}
	}
	if asUnix(nil) != nil || asUnix(errors.ErrUnsupported) != errors.ErrUnsupported {
		t.Error("an error that is none of Windows changed")
	}
}
