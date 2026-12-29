package safefs

import (
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const users = "*S-1-5-32-545"

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %q: %v\n%s", args, err, out)
	}
}

// folder is an empty folder of the account, on Windows and for sch.
func folder(t *testing.T) (string, *trust.Resolver, *trust.Handle) {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "sch-test-")
	if err != nil {
		t.Fatal(err)
	}
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	h, err := r.OpenDir(unix.FromNative(dir), trust.User(unix.Geteuid()))
	if err != nil {
		t.Fatalf("a folder in the profile is refused: %v", err)
	}
	t.Cleanup(func() { h.Close(); r.Close(); os.RemoveAll(dir) })
	return dir, r, h
}

var own = Options{UID: unix.Self, GID: -1, Mode: 0o600, InPlace: true}

func names(t *testing.T, dir string) string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func TestWriteReplaceRestoreRemove(t *testing.T) {
	dir, _, h := folder(t)
	at := filepath.Join(dir, "f")
	read := func() string { b, _ := os.ReadFile(at); return string(b) }

	dry := own
	dry.DryRun = true
	if out, err := CreateOrReplace(h, "f", []byte("one\n"), dry); err != nil || out != Created || names(t, dir) != "" {
		t.Fatalf("dry run: %v %v, folder has %q", out, err, names(t, dir))
	}
	for _, want := range []Outcome{Created, Unchanged} {
		if out, err := CreateOrReplace(h, "f", []byte("one\n"), own); err != nil || out != want || read() != "one\n" {
			t.Fatalf("write: %v %v, want %v; file %q", out, err, want, read())
		}
	}
	// A file of the person's is not replaced, one of sch's is.
	if out, err := CreateOrReplace(h, "f", []byte("two\n"), own); err == nil {
		t.Fatalf("a foreign file was replaced: %v", out)
	}
	one := sha256.Sum256([]byte("one\n"))
	next := own
	next.Prev = &one
	if out, err := CreateOrReplace(h, "f", []byte("two\n"), next); err != nil || out != Replaced || read() != "two\n" {
		t.Fatalf("replace: %v %v, file %q", out, err, read())
	}

	backup, err := CopyBeside(h, "f")
	if err != nil || !IsBackupName("f", backup) || strings.Contains(backup, ":") {
		t.Fatalf("CopyBeside: %q %v", backup, err)
	}
	if again, found, err := CopyBesideDedup(h, "f"); err != nil || !found || again != backup {
		t.Errorf("CopyBesideDedup: %q %v %v, want %q", again, found, err, backup)
	}
	two := sha256.Sum256([]byte("two\n"))
	next.Prev = &two
	if _, err := CreateOrReplace(h, "f", []byte("three\n"), next); err != nil {
		t.Fatal(err)
	}
	three := sha256.Sum256([]byte("three\n"))
	next.Prev = &three
	if _, err := RestoreBackup(h, "f", backup, two, 1<<20, next); err != nil || read() != "two\n" {
		t.Errorf("RestoreBackup: %v, file %q", err, read())
	}
	next.Prev = &one
	if _, err := RemoveFile(h, "f", next); err == nil {
		t.Error("RemoveFile removed a file that somebody changed")
	}
	next.Prev = &two
	if out, err := RemoveFile(h, "f", next); err != nil || out != Removed {
		t.Errorf("RemoveFile: %v %v", out, err)
	}
	if left := names(t, dir); left != "" && left != backup {
		t.Errorf("left behind: %q", left)
	}
}

func TestFolders(t *testing.T) {
	dir, _, h := folder(t)
	o := own
	o.Mode = 0o700
	for _, want := range []Outcome{Created, Unchanged} {
		if out, err := EnsureDir(h, "d", o); err != nil || out != want {
			t.Fatalf("EnsureDir: %v %v, want %v", out, err, want)
		}
	}
	d, err := h.OpenDirAt("d")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateOrReplace(d, "f", []byte("x"), own); err != nil {
		t.Fatal(err)
	}
	if out, err := RemoveEmptyDir(h, "d", own); err == nil && out == Removed {
		t.Error("a full folder was removed")
	}
	sum := sha256.Sum256([]byte("x"))
	o = own
	o.Prev = &sum
	if _, err := RemoveFile(d, "f", o); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if out, err := RemoveEmptyDir(h, "d", own); err != nil || out != Removed {
		t.Errorf("RemoveEmptyDir: %v %v", out, err)
	}
	if left := names(t, dir); left != "" {
		t.Errorf("left behind: %q", left)
	}
}

// A person who let a program of another account read a file finds it so later.
func TestReplaceKeepsAccessList(t *testing.T) {
	dir, _, h := folder(t)
	at := filepath.Join(dir, "f")
	if err := os.WriteFile(at, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	icacls(t, at, "/grant", "*S-1-5-19:R") // LOCAL SERVICE
	one := sha256.Sum256([]byte("one"))
	o := own
	o.Mode, o.Prev = 0o644, &one
	if _, err := CreateOrReplace(h, "f", []byte("two"), o); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("icacls", at, "/save", filepath.Join(dir, "list")).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	list, _ := os.ReadFile(filepath.Join(dir, "list"))
	if text := strings.ReplaceAll(string(list), "\x00", ""); !strings.Contains(text, ";;;LS)") {
		t.Errorf("the entry for LOCAL SERVICE is gone: %s", text)
	}
}

// Never through a link, and never into a folder that others can change.
func TestRefusals(t *testing.T) {
	dir, r, h := folder(t)
	if err := os.MkdirAll(filepath.Join(dir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, `real\f`), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, `real\f`), filepath.Join(dir, "link")); err != nil {
		t.Logf("this account may make no symbolic link: %v", err)
	} else {
		sum := sha256.Sum256([]byte("x"))
		o := own
		o.Prev = &sum
		if out, err := CreateOrReplace(h, "link", []byte("y"), o); err == nil {
			t.Errorf("wrote through a link: %v", out)
		}
		if out, err := RemoveFile(h, "link", o); err == nil {
			t.Errorf("removed through a link: %v", out)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, `real\f`)); string(b) != "x" {
			t.Errorf("the file behind the link is %q", b)
		}
	}
	if err := os.Link(filepath.Join(dir, `real\f`), filepath.Join(dir, "second")); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("x"))
	o := own
	o.Prev = &sum
	if out, err := CreateOrReplace(h, "second", []byte("y"), o); err == nil {
		if b, _ := os.ReadFile(filepath.Join(dir, `real\f`)); string(b) != "x" {
			t.Errorf("wrote into a file with a second name: %v", out)
		}
	}
	for name, grant := range map[string]string{"open": users + ":(OI)(CI)M", "adds": users + ":(AD,WD)"} {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		icacls(t, p, "/grant", grant)
		if got, err := r.OpenDir(unix.FromNative(p), trust.User(unix.Self)); err == nil {
			got.Close()
			t.Errorf("%s: a folder that others can change (%s) is accepted", name, grant)
		} else if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: the message does not name the folder as Windows does: %v", name, err)
		}
	}
	// Others may make a junction of such a folder while it is empty, and it stays the account's.
	junction := filepath.Join(dir, "adds", "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, filepath.Join(dir, "real")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got, err := r.OpenDir(unix.FromNative(junction), trust.User(unix.Self)); err != nil {
		t.Errorf("a junction that only the account can change: %v", err)
	} else {
		got.Close()
	}
	icacls(t, junction, "/L", "/grant", users+":(WA)")
	if got, err := r.OpenDir(unix.FromNative(junction), trust.User(unix.Self)); err == nil {
		got.Close()
		t.Error("a junction that others can lead elsewhere is accepted")
	}
	// On the way to an entry, a folder that others may only add to is fine.
	below := filepath.Join(dir, "adds", "mine")
	if err := os.Mkdir(below, 0o700); err != nil {
		t.Fatal(err)
	}
	icacls(t, below, "/inheritance:r", "/grant:r", "*"+sid(t)+":(OI)(CI)F")
	if got, err := r.OpenDir(unix.FromNative(below), trust.User(unix.Self)); err != nil {
		t.Errorf("a private folder in one that others may add to: %v", err)
	} else {
		got.Close()
	}
}

func sid(t *testing.T) string {
	t.Helper()
	s, err := unix.SID()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPlainPlaces(t *testing.T) {
	_, r, h := folder(t)
	// The same folder in another case and through its short name.
	if other, err := r.OpenDir(strings.ToLower(h.Path()[:2])+strings.ToUpper(h.Path()[2:]), trust.User(unix.Self)); err != nil {
		t.Errorf("another case: %v", err)
	} else {
		if other.Path() != h.Path() {
			t.Errorf("another case gives %s, want %s", other.Path(), h.Path())
		}
		other.Close()
	}
	for _, dir := range []string{"/C/Windows/System32", "/C/Program Files", "/C/Users"} {
		if d, err := r.OpenDir(dir, trust.Root()); err != nil {
			t.Errorf("%s: %v", dir, err)
		} else {
			d.Close()
		}
	}
	if _, err := r.OpenDir("/etc", trust.User(unix.Self)); !errors.Is(err, unix.ENOENT) {
		t.Errorf("/etc: %v, want ENOENT", err)
	}
	if bin, err := r.ResolveExec("/C/Windows/System32/cmd.exe", trust.User(unix.Self)); err != nil {
		t.Errorf("cmd.exe: %v", err)
	} else if !strings.EqualFold(bin, "/C/Windows/System32/cmd.exe") {
		t.Errorf("cmd.exe is %s", bin)
	}
	if _, err := r.ResolveExec("/C/Windows/System32/drivers/etc/hosts", trust.User(unix.Self)); err == nil {
		t.Error("a text file is accepted as a program")
	}
}

// The mark of an apply that did not come to its end: made, found, and taken away
// only by the run that made it.
func TestPendingMark(t *testing.T) {
	dir, _, h := folder(t)
	if err := CheckPending(h); err != nil {
		t.Fatalf("a folder without the mark: %v", err)
	}
	done, err := BeginApply(h, unix.Self)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPending(h); err == nil || !strings.Contains(err.Error(), "unfinished apply") {
		t.Errorf("the mark is not found: %v", err)
	}
	if _, err := BeginApply(h, unix.Self); err == nil {
		t.Error("a second run began over the mark of the first")
	}
	mark := filepath.Join(dir, ApplyPending)
	first, err := os.ReadFile(mark)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mark, []byte("of another run\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := done(); err == nil {
		t.Error("the mark of another run was taken away")
	}
	if err := os.WriteFile(mark, first, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := done(); err != nil {
		t.Errorf("the own mark stays: %v", err)
	}
	if left := names(t, dir); strings.Contains(left, "sch") {
		t.Errorf("left: %s", left)
	}
}
