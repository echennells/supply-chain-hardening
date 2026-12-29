//go:build linux || darwin

package safefs

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

func withHooks(t *testing.T) {
	t.Cleanup(func() {
		testHookAfterWrite, testHookRename, testHookAfterMkdir, testHookBeforeHash = nil, nil, nil, nil
		testHookBeforeRead = nil
	})
}

// S2: the temporary file is 0600 while it holds the content, before its final
// mode is set (a secret-bearing file is never readable by others mid-write).
func TestTempFileIsPrivateWhileWritten(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	d := openDir(t, r, "/etc", trust.Root())
	old := syscall.Umask(0) // even with no umask at all
	defer syscall.Umask(old)
	seen := false
	testHookAfterWrite = func(dirfd int, tmp string, fd int) {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode&0o7777 != 0o600 || st.Size == 0 {
			t.Errorf("temporary file mode %o size %d while holding content; want 0600", st.Mode&0o7777, st.Size)
		}
		seen = true
	}
	if _, err := CreateOrReplace(d, "npmrc", []byte("//r/:_authToken=SECRET"), rootOpts(0o644)); err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("hook not called")
	}
	wantFile(t, tr, "/etc/npmrc", "//r/:_authToken=SECRET", 0, 0, 0o644)
}

// S3: our new file that gained a hard link before its owner and mode are set
// is refused (the other link could name anything).
func TestNewFileThatGainedALinkIsRefused(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	d := openDir(t, r, "/etc", trust.Root())
	testHookAfterWrite = func(dirfd int, tmp string, fd int) {
		if err := unix.Linkat(dirfd, tmp, dirfd, "grabbed", 0); err != nil {
			t.Fatal(err)
		}
	}
	_, err := CreateOrReplace(d, "pip.conf", []byte("x"), rootOpts(0o644))
	wantRefused(t, err, "our new file has 2 links")
	if tr.Exists("/etc/pip.conf") {
		t.Fatal("written anyway")
	}
	if st, _ := tr.Stat("/etc/grabbed"); uint32(st.Mode)&0o777 != 0o600 {
		t.Fatalf("the other link's mode was changed to %o", st.Mode&0o777)
	}
}

// S1: a name that appears between the check and the rename is never replaced.
func TestNameThatAppearsIsNotReplaced(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	d := openDir(t, r, "/etc", trust.Root())
	testHookAfterWrite = func(dirfd int, tmp string, fd int) {
		os.WriteFile(tr.Path("/etc/pip.conf"), []byte("someone else's"), 0o644)
	}
	_, err := CreateOrReplace(d, "pip.conf", []byte("ours"), rootOpts(0o644))
	wantRefused(t, err, "appeared while the new file was written")
	if got, _ := tr.Read("/etc/pip.conf"); got != "someone else's" {
		t.Fatalf("replaced: %q", got)
	}
	noTemps(t, tr, "/etc")
}

// I6: EnsureDir changes only the empty directory it just made; a link or a
// non-empty directory swapped in is refused, and its target left alone.
func TestEnsureDirChangesOnlyItsNewDirectory(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.Dir("/etc/victim", 0, 0, 0o700)
	testHookAfterMkdir = func(dirfd int, name string) {
		unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
		unix.Symlinkat("victim", dirfd, name)
	}
	_, err := EnsureDir(d, "uv", rootOpts(0o755))
	wantRefused(t, err, "changed right after it was made")
	if st, _ := tr.Stat("/etc/victim"); uint32(st.Mode)&0o7777 != 0o700 {
		t.Fatal("the link's target was chmodded")
	}
	testHookAfterMkdir = func(dirfd int, name string) {
		os.WriteFile(tr.Path("/etc/containers/planted"), nil, 0o644)
	}
	_, err = EnsureDir(d, "containers", rootOpts(0o755))
	wantRefused(t, err, "is not the empty directory just made")
	if st, _ := tr.Stat("/etc/containers"); uint32(st.Mode)&0o7777 != 0o700 {
		t.Fatal("a non-empty directory was chmodded")
	}
	// A failure after it was made (here the new directory became 0777)
	// removes it.
	testHookAfterMkdir = func(dirfd int, name string) {
		syscall.Chmod(tr.Path("/etc/"+name), 0o777)
	}
	_, err = EnsureDir(d, "opened", rootOpts(0o755))
	if err == nil || !strings.Contains(err.Error(), "writable by others") || tr.Exists("/etc/opened") {
		t.Fatalf("%v; still there: %v", err, tr.Exists("/etc/opened"))
	}
	// CONTROL
	testHookAfterMkdir = nil
	if _, err := EnsureDir(d, "fine", rootOpts(0o755)); err != nil {
		t.Fatal(err)
	}
}

// Decision 5: a user's own file that cannot be renamed over (a bind mount,
// EBUSY) is written in place after a 0600 copy; a new name on a filesystem
// without rename-without-replace is taken with a hard link. Root (no InPlace)
// is refused with the reason.
func TestInPlaceFallbackForTheUsersOwnFiles(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "old", u, u, 0o600)
	h := openDir(t, r, "/home/u", trust.User(u))
	st0, _ := tr.Stat("/home/u/.npmrc")
	testHookRename = func(replace bool) error {
		if replace {
			return unix.EBUSY
		}
		return errNoExclusiveRename
	}
	userOpts := Options{UID: -1, GID: -1, Mode: 0o600, Prev: sum("old")}
	// Root's way: refused, unchanged.
	_, err := CreateOrReplace(h, ".npmrc", []byte("new"), userOpts)
	wantRefused(t, err, "cannot be renamed over (a mount point")
	wantFile(t, tr, "/home/u/.npmrc", "old", u, u, 0o600)
	_, err = CreateOrReplace(h, ".yarnrc.yml", []byte("y"), Options{UID: -1, GID: -1, Mode: 0o644})
	if err == nil || !errors.Is(err, errNoExclusiveRename) {
		t.Fatalf("no RENAME_NOREPLACE: %v", err)
	}
	// The user's way.
	userOpts.InPlace = true
	if out, err := CreateOrReplace(h, ".npmrc", []byte("new"), userOpts); err != nil || out != Replaced {
		t.Fatalf("%v %v", out, err)
	}
	st1 := wantFile(t, tr, "/home/u/.npmrc", "new", u, u, 0o600)
	if st1.Ino != st0.Ino {
		t.Fatal("not written in place")
	}
	for _, n := range tr.Entries("/home/u") {
		if strings.HasPrefix(n, ".npmrc.") {
			t.Fatalf("copy %s kept after a complete write", n)
		}
	}
	if out, err := CreateOrReplace(h, ".yarnrc.yml", []byte("y"), Options{UID: -1, GID: -1, Mode: 0o644, InPlace: true}); err != nil || out != Created {
		t.Fatalf("%v %v", out, err)
	}
	wantFile(t, tr, "/home/u/.yarnrc.yml", "y", 0, -1, 0o644) // group: the maker's (Linux) or the directory's (macOS)
	noTemps(t, tr, "/home/u")
}

// I5: temporary files an interrupted run left are swept; nothing else is.
func TestSweepTemps(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.File("/etc/.sch-tmp-0123456789abcdef", "left behind", 0, 0, 0o644)
	tr.File("/etc/.sch-tmp-aaaaaaaaaaaaaaaa", "linked", 0, 0, 0o600)
	tr.HardLink("/etc/keep-link", "/etc/.sch-tmp-aaaaaaaaaaaaaaaa")
	tr.File("/etc/.sch-tmp-bbbbbbbbbbbbbbbb", "a user's", u, u, 0o600)
	tr.Link("/etc/.sch-tmp-cccccccccccccccc", "/etc/shadow", 0, 0)
	tr.File("/etc/.sch-tmp-short", "", 0, 0, 0o600)
	tr.File("/etc/pip.conf", "", 0, 0, 0o644)
	removed, err := SweepTemps(d)
	if err != nil || len(removed) != 1 || removed[0] != ".sch-tmp-0123456789abcdef" {
		t.Fatalf("removed %v %v", removed, err)
	}
	for _, p := range []string{"/etc/.sch-tmp-aaaaaaaaaaaaaaaa", "/etc/.sch-tmp-bbbbbbbbbbbbbbbb", "/etc/.sch-tmp-cccccccccccccccc", "/etc/.sch-tmp-short", "/etc/pip.conf", "/etc/shadow"} {
		if !tr.Exists(p) {
			t.Fatalf("%s removed", p)
		}
	}
}

// I8 support: MoveBack undoes MoveAside, and never replaces the name.
func TestMoveBack(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/usr/local/bin", trust.Root())
	tr.File("/usr/local/bin/npm", "npm", 0, 0, 0o755)
	if _, err := MoveAside(d, "npm", Options{}); err != nil {
		t.Fatal(err)
	}
	if err := MoveBack(d, "npm"); err != nil {
		t.Fatal(err)
	}
	wantFile(t, tr, "/usr/local/bin/npm", "npm", 0, 0, 0o755)
	tr.File("/usr/local/bin/npm-real", "other", 0, 0, 0o755)
	if err := MoveBack(d, "npm"); err == nil {
		t.Fatal("MoveBack replaced an existing name")
	}
	wantFile(t, tr, "/usr/local/bin/npm", "npm", 0, 0, 0o755)
}

// M25: an in-place write goes only into the file that was inspected; a file
// swapped in at the name meanwhile is refused and left as it is.
func TestInPlaceWritesOnlyTheInspectedFile(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "old", u, u, 0o600)
	tr.File("/home/u/swap", "SWAPPED", u, u, 0o600)
	h := openDir(t, r, "/home/u", trust.User(u))
	testHookRename = func(replace bool) error {
		os.Rename(tr.Path("/home/u/swap"), tr.Path("/home/u/.npmrc"))
		return unix.EBUSY
	}
	_, err := CreateOrReplace(h, ".npmrc", []byte("new"), Options{UID: -1, GID: -1, Mode: 0o600, Prev: sum("old"), InPlace: true})
	wantRefused(t, err, "changed before it could be written in place")
	if c, _ := tr.Read("/home/u/.npmrc"); c != "SWAPPED" {
		t.Fatalf("the swapped-in file was written: %q", c)
	}
}

// M26: the in-place fallback for a new name takes it with link(2), which never
// replaces: a file that appears at the name meanwhile is left as it is.
func TestInPlaceNewNameNeverReplaces(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	h := openDir(t, r, "/home/u", trust.User(u))
	testHookRename = func(replace bool) error {
		os.WriteFile(tr.Path("/home/u/.yarnrc.yml"), []byte("someone else's"), 0o644)
		return errNoExclusiveRename
	}
	_, err := CreateOrReplace(h, ".yarnrc.yml", []byte("ours"), Options{UID: -1, GID: -1, Mode: 0o644, InPlace: true})
	wantRefused(t, err, "appeared while the new file was written")
	if c, _ := tr.Read("/home/u/.yarnrc.yml"); c != "someone else's" {
		t.Fatalf("replaced: %q", c)
	}
	noTemps(t, tr, "/home/u")
}

// rS4: the hash that decides "ours" is the inspected file's: a file swapped in
// between the lstat and the hash (here one holding our earlier content) is
// refused, not taken as ours.
func TestHashIsTheInspectedFiles(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.File("/etc/pip.conf", "ADMIN", 0, 0, 0o644)
	tr.File("/etc/ours", "OURS", 0, 0, 0o644)
	testHookBeforeHash = func(dirfd int, name string) {
		if name == "pip.conf" {
			os.Rename(tr.Path("/etc/ours"), tr.Path("/etc/pip.conf"))
		}
	}
	_, err := CreateOrReplace(d, "pip.conf", []byte("NEW"), Options{UID: 0, GID: 0, Mode: 0o644, Prev: sum("OURS")})
	wantRefused(t, err, "changed while being examined")
	if c, _ := tr.Read("/etc/pip.conf"); c != "OURS" {
		t.Fatalf("pip.conf = %q", c)
	}
}

// I5-a: CopyBeside uses UTC so $TZ never chooses a file root opens (a FIFO in
// TZ previously blocked CopyBeside in a fresh process before time.Local cached).
func TestCopyBesideIgnoresTZ(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cfg"), []byte("secret=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "tz.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperCopyBesideTZ$")
	cmd.Env = append(os.Environ(), "TZ="+fifo, "SCH_TEST_TZ_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CopyBeside with TZ=%s failed (ctx=%v): %v\n%s", fifo, ctx.Err(), err, out)
	}
}

func TestHelperCopyBesideTZ(t *testing.T) {
	dir := os.Getenv("SCH_TEST_TZ_DIR")
	if dir == "" {
		t.Skip("helper only")
	}
	r, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := trust.Root()
	if uid := os.Geteuid(); uid != 0 {
		p = trust.User(uid)
	}
	h, err := r.OpenDir("/", p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := CopyBeside(h, "cfg"); err != nil {
		t.Fatalf("CopyBeside: %v", err)
	}
}

// S3C2-8 (Z20): ReadFile returns the bytes of the file it examined. Another
// regular file renamed over it between its lstat and its open (here a 0600
// one holding a token) is refused, not read: the caller judged the first
// file's owner and mode, not this one's. CONTROL: a read with the hook doing
// nothing returns the file.
func TestReadFileRefusesAFileSwappedIn(t *testing.T) {
	tr, r := setup(t)
	withHooks(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.File("/etc/npmrc", "ours\n", 0, 0, 0o644)
	tr.File("/etc/other", "//r/:_authToken=SECRET\n", 0, 0, 0o600)
	testHookBeforeRead = func(dirfd int, name string) {
		if name == "npmrc" {
			os.Rename(tr.Path("/etc/other"), tr.Path("/etc/npmrc"))
		}
	}
	_, b, err := ReadFile(d, "npmrc", 1<<20)
	wantRefused(t, err, "changed while being examined")
	if b != nil {
		t.Fatalf("read %q", b)
	}
	// CONTROL
	testHookBeforeRead = func(int, string) {}
	tr.File("/etc/pip.conf", "[global]\n", 0, 0, 0o644)
	e, b, err := ReadFile(d, "pip.conf", 1<<20)
	if err != nil || e.Kind != Regular || string(b) != "[global]\n" {
		t.Fatalf("CONTROL: %v %+v %q", err, e, b)
	}
}
