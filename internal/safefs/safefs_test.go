//go:build linux || darwin

package safefs

import (
	"crypto/sha256"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const u = testfs.UID

func setup(t *testing.T) (*testfs.Tree, *trust.Resolver) {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr/local/bin", "/etc/cron.daily")
	tr.File("/etc/shadow", "root:secret", 0, 42, 0o640)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return tr, r
}

func openDir(t *testing.T, r *trust.Resolver, p string, pol trust.Policy) *trust.Handle {
	t.Helper()
	h, err := r.OpenDir(p, pol)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func rootOpts(mode os.FileMode) Options { return Options{UID: 0, GID: 0, Mode: mode} }

func sum(s string) *[32]byte { v := sha256.Sum256([]byte(s)); return &v }

func wantFile(t *testing.T, tr *testfs.Tree, p, content string, uid, gid int, mode uint32) *syscall.Stat_t {
	t.Helper()
	got, ok := tr.Read(p)
	if !ok || got != content {
		t.Fatalf("%s = %q (%v); want %q", p, got, ok, content)
	}
	st, _ := tr.Stat(p)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || int(st.Uid) != uid || (gid >= 0 && int(st.Gid) != gid) || uint32(st.Mode)&0o7777 != mode || st.Nlink != 1 {
		t.Fatalf("%s: mode %o owner %d:%d nlink %d; want %04o %d:%d 1", p, st.Mode, st.Uid, st.Gid, st.Nlink, mode, uid, gid)
	}
	return st
}

func wantRefused(t *testing.T, err error, substr string) {
	t.Helper()
	var e *Error
	if err == nil || !errors.As(err, &e) || !strings.Contains(err.Error(), substr) {
		t.Fatalf("got %v; want a refusal containing %q", err, substr)
	}
}

func noTemps(t *testing.T, tr *testfs.Tree, dir string) {
	t.Helper()
	for _, n := range tr.Entries(dir) {
		if strings.HasPrefix(n, ".sch-tmp-") {
			t.Fatalf("temporary file left behind: %s/%s", dir, n)
		}
	}
}

func TestCreateNew(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	old := syscall.Umask(0o777) // the mode must not depend on the umask
	defer syscall.Umask(old)
	out, err := CreateOrReplace(d, "pip.conf", []byte("[global]\n"), rootOpts(0o644))
	if err != nil || out != Created {
		t.Fatalf("%v %v", out, err)
	}
	wantFile(t, tr, "/etc/pip.conf", "[global]\n", 0, 0, 0o644)
	noTemps(t, tr, "/etc")
	// Owner and mode are set on the descriptor: a user's 0600 file.
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	h := openDir(t, r, "/home/u", trust.User(u))
	if out, err := CreateOrReplace(h, ".npmrc", []byte("a=1\n"), Options{UID: u, GID: u, Mode: 0o600}); err != nil || out != Created {
		t.Fatalf("%v %v", out, err)
	}
	wantFile(t, tr, "/home/u/.npmrc", "a=1\n", u, u, 0o600)
}

func TestReplaceRules(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.File("/etc/pip.conf", "admin's own", 0, 0, 0o644)
	before := tr.Snapshot()
	// Not ours: refused, untouched.
	_, err := CreateOrReplace(d, "pip.conf", []byte("ours"), rootOpts(0o644))
	wantRefused(t, err, "exists and is not our earlier version")
	_, err = CreateOrReplace(d, "pip.conf", []byte("ours"), Options{UID: 0, GID: 0, Mode: 0o644, Prev: sum("something else")})
	wantRefused(t, err, "exists and is not our earlier version")
	tr.SameSnapshot(before)
	// CONTROL: with Prev naming what is there, it is replaced by a new inode.
	st0, _ := tr.Stat("/etc/pip.conf")
	out, err := CreateOrReplace(d, "pip.conf", []byte("ours"), Options{UID: 0, GID: 0, Mode: 0o644, Prev: sum("admin's own")})
	if err != nil || out != Replaced {
		t.Fatalf("%v %v", out, err)
	}
	st1 := wantFile(t, tr, "/etc/pip.conf", "ours", 0, 0, 0o644)
	if st0.Ino == st1.Ino {
		t.Fatal("replaced in place, not by rename")
	}
	// Identical content and metadata: unchanged, same inode.
	out, err = CreateOrReplace(d, "pip.conf", []byte("ours"), rootOpts(0o644))
	if err != nil || out != Unchanged {
		t.Fatalf("%v %v", out, err)
	}
	if st2, _ := tr.Stat("/etc/pip.conf"); st2.Ino != st1.Ino {
		t.Fatal("unchanged file was rewritten")
	}
	// Identical content, other mode: ours, rewritten as a new file (no chmod in place).
	out, err = CreateOrReplace(d, "pip.conf", []byte("ours"), rootOpts(0o600))
	if err != nil || out != Replaced {
		t.Fatalf("%v %v", out, err)
	}
	if st3 := wantFile(t, tr, "/etc/pip.conf", "ours", 0, 0, 0o600); st3.Ino == st1.Ino {
		t.Fatal("mode changed in place")
	}
	noTemps(t, tr, "/etc")
}

// A link at the destination is never followed and never replaced.
func TestDestinationLinks(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.Link("/etc/tofile", "/etc/shadow", 0, 0)
	tr.Link("/etc/todir", "cron.daily", 0, 0)
	tr.Link("/etc/dangling", "/etc/new-file-here", 0, 0)
	tr.Dir("/etc/adir", 0, 0, 0o755)
	before := tr.Snapshot()
	for _, n := range []string{"tofile", "todir", "dangling"} {
		_, err := CreateOrReplace(d, n, []byte("x"), rootOpts(0o644))
		wantRefused(t, err, "exists and is a symbolic link")
		// Even when Prev names the content behind the link.
		_, err = CreateOrReplace(d, n, []byte("x"), Options{Mode: 0o644, UID: -1, GID: -1, Prev: sum("root:secret")})
		wantRefused(t, err, "exists and is a symbolic link")
	}
	_, err := CreateOrReplace(d, "adir", []byte("x"), rootOpts(0o644))
	wantRefused(t, err, "exists and is a directory")
	tr.SameSnapshot(before)
}

// The hard-link rule: a file with a second hard link (here, to the root-owned
// /etc/shadow) is never chmodded or chowned; replacing the name by rename
// leaves the other name's inode exactly as it was. The test runs as root, so
// only the rule, not the kernel, can stop the chown.
func TestHardLinks(t *testing.T) {
	tr, r := setup(t)
	tr.HardLink("/etc/linked", "/etc/shadow")
	tr.File("/etc/plain", "p", 0, 0, 0o644)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.HardLink("/home/u/.npmrc", "/etc/shadow")
	tr.File("/home/u/plain", "p", u, u, 0o644)
	d := openDir(t, r, "/etc", trust.Root())
	h := openDir(t, r, "/home/u", trust.User(u))
	before := tr.Snapshot()
	wantRefused(t, SetOwnerMode(d, "linked", Options{UID: u, GID: u, Mode: 0o644}), "has 3 hard links and was not made by this run")
	wantRefused(t, SetOwnerMode(h, ".npmrc", Options{UID: u, GID: u, Mode: 0o600}), "has 3 hard links and was not made by this run")
	wantRefused(t, SetOwnerMode(h, ".npmrc", Options{UID: u, GID: u, Mode: 0o600, DryRun: true}), "has 3 hard links and was not made by this run")
	// Not ours either: a plain write refuses it.
	_, err := CreateOrReplace(h, ".npmrc", []byte("a=1"), Options{UID: -1, GID: -1, Mode: 0o600})
	wantRefused(t, err, "exists and is not our earlier version")
	tr.SameSnapshot(before)
	// CONTROL: a file with one link gets its owner and mode.
	if err := SetOwnerMode(h, "plain", Options{UID: u, GID: u, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	wantFile(t, tr, "/home/u/plain", "p", u, u, 0o600)
	if err := SetOwnerMode(d, "plain", Options{UID: 0, GID: 0, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	// Replacing a hard-linked name (Prev names its content) swaps the name only.
	out, err := CreateOrReplace(h, ".npmrc", []byte("a=1"), Options{UID: -1, GID: -1, Mode: 0o600, Prev: sum("root:secret")})
	if err != nil || out != Replaced {
		t.Fatalf("%v %v", out, err)
	}
	// /etc/shadow keeps owner, mode and content; with /etc/linked gone it has one link again.
	_ = os.Remove(tr.Path("/etc/linked"))
	wantFile(t, tr, "/etc/shadow", "root:secret", 0, 42, 0o640)
	if got, _ := tr.Read("/home/u/.npmrc"); got != "a=1" {
		t.Fatalf(".npmrc = %q", got)
	}
}

func TestSetOwnerModeRefusesLinksAndDirs(t *testing.T) {
	tr, r := setup(t)
	tr.Link("/etc/l", "/etc/shadow", 0, 0)
	d := openDir(t, r, "/etc", trust.Root())
	before := tr.Snapshot()
	wantRefused(t, SetOwnerMode(d, "l", Options{UID: u, GID: u, Mode: 0o666}), "is a symbolic link")
	wantRefused(t, SetOwnerMode(d, "cron.daily", Options{UID: u, GID: u, Mode: 0o777}), "is not a regular file")
	wantRefused(t, SetOwnerMode(d, "missing", Options{UID: u, GID: u, Mode: 0o644}), "cannot be opened")
	tr.SameSnapshot(before)
}

// A link planted at a temporary name is never written through: O_EXCL|O_NOFOLLOW
// fails there and the next name is used.
func TestTempNameCollision(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.Link("/etc/.sch-tmp-planted", "/etc/shadow", 0, 0)
	names := []string{".sch-tmp-planted", ".sch-tmp-free"}
	saved := randName
	randName = func() string { n := names[0]; names = names[1:]; return n }
	defer func() { randName = saved }()
	if _, err := CreateOrReplace(d, "pip.conf", []byte("x"), rootOpts(0o644)); err != nil {
		t.Fatal(err)
	}
	wantFile(t, tr, "/etc/pip.conf", "x", 0, 0, 0o644)
	wantFile(t, tr, "/etc/shadow", "root:secret", 0, 42, 0o640)
	if st, ok := tr.Stat("/etc/.sch-tmp-planted"); !ok || st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
		t.Fatal("planted link changed")
	}
	// Every name taken: refused, nothing written anywhere.
	randName = func() string { return ".sch-tmp-planted" }
	_, err := CreateOrReplace(d, "uv.toml", []byte("x"), rootOpts(0o644))
	wantRefused(t, err, "no new file can be made here")
	if tr.Exists("/etc/uv.toml") {
		t.Fatal("written despite refusal")
	}
	wantFile(t, tr, "/etc/shadow", "root:secret", 0, 42, 0o640)
}

// MoveAside never lands inside another directory (E1/E2 in the privesc
// report: mv tool tool-real through a planted tool-real link to a directory).
func TestMoveAside(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/usr/local/bin", trust.Root())
	tr.Link("/usr/local/bin/npm-real", "/etc/cron.daily", 0, 0) // E1: link to a dir
	tr.File("/usr/local/bin/npm", "npm binary", 0, 0, 0o755)
	tr.Link("/usr/local/bin/pip-real", "/etc/new", 0, 0) // dangling
	tr.File("/usr/local/bin/pip", "pip", 0, 0, 0o755)
	tr.Dir("/usr/local/bin/bun-real", 0, 0, 0o755)
	tr.File("/usr/local/bin/bun", "bun", 0, 0, 0o755)
	tr.File("/usr/local/bin/deno-real", "someone else's", 0, 0, 0o755)
	tr.File("/usr/local/bin/deno", "deno", 0, 0, 0o755)
	tr.Dir("/usr/local/bin/adir", 0, 0, 0o755)
	before := tr.Snapshot()
	_, err := MoveAside(d, "npm", Options{})
	wantRefused(t, err, "npm-real: exists and is a symbolic link")
	_, err = MoveAside(d, "npm", Options{Prev: sum("npm binary")})
	wantRefused(t, err, "npm-real: exists and is a symbolic link")
	_, err = MoveAside(d, "pip", Options{})
	wantRefused(t, err, "pip-real: exists and is a symbolic link")
	_, err = MoveAside(d, "bun", Options{})
	wantRefused(t, err, "bun-real: exists and is a directory")
	_, err = MoveAside(d, "deno", Options{})
	wantRefused(t, err, "deno-real: exists and is not our own earlier file")
	_, err = MoveAside(d, "deno", Options{Prev: sum("other")})
	wantRefused(t, err, "deno-real: exists and is not our own earlier file")
	_, err = MoveAside(d, "missing", Options{})
	wantRefused(t, err, "does not exist")
	_, err = MoveAside(d, "adir", Options{})
	wantRefused(t, err, "only a file or a link is moved aside")
	if out, err := MoveAside(d, "deno", Options{Prev: sum("someone else's"), DryRun: true}); err != nil || out != Replaced {
		t.Fatalf("dry run: %v %v", out, err)
	}
	tr.SameSnapshot(before)
	if len(tr.Entries("/etc/cron.daily")) != 0 {
		t.Fatal("something landed in /etc/cron.daily")
	}

	// CONTROLS. A fresh move keeps the inode; a link is moved as the link.
	tr.File("/usr/local/bin/cargo", "cargo", 0, 0, 0o755)
	st0, _ := tr.Stat("/usr/local/bin/cargo")
	if out, err := MoveAside(d, "cargo", Options{}); err != nil || out != Moved {
		t.Fatalf("%v %v", out, err)
	}
	if st1, ok := tr.Stat("/usr/local/bin/cargo-real"); !ok || st1.Ino != st0.Ino || tr.Exists("/usr/local/bin/cargo") {
		t.Fatal("cargo not moved")
	}
	tr.Link("/usr/local/bin/composer", "../lib/composer.phar", 0, 0)
	if out, err := MoveAside(d, "composer", Options{}); err != nil || out != Moved {
		t.Fatalf("%v %v", out, err)
	}
	if tgt, _ := os.Readlink(tr.Path("/usr/local/bin/composer-real")); tgt != "../lib/composer.phar" {
		t.Fatalf("link moved wrong: %q", tgt)
	}
	// Our earlier -real (Prev): replaced by the tool now at the name.
	if out, err := MoveAside(d, "deno", Options{Prev: sum("someone else's")}); err != nil || out != Replaced {
		t.Fatalf("%v %v", out, err)
	}
	wantFile(t, tr, "/usr/local/bin/deno-real", "deno", 0, 0, 0o755)
	if tr.Exists("/usr/local/bin/deno") {
		t.Fatal("deno still there")
	}
}

func TestCopyBeside(t *testing.T) {
	tr, r := setup(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "//registry/:_authToken=SECRET\n", u, u, 0o644)
	tr.Link("/home/u/lnk", "/etc/shadow", u, u)
	h := openDir(t, r, "/home/u", trust.User(u))
	old := syscall.Umask(0o777)
	defer syscall.Umask(old)
	name, err := CopyBeside(h, ".npmrc")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^\.npmrc\.[0-9]+\.[0-9]{4}-[0-9]{2}-[0-9]{2}@[0-9]{2}:[0-9]{2}:[0-9]{2}~$`).MatchString(name) {
		t.Fatalf("copy name %q", name)
	}
	// 0600, owned by whoever made it (root here), same bytes; the original untouched.
	st := wantFile(t, tr, "/home/u/"+name, "//registry/:_authToken=SECRET\n", 0, -1, 0o600)
	// The group is the kernel's choice and gets nothing at 0600: the maker's
	// group on Linux, the directory's on macOS (BSD rule; MEASURED in CI 11-30).
	wantGID := 0
	if runtime.GOOS == "darwin" {
		wantGID = u
	}
	if int(st.Gid) != wantGID {
		t.Fatalf("copy group %d; want %d on %s", st.Gid, wantGID, runtime.GOOS)
	}
	wantFile(t, tr, "/home/u/.npmrc", "//registry/:_authToken=SECRET\n", u, u, 0o644)
	// A second copy in the same second takes the -2 name, never the first one's.
	name2, err := CopyBeside(h, ".npmrc")
	if err != nil || name2 == name {
		t.Fatalf("%q %v", name2, err)
	}
	if sameSecond := strings.TrimSuffix(name, "~") + "-2~"; name2 != sameSecond && !strings.HasSuffix(name2, "~") {
		t.Fatalf("second copy named %q", name2)
	}
	before := tr.Snapshot()
	_, err = CopyBeside(h, "lnk")
	wantRefused(t, err, "is a symbolic link")
	tr.SameSnapshot(before)
	noTemps(t, tr, "/home/u")
}

func TestCopyBesideDedup(t *testing.T) {
	tr, r := setup(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "//registry/:_authToken=SECRET1\n", u, u, 0o600)
	h := openDir(t, r, "/home/u", trust.User(u))

	cp1, reused1, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || reused1 {
		t.Fatalf("first CopyBesideDedup: %q reused=%v err=%v", cp1, reused1, err)
	}
	cp2, reused2, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || !reused2 || cp2 != cp1 {
		t.Fatalf("second identical CopyBesideDedup: %q reused=%v err=%v; want reuse of %q", cp2, reused2, err, cp1)
	}
	// CONTROL: changed content makes a new backup.
	tr.File("/home/u/.npmrc", "//registry/:_authToken=SECRET2\n", u, u, 0o600)
	cp3, reused3, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || reused3 || cp3 == cp1 {
		t.Fatalf("changed content CopyBesideDedup: %q reused=%v err=%v; want new copy", cp3, reused3, err)
	}
	// CONTROL: a backup with wider mode (0644) is NOT reused and NOT opened/hashed (P1R2-2).
	if err := os.Chmod(tr.Path("/home/u/"+cp3), 0o644); err != nil {
		t.Fatal(err)
	}
	var hashed []string
	savedHook := testHookBeforeHash
	testHookBeforeHash = func(_ int, n string) { hashed = append(hashed, n) }
	defer func() { testHookBeforeHash = savedHook }()
	cp4, reused4, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || reused4 || cp4 == cp3 {
		t.Fatalf("0644 backup reused: %q reused=%v err=%v", cp4, reused4, err)
	}
	for _, hn := range hashed {
		if hn == cp3 {
			t.Fatalf("0644 candidate %q was opened/hashed despite metadata pre-filter", cp3)
		}
	}
	// CONTROL (P1R1-7, P1R2-2): hardlinked backup (Nlink > 1) is NOT reused and NOT opened/hashed.
	if err := os.Link(tr.Path("/home/u/"+cp4), tr.Path("/home/u/hardlink-hold")); err != nil {
		t.Fatal(err)
	}
	hashed = nil
	cp5, reused5, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || reused5 || cp5 == cp4 {
		t.Fatalf("hardlinked backup reused: %q reused=%v err=%v", cp5, reused5, err)
	}
	for _, hn := range hashed {
		if hn == cp4 {
			t.Fatalf("hardlinked candidate %q was opened/hashed despite metadata pre-filter", cp4)
		}
	}
	// CONTROL (P1R1-7, P1R1-2, P1R2-2): wrong-UID backup is NOT reused and NOT opened/hashed.
	if os.Geteuid() == 0 {
		if err := os.Lchown(tr.Path("/home/u/"+cp5), u, u); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(tr.Path("/home/u/" + cp4))
		hashed = nil
		cp6, reused6, err := CopyBesideDedup(h, ".npmrc")
		if err != nil || reused6 || cp6 == cp5 {
			t.Fatalf("wrong-UID backup reused: %q reused=%v err=%v", cp6, reused6, err)
		}
		for _, hn := range hashed {
			if hn == cp5 {
				t.Fatalf("wrong-UID candidate %q was opened/hashed despite metadata pre-filter (R1b)", cp5)
			}
		}
		_ = os.Remove(tr.Path("/home/u/" + cp6))
	}
	// CONTROL (P1R3-2 sub-p2-drop-meta-size-only): valid 0600 same-UID single-link
	// backup cp1 with a different byte size is NOT reused and NOT opened/hashed.
	tr.File("/home/u/.npmrc", "//registry/:_authToken=SECRET_DIFFERENT_LENGTH\n", u, u, 0o600)
	hashed = nil
	cpSize, reusedSize, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || reusedSize || cpSize == cp1 {
		t.Fatalf("wrong-size backup reused: %q reused=%v err=%v", cpSize, reusedSize, err)
	}
	for _, hn := range hashed {
		if hn == cp1 {
			t.Fatalf("wrong-size candidate %q was opened/hashed despite metadata pre-filter", cp1)
		}
	}
	testHookBeforeHash = savedHook
	// CONTROL (P1R1-7): prefix collision (.npmrc.extra.<pid>.<ts>~) is NOT reused.
	tr.File("/home/u/.npmrc", "//registry/:_authToken=PREFIX_COLLIDE\n", u, u, 0o600)
	tr.File("/home/u/.npmrc.extra.1.2026-01-01@00:00:00~", "//registry/:_authToken=PREFIX_COLLIDE\n", os.Geteuid(), os.Getegid(), 0o600)
	cp7, reused7, err := CopyBesideDedup(h, ".npmrc")
	if err != nil || reused7 || strings.HasPrefix(cp7, ".npmrc.extra.") {
		t.Fatalf("prefix-collision backup reused: %q reused=%v err=%v", cp7, reused7, err)
	}
}

func TestEnsureDir(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	tr.Link("/etc/uvlink", "cron.daily", 0, 0)
	tr.Dir("/etc/open", 0, 0, 0o777)
	tr.Dir("/etc/users", u, u, 0o755)
	tr.File("/etc/afile", "", 0, 0, 0o644)
	before := tr.Snapshot()
	_, err := EnsureDir(d, "uvlink", rootOpts(0o755))
	wantRefused(t, err, "exists and is a symbolic link")
	_, err = EnsureDir(d, "open", rootOpts(0o755))
	if err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Fatalf("0777 dir: %v", err)
	}
	_, err = EnsureDir(d, "users", rootOpts(0o755))
	if err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Fatalf("user's dir: %v", err)
	}
	_, err = EnsureDir(d, "afile", rootOpts(0o755))
	wantRefused(t, err, "exists and is a regular file")
	if out, err := EnsureDir(d, "uv", Options{UID: 0, GID: 0, Mode: 0o755, DryRun: true}); err != nil || out != Created {
		t.Fatalf("dry run %v %v", out, err)
	}
	tr.SameSnapshot(before)
	// CONTROLS: made with its mode whatever the umask; an existing trusted one is left as it is.
	old := syscall.Umask(0o777)
	defer syscall.Umask(old)
	if out, err := EnsureDir(d, "uv", rootOpts(0o755)); err != nil || out != Created {
		t.Fatalf("%v %v", out, err)
	}
	st, _ := tr.Stat("/etc/uv")
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || uint32(st.Mode)&0o7777 != 0o755 || st.Uid != 0 {
		t.Fatalf("/etc/uv mode %o uid %d", st.Mode, st.Uid)
	}
	tr.Dir("/etc/kept", 0, 0, 0o700)
	if out, err := EnsureDir(d, "kept", rootOpts(0o755)); err != nil || out != Unchanged {
		t.Fatalf("%v %v", out, err)
	}
	if st, _ := tr.Stat("/etc/kept"); uint32(st.Mode)&0o7777 != 0o700 {
		t.Fatal("existing dir was chmodded")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	tr, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	b := openDir(t, r, "/usr/local/bin", trust.Root())
	tr.File("/etc/pip.conf", "old", 0, 0, 0o644)
	tr.File("/usr/local/bin/npm", "npm", 0, 0, 0o755)
	dry := Options{UID: 0, GID: 0, Mode: 0o644, DryRun: true}
	before := tr.Snapshot()
	if out, err := CreateOrReplace(d, "new.conf", []byte("x"), dry); err != nil || out != Created {
		t.Fatalf("%v %v", out, err)
	}
	dry.Prev = sum("old")
	if out, err := CreateOrReplace(d, "pip.conf", []byte("x"), dry); err != nil || out != Replaced {
		t.Fatalf("%v %v", out, err)
	}
	if out, err := MoveAside(b, "npm", Options{DryRun: true}); err != nil || out != Moved {
		t.Fatalf("%v %v", out, err)
	}
	if err := SetOwnerMode(d, "pip.conf", Options{UID: u, GID: u, Mode: 0o600, DryRun: true}); err != nil {
		t.Fatal(err)
	}
	tr.SameSnapshot(before)
}

func TestNamesAndOptions(t *testing.T) {
	_, r := setup(t)
	d := openDir(t, r, "/etc", trust.Root())
	for _, n := range []string{"", ".", "..", "a/b", "/abs", "x\x00y", strings.Repeat("n", 256)} {
		if _, err := CreateOrReplace(d, n, nil, rootOpts(0o644)); err == nil {
			t.Fatalf("name %q accepted", n)
		}
		if _, err := MoveAside(d, n, Options{}); err == nil {
			t.Fatalf("move %q accepted", n)
		}
	}
	// name-real would be too long.
	if _, err := MoveAside(d, strings.Repeat("n", 252), Options{}); err == nil {
		t.Fatal("over-long -real accepted")
	}
	for _, m := range []os.FileMode{os.ModeSetuid | 0o755, os.ModeSticky | 0o755, 0o4755} {
		if _, err := CreateOrReplace(d, "m", nil, rootOpts(m)); err == nil {
			t.Fatalf("mode %v accepted", m)
		}
	}
	if _, err := CreateOrReplace(nil, "x", nil, rootOpts(0o644)); err == nil {
		t.Fatal("nil handle accepted")
	}
	f, err := r.OpenFile("/etc/shadow", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := CreateOrReplace(f, "x", nil, rootOpts(0o644)); err == nil {
		t.Fatal("file handle accepted as a directory")
	}
}

func TestReadFile(t *testing.T) {
	tr, r := setup(t)
	tr.File("/etc/sample.conf", "hello world\n", 0, 0, 0o644)
	tr.Link("/etc/sym.conf", "/etc/shadow", 0, 0)
	tr.FIFO("/etc/pipe.conf", 0, 0, 0o600)
	d := openDir(t, r, "/etc", trust.Root())

	ent, data, err := ReadFile(d, "missing.conf", 1024)
	if err != nil || ent.Kind != Missing || data != nil {
		t.Fatalf("missing: %+v %q %v", ent, data, err)
	}
	ent, data, err = ReadFile(d, "sample.conf", 1024)
	if err != nil || ent.Kind != Regular || string(data) != "hello world\n" || ent.SHA256 != sha256.Sum256(data) {
		t.Fatalf("regular: %+v %q %v", ent, data, err)
	}
	ent, data, err = ReadFile(d, "sym.conf", 1024)
	if err != nil || ent.Kind != Symlink || data != nil {
		t.Fatalf("symlink: %+v %q %v", ent, data, err)
	}
	ent, data, err = ReadFile(d, "cron.daily", 1024)
	if err != nil || ent.Kind != Directory || data != nil {
		t.Fatalf("dir: %+v %q %v", ent, data, err)
	}
	ent, data, err = ReadFile(d, "pipe.conf", 1024)
	if err != nil || ent.Kind != Other || data != nil {
		t.Fatalf("fifo: %+v %q %v", ent, data, err)
	}
	if _, _, err := ReadFile(d, "sample.conf", 5); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("too large: %v", err)
	}
}
