//go:build linux || darwin

package root

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// R4-1 (review 4's TestPoC4LockHardLinkDoS, inverted): a hard link to .lock
// made from a directory outside the trusted tree does not block root-apply.
// On macOS any account on the same volume can make one (no
// protected_hardlinks); root makes it here, standing in for that account (the
// inode state, nlink 2, is the same). Root writes, chmods and chowns nothing
// through the link.
func TestLockOutsideHardLinkDoesNotBlock(t *testing.T) {
	tr, ex := hostTree(t)
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "created", "updated")
	userDir := filepath.Join(filepath.Dir(tr.Root), "userdir") // same filesystem as the tree
	if err := os.Mkdir(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(userDir, testfs.UID, testfs.UserGID); err != nil {
		t.Fatal(err)
	}
	ext := filepath.Join(userDir, "x")
	if err := os.Link(tr.Path(lockAbs), ext); err != nil {
		t.Fatal(err)
	}
	st0, _ := tr.Stat(lockAbs)
	if st0.Nlink != 2 { // CONTROL: the outside link is really there
		t.Fatalf("setup: nlink %d", st0.Nlink)
	}
	for i := 0; i < 2; i++ {
		os.Remove(tr.Path(envLayerPath))
		want(t, ex.Apply(context.Background(), o, Facts{}), "created", "unchanged", "updated")
	}
	st1, _ := tr.Stat(lockAbs)
	if st1.Nlink != 2 || st1.Mode != st0.Mode || st1.Uid != 0 || st1.Gid != 0 || st1.Size != 0 || st1.Ino != st0.Ino {
		t.Fatalf("the lock file changed: before %+v after %+v", st0, st1)
	}
}

// Review 4's TestPoC4LockPreplanted: what root does with entries already at
// .lock (only root can put them there: the directory is root 0755 and judged
// before the open).
func TestLockPreplanted(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	setup := func(t *testing.T) (*testfs.Tree, *Executor) {
		tr, ex := hostTree(t)
		tr.Dir(RecordDir, 0, 0, 0o755)
		return tr, ex
	}
	t.Run("dangling symlink: refused, target never created", func(t *testing.T) {
		tr, ex := setup(t)
		// Relative, so even a regression that follows it stays in the fake
		// root (rule 2.5): RecordDir is three levels below "/".
		if strings.Count(RecordDir, "/") != 3 {
			t.Fatalf("setup: %s is not three levels deep", RecordDir)
		}
		tr.Link(lockAbs, "../../../etc/created-by-root", 0, 0)
		want(t, ex.Apply(context.Background(), o, Facts{}), "refused:the lock file:", "refused:the lock file:", "refused:the lock file:")
		if tr.Exists("/etc/created-by-root") {
			t.Fatal("root created the link target")
		}
	})
	t.Run("FIFO: refused as not a regular file, no hang", func(t *testing.T) {
		tr, ex := setup(t)
		tr.FIFO(lockAbs, 0, 0, 0o600)
		done := make(chan []string, 1)
		go func() { done <- outcomes(ex.Apply(context.Background(), o, Facts{})) }()
		select {
		case got := <-done:
			if !strings.Contains(got[0], "the lock file") || !strings.Contains(got[0], "is not a regular file") {
				t.Fatalf("FIFO: %q", got)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("root-apply hung on a FIFO at .lock")
		}
	})
	t.Run("directory: refused", func(t *testing.T) {
		tr, ex := setup(t)
		tr.Dir(lockAbs, 0, 0, 0o700)
		want(t, ex.Apply(context.Background(), o, Facts{}), "refused:the lock file", "refused:the lock file", "refused:the lock file")
	})
	t.Run("hard link to a root file: judged by that file, never changed", func(t *testing.T) {
		tr, ex := setup(t)
		before, _ := tr.Read("/etc/shadow")
		tr.HardLink(lockAbs, "/etc/shadow") // root:42 0640: refused for its group
		m0 := mtime(t, tr, "/etc/shadow")
		want(t, ex.Apply(context.Background(), o, Facts{}), "refused:unexpected owner or mode (uid 0, gid 42, mode 0640)", "refused:unexpected owner or mode", "refused:unexpected owner or mode")
		if got := ownerOf(t, tr, "/etc/shadow"); got != (owner{0o640, 0, 42}) || !mtime(t, tr, "/etc/shadow").Equal(m0) {
			t.Fatalf("the hard-linked file was changed: %+v", got)
		}
		if err := os.Chmod(tr.Path("/etc/shadow"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(tr.Path("/etc/shadow"), 0, 0); err != nil {
			t.Fatal(err)
		}
		m1 := mtime(t, tr, "/etc/shadow")
		// 0:0 0600: root locks that inode and writes nothing through it.
		want(t, ex.Apply(context.Background(), o, Facts{}), "created", "created", "updated")
		after, _ := tr.Read("/etc/shadow")
		if got := ownerOf(t, tr, "/etc/shadow"); after != before || got != (owner{0o600, 0, 0}) || !mtime(t, tr, "/etc/shadow").Equal(m1) {
			t.Fatalf("the hard-linked file changed: %+v %q", got, after)
		}
	})
	t.Run("existing content kept (no O_TRUNC), accepted", func(t *testing.T) {
		tr, ex := setup(t)
		tr.File(lockAbs, "KEEP", 0, 0, 0o600)
		want(t, ex.Apply(context.Background(), o, Facts{}), "created", "created", "updated")
		if c, _ := tr.Read(lockAbs); c != "KEEP" {
			t.Fatalf("lock content changed to %q", c)
		}
	})
	for _, c := range []struct {
		name          string
		uid, gid, mod int
	}{{"uid 1000 owner", 1000, 0, 0o600}, {"gid 1000", 0, 1000, 0o600}, {"0640", 0, 0, 0o640}, {"0604", 0, 0, 0o604}, {"0610", 0, 0, 0o610}} {
		t.Run("refused: "+c.name, func(t *testing.T) {
			tr, ex := setup(t)
			tr.File(lockAbs, "", c.uid, c.gid, uint32(c.mod))
			before := tr.Snapshot()
			want(t, ex.Apply(context.Background(), o, Facts{}), "refused:has an unexpected owner or mode", "refused:has an unexpected owner or mode", "refused:has an unexpected owner or mode")
			tr.SameSnapshot(before) // an existing lock file is never repaired
		})
	}
}

// Review 4's TestPoC4LockIsExclusive (L10): a shared lock held on .lock (what
// two runs would both take if lock() used LOCK_SH) still blocks root-apply.
func TestLockIsExclusive(t *testing.T) {
	tr, ex := hostTree(t)
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "created", "updated")
	fd, err := unix.Open(tr.Path(lockAbs), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	os.Remove(tr.Path(envLayerPath))
	want(t, ex.Apply(context.Background(), o, Facts{}), "refused:another sch root-apply is running", "refused:another sch root-apply is running", "refused:another sch root-apply is running")
	unix.Close(fd) // CONTROL
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "unchanged", "updated")
}

// I4-c: a lock file root creates is 0:0 0600 whatever the umask and the
// process's group (sudo -g), so a later run does not refuse it.
func TestLockOwnerAndModeSetOnCreate(t *testing.T) {
	tr, ex := hostTree(t)
	old := syscall.Umask(0o277)
	defer syscall.Umask(old)
	if err := syscall.Setegid(testfs.UserGID); err != nil {
		t.Fatal(err)
	}
	rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{})
	if err := syscall.Setegid(0); err != nil {
		t.Fatal(err)
	}
	want(t, rs, "created", "created", "updated")
	if got := ownerOf(t, tr, lockAbs); got != (owner{0o600, 0, 0}) {
		t.Fatalf("lock file %+v; want 0600 0:0", got)
	}
	syscall.Umask(old)
	os.Remove(tr.Path(envLayerPath))
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}), "created", "unchanged", "updated")
}

// I3-b: a run with no step makes neither the record directory nor .lock, and
// leaves a damaged record as it is (reported, not rewritten).
func TestZeroStepRunWritesNothing(t *testing.T) {
	tr, ex := hostTree(t)
	before := tr.Snapshot()
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48}, Facts{}), "unchanged")
	tr.SameSnapshot(before)
	tr.Dir(RecordDir, 0, 0, 0o755)
	tr.File(recordAbs, "{not json", 0, 0, 0o644)
	before = tr.Snapshot()
	rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48}, Facts{})
	want(t, rs, "unchanged")
	if !strings.Contains(rs[0].Detail, "cannot be parsed") {
		t.Fatalf("the damaged record went unreported: %+v", rs)
	}
	tr.SameSnapshot(before)
	// A nonempty apply must also preserve unreadable history.
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}), "refused:cannot be parsed", "refused:cannot be parsed", "refused:cannot be parsed")
	tr.SameSnapshot(before)
	// Control: the same steps on a fresh installation write both.
	if err := os.Remove(tr.Path(recordAbs)); err != nil {
		t.Fatal(err)
	}
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}), "created", "created", "updated")
	if !tr.Exists(lockAbs) || readRecord(t, tr).Schema != rootRecordSchema {
		t.Fatal("CONTROL: a run with a step wrote no lock file or record")
	}
}

// Review 4's TestPoC4DryRunRecordResolves (L13, I3-b): a dry run does not read
// a record reached through a root link that leaves the allowlisted directory.
func TestDryRunRecordResolves(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs("/srv/fake/supply-chain-hardening")
	tr.File("/srv/fake/supply-chain-hardening/record.json", `{"schema":"sch.root-record/v1","files":{}}`, 0, 0, 0o644)
	os.Remove(tr.Path(recordParent))
	tr.Link(recordParent, "/srv/fake", 0, 0)
	ex.DryRun = true
	rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48}, Facts{})
	if len(rs) != 1 || !strings.Contains(rs[0].Detail, "resolves to /srv/fake/supply-chain-hardening") {
		t.Fatalf("dry run read the record through a link out of the allowlisted directory: %+v", rs)
	}
	// CONTROL: the same record where it belongs is read without complaint.
	os.Remove(tr.Path(recordParent))
	tr.Dirs(RecordDir)
	tr.File(recordAbs, `{"schema":"sch.root-record/v1","files":{}}`, 0, 0, 0o644)
	if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48}, Facts{}); len(rs) != 1 || rs[0].Detail != "" {
		t.Fatalf("CONTROL: %+v", rs)
	}
}

// Decision 13: root makes RecordDir, never a missing parent.
func TestRecordParentNeverMade(t *testing.T) {
	tr, ex := hostTree(t)
	os.Remove(tr.Path(recordParent))
	before := tr.Snapshot()
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}),
		"refused:the record directory", "refused:the record directory", "refused:the record directory")
	tr.SameSnapshot(before)
}

// I5-b (Decision 13): exercise walking /var -> private/var to reach RecordDir
// on macOS CI using DefaultAllowlist(), and verify the alias logic + negative
// controls on Linux as well.
func TestRecordDirThroughDarwinVarAlias(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc/profile.d", "/private"+recordParent)
	tr.Link("/var", "private/var", 0, 0)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	allow := DefaultAllowlist()
	if runtime.GOOS != "darwin" {
		allow.Aliases = map[string]string{"/var": "/private/var"}
	}
	ex := &Executor{Resolver: r, Allow: allow}
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}), "created", "created", "updated")
	if !tr.Exists("/private"+RecordDir+"/"+RecordName) || !tr.Exists("/private"+RecordDir+"/"+LockName) {
		t.Fatalf("record and lock were not created under /private%s", RecordDir)
	}
	// CONTROL: without the /var alias, walking /var -> private/var is refused.
	noAlias := DefaultAllowlist()
	noAlias.Aliases = nil
	exNo := &Executor{Resolver: r, Allow: noAlias}
	want(t, exNo.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}),
		"refused:resolves to /private"+recordParent, "refused:resolves to /private"+recordParent, "refused:resolves to /private"+recordParent)
	// Non-root /var link is refused even with the alias.
	os.Remove(tr.Path("/var"))
	tr.Link("/var", "private/var", testfs.UID, testfs.UserGID)
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}),
		"refused:link not owned by root", "refused:link not owned by root", "refused:link not owned by root")
}

// I6-a: openLock error-cleanup path closes the newly created fd and unlinks
// .lock if Fchown or Fchmod fails, leaving no half-initialised lock file behind.
func TestOpenLockErrorCleanup(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failHook func(fd *int) func()
		wantErr  string
	}{
		{
			name: "fchown fails",
			failHook: func(gotFD *int) func() {
				saved := lockFchown
				lockFchown = func(fd, uid, gid int) error {
					*gotFD = fd
					return unix.EPERM
				}
				return func() { lockFchown = saved }
			},
			wantErr: "its owner cannot be set",
		},
		{
			name: "fchmod fails",
			failHook: func(gotFD *int) func() {
				saved := lockFchmod
				lockFchmod = func(fd int, mode uint32) error {
					*gotFD = fd
					return unix.EPERM
				}
				return func() { lockFchmod = saved }
			},
			wantErr: "its mode cannot be set",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.Dir(RecordDir, 0, 0, 0o755)
			d, err := ex.Resolver.OpenDir(RecordDir, trust.Root())
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			gotFD := -1
			restore := tc.failHook(&gotFD)
			defer restore()
			fd, err := openLock(d.Fd())
			if err == nil || fd != -1 || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("openLock = (%d, %v); want (-1, %q)", fd, err, tc.wantErr)
			}
			if gotFD < 0 {
				t.Fatal("hook was never invoked")
			}
			// Verify the created file was unlinked.
			if tr.Exists(lockAbs) {
				t.Fatalf("%s left behind after error", lockAbs)
			}
			// Verify the descriptor was closed (Fstat must fail with EBADF).
			var st unix.Stat_t
			if ferr := unix.Fstat(gotFD, &st); ferr != unix.EBADF {
				t.Fatalf("fd %d still open after openLock error: fstat err=%v", gotFD, ferr)
			}
		})
	}
}

// mtime is a fake-root path's modification time.
func mtime(t *testing.T, tr *testfs.Tree, p string) time.Time {
	t.Helper()
	fi, err := os.Lstat(tr.Path(p))
	if err != nil {
		t.Fatal(err)
	}
	return fi.ModTime()
}

// S3C2R2-8: root's dry run (the check sch apply runs, through sudo, before the
// user half writes) refuses while another run holds the lock, so the user half
// writes nothing; review 2 measured the user half written and every root step
// refused by the real run. The dry run makes nothing: with no record
// directory, it is not made. CONTROL: the lock released, the same dry run
// passes.
func TestDryRunSeesHeldLock(t *testing.T) {
	tr, ex := hostTree(t)
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	dry := &Executor{Resolver: ex.Resolver, Allow: ex.Allow, DryRun: true}
	before := tr.Snapshot()
	want(t, dry.Apply(context.Background(), o, Facts{}), "would create", "would create", "would update")
	tr.SameSnapshot(before)
	unlock, err := ex.lock()
	if err != nil {
		t.Fatal(err)
	}
	before = tr.Snapshot()
	rs := dry.Apply(context.Background(), o, Facts{})
	want(t, rs, "refused:another sch root-apply is running", "refused:another sch root-apply is running", "refused:another sch root-apply is running")
	tr.SameSnapshot(before)
	unlock() // CONTROL
	want(t, dry.Apply(context.Background(), o, Facts{}), "would create", "would create", "would update")
}
