//go:build linux

package root

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 17's exception is for root's own per-user files when root is the
// caller (trust.RootCaller). Root's system half does not have it: every
// lookup in this package names trust.Root(). Review 2 of v3/env-fixes
// (EF2-1): with those lookups given the caller's policy, every test passed.
//
// The parent builds three hosts and re-runs this test as root of a new user
// namespace (testfs.RunInUserNamespace). In "a" every directory the system
// half uses is root's, setgid and group-writable, with a group outside the
// namespace's id map: the shape the caller's exception accepts. In "b" only
// the .config directory of root's home is. "c" is the same host with
// ordinary directories: the control.
func TestSystemHalfRefusesAGroupOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	const name = "TestSystemHalfRefusesAGroupOutsideTheIDMap"
	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		const r0 = testfs.NSRoot
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		host := func(top string, gid int, mode, homeMode uint32) {
			for _, d := range []string{"", "/etc", "/usr", "/usr/local", "/var", "/var/lib"} {
				tr.Dir(top+d, r0, r0, 0o755)
			}
			for _, d := range []string{"/etc", "/etc/profile.d", "/usr/local/bin"} {
				tr.Dir(top+d, r0, gid, mode)
			}
			tr.File(top+"/usr/local/bin/npm", "#!/bin/sh\n", r0, r0, 0o755)
			tr.Dir(top+RootHome, r0, gid, homeMode)
			tr.Dir(top+RootHome+"/.config", r0, gid, homeMode)
			tr.Dir(top+RootHome+"/.config/composer", r0, r0, 0o755)
		}
		host("/a", testfs.NSOutside, 0o2775, 0o2770)
		tr.Dir("/a"+RecordDir, r0, testfs.NSOutside, 0o2775)
		host("/b", r0, 0o755, 0o700)
		if err := os.Lchown(tr.Path("/b"+RootHome+"/.config"), r0, testfs.NSOutside); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Chmod(tr.Path("/b"+RootHome+"/.config"), syscall.S_ISGID|0o770); err != nil {
			t.Fatal(err)
		}
		host("/c", r0, 0o755, 0o700)
		before := tr.Snapshot()
		out, err := testfs.RunInUserNamespace(t, name, "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "--- PASS: "+name) {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		// Nothing was written, and no directory's group changed: only this
		// namespace has a number for it.
		tr.SameSnapshot(before)
		for _, d := range []string{"/a/etc", "/a/usr/local/bin", "/a" + RootHome, "/a" + RecordDir, "/b" + RootHome + "/.config"} {
			var st syscall.Stat_t
			if err := syscall.Stat(tr.Path(d), &st); err != nil || st.Uid != r0 || st.Gid != testfs.NSOutside {
				t.Errorf("after the run %s is %d:%d (%v); want %d:%d", d, st.Uid, st.Gid, err, r0, testfs.NSOutside)
			}
		}
		return
	}

	open := func(top string) *trust.Resolver {
		t.Helper()
		r, err := trust.Open(root + top)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return r
	}
	noSelf := func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}
	dryRun := func(r *trust.Resolver) (Facts, []report.Result) {
		f := Gather(r, DefaultAllowlist(), noSelf)
		f.Now = fixedTestNow
		ex := &Executor{Resolver: r, Allow: DefaultAllowlist(), DryRun: true}
		return f, ex.Apply(context.Background(), o, f)
	}

	// CONTROL: on ordinary directories the system half finds the tool and
	// root's home, and refuses nothing.
	f, rs := dryRun(open("/c"))
	if len(f.Tools) != 1 || !f.HasRootHome || !f.RootHasConfigComposer {
		t.Fatalf("CONTROL on ordinary directories: tools %v, root home %v, its composer directory %v", f.Tools, f.HasRootHome, f.RootHasConfigComposer)
	}
	if len(rs) < 3 || report.AnyRefused(rs) {
		t.Fatalf("CONTROL on ordinary directories: %d results, refused %v: %+v", len(rs), report.AnyRefused(rs), rs)
	}

	ra := open("/a")
	for _, dir := range []string{"/etc", "/usr/local/bin", RootHome, RecordDir} {
		// CONTROL: the caller's exception does accept this directory, so
		// what keeps the system half out of it is the policy it names.
		h, err := ra.OpenDir(dir, trust.RootCaller())
		if err != nil {
			t.Fatalf("CONTROL: root as the caller does not accept %s: %v", dir, err)
		}
		h.Close()
		if h, err := ra.OpenDir(dir, trust.Root()); err == nil {
			h.Close()
			t.Errorf("root's plain policy accepts %s", dir)
		} else if !strings.Contains(err.Error(), "writable by group") {
			t.Errorf("%s: %v; want writable by group", dir, err)
		}
	}
	f, rs = dryRun(ra)
	if len(f.Tools) != 0 {
		t.Errorf("a tool was found in a group-writable directory: %v", f.Tools)
	}
	if f.HasRootHome {
		t.Errorf("a group-writable root home was accepted")
	}
	if len(rs) < 3 {
		t.Fatalf("%d results: %+v", len(rs), rs)
	}
	for _, r := range rs[:len(rs)-1] {
		if r.Outcome != report.Refused || !strings.Contains(r.Detail, "writable by group") {
			t.Errorf("%s %s: %s %q; want refused, writable by group", r.Op, r.Dest, r.Outcome, r.Detail)
		}
	}
	if rec := rs[len(rs)-1]; rec.Dest != RecordDir+"/"+RecordName || !strings.Contains(rec.Detail, "writable by group") {
		t.Errorf("the record: %s %s %q; want its directory refused, writable by group", rec.Dest, rec.Outcome, rec.Detail)
	}
	ex := &Executor{Resolver: ra, Allow: DefaultAllowlist()}
	for _, r := range ex.Apply(context.Background(), o, f) {
		if report.Changes(r.Outcome) {
			t.Errorf("applied: %s %s %s %q", r.Op, r.Dest, r.Outcome, r.Detail)
		}
	}

	rb := open("/b")
	h, err := rb.OpenDir(RootHome+"/.config", trust.RootCaller())
	if err != nil {
		t.Fatalf("CONTROL: root as the caller does not accept %s/.config: %v", RootHome, err)
	}
	h.Close()
	f = Gather(rb, DefaultAllowlist(), noSelf)
	if !f.HasRootHome {
		t.Fatalf("CONTROL: root's ordinary home was not found")
	}
	if f.RootHasConfigComposer {
		t.Errorf("root's home was looked into through a group-writable .config")
	}
}
