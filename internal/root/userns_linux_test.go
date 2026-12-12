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

// keptCases are the files of TestSystemMergeHandsBackNoGroupFromOutsideTheIDMap:
// an npmrc or an environment file with a token, owned by root, with a group
// that is outside the namespace's id map ("out"), one that has a number there
// ("in", gid 42: the control) or the namespace's own 65534 ("nog").
func keptCases() (names []string, mode map[string]uint32, group map[string]string) {
	mode, group = map[string]uint32{}, map[string]string{}
	for _, g := range []string{"out", "in", "nog"} {
		for _, m := range []uint32{0o600, 0o640, 0o644, 0o660, 0o664, 0o604, 0o440, 0o444, 0o400, 0o060, 0o064} {
			for _, kind := range []string{"n", "e"} {
				if kind == "e" && m != 0o640 && m != 0o644 && m != 0o660 {
					continue
				}
				name := fmt.Sprintf("%s-%s-%04o", kind, g, m)
				names = append(names, name)
				mode[name], group[name] = m, g
			}
		}
	}
	return names, mode, group
}

// unreadableToNSRoot: root of a user namespace cannot read its own file when
// the owner bits deny it and the file's group is outside the id map. It has
// no capability over an inode with an id the namespace has no number for
// (MEASURED here: "permission denied"). The merge is refused and the file is
// left as it was.
func unreadableToNSRoot(group string, mode uint32) bool { return group == "out" && mode&0o400 == 0 }

// Root's merge keeps the old file's group by its number. In a user namespace
// a group outside the id map reads as the overflow id (65534), and handing
// that number back to the kernel sets the namespace's own group 65534, whose
// members then have the old group's access. MEASURED on b35617e: a system
// npmrc root:<outside> 0640 with a token became readable to them (review 2 of
// v3/env-fixes, EF2-3).
//
// The parent makes the files and asks the kernel, per account, who can read
// each (testfs.Readers), before and after the child, root of a new user
// namespace, has merged them. The parent's ids tell the groups apart; the
// child's cannot.
func TestSystemMergeHandsBackNoGroupFromOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	const name = "TestSystemMergeHandsBackNoGroupFromOutsideTheIDMap"
	const tok = "KEPT_GROUP_TOKEN"
	names, modes, groups := keptCases()
	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		const r0 = testfs.NSRoot
		gid := map[string]int{"out": testfs.NSOutside, "in": r0 + 42, "nog": testfs.NSNobody}
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/etc", r0, r0, 0o755)
		tr.Dir("/etc/m", r0, r0, 0o755)
		var paths []string
		for i, n := range names {
			content := fmt.Sprintf("//corp.example/:_authToken=%s%d\n", tok, i)
			if n[0] == 'e' {
				content = fmt.Sprintf("CORP_TOKEN=%s%d\n", tok, i)
			} else if i%2 == 1 {
				content += "ignore-scripts=false\n" // a removal: the 0600 copy too
			}
			tr.File("/etc/m/"+n, content, r0, gid[groups[n]], modes[n])
			paths = append(paths, tr.Path("/etc/m/"+n))
		}
		accts := []testfs.Account{
			{Name: "in the namespace's group 65534", UID: r0 + 2001, GID: r0 + 2001, Groups: []uint32{testfs.NSNobody}},
			{Name: "in the namespace's group 42", UID: r0 + 2002, GID: r0 + 2002, Groups: []uint32{r0 + 42}},
			{Name: "in the namespace's group 0", UID: r0 + 2003, GID: r0 + 2003, Groups: []uint32{r0}},
			{Name: "in no group", UID: r0 + 2004, GID: r0 + 2004, Groups: []uint32{}},
			{Name: "in the outside group", UID: r0 + 2005, GID: r0 + 2005, Groups: []uint32{testfs.NSOutside}},
		}
		before := testfs.Readers(t, "TestReadersChild", accts, paths)
		// CONTROL: the question can be answered both ways before the merge.
		if b := before["in the namespace's group 65534"]; !strings.Contains(b, "0") || !strings.Contains(b, "1") {
			t.Fatalf("CONTROL: before the merge the namespace's group 65534 reads %q; want some files and not others", b)
		}
		out, err := testfs.RunInUserNamespace(t, name, "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "--- PASS: "+name) {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		after := testfs.Readers(t, "TestReadersChild", accts, paths)
		for i, n := range names {
			if b, _ := tr.Read("/etc/m/" + n); !strings.Contains(b, fmt.Sprintf("%s%d\n", tok, i)) {
				t.Errorf("%s: the token was not kept", n)
			}
			st, _ := tr.Stat("/etc/m/" + n)
			perm := uint32(st.Mode) & 0o7777
			for _, a := range accts {
				if before[a.Name][i] == '0' && after[a.Name][i] == '1' {
					t.Errorf("%s: %04o group %d -> %04o %d:%d: now readable by an account %s", n, modes[n], gid[groups[n]], perm, st.Uid, st.Gid, a.Name)
				}
			}
			// What root's modes grant of the old file's (0644, less anything
			// the old file did not grant), and that less what the group and
			// others did not both have.
			kept := uint32(0o644) & modes[n]
			both := (kept >> 3) & kept & 0o007
			narrowed := kept&^0o077 | both<<3 | both
			switch {
			case unreadableToNSRoot(groups[n], modes[n]):
				if int(st.Uid) != r0 || int(st.Gid) != testfs.NSOutside || perm != modes[n] {
					t.Errorf("%s: now %04o %d:%d; want it left as it was, %04o %d:%d", n, perm, st.Uid, st.Gid, modes[n], r0, testfs.NSOutside)
				}
			case groups[n] == "in":
				// CONTROL: a group that has a number stays, with its bits.
				if int(st.Uid) != r0 || int(st.Gid) != r0+42 || perm != kept {
					t.Errorf("CONTROL %s: now %04o %d:%d; want %04o %d:%d (its group and its bits stay)", n, perm, st.Uid, st.Gid, kept, r0, r0+42)
				}
			default:
				if groups[n] == "out" && int(st.Gid) == testfs.NSNobody {
					t.Errorf("%s: the file was given the namespace's own group 65534", n)
				}
				if int(st.Uid) != r0 || int(st.Gid) != r0 || perm != narrowed {
					t.Errorf("%s: now %04o %d:%d; want %04o %d:%d (root's, and only what group and others both had)", n, perm, st.Uid, st.Gid, narrowed, r0, r0)
				}
			}
		}
		var copies []string
		for _, n := range tr.Entries("/etc/m") {
			if strings.HasSuffix(n, "~") {
				copies = append(copies, tr.Path("/etc/m/"+n))
			}
		}
		if len(copies) == 0 {
			t.Error("CONTROL: no 0600 copy was made")
		}
		for who, got := range testfs.Readers(t, "TestReadersChild", accts, copies) {
			if strings.Contains(got, "1") {
				t.Errorf("a 0600 copy is readable by an account %s", who)
			}
		}
		return
	}

	// The child, root of the namespace.
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := &Executor{Resolver: r, Allow: DefaultAllowlist()}
	h, err := r.OpenDir("/etc/m", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	steps, err := compute(Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	var npmStep, envStep step
	for _, s := range steps {
		switch s.dest {
		case "/etc/npmrc":
			npmStep = s
		case "/etc/environment":
			envStep = s
		}
	}
	if npmStep.op != OpMergeNpmrc || envStep.op != OpMergeEnv {
		t.Fatalf("steps not found: %q %q", npmStep.op, envStep.op)
	}
	// How the three groups read here: the outside one cannot be told from
	// the namespace's own 65534.
	for _, c := range []struct {
		file string
		gid  uint32
	}{{"n-out-0640", 65534}, {"n-nog-0640", 65534}, {"n-in-0640", 42}} {
		var st syscall.Stat_t
		if err := syscall.Stat(root+"/etc/m/"+c.file, &st); err != nil || st.Uid != 0 || st.Gid != c.gid {
			t.Fatalf("%s reads %d:%d here (%v); want 0:%d", c.file, st.Uid, st.Gid, err, c.gid)
		}
	}
	rec := newRecord()
	for run := 1; run <= 2; run++ {
		for _, n := range names {
			s := npmStep
			if n[0] == 'e' {
				s = envStep
			}
			s.dest = "/etc/m/" + n
			var res report.Result
			if n[0] == 'e' {
				res = e.mergeEnv(h, n, s, Options{}, &rec)
			} else {
				res = e.mergeNpmrc(h, n, s, &rec)
			}
			switch {
			case unreadableToNSRoot(groups[n], modes[n]):
				if res.Outcome != report.Refused || !strings.Contains(res.Detail, "cannot be opened") {
					t.Errorf("run %d %s: %s %q; want refused, cannot be opened", run, n, res.Outcome, res.Detail)
				}
			case res.Outcome == report.Refused:
				t.Errorf("run %d %s: refused: %s", run, n, res.Detail)
			case run == 2 && res.Outcome != "unchanged":
				t.Errorf("run 2 %s: %s %s; want unchanged", n, res.Outcome, res.Detail)
			}
			if strings.Contains(res.Detail, tok) {
				t.Errorf("%s: the secret is in the detail", n)
			}
		}
	}
}
