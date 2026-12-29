//go:build linux

package plan

// S3C2R2-4, the user half: uid 1000 (groups 1000 and 2000) merges an npmrc of
// every mode it can read and of every group (its own, a supplementary one,
// one it is not in, 0), with the step modes of a user-owned npm global
// config (0644) and of ~/.npmrc (0600), and in a setgid directory of a group
// it is not in. Nobody may read the new file who could not read the old one,
// asked of the kernel per account (review 2's matrix). The mode bits missed a
// file whose group was denied and others allowed (0604 of group 3000: given
// the user's group, group 3000's members read it as others), a file someone
// else owns whose owner bits deny that owner, and an ACL.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

func TestReadersChild(t *testing.T) { testfs.ReadersChild(t) }

// TestHelperMergeList runs as uid 1000: it merges each "<dest>:<step mode>"
// line of the file args[1] in the tree args[0].
func TestHelperMergeList(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(args[1])
	if err != nil {
		t.Fatal(err)
	}
	owner := userOwner
	if len(args) > 2 && args[2] == "own" {
		owner = &Owner{UID: os.Getuid(), GID: os.Getgid()}
	}
	var steps []Step
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		dest, mode, _ := strings.Cut(l, ":")
		steps = append(steps, Step{Op: MergeNpmrc, Dest: dest, Owner: owner, Mode: mode, Reason: "npmrc",
			Content: str("; Managed by ansible-supply-chain-security\nignore-scripts=true\n")})
	}
	ex := &Executor{Resolver: r, Policy: trust.User(os.Getuid()), UID: os.Getuid(), GID: os.Getgid()}
	j, _ := json.Marshal(ex.Apply(&Plan{Schema: Schema, Steps: steps}))
	fmt.Println("RESULTS " + string(j))
}

var userMatrixAccts = []testfs.Account{
	{Name: "g1000", UID: 2004, GID: 2004, Groups: []uint32{1000}},
	{Name: "g2000", UID: 2005, GID: 2005, Groups: []uint32{2000}},
	{Name: "g3000", UID: 2006, GID: 2006, Groups: []uint32{3000}},
	{Name: "other", UID: 2003, GID: 2003, Groups: []uint32{}},
	{Name: "g0", UID: 2007, GID: 2007, Groups: []uint32{0}},
}

func TestUserMergeNeverWidensReaders(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/g", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/n", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/sg", u, 3000, 0o2755) // setgid, a group the user is not in
	type mcase struct {
		dest     string
		mode     uint32
		uid, gid int
		stepMode string
		acl      bool
	}
	var cases []mcase
	for _, gid := range []int{1000, 2000, 3000, 0} {
		for m := uint32(0o400); m <= 0o777; m++ { // the user must read its own file to merge it
			cases = append(cases, mcase{fmt.Sprintf("/home/u/g/n-%d-%04o", gid, m), m, u, gid, "0644", false})
		}
	}
	for _, gid := range []int{1000, 3000} {
		for _, m := range []uint32{0o600, 0o640, 0o644, 0o604, 0o664, 0o660} {
			cases = append(cases, mcase{fmt.Sprintf("/home/u/n/n-%d-%04o", gid, m), m, u, gid, "0600", false})
			cases = append(cases, mcase{fmt.Sprintf("/home/u/sg/n-%d-%04o", gid, m), m, u, gid, "0644", false})
		}
	}
	// Someone else's file the user can read (uid 2003 is the account "other").
	for _, f := range [][2]uint32{{0o044, 1000}, {0o040, 1000}, {0o004, 3000}, {0o444, 1000}, {0o644, 1000}, {0o640, 1000}} {
		cases = append(cases, mcase{fmt.Sprintf("/home/u/g/f-2003-%d-%04o", f[1], f[0]), f[0], 2003, int(f[1]), "0644", false})
	}
	// An ACL: the owning group denied, uid 2003 allowed.
	cases = append(cases, mcase{"/home/u/g/acl-1000-0640", 0o640, u, 1000, "0644", true})
	var paths, list []string
	acl := map[int]bool{}
	for i, c := range cases {
		content := fmt.Sprintf("//r.example/:_authToken=READERS_USER_TOKEN%d\n", i)
		if i%2 == 1 {
			content += "ignore-scripts=false\n"
		}
		tr.File(c.dest, content, c.uid, c.gid, c.mode)
		if c.acl {
			// user::rw-, user:2003:r--, group::---, mask::r--, other::---
			v := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 0xd3, 7, 0, 0, 4, 0, 0, 0, 255, 255, 255, 255, 0x10, 0, 4, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255}
			if err := unix.Setxattr(tr.Path(c.dest), "system.posix_acl_access", v, 0); err != nil {
				t.Logf("%s: no ACL on this filesystem (%v)", c.dest, err)
			} else {
				acl[i] = true
			}
		}
		paths = append(paths, tr.Path(c.dest))
		list = append(list, c.dest+":"+c.stepMode)
	}
	before := testfs.Readers(t, "TestReadersChild", userMatrixAccts, paths)
	lf, err := os.CreateTemp("/tmp", "sch-steps-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(lf.Name())
	lf.WriteString(strings.Join(list, "\n") + "\n")
	lf.Close()
	os.Chmod(lf.Name(), 0o644)
	refusedWhy := func(i int, c mcase) string {
		switch {
		case acl[i]:
			return "has an ACL"
		case c.uid != u && c.mode&0o400 == 0 && c.mode&0o044 != 0:
			return "its owner (uid 2003) may not read it"
		}
		return ""
	}
	for run := 1; run <= 2; run++ {
		out, _ := testfs.RunAsGroups(t, u, testfs.UserGID, []uint32{1000, 2000}, "TestHelperMergeList", tr.Root, lf.Name())
		i := strings.Index(out, "RESULTS ")
		if i < 0 {
			t.Fatalf("merge child: %s", out)
		}
		line, _, _ := strings.Cut(out[i+len("RESULTS "):], "\n")
		var rs []report.Result
		if err := json.Unmarshal([]byte(line), &rs); err != nil || len(rs) != len(cases) {
			t.Fatalf("merge child: %v, %d results for %d cases", err, len(rs), len(cases))
		}
		for k, r := range rs {
			why := refusedWhy(k, cases[k])
			switch {
			case why != "" && (r.Outcome != report.Refused || !strings.Contains(r.Detail, why)):
				t.Errorf("run %d %s: %s %q, want refused (%s)", run, cases[k].dest, r.Outcome, r.Detail, why)
			case why == "" && r.Outcome == report.Refused:
				t.Errorf("run %d %s: refused: %s", run, cases[k].dest, r.Detail)
			case why == "" && run == 2 && r.Outcome != "unchanged":
				t.Errorf("run 2 %s: %s %s", cases[k].dest, r.Outcome, r.Detail)
			}
			if strings.Contains(r.Detail, "READERS_USER_TOKEN") {
				t.Errorf("%s: the secret is in the detail", cases[k].dest)
			}
		}
	}
	after := testfs.Readers(t, "TestReadersChild", userMatrixAccts, paths)
	widened := 0
	for i, c := range cases {
		if b, _ := tr.Read(c.dest); !strings.Contains(b, fmt.Sprintf("READERS_USER_TOKEN%d\n", i)) {
			t.Errorf("%s: token not kept", c.dest)
		}
		var who []string
		for _, a := range userMatrixAccts {
			if before[a.Name][i] == '0' && after[a.Name][i] == '1' {
				who = append(who, a.Name)
			}
		}
		if len(who) > 0 {
			if widened++; widened <= 20 {
				st, _ := tr.Stat(c.dest)
				t.Errorf("%s: %04o %d:%d -> %04o %d:%d; new readers %v", c.dest, c.mode, c.uid, c.gid,
					uint32(st.Mode)&0o7777, st.Uid, st.Gid, who)
			}
		}
	}
	t.Logf("cases %d, ACL cases exercised %d, widened %d", len(cases), len(acl), widened)
	if widened > 0 {
		t.Errorf("%d files became readable by an account that could not read them", widened)
	}
}

// S3C2R3-2: user-half npmrc merge must refuse when the parent directory has a
// default POSIX ACL (which a rewritten 0640 file would inherit and unmask),
// even when the existing file itself carries no access ACL. CONTROL: identical
// file in a sibling dir without a default ACL merges cleanly.
func TestUserMergeRefusesDefaultACLDir(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/dacl", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/nodacl", u, testfs.UserGID, 0o755)
	const tok = "DEFAULT_ACL_USER_TOKEN"
	tr.File("/home/u/dacl/npmrc", "//r.example/:_authToken="+tok+"\n", u, 1000, 0o640)
	tr.File("/home/u/nodacl/npmrc", "//r.example/:_authToken="+tok+"\n", u, 1000, 0o640)
	// user::rw-, user:2003:r--, group::r--, mask::r--, other::---
	dacl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 0xd3, 7, 0, 0, 4, 0, 4, 0, 255, 255, 255, 255,
		0x10, 0, 4, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255}
	if err := unix.Setxattr(tr.Path("/home/u/dacl"), "system.posix_acl_default", dacl, 0); err != nil {
		t.Skipf("no POSIX default ACLs here: %v", err)
	}
	f, err := os.Open(tr.Path("/home/u/dacl/npmrc"))
	if err != nil {
		t.Fatal(err)
	}
	gotACL, err := trust.HasACL(int(f.Fd()))
	f.Close()
	if err != nil || gotACL {
		t.Fatalf("CONTROL: /home/u/dacl/npmrc unexpectedly has access ACL: %v %v", gotACL, err)
	}
	paths := []string{tr.Path("/home/u/dacl/npmrc"), tr.Path("/home/u/nodacl/npmrc")}
	before := testfs.Readers(t, "TestReadersChild", userMatrixAccts, paths)
	if before["other"] != "00" {
		t.Fatalf("CONTROL: uid 2003 already reads files: %s", before["other"])
	}
	lf, err := os.CreateTemp("/tmp", "sch-dacl-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(lf.Name())
	lf.WriteString("/home/u/dacl/npmrc:0644\n/home/u/nodacl/npmrc:0644\n")
	lf.Close()
	os.Chmod(lf.Name(), 0o644)
	out, _ := testfs.RunAsGroups(t, u, testfs.UserGID, []uint32{1000}, "TestHelperMergeList", tr.Root, lf.Name())
	i := strings.Index(out, "RESULTS ")
	if i < 0 {
		t.Fatalf("merge child: %s", out)
	}
	line, _, _ := strings.Cut(out[i+len("RESULTS "):], "\n")
	var rs []report.Result
	if err := json.Unmarshal([]byte(line), &rs); err != nil || len(rs) != 2 {
		t.Fatalf("merge child: %v, %d results", err, len(rs))
	}
	if rs[0].Outcome != report.Refused || !strings.Contains(rs[0].Detail, "default ACL") {
		t.Errorf("/home/u/dacl/npmrc: got %s %q; want refused mentioning default ACL", rs[0].Outcome, rs[0].Detail)
	}
	if strings.Contains(rs[0].Detail, tok) {
		t.Errorf("/home/u/dacl/npmrc: token leaked in detail")
	}
	if rs[1].Outcome == report.Refused {
		t.Errorf("CONTROL /home/u/nodacl/npmrc refused: %s", rs[1].Detail)
	}
	after := testfs.Readers(t, "TestReadersChild", userMatrixAccts, paths)
	if after["other"] != "00" {
		t.Errorf("uid 2003 gained read access: before=%s after=%s", before["other"], after["other"])
	}
}

// A backup preserves file bytes and ordinary permissions, not a named
// user's denial. Restoring the bytes with mode 0644 would grant access.
func TestHistoryWholeFileACL(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []string{"personal", "recognized", "default", "created", "created-default"} {
		t.Run(tc, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/home", "/home/u")
			dest := "/home/u/pip.conf"
			original := "[global]\nprogress-bar = off\n"
			if tc == "recognized" {
				original = ""
			}
			tr.File(dest, original, 0, 0, 0644)
			path, attr := dest, "system.posix_acl_access"
			if tc == "default" || tc == "created-default" {
				path, attr = "/home/u", "system.posix_acl_default"
			}
			// user::rw-, user:2003:---, group::r--, mask::r--, other::r--
			acl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 0, 0, 0xd3, 7, 0, 0, 4, 0, 4, 0, 255, 255, 255, 255,
				0x10, 0, 4, 0, 255, 255, 255, 255, 0x20, 0, 4, 0, 255, 255, 255, 255}
			if err := unix.Setxattr(tr.Path(path), attr, acl, 0); err != nil {
				t.Skipf("no POSIX ACLs here: %v", err)
			}
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0, AcceptForeign: true}
			step := wf(dest, "[global]\nonly-binary = :all:\n", &Owner{UID: 0, GID: 0}, "0644")
			step.SelfCheck = "pip"
			if strings.HasPrefix(tc, "created") {
				step.SelfCheck = ""
				step.CreateOnly = true
				ex.KnownSHA = map[string]string{dest: fmt.Sprintf("%x", sha256.Sum256([]byte(original)))}
			}
			p := &Plan{Schema: Schema, Steps: []Step{step}}
			before := tr.Snapshot()
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				wantOutcomes(t, ex.Apply(p), "refused:ACL")
				tr.SameSnapshot(before)
			}
			if err := unix.Removexattr(tr.Path(path), attr); err != nil {
				t.Fatal(err)
			}
			wantOutcomes(t, ex.Apply(p), "replaced")
		})
	}
}
