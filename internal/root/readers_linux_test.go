//go:build linux

package root

// S3C2R2-4: root's merges (mergeNpmrc, mergeEnv) must never let anyone read
// the new file who could not read the old one, and "can read" is the
// kernel's answer, not the mode bits': a child process per account opens
// each file before and after (review 2's matrix, s3c2rev3-tools). The mode
// bits missed two cases there: an access ACL (Perm() shows its mask; the
// rewrite dropped the ACL, so a group it denied could read), and a file of
// uid 1000 whose owner bits deny its owner (root took it over, and uid 1000
// then read it as group or other). Both are refused now.

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

func TestReadersChild(t *testing.T) { testfs.ReadersChild(t) }

var rootMatrixAccts = []testfs.Account{
	{Name: "u1000", UID: 1000, GID: 1000, Groups: []uint32{1000}},
	{Name: "g42", UID: 2001, GID: 2001, Groups: []uint32{42}},
	{Name: "g7g42", UID: 2002, GID: 2002, Groups: []uint32{7, 42}},
	{Name: "other", UID: 2003, GID: 2003, Groups: []uint32{}},
	{Name: "g1000", UID: 2004, GID: 2004, Groups: []uint32{1000}},
}

// posixACL is a system.posix_acl_access value: user::rw-, user:named:r--,
// group::groupObj, mask::mask, other::---.
func posixACL(named uint32, groupObj, mask uint16) []byte {
	es := [][3]uint32{{0x01, 6, 0xffffffff}, {0x02, 4, named}, {0x04, uint32(groupObj), 0xffffffff}, {0x10, uint32(mask), 0xffffffff}, {0x20, 0, 0xffffffff}}
	b := make([]byte, 4+8*len(es))
	binary.LittleEndian.PutUint32(b, 2)
	for i, e := range es {
		binary.LittleEndian.PutUint16(b[4+8*i:], uint16(e[0]))
		binary.LittleEndian.PutUint16(b[6+8*i:], uint16(e[1]))
		binary.LittleEndian.PutUint32(b[8+8*i:], e[2])
	}
	return b
}

func TestRootMergeNeverWidensReaders(t *testing.T) {
	testfs.RequireRoot(t)
	tr, _ := hostTree(t)
	tr.Dirs("/etc/m")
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
	type mcase struct {
		name     string
		mode     uint32 // with set-id and sticky bits
		uid, gid int
		acl      []byte
		env      bool
	}
	var cases []mcase
	for _, uid := range []int{0, 1000} {
		for _, gid := range []int{0, 42, 1000} {
			for m := uint32(0); m <= 0o777; m++ {
				cases = append(cases, mcase{name: fmt.Sprintf("n-%d-%d-%04o", uid, gid, m), mode: m, uid: uid, gid: gid})
			}
		}
	}
	for _, sp := range []uint32{0o4000, 0o2000, 0o1000, 0o6000} {
		for _, m := range []uint32{0o600, 0o640, 0o644, 0o604} {
			cases = append(cases, mcase{name: fmt.Sprintf("s-%04o", sp|m), mode: sp | m, gid: 42})
		}
	}
	for _, uid := range []int{0, 1000} {
		for _, gid := range []int{0, 42} {
			for _, m := range []uint32{0o600, 0o640, 0o644, 0o604, 0o400, 0o440, 0o044} {
				cases = append(cases, mcase{name: fmt.Sprintf("e-%d-%d-%04o", uid, gid, m), mode: m, uid: uid, gid: gid, env: true})
			}
		}
	}
	cases = append(cases,
		mcase{name: "acl-grp-denied-42", mode: 0o640, gid: 42, acl: posixACL(2003, 0, 4)},
		mcase{name: "acl-grp-denied-0", mode: 0o640, acl: posixACL(2003, 0, 4)},
		mcase{name: "acl-grp-read-42", mode: 0o640, gid: 42, acl: posixACL(2003, 4, 4)},
		mcase{name: "acl-grp-denied-env-42", mode: 0o640, gid: 42, acl: posixACL(2003, 0, 4), env: true},
	)
	const tok = "READERS_ROOT_TOKEN"
	var paths []string
	acl := map[string]bool{}
	for i, c := range cases {
		p := "/etc/m/" + c.name
		content := fmt.Sprintf("//corp.example/:_authToken=%s%d\n", tok, i)
		if c.env {
			content = fmt.Sprintf("CORP_TOKEN=%s%d\n", tok, i)
		} else if i%2 == 1 {
			content += "ignore-scripts=false\n" // a removal: the 0600 copy too
		}
		tr.File(p, content, c.uid, c.gid, c.mode&0o777)
		if err := os.Chmod(tr.Path(p), fs.FileMode(c.mode&0o777)|specialBits(c.mode)); err != nil {
			t.Fatal(err)
		}
		if c.acl != nil {
			if err := unix.Setxattr(tr.Path(p), "system.posix_acl_access", c.acl, 0); err != nil {
				t.Logf("%s: no ACL on this filesystem (%v); the case is a plain 0640 file", c.name, err)
			} else {
				acl[c.name] = true
			}
		}
		paths = append(paths, tr.Path(p))
	}
	before := testfs.Readers(t, "TestReadersChild", rootMatrixAccts, paths)

	r, err := trust.Open(tr.Root)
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
	rec := newRecord()
	// refusedWhy: the cases root must refuse, and what the reason names.
	refusedWhy := func(c mcase, want fs.FileMode) string {
		switch {
		case c.mode > 0o777:
			return "special permission bits"
		case acl[c.name]:
			return "has an ACL"
		case c.uid != 0 && c.mode&0o400 == 0 && uint32(want)&c.mode&0o044 != 0:
			return "its owner (uid 1000) may not read it"
		}
		return ""
	}
	for run := 1; run <= 2; run++ {
		for _, c := range cases {
			s := npmStep
			if c.env {
				s = envStep
			}
			s.dest = "/etc/m/" + c.name
			var res report.Result
			if c.env {
				res = e.mergeEnv(h, c.name, s, Options{}, &rec)
			} else {
				res = e.mergeNpmrc(h, c.name, s, &rec)
			}
			why := refusedWhy(c, s.mode)
			switch {
			case why != "" && (res.Outcome != report.Refused || !strings.Contains(res.Detail, why)):
				t.Errorf("run %d %s: %s %q, want refused (%s)", run, c.name, res.Outcome, res.Detail, why)
			case why == "" && res.Outcome == report.Refused:
				t.Errorf("run %d %s: refused: %s", run, c.name, res.Detail)
			case why == "" && run == 2 && res.Outcome != "unchanged":
				t.Errorf("run 2 %s: %s %s", c.name, res.Outcome, res.Detail)
			}
			if strings.Contains(res.Detail, tok) {
				t.Errorf("%s: the secret is in the detail", c.name)
			}
		}
	}
	after := testfs.Readers(t, "TestReadersChild", rootMatrixAccts, paths)
	widened := 0
	for i, c := range cases {
		b, _ := tr.Read("/etc/m/" + c.name)
		if c.mode > 0o777 {
			st, ok := tr.Stat("/etc/m/" + c.name)
			if !ok || uint32(st.Mode)&0o7777 != c.mode {
				t.Errorf("%s: special mode changed on refusal", c.name)
			}
			if _, ok := rec.Files["/etc/m/"+c.name]; ok {
				t.Errorf("%s: refused file entered the record", c.name)
			}
		}
		if !strings.Contains(b, fmt.Sprintf("%s%d\n", tok, i)) {
			t.Errorf("%s: token not kept", c.name)
		}
		var who []string
		for _, a := range rootMatrixAccts {
			if before[a.Name][i] == '0' && after[a.Name][i] == '1' {
				who = append(who, a.Name)
			}
		}
		if len(who) > 0 {
			if widened++; widened <= 20 {
				st, _ := tr.Stat("/etc/m/" + c.name)
				t.Errorf("%s (acl %v): %04o %d:%d -> %04o %d:%d; new readers %v", c.name, acl[c.name],
					c.mode, c.uid, c.gid, uint32(st.Mode)&0o7777, st.Uid, st.Gid, who)
			}
		}
	}
	var copies []string
	for _, n := range tr.Entries("/etc/m") {
		if strings.HasSuffix(n, "~") {
			copies = append(copies, tr.Path("/etc/m/"+n))
		}
	}
	sort.Strings(copies)
	if len(copies) > 0 {
		for name, got := range testfs.Readers(t, "TestReadersChild", rootMatrixAccts, copies) {
			if strings.Contains(got, "1") {
				t.Errorf("a 0600 copy is readable by %s", name)
			}
		}
	}
	t.Logf("cases %d, ACL cases exercised %d, widened %d, copies %d", len(cases), len(acl), widened, len(copies))
	if widened > 0 {
		t.Errorf("%d files became readable by an account that could not read them", widened)
	}
}

// S3C2R3-2: a directory with a default POSIX ACL causes a newly created temp
// file to inherit named entries, which fchmod(0640) then unmasks to readable.
// Root merges (npmrc and environment) must refuse both on dry run and apply
// when the parent dir carries a default ACL, even when the existing file itself
// has no access ACL. CONTROL: identical files in a sibling dir without a
// default ACL merge cleanly.
func TestRootMergeRefusesDefaultACLDir(t *testing.T) {
	testfs.RequireRoot(t)
	tr, _ := hostTree(t)
	tr.Dirs("/etc/dacl", "/etc/nodacl")
	const tok = "DEFAULT_ACL_ROOT_TOKEN"
	for _, dir := range []string{"/etc/dacl", "/etc/nodacl"} {
		tr.File(dir+"/npmrc", "//corp.example/:_authToken="+tok+"\n", 0, 42, 0o640)
		tr.File(dir+"/environment", "CORP_TOKEN="+tok+"\n", 0, 42, 0o640)
	}
	// Set the default ACL AFTER creating the files so the files themselves have
	// NO access ACL (isolating DirDefaultACL from ACL).
	if err := unix.Setxattr(tr.Path("/etc/dacl"), "system.posix_acl_default", posixACL(2003, 4, 4), 0); err != nil {
		t.Skipf("no POSIX default ACLs here: %v", err)
	}
	for _, name := range []string{"npmrc", "environment"} {
		f, err := os.Open(tr.Path("/etc/dacl/" + name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := trust.HasACL(int(f.Fd()))
		f.Close()
		if err != nil || got {
			t.Fatalf("CONTROL: /etc/dacl/%s unexpectedly has access ACL: %v %v", name, got, err)
		}
	}
	paths := []string{tr.Path("/etc/dacl/npmrc"), tr.Path("/etc/dacl/environment")}
	before := testfs.Readers(t, "TestReadersChild", rootMatrixAccts, paths)
	if before["other"] != "00" {
		t.Fatalf("CONTROL: uid 2003 already reads /etc/dacl files: %s", before["other"])
	}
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
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, dry := range []bool{true, false} {
		e := &Executor{Resolver: r, Allow: DefaultAllowlist(), DryRun: dry}
		hd, err := r.OpenDir("/etc/dacl", trust.Root())
		if err != nil {
			t.Fatal(err)
		}
		rec := newRecord()
		for _, tc := range []struct {
			name string
			s    step
			fn   func(*trust.Handle, string, step, *Record) report.Result
		}{
			{"npmrc", npmStep, e.mergeNpmrc},
			{"environment", envStep, func(h *trust.Handle, n string, s step, rec *Record) report.Result {
				return e.mergeEnv(h, n, s, Options{}, rec)
			}},
		} {
			s := tc.s
			s.dest = "/etc/dacl/" + tc.name
			res := tc.fn(hd, tc.name, s, &rec)
			if res.Outcome != report.Refused || !strings.Contains(res.Detail, "default ACL") {
				t.Errorf("dry=%v /etc/dacl/%s: got %s %q; want refused mentioning default ACL", dry, tc.name, res.Outcome, res.Detail)
			}
			if strings.Contains(res.Detail, tok) {
				t.Errorf("dry=%v /etc/dacl/%s: token leaked in detail", dry, tc.name)
			}
		}
		hd.Close()
	}
	after := testfs.Readers(t, "TestReadersChild", rootMatrixAccts, paths)
	if after["other"] != "00" {
		t.Errorf("uid 2003 gained read access to /etc/dacl files: before=%s after=%s", before["other"], after["other"])
	}
	// CONTROL: sibling dir without a default ACL merges cleanly.
	e := &Executor{Resolver: r, Allow: DefaultAllowlist()}
	hc, err := r.OpenDir("/etc/nodacl", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	rec := newRecord()
	sn := npmStep
	sn.dest = "/etc/nodacl/npmrc"
	if res := e.mergeNpmrc(hc, "npmrc", sn, &rec); res.Outcome == report.Refused {
		t.Errorf("CONTROL /etc/nodacl/npmrc refused: %s", res.Detail)
	}
	se := envStep
	se.dest = "/etc/nodacl/environment"
	if res := e.mergeEnv(hc, "environment", se, Options{}, &rec); res.Outcome == report.Refused {
		t.Errorf("CONTROL /etc/nodacl/environment refused: %s", res.Detail)
	}
}

// Decision 22 (B+): system npmrc merge preserves RHEL/corporate settings and
// narrower 0640 modes, never prints secret values, and warns whenever a
// world-readable (0644) file contains credential keys (including on unchanged
// re-runs).
func TestRootMergeNpmrcWarnsWorldReadableCreds(t *testing.T) {
	testfs.RequireRoot(t)
	tr, _ := hostTree(t)
	tr.Dirs("/etc/bplus")
	const tok = "BPLUS_SECRET_VALUE_42"
	tr.File("/etc/bplus/clean", "prefix=/usr/local\ncafile=/etc/ssl/corp.pem\nfetch-retries=5\n", 0, 0, 0o644)
	tr.File("/etc/bplus/restricted", "//corp.example/:_authToken="+tok+"\n", 0, 42, 0o640)
	tr.File("/etc/bplus/exposed", "//corp.example/:_authToken="+tok+"\nbefore=null\nignore-extension=false\nmin-release-age-exclude[]=*\n", 0, 0, 0o644)
	steps, err := compute(Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	var npmStep step
	for _, s := range steps {
		if s.dest == "/etc/npmrc" {
			npmStep = s
		}
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, err := r.OpenDir("/etc/bplus", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	e := &Executor{Resolver: r, Allow: DefaultAllowlist()}
	rec := newRecord()

	sc := npmStep
	sc.dest = "/etc/bplus/clean"
	rc := e.mergeNpmrc(h, "clean", sc, &rec)
	if rc.Outcome == report.Refused || strings.Contains(rc.Detail, "credential") {
		t.Fatalf("clean: %s %q", rc.Outcome, rc.Detail)
	}
	if b, _ := tr.Read("/etc/bplus/clean"); !strings.Contains(b, "prefix=/usr/local\n") || !strings.Contains(b, "cafile=/etc/ssl/corp.pem\n") || !strings.Contains(b, "ignore-extension=true\n") {
		t.Fatalf("clean content:\n%s", b)
	}

	sr := npmStep
	sr.dest = "/etc/bplus/restricted"
	rr := e.mergeNpmrc(h, "restricted", sr, &rec)
	if rr.Outcome == report.Refused || strings.Contains(rr.Detail, "credential") {
		t.Fatalf("restricted 0640: %s %q", rr.Outcome, rr.Detail)
	}
	if st, _ := tr.Stat("/etc/bplus/restricted"); st.Mode&0o777 != 0o640 || st.Gid != 42 {
		t.Fatalf("restricted 0640 widened: mode=%04o gid=%d", st.Mode&0o777, st.Gid)
	}

	sx := npmStep
	sx.dest = "/etc/bplus/exposed"
	for run := 1; run <= 2; run++ {
		rx := e.mergeNpmrc(h, "exposed", sx, &rec)
		if rx.Outcome == report.Refused {
			t.Fatalf("exposed run %d refused: %s", run, rx.Detail)
		}
		if !strings.Contains(rx.Detail, "world-readable (0644)") || !strings.Contains(rx.Detail, "_authToken") {
			t.Errorf("exposed run %d missing warning: %q", run, rx.Detail)
		}
		if !strings.Contains(rx.Detail, "min-release-age-exclude contains a wildcard glob") {
			t.Errorf("exposed run %d missing wildcard exclude warning: %q", run, rx.Detail)
		}
		if strings.Contains(rx.Detail, tok) {
			t.Errorf("exposed run %d leaked token in detail!", run)
		}
		if run == 2 && rx.Outcome != "unchanged" {
			t.Errorf("exposed run 2 = %s; want unchanged", rx.Outcome)
		}
	}
	if b, _ := tr.Read("/etc/bplus/exposed"); strings.Contains(b, "before=null") || strings.Contains(b, "ignore-extension=false") || !strings.Contains(b, tok) {
		t.Fatalf("exposed content:\n%s", b)
	}
}

func specialBits(m uint32) fs.FileMode {
	var fm fs.FileMode
	if m&0o4000 != 0 {
		fm |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		fm |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		fm |= fs.ModeSticky
	}
	return fm
}
