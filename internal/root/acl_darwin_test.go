//go:build darwin

package root

// XR1-5 (review-xmodel-root-1): on macOS, HasDefaultACL was a stub that said
// "no" even to root, so root's npmrc merge in a directory whose new files
// inherit an allow entry wrote a temporary file that took the entry, and
// renamed it over the old one: "daemon may read" on a 0640 root:wheel file
// that daemon could not read before. The merge refuses now, on dry run and
// apply; a sibling without the entry merges (CONTROL).

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestReadersChildDarwin(t *testing.T) { testfs.ReadersChild(t) }

func TestRootMergeRefusesInheritableACLDirDarwin(t *testing.T) {
	testfs.RequireRoot(t)
	tr, _ := hostTree(t)
	tr.Dirs("/etc/inherit", "/etc/plain")
	const tok = "INHERIT_ACL_ROOT_TOKEN"
	for _, dir := range []string{"/etc/inherit", "/etc/plain"} {
		tr.File(dir+"/npmrc", "//corp.example/:_authToken="+tok+"\n", 0, 0, 0o640)
	}
	// After the file, so it has no entry of its own.
	if out, err := exec.Command("/bin/chmod", "+a", "user:daemon allow read,file_inherit", tr.Path("/etc/inherit")).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	daemon := []testfs.Account{{Name: "daemon", UID: 1, GID: 1, Groups: []uint32{}}}
	paths := []string{tr.Path("/etc/inherit/npmrc")}
	if before := testfs.Readers(t, "TestReadersChildDarwin", daemon, paths); before["daemon"] != "0" {
		t.Fatalf("CONTROL: daemon reads /etc/inherit/npmrc already: %s", before["daemon"])
	}
	steps, err := compute(Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	var npm step
	for _, s := range steps {
		if s.dest == "/etc/npmrc" {
			npm = s
		}
	}
	if npm.op != OpMergeNpmrc {
		t.Fatalf("no /etc/npmrc merge step in %d steps", len(steps))
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, dry := range []bool{true, false} {
		e := &Executor{Resolver: r, Allow: DefaultAllowlist(), DryRun: dry}
		h, err := r.OpenDir("/etc/inherit", trust.Root())
		if err != nil {
			t.Fatal(err)
		}
		rec := newRecord()
		s := npm
		s.dest = "/etc/inherit/npmrc"
		res := e.mergeNpmrc(h, "npmrc", s, &rec)
		h.Close()
		if res.Outcome != report.Refused || !strings.Contains(res.Detail, "default ACL") {
			t.Errorf("dry=%v: %s %q; want refused naming the inherited ACL", dry, res.Outcome, res.Detail)
		}
		if strings.Contains(res.Detail, tok) {
			t.Errorf("dry=%v: token in the detail", dry)
		}
	}
	if after := testfs.Readers(t, "TestReadersChildDarwin", daemon, paths); after["daemon"] != "0" {
		t.Errorf("daemon gained read access to /etc/inherit/npmrc: %s", after["daemon"])
	}
	if got := tr.Entries("/etc/inherit"); len(got) != 1 {
		t.Errorf("/etc/inherit holds %v; want only npmrc", got)
	}
	e := &Executor{Resolver: r, Allow: DefaultAllowlist()}
	h, err := r.OpenDir("/etc/plain", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rec := newRecord()
	s := npm
	s.dest = "/etc/plain/npmrc"
	if res := e.mergeNpmrc(h, "npmrc", s, &rec); res.Outcome == report.Refused {
		t.Errorf("CONTROL /etc/plain/npmrc refused: %s", res.Detail)
	}
}
