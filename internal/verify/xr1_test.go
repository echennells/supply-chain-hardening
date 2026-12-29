//go:build linux

package verify

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 2 as amended (XR1-2): root's verify reads the private record and
// compares each recorded config file with its hash; any other account is
// told which files only sudo sch verify can check.
func TestXR1RecordHashesRow(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr/bin", "/usr/local/bin", filepath.Dir(root.RecordDir), "/home/u")
	tr.File("/etc/npmrc", "registry=https://registry.corp.invalid/\n//registry.corp.invalid/:_authToken=t\n", 0, testfs.UserGID, 0o640)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ex := &root.Executor{Resolver: r, Allow: root.DefaultAllowlist()}
	if rs := ex.Apply(context.Background(), root.Options{ReleaseAgeHours: 48, Configs: true}, root.Facts{Now: fixedNow}); report.AnyRefused(rs) {
		t.Fatalf("apply: %+v", rs)
	}
	asRoot := func() Report {
		return Run(Options{blockSource: true, Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow})
	}
	rep := asRoot()
	assertCountInvariant(t, rep)
	if row := findRow(t, rep, "hardening run record hashes"); row.Status != StatusOK || !strings.Contains(row.Detail, "3 recorded config file(s)") {
		t.Fatalf("root, unchanged: %+v", row)
	}
	// The 0640 file, whose hash is private, changed since root wrote it.
	tr.File("/etc/npmrc", "registry=https://registry.corp.invalid/\n", 0, testfs.UserGID, 0o640)
	rep = asRoot()
	if row := findRow(t, rep, "hardening run record hashes"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "/etc/npmrc") || strings.Contains(row.Detail, "pip.conf") {
		t.Fatalf("root, /etc/npmrc changed: %+v", row)
	}
	// Any other account: the private one is named, not judged.
	rep = Run(Options{blockSource: true, Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.User(testfs.UID), EUID: testfs.UID, Home: "/home/u",
		Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"}, RunToolFn: func(string, []string, ...string) (string, bool) { return "", false }})
	assertCountInvariant(t, rep)
	row := findRow(t, rep, "hardening run record hashes")
	if row.Status != StatusNA || row.Evidence != EvidenceByDesign || !strings.Contains(row.Detail, "/etc/npmrc") ||
		!strings.Contains(row.Detail, "sudo sch verify") || strings.Contains(row.Detail, "pip.conf") {
		t.Fatalf("non-root: %+v", row)
	}
}
