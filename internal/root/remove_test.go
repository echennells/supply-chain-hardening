//go:build linux || darwin

package root

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

var snapshotInoRe = regexp.MustCompile(` ino \d+ `)

// assertSameFS checks that tr matches before on every path, type, mode, uid,
// gid, link count, and byte content, ignoring only inode numbers allocated by
// atomic temp-file + rename replacement (decision 5).
func assertSameFS(t *testing.T, tr *testfs.Tree, before map[string]string) {
	t.Helper()
	after := tr.Snapshot()
	for p, b := range before {
		a, ok := after[p]
		if !ok {
			t.Errorf("missing after remove: %s (was %s)", p, b)
			continue
		}
		if snapshotInoRe.ReplaceAllString(a, " ino * ") != snapshotInoRe.ReplaceAllString(b, " ino * ") {
			t.Errorf("changed: %s\n  before: %s\n  after:  %s", p, b, a)
		}
	}
	for p, a := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("leftover after remove: %s (%s)", p, a)
		}
	}
}

func TestRootRemoveFullRoundTrip(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	origPip := "[global]\ntimeout = 10\n"
	origEnv := "PATH=/usr/bin:/bin" // no trailing newline: tests PriorTrimNL round-trip!
	origNpmClean := "registry=https://registry.corp.invalid/\n//registry.corp.invalid/:_authToken=tok\n"
	tr.File("/etc/pip.conf", origPip, 0, 0, 0o640)
	tr.File("/etc/environment", origEnv, 0, 0, 0o644)
	tr.File("/etc/npmrc", origNpmClean, 0, testfs.UserGID, 0o640)
	tr.Dirs("/usr/etc")
	origUsrNpm := "ignore-scripts=false\nregistry=https://usr.corp.invalid/\n" // triggers 0600 backup!
	tr.File("/usr/etc/npmrc", origUsrNpm, 0, testfs.UserGID, 0o640)

	// Remove on a clean box creates nothing and returns nil.
	before := tr.Snapshot()
	if rs := ex.Remove(context.Background()); len(rs) != 0 {
		t.Fatalf("clean Remove returned %+v; want empty", rs)
	}
	tr.SameSnapshot(before)

	// Apply (and repeat apply with a new window to verify original Prior metadata survives!).
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	o1 := Options{
		ReleaseAgeHours: 48, Configs: true, EnvLayer: true, Podman: true,
		NpmGlobalPath: "/usr/etc/npmrc", AcceptOverwrite: []string{"/etc/pip.conf"},
	}
	if rs := ex.Apply(context.Background(), o1, f); report.AnyRefused(rs) {
		t.Fatalf("apply 1: %+v", rs)
	}
	o2 := o1
	o2.ReleaseAgeHours = 96
	o2.AcceptOverwrite = nil
	if rs := ex.Apply(context.Background(), o2, f); report.AnyRefused(rs) {
		t.Fatalf("apply 2: %+v", rs)
	}

	// Dry-run remove changes nothing.
	afterApply := tr.Snapshot()
	dryEx := &Executor{Resolver: ex.Resolver, Allow: ex.Allow, DryRun: true}
	dryRs := dryEx.Remove(context.Background())
	if report.AnyRefused(dryRs) || len(dryRs) == 0 {
		t.Fatalf("dry Remove: %+v", dryRs)
	}
	tr.SameSnapshot(afterApply)

	// Real remove restores the filesystem to the EXACT pre-apply state (ignoring
	// fresh inode numbers from atomic temp+rename restores).
	rs := ex.Remove(context.Background())
	if report.AnyRefused(rs) {
		t.Fatalf("Remove refused: %+v", rs)
	}
	assertSameFS(t, tr, before)
}

func TestRootRemoveLeavesModifiedFilesAndPrunesRecord(t *testing.T) {
	tr, ex := hostTree(t)
	f := Facts{Now: fixedTestNow}
	if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, f); report.AnyRefused(rs) {
		t.Fatalf("apply: %+v", rs)
	}
	// User edits /etc/pip.conf after apply.
	edited := "[global]\nonly-binary = :all:\n# local customization\n"
	tr.File("/etc/pip.conf", edited, 0, 0, 0o644)
	// User drops an extra file into /etc/uv so /etc/uv is non-empty.
	tr.File("/etc/uv/local.toml", "# keep me\n", 0, 0, 0o644)

	rs := ex.Remove(context.Background())
	if !report.AnyRefused(rs) {
		t.Fatalf("expected refusal for edited /etc/pip.conf: %+v", rs)
	}
	// Edited file and non-empty dir preserved; untouched managed files removed.
	if got, _ := tr.Read("/etc/pip.conf"); got != edited {
		t.Fatalf("edited /etc/pip.conf was altered or deleted: %q", got)
	}
	if tr.Exists("/etc/uv/uv.toml") || tr.Exists("/etc/profile.d/supply-chain-hardening.sh") || tr.Exists("/etc/npmrc") {
		t.Fatalf("untouched managed files were not removed")
	}
	if !tr.Exists("/etc/uv/local.toml") {
		t.Fatalf("non-empty /etc/uv extra file was removed")
	}
	// record.json kept with ONLY /etc/pip.conf and Intent cleared.
	rec, found, err := ReadRecord(ex.Resolver, ex.Allow)
	if err != nil || !found {
		t.Fatalf("partial record missing: found=%v err=%v", found, err)
	}
	if len(rec.Files) != 1 || rec.Files["/etc/pip.conf"].SHA256 == "" || rec.Intent != nil {
		t.Fatalf("partial record unexpected: %+v", rec)
	}
}

func TestRootRemoveRefusesTamperedBackupAndNonAllowlistedPath(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/pip.conf", "[global]\n# orig\n", 0, 0, 0o644)
	f := Facts{Now: fixedTestNow}
	if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}, f); report.AnyRefused(rs) {
		t.Fatalf("apply: %+v", rs)
	}
	rec, found, err := ReadRecord(ex.Resolver, ex.Allow)
	if err != nil || !found {
		t.Fatalf("ReadRecord: %v %v", found, err)
	}
	bak := rec.Files["/etc/pip.conf"].Backup
	pipAfterApply, _ := tr.Read("/etc/pip.conf")
	// Tamper backup bytes on disk.
	if err := os.WriteFile(filepath.Join(tr.Root, "etc", bak), []byte("TAMPERED\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := ex.Remove(context.Background())
	if !report.AnyRefused(rs) {
		t.Fatalf("expected refusal for tampered backup: %+v", rs)
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != pipAfterApply {
		t.Fatalf("tampered backup overwrote /etc/pip.conf: %q", got)
	}

	// Non-allowlisted path injected into root record.json is strictly refused.
	tr2, ex2 := hostTree(t)
	tr2.File("/etc/shadow", "root:*:0:0:::\n", 0, 0, 0o600)
	tr2.Dirs(RecordDir)
	tr2.File(RecordDir+"/"+RecordName, `{"schema":"sch.record/v1","files":{"/etc/shadow":{"sha256":"`+strings.Repeat("a", 64)+`","prior":"absent"}}}`+"\n", 0, 0, 0o644)
	rs2 := ex2.Remove(context.Background())
	if !report.AnyRefused(rs2) || !tr2.Exists("/etc/shadow") {
		t.Fatalf("non-allowlisted /etc/shadow was not refused: %+v", rs2)
	}
}
