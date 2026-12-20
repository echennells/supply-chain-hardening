//go:build linux || darwin

package root

import (
	"context"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
)

func TestSkipRefusedAppliesCleanStepsAndStampsIntent(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs("/etc/containers")
	// Stock foreign policy.json (as on Ubuntu with podman installed).
	stockPolicy := `{"default":[{"type":"insecureAcceptAnything"}]}` + "\n"
	tr.File("/etc/containers/policy.json", stockPolicy, 0, 0, 0o644)

	opts := Options{ReleaseAgeHours: 72, Configs: true, EnvLayer: true, Podman: true}
	f := Facts{Now: fixedTestNow}

	// Default (all-or-nothing): refuses policy.json and writes NOTHING.
	before := tr.Snapshot()
	rsAll := ex.Apply(context.Background(), opts, f)
	if !report.AnyRefused(rsAll) {
		t.Fatalf("default apply should refuse stock policy.json: %+v", rsAll)
	}
	tr.SameSnapshot(before)

	// With SkipRefused: leaves stock policy.json untouched, applies all other files,
	// records only succeeded files, and stamps Intent (so sch verify grades policy.json as GAP).
	opts.SkipRefused = true
	rsSkip := ex.Apply(context.Background(), opts, f)
	if !report.AnyRefused(rsSkip) {
		t.Fatalf("skip-refused must still report policy.json refused: %+v", rsSkip)
	}
	if got, _ := tr.Read("/etc/containers/policy.json"); got != stockPolicy {
		t.Fatalf("foreign policy.json was modified: %q", got)
	}
	if !tr.Exists(PipConfigDir+"/pip.conf") || !tr.Exists("/etc/uv/uv.toml") || !tr.Exists("/etc/containers/registries.conf") || !tr.Exists("/etc/profile.d/supply-chain-hardening.sh") {
		t.Fatalf("clean sibling steps were not applied: %+v", rsSkip)
	}
	rec, found, err := ReadRecord(ex.Resolver, ex.Allow)
	if err != nil || !found {
		t.Fatalf("ReadRecord: found=%v err=%v", found, err)
	}
	if _, claimed := rec.Files["/etc/containers/policy.json"]; claimed {
		t.Fatalf("refused policy.json must NOT be recorded in record.json: %+v", rec.Files)
	}
	if _, ok := rec.Files[PipConfigDir+"/pip.conf"]; !ok {
		t.Fatalf("applied /etc/pip.conf missing from record.json")
	}
	if rec.Intent == nil || rec.Intent.ReleaseAgeHours != 72 || !rec.Intent.Podman {
		t.Fatalf("Intent not stamped on partial --skip-refused apply: %+v", rec.Intent)
	}
	// Repeat identical --skip-refused apply is idempotent (record stays unchanged).
	rsRepeat := ex.Apply(context.Background(), opts, f)
	for _, r := range rsRepeat {
		if r.Dest == RecordDir+"/"+RecordName && r.Outcome != string(safefs.Unchanged) {
			t.Fatalf("repeat --skip-refused rewrote record.json: %+v", r)
		}
	}

	// Control: when EVERY file step is refused, --skip-refused writes NOTHING (no record.json / .lock).
	trAllBad, exBad := hostTree(t)
	trAllBad.File("/etc/profile.d/supply-chain-hardening.sh", "# foreign\n", 0, 0, 0o644)
	trAllBad.File("/etc/environment", "# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)\n", 0, 0, 0o644) // malformed half-marker
	snapBad := trAllBad.Snapshot()
	rsBad := exBad.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true, SkipRefused: true}, f)
	if !report.AnyRefused(rsBad) {
		t.Fatalf("expected all refused: %+v", rsBad)
	}
	trAllBad.SameSnapshot(snapBad)
}

func TestRecordPreservesOriginalPriorAcrossRepeatApplies(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File(PipConfigDir+"/pip.conf", "[global]\n# foreign\n", 0, 0, 0o640)
	tr.File("/etc/environment", "PATH=/usr/bin:/bin", 0, 0, 0o644) // no trailing newline!
	tr.File("/etc/npmrc", "registry=https://corp.invalid/\n", 0, 0, 0o640)

	f := Facts{Now: fixedTestNow}
	o1 := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, AcceptOverwrite: []string{PipConfigDir + "/pip.conf"}}
	if rs := ex.Apply(context.Background(), o1, f); report.AnyRefused(rs) {
		t.Fatalf("apply 1 refused: %+v", rs)
	}
	rec1, found, err := ReadRecord(ex.Resolver, ex.Allow)
	if err != nil || !found {
		t.Fatalf("ReadRecord 1: found=%v err=%v", found, err)
	}
	// The backup's hash is in root's private record (XR1-2).
	if err := ReadPrivate(ex.Resolver, ex.Allow, &rec1); err != nil {
		t.Fatalf("ReadPrivate 1: %v", err)
	}
	pip1 := rec1.Files[PipConfigDir+"/pip.conf"]
	if pip1.Prior != PriorBackup || pip1.Backup == "" || pip1.BackupSHA256 == "" || pip1.PriorMode != 0o640 {
		t.Fatalf("pip1 = %+v; want PriorBackup with backup & 0640", pip1)
	}
	env1 := rec1.Files["/etc/environment"]
	if env1.Prior != PriorMergedEnv || !env1.PriorTrimNL {
		t.Fatalf("env1 = %+v; want PriorMergedEnv with PriorTrimNL=true", env1)
	}
	npm1 := rec1.Files["/etc/npmrc"]
	if npm1.Prior != PriorMergedNpmrc || npm1.PriorMode != 0o640 {
		t.Fatalf("npm1 = %+v; want PriorMergedNpmrc 0640", npm1)
	}
	uv1 := rec1.Files["/etc/uv/uv.toml"]
	if uv1.Prior != PriorAbsent {
		t.Fatalf("uv1 = %+v; want PriorAbsent", uv1)
	}

	// Second apply with a different window (96h) updates SHA256 but preserves original Prior/Backup/PriorTrimNL!
	o2 := Options{ReleaseAgeHours: 96, Configs: true, EnvLayer: true}
	if rs := ex.Apply(context.Background(), o2, f); report.AnyRefused(rs) {
		t.Fatalf("apply 2 refused: %+v", rs)
	}
	rec2, found, err := ReadRecord(ex.Resolver, ex.Allow)
	if err != nil || !found {
		t.Fatalf("ReadRecord 2: found=%v err=%v", found, err)
	}
	// The backup's hash is in root's private record (XR1-2).
	if err := ReadPrivate(ex.Resolver, ex.Allow, &rec2); err != nil {
		t.Fatalf("ReadPrivate 2: %v", err)
	}
	if rec2.Files[PipConfigDir+"/pip.conf"].Backup != pip1.Backup || rec2.Files[PipConfigDir+"/pip.conf"].BackupSHA256 != pip1.BackupSHA256 || rec2.Files[PipConfigDir+"/pip.conf"].SHA256 == pip1.SHA256 {
		t.Fatalf("repeat apply lost pip prior or failed to update sha256: %+v vs %+v", rec2.Files[PipConfigDir+"/pip.conf"], pip1)
	}
	if !rec2.Files["/etc/environment"].PriorTrimNL || rec2.Files["/etc/environment"].Prior != PriorMergedEnv {
		t.Fatalf("repeat apply lost env PriorTrimNL: %+v", rec2.Files["/etc/environment"])
	}
	if rec2.Files["/etc/npmrc"].Prior != PriorMergedNpmrc || rec2.Files["/etc/npmrc"].PriorMode != 0o640 {
		t.Fatalf("repeat apply lost npmrc prior: %+v", rec2.Files["/etc/npmrc"])
	}
	if rec2.Files["/etc/uv/uv.toml"].Prior != PriorAbsent {
		t.Fatalf("repeat apply lost uv prior: %+v", rec2.Files["/etc/uv/uv.toml"])
	}
	// ParseRecord validation catches bad prior, bad backup name, traversal, bad mode.
	for _, bad := range []string{
		`{"schema":"sch.record/v1","files":{"/etc/pip.conf":{"prior":"bogus"}}}`,
		`{"schema":"sch.record/v1","files":{"/etc/pip.conf":{"prior":"backup","backup":"../evil~","backup_sha256":"` + strings.Repeat("a", 64) + `"}}}`,
		`{"schema":"sch.record/v1","files":{"/etc/pip.conf":{"prior":"backup","backup":"pip.conf.1.2026-12-09@00:00:00~","backup_sha256":"short"}}}`,
		`{"schema":"sch.record/v1","files":{"/etc/pip.conf":{"prior":"absent","backup":"pip.conf.1.2026-12-09@00:00:00~"}}}`,
		`{"schema":"sch.record/v1","files":{"/etc/pip.conf":{"prior":"absent","prior_mode":4096}}}`,
		`{"schema":"sch.record/v1","files":{},"created_dirs":["relative/dir"]}`,
	} {
		if _, err := ParseRecord([]byte(bad)); err == nil {
			t.Errorf("ParseRecord accepted invalid record: %s", bad)
		}
	}
}
