//go:build linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

func TestVerifyCLIFlagErrors(t *testing.T) {
	if code, _, errs := runSch("", "sch", "verify", "--fail-on=bogus"); code != 2 || !strings.Contains(errs, "invalid --fail-on") {
		t.Fatalf("bad --fail-on: code=%d err=%q", code, errs)
	}
	if code, _, _ := runSch("", "sch", "verify", "extra-arg"); code != 2 {
		t.Fatalf("extra arg: code=%d; want 2", code)
	}
	if code, _, _ := runSch("", "sch", "verify", "--release-age-hours=0"); code != 2 {
		t.Fatalf("zero hours: code=%d; want 2", code)
	}
	if code, _, _ := runSch("", "sch", "verify", "--release-age-hours=99999"); code != 2 {
		t.Fatalf("bad hours: code=%d; want 2", code)
	}
	if code, _, _ := runSch("", "sch", "verify", "--help"); code != 0 {
		t.Fatalf("--help: code=%d; want 0", code)
	}
}

func TestVerifyCLIFlagsAndRootZeroExec(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)

	// Bare-root apply writes root record with declared intent.
	if code, out, errs := runSch("", withEnvLayer("sch", "apply", "--release-age-hours=72")...); code != 0 {
		t.Fatalf("apply: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	before := tr.Snapshot()

	// Root verify --json reads intent, writes nothing, reports root zero-exec mode.
	code, out, errs := runSch("", "sch", "verify", "--json")
	if code != 0 {
		t.Fatalf("verify --json after apply: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	tr.SameSnapshot(before)
	var rep verify.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid verify json: %v\n%s", err, out)
	}
	if rep.MinAgeHours == nil || *rep.MinAgeHours != 72 {
		t.Fatalf("min_age_hours = %v; want 72", rep.MinAgeHours)
	}
	if rep.DeclaredIntentRecorded == nil || len(*rep.DeclaredIntentRecorded) != 10 {
		t.Fatalf("declared_intent_recorded = %v; want YYYY-MM-DD", rep.DeclaredIntentRecorded)
	}
	if rep.Result.Gaps != 0 {
		t.Fatalf("unexpected gaps after root apply: %+v", rep.Rows)
	}
	// --strict exits 1 because root zero-exec mode emits WEAK PRESENT rows.
	if codeS, _, _ := runSch("", "sch", "verify", "--quiet", "--strict"); codeS != 1 {
		t.Fatalf("verify --strict as root: code=%d; want 1", codeS)
	}
	// --fail-on=never always exits 0 even with --strict.
	if codeN, _, _ := runSch("", "sch", "verify", "--quiet", "--strict", "--fail-on=never"); codeN != 0 {
		t.Fatalf("verify --fail-on=never: code=%d; want 0", codeN)
	}
}

func TestHomeOnlySavesUserRecordIdempotently(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=96"); code != 0 {
		t.Fatalf("apply --home-only: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	recPath := "/var/roothome/.config/supply-chain-hardening/record.json"
	raw, ok := tr.Read(recPath)
	if !ok {
		t.Fatalf("missing user record at %s", recPath)
	}
	rec, err := root.ParseRecord([]byte(raw))
	if err != nil || rec.Intent == nil || !rec.Intent.HomeOnly || rec.Intent.ReleaseAgeHours != 96 {
		t.Fatalf("bad user record: err=%v rec=%+v", err, rec)
	}
	if rec.Intent.EnvLayer || rec.Intent.Podman || rec.Intent.Wrappers {
		t.Fatalf("--home-only user record must record system-only switches as false: %+v", rec.Intent)
	}
	if len(rec.Files) == 0 {
		t.Fatalf("user record Files map is empty")
	}
	// Second identical apply stays "already up to date" without rewriting record.json.
	before := tr.Snapshot()
	code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=96")
	if code != 0 || !strings.Contains(out, "already up to date") {
		t.Fatalf("second apply: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	tr.SameSnapshot(before)
}

func TestNonRootVerifyReadsUserRecord(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	outA, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "apply", "--home-only", "--release-age-hours=120")
	if err != nil || !strings.Contains(outA, "EXIT 0") {
		t.Fatalf("user apply --home-only: %v\n%s", err, outA)
	}
	outV, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "verify", "--json")
	if err != nil || !strings.Contains(outV, "EXIT 0") {
		t.Fatalf("user verify --json: %v\n%s", err, outV)
	}
	if !strings.Contains(outV, `"min_age_hours": 120`) || !strings.Contains(outV, `"tools_seen"`) {
		t.Fatalf("user verify --json missing recorded intent:\n%s", outV)
	}
	// P2B1-12: invalid relative HOME must exit 2 for non-root callers (decision 16).
	// Pass HOME via child args because testfs.RunAs resets cmd.Env.
	outBad, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperVerifyRealHome", tr.Root, "relative/bad", "verify", "--quiet", "--fail-on=never")
	if err != nil || !strings.Contains(outBad, "EXIT 2") || !strings.Contains(outBad, "HOME is relative/bad, which cannot be the home directory:") {
		t.Fatalf("invalid HOME expected EXIT 2 with HOME error: err=%v\n%s", err, outBad)
	}
	// Control: a valid absolute HOME exits 0 through the same real callerHome path.
	outGood, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperVerifyRealHome", tr.Root, "/home/u", "verify", "--quiet", "--fail-on=never")
	if err != nil || !strings.Contains(outGood, "EXIT 0") {
		t.Fatalf("valid HOME expected EXIT 0: err=%v\n%s", err, outGood)
	}
}

func TestHelperVerifyRealHome(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = callerHome
	t.Setenv("HOME", args[1])
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}
