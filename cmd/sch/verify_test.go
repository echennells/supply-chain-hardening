//go:build linux || darwin || windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"slices"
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
	testfs.NotOnWindows(t, "only the half that writes for all accounts does this, and sch on Windows has none yet")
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
	testfs.NotOnWindows(t, "it is about root's own home folder; TestOwnFileReplaced does this with an account of Windows")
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

func TestVerifyRootHomeFiles(t *testing.T) {
	testfs.NotOnWindows(t, "only the half that writes for all accounts does this, and sch on Windows has none yet")
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	check := func(want int, extra ...string) verify.Report {
		t.Helper()
		before := tr.Snapshot()
		code, out, errs := runSch("", append([]string{"sch", "verify", "--home-only", "--json"}, extra...)...)
		tr.SameSnapshot(before)
		if code != want {
			t.Fatalf("home verify exit %d want %d: %s", code, want, errs)
		}
		if !strings.Contains(out, `"explained_in": "docs/v3/not-confirmed.md"`) || strings.Contains(out, "private-test-marker") || strings.Contains(out, "npm system config") {
			t.Fatalf("unexpected home report: %s", out)
		}
		var rep verify.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Result.ToolsSeen) != 0 {
			t.Fatalf("claimed tool discovery: %+v", rep.Result)
		}
		tools := map[string]bool{}
		for _, row := range rep.Rows {
			if tool, ok := strings.CutSuffix(row.Protection, " runtime settings"); ok {
				if row.Status != "GAP" || !strings.Contains(row.Detail, "root runs no package tools") {
					t.Fatalf("unconfirmed row: %+v", row)
				}
				tools[tool] = true
			}
		}
		for _, tool := range strings.Fields("npm pnpm yarn pip poetry uv bun bundler rubygems cargo composer go") {
			if !tools[tool] {
				t.Errorf("missing %s", tool)
			}
		}
		return rep
	}
	if rep := check(1, "--fail-on=config"); rep.Result.OK != 0 {
		t.Fatal("no record should match")
	}
	if c, _, e := runSch("", "sch", "apply", "--home-only", "--release-age-hours=96"); c != 0 {
		t.Fatal(e)
	}
	// The files for sessions with XDG_CONFIG_HOME have the names of the first
	// ones, so their rows say the folder too.
	second := []string{"bun home file .config/.bunfig.toml"}
	if runtime.GOOS == "darwin" {
		second = append(second, "pnpm home file .config/pnpm/config.yaml", "pnpm home file .config/pnpm/rc", "poetry home file .config/pypoetry/config.toml")
	}
	files := 14 + len(second)
	rep := check(1)
	if rep.MinAgeHours == nil || *rep.MinAgeHours != 96 || rep.Result.OK != files || rep.Result.Gaps != 12 {
		t.Fatalf("after apply: %+v", rep)
	}
	var rows []string
	for _, row := range rep.Rows {
		if strings.Contains(row.Protection, " home file .config/") {
			rows = append(rows, row.Protection)
		}
	}
	if slices.Sort(rows); !slices.Equal(rows, second) {
		t.Errorf("the rows for the second files: %q; want %q", rows, second)
	}
	check(0, "--fail-on=config")
	if c, out, _ := runSch("", "sch", "verify", "--home-only", "--fail-on=config", "--strict"); c != 0 ||
		!strings.Contains(out, "Exit 0 (--fail-on=config --strict)") || !strings.Contains(out, "[toolchain]") ||
		!strings.Contains(out, "Contents match the home record. Enforcement is unconfirmed.") {
		t.Fatalf("home-only policy: %s", out)
	}
	if c, out, _ := runSch("", "sch", "verify", "--home-only"); c != 1 || !strings.Contains(out, "docs/v3/not-confirmed.md") || strings.Contains(out, "protections NOT in effect") || strings.Contains(out, "checking every installed tool") {
		t.Fatalf("home table: %s", out)
	}
	if c, _, _ := runSch("", "sch", "verify", "--home-only", "--apply-run"); c != 2 {
		t.Error("accepted --apply-run for a file-only check")
	}
	recordPath := "/var/roothome/.config/supply-chain-hardening/record.json"
	saved, ok := tr.Read(recordPath)
	if !ok {
		t.Fatal("expected the personal record")
	}
	if err := os.Remove(tr.Path(recordPath)); err != nil {
		t.Fatal(err)
	}
	missing := check(1, "--fail-on=config")
	if missing.Result.OK != 0 || missing.Result.Gaps != 12+files {
		t.Fatalf("missing record: %+v", missing.Result)
	}
	for _, row := range missing.Rows {
		if strings.Contains(row.Protection, " home file ") && !strings.Contains(row.Detail, "No usable home record") {
			t.Errorf("file without record: %+v", row)
		}
	}
	tr.File(recordPath, saved, 0, 0, 0o600)
	tr.File("/var/roothome/.npmrc", "private-test-marker\n", 0, 0, 0600)
	if rep := check(1, "--fail-on=config"); rep.Result.OK != files-1 || rep.Result.Gaps != 13 {
		t.Errorf("missed changed file: %+v", rep.Result)
	}
	check(0, "--fail-on=never")
	if c, _, _ := runSch("", "sch", "verify", "--home-only", "--release-age-hours=72"); c != 2 {
		t.Error("accepted an override the file check cannot measure")
	}
	homeOf = func(int) (homes, error) { return homes{}, fmt.Errorf("invalid HOME") }
	if c, _, e := runSch("", "sch", "verify", "--home-only"); c != 2 || !strings.Contains(e, "invalid HOME") {
		t.Errorf("bad HOME: %d %s", c, e)
	}
	if _, out, _ := runSch("", "sch", "verify", "--json"); strings.Contains(out, "explained_in") || !strings.Contains(out, "npm system config") {
		t.Error("plain root report changed")
	}
}
