//go:build linux || darwin

package main

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

var cmdSnapshotInoRe = regexp.MustCompile(` ino \d+ `)

func assertSameFS(t *testing.T, tr *testfs.Tree, before map[string]string) {
	t.Helper()
	after := tr.Snapshot()
	for p, b := range before {
		a, ok := after[p]
		if !ok {
			t.Errorf("missing after remove: %s (was %s)", p, b)
			continue
		}
		if cmdSnapshotInoRe.ReplaceAllString(a, " ino * ") != cmdSnapshotInoRe.ReplaceAllString(b, " ino * ") {
			t.Errorf("changed: %s\n  before: %s\n  after:  %s", p, b, a)
		}
	}
	for p, a := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("leftover after remove: %s (%s)", p, a)
		}
	}
}

func TestRemoveCLIErrorsAndSudoGuard(t *testing.T) {
	clearPrivEnv(t)
	if code, _, _ := runSch("", "sch", "remove", "--help"); code != 0 {
		t.Fatalf("remove --help: code=%d; want 0", code)
	}
	if code, _, _ := runSch("", "sch", "remove", "extra"); code != 2 {
		t.Fatalf("remove extra arg: code=%d; want 2", code)
	}
	if code, _, _ := runSch("", "sch", "remove", "--bogus"); code != 2 {
		t.Fatalf("remove bad flag: code=%d; want 2", code)
	}
	if code, _, _ := runSch("", "sch", "root-remove", "--help"); code != 0 {
		t.Fatalf("root-remove --help: code=%d; want 0", code)
	}
	if code, _, _ := runSch("", "sch", "root-remove", "extra"); code != 2 {
		t.Fatalf("root-remove extra: code=%d; want 2", code)
	}
	testfs.RequireRoot(t)
	t.Setenv("SUDO_UID", "1000")
	if code, _, errs := runSch("", "sch", "remove"); code != 2 || !strings.Contains(errs, "run as yourself") {
		t.Fatalf("sudo sch remove guard: code=%d err=%q", code, errs)
	}
}

func TestBareRootApplyThenRemoveRoundTrip(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	tr.File("/etc/environment", "PATH=/usr/bin:/bin", 0, 0, 0o644)
	tr.File("/var/roothome/.npmrc", "registry=https://corp.invalid/\n", 0, 0, 0o600)
	tr.Dirs("/var/roothome/.config/pypoetry")
	prePoetry := "[solver]\nmin-release-age = 5\n"
	tr.File("/var/roothome/.config/pypoetry/config.toml", prePoetry, 0, 0, 0o644)
	before := tr.Snapshot()

	if code, out, errs := runSch("", "sch", "apply", "--env-layer", "--podman"); code != 0 {
		t.Fatalf("apply: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	// Dry-run remove changes nothing.
	afterApply := tr.Snapshot()
	if code, out, errs := runSch("", "sch", "remove", "--dry-run"); code != 0 || !strings.Contains(out, "remove dry run complete") {
		t.Fatalf("remove --dry-run: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	tr.SameSnapshot(afterApply)

	// Real remove restores exact pre-apply state (ignoring fresh inode numbers
	// from atomic temp+rename, keeping CreateOnly poetry untouched!).
	if code, out, errs := runSch("", "sch", "remove"); code != 0 || !strings.Contains(out, "remove complete") {
		t.Fatalf("remove: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	assertSameFS(t, tr, before)

	// Second remove is an idempotent no-op (exact inode snapshot match).
	afterRemove := tr.Snapshot()
	if code, out, errs := runSch("", "sch", "remove"); code != 0 || !strings.Contains(out, "nothing recorded to remove") {
		t.Fatalf("second remove: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	tr.SameSnapshot(afterRemove)
}

func TestHelperRemoveAsUser(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	sudoCalls := 0
	runRootRemoveHelper = func(sch string, dry bool, stdout, _ io.Writer) error {
		sudoCalls++
		fmt.Printf("ROOT-REMOVE-CALL #%d sch=%s dry=%v\n", sudoCalls, sch, dry)
		fmt.Fprintln(stdout, "removed       remove_file     /etc/pip.conf")
		return nil
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[1:]...)...)
	fmt.Printf("EXIT %d\nROOT_REMOVE_SUDO=%d\n%s%s", code, sudoCalls, out, errs)
}

func TestNonRootRemoveHomeOnlyAndOutsideHomeGuard(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	// Existing ~/.npmrc with conflicting key triggers 0600 backup + restore on remove.
	origNpm := "ignore-scripts=false\n//registry.npmjs.org/:_authToken=secret\n"
	tr.File("/home/u/.npmrc", origNpm, testfs.UID, testfs.UserGID, 0o600)
	before := tr.Snapshot()

	outA, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "apply", "--home-only")
	if err != nil || !strings.Contains(outA, "EXIT 0") {
		t.Fatalf("user apply --home-only: %v\n%s", err, outA)
	}
	// Plain `sch remove` without --home-only skips sudo when root has NO record.json!
	outR, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRemoveAsUser", tr.Root, "remove")
	if err != nil || !strings.Contains(outR, "EXIT 0") || !strings.Contains(outR, "ROOT_REMOVE_SUDO=0") {
		t.Fatalf("user remove (no root record): %v\n%s", err, outR)
	}
	assertSameFS(t, tr, before)

	// When root DOES have record.json, plain `sch remove` makes 1 sudo call to root-remove.
	tr.Dirs(root.RecordDir)
	tr.File(root.RecordDir+"/"+root.RecordName, `{"schema":"sch.record/v1","files":{}}`+"\n", 0, 0, 0o644)
	outR2, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRemoveAsUser", tr.Root, "remove")
	if !strings.Contains(outR2, "EXIT 0") || !strings.Contains(outR2, "ROOT_REMOVE_SUDO=1") {
		t.Fatalf("user remove (with root record): %s", outR2)
	}

	// Tampered user record listing a path outside $HOME is strictly refused.
	tr.Dirs("/tmp")
	tr.File("/tmp/victim-outside", "keep\n", testfs.UID, testfs.UserGID, 0o600)
	tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/.config/supply-chain-hardening", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/home/u/.config/supply-chain-hardening/record.json",
		`{"schema":"sch.record/v1","files":{"/tmp/victim-outside":{"sha256":"`+strings.Repeat("b", 64)+`","prior":"absent"}}}`+"\n",
		testfs.UID, testfs.UserGID, 0o644)
	outT, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRemoveAsUser", tr.Root, "remove", "--home-only")
	if !strings.Contains(outT, "EXIT 1") || !strings.Contains(outT, "outside home") || !tr.Exists("/tmp/victim-outside") {
		t.Fatalf("outside-home entry was not refused:\n%s", outT)
	}
}
