//go:build linux || darwin || windows

package main

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestApplySkipRefusedBareRootAndUserRecord(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	tr.Dirs("/etc/containers", poetryTestDir("/var/roothome"))
	stockPolicy := `{"default":[{"type":"insecureAcceptAnything"}]}` + "\n"
	tr.File("/etc/containers/policy.json", stockPolicy, 0, 0, 0o644)
	foreignYarn := "npmRegistryServer: https://corp.invalid\n"
	tr.File("/var/roothome/.yarnrc.yml", foreignYarn, 0, 0, 0o600)
	prePoetry := "[solver]\nmin-release-age = 7\n"
	tr.File(poetryTestDir("/var/roothome")+"/config.toml", prePoetry, 0, 0, 0o644)

	// Default (all-or-nothing) writes nothing.
	snap := tr.Snapshot()
	code0, out0, _ := runSch("", "sch", "apply", "--podman", "--release-age-hours=72")
	if code0 != 1 || !strings.Contains(out0, "checked only, nothing was changed") {
		t.Fatalf("default apply: code=%d\n%s", code0, out0)
	}
	tr.SameSnapshot(snap)

	// --skip-refused applies clean files in both halves, leaves refused files
	// untouched, skips CreateOnly pre-existing Poetry in user record, exits 1.
	code, out, errs := runSch("", "sch", "apply", "--podman", "--release-age-hours=72", "--skip-refused")
	if code != 1 || !strings.Contains(out, "apply finished with refusals") {
		t.Fatalf("--skip-refused: code=%d\nout=%s\nerr=%s", code, out, errs)
	}
	if got, _ := tr.Read("/etc/containers/policy.json"); got != stockPolicy {
		t.Fatalf("refused policy.json modified: %q", got)
	}
	if got, _ := tr.Read("/var/roothome/.yarnrc.yml"); got != foreignYarn {
		t.Fatalf("refused .yarnrc.yml modified: %q", got)
	}
	if got, _ := tr.Read(poetryTestDir("/var/roothome") + "/config.toml"); got != prePoetry {
		t.Fatalf("create-only poetry config modified: %q", got)
	}
	if !tr.Exists(root.PipConfigDir+"/pip.conf") || !tr.Exists("/etc/containers/registries.conf") || !tr.Exists("/var/roothome/.npmrc") {
		t.Fatalf("clean sibling files not applied:\n%s", out)
	}

	// Root record excludes refused policy.json and records declared intent (72h + podman).
	rr, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	rRec, found, err := root.ReadRecord(rr, root.DefaultAllowlist())
	if err != nil || !found || rRec.Intent == nil || rRec.Intent.ReleaseAgeHours != 72 || !rRec.Intent.Podman {
		t.Fatalf("root record intent wrong: found=%v err=%v rec=%+v", found, err, rRec)
	}
	if _, claimed := rRec.Files["/etc/containers/policy.json"]; claimed {
		t.Fatalf("root record must not claim refused policy.json")
	}

	// User record (keyed by lexical homeOf(0) == "/root") excludes refused
	// .yarnrc.yml AND pre-existing untouched CreateOnly pypoetry/config.toml.
	uRaw, ok := tr.Read("/var/roothome/.config/supply-chain-hardening/record.json")
	if !ok {
		t.Fatalf("missing user record.json")
	}
	uRec, err := root.ParseRecord([]byte(uRaw))
	if err != nil || uRec.Intent == nil || uRec.Intent.ReleaseAgeHours != 72 {
		t.Fatalf("user record intent wrong: err=%v rec=%+v", err, uRec)
	}
	if _, claimed := uRec.Files["/root/.yarnrc.yml"]; claimed {
		t.Fatalf("user record must not claim refused .yarnrc.yml")
	}
	if _, claimed := uRec.Files[poetryTestDir("/root")+"/config.toml"]; claimed {
		t.Fatalf("user record must not claim untouched CreateOnly pypoetry/config.toml")
	}
	if _, ok := uRec.Files["/root/.npmrc"]; !ok {
		t.Fatalf("user record missing applied /root/.npmrc: %+v", uRec.Files)
	}
}

func TestHelperCountSudoCalls(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	calls := 0
	runRootHelper = func(sch string, o root.Options, dry bool, stdout, _ io.Writer) error {
		calls++
		fmt.Printf("SUDO_CALL #%d dry=%v skip=%v\n", calls, dry, o.SkipRefused)
		if o.SkipRefused {
			fmt.Fprintln(stdout, "created       write_file      /etc/pip.conf")
			fmt.Fprintln(stdout, "refused       write_file      /etc/containers/policy.json: exists")
			return fmt.Errorf("exit status 1")
		}
		fmt.Fprintln(stdout, "created       write_file      /etc/pip.conf")
		return nil
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return args[1], nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\nTOTAL_SUDO=%d\n%s%s", code, calls, out, errs)
}

func TestDecision25SingleSudoCallCounts(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)

	// 1. preflight: 0 sudo calls.
	outP, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperCountSudoCalls", tr.Root, "/usr/local/bin/sch", "preflight")
	if !strings.Contains(outP, "TOTAL_SUDO=0") {
		t.Fatalf("preflight should make 0 sudo calls:\n%s", outP)
	}

	// 2. apply --dry-run: 1 sudo call with dry=true.
	outD, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperCountSudoCalls", tr.Root, "/usr/local/bin/sch", "apply", "--dry-run")
	if !strings.Contains(outD, "TOTAL_SUDO=1") || !strings.Contains(outD, "SUDO_CALL #1 dry=true") {
		t.Fatalf("apply --dry-run should make 1 dry=true sudo call:\n%s", outD)
	}

	// 3. apply (real): 1 sudo call with dry=false (Decision 25!).
	outA, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperCountSudoCalls", tr.Root, "/usr/local/bin/sch", "apply")
	if !strings.Contains(outA, "EXIT 0") || !strings.Contains(outA, "TOTAL_SUDO=1") || !strings.Contains(outA, "SUDO_CALL #1 dry=false") || !tr.Exists("/home/u/.npmrc") {
		t.Fatalf("apply should make exactly 1 dry=false sudo call:\n%s", outA)
	}

	// 4. apply --skip-refused with root refusing one file: 1 sudo call, user half still applies, exits 1.
	tr2 := fakeHost(t)
	tr2.Dirs("/etc")
	tr2.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr2.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	outS, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperCountSudoCalls", tr2.Root, "/usr/local/bin/sch", "apply", "--skip-refused")
	if !strings.Contains(outS, "EXIT 1") || !strings.Contains(outS, "TOTAL_SUDO=1") ||
		!strings.Contains(outS, "SUDO_CALL #1 dry=false skip=true") || !tr2.Exists("/home/u/.npmrc") {
		t.Fatalf("apply --skip-refused should apply user half on partial root refusal:\n%s", outS)
	}
}
