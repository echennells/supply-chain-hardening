//go:build linux || darwin || windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	filepath "path"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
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
	tr.Dirs(poetryTestDir("/var/roothome"))
	prePoetry := "[solver]\nmin-release-age = 5\n"
	tr.File(poetryTestDir("/var/roothome")+"/config.toml", prePoetry, 0, 0, 0o644)
	before := tr.Snapshot()

	if code, out, errs := runSch("", withEnvLayer("sch", "apply", "--podman")...); code != 0 {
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
	runRootRemoveHelper = func(sch string, dry bool, _ []string, stdout, _ io.Writer) error {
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
	tr.File(root.RecordDir+"/"+root.RecordName, `{"schema":"sch.root-record/v1","files":{}}`+"\n", 0, 0, 0o644)
	outR2, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRemoveAsUser", tr.Root, "remove")
	if !strings.Contains(outR2, "EXIT 0") || !strings.Contains(outR2, "ROOT_REMOVE_SUDO=1") {
		t.Fatalf("user remove (with root record): %s", outR2)
	}

	// Tampered user record listing a path outside $HOME with REAL sha256 is
	// strictly refused under --home-only (P2C1-10).
	tr.Dirs("/tmp")
	victimBody := "keep\n"
	victimSum := sha256.Sum256([]byte(victimBody))
	tr.File("/tmp/victim-outside", victimBody, testfs.UID, testfs.UserGID, 0o600)
	tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/.config/supply-chain-hardening", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/home/u/.config/supply-chain-hardening/record.json",
		`{"schema":"sch.record/v1","files":{"/tmp/victim-outside":{"sha256":"`+hex.EncodeToString(victimSum[:])+`","prior":"absent"}}}`+"\n",
		testfs.UID, testfs.UserGID, 0o644)
	outT, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRemoveAsUser", tr.Root, "remove", "--home-only")
	if !strings.Contains(outT, "EXIT 1") || !strings.Contains(outT, "outside your home directory") || !tr.Exists("/tmp/victim-outside") {
		t.Fatalf("outside-home entry was not refused:\n%s", outT)
	}
}

func TestUserRemoveRound1Regressions(t *testing.T) {
	testfs.RequireRoot(t)

	// P2C1-1: absent ~/.npmrc + npm login token + same-48h re-apply -> remove keeps token;
	// absent ~/.cargo/cooldown.toml + [[allow.exact]] edit + re-apply + 72h re-apply -> remove refuses it and names the copy of the edit.
	t.Run("P2C1-1_user_npm_login_and_cooldown_edit", func(t *testing.T) {
		tr := fakeHost(t)
		clearPrivEnv(t)
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=48"); code != 0 {
			t.Fatalf("apply 1: %d %s %s", code, out, errs)
		}
		npm1, _ := tr.Read("/var/roothome/.npmrc")
		tr.File("/var/roothome/.npmrc", npm1+"//registry.npmjs.org/:_authToken=npm_LIVE_TOK\n", 0, 0, 0o600)
		cd1, _ := tr.Read("/var/roothome/.cargo/cooldown.toml")
		editedCD := cd1 + "\n[[allow.exact]]\nname = \"my-crate\"\n"
		tr.File("/var/roothome/.cargo/cooldown.toml", editedCD, 0, 0, 0o644)

		// Same-window 48h re-apply, then 72h re-apply.
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=48"); code != 0 {
			t.Fatalf("apply 2 (48h): %d %s %s", code, out, errs)
		}
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=72"); code != 0 {
			t.Fatalf("apply 3 (72h): %d %s %s", code, out, errs)
		}
		// The edited copy holds sch's settings too, so neither it nor "no
		// file" goes back by itself: remove refuses, and names the copy.
		live, _ := tr.Read("/var/roothome/.cargo/cooldown.toml")
		cp := ""
		for _, n := range tr.Entries("/var/roothome/.cargo") {
			if c, _ := tr.Read("/var/roothome/.cargo/" + n); c == editedCD {
				cp = n
			}
		}
		if cp == "" {
			t.Fatal("no copy of the edit")
		}
		code, out, errs := runSch("", "sch", "remove", "--home-only")
		if code != 1 || !strings.Contains(out, cp) || strings.Contains(out, "remove complete") {
			t.Fatalf("remove: %d %s %s", code, out, errs)
		}
		if got, ok := tr.Read("/var/roothome/.npmrc"); !ok || got != "//registry.npmjs.org/:_authToken=npm_LIVE_TOK\n" {
			t.Fatalf("~/.npmrc = (%v, %q); want npm login token preserved", ok, got)
		}
		if got, _ := tr.Read("/var/roothome/.cargo/cooldown.toml"); got != live || !tr.Exists("/var/roothome/.cargo/"+cp) {
			t.Fatalf("cooldown.toml = %q; want it left as it was, with its copy", got)
		}
	})

	// P2C1-10 (MC22): user ~/.npmrc PriorBackup with PriorMode 0644 and live 0644 still clamps to 0600.
	t.Run("MC22_user_npmrc_0600_clamp", func(t *testing.T) {
		tr := fakeHost(t)
		clearPrivEnv(t)
		tr.File("/var/roothome/.npmrc", "ignore-scripts=false\nregistry=https://corp/\n", 0, 0, 0o644)
		if code, out, errs := runSch("", "sch", "apply", "--home-only"); code != 0 {
			t.Fatalf("apply: %d %s %s", code, out, errs)
		}
		if err := os.Chmod(filepath.Join(tr.Root, "var/roothome/.npmrc"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, out, errs := runSch("", "sch", "remove", "--home-only"); code != 0 {
			t.Fatalf("remove: %d %s %s", code, out, errs)
		}
		fi, err := os.Stat(filepath.Join(tr.Root, "var/roothome/.npmrc"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("MC22: ~/.npmrc restored mode = %04o err=%v; want 0600", fi.Mode().Perm(), err)
		}
	})

	// P2C1-4: bare-root real root.RootHome (not symlink) with pre-existing /root/.cargo/cooldown.toml
	// keeps PriorBackup in root record, restores verbatim, and leaves 0 orphan backups.
	t.Run("P2C1-4_bare_root_real_roothome_overlap", func(t *testing.T) {
		tr := fakeHost(t)
		clearPrivEnv(t)
		// Replace fakeHost's symlink /root with a real root.RootHome directory.
		os.Remove(filepath.Join(tr.Root, "root"))
		tr.Dirs(root.RootHome + "/.cargo")
		origCargo := "# custom root cooldown\n"
		tr.File(root.RootHome+"/.cargo/cooldown.toml", origCargo, 0, 0, 0o600)
		homeOf = func(int) (homes, error) { return homes{dir: root.RootHome, jvm: root.RootHome}, nil }
		before := tr.Snapshot()
		if code, out, errs := runSch("", "sch", "apply", "--env-layer=false", "--accept-user-overwrite", "--accept-overwrite="+root.RootHome+"/.cargo/cooldown.toml"); code != 0 {
			t.Fatalf("apply: %d\nout=%s\nerr=%s", code, out, errs)
		}
		if code, out, errs := runSch("", "sch", "remove"); code != 0 {
			t.Fatalf("remove: %d\nout=%s\nerr=%s", code, out, errs)
		}
		assertSameFS(t, tr, before)
	})

	// P2C1-7 + P2C2-3: non-root XDG_CONFIG_HOME outside $HOME: full apply -> --home-only remove
	// fails closed (EXIT 1) both when ~/.config/supply-chain-hardening is absent AND when it
	// exists as an empty directory, while full remove cleans everything (EXIT 0).
	t.Run("P2C1-7_external_xdg_config_home", func(t *testing.T) {
		tr := fakeHost(t)
		tr.Dir("/extxdg", testfs.UID, testfs.UserGID, 0o755)
		tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
		tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
		outA, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", tr.Root, "/extxdg", "apply")
		if err != nil || !strings.Contains(outA, "EXIT 0") || !tr.Exists("/extxdg/supply-chain-hardening/record.json") {
			t.Fatalf("apply extxdg: %v\n%s", err, outA)
		}
		outH, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", tr.Root, "/extxdg", "remove", "--home-only")
		if !strings.Contains(outH, "EXIT 1") || !strings.Contains(outH, "XDG_CONFIG_HOME outside home") {
			t.Fatalf("remove --home-only must fail closed for extxdg record:\n%s", outH)
		}
		// P2C2-3 (TEST 6B): empty local ~/.config/supply-chain-hardening/ dir must still fail closed.
		tr.Dir("/home/u/.config/supply-chain-hardening", testfs.UID, testfs.UserGID, 0o755)
		outH2, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", tr.Root, "/extxdg", "remove", "--home-only")
		if !strings.Contains(outH2, "EXIT 1") || !strings.Contains(outH2, "XDG_CONFIG_HOME outside home") {
			t.Fatalf("P2C2-3: remove --home-only with empty local record dir must fail closed:\n%s", outH2)
		}
		os.Remove(tr.Path("/home/u/.config/supply-chain-hardening"))
		outR, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", tr.Root, "/extxdg", "remove")
		if err != nil || !strings.Contains(outR, "EXIT 0") || tr.Exists("/home/u/.npmrc") || tr.Exists("/extxdg/supply-chain-hardening/record.json") {
			t.Fatalf("full remove extxdg failed: %v\n%s", err, outR)
		}
	})

	// P2C1-13: empty-stdout root helper failure prints honest message (never "nothing was changed").
	t.Run("P2C1-13_empty_stdout_root_failure", func(t *testing.T) {
		tr := fakeHost(t)
		tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
		tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
		out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRootSilentFail", tr.Root, "apply")
		if !strings.Contains(out, "EXIT 1") || !strings.Contains(out, "failed without reporting results") || strings.Contains(out, "root-apply): checked only, nothing was changed") {
			t.Fatalf("P2C1-13 empty stdout message wrong:\n%s", out)
		}
	})

	// P2C1-3: supplementary group preserved on removeUserMergedNpmrc (no GID:-1 leak to primary group).
	t.Run("P2C1-3_supplementary_group_preserved", func(t *testing.T) {
		tr := fakeHost(t)
		tr.Dir("/home/u/node", testfs.UID, testfs.UserGID, 0o755)
		tr.Dir("/home/u/node/etc", testfs.UID, testfs.UserGID, 0o755)
		const secretGID = 1002
		tr.File("/home/u/node/etc/npmrc", "registry=https://corp.invalid/\n//corp.invalid/:_authToken=SECRET\n", testfs.UID, secretGID, 0o640)
		out, err := testfs.RunAsGroups(t, testfs.UID, testfs.UserGID, []uint32{testfs.UserGID, secretGID}, "TestHelperRemoveSupGrp", tr.Root)
		if err != nil || !strings.Contains(out, "OK_GID=1002") || !strings.Contains(out, "OK_PERM=0640") {
			t.Fatalf("P2C1-3 supplementary group not preserved: err=%v\n%s", err, out)
		}
	})

	// P2C2-4 (MR2-6): user mergeNpmrc backs up & restores pre-existing matching keys
	// (ignore-scripts=true, audit=true) verbatim on apply -> remove.
	t.Run("MR2-6_user_preexisting_matching_npmrc_keys", func(t *testing.T) {
		tr := fakeHost(t)
		clearPrivEnv(t)
		orig := "ignore-scripts=true\naudit=true\nregistry=https://corp.invalid/\n"
		tr.File("/var/roothome/.npmrc", orig, 0, 0, 0o600)
		before := tr.Snapshot()
		if code, out, errs := runSch("", "sch", "apply", "--home-only"); code != 0 {
			t.Fatalf("apply: %d\n%s%s", code, out, errs)
		}
		if code, out, errs := runSch("", "sch", "remove", "--home-only"); code != 0 {
			t.Fatalf("remove: %d\n%s%s", code, out, errs)
		}
		assertSameFS(t, tr, before)
	})

	// P2C2-2: user PriorPreexisting 48h -> 72h -> remove restores original 48h bytes
	// for both user selfcheck files (~/.config/pip/pip.conf) and ~/.npmrc.
	t.Run("P2C2-2_user_preexisting_48h_to_72h_restore", func(t *testing.T) {
		src := fakeHost(t)
		clearPrivEnv(t)
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=48"); code != 0 {
			t.Fatalf("seed apply: %d\n%s%s", code, out, errs)
		}
		identPip, _ := src.Read("/var/roothome/.config/pip/pip.conf")
		identNpm, _ := src.Read("/var/roothome/.npmrc")

		tr := fakeHost(t)
		clearPrivEnv(t)
		tr.Dirs("/var/roothome/.config/pip")
		tr.File("/var/roothome/.config/pip/pip.conf", identPip, 0, 0, 0o644)
		tr.File("/var/roothome/.npmrc", identNpm, 0, 0, 0o600)
		before := tr.Snapshot()
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=48"); code != 0 {
			t.Fatalf("apply 48h: %d\n%s%s", code, out, errs)
		}
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=72"); code != 0 {
			t.Fatalf("apply 72h: %d\n%s%s", code, out, errs)
		}
		if code, out, errs := runSch("", "sch", "remove", "--home-only"); code != 0 {
			t.Fatalf("remove after 72h: %d\n%s%s", code, out, errs)
		}
		assertSameFS(t, tr, before)
	})

	// P2C2-4 (MR2-14): bare-root remove --dry-run uses RootCallerReadOnly (Decision 21).
	t.Run("MR2-14_bare_root_remove_dryrun_policy", func(t *testing.T) {
		tr := fakeHost(t)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if got := removeUserPolicy(r, 0, 0, true); got != trust.RootCallerReadOnly() {
			t.Fatalf("removeUserPolicy(0, dryRun=true) = %+v; want RootCallerReadOnly", got)
		}
		if got := removeUserPolicy(r, 0, 0, false); got != trust.RootCaller() {
			t.Fatalf("removeUserPolicy(0, dryRun=false) = %+v; want RootCaller", got)
		}
	})

	// P2C2-4 (MR2-17): user PriorBackup restore honors entry.PriorGID when live file
	// was replaced under primary group (0644 alice:sharedgrp -> restores 0640 alice:secretgrp).
	t.Run("MR2-17_user_backup_restore_preserves_prior_gid", func(t *testing.T) {
		tr := fakeHost(t)
		tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o755)
		tr.Dir("/home/u/.config/pip", testfs.UID, testfs.UserGID, 0o755)
		const secretGID = 1002
		tr.File("/home/u/.config/pip/pip.conf", "[global]\nsecret=1\n", testfs.UID, secretGID, 0o640)
		out, err := testfs.RunAsGroups(t, testfs.UID, testfs.UserGID, []uint32{testfs.UserGID, secretGID}, "TestHelperRemoveBackupSupGrp", tr.Root)
		if err != nil || !strings.Contains(out, "OK_GID=1002") || !strings.Contains(out, "OK_PERM=0640") {
			t.Fatalf("MR2-17 user backup PriorGID not preserved: err=%v\n%s", err, out)
		}
	})

	// P2C2-5 (EDGE 1): bare-root $HOME symlinked/aliased to root.RootHome skips overlapping
	// root-allowlisted files in userHalf so rootHalf owns them once (including D3 Kept on .yarnrc.yml).
	t.Run("P2C2-5_bare_root_home_alias_overlap", func(t *testing.T) {
		tr := fakeHost(t)
		clearPrivEnv(t)
		os.Remove(tr.Path("/root"))
		tr.Dirs(root.RootHome+"/.cargo", "/var")
		tr.Link("/var/roothome-alias", root.RootHome, 0, 0)
		tr.File(root.RootHome+"/.cargo/cooldown.toml", "# pre-existing alias cooldown\n", 0, 0, 0o600)
		tr.File(root.RootHome+"/.yarnrc.yml", "npmAuthToken: KEEP_ME\n", 0, 0, 0o600)
		homeOf = func(int) (homes, error) { return homes{dir: "/var/roothome-alias", jvm: "/var/roothome-alias"}, nil }
		if code, out, errs := runSch("", "sch", "apply", "--env-layer=false", "--accept-user-overwrite", "--accept-overwrite="+root.RootHome+"/.cargo/cooldown.toml"); code != 0 {
			t.Fatalf("apply alias: %d\n%s%s", code, out, errs)
		}
		if got, _ := tr.Read(root.RootHome + "/.yarnrc.yml"); got != "npmAuthToken: KEEP_ME\n" {
			t.Fatalf("P2C2-5: .yarnrc.yml was overwritten despite D3 Kept: %q", got)
		}
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		rec, _, err := root.ReadRecord(r, root.DefaultAllowlist())
		if err != nil || rec.Files[root.RootHome+"/.cargo/cooldown.toml"].Prior != root.PriorBackup {
			t.Fatalf("P2C2-5: root record missing PriorBackup for cooldown.toml: err=%v entry=%+v", err, rec.Files[root.RootHome+"/.cargo/cooldown.toml"])
		}
		if code, out, errs := runSch("", "sch", "remove"); code != 0 {
			t.Fatalf("remove alias: %d\n%s%s", code, out, errs)
		}
		if got, _ := tr.Read(root.RootHome + "/.cargo/cooldown.toml"); got != "# pre-existing alias cooldown\n" {
			t.Fatalf("P2C2-5: cooldown.toml not restored: %q", got)
		}
	})
}

func TestHelperWithXDG(t *testing.T) { sessionWithXDG(t, testfs.ChildArgs(t)) }

func sessionWithXDG(t *testing.T, args []string) {
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	t.Setenv("XDG_CONFIG_HOME", args[1])
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	runRootRemoveHelper = func(string, bool, []string, io.Writer, io.Writer) error { return nil }
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

func TestHelperRootSilentFail(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error {
		return fmt.Errorf("signal: killed")
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[1:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

func TestHelperRemoveSupGrp(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	pol := trust.User(testfs.UID)
	h, err := r.OpenDir("/home/u/node/etc", pol)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// Simulate apply's merged npmrc staying 0640 1000:1002, then run removeUserMergedNpmrc.
	orig := "registry=https://corp.invalid/\n//corp.invalid/:_authToken=SECRET\n"
	mres, merr := npmrc.Merge([]byte(orig), true, []byte("; Managed by supply-chain-hardening\nignore-scripts=true\n"))
	if merr != nil {
		t.Fatal(merr)
	}
	if err := os.WriteFile(filepath.Join(args[0], "home/u/node/etc/npmrc"), mres.Content, 0o640); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(mres.Content)
	res, done := removeUserMergedNpmrc(h, "npmrc", "/home/u/node/etc/npmrc", root.RecordEntry{
		SHA256: hex.EncodeToString(sum[:]), Prior: root.PriorMergedNpmrc, PriorMode: 0o640,
	}, sum, testfs.UID, true, false, false, func(o safefs.Outcome) string { return string(o) }, func(d string) (report.Result, bool) {
		return report.Result{Outcome: report.Refused, Detail: d}, false
	})
	if !done || res.Outcome != "restored" {
		t.Fatalf("removeUserMergedNpmrc: done=%v res=%+v", done, res)
	}
	meta, err := safefs.Stat(h, "npmrc")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("OK_GID=%d OK_PERM=%04o\n", meta.Info.GID, meta.Info.Perm())
}

func TestHelperRemoveBackupSupGrp(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	pol := trust.User(testfs.UID)
	h, err := r.OpenDir("/home/u/.config/pip", pol)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// Copy original 0640 1000:1002 file to 0600 backup, then replace live file as 0644 1000:1000.
	orig := []byte("[global]\nsecret=1\n")
	origSum := sha256.Sum256(orig)
	bak, err := safefs.CopyBeside(h, "pip.conf")
	if err != nil {
		t.Fatal(err)
	}
	managed := []byte("; managed\n[global]\nonly-binary = :all:\n")
	managedSum := sha256.Sum256(managed)
	if _, err := safefs.CreateOrReplace(h, "pip.conf", managed, safefs.Options{
		UID: testfs.UID, GID: testfs.UserGID, Mode: 0o644, Prev: &origSum,
	}); err != nil {
		t.Fatal(err)
	}
	priorGID := uint32(1002)
	res, done := removeUserFile(h, "pip.conf", "/home/u/.config/pip/pip.conf", root.RecordEntry{
		SHA256:       hex.EncodeToString(managedSum[:]),
		Prior:        root.PriorBackup,
		Backup:       filepath.Base(bak),
		BackupSHA256: hex.EncodeToString(origSum[:]),
		PriorMode:    0o640,
		PriorGID:     &priorGID,
	}, testfs.UID, true, false, func(o safefs.Outcome) string { return string(o) })
	if !done || res.Outcome != "restored" {
		t.Fatalf("removeUserFile PriorBackup: done=%v res=%+v", done, res)
	}
	meta, err := safefs.Stat(h, "pip.conf")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("OK_GID=%d OK_PERM=%04o\n", meta.Info.GID, meta.Info.Perm())
}
