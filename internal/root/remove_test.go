//go:build linux || darwin

package root

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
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

	// Non-allowlisted path injected into root record.json with REAL sha256 is
	// strictly refused by e.Allow.MatchFileOp (P2C1-10, kills MC15).
	tr2, ex2 := hostTree(t)
	shadowBytes := "root:*:0:0:::\n"
	shadowSum := sha256.Sum256([]byte(shadowBytes))
	tr2.File("/etc/shadow", shadowBytes, 0, 0, 0o600)
	tr2.Dirs(RecordDir)
	tr2.File(RecordDir+"/"+RecordName, `{"schema":"sch.root-record/v1","files":{"/etc/shadow":{"sha256":"`+hex.EncodeToString(shadowSum[:])+`","prior":"absent"}}}`+"\n", 0, 0, 0o644)
	rs2 := ex2.Remove(context.Background())
	if !report.AnyRefused(rs2) || !tr2.Exists("/etc/shadow") || !strings.Contains(rs2[0].Detail, "not on the root allowlist") {
		t.Fatalf("non-allowlisted /etc/shadow was not refused by allowlist: %+v", rs2)
	}
	// P2C1-12: re-running Remove with no removable entries and nil Intent leaves record.json unchanged.
	rs2b := ex2.Remove(context.Background())
	if got := rs2b[len(rs2b)-1].Outcome; got != string(safefs.Unchanged) {
		t.Fatalf("P2C1-12: repeat partial Remove rewrote record.json: %+v", rs2b[len(rs2b)-1])
	}

	// P2C1-10 (MC16): record.json self-entry is explicitly refused.
	tr3, ex3 := hostTree(t)
	tr3.Dirs(RecordDir)
	recPath := RecordDir + "/" + RecordName
	tr3.File(recPath, `{"schema":"sch.root-record/v1","files":{"`+recPath+`":{"sha256":"`+strings.Repeat("c", 64)+`","prior":"absent"}}}`+"\n", 0, 0, 0o644)
	rs3 := ex3.Remove(context.Background())
	if !report.AnyRefused(rs3) || !strings.Contains(rs3[0].Detail, "record.json cannot be listed") {
		t.Fatalf("MC16: record.json self-entry not refused: %+v", rs3)
	}

	// P2C1-10 (MC17): PriorMode > 0644 clamped to 0644 even when live file is 0666.
	tr4, ex4 := hostTree(t)
	tr4.File("/etc/pip.conf", "[global]\norig=1\n", 0, 0, 0o644)
	if rs := ex4.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}, f); report.AnyRefused(rs) {
		t.Fatalf("apply tr4: %+v", rs)
	}
	rawRec4, _ := tr4.Read(recPath)
	tr4.File(recPath, strings.Replace(rawRec4, `"prior_mode": 420`, `"prior_mode": 438`, 1), 0, 0, 0o644) // 0666 = 438
	// As root would write the pair (XF1-4).
	rebindPrivate(t, tr4)
	if err := os.Chmod(filepath.Join(tr4.Root, "etc/pip.conf"), 0o666); err != nil {
		t.Fatal(err)
	}
	if rs := ex4.Remove(context.Background()); report.AnyRefused(rs) {
		t.Fatalf("MC17 remove: %+v", rs)
	}
	fi4, err := os.Stat(filepath.Join(tr4.Root, "etc/pip.conf"))
	if err != nil || fi4.Mode().Perm() != 0o644 {
		t.Fatalf("MC17: restored mode = %04o err=%v; want 0644", fi4.Mode().Perm(), err)
	}
}

func TestRootRemoveRound1Regressions(t *testing.T) {
	f := Facts{Now: fixedTestNow}

	// P2C1-1: absent /etc/npmrc and /etc/environment -> apply(48h) -> admin appends
	// token & DATABASE_URL -> re-apply(72h) -> remove preserves user lines!
	t.Run("P2C1-1_keep_post_apply_lines_on_absent_merged", func(t *testing.T) {
		tr, ex := hostTree(t)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 1: %+v", rs)
		}
		curNpm, _ := tr.Read("/etc/npmrc")
		tr.File("/etc/npmrc", curNpm+"//corp.invalid/:_authToken=CORP_SECRET\n", 0, 0, 0o644)
		curEnv, _ := tr.Read("/etc/environment")
		tr.File("/etc/environment", curEnv+"DATABASE_URL=postgres://secret\n", 0, 0, 0o644)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true, EnvLayer: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 2: %+v", rs)
		}
		if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
			t.Fatalf("remove: %+v", rs)
		}
		if got, ok := tr.Read("/etc/npmrc"); !ok || got != "//corp.invalid/:_authToken=CORP_SECRET\n" {
			t.Fatalf("/etc/npmrc = (%v, %q); want token preserved", ok, got)
		}
		if got, ok := tr.Read("/etc/environment"); !ok || got != "DATABASE_URL=postgres://secret\n" {
			t.Fatalf("/etc/environment = (%v, %q); want DATABASE_URL preserved", ok, got)
		}
	})

	// P2C1-5: pre-existing identical ignore-scripts=true & audit=true backed up and restored verbatim.
	t.Run("P2C1-5_restore_preexisting_matching_npmrc_keys", func(t *testing.T) {
		tr, ex := hostTree(t)
		orig := "ignore-scripts=true\naudit=true\nregistry=https://corp.invalid/\n"
		tr.File("/etc/npmrc", orig, 0, 0, 0o640)
		before := tr.Snapshot()
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply: %+v", rs)
		}
		if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
			t.Fatalf("remove: %+v", rs)
		}
		assertSameFS(t, tr, before)
	})

	// P2C1-6: PriorGID narrowing on --accept-overwrite (0640 root:devs -> 0600 root:root with note)
	// AND never widen a tightened live merged /etc/npmrc (0640 -> chmod 0600 -> stays 0600).
	t.Run("P2C1-6_prior_gid_and_no_mode_widening", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.File("/etc/pip.conf", "[global]\nsecret=1\n", 0, testfs.UserGID, 0o640)
		tr.File("/etc/npmrc", "ignore-scripts=false\nregistry=https://corp/\n", 0, testfs.UserGID, 0o640)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}, f); report.AnyRefused(rs) {
			t.Fatalf("apply: %+v", rs)
		}
		if err := os.Chmod(filepath.Join(tr.Root, "etc/npmrc"), 0o600); err != nil {
			t.Fatal(err)
		}
		rs := ex.Remove(context.Background())
		if report.AnyRefused(rs) {
			t.Fatalf("remove: %+v", rs)
		}
		fiPip, _ := os.Stat(filepath.Join(tr.Root, "etc/pip.conf"))
		if fiPip.Mode().Perm() != 0o600 {
			t.Fatalf("pip.conf mode = %04o; want 0600 (narrowed when original gid could not stay)", fiPip.Mode().Perm())
		}
		fiNpm, _ := os.Stat(filepath.Join(tr.Root, "etc/npmrc"))
		if fiNpm.Mode().Perm() != 0o600 {
			t.Fatalf("npmrc mode = %04o; want 0600 (must not widen tightened live mode)", fiNpm.Mode().Perm())
		}
	})

	// P2C1-8: pre-existing identical file is recorded as PriorPreexisting and kept on remove;
	// if overwritten by a later window change, a 0600 backup restores the original 48h bytes.
	t.Run("P2C1-8_preexisting_identical_preserved", func(t *testing.T) {
		src, srcEx := hostTree(t)
		srcEx.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f)
		identPip, _ := src.Read("/etc/pip.conf")

		tr, ex := hostTree(t)
		tr.File("/etc/pip.conf", identPip, 0, 0, 0o644)
		before := tr.Snapshot()
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 48h: %+v", rs)
		}
		rec, _, _ := ReadRecord(ex.Resolver, ex.Allow)
		if rec.Files["/etc/pip.conf"].Prior != PriorPreexisting {
			t.Fatalf("expected PriorPreexisting, got %+v", rec.Files["/etc/pip.conf"])
		}
		if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
			t.Fatalf("remove after identical apply: %+v", rs)
		}
		assertSameFS(t, tr, before)

		// Now apply(48h) -> apply(72h) -> remove: must restore original 48h identPip!
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 48h b: %+v", rs)
		}
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 72h: %+v", rs)
		}
		if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
			t.Fatalf("remove after 72h: %+v", rs)
		}
		assertSameFS(t, tr, before)
	})

	// P2C1-1b: pre-existing /etc/npmrc backed up (PriorBackup) -> post-apply token
	// appended -> repeat apply (72h) -> remove MUST NOT restore stale backup and
	// destroy the post-apply token; it must refuse and leave both file and backup.
	t.Run("P2C1-1b_prior_backup_post_apply_edit_never_clobbered", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.File("/etc/npmrc", "ignore-scripts=true\n//old.invalid/:_authToken=OLD_TOK\n", 0, 0, 0o600)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 48h: %+v", rs)
		}
		cur, _ := tr.Read("/etc/npmrc")
		tr.File("/etc/npmrc", cur+"//new.invalid/:_authToken=NEW_TOK\n", 0, 0, 0o600)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 72h: %+v", rs)
		}
		rs := ex.Remove(context.Background())
		if !report.AnyRefused(rs) {
			t.Fatalf("expected refusal when post-apply edit conflicts with stale PriorBackup: %+v", rs)
		}
		got, ok := tr.Read("/etc/npmrc")
		if !ok || !strings.Contains(got, "NEW_TOK") || !strings.Contains(got, "OLD_TOK") {
			t.Fatalf("/etc/npmrc lost token: ok=%v got=%q", ok, got)
		}
		rec, hasRec, err := ReadRecord(ex.Resolver, ex.Allow)
		if err != nil || !hasRec || rec.Files["/etc/npmrc"].Prior != PriorBackup || rec.Files["/etc/npmrc"].Backup == "" {
			t.Fatalf("record should keep backup entry intact: hasRec=%v err=%v entry=%+v", hasRec, err, rec.Files["/etc/npmrc"])
		}
		if !tr.Exists("/etc/" + rec.Files["/etc/npmrc"].Backup) {
			t.Fatalf("backup %s missing after refused remove", rec.Files["/etc/npmrc"].Backup)
		}
	})

	// P2C2-1 (TEST 3D): PriorBackup (B1) -> post-apply conflicting edit (fund=true + NEW_TOK)
	// -> repeat apply (creates B2 containing Apply #1's managed block) -> SetEntryWithPrev
	// MUST keep B1+H1 intact so remove refuses cleanly instead of restoring hardened B2,
	// exiting 0, deleting record.json, and orphaning B1.
	t.Run("P2C2-1_prior_backup_repeat_conflicting_edit_preserves_B1", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.File("/etc/npmrc", "ignore-scripts=false\n//old.invalid/:_authToken=OLD_TOK_B1\n", 0, 0, 0o600)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 48h: %+v", rs)
		}
		rec1, _, _ := ReadRecord(ex.Resolver, ex.Allow)
		b1 := rec1.Files["/etc/npmrc"].Backup
		if b1 == "" {
			t.Fatalf("expected B1 backup after apply 48h, got %+v", rec1.Files["/etc/npmrc"])
		}
		cur, _ := tr.Read("/etc/npmrc")
		tr.File("/etc/npmrc", cur+"fund=true\n//new.invalid/:_authToken=NEW_TOK_B2\n", 0, 0, 0o600)
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 72h: %+v", rs)
		}
		rs := ex.Remove(context.Background())
		if !report.AnyRefused(rs) {
			t.Fatalf("P2C2-1: expected refusal rather than restoring still-hardened B2: %+v", rs)
		}
		got, ok := tr.Read("/etc/npmrc")
		if !ok || !strings.Contains(got, "NEW_TOK_B2") || !strings.Contains(got, "OLD_TOK_B1") {
			t.Fatalf("/etc/npmrc lost token: ok=%v got=%q", ok, got)
		}
		rec2, hasRec, err := ReadRecord(ex.Resolver, ex.Allow)
		if err != nil || !hasRec || rec2.Files["/etc/npmrc"].Backup != b1 {
			t.Fatalf("P2C2-1: record must retain original B1 (%s), got hasRec=%v err=%v entry=%+v", b1, hasRec, err, rec2.Files["/etc/npmrc"])
		}
		if !tr.Exists("/etc/" + b1) {
			t.Fatalf("original B1 backup %s missing", b1)
		}
	})

	// P2C2-2: PriorPreexisting 48h -> 72h -> remove restores original 48h bytes
	// for both /etc/npmrc and /etc/environment (not just /etc/pip.conf).
	t.Run("P2C2-2_preexisting_48h_to_72h_npmrc_and_env", func(t *testing.T) {
		src, srcEx := hostTree(t)
		srcEx.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, f)
		identNpm, _ := src.Read("/etc/npmrc")
		identEnv, _ := src.Read("/etc/environment")

		tr, ex := hostTree(t)
		tr.File("/etc/npmrc", identNpm, 0, 0, 0o644)
		tr.File("/etc/environment", identEnv, 0, 0, 0o644)
		before := tr.Snapshot()
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 48h: %+v", rs)
		}
		rec, _, _ := ReadRecord(ex.Resolver, ex.Allow)
		if rec.Files["/etc/npmrc"].Prior != PriorPreexisting || rec.Files["/etc/environment"].Prior != PriorPreexisting {
			t.Fatalf("expected PriorPreexisting for npmrc & env, got npm=%+v env=%+v", rec.Files["/etc/npmrc"], rec.Files["/etc/environment"])
		}
		if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true, EnvLayer: true}, f); report.AnyRefused(rs) {
			t.Fatalf("apply 72h: %+v", rs)
		}
		if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
			t.Fatalf("remove after 72h: %+v", rs)
		}
		assertSameFS(t, tr, before)
	})
}

// rebindPrivate rewrites root's private record for the record.json now on
// disk, as root's own write of the pair would (XF1-4): for tests that edit
// record.json by hand.
func rebindPrivate(t *testing.T, tr *testfs.Tree) {
	t.Helper()
	pub, ok := tr.Read(recordAbs)
	if !ok {
		t.Fatal("no record.json")
	}
	raw, ok := tr.Read(privAbs)
	if !ok {
		t.Fatal("no private record")
	}
	var priv map[string]any
	if err := json.Unmarshal([]byte(raw), &priv); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(pub))
	priv["record_sha256"] = hex.EncodeToString(sum[:])
	out, err := json.Marshal(priv)
	if err != nil {
		t.Fatal(err)
	}
	tr.File(privAbs, string(out)+"\n", 0, 0, 0o600)
}
