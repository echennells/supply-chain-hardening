//go:build linux

package root

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

func TestUnusableRootHistory(t *testing.T) {
	for _, kind := range []string{"invalid", "incompatible", "interrupted"} {
		t.Run(kind, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0640)
			o := p2d2Opts(48)
			if kind == "interrupted" {
				tr.Dirs(RecordDir)
				tr.File(RecordDir+"/"+safefs.ApplyPending, "pending", 0, 0, 0600)
			} else {
				p2d2Apply(t, ex, o, "initial apply")
				for _, path := range []string{recordAbs, privAbs} {
					raw, _ := tr.Read(path)
					if kind == "invalid" {
						raw = "{"
					} else {
						raw = strings.Replace(raw, "{", `{"unexpected":true,`, 1)
					}
					tr.File(path, raw, 0, 0, 0600)
				}
			}
			before := tr.Snapshot()
			o.SkipRefused = true
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); !report.AnyRefused(rs) {
					t.Fatal("accepted ambiguous history")
				}
				if rs := ex.Remove(context.Background()); !report.AnyRefused(rs) {
					t.Fatal("removed with ambiguous history")
				}
				tr.SameSnapshot(before)
			}
		})
	}
}

func TestRootEditedWholeFiles(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	o := Options{Configs: true, ReleaseAgeHours: 48}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	path := RootHome + "/.config/composer/config.json"
	data, ok := tr.Read(path)
	if !ok || !strings.Contains(data, "172800") {
		t.Fatal("missing control")
	}
	tr.File(path, strings.Replace(data, "172800", "2592000", 1), 0, 0, 0644)
	tr.File(RootHome+"/.yarnrc.yml", "", 0, 0, 0644)
	before := tr.Snapshot()
	for _, hours := range []int{48, 720} {
		o.ReleaseAgeHours = hours
		rs := ex.Apply(context.Background(), o, f)
		for _, p := range []string{path, RootHome + "/.yarnrc.yml"} {
			if xf1Result(rs, p).Outcome != report.Refused {
				t.Fatalf("did not preserve %s: %s", p, xr1Outcomes(rs))
			}
		}
		tr.SameSnapshot(before)
	}
}

func TestComposerReapplyKeepsAudit(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	version := policy.MustVersion("2.11.4")
	f.SystemComposer.Version = &version
	o := Options{Configs: true, ReleaseAgeHours: 48}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	path := RootHome + "/.config/composer/config.json"
	data, ok := tr.Read(path)
	if !ok || !strings.Contains(data, "block-insecure") {
		t.Fatal("missing control")
	}
	f.SystemComposer.Version = nil
	for _, dry := range []bool{true, false} {
		ex.DryRun = dry
		rs := ex.Apply(context.Background(), o, f)
		current, _ := tr.Read(path)
		if res := xf1Result(rs, path); current != data || res.Outcome != report.Kept || !strings.Contains(res.Detail, "audit settings") || report.AnyRefused(rs) {
			t.Errorf("archive no longer identified, dry=%t: %+v", dry, res)
		}
	}
	// The other files get the new waiting time, and the kept one stays sch's.
	o.ReleaseAgeHours = 96
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) || xf1Result(rs, "/etc/npmrc").Outcome != "replaced" {
		t.Error(xr1Outcomes(rs))
	}
	if current, _ := tr.Read(path); current != data {
		t.Error("changed")
	}
	// One somebody edited is refused as before.
	edited := strings.Replace(data, "172800", "3", 1)
	tr.File(path, edited, 0, 0, 0o644)
	if res := xf1Result(ex.Apply(context.Background(), o, f), path); res.Outcome != report.Refused || !strings.Contains(res.Detail, "changed since the last apply") {
		t.Errorf("edited: %+v", res)
	}
	tr.File(path, data, 0, 0, 0o644)
	if rs := ex.Remove(context.Background()); report.AnyRefused(rs) || tr.Exists(path) {
		t.Errorf("remove:\n%s", xr1Outcomes(rs))
	}
}

func TestRootComposerOriginal(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		f := Facts{Now: fixedTestNow, HasRootHome: true, RootHasDotComposer: legacy, RootHasConfigComposer: !legacy}
		dir := RootHome + "/.config/composer"
		if legacy {
			dir = RootHome + "/.composer"
		}
		for _, original := range []string{"{\"config\":{}}\n", "{}", "{\"config\":{\"vendor-extension\":true}}\n", ""} {
			tr, ex := hostTree(t)
			tr.Dirs(RootHome, RootHome+"/.config", dir)
			path := dir + "/config.json"
			if original != "" {
				tr.File(path, original, 0, 0, 0600)
			}
			o := Options{Configs: true, ReleaseAgeHours: 48, ComposerVersion: "2.11.4"}
			before := tr.Snapshot()
			ex.DryRun = true
			if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
				t.Fatal(xr1Outcomes(rs))
			}
			tr.SameSnapshot(before)
			ex.DryRun = false
			for _, hours := range []int{48, 48, 72} {
				o.ReleaseAgeHours = hours
				if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				value, ok := tr.Read(path)
				foreign := strings.Contains(original, "vendor-extension")
				if !ok || (foreign && value != original) || (!foreign && !strings.Contains(value, "cooldown")) {
					t.Fatalf("unexpected apply at %s", path)
				}
				if len(tr.Entries(dir)) > 2 {
					t.Fatal("surplus copies")
				}
			}
			if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
				t.Fatal(xr1Outcomes(rs))
			}
			got, ok := tr.Read(path)
			if got != original || ok != (original != "") {
				t.Errorf("failed to recover %s (original length %d)", path, len(original))
				continue
			}
			if ok && !strings.HasPrefix(tr.Snapshot()[path], "-rw------- ") {
				t.Error("original permissions changed")
			}
		}
	}
}

func TestRootComposerRecoveryGuard(t *testing.T) {
	const dir = RootHome + "/.config/composer"
	const path = dir + "/config.json"
	const unrelated = path + ".1.2026-12-09@00:00:00~"
	for _, kind := range []string{"zero", "special", "foreign-owner", "group-writable", "access", "default", "unrelated", "lost", "altered"} {
		t.Run(kind, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.Dirs(RootHome, RootHome+"/.config", dir)
			f := Facts{Now: fixedTestNow, HasRootHome: true, RootHasConfigComposer: true}
			o := Options{Configs: true, ReleaseAgeHours: 48, ComposerVersion: "2.11.4"}
			tr.File(path, "{}", 0, 0, 0600)
			switch kind {
			case "zero":
				tr.File(path, "{}", 0, 0, 0)
			case "special":
				if err := unix.Chmod(tr.Path(path), 01600); err != nil {
					t.Fatal(err)
				}
			case "foreign-owner":
				tr.File(path, "{}", 1001, 0, 0600)
			case "group-writable":
				tr.File(path, "{}", 0, 42, 0660)
			case "access", "default":
				p := path
				if kind == "default" {
					p = dir
				}
				if err := unix.Setxattr(tr.Path(p), "system.posix_acl_"+kind, posixACL(2003, 4, 4), 0); err != nil {
					t.Skip(err)
				}
			case "unrelated":
				tr.File(unrelated, "{}", 0, 0, 0600)
				if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				if got, ok := tr.Read(unrelated); !ok || got != "{}" {
					t.Fatal("consumed an unrelated copy")
				}
				return
			case "lost", "altered":
				if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				if len(tr.Entries(dir)) != 2 {
					t.Fatal("missing control copy")
				}
				for _, n := range tr.Entries(dir) {
					if safefs.IsBackupName("config.json", n) {
						p := dir + "/" + n
						if kind == "lost" {
							if err := os.Remove(tr.Path(p)); err != nil {
								t.Fatal(err)
							}
						} else {
							tr.File(p, "changed", 0, 0, 0600)
						}
					}
				}
				o.ReleaseAgeHours = 72
			}
			before := tr.Snapshot()[path]
			entries := len(tr.Entries(dir))
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				rs := ex.Apply(context.Background(), o, f)
				if xf1Result(rs, path).Outcome != report.Refused || tr.Snapshot()[path] != before || len(tr.Entries(dir)) != entries {
					t.Errorf("unsafe recovery permitted (preview %t)", dry)
				}
			}
		})
	}
}

func TestRootComposerPackagedLayout(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome, RootHome+"/.config/composer")
	const ignored = RootHome + "/.config/composer/config.json"
	const active = RootHome + "/.composer/config.json"
	tr.File(ignored, "{}", 0, 0, 0600)
	f := Facts{Now: fixedTestNow, HasRootHome: true, RootHasConfigComposer: true, SystemUsesDotComposer: true}
	version := policy.MustVersion("2.11.4")
	f.SystemComposer.Version = &version
	o := Options{Configs: true, ReleaseAgeHours: 48, ComposerVersion: "2.5.5"}
	for _, dry := range []bool{true, false} {
		ex.DryRun = dry
		if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
			t.Fatal(xr1Outcomes(rs))
		}
		if got, ok := tr.Read(active); ok == dry || (!dry && !strings.Contains(got, "block-insecure")) {
			t.Fatal("wrong system package version or destination")
		}
	}
	if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	if _, ok := tr.Read(active); ok {
		t.Fatal("settings left behind")
	}
	if v, ok := tr.Read(ignored); !ok || v != "{}" {
		t.Fatal("modified unused config")
	}
}

func TestRootComposerMissingOriginal(t *testing.T) {
	const dir = RootHome + "/.config/composer"
	const path = dir + "/config.json"
	for _, identical := range []bool{false, true} {
		for _, parent := range []bool{false, true} {
			tr, ex := hostTree(t)
			tr.Dirs(RootHome, dir)
			f := Facts{Now: fixedTestNow, HasRootHome: true, RootHasConfigComposer: true}
			o := Options{Configs: true, ReleaseAgeHours: 48, ComposerVersion: "2.11.4"}
			original := "{}"
			if identical {
				steps, err := compute(o, f)
				if err != nil {
					t.Fatal(err)
				}
				for _, s := range steps {
					if s.dest == path {
						original = string(s.content)
					}
				}
				if original == "{}" {
					t.Fatal("missing control")
				}
			}
			tr.File(path, original, 0, 0, 0600)
			if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
				t.Fatal(xr1Outcomes(rs))
			}
			for _, name := range tr.Entries(dir) {
				if err := os.Remove(tr.Path(dir + "/" + name)); err != nil {
					t.Fatal(err)
				}
			}
			if parent {
				if err := os.Remove(tr.Path(dir)); err != nil {
					t.Fatal(err)
				}
				f.RootHasConfigComposer = false
			}
			o.ReleaseAgeHours = 72
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				if rs := ex.Apply(context.Background(), o, f); xf1Result(rs, path).Outcome != report.Refused {
					t.Errorf("recreated missing original (matched=%t, parent removed=%t, dry=%t)", identical, parent, dry)
				}
			}
			if rs := ex.Remove(context.Background()); !report.AnyRefused(rs) {
				t.Error("claimed success after losing the original")
			}
			rec, _, err := loadRecord(ex)
			if _, ok := rec.Files[path]; !ok || err != nil {
				t.Fatal("lost recovery record")
			}
		}
	}
}

// Root's own Composer file, as v2 and earlier builds wrote it: recorded, and
// with abandoned packages blocked too. Apply replaces it, and dropping that
// setting is no loss of the audit settings (TestComposerReapplyKeepsAudit is
// the control).
func TestRootComposerOldAbandonedBlockReplaced(t *testing.T) {
	raw, err := os.ReadFile("../render/testdata/v2/blobs/user-composer-332ffb62ca35a000") // v2's, for 2.9.0
	if err != nil {
		t.Fatal(err)
	}
	old := string(raw)
	const path = RootHome + "/.config/composer/config.json"
	for _, recorded := range []bool{true, false} {
		tr, ex := hostTree(t)
		tr.Dirs(RootHome, filepath.Dir(path))
		f := Facts{Now: fixedTestNow, HasRootHome: true}
		version := policy.MustVersion("2.9.0")
		f.SystemComposer.Version = &version
		o := Options{Configs: true, ReleaseAgeHours: 48}
		if recorded {
			if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
				t.Fatal(xr1Outcomes(rs))
			}
			now, _ := tr.Read(path)
			sha := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
			edited := 0
			for _, rec := range []string{recordAbs, privAbs} {
				if body, ok := tr.Read(rec); ok {
					edited += strings.Count(body, sha(now))
					tr.File(rec, strings.ReplaceAll(body, sha(now), sha(old)), 0, 0, 0o600)
				}
			}
			if edited == 0 {
				t.Fatal("no record to age")
			}
		}
		tr.File(path, old, 0, 0, 0o644)
		rs := ex.Apply(context.Background(), o, f)
		got, _ := tr.Read(path)
		if res := xf1Result(rs, path); res.Outcome != "replaced" || !strings.Contains(old, "block-abandoned") ||
			strings.Contains(got, "block-abandoned") || !strings.Contains(got, `"block-insecure": true`) || !strings.Contains(got, `"abandoned": "fail"`) {
			t.Errorf("recorded=%t: %+v\n%s", recorded, res, got)
		}
		if res := xf1Result(ex.Apply(context.Background(), o, f), path); res.Outcome != "unchanged" {
			t.Errorf("recorded=%t, a second time: %+v", recorded, res)
		}
	}
}

func TestRootComposerUnknownSystem(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	tr.File("/usr/bin/composer", "unknown", 0, 0, 0755)
	f := Gather(ex.Resolver, DefaultAllowlist(), func() (*trust.Handle, error) { return nil, os.ErrNotExist })
	o := Options{Configs: true, ReleaseAgeHours: 48, ComposerVersion: "2.11.4"}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	if body, ok := tr.Read(RootHome + "/.config/composer/config.json"); !ok || strings.Contains(body, "block-insecure") {
		t.Fatal("unrecognized system package borrowed caller version")
	}
}

func TestRootComposerChangedDestination(t *testing.T) {
	tr, ex := hostTree(t)
	const dir = RootHome + "/.composer"
	tr.Dirs(dir)
	tr.File(dir+"/config.json", "{}", 0, 0, 0600)
	f := Facts{Now: fixedTestNow, HasRootHome: true, RootHasDotComposer: true}
	o := Options{Configs: true, ReleaseAgeHours: 48}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	if err := os.Rename(tr.Path(dir), tr.Path(RootHome+"/saved")); err != nil {
		t.Fatal(err)
	}
	f.RootHasDotComposer = false
	if rs := ex.Apply(context.Background(), o, f); !report.AnyRefused(rs) {
		t.Fatal("lost original under other layout")
	}
}

func TestRootComposerDefaultACLNewFile(t *testing.T) {
	for _, dir := range []string{RootHome, RootHome + "/.config/composer"} {
		tr, ex := hostTree(t)
		tr.Dirs(dir)
		if err := unix.Setxattr(tr.Path(dir), "system.posix_acl_default", posixACL(2003, 4, 4), 0); err != nil {
			t.Skip(err)
		}
		f := Facts{Now: fixedTestNow, HasRootHome: true}
		for _, dry := range []bool{true, false} {
			ex.DryRun = dry
			rs := ex.Apply(context.Background(), Options{Configs: true, ReleaseAgeHours: 48}, f)
			if xf1Result(rs, RootHome+"/.config/composer/config.json").Outcome != report.Refused {
				t.Error("accepted inherited ACL on first apply")
			}
		}
	}
}

func TestRootComposerBackupBeforeSwitch(t *testing.T) {
	tr, ex := hostTree(t)
	const dir = RootHome + "/.composer"
	tr.Dirs(dir)
	tr.File(dir+"/config.json", "{}", 0, 0, 0600)
	f := Facts{Now: fixedTestNow, HasRootHome: true, RootHasDotComposer: true}
	o := Options{Configs: true, ReleaseAgeHours: 48}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	for _, file := range tr.Entries(dir) {
		if safefs.IsBackupName("config.json", file) {
			if err := os.Remove(tr.Path(dir + "/" + file)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tr.Dirs(RootHome + "/.config/composer")
	f.RootHasConfigComposer = true
	before := tr.Snapshot()
	if rs := ex.Apply(context.Background(), o, f); !report.AnyRefused(rs) {
		t.Error("unexpectedly applied over a second directory")
	}
	tr.SameSnapshot(before)
}

func TestRootComposerIndependentOfUser(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	path := RootHome + "/.config/composer/config.json"
	for _, v := range []string{"2.11.4", "", "2.5.5", "2.11.4"} {
		o := Options{Configs: true, ReleaseAgeHours: 48, ComposerVersion: v}
		if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
			t.Fatal(xr1Outcomes(rs))
		}
		if raw, ok := tr.Read(path); !ok || strings.Contains(raw, "block-insecure") {
			t.Errorf("user version %q changed system defaults", v)
		}
	}
}

func TestRootComposerRemovalTrust(t *testing.T) {
	tr, ex := hostTree(t)
	const dir = RootHome + "/.config/composer"
	const path = dir + "/config.json"
	tr.Dirs(dir)
	tr.File(path, "{}", 0, 0, 0600)
	if rs := ex.Apply(context.Background(), Options{Configs: true, ReleaseAgeHours: 48}, Facts{Now: fixedTestNow, HasRootHome: true}); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	if err := os.Chmod(tr.Path(path), 0660); err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		ex.DryRun = dry
		rs := ex.Remove(context.Background())
		if xf1Result(rs, path).Outcome != report.Refused {
			t.Fatal("restored over an untrusted file")
		}
	}
	if err := os.Chmod(tr.Path(path), 0600); err != nil {
		t.Fatal(err)
	}
	if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	if got, _ := tr.Read(path); got != "{}" {
		t.Fatal("original was lost")
	}
}

func TestRootComposerRecheck(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	o := Options{Configs: true, ReleaseAgeHours: 48}
	const marker = RecordDir + "/" + safefs.ApplyPending
	checked := false
	ex.RecheckPersonal = func() error {
		if !tr.Exists(marker) {
			t.Fatal("checked the other writer before marking this one")
		}
		checked = true
		return errors.New("personal installation started")
	}
	rs := ex.Apply(context.Background(), o, f)
	if !checked || !report.AnyRefused(rs) || tr.Exists("/etc/pip.conf") || tr.Exists(RootHome+"/.config/composer/config.json") || tr.Exists(marker) {
		t.Fatalf("recheck did not stop the write cleanly: %v", rs)
	}
	ex.RecheckPersonal = nil
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) || !tr.Exists("/etc/pip.conf") {
		t.Fatalf("retry: %v", rs)
	}
}

func TestSystemPipOriginal(t *testing.T) {
	const path = "/etc/pip.conf"
	const unrelated = path + ".1.2026-12-09@00:00:00~"
	for _, kind := range []string{"private", "unrelated", "access", "default", "special", "owner", "writable", "lost", "changed", "missing", "identical with special bits"} {
		t.Run(kind, func(t *testing.T) {
			tr, ex := hostTree(t)
			f := Facts{Now: fixedTestNow}
			o := p2d2Opts(48)
			tr.File(path, p2d2Orig, 0, 0, 0600)
			switch kind {
			case "private", "unrelated":
				if kind == "unrelated" {
					tr.File(unrelated, p2d2Orig, 0, 0, 0600)
				}
				before := tr.Snapshot()
				for _, hours := range []int{48, 48, 72} {
					p2d2Apply(t, ex, p2d2Opts(hours), "apply")
					if !strings.HasPrefix(tr.Snapshot()[path], "-rw-r--r-- ") {
						t.Fatal("generated system policy is not readable by ordinary accounts")
					}
				}
				rec, found, err := ReadRecord(ex.Resolver, ex.Allow)
				if !found || err != nil || rec.Files[path].Backup == "" {
					t.Fatal("missing original copy")
				}
				paths := []string{tr.Path(path), tr.Path("/etc/" + rec.Files[path].Backup)}
				for account, bits := range testfs.Readers(t, "TestReadersChild", rootMatrixAccts, paths) {
					if bits != "10" {
						t.Fatalf("%s should read only the generated policy, got %s", account, bits)
					}
				}
				if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
					t.Fatal(xr1Outcomes(rs))
				}
				if value, _ := tr.Read(path); value != p2d2Orig || !strings.HasPrefix(tr.Snapshot()[path], "-rw------- 0:0 ") {
					t.Fatal("private original not restored")
				}
				if kind == "unrelated" && tr.Snapshot()[unrelated] != before[unrelated] {
					t.Fatal("consumed a pre-existing copy")
				}
				return
			case "access", "default":
				p := path
				if kind == "default" {
					p = "/etc"
				}
				if err := unix.Setxattr(tr.Path(p), "system.posix_acl_"+kind, posixACL(2003, 4, 4), 0); err != nil {
					t.Skip(err)
				}
			case "special", "identical with special bits":
				if kind != "special" {
					learn, l := hostTree(t)
					p2d2Apply(t, l, o, "learn")
					v, _ := learn.Read(path)
					tr.File(path, v, 0, 0, 0644)
				}
				if err := unix.Chmod(tr.Path(path), 01600); err != nil {
					t.Fatal(err)
				}
			case "owner":
				tr.File(path, p2d2Orig, 1001, 0, 0600)
			case "writable":
				tr.File(path, p2d2Orig, 0, 42, 0660)
			case "lost", "changed", "missing":
				p2d2Apply(t, ex, o, "install")
				rec, found, err := ReadRecord(ex.Resolver, ex.Allow)
				if !found || err != nil || rec.Files[path].Backup == "" {
					t.Fatal("missing control backup")
				}
				copy := "/etc/" + rec.Files[path].Backup
				if kind == "missing" {
					copy = path
				}
				if kind == "changed" {
					tr.File(copy, "changed", 0, 0, 0600)
				} else if err := os.Remove(tr.Path(copy)); err != nil {
					t.Fatal(err)
				}
				o = p2d2Opts(72)
			}
			before := tr.Snapshot()
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				rs := ex.Apply(context.Background(), o, f)
				if xf1Result(rs, path).Outcome != report.Refused {
					t.Fatalf("expected refusal for pip before replacement, dry=%v: %s", dry, xr1Outcomes(rs))
				}
				tr.SameSnapshot(before)
			}
		})
	}
}

func TestSystemPipDirectoryPending(t *testing.T) {
	_, ex := hostTree(t)
	ex.DryRun = true
	const dest = PipConfigDir + "/pip.conf"
	rec := Record{Files: map[string]RecordEntry{dest: {Prior: PriorBackup}}}
	// The pip directory is a separate step on macOS. Simulate the
	// same pending-directory path without touching system files.
	r := ex.step(step{op: OpWriteFile, dest: dest, mode: 0644}, p2d2Opts(72), Facts{}, &rec, map[string]bool{}, map[string]bool{PipConfigDir: true})
	if r.Outcome != report.Refused || !strings.Contains(r.Detail, whatMissing) {
		t.Fatalf("lost original treated as new: %+v", r)
	}
}

func TestSystemPipPrivateEditAfterIdentical(t *testing.T) {
	const path = "/etc/pip.conf"
	learn, l := hostTree(t)
	p2d2Apply(t, l, p2d2Opts(48), "learn")
	v, _ := learn.Read(path)
	tr, ex := hostTree(t)
	tr.File(path, v, 0, 0, 0444)
	p2d2Apply(t, ex, p2d2Opts(48), "install")
	tr.File(path, p2d2Orig, 0, 0, 0600)
	p2d2Apply(t, ex, p2d2Opts(72), "accept edit")
	if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	if value, _ := tr.Read(path); value != p2d2Orig || !strings.HasPrefix(tr.Snapshot()[path], "-rw------- 0:0 ") {
		t.Fatalf("edited contents need their own permissions, got mode %s", tr.Snapshot()[path][:10])
	}
}

// All root record writers share the 0777 limit on restorable modes.
func TestRootRecordablePermissions(t *testing.T) {
	for _, path := range []string{"/etc/uv/uv.toml", "/etc/environment", "/etc/npmrc"} {
		t.Run(path, func(t *testing.T) {
			o := Options{Configs: true, EnvLayer: true, ReleaseAgeHours: 48, AcceptOverwrite: []string{"/etc/uv/uv.toml"}}
			learn, l := hostTree(t)
			p2d2Apply(t, l, o, "learn")
			generated, ok := learn.Read(path)
			if !ok {
				t.Fatal("missing fixture")
			}
			tr, ex := hostTree(t)
			tr.Dirs("/etc/uv")
			tr.File(path, generated, 0, 0, 0600)
			p2d2Apply(t, ex, o, "initial identical")
			tr.File(path, generated+"\n# local change\n", 0, 0, 0600)
			if err := unix.Chmod(tr.Path(path), 01600); err != nil {
				t.Fatal(err)
			}
			before := tr.Snapshot()
			o.ReleaseAgeHours = 72
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
				r := xf1Result(rs, path)
				if r.Outcome != report.Refused || !strings.Contains(r.Detail, "permission bits") {
					t.Fatalf("expected a mode refusal before saving any copy, dry=%v: %s", dry, r.Detail)
				}
				tr.SameSnapshot(before)
			}
		})
	}
}
