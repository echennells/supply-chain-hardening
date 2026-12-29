//go:build linux || darwin || windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	filepath "path"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const (
	sharedConfig   = "/home/u/.bundle/config"
	personalRecord = "/home/u/.config/supply-chain-hardening/record.json"
	fullRecord     = "/extxdg/supply-chain-hardening/record.json"
	sharedBefore   = "BUNDLE_RETRY: \"3\"\n"
)

func mixedUser(t *testing.T) (*testfs.Tree, func(int, ...string) string) {
	t.Helper()
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	for _, name := range []string{"/extxdg", "/home/u/.config", "/home/u/.bundle"} {
		tr.Dir(name, testfs.UID, testfs.UserGID, 0700)
	}
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0644)
	tr.File(sharedConfig, sharedBefore, testfs.UID, testfs.UserGID, 0600)
	return tr, func(code int, args ...string) string {
		t.Helper()
		out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", append([]string{tr.Root, "/extxdg"}, args...)...)
		if err != nil || !strings.Contains(out, fmt.Sprintf("EXIT %d\n", code)) {
			t.Fatalf("%q: %v\n%s", args, err, out)
		}
		return out
	}
}

func TestSharedRemoval(t *testing.T) {
	for _, order := range []string{"older first", "newer first", "reapply remaining", "older then reapply", "same policy"} {
		t.Run(order, func(t *testing.T) {
			tr, run := mixedUser(t)
			before := tr.Snapshot()
			run(0, "apply", "--accept-user-overwrite")
			first, _ := tr.Read(sharedConfig)
			hours := "72"
			if order == "same policy" {
				hours = "48"
			}
			run(0, "apply", "--home-only", "--release-age-hours="+hours)
			second, _ := tr.Read(sharedConfig)
			if strings.HasPrefix(order, "older") {
				run(0, "remove")
				if got, _ := tr.Read(sharedConfig); got != second {
					t.Fatal("lost home settings")
				}
				if order == "older then reapply" {
					remaining := tr.Snapshot()
					run(0, "apply", "--home-only", "--release-age-hours=72")
					tr.SameSnapshot(remaining)
					run(0, "apply", "--home-only", "--release-age-hours=168")
				}
				run(0, "remove", "--home-only")
			} else {
				run(0, "remove", "--home-only")
				if got, _ := tr.Read(sharedConfig); got != first {
					t.Fatal("lost full settings")
				}
				if order == "reapply remaining" {
					run(0, "apply", "--release-age-hours=168")
				}
				run(0, "remove")
			}
			assertSameFS(t, tr, before)
		})
	}
}

func TestSharedEdit(t *testing.T) {
	for _, target := range []string{"live", "copy", "original"} {
		t.Run(target, func(t *testing.T) {
			tr, run := mixedUser(t)
			run(0, "apply", "--accept-user-overwrite")
			run(0, "apply", "--home-only", "--release-age-hours=72")
			data, _ := tr.Read(personalRecord)
			rec, err := root.ParseRecord([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			entry := rec.Files[sharedConfig]
			if entry.OtherScope == nil || entry.OtherScope.Backup == "" || entry.Backup == "" || entry.Backup == entry.OtherScope.Backup {
				t.Fatal("missing distinct original and full-installation copies")
			}
			name := sharedConfig
			if target == "copy" {
				name = filepath.Join(filepath.Dir(sharedConfig), entry.OtherScope.Backup)
			}
			if target == "original" {
				name = filepath.Join(filepath.Dir(sharedConfig), entry.Backup)
			}
			original, _ := tr.Read(name)
			tr.File(name, "personal edit\n", testfs.UID, testfs.UserGID, 0600)
			before := tr.Snapshot()
			if target != "original" {
				run(1, "apply", "--home-only", "--accept-user-overwrite", "--release-age-hours=96")
				tr.SameSnapshot(before)
				out := run(1, "remove", "--home-only", "--dry-run")
				if !strings.Contains(out, "--forget="+sharedConfig+" --home-only") {
					t.Fatal("home-only advice points to wrong record")
				}
				if target == "live" {
					full := run(1, "remove", "--dry-run")
					if !strings.Contains(full, entry.OtherScope.Backup) {
						t.Fatal("older record omitted saved settings")
					}
				}
				for _, name := range []string{entry.Backup, entry.OtherScope.Backup} {
					if !strings.Contains(out, name) {
						t.Errorf("refusal omitted %s", name)
					}
				}
				tr.SameSnapshot(before)
				run(1, "remove", "--home-only")
			} else {
				run(0, "remove", "--home-only")
				run(1, "remove")
			}
			if got, _ := tr.Read(name); got != "personal edit\n" {
				t.Fatal("edit changed")
			}
			tr.File(name, original, testfs.UID, testfs.UserGID, 0600)
			if target != "original" {
				run(0, "remove", "--home-only")
			}
			run(0, "remove")
			if got, _ := tr.Read(sharedConfig); got != sharedBefore {
				t.Fatal("original lost")
			}
		})
	}
}

func TestSharedPreexisting(t *testing.T) {
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("back-to-original-%t", last), func(t *testing.T) {
			tr, run := mixedUser(t)
			run(0, "apply", "--accept-user-overwrite")
			yarn := "/home/u/.yarnrc.yml"
			original, ok := tr.Read(yarn)
			if !ok {
				t.Fatal("no Yarn file")
			}
			run(0, "remove")
			tr.File(yarn, original, testfs.UID, testfs.UserGID, 0600)
			before := tr.Snapshot()
			run(0, "apply", "--accept-user-overwrite")
			run(0, "apply", "--home-only", "--release-age-hours=72")
			if last {
				run(0, "apply", "--home-only", "--release-age-hours=48")
			}
			run(0, "remove", "--home-only")
			run(0, "remove")
			assertSameFS(t, tr, before)
		})
	}
}

func TestSharedUnusableExternal(t *testing.T) {
	tr, _ := mixedUser(t)
	tr.Dir("/tmp", 0, 0, 01777)
	tr.File("/notadir", "ordinary file", 0, 0, 0644)
	for _, xdg := range []string{"/tmp", "/tmp/unused", "/notadir"} {
		before := tr.Snapshot()
		for _, args := range [][]string{{"apply", "--home-only", "--accept-user-overwrite"}, {"remove", "--home-only"}} {
			out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", append([]string{tr.Root, xdg}, args...)...)
			if err != nil || !strings.Contains(out, "EXIT 0\n") {
				t.Fatalf("unexpected home-only result for %s: %v\n%s", xdg, err, out)
			}
		}
		assertSameFS(t, tr, before)
	}
}

func TestSharedComposerAlias(t *testing.T) {
	tr, _ := mixedUser(t)
	const base = "/home/u/.config/composer"
	tr.Dir(base, testfs.UID, testfs.UserGID, 0700)
	tr.Link("/extxdg/composer", base, testfs.UID, testfs.UserGID)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	pr := probe.Result{Probed: true, HasXDGEnv: true, XDGConfigHome: "/extxdg", ComposerVersion: &policy.Version{2, 8, 1}}
	chosen, extra, _ := composerConfigDirs(r, trust.User(testfs.UID), "/home/u", pr, false)
	if pr.ComposerVersion == nil || chosen != base || extra != "" {
		t.Fatalf("duplicate Composer destination %q %q", chosen, extra)
	}
	pr.ComposerHome = "/extxdg/separate"
	_, extra, _ = composerConfigDirs(r, trust.User(testfs.UID), "/home/u", pr, false)
	if extra != pr.ComposerHome {
		t.Fatal("distinct Composer destination lost")
	}
}

func TestSharedExternalLosesTrust(t *testing.T) {
	tr, run := mixedUser(t)
	run(0, "apply", "--home-only", "--accept-user-overwrite")
	run(0, "apply", "--accept-user-overwrite")
	tr.Dir("/extxdg", testfs.UID, testfs.UserGID, 0707)
	run(1, "remove", "--home-only", "--dry-run")
	run(1, "remove", "--home-only")
	for _, path := range []string{sharedConfig, "/home/u/.yarnrc.yml", personalRecord} {
		if _, ok := tr.Read(path); !ok {
			t.Fatal("shared state lost", path)
		}
	}
	tr.Dir("/extxdg", testfs.UID, testfs.UserGID, 0700)
	run(0, "remove", "--home-only")
	if _, ok := tr.Read("/home/u/.yarnrc.yml"); !ok {
		t.Fatal("remaining installation lost")
	}
	run(0, "remove")
	if got, _ := tr.Read(sharedConfig); got != sharedBefore {
		t.Fatal("original Bundler settings lost")
	}
}

func TestHistoryRequired(t *testing.T) {
	for _, problem := range []string{"blocked", "damaged", "unwritable", "linked directory", "missing digest", "missing prior", "oversize on save"} {
		t.Run(problem, func(t *testing.T) {
			tr, run := mixedUser(t)
			dir := filepath.Dir(personalRecord)
			switch problem {
			case "blocked":
				tr.File(dir, "personal file", testfs.UID, testfs.UserGID, 0600)
			case "linked directory":
				tr.Dir("/home/u/persistent", testfs.UID, testfs.UserGID, 0700)
				tr.Link(dir, "/home/u/persistent", testfs.UID, testfs.UserGID)
			case "oversize on save":
				tr.Dir(dir, testfs.UID, testfs.UserGID, 0700)
				rec := root.Record{Schema: root.UserRecordSchema, Files: map[string]root.RecordEntry{}}
				for i := 0; i < 10000; i++ {
					rec.CreatedDirs = append(rec.CreatedDirs, fmt.Sprintf("/home/u/%091d", i))
				}
				raw, err := json.Marshal(rec)
				if err != nil || len(raw) >= 1<<20 {
					t.Fatal("expected readable compact record")
				}
				tr.File(personalRecord, string(raw), testfs.UID, testfs.UserGID, 0600)
			case "unwritable":
				tr.Dir(dir, testfs.UID, testfs.UserGID, 0500)
			default:
				run(0, "apply", "--home-only", "--accept-user-overwrite")
				data, _ := tr.Read(personalRecord)
				if problem == "damaged" {
					tr.File(personalRecord, strings.TrimSuffix(strings.TrimSpace(data), "}"), testfs.UID, testfs.UserGID, 0600)
				} else if problem == "missing prior" {
					changeHistory(t, tr, personalRecord, "/home/u/.yarnrc.yml", func(e *root.RecordEntry) { e.Prior = "" })
				} else {
					changeHistory(t, tr, personalRecord, sharedConfig, func(e *root.RecordEntry) { e.SHA256 = "" })
				}
			}
			before := tr.Snapshot()
			for _, args := range [][]string{{"preflight"}, {"apply"}, {"apply", "--skip-refused"}} {
				out := run(1, append(args, "--home-only", "--accept-user-overwrite", "--release-age-hours=72")...)
				if !strings.Contains(out, personalRecord) {
					t.Fatalf("missing record diagnostic: %s", out)
				}
				tr.SameSnapshot(before)
			}
		})
	}
}

func changeHistory(t *testing.T, tr *testfs.Tree, record, file string, change func(*root.RecordEntry)) {
	t.Helper()
	data, _ := tr.Read(record)
	rec, err := root.ParseRecord([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := rec.Files[file]
	if !ok {
		t.Fatal("missing fixture", file)
	}
	change(&entry)
	rec.Files[file] = entry
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	tr.File(record, string(raw), testfs.UID, testfs.UserGID, 0600)
}

func TestSharedIncompleteHistory(t *testing.T) {
	const yarn = "/home/u/.yarnrc.yml"
	for _, peer := range []string{personalRecord, fullRecord} {
		for _, conflict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s-conflict-%t", peer, conflict), func(t *testing.T) {
				tr, run := mixedUser(t)
				run(0, "apply", "--accept-user-overwrite")
				run(0, "apply", "--home-only")
				remove, own := []string{"remove"}, fullRecord
				if peer == fullRecord {
					remove, own = append(remove, "--home-only"), personalRecord
				}
				if conflict {
					changeHistory(t, tr, own, yarn, func(e *root.RecordEntry) {
						e.Prior, e.OtherScope = root.PriorPreexisting, nil
					})
				}
				changeHistory(t, tr, peer, yarn, func(e *root.RecordEntry) {
					if conflict {
						e.OtherScope = nil
					} else {
						e.SHA256 = ""
					}
				})
				before := tr.Snapshot()
				run(1, append(remove, "--dry-run")...)
				tr.SameSnapshot(before)
				run(1, remove...)
				data, _ := tr.Read(own)
				if _, ok := tr.Read(yarn); !ok || !strings.Contains(data, yarn) {
					t.Fatal("shared file or its recovery entry was lost")
				}
			})
		}
	}
}

func TestHistoryChangedAfterPreview(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	if code, out, errs := runSch("", "sch", "apply", "--home-only"); code != 0 {
		t.Fatalf("initial apply: %s%s", out, errs)
	}
	const record = "/var/roothome/.config/supply-chain-hardening/record.json"
	before := tr.Snapshot()
	saved := betweenCheckAndWrite
	t.Cleanup(func() { betweenCheckAndWrite = saved })
	betweenCheckAndWrite = func() {
		if err := os.Rename(tr.Path(record), tr.Path(record+".saved")); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errs := runSch("", "sch", "apply", "--home-only", "--release-age-hours=72")
	if code != 1 || !strings.Contains(out, "record changed after preview") {
		t.Fatalf("record disappearance: exit %d %s%s", code, out, errs)
	}
	if tr.Exists(record) {
		t.Fatal("replaced the missing history")
	}
	if err := os.Rename(tr.Path(record+".saved"), tr.Path(record)); err != nil {
		t.Fatal(err)
	}
	tr.SameSnapshot(before)
}

func TestHistoryUnrecordableDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires byte-oriented directory names")
	}
	tr, run := mixedUser(t)
	const dir = "/home/u/rust-\xff"
	tr.Dir(dir, testfs.UID, testfs.UserGID, 0700)
	tr.Link("/home/u/.cargo", dir, testfs.UID, testfs.UserGID)
	tr.File(dir+"/config.toml", "[build]\njobs = 2\n", testfs.UID, testfs.UserGID, 0600)
	before := tr.Snapshot()
	for _, command := range []string{"preflight", "apply"} {
		out := run(1, command, "--home-only", "--accept-user-overwrite")
		if !strings.Contains(out, "not valid UTF-8") {
			t.Fatalf("wrong refusal: %s", out)
		}
		tr.SameSnapshot(before)
	}
}

func TestComposerUnconfirmedDestinations(t *testing.T) {
	tr, _ := mixedUser(t)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range []string{"custom home", "custom XDG", "outside home", "absent"} {
		pr := probe.Result{Probed: true, HasXDGEnv: true, XDGConfigHome: "/home/u/desktop", ComposerUnknown: true}
		want := "/home/u/desktop/composer"
		switch name {
		case "custom home":
			pr.ComposerHome = "/home/u/private"
			want = pr.ComposerHome
		case "outside home":
			pr.ComposerHome = "/extxdg/private"
			want = ""
		case "absent":
			pr.ComposerUnknown = false
			want = ""
		}
		_, extra, _ := composerConfigDirs(r, trust.User(testfs.UID), "/home/u", pr, true)
		if extra != want {
			t.Errorf("%s: got %q, want %q", name, extra, want)
		}
	}
}

func TestComposerPackagedLayout(t *testing.T) {
	tr, _ := mixedUser(t)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v := policy.MustVersion("2.11.4")
	pr := probe.Result{Probed: true, HasConfigComposer: true, HasXDGEnv: true, ComposerLegacyHome: true, ComposerVersion: &v}
	for _, extra := range []string{"", "/home/u/private"} {
		pr.ComposerHome = extra
		got, second, _ := composerConfigDirs(r, trust.User(testfs.UID), "/home/u", pr, true)
		if got != "/home/u/.composer" || second != extra {
			t.Fatalf("unexpected targets %q %q", got, second)
		}
	}
}

func TestComposerHomeOnlyRootRecovery(t *testing.T) {
	const dir = "/var/roothome/.config/composer"
	const path = dir + "/config.json"
	for _, kind := range []string{"other-owner", "missing", "missing-copy"} {
		t.Run(kind, func(t *testing.T) {
			tr := fakeHost(t)
			clearPrivEnv(t)
			tr.Dirs(dir)
			if kind == "other-owner" {
				tr.File(path, "{}", testfs.UID, testfs.UID, 0600)
			} else {
				tr.File(path, "{}", 0, 0, 0600)
				if code, _, err := runSch("", "sch", "apply", "--home-only"); code != 0 {
					t.Fatal(err)
				}
				removed := 0
				for _, name := range tr.Entries(dir) {
					if (name == "config.json") == (kind == "missing") {
						if err := os.Remove(tr.Path(dir + "/" + name)); err != nil {
							t.Fatal(err)
						}
						removed++
					}
				}
				if removed != 1 {
					t.Fatal("no control file")
				}
			}
			before := tr.Snapshot()
			if code, _, _ := runSch("", "sch", "apply", "--home-only", "--release-age-hours=72"); code == 0 {
				t.Fatal("accepted unsafe Composer recovery")
			}
			tr.SameSnapshot(before)
		})
	}
}

func TestComposerHomeOnlyRootMissingOnRemove(t *testing.T) {
	for _, identical := range []bool{false, true} {
		tr := fakeHost(t)
		clearPrivEnv(t)
		const dir = "/var/roothome/.config/composer"
		const path = dir + "/config.json"
		tr.Dirs(dir)
		original := "{}"
		if identical {
			if c, _, e := runSch("", "sch", "apply", "--home-only"); c != 0 {
				t.Fatal(e)
			}
			original, _ = tr.Read(path)
			if c, _, e := runSch("", "sch", "remove", "--home-only"); c != 0 {
				t.Fatal(e)
			}
			tr.Dirs(dir)
		}
		tr.File(path, original, 0, 0, 0600)
		if c, _, e := runSch("", "sch", "apply", "--home-only"); c != 0 {
			t.Fatal(e)
		}
		if identical {
			if err := os.Remove(tr.Path(path)); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.Rename(tr.Path(dir), tr.Path(dir+".saved")); err != nil {
				t.Fatal(err)
			}
		}
		if c, _, _ := runSch("", "sch", "remove", "--home-only"); c == 0 {
			t.Error("missing original was forgotten")
		}
	}
}

func TestRootComposerScopeOverlap(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux root home")
	}
	for _, firstHome := range []bool{false, true} {
		for _, original := range []bool{false, true} {
			t.Run(fmt.Sprintf("personalFirst=%t/existing=%t", firstHome, original), func(t *testing.T) {
				tr := fakeHost(t)
				clearPrivEnv(t)
				if err := os.Remove(tr.Path("/root")); err != nil {
					t.Fatal(err)
				}
				tr.Dirs("/root/.config/composer")
				const path = "/root/.config/composer/config.json"
				if original {
					tr.File(path, "{}", 0, 0, 0600)
				}
				run := func(op string, home bool, hours string, wantOK bool) {
					t.Helper()
					args := []string{"sch", op}
					if home {
						args = append(args, "--home-only")
					}
					if op != "remove" {
						args = append(args, "--release-age-hours="+hours)
					}
					code, out, err := runSch("", args...)
					if (code == 0) != wantOK || (!wantOK && !strings.Contains(out+err, "installation tracks")) {
						t.Fatalf("%v exit %d %s %s", args, code, out, err)
					}
				}
				run("apply", firstHome, "48", true)
				run("apply", firstHome, "48", true)
				before := tr.Snapshot()
				for _, op := range []string{"preflight", "apply"} {
					for _, hours := range []string{"48", "72"} {
						run(op, !firstHome, hours, false)
						tr.SameSnapshot(before)
					}
				}
				run("remove", firstHome, "", true)
				if v, ok := tr.Read(path); ok != original || original && v != "{}" {
					t.Fatal("original state lost")
				}
				run("apply", !firstHome, "72", true)
				run("remove", !firstHome, "", true)
			})
		}
	}
}

func TestComposerExternalNotice(t *testing.T) {
	tr, _ := mixedUser(t)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, outside := range []bool{false, true} {
		pr := probe.Result{Probed: true, ComposerUnknown: true, ComposerHome: "/home/u/personal"}
		if outside {
			pr.ComposerHome = "/extxdg/private-name"
		}
		f := flags{homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}
		_, notes, err := buildUserPlan(r, trust.User(testfs.UID), testfs.UID, testfs.UserGID, "/home/u", "/home/u", f, pr)
		text := strings.Join(notes, "\n")
		if err != nil || strings.Contains(text, "private-name") || strings.Contains(text, "Composer configuration skipped") != outside {
			t.Errorf("outside=%t: %v %v", outside, notes, err)
		}
	}
}

// A required copy must survive policy changes, including after removal
// of a second installation. A moved directory can be put back for retry.
func TestPersonalRecoveryHistory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux configuration locations")
	}
	for _, which := range []string{"composer", "pip", "surviving", "both", "new"} {
		for _, loss := range []string{"copy", "changed copy", "directory", "file"} {
			if which == "new" && loss != "directory" {
				continue
			}
			t.Run(which+"/"+loss, func(t *testing.T) {
				tr, run := mixedUser(t)
				path := "/home/u/.config/composer/config.json"
				original := "{}\n"
				if which == "pip" {
					path = "/home/u/.config/pip/pip.conf"
					original = "[global]\ntimeout = 29\n"
				}
				if which == "surviving" || which == "both" {
					path = sharedConfig
					original = sharedBefore
				} else {
					run = func(code int, args ...string) string {
						t.Helper()
						out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", append([]string{tr.Root, ""}, args...)...)
						if err != nil || !strings.Contains(out, fmt.Sprintf("EXIT %d\n", code)) {
							t.Fatalf("%q: %v\n%s", args, err, out)
						}
						return out
					}
					tr.Dir(filepath.Dir(path), testfs.UID, testfs.UserGID, 0700)
					if which != "new" {
						tr.File(path, original, testfs.UID, testfs.UserGID, 0600)
					}
				}
				run(0, "apply", "--home-only", "--accept-user-overwrite")
				paired := which == "surviving" || which == "both"
				if paired {
					run(0, "apply", "--release-age-hours=72")
					if which == "surviving" {
						run(0, "remove")
					}
				}
				raw, _ := tr.Read(personalRecord)
				var rec root.Record
				if err := json.Unmarshal([]byte(raw), &rec); err != nil {
					t.Fatal(err)
				}
				entry, ok := rec.Files[path]
				if !ok || which != "new" && entry.Backup == "" {
					t.Fatalf("expected recorded original at %s, got %q", path, entry.Prior)
				}
				victim := path
				switch loss {
				case "copy", "changed copy":
					victim = filepath.Join(filepath.Dir(path), entry.Backup)
				case "directory":
					victim = filepath.Dir(path)
				}
				saved := victim + ".saved"
				if err := os.Rename(tr.Path(victim), tr.Path(saved)); err != nil {
					t.Fatal(err)
				}
				if which == "new" {
					run(0, "remove", "--home-only")
					if tr.Exists(personalRecord) {
						t.Fatal("retained a disposable entry")
					}
					return
				}
				if loss == "changed copy" {
					tr.File(victim, "changed private contents", testfs.UID, testfs.UserGID, 0600)
				}
				before := tr.Snapshot()
				for _, op := range []string{"preflight", "apply"} {
					out := run(1, op, "--home-only", "--release-age-hours=168")
					if !strings.Contains(out, path) || strings.Contains(out, "changed private contents") {
						t.Fatalf("unexpected refusal: %s", out)
					}
					tr.SameSnapshot(before)
				}
				run(1, "remove", "--home-only", "--dry-run")
				tr.SameSnapshot(before)
				out := run(1, "remove", "--home-only")
				raw, _ = tr.Read(personalRecord)
				if !strings.Contains(raw, path) || !strings.Contains(out, entry.Backup) || strings.Contains(out, "changed private contents") {
					t.Fatal("refusal lost the entry, omitted the copy or disclosed its contents")
				}
				if err := os.Rename(tr.Path(saved), tr.Path(victim)); err != nil {
					t.Fatal(err)
				}
				run(0, "remove", "--home-only")
				if which == "both" {
					run(0, "remove")
				}
				if got, _ := tr.Read(path); got != original || tr.Exists(personalRecord) {
					t.Fatal("retry did not restore the original")
				}
			})
		}
	}
}

func TestPersonalMissingOriginal(t *testing.T) {
	for _, kind := range []string{"merged", "identical", "peer directory"} {
		t.Run(kind, func(t *testing.T) {
			tr, run := mixedUser(t)
			const secret = "AN-EXAMPLE-SETTING"
			path := "/home/u/.npmrc"
			original := "registry=https://example.invalid/" + secret + "/\n"
			switch kind {
			case "identical":
				path = "/home/u/.yarnrc.yml"
				run(0, "apply", "--home-only", "--accept-user-overwrite")
				original, _ = tr.Read(path)
				run(0, "remove", "--home-only")
			case "peer directory":
				path = "/home/u/.composer/config.json"
				tr.Dir(filepath.Dir(path), testfs.UID, testfs.UserGID, 0700)
				original = "{}"
			}
			tr.File(path, original, testfs.UID, testfs.UserGID, 0600)
			run(0, "apply", "--home-only", "--accept-user-overwrite")
			raw, _ := tr.Read(personalRecord)
			var rec root.Record
			if err := json.Unmarshal([]byte(raw), &rec); err != nil {
				t.Fatal(err)
			}
			expected := map[string]string{"merged": root.PriorMergedNpmrc, "identical": root.PriorPreexisting, "peer directory": root.PriorBackup}
			if v := rec.Files[path].Prior; v != expected[kind] {
				t.Fatalf("unexpected prior %q", v)
			}
			victim := path
			opts := []string{"--home-only"}
			if kind == "peer directory" {
				victim = filepath.Dir(path)
				opts = nil
			}
			if err := os.Rename(tr.Path(victim), tr.Path(victim+".moved")); err != nil {
				t.Fatal(err)
			}
			before := tr.Snapshot()
			for _, op := range []string{"preflight", "apply"} {
				out := run(1, append([]string{op, "--release-age-hours=72"}, opts...)...)
				if !strings.Contains(out, path) || strings.Contains(out, secret) {
					t.Fatal("missing path or disclosed settings")
				}
				tr.SameSnapshot(before)
			}
			out := run(1, "remove", "--home-only")
			raw, _ = tr.Read(personalRecord)
			if !strings.Contains(raw, path) || strings.Contains(out, secret) {
				t.Fatal("history was dropped or settings disclosed")
			}
			if err := os.Rename(tr.Path(victim+".moved"), tr.Path(victim)); err != nil {
				t.Fatal(err)
			}
			run(0, "remove", "--home-only")
			if got, _ := tr.Read(path); got != original {
				t.Fatal("retry lost personal settings")
			}
		})
	}
}

func TestHelperWithAliasedCargo(t *testing.T) {
	testfs.ChildArgs(t)
	t.Setenv("CARGO_HOME", "/extxdg/cargo")
	TestHelperWithXDG(t)
}

func TestMissingPeerAlias(t *testing.T) {
	tr, run := mixedUser(t)
	const target = "/home/u/.cargo"
	const link = "/extxdg/cargo"
	const path = target + "/cooldown.toml"
	tr.Dir(target, testfs.UID, testfs.UserGID, 0700)
	tr.Link(link, target, testfs.UID, testfs.UserGID)
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithAliasedCargo", tr.Root, "/extxdg", "apply", "--accept-user-overwrite")
	first, _ := tr.Read(path)
	full, _ := tr.Read(fullRecord)
	if err != nil || !strings.Contains(out, "EXIT 0\n") || first == "" || !strings.Contains(full, link+"/cooldown.toml") {
		t.Fatalf("full fixture: %v %s", err, out)
	}
	run(0, "apply", "--home-only", "--release-age-hours=72")
	second, _ := tr.Read(path)
	if second == first {
		t.Fatal("policy did not change")
	}
	if err := os.Rename(tr.Path(link), tr.Path(link+".saved")); err != nil {
		t.Fatal(err)
	}
	before := tr.Snapshot()
	run(1, "remove", "--home-only", "--dry-run")
	tr.SameSnapshot(before)
	run(1, "remove", "--home-only")
	if got, _ := tr.Read(path); got != second {
		t.Fatal("lost the remaining policy")
	}
	if err := os.Rename(tr.Path(link+".saved"), tr.Path(link)); err != nil {
		t.Fatal(err)
	}
	run(0, "remove", "--home-only")
	if got, _ := tr.Read(path); got != first {
		t.Fatal("failed to return to the full policy")
	}
	run(0, "remove")
	if tr.Exists(path) {
		t.Fatal("unexpected settings left behind")
	}
}

func TestRemoveUnderPersonalMarker(t *testing.T) {
	tr := fakeHost(t)
	clearPrivEnv(t)
	if c, _, _ := runSch("", "sch", "apply", "--home-only"); c != 0 {
		t.Fatal("initial apply failed")
	}
	const marker = "/var/roothome/.sch-apply-pending"
	// Simulate a second writer starting after the outer location check
	// and before the record is used for removal.
	tr.File(marker, "other operation", 0, 0, 0600)
	r, err := newResolver()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	before := tr.Snapshot()
	hs, err := homeOf(0)
	if err != nil {
		t.Fatal(err)
	}
	rr, found := removeUserHalf(t.Context(), r, 0, trust.RootCaller(), hs.dir, true, false, nil)
	if !found || len(rr) != 1 || rr[0].Outcome != "refused" || !strings.Contains(rr[0].Detail, "unfinished apply") {
		t.Fatal("removal proceeded despite another active operation")
	}
	tr.SameSnapshot(before)
	if err := os.Remove(tr.Path(marker)); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := runSch("", "sch", "remove", "--home-only"); c != 0 || tr.Exists(marker) {
		t.Fatal("removal failed after marker cleared")
	}
}

func TestReadableButUnwritableRemovalHistory(t *testing.T) {
	tr, run := mixedUser(t)
	run(0, "apply", "--home-only", "--accept-user-overwrite")
	dir := filepath.Dir(personalRecord)
	tr.Dir(dir, testfs.UID, testfs.UserGID, 0500)
	before := tr.Snapshot()
	for _, opts := range [][]string{{"--dry-run"}, nil} {
		out := run(1, append([]string{"remove", "--home-only"}, opts...)...)
		if !strings.Contains(out, "cannot write the record directory") {
			t.Fatal("expected a record directory refusal")
		}
		tr.SameSnapshot(before)
	}
	tr.Dir(dir, testfs.UID, testfs.UserGID, 0700)
	run(0, "remove", "--home-only")
	if got, _ := tr.Read(sharedConfig); got != sharedBefore {
		t.Fatal("retry lost original")
	}
}

func TestIntactPeerAliasWithMissingUnrelatedDirectory(t *testing.T) {
	tr, run := mixedUser(t)
	const cargo = "/home/u/.cargo"
	const poetry = "/extxdg/pypoetry"
	tr.Dir(cargo, testfs.UID, testfs.UserGID, 0700)
	tr.Link("/extxdg/cargo", cargo, testfs.UID, testfs.UserGID)
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithAliasedCargo", tr.Root, "/extxdg", "apply", "--accept-user-overwrite")
	if err != nil || !strings.Contains(out, "EXIT 0\n") || !tr.Exists(poetry+"/config.toml") {
		t.Fatalf("expected separate Poetry path: %v", err)
	}
	run(0, "apply", "--home-only", "--release-age-hours=72")
	if err := os.Rename(tr.Path(poetry), tr.Path(poetry+".saved")); err != nil {
		t.Fatal(err)
	}
	run(0, "remove", "--home-only")
	if !tr.Exists(cargo + "/config.toml") {
		t.Fatal("lost full Cargo configuration")
	}
	if err := os.Rename(tr.Path(poetry+".saved"), tr.Path(poetry)); err != nil {
		t.Fatal(err)
	}
	run(0, "remove")
}

func TestRootSharedScopeWithoutManagedComposer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux root home")
	}
	tr := fakeHost(t)
	clearPrivEnv(t)
	if err := os.Remove(tr.Path("/root")); err != nil {
		t.Fatal(err)
	}
	tr.Dirs("/root/.config/composer")
	const path = "/root/.config/composer/config.json"
	const original = `{"config":{"sort-packages":true}}`
	tr.File(path, original, 0, 0, 0600)
	if code, out, err := runSch(`{"configs":true,"release_age_hours":48}`, "sch", "root-apply"); code != 0 {
		t.Fatalf("system apply: %s %s", out, err)
	}
	if data, ok := tr.Read(path); !ok || data != original {
		t.Fatal("expected untouched Composer settings")
	}
	for _, p := range []string{"/root/.yarnrc.yml", "/root/.cargo/cooldown.toml"} {
		if _, ok := tr.Read(p); !ok {
			t.Fatalf("missing system setting %s", p)
		}
	}
	before := tr.Snapshot()
	for _, op := range []string{"preflight", "apply"} {
		code, out, err := runSch("", "sch", op, "--home-only", "--accept-user-overwrite", "--release-age-hours=48")
		if code == 0 || !strings.Contains(out+err, "system installation tracks") {
			t.Fatalf("expected overlap refusal on %s, exit %d: %s %s", op, code, out, err)
		}
		tr.SameSnapshot(before)
	}
}

func TestRootPartialPersonalRecord(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux root home")
	}
	for _, path := range []string{"/root/.yarnrc.yml", "/root/.cargo/cooldown.toml", "/root/.config/composer/config.json"} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			tr := fakeHost(t)
			clearPrivEnv(t)
			if err := os.Remove(tr.Path("/root")); err != nil {
				t.Fatal(err)
			}
			tr.Dirs("/root")
			if code, out, err := runSch("", "sch", "apply", "--home-only"); code != 0 {
				t.Fatalf("personal apply: %s %s", out, err)
			}
			// A partial removal can leave only one tracked file.
			const record = "/root/.config/supply-chain-hardening/record.json"
			data, _ := tr.Read(record)
			rec, err := root.ParseRecord([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := rec.Files[path]; !ok {
				t.Fatalf("missing history %s", path)
			}
			rec.Files = map[string]root.RecordEntry{path: rec.Files[path]}
			rec.Order = []string{path}
			raw, err := encodeUserRecord(rec)
			if err != nil {
				t.Fatal(err)
			}
			tr.File(record, string(raw), 0, 0, 0600)
			before := tr.Snapshot()
			for _, args := range [][]string{{"sch", "root-apply", "--dry-run"}, {"sch", "root-apply"}} {
				code, out, msg := runSch(`{"configs":true,"release_age_hours":48}`, args...)
				if code == 0 || !strings.Contains(out+msg, "personal installation tracks") {
					t.Fatalf("expected personal overlap refusal, exit %d: %s %s", code, out, msg)
				}
				tr.SameSnapshot(before)
			}
		})
	}
}

func TestSharedRootConfigUsesWriteRules(t *testing.T) {
	allow := root.DefaultAllowlist()
	checked := 0
	for _, rule := range allow.Rules {
		if !strings.HasPrefix(rule.Path, root.RootHome+"/") {
			continue
		}
		if _, ok := allow.Match(root.OpWriteFile, rule.Path); !ok {
			continue
		}
		checked++
		for _, personal := range []bool{false, true} {
			path := rule.Path
			if personal {
				path = "/alias" + strings.TrimPrefix(path, root.RootHome)
			}
			rec := root.Record{Files: map[string]root.RecordEntry{path: {}}}
			if got := sharedRootConfig(allow, rec, personal); got != rule.Path {
				t.Errorf("missed %s in an otherwise empty record", path)
			}
		}
	}
	if checked < 4 {
		t.Fatal("expected Yarn, Cargo and both Composer layouts")
	}
	for _, path := range []string{"/etc/pip.conf", root.RootHome + "/.cargo", root.RootHome + "/.npmrc"} {
		rec := root.Record{Files: map[string]root.RecordEntry{path: {}}}
		if sharedRootConfig(allow, rec, false) != "" || sharedRootConfig(allow, rec, true) != "" {
			t.Errorf("unexpected shared root file %s", path)
		}
	}
}
