//go:build linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
	pr := probe.Result{Probed: true, HasXDGEnv: true, XDGConfigHome: "/extxdg", ComposerVersion: probe.ParseComposerVersion("Composer version 2.8.1 2025-01-01 00:00:00")}
	chosen, extra := composerConfigDirs(r, trust.User(testfs.UID), "/home/u", pr, false)
	if pr.ComposerVersion == nil || chosen != base || extra != "" {
		t.Fatalf("duplicate Composer destination %q %q", chosen, extra)
	}
	pr.ComposerHome = "/extxdg/separate"
	_, extra = composerConfigDirs(r, trust.User(testfs.UID), "/home/u", pr, false)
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
