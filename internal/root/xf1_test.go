//go:build linux

package root

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

// The record rules for edited copies and P2C3-1's flag, in each of the three
// record files: an edited copy carries no hash (remove refuses the file
// whatever the copies hold, review 2d-product-1); backup_has_block only with
// a backup; root's 0644 record holds no private hash, and its private record
// holds every one (an unknown copy hash only as empty).
func TestXF1RecordFieldRules(t *testing.T) {
	h := strings.Repeat("a", 64)
	bak, ed := "pip.conf.1.2026-12-09@00:00:00~", "pip.conf.1.2026-12-09@00:00:01~"
	entry := func(extra string) string {
		return `{"schema":"%s","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"backup","backup":"` + bak + `","edited_backups":["` + ed + `"]` + extra + `}}}`
	}
	type tc struct {
		kind recordKind
		raw  string
	}
	schema := map[recordKind]string{userRecord: UserRecordSchema, rootPublic: rootRecordSchema, rootPrivate: privateSchema}
	parse := func(c tc) error {
		_, err := parseRecord([]byte(strings.Replace(c.raw, "%s", schema[c.kind], 1)), c.kind)
		return err
	}
	for _, bad := range []tc{
		{rootPublic, entry(`,"edited_backups_sha256":{"` + ed + `":"` + h + `"}`)},
		{rootPrivate, entry(`,"backup_sha256":"` + h + `","edited_backups_sha256":{"` + ed + `":"` + h + `"}`)},
		{userRecord, entry(`,"backup_sha256":"` + h + `","edited_backups_sha256":{"` + ed + `":"` + h + `"}`)},
		{userRecord, `{"schema":"%s","files":{"/etc/npmrc":{"sha256":"` + h + `","prior":"absent","backup_has_block":true}}}`},
		{rootPublic, entry(`,"backup_sha256":"` + h + `"`)},
		{rootPrivate, entry(`,"backup_sha256":"short"`)},
		{userRecord, entry(``)},
		{userRecord, `{"schema":"%s","files":{"/etc/npmrc":{"sha256":"` + h + `","sha256_private":true,"prior":"absent"}}}`},
		{rootPublic, `{"schema":"%s","files":{"/etc/npmrc":{"sha256":"` + h + `","sha256_private":true,"prior":"absent"}}}`},
	} {
		if parse(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, good := range []tc{
		{userRecord, entry(`,"backup_sha256":"` + h + `"`)},
		{rootPublic, entry(`,"backup_has_block":true`)},
		{rootPrivate, entry(`,"backup_sha256":"` + h + `","backup_has_block":true`)},
		{rootPrivate, entry(``)},
		{rootPrivate, `{"schema":"%s","files":{"/etc/npmrc":{"sha256":"` + h + `","sha256_private":true,"prior":"absent"}}}`},
		{rootPublic, `{"schema":"%s","files":{"/etc/npmrc":{"sha256_private":true,"prior":"absent"}}}`},
	} {
		if err := parse(good); err != nil {
			t.Errorf("refused %+v: %v", good, err)
		}
	}
}

// A re-apply after an edit records the edited copy by name and keeps the
// sha256 of what sch wrote before the edit; P2C3-1's flag survives repeat
// applies that keep the copy.
func TestXF1SetEntryWithPrevRecordsEditedCopyAndFlag(t *testing.T) {
	h1, h2, h3, he := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("e", 64)
	b1, b2 := "npmrc.1.2026-12-09@00:00:00~", "npmrc.1.2026-12-09@00:00:01~"
	rec := newRecord()
	rec.SetEntryWithPrev("/etc/npmrc", RecordEntry{SHA256: h1, Prior: PriorAbsent}, "")
	// Edited after apply 1, copied by apply 2: P2C3-1's shape.
	rec.SetEntryWithPrev("/etc/npmrc", RecordEntry{SHA256: h2, Prior: PriorBackup, Backup: b1, BackupSHA256: he, BackupHasBlock: true}, he)
	if e := rec.Files["/etc/npmrc"]; e.Prior != PriorBackup || !e.BackupHasBlock || e.Backup != b1 {
		t.Fatalf("after apply 2: %+v", e)
	}
	// Not edited: apply 3 keeps the entry's copy and flag.
	rec.SetEntryWithPrev("/etc/npmrc", RecordEntry{SHA256: h2}, h2)
	if e := rec.Files["/etc/npmrc"]; !e.BackupHasBlock || e.Backup != b1 {
		t.Fatalf("after apply 3: %+v", e)
	}
	// Edited again, copied again, another window (XR1-4): the edited copy,
	// and still the sha256 apply 3 recorded, now private.
	hx := strings.Repeat("f", 64)
	rec.SetEntryWithPrev("/etc/npmrc", RecordEntry{SHA256: h3, SHA256Private: true, Prior: PriorBackup, Backup: b2, BackupSHA256: hx}, hx)
	e := rec.Files["/etc/npmrc"]
	if e.Backup != b1 || e.BackupSHA256 != he || !e.BackupHasBlock || len(e.EditedBackups) != 1 || e.EditedBackups[0] != b2 || e.SHA256 != h2 || !e.SHA256Private {
		t.Fatalf("after apply 4: %+v", e)
	}
	// Root's 0644 record holds neither the private sha256 nor the copy's.
	raw, _ := json.Marshal(publicView(rec))
	if strings.Contains(string(raw), h2) || strings.Contains(string(raw), he) {
		t.Fatalf("0644 record: %s", raw)
	}
	if _, err := parseRootRecord(raw); err != nil {
		t.Fatalf("the 0644 record does not parse: %v", err)
	}
}

// Every refusal names every copy, by path, says which is which and whether
// it is still there, and gives the one way out.
func TestRefusalNamesCopiesAndWayOut(t *testing.T) {
	b1, b2 := "pip.conf.1.2026-12-09@00:00:00~", "pip.conf.1.2026-12-09@00:00:01~"
	entry := RecordEntry{Prior: PriorBackup, Backup: b1, EditedBackups: []string{b2}}
	d := Refusal("/etc/pip.conf", WhatEdited+"; left alone", entry, func(n string) bool { return n == b1 })
	for _, want := range []string{
		WhatEdited + "; left alone. ",
		"/etc/" + b1 + " (the file from before sch)",
		"/etc/" + b2 + " (a version edited after sch wrote the file; it holds sch's settings; now missing)",
		"run sch remove --forget=/etc/pip.conf (it drops /etc/pip.conf from sch's record and touches no file)",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("refusal %q lacks %q", d, want)
		}
	}
	if strings.Count(d, "left alone") != 1 {
		t.Errorf("refusal %q", d)
	}
	if d := Refusal("/etc/uv/uv.toml", WhatChanged, RecordEntry{Prior: PriorAbsent}, nil); !strings.Contains(d, "sch made no copy of it") {
		t.Errorf("refusal %q", d)
	}
	if d := Refusal("/etc/npmrc", WhatChanged, RecordEntry{Prior: PriorBackup, Backup: "npmrc.1.2026-12-09@00:00:00~", BackupHasBlock: true}, nil); !strings.Contains(d, "it holds sch's block") {
		t.Errorf("refusal %q", d)
	}
}

// P2C3-1: a copy goes back without sch's block; one whose block is not there
// intact (damaged, its first line deleted, or none at all), or that holds
// nothing else, does not go back (P2D1-2, P2D1-3).
func TestXF1StripBackupBlock(t *testing.T) {
	files, err := renderAll(Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow})
	if err != nil {
		t.Fatal(err)
	}
	settings := files[render.EtcNpmrc]
	res, err := npmrc.MergeWithOptions([]byte("registry=https://r.invalid/\n"), true, settings, npmrc.Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	merged := string(res.Content)
	if out, err := StripBackupBlock([]byte(merged + "//r.invalid/:_authToken=t\n")); err != nil || strings.Contains(string(out), npmrc.BeginPrefix) ||
		!strings.Contains(string(out), "registry=https://r.invalid/") || !strings.Contains(string(out), "_authToken=t") {
		t.Fatalf("strip: %q %v", out, err)
	}
	damaged := strings.Replace(merged, "ignore-scripts=true", "ignore-scripts=false", 1)
	if damaged == merged {
		t.Fatalf("setup: no ignore-scripts=true in %q", merged)
	}
	_, beginless, _ := strings.Cut(merged, "\n")
	for name, c := range map[string]string{"damaged": damaged, "first line deleted": beginless, "no block": "registry=https://r.invalid/\n"} {
		if out, err := StripBackupBlock([]byte(c)); err == nil {
			t.Errorf("%s: put back as %q", name, out)
		}
	}
	only, err := npmrc.MergeWithOptions(nil, false, settings, npmrc.Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StripBackupBlock(only.Content); err == nil {
		t.Fatal("a copy holding only sch's block was put back empty")
	}
}
