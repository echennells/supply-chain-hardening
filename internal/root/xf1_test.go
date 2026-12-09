//go:build linux

package root

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

// The record rules for what XF1-1 and P2C3-1 added: an edited copy's hash
// only for a copy the entry names (and, in root's record, only in the private
// one); backup_has_block only with a backup.
func TestXF1RecordFieldRules(t *testing.T) {
	h := strings.Repeat("a", 64)
	bak, ed := "pip.conf.1.2026-12-09@00:00:00~", "pip.conf.1.2026-12-09@00:00:01~"
	entry := func(extra string) string {
		return `{"schema":"%s","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"backup","backup":"` + bak + `","edited_backups":["` + ed + `"]` + extra + `}}}`
	}
	type tc struct {
		root bool
		raw  string
	}
	parse := func(c tc) error {
		if c.root {
			_, err := parseRootRecord([]byte(strings.Replace(c.raw, "%s", rootRecordSchema, 1)))
			return err
		}
		_, err := ParseRecord([]byte(strings.Replace(c.raw, "%s", UserRecordSchema, 1)))
		return err
	}
	for _, bad := range []tc{
		{true, entry(`,"edited_backups_sha256":{"` + ed + `":"` + h + `"}`)},
		{false, entry(`,"backup_sha256":"` + h + `","edited_backups_sha256":{"pip.conf.1.2026-12-09@00:00:02~":"` + h + `"}`)},
		{false, entry(`,"backup_sha256":"` + h + `","edited_backups_sha256":{"` + ed + `":"short"}`)},
		{false, `{"schema":"%s","files":{"/etc/npmrc":{"sha256":"` + h + `","prior":"absent","backup_has_block":true}}}`},
	} {
		if parse(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, good := range []tc{
		{false, entry(`,"backup_sha256":"` + h + `","edited_backups_sha256":{"` + ed + `":"` + h + `"}`)},
		{true, entry(`,"backup_has_block":true`)},
	} {
		if err := parse(good); err != nil {
			t.Errorf("refused %+v: %v", good, err)
		}
	}
}

// XF1-1: a re-apply after an edit records the edited copy's hash with its
// name; P2C3-1's flag survives repeat applies that keep the copy.
func TestXF1SetEntryWithPrevRecordsEditedHashAndFlag(t *testing.T) {
	h1, h2, he := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("e", 64)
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
	// Edited again, copied again (XR1-4): the edited copy and its hash.
	hx := strings.Repeat("f", 64)
	rec.SetEntryWithPrev("/etc/npmrc", RecordEntry{SHA256: h2, Prior: PriorBackup, Backup: b2, BackupSHA256: hx}, hx)
	e := rec.Files["/etc/npmrc"]
	if e.Backup != b1 || !e.BackupHasBlock || len(e.EditedBackups) != 1 || e.EditedBackups[0] != b2 || e.EditedSHA256[b2] != hx {
		t.Fatalf("after apply 4: %+v", e)
	}
	// Root's record keeps the edited hash in the private half only.
	pub, priv := splitPrivate(rec)
	raw, _ := json.Marshal(pub)
	if strings.Contains(string(raw), hx) || priv.Files["/etc/npmrc"].EditedSHA256[b2] != hx {
		t.Fatalf("split: %s / %+v", raw, priv.Files["/etc/npmrc"])
	}
	back, err := parseRootRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	mergePrivate(&back, priv)
	if back.Files["/etc/npmrc"].EditedSHA256[b2] != hx {
		t.Fatalf("merge: %+v", back.Files["/etc/npmrc"])
	}
	// An edited hash for a copy the entry does not name is not used.
	priv.Files["/etc/npmrc"] = privateEntry{EditedSHA256: map[string]string{"npmrc.1.2026-12-09@00:00:09~": hx}}
	back2, _ := parseRootRecord(raw)
	mergePrivate(&back2, priv)
	if len(back2.Files["/etc/npmrc"].EditedSHA256) != 0 {
		t.Fatalf("a hash for another copy was used: %+v", back2.Files["/etc/npmrc"])
	}
}

// XF1-4: the private record names the sha256 of the record.json written with
// it; anything else does not belong with it.
func TestXF1PrivateRecordBinding(t *testing.T) {
	pub := []byte(`{"schema":"sch.root-record/v1","files":{}}` + "\n")
	sum := sha256.Sum256(pub)
	other := sha256.Sum256([]byte("other"))
	for _, c := range []struct {
		rec  string
		want bool
	}{
		{hex.EncodeToString(sum[:]), true},
		{hex.EncodeToString(other[:]), false},
		{"", false},
	} {
		raw := `{"schema":"sch.root-record-private/v1","record_sha256":"` + c.rec + `","files":{}}`
		priv, err := parsePrivate([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got := priv.belongsWith(sum) == nil; got != c.want {
			t.Errorf("record_sha256 %q: belongs %v; want %v", c.rec, got, c.want)
		}
	}
}

// XF1-1: how an entry with edited copies ends.
func TestXF1ResolveEdited(t *testing.T) {
	sum := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	hx := func(s string) string { h := sum(s); return hex.EncodeToString(h[:]) }
	b1, b2 := "pip.conf.1.2026-12-09@00:00:00~", "pip.conf.1.2026-12-09@00:00:01~"
	entry := RecordEntry{SHA256: hx("sch"), Prior: PriorBackup, Backup: b1, BackupSHA256: hx("orig"),
		EditedBackups: []string{b2}, EditedSHA256: map[string]string{b2: hx("edited")}}
	all := func(string) bool { return true }
	only := func(names ...string) func(string) bool {
		return func(n string) bool {
			for _, x := range names {
				if x == n {
					return true
				}
			}
			return false
		}
	}
	ptr := func(s string) *[32]byte { h := sum(s); return &h }
	for _, c := range []struct {
		name    string
		missing bool
		live    *[32]byte
		present func(string) bool
		want    EditedAction
		detail  string
	}{
		{"untouched, both copies", false, ptr("sch"), all, EditedRefuse, "delete only the edited version"},
		{"unrelated edit", false, ptr("other"), all, EditedRefuse, "delete both copies"},
		{"not judged", false, nil, all, EditedRefuse, "may judge"},
		{"original back", false, ptr("orig"), all, EditedDrop, "holds " + b1},
		{"edit back", false, ptr("edited"), all, EditedDrop, "holds the edited version " + b2},
		{"file gone", true, nil, all, EditedDrop, "now gone"},
		{"no copies", false, ptr("other"), only(), EditedDrop, "nothing to put back"},
		{"edited copy gone, untouched", false, ptr("sch"), only(b1), EditedRestore, "was deleted"},
		{"edited copy gone, edited", false, ptr("other"), only(b1), EditedRefuse, "delete both copies"},
		{"original gone, untouched", false, ptr("sch"), only(b2), EditedRefuse, "delete both copies"},
	} {
		got, detail := ResolveEdited(entry, c.missing, c.live, c.present)
		if got != c.want || !strings.Contains(detail, c.detail) {
			t.Errorf("%s: %v %q; want %v with %q", c.name, got, detail, c.want, c.detail)
		}
	}
	// Without a recorded hash for the edited copy (a record from before
	// XF1-1), putting the edit back is not recognised: still refused.
	old := entry
	old.EditedSHA256 = nil
	if got, _ := ResolveEdited(old, false, ptr("edited"), all); got != EditedRefuse {
		t.Errorf("an unrecorded edited hash was trusted: %v", got)
	}
}

// P2C3-1: a copy goes back without sch's block; one whose block is damaged,
// or that holds nothing else, does not go back; one without any block goes
// back as it is.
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
	if out, err := StripBackupBlock([]byte("registry=https://r.invalid/\n")); err != nil || string(out) != "registry=https://r.invalid/\n" {
		t.Fatalf("no block: %q %v", out, err)
	}
	damaged := strings.Replace(merged, "ignore-scripts=true", "ignore-scripts=false", 1)
	if damaged == merged {
		t.Fatalf("setup: no ignore-scripts=true in %q", merged)
	}
	if _, err := StripBackupBlock([]byte(damaged)); err == nil {
		t.Fatal("a damaged block was stripped")
	}
	only, err := npmrc.MergeWithOptions(nil, false, settings, npmrc.Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StripBackupBlock(only.Content); err == nil {
		t.Fatal("a copy holding only sch's block was put back empty")
	}
}
