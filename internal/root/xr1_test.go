//go:build linux

package root

// Unit tests for the review xmodel-root-1 fixes (the private record, XR1-2;
// edited copies, XR1-4; prior owner and mode of a pre-existing file, XR1-3).
// The controls that fail on 0034821 are in xr1_control_test.go.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestXR1RootRecordParseKeepsPrivateHashesOut(t *testing.T) {
	h := strings.Repeat("a", 64)
	bak := "pip.conf.1.2026-12-09@00:00:00~"
	for _, bad := range []string{
		`{"schema":"sch.root-record/v1","files":{"/etc/npmrc":{"sha256":"` + h + `","sha256_private":true}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"backup","backup":"` + bak + `","backup_sha256":"` + h + `"}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"absent","prior_uid":0}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"preexisting","edited_backups":["` + bak + `"]}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"backup","backup":"` + bak + `","edited_backups":["` + bak + `"]}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"backup","backup":"` + bak + `","edited_backups":["../x~"]}}}`,
		`{"schema":"sch.record/v1","files":{}}`,
	} {
		if _, err := parseRootRecord([]byte(bad)); err == nil {
			t.Errorf("parseRootRecord accepted %s", bad)
		}
	}
	for _, good := range []string{
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"absent","edited_backups":["` + bak + `"]}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/npmrc":{"sha256_private":true,"prior":"merged-npmrc","prior_mode":416}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"backup","backup":"` + bak + `","edited_backups":["pip.conf.1.2026-12-09@00:00:01~"]}}}`,
		`{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + h + `","prior":"preexisting","prior_mode":384,"prior_uid":1000,"prior_gid":1000}}}`,
	} {
		if _, err := parseRootRecord([]byte(good)); err != nil {
			t.Errorf("parseRootRecord refused %s: %v", good, err)
		}
	}
	// The per-user record keeps its own hashes and never says private.
	if _, err := ParseRecord([]byte(`{"schema":"sch.record/v1","files":{"/home/u/.npmrc":{"sha256_private":true}}}`)); err == nil {
		t.Error("ParseRecord accepted sha256_private")
	}
	if _, err := ParseRecord([]byte(`{"schema":"sch.record/v1","files":{"/home/u/.npmrc":{"sha256":"` + h + `","prior":"backup","backup":".npmrc.1.2026-12-09@00:00:00~","backup_sha256":"` + h + `"}}}`)); err != nil {
		t.Errorf("ParseRecord refused a user backup entry: %v", err)
	}
}

// Root's private record is the whole record; record.json is its copy
// without the sha256 of a private file or of any copy.
func TestXR1PublicViewAndPrivateRecord(t *testing.T) {
	h1, h2, h3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	bak := "npmrc.1.2026-12-09@00:00:00~"
	rec := newRecord()
	rec.SetEntry("/etc/npmrc", RecordEntry{SHA256: h1, SHA256Private: true, Prior: PriorBackup, Backup: bak, BackupSHA256: h2})
	rec.SetEntry("/etc/pip.conf", RecordEntry{SHA256: h3, Prior: PriorAbsent})
	raw, _ := json.Marshal(publicView(rec))
	if strings.Contains(string(raw), h1) || strings.Contains(string(raw), h2) || !strings.Contains(string(raw), h3) {
		t.Fatalf("0644 record: %s", raw)
	}
	if _, err := parseRootRecord(raw); err != nil {
		t.Fatalf("the 0644 record does not parse: %v", err)
	}
	priv := rec
	priv.Schema = privateSchema
	praw, _ := json.Marshal(priv)
	back, err := parseRecord(praw, rootPrivate)
	if err != nil {
		t.Fatalf("private record %s: %v", praw, err)
	}
	if !RecordFilesEqual(back.Files, rec.Files) {
		t.Fatalf("round trip: %+v; want %+v", back.Files, rec.Files)
	}
	for _, bad := range []string{
		`{"schema":"sch.root-record-private/v1","files":{}}`,
		`{"schema":"sch.root-record-private/v2","record_sha256":"` + h1 + `","files":{}}`,
		`{"schema":"sch.root-record-private/v2","files":{"/etc/npmrc":{"sha256":"short"}}}`,
		`{"schema":"sch.root-record-private/v2","files":{"rel":{"sha256":"` + h1 + `"}}}`,
		`{"schema":"sch.root-record-private/v2","files":{}}{}`,
		`{"schema":"sch.root-record/v1","files":{}}`,
		`{"schema":"sch.record/v1","files":{}}`,
	} {
		if _, err := parseRecord([]byte(bad), rootPrivate); err == nil {
			t.Errorf("the private record parse accepted %s", bad)
		}
	}
}

// Every edited copy is kept in the record, and so is the sha256 of what sch
// wrote before the edit, which stays private once it was.
func TestXR1EditedBackupsKeptAndKeptHashStaysPrivate(t *testing.T) {
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	b1, b2, b3 := "pip.conf.1.2026-12-09@00:00:00~", "pip.conf.1.2026-12-09@00:00:01~", "pip.conf.1.2026-12-09@00:00:02~"
	rec := newRecord()
	rec.SetEntryWithPrev("/etc/pip.conf", RecordEntry{SHA256: h1, Prior: PriorBackup, Backup: b1, BackupSHA256: h2}, h2)
	rec.SetEntryWithPrev("/etc/pip.conf", RecordEntry{SHA256: h1, SHA256Private: true, Prior: PriorBackup, Backup: b2, BackupSHA256: h2}, strings.Repeat("e", 64))
	rec.SetEntryWithPrev("/etc/pip.conf", RecordEntry{SHA256: h1, Prior: PriorBackup, Backup: b3, BackupSHA256: h2}, strings.Repeat("f", 64))
	rec.SetEntryWithPrev("/etc/pip.conf", RecordEntry{SHA256: h1, Prior: PriorBackup, Backup: b3, BackupSHA256: h2}, strings.Repeat("f", 64))
	e := rec.Files["/etc/pip.conf"]
	if e.Backup != b1 || strings.Join(e.EditedBackups, ",") != b2+","+b3 || !e.SHA256Private {
		t.Fatalf("entry %+v", e)
	}
	// XR1-3: a copy made over a pre-existing file keeps the owner, group and
	// mode it had before sch.
	uid, gid := uint32(1000), uint32(1000)
	rec2 := newRecord()
	rec2.SetEntryWithPrev("/etc/pip.conf", RecordEntry{SHA256: h1, Prior: PriorPreexisting, PriorMode: 0o600, PriorUID: &uid, PriorGID: &gid}, h1)
	g0 := uint32(0)
	rec2.SetEntryWithPrev("/etc/pip.conf", RecordEntry{SHA256: h2, Prior: PriorBackup, Backup: b1, BackupSHA256: h1, PriorMode: 0o644, PriorGID: &g0}, h1)
	e2 := rec2.Files["/etc/pip.conf"]
	if e2.Prior != PriorBackup || e2.PriorMode != 0o600 || e2.PriorUID == nil || *e2.PriorUID != 1000 || e2.PriorGID == nil || *e2.PriorGID != 1000 {
		t.Fatalf("entry %+v", e2)
	}
}

// A private record that is damaged, missing or not root's 0600 makes nothing
// whose hash it held ours, and says why; apply replaces it, and remove
// refuses until then.
func TestXR1DamagedPrivateRecord(t *testing.T) {
	setup := func(t *testing.T) (*testfs.Tree, *Executor, Options) {
		tr, ex := hostTree(t)
		tr.File("/etc/npmrc", xr1NpmrcAuth("hunter2"), 0, testfs.UserGID, 0o640)
		o := Options{ReleaseAgeHours: 48, Configs: true}
		if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
			t.Fatalf("apply:\n%s", xr1Outcomes(rs))
		}
		return tr, ex, o
	}
	for name, damage := range map[string]func(tr *testfs.Tree){
		"missing":        func(tr *testfs.Tree) { os.Remove(tr.Path(privAbs)) },
		"not json":       func(tr *testfs.Tree) { tr.File(privAbs, "{", 0, 0, 0o600) },
		"world-readable": func(tr *testfs.Tree) { os.Chmod(tr.Path(privAbs), 0o644) },
		"owned by a user": func(tr *testfs.Tree) {
			tr.File(privAbs, `{"schema":"sch.root-record-private/v2","files":{}}`, testfs.UID, testfs.UserGID, 0o600)
		},
		"earlier format": func(tr *testfs.Tree) { tr.File(privAbs, `{"schema":"sch.record/v1","files":{}}`, 0, 0, 0o600) },
		"earlier private format": func(tr *testfs.Tree) {
			tr.File(privAbs, `{"schema":"sch.root-record-private/v1","record_sha256":"`+strings.Repeat("0", 64)+`","files":{}}`, 0, 0, 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr, ex, o := setup(t)
			damage(tr)
			_, _, problem := loadRecord(ex)
			if problem == nil || !strings.Contains(problem.Error(), "private record") {
				t.Fatalf("problem %v", problem)
			}
			// /etc/npmrc, whose hash was private, is refused; the record
			// stays for it.
			rs := ex.Remove(context.Background())
			if npm := xf1Result(rs, "/etc/npmrc"); npm.Outcome != report.Refused || !tr.Exists(recordAbs) || !tr.Exists("/etc/npmrc") {
				t.Fatalf("remove went ahead:\n%s", xr1Outcomes(rs))
			}
			rs = ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
			if name == "owned by a user" {
				// Root does not replace a file it did not write.
				if !report.AnyRefused(rs) {
					t.Fatalf("apply replaced a user's private record:\n%s", xr1Outcomes(rs))
				}
				return
			}
			if st, ok := tr.Stat(privAbs); !ok || st.Mode&0o7777 != 0o600 || st.Uid != 0 {
				t.Fatalf("after apply the private record is %+v (present %v)\n%s", st, ok, xr1Outcomes(rs))
			}
			if _, _, problem := loadRecord(ex); problem != nil {
				t.Fatalf("after apply: %v", problem)
			}
		})
	}
}

// XR1-3: a root record entry that does not say what was there before sch
// (no prior) never makes remove delete the file. Apply writes no such entry,
// and a record from before prior existed is refused when read.
func TestXR1_3RootEntryWithoutPriorLeftAlone(t *testing.T) {
	tr, ex := hostTree(t)
	body := "[global]\nindex-url = https://pypi.org/simple\n"
	sum := sha256.Sum256([]byte(body))
	tr.File("/etc/pip.conf", body, 0, 0, 0o644)
	tr.Dirs(RecordDir)
	pub := `{"schema":"sch.root-record/v1","files":{"/etc/pip.conf":{"sha256":"` + hex.EncodeToString(sum[:]) + `"}}}` + "\n"
	tr.File(RecordDir+"/"+RecordName, pub, 0, 0, 0o644)
	tr.File(RecordDir+"/"+PrivateName, strings.Replace(pub, "sch.root-record/v1", privateSchema, 1), 0, 0, 0o600)
	rs := ex.Remove(context.Background())
	if !report.AnyRefused(rs) || !strings.Contains(rs[0].Detail, "does not say what was here before sch") {
		t.Fatalf("an entry without prior was not refused: %+v", rs)
	}
	if got, ok := tr.Read("/etc/pip.conf"); !ok || got != body {
		t.Fatalf("/etc/pip.conf after remove: present %v, %q", ok, got)
	}
}

// A file sch made can have an edited copy without an original, in root's
// record as in the caller's.
func TestEditedCopiesOfGeneratedUserFile(t *testing.T) {
	const file = "/home/u/.config/go/env"
	const copyName = "env.1.2026-12-09@00:00:00~"
	for _, tc := range []struct {
		kind                recordKind
		schema, prior, copy string
		accept              bool
	}{
		{userRecord, userRecordSchema, PriorAbsent, copyName, true},
		{userRecord, userRecordSchema, PriorAbsent, "invalid", false},
		{userRecord, userRecordSchema, PriorPreexisting, copyName, false},
		{rootPublic, rootRecordSchema, PriorAbsent, copyName, true},
		{rootPrivate, privateSchema, PriorAbsent, copyName, true},
		{rootPublic, rootRecordSchema, PriorPreexisting, copyName, false},
	} {
		entry := RecordEntry{Prior: tc.prior, SHA256: strings.Repeat("a", 64), EditedBackups: []string{tc.copy}}
		raw, err := json.Marshal(Record{Schema: tc.schema, Files: map[string]RecordEntry{file: entry}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseRecord(raw, tc.kind); (err == nil) != tc.accept {
			t.Errorf("%s prior %s copy %s: %v", tc.schema, tc.prior, tc.copy, err)
		}
	}
}
