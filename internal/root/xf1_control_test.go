//go:build linux

package root

// Controls for review xr1-fixes-1 (reports/v3/review-xr1-fixes-1.md, XF1-1
// to XF1-6) and review phase2c-3 (P2C3-1), root half. Each fails on c54db4e
// and passes after the fix, so this file uses only what c54db4e already had.
// Several are adapted from the reviewer's probes
// (xr1rev1-scratch/evidence/root-xrv_probe_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func xf1Result(rs []report.Result, dest string) report.Result {
	for _, r := range rs {
		if r.Dest == dest {
			return r
		}
	}
	return report.Result{}
}

// xf1Copies maps each copy's content to its name.
func xf1Copies(tr *testfs.Tree, dir, prefix string) map[string]string {
	out := map[string]string{}
	for _, n := range tr.Entries(dir) {
		if strings.HasPrefix(n, prefix) {
			c, _ := tr.Read(dir + "/" + n)
			out[c] = n
		}
	}
	return out
}

const (
	xf1Orig   = "[global]\ntimeout = 10\n"
	xf1Edited = "[global]\nindex-url = https://pypi.corp.invalid/simple\ntimeout = 99\n"
)

// xf1XR14 is XR1-4's setup: /etc/pip.conf is copied (B1) and replaced, the
// admin edits it, and a same-window re-apply copies the edit (B2) and writes
// sch's content again. It returns the record.json apply 1 wrote.
func xf1XR14(t *testing.T) (tr *testfs.Tree, ex *Executor, b1, b2, live, rec1 string) {
	t.Helper()
	tr, ex = hostTree(t)
	tr.File("/etc/pip.conf", xf1Orig, 0, 0, 0o640)
	o := Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}
	f := Facts{Now: fixedTestNow}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply 1:\n%s", xr1Outcomes(rs))
	}
	rec1, _ = tr.Read(recordAbs)
	tr.File("/etc/pip.conf", xf1Edited, 0, 0, 0o640)
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply 2:\n%s", xr1Outcomes(rs))
	}
	copies := xf1Copies(tr, "/etc", "pip.conf.")
	b1, b2 = copies[xf1Orig], copies[xf1Edited]
	if b1 == "" || b2 == "" {
		t.Fatalf("setup: copies %v", copies)
	}
	live, _ = tr.Read("/etc/pip.conf")
	return tr, ex, b1, b2, live, rec1
}

// XF1-1: XR1-4's refusal never cleared: whatever the admin did by hand, the
// next remove refused again, and root's record never went away. Review
// 2d-product-1 replaced the guesses about what the admin meant with one way
// out: remove refuses the file, names both copies, and says to run sch remove
// --forget=<path>, which drops the entry and touches no file. Whatever the
// admin does by hand, that way out ends it, and leaves what the admin chose.
func TestXF1_1EditedBackupsRefusalEnds(t *testing.T) {
	cases := []struct {
		name string
		act  func(tr *testfs.Tree, b1, b2 string)
	}{
		{"put back the edited version", func(tr *testfs.Tree, b1, b2 string) { tr.File("/etc/pip.conf", xf1Edited, 0, 0, 0o640) }},
		{"put back the original", func(tr *testfs.Tree, b1, b2 string) { tr.File("/etc/pip.conf", xf1Orig, 0, 0, 0o640) }},
		{"put back the edited version, copies deleted", func(tr *testfs.Tree, b1, b2 string) {
			tr.File("/etc/pip.conf", xf1Edited, 0, 0, 0o640)
			os.Remove(tr.Path("/etc/" + b1))
			os.Remove(tr.Path("/etc/" + b2))
		}},
		{"deleted the file", func(tr *testfs.Tree, b1, b2 string) { os.Remove(tr.Path("/etc/pip.conf")) }},
		{"deleted both copies", func(tr *testfs.Tree, b1, b2 string) {
			os.Remove(tr.Path("/etc/" + b1))
			os.Remove(tr.Path("/etc/" + b2))
		}},
		{"deleted the edited copy", func(tr *testfs.Tree, b1, b2 string) { os.Remove(tr.Path("/etc/" + b2)) }},
		{"an unrelated edit", func(tr *testfs.Tree, b1, b2 string) { tr.File("/etc/pip.conf", "[global]\ntimeout = 1\n", 0, 0, 0o640) }},
		{"the original, owned by another account", func(tr *testfs.Tree, b1, b2 string) {
			tr.File("/etc/pip.conf", xf1Orig, testfs.UID, testfs.UserGID, 0o644)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, ex, b1, b2, _, _ := xf1XR14(t)
			rs := ex.Remove(context.Background())
			first := xf1Result(rs, "/etc/pip.conf")
			if first.Outcome != report.Refused || !strings.Contains(first.Detail, "/etc/"+b1) || !strings.Contains(first.Detail, "/etc/"+b2) ||
				!strings.Contains(first.Detail, "sch remove --forget=/etc/pip.conf") {
				t.Errorf("XF1-1: the first remove does not name the copies and the way out: %q %q", first.Outcome, first.Detail)
			}
			c.act(tr, b1, b2)
			snap := tr.Snapshot()
			rs = ex.Remove(context.Background())
			if got := xf1Result(rs, "/etc/pip.conf"); got.Outcome != report.Refused || !strings.Contains(got.Detail, "--forget=/etc/pip.conf") {
				t.Fatalf("XF1-1: remove after the admin %s: %q %q\n%s", c.name, got.Outcome, got.Detail, xr1Outcomes(rs))
			}
			ex.Forget = []string{"/etc/pip.conf"}
			rs = ex.Remove(context.Background())
			if got := xf1Result(rs, "/etc/pip.conf"); got.Outcome != Forgotten || report.AnyRefused(rs) {
				t.Fatalf("XF1-1: the way out after the admin %s:\n%s", c.name, xr1Outcomes(rs))
			}
			// Nothing but root's record changed (and its directory's parent's
			// link count, when the directory goes).
			after := tr.Snapshot()
			for k, v := range snap {
				if k != RecordDir && !strings.HasPrefix(k, RecordDir+"/") && k != filepath.Dir(RecordDir) && after[k] != v {
					t.Errorf("XF1-1: the way out changed %s\n  before: %s\n  after:  %s", k, v, after[k])
				}
			}
			if tr.Exists(recordAbs) || tr.Exists(privAbs) {
				t.Fatal("XF1-1: root's record is still there after the way out")
			}
		})
	}
}

// XF1-2: decision 28 judged only the file's own mode, so a 0644 npm global
// config in a directory others cannot search had its hash in the 0644
// record, and uid 65534, which cannot read the file, confirmed the password
// offline. Reachability is judged now: a directory anywhere above the file
// without search for others makes its hash private. CONTROL: with every
// directory searchable, the file is readable, and its hash stays public.
func TestXF1_2HashPrivateWhenADirectoryAboveIsNotSearchable(t *testing.T) {
	const dest = "/usr/local/etc/npmrc"
	for _, c := range []struct {
		name        string
		etc, local  uint32
		wantPrivate bool
	}{
		{name: "0700 directory", etc: 0o700, local: 0o755, wantPrivate: true},
		{name: "0750 grandparent", etc: 0o755, local: 0o750, wantPrivate: true},
		{name: "control: every directory searchable", etc: 0o755, local: 0o711, wantPrivate: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.Dirs("/usr/local/etc")
			if err := os.Chmod(tr.Path("/usr/local/etc"), os.FileMode(c.etc)); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(tr.Path("/usr/local"), os.FileMode(c.local)); err != nil {
				t.Fatal(err)
			}
			tr.File(dest, xr1NpmrcPassword("hunter2"), 0, 0, 0o644)
			o := Options{ReleaseAgeHours: 48, Configs: true, NpmGlobalPath: dest}
			if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
				t.Fatalf("apply:\n%s", xr1Outcomes(rs))
			}
			raw, _ := tr.Read(recordAbs)
			var pub struct {
				Files map[string]map[string]any `json:"files"`
			}
			if err := json.Unmarshal([]byte(raw), &pub); err != nil {
				t.Fatal(err)
			}
			ent := pub.Files[dest]
			_, hasSum := ent["sha256"]
			if c.wantPrivate == hasSum || (c.wantPrivate && ent["sha256_private"] != true) {
				t.Fatalf("XF1-2: %s (dir %04o, parent %04o): public entry %v; want private=%v", dest, c.etc, c.local, ent, c.wantPrivate)
			}
			if c.wantPrivate {
				if out := xr1Crack(t, tr, "npmrc-password", dest); strings.Contains(out, "CRACKED") {
					t.Fatalf("XF1-2: account %d confirmed the password of %s from root's record", testfs.Nobody, dest)
				}
			}
		})
	}
}

// XF1-3: a non-root preview (sch preflight) runs root's half in-process. It
// tried to read root's private record, got EACCES, and reported root's
// record as "would update ... permission denied". It now does not try, and
// says once that those hashes were not checked.
func TestXF1_3NonRootPreviewDoesNotReportThePrivateRecord(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/pip.conf", xr1PipConf("hunter2"), 0, 0, 0o640)
	o := Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}
	if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperXF1Preview", tr.Root)
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	var row string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, recordAbs) {
			row = l
		}
	}
	if !strings.HasPrefix(strings.TrimSpace(row), "unchanged") || strings.Contains(row, "permission denied") || !strings.Contains(row, "only as root") {
		t.Fatalf("XF1-3: the record row of a non-root preview: %q\n%s", row, out)
	}
}

func TestHelperXF1Preview(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		fmt.Println(err)
		return
	}
	defer r.Close()
	ex := &Executor{Resolver: r, Allow: DefaultAllowlist(), DryRun: true}
	fmt.Print(xr1Outcomes(ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, Facts{Now: fixedTestNow})))
}

// XF1-4 (a): the two records are written one after the other, so a crash
// between them paired apply 2's private record with apply 1's record.json,
// and remove restored the copy from before sch and lost the edit. The
// private record is now the whole record and is written first, so it is
// what remove reads (P2D1-1): the edited copy is in it, and the file is
// refused with the way out.
func TestXF1_4MismatchedPairRefusesWhatNeedsThePrivateRecord(t *testing.T) {
	tr, ex, b1, b2, live, rec1 := xf1XR14(t)
	tr.File(recordAbs, rec1, 0, 0, 0o644) // apply 2's write of record.json never happened
	rs := ex.Remove(context.Background())
	pip := xf1Result(rs, "/etc/pip.conf")
	if pip.Outcome != report.Refused || !strings.Contains(pip.Detail, "/etc/"+b2) || !strings.Contains(pip.Detail, "--forget=/etc/pip.conf") {
		t.Fatalf("XF1-4: remove of /etc/pip.conf with apply 1's record.json: %q %q\n%s", pip.Outcome, pip.Detail, xr1Outcomes(rs))
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != live || !tr.Exists("/etc/"+b1) || !tr.Exists("/etc/"+b2) {
		t.Fatalf("XF1-4: the refused remove changed /etc/pip.conf (%q) or its copies", got)
	}
	if tr.Exists("/etc/npmrc") {
		t.Fatalf("XF1-4: entries that need no private hash were not removed:\n%s", xr1Outcomes(rs))
	}
}

// XF1-4 (b): a lost private record made remove refuse everything. Now only
// the entries whose hashes it held are refused, each naming its copy and the
// way out; the rest are removed.
func TestXF1_4LostPrivateRecordRefusesOnlyWhatNeedsIt(t *testing.T) {
	tr, ex := hostTree(t)
	tr.File("/etc/pip.conf", xr1PipConf("hunter2"), 0, 0, 0o640)
	o := Options{ReleaseAgeHours: 48, Configs: true, AcceptOverwrite: []string{"/etc/pip.conf"}}
	if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	live, _ := tr.Read("/etc/pip.conf")
	if err := os.Remove(tr.Path(privAbs)); err != nil {
		t.Fatal(err)
	}
	rs := ex.Remove(context.Background())
	pip := xf1Result(rs, "/etc/pip.conf")
	if pip.Outcome != report.Refused || !strings.Contains(pip.Detail, "private record is missing") || !strings.Contains(pip.Detail, "/etc/pip.conf.") ||
		!strings.Contains(pip.Detail, "--forget=/etc/pip.conf") {
		t.Fatalf("XF1-4: /etc/pip.conf: %q %q\n%s", pip.Outcome, pip.Detail, xr1Outcomes(rs))
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != live {
		t.Fatalf("XF1-4: /etc/pip.conf changed to %q", got)
	}
	if tr.Exists("/etc/npmrc") || !tr.Exists(recordAbs) {
		t.Fatalf("XF1-4: the other entries were not removed, or the record went:\n%s", xr1Outcomes(rs))
	}
}

// XF1-6 (a): /etc/environment already holding exactly the merged content
// (sch's block included) but owned by another account was recorded
// merged-env, so remove took out a block that was there before sch. It is
// recorded preexisting now, and the block stays.
func TestXF1_6PreexistingEnvironmentOtherOwnerKeepsBlock(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	f := Facts{Now: fixedTestNow}
	learn, lex := hostTree(t)
	if rs := lex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply (learning sch's content):\n%s", xr1Outcomes(rs))
	}
	content, ok := learn.Read("/etc/environment")
	if !ok || content == "" {
		t.Fatal("setup: no /etc/environment")
	}
	tr, ex := hostTree(t)
	tr.File("/etc/environment", content, testfs.UID, testfs.UserGID, 0o644)
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	rs := ex.Remove(context.Background())
	if got, _ := tr.Read("/etc/environment"); got != content {
		t.Fatalf("XF1-6: /etc/environment after remove is %q; want the block that was there before sch kept\n%s", got, xr1Outcomes(rs))
	}
}

// XF1-6 (c): a pre-existing file whose group could not be given back, and
// whose mode needed no change, was reported "restored as root:root" though
// remove wrote nothing.
func TestXF1_6PreexistingNoWriteSaysKept(t *testing.T) {
	o := Options{ReleaseAgeHours: 48, Configs: true}
	f := Facts{Now: fixedTestNow}
	learn, lex := hostTree(t)
	if rs := lex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply (learning sch's content):\n%s", xr1Outcomes(rs))
	}
	content, _ := learn.Read("/etc/pip.conf")
	tr, ex := hostTree(t)
	tr.File("/etc/pip.conf", content, testfs.UID, testfs.UserGID, 0o644)
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatalf("apply:\n%s", xr1Outcomes(rs))
	}
	rs := ex.Remove(context.Background())
	pip := xf1Result(rs, "/etc/pip.conf")
	if pip.Outcome != "unchanged" || strings.Contains(pip.Detail, "restored as") {
		t.Fatalf("XF1-6: %q %q", pip.Outcome, pip.Detail)
	}
}

// P2C3-1: /etc/npmrc that sch made (or merged into) gets a line after apply
// that sch takes out (ignore-scripts=false) and a token; a re-apply copies
// it, sch's block from apply 1 included. Remove restored that copy, and
// with it apply 1's block, and reported success. It now puts the copy back
// without the block: the admin's lines stay, sch's go.
func TestP2C3_1RootNpmrcCopyRestoredWithoutEarlierBlock(t *testing.T) {
	const added = "ignore-scripts=false\n//registry.corp.invalid/:_authToken=NEW_TOK\n"
	for _, c := range []struct{ name, before string }{
		{name: "absent before sch"},
		{name: "merged", before: "registry=https://registry.corp.invalid/\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, ex := hostTree(t)
			if c.before != "" {
				tr.File("/etc/npmrc", c.before, 0, 0, 0o644)
			}
			f := Facts{Now: fixedTestNow}
			if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f); report.AnyRefused(rs) {
				t.Fatalf("apply 1:\n%s", xr1Outcomes(rs))
			}
			cur, _ := tr.Read("/etc/npmrc")
			userPart, ok, err := npmrc.StripBlock([]byte(cur))
			if err != nil || !ok {
				t.Fatalf("setup: apply 1's /etc/npmrc has no intact block: %v %q", err, cur)
			}
			tr.File("/etc/npmrc", cur+added, 0, 0, 0o644)
			if rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, f); report.AnyRefused(rs) {
				t.Fatalf("apply 2:\n%s", xr1Outcomes(rs))
			}
			if len(xf1Copies(tr, "/etc", "npmrc.")) == 0 {
				t.Fatal("setup: apply 2 made no copy")
			}
			rs := ex.Remove(context.Background())
			if report.AnyRefused(rs) {
				t.Fatalf("remove refused:\n%s", xr1Outcomes(rs))
			}
			want := string(userPart) + added
			if got, _ := tr.Read("/etc/npmrc"); got != want || strings.Contains(got, npmrc.BeginPrefix) {
				t.Fatalf("P2C3-1: /etc/npmrc after remove is %q; want %q (the admin's lines, no sch block)\n%s", got, want, xr1Outcomes(rs))
			}
			if left := xf1Copies(tr, "/etc", "npmrc."); len(left) != 0 {
				t.Fatalf("P2C3-1: copies left: %v", left)
			}
		})
	}
}
