//go:build linux || darwin

package root

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

// S3C2-1 (rule 1.9): a merge keeps every foreign line, a token included, so it
// must never let anyone read the file who could not read the old one. Each
// file root merges (/etc/npmrc, npm's global config at /usr/etc/npmrc and
// /usr/local/etc/npmrc, and /etc/environment) starts as a file holding a
// token: it must end with its group kept and its mode no wider than ours
// (0644) and no wider than it was. CONTROLs: 0600 and 0644 end as they were.
// A second run changes nothing.
func TestMergeNeverWidensReaders(t *testing.T) {
	type tc struct {
		mode uint32
		gid  int
	}
	cases := []tc{
		{0o640, 42}, // root:adm-style group read: must not become 0644
		{0o440, 0},
		{0o604, 0},
		{0o400, 7},
		{0o600, 0},  // CONTROL
		{0o644, 0},  // CONTROL
		{0o644, 42}, // CONTROL: already world-readable; the group stays
	}
	const secret = "corp_token_S3C2_1_SECRET"
	for _, path := range []string{"/etc/npmrc", "/usr/etc/npmrc", "/usr/local/etc/npmrc", "/etc/environment"} {
		for _, c := range cases {
			label := fmt.Sprintf("%s %04o gid %d", path, c.mode, c.gid)
			tr, ex := hostTree(t)
			tr.Dirs("/usr", "/usr/etc", "/usr/local", "/usr/local/etc")
			content := "//corp.example/:_authToken=" + secret + "\n"
			o := Options{ReleaseAgeHours: 48, Configs: true}
			switch {
			case path == "/etc/environment":
				content = "CORP_TOKEN=" + secret + "\n"
				o = Options{ReleaseAgeHours: 48, EnvLayer: true}
			case path != "/etc/npmrc":
				o.NpmGlobalPath = path
			}
			tr.File(path, content, 0, c.gid, c.mode)
			for run := 1; run <= 2; run++ {
				rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
				for _, r := range rs {
					if r.Outcome == report.Refused {
						t.Fatalf("%s run %d: refused %s: %s", label, run, r.Dest, r.Detail)
					}
					if run == 2 && r.Dest == path && r.Outcome != string(safefs.Unchanged) {
						t.Fatalf("%s: second run %s %q; want unchanged", label, r.Outcome, r.Detail)
					}
					if strings.Contains(r.Detail, secret) {
						t.Fatalf("%s: the secret reached the report: %q", label, r.Detail)
					}
				}
				got := ownerOf(t, tr, path)
				want := owner{c.mode & 0o644, 0, uint32(c.gid)}
				if got != want {
					t.Fatalf("%s run %d: ended %04o uid %d gid %d; want %04o uid 0 gid %d",
						label, run, got.mode, got.uid, got.gid, want.mode, c.gid)
				}
				if b, _ := tr.Read(path); !strings.Contains(b, secret) {
					t.Fatalf("%s: CONTROL: the token was not kept, so the mode rule was not exercised:\n%s", label, b)
				}
			}
		}
	}
}

// A file root merges into that does not exist yet is ours: root:root 0644.
func TestMergeNewFileIsOurs(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs("/usr")
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, NpmGlobalPath: "/usr/etc/npmrc"}
	for _, r := range ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}) {
		if r.Outcome == report.Refused {
			t.Fatalf("refused %s: %s", r.Dest, r.Detail)
		}
	}
	for _, p := range []string{"/etc/npmrc", "/usr/etc/npmrc", "/etc/environment"} {
		if got := ownerOf(t, tr, p); got != (owner{0o644, 0, 0}) {
			t.Fatalf("%s: %+v; want 0644 0:0", p, got)
		}
	}
}

// npm config set --location=global takes the comments out of a file, and sch's
// marks with them. The next apply puts them back, instead of keeping its own
// ignore-scripts=true as somebody else's (decision 83). CONTROL: a block that
// was there before sch.
func TestMergeNpmrcMarksPutBack(t *testing.T) {
	const reg, own = "registry=https://r.example/\n", "ignore-scripts=true\n"
	for _, c := range []struct {
		before, from, to, below string
		untracked               bool // the record does not have the file
	}{
		{below: reg},
		{below: reg, untracked: true},
		{before: "color=false\n", below: "color=false\n" + reg},
		{from: "audit=true\n", to: "audit=false\n", below: reg},
		{before: own + "color=false\n", below: own + "color=false\n"},
	} {
		tr, ex := hostTree(t)
		tr.Dirs("/usr", "/usr/etc")
		if c.before != "" {
			tr.File("/usr/etc/npmrc", c.before, 0, 0, 0o644)
		}
		o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, NpmGlobalPath: "/usr/etc/npmrc"}
		apply := func() string {
			t.Helper()
			for _, r := range ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}) {
				if r.Outcome == report.Refused {
					t.Fatalf("refused %s: %s", r.Dest, r.Detail)
				}
			}
			text, _ := tr.Read("/usr/etc/npmrc")
			return text
		}
		first := apply()
		if !strings.HasPrefix(c.before, own) {
			var kept strings.Builder
			for l := range strings.Lines(first) {
				if !strings.HasPrefix(l, ";") {
					kept.WriteString(l)
				}
			}
			if c.untracked {
				tr, ex = hostTree(t)
				tr.Dirs("/usr", "/usr/etc")
			}
			tr.File("/usr/etc/npmrc", strings.Replace(kept.String(), c.from, c.to, 1)+reg, 0, 0, 0o644)
		}
		got := apply()
		if _, below, _ := strings.Cut(got, npmrc.End+"\n"); !npmrc.Marked([]byte(got)) || below != c.below {
			t.Errorf("%+v:\n%s", c, got)
		}
		if copies, _ := filepath.Glob(filepath.Join(tr.Root, "usr/etc/npmrc.*")); c.untracked && len(copies) != 1 {
			t.Errorf("%+v: copies %q", c, copies)
		}
		if again := apply(); again != got {
			t.Errorf("%+v: the next apply changes it:\n%s", c, again)
		}
	}
}

// hostTree pre-creates pip's parent. On macOS a separate ensure_dir
// step must leave it unchanged. Check that result before comparing the
// remaining steps against the same sequence on both platforms.
func checkPipParent(t *testing.T, rs []report.Result) []report.Result {
	t.Helper()
	if PipConfigDir == "/etc" {
		return rs
	}
	if len(rs) < 3 || rs[1].Op != string(OpEnsureDir) || rs[1].Dest != PipConfigDir || rs[1].Outcome != string(safefs.Unchanged) || rs[2].Dest != PipConfigDir+"/pip.conf" {
		t.Fatalf("expected unchanged pip directory before pip.conf: %+v", rs)
	}
	return append(rs[:1:1], rs[2:]...)
}

// S3C2-2 (check before write, v2 parity; the review's TestZZRevPartialApply): one
// refused step means nothing is written at all, not the record directory or
// its lock either, and every step that would have changed something is
// reported skipped. On 4ac513c /etc/npmrc, uv.toml, the env layer,
// /etc/environment and the record were written around the refusal.
// CONTROL: with the foreign file accepted, everything is written.
func TestRefusalWritesNothing(t *testing.T) {
	tr, ex := hostTree(t)
	foreign := "[global]\nindex-url = https://corp.example/simple\n"
	tr.File(PipConfigDir+"/pip.conf", foreign, 0, 0, 0o644)
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}
	before := tr.Snapshot()
	rs := checkPipParent(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
	tr.SameSnapshot(before)
	if tr.Exists(RecordDir) {
		t.Fatal("the record directory was made by a run that refused")
	}
	n := 0
	for _, r := range rs {
		switch {
		case r.Dest == PipConfigDir+"/pip.conf":
			if r.Outcome != report.Refused {
				t.Fatalf("foreign pip.conf: %+v", r)
			}
		case r.Outcome == report.Skipped:
			n++
			if !strings.Contains(r.Detail, "nothing was changed") {
				t.Fatalf("skipped without saying why: %+v", r)
			}
		default:
			t.Fatalf("a step other than the refused one was not skipped: %+v", r)
		}
	}
	if n != len(rs)-1 {
		t.Fatalf("%d skipped of %d", n, len(rs))
	}
	// CONTROL: accepted, the same run writes every file.
	o.AcceptOverwrite = []string{PipConfigDir + "/pip.conf"}
	for _, r := range checkPipParent(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})) {
		if !report.Changes(r.Outcome) {
			t.Fatalf("CONTROL: %+v", r)
		}
	}
	for _, p := range []string{"/etc/npmrc", "/etc/uv/uv.toml", envLayerPath, "/etc/environment", recordAbs} {
		if !tr.Exists(p) {
			t.Fatalf("CONTROL: %s not written", p)
		}
	}
}

// S3C2-2: root checks again as it writes. A file another account changes
// between the check and the write is refused, not written; the run stops
// there and the steps after it are skipped. Those before it stay written and
// are recorded. CONTROL: with no change in between, all are written (the
// TestRefusalWritesNothing control).
func TestRaceBetweenCheckAndWrite(t *testing.T) {
	tr, ex := hostTree(t)
	racer := "[global]\nindex-url = https://racer.example/simple\n"
	saved := afterCheck
	t.Cleanup(func() { afterCheck = saved })
	afterCheck = func() { tr.File(PipConfigDir+"/pip.conf", racer, 0, 0, 0o644) }
	o := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}
	rs := checkPipParent(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
	want(t, rs, "created", "refused:not in root's record", "skipped", "skipped", "skipped", "skipped", "updated")
	if c, _ := tr.Read(PipConfigDir + "/pip.conf"); c != racer {
		t.Fatalf("the racing file was written over: %q", c)
	}
	for _, p := range []string{"/etc/uv", envLayerPath, "/etc/environment"} {
		if tr.Exists(p) {
			t.Fatalf("%s written after the refusal", p)
		}
	}
	rec := readRecord(t, tr)
	if _, ok := rec.Files["/etc/npmrc"]; !ok || len(rec.Files) != 1 {
		t.Fatalf("record %+v; want only /etc/npmrc", rec.Files)
	}
	// Dry runs check every step; they never stop at a refusal.
	afterCheck = func() {}
	ex.DryRun = true
	tr.Dirs("/etc/uv")
	tr.File("/etc/uv/uv.toml", "foreign\n", 0, 0, 0o644)
	rs = checkPipParent(t, ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}))
	want(t, rs, "unchanged", "refused:", "unchanged", "refused:", "would create", "would create", "would update")
}

// D3, v2 parity (tasks/yarn.yml:100-138, tasks/composer.yml:159-224): root's
// own yarn and composer config that is not ours is kept, the run succeeds,
// and --accept-overwrite does not reach it. On 4ac513c both were refused
// (exit 1) and an accept replaced them. CONTROL: a file of ours (the marker)
// is replaced.
func TestRootOwnForeignConfigKept(t *testing.T) {
	for _, accept := range []bool{false, true} {
		tr, ex := hostTree(t)
		tr.Dirs(RootHome, RootHome+"/.config", RootHome+"/.config/composer")
		yarn := "npmAuthToken: SECRET-Y\n"
		comp := `{"config":{"github-oauth":{"github.com":"SECRET-C"}}}` + "\n"
		tr.File(RootHome+"/.yarnrc.yml", yarn, 0, 0, 0o600)
		tr.File(RootHome+"/.config/composer/config.json", comp, 0, 0, 0o600)
		o := Options{ReleaseAgeHours: 48, Configs: true}
		if accept {
			o.AcceptOverwrite = []string{RootHome + "/.yarnrc.yml", RootHome + "/.config/composer/config.json"}
		}
		f := Facts{Now: fixedTestNow, HasRootHome: true}
		before := map[string]string{}
		for _, r := range ex.Apply(context.Background(), o, f) {
			if r.Outcome == report.Refused || strings.Contains(r.Detail, "SECRET") {
				t.Fatalf("accept=%v: %+v", accept, r)
			}
			if r.Dest == RootHome+"/.yarnrc.yml" || r.Dest == RootHome+"/.config/composer/config.json" {
				before[r.Dest] = r.Outcome
				if r.Outcome != report.Kept || !strings.Contains(r.Detail, "left alone") {
					t.Fatalf("accept=%v: %+v", accept, r)
				}
			}
		}
		if len(before) != 2 {
			t.Fatalf("accept=%v: kept %v", accept, before)
		}
		if c, _ := tr.Read(RootHome + "/.yarnrc.yml"); c != yarn {
			t.Fatalf("accept=%v: yarnrc %q", accept, c)
		}
		if c, _ := tr.Read(RootHome + "/.config/composer/config.json"); c != comp {
			t.Fatalf("accept=%v: composer %q", accept, c)
		}
		for _, n := range tr.Entries(RootHome) {
			if strings.HasSuffix(n, "~") {
				t.Fatalf("accept=%v: a copy was made: %s", accept, n)
			}
		}
		if !tr.Exists("/etc/npmrc") || !tr.Exists(RootHome+"/.cargo/cooldown.toml") {
			t.Fatalf("accept=%v: the rest was not written", accept)
		}
	}
	// CONTROL: a file of ours (root wrote it) is replaced for a new window.
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f)
	n := 0
	for _, r := range ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, f) {
		if r.Dest == RootHome+"/.yarnrc.yml" || r.Dest == RootHome+"/.config/composer/config.json" {
			n++
			if r.Outcome != string(safefs.Replaced) && (r.Dest == RootHome+"/.yarnrc.yml" || r.Outcome != string(safefs.Unchanged)) {
				t.Fatalf("CONTROL: ours not replaced: %+v", r)
			}
		}
	}
	if n != 2 {
		t.Fatalf("CONTROL: %d of root's own configs seen", n)
	}
}

// S3C2-8 (Z24): root's own ~/.yarnrc.yml that v2 wrote (its self-check
// marker matches; here the file for a 72 h window) but that root's record does
// not name is ours (user_cfg_class), so it is replaced with the new window,
// with no copy and no note: the D3 "left alone" rule is for a file that is
// not ours. CONTROL: one line changed after the marker makes it foreign, and
// it is kept.
func TestRootHomeFileV2WroteIsOurs(t *testing.T) {
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	src, ex := hostTree(t)
	src.Dirs(RootHome)
	ex.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, f)
	v2, ok := src.Read(RootHome + "/.yarnrc.yml")
	if !ok || selfcheck.Classify(selfcheck.Yarn, []byte(v2)) != selfcheck.Ours {
		t.Fatalf("setup: %v %q", ok, v2)
	}
	for _, c := range []struct {
		name, content, want string
	}{
		{"v2's file", v2, string(safefs.Replaced)},
		{"CONTROL: edited", v2 + "npmRegistryServer: https://corp.invalid\n", report.Kept},
	} {
		tr, ex := hostTree(t)
		tr.Dirs(RootHome)
		tr.File(RootHome+"/.yarnrc.yml", c.content, 0, 0, 0o644)
		var got *report.Result
		rs := ex.Apply(context.Background(), Options{ReleaseAgeHours: 48, Configs: true}, f)
		for i := range rs {
			if rs[i].Dest == RootHome+"/.yarnrc.yml" {
				got = &rs[i]
			}
		}
		if got == nil || got.Outcome != c.want {
			t.Fatalf("%s: %+v", c.name, got)
		}
		now, _ := tr.Read(RootHome + "/.yarnrc.yml")
		if (c.want == report.Kept) != (now == c.content) {
			t.Fatalf("%s: the file is now %q", c.name, now)
		}
		for _, n := range tr.Entries(RootHome) {
			if strings.HasSuffix(n, "~") {
				t.Fatalf("%s: a copy was made: %s", c.name, n)
			}
		}
	}
}
