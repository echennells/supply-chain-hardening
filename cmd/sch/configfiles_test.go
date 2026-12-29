//go:build linux

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/goenv"
	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 39: a go/env the person wrote, with GOPROXY only, gets
// sch's missing keys, keeps GOPROXY as it is, and remove gives the file back
// byte for byte. A weaker value of one of sch's keys stays. CONTROL: on
// 0460de3 the apply refused the file ("does not carry our managed header").
func TestGoEnvMergeKeepsThePersonsKeys(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	for _, c := range []struct{ name, theirs string }{
		{"GOPROXY only", "GOPROXY=https://goproxy.example.test,direct\n"},
		{"weaker GOSUMDB kept", "GOSUMDB=off\n"},
	} {
		tr := fakeHost(t)
		tr.Dirs("/etc", "/var/roothome/.config/go")
		goEnv := "/var/roothome/.config/go/env"
		tr.File(goEnv, c.theirs, 0, 0, 0o600)
		code, out, errs := runSch("", "sch", "apply", "--home-only")
		if code != 0 {
			t.Fatalf("%s: apply %d\n%s%s", c.name, code, out, errs)
		}
		got, _ := tr.Read(goEnv)
		if !strings.HasPrefix(got, c.theirs+"# Added by supply-chain-hardening: the keys below were not set in this file"+"\n") {
			t.Fatalf("%s: their keys not kept first:\n%s", c.name, got)
		}
		for _, k := range []string{"GOTOOLCHAIN", "GOSUMDB", "GOPROXY", "GOPRIVATE", "GONOPROXY", "GOINSECURE", "GONOSUMDB"} {
			if n := strings.Count("\n"+got, "\n"+k+"="); n != 1 {
				t.Errorf("%s: %s set %d times:\n%s", c.name, k, n, got)
			}
		}
		if st, _ := tr.Stat(goEnv); st.Mode&0o777 != 0o600 {
			t.Errorf("%s: mode widened to %o", c.name, st.Mode&0o777)
		}
		// A second apply changes nothing.
		if code, out, errs := runSch("", "sch", "apply", "--home-only"); code != 0 || !strings.Contains(out, "go/env") {
			t.Fatalf("%s: second apply %d\n%s%s", c.name, code, out, errs)
		}
		if again, _ := tr.Read(goEnv); again != got {
			t.Errorf("%s: second apply changed it:\n%s", c.name, again)
		}
		code, out, errs = runSch("", "sch", "remove", "--home-only")
		if code != 0 {
			t.Fatalf("%s: remove %d\n%s%s", c.name, code, out, errs)
		}
		if back, _ := tr.Read(goEnv); back != c.theirs {
			t.Errorf("%s: remove did not give the file back: %q", c.name, back)
		}
		for _, n := range tr.Entries("/var/roothome/.config/go") {
			if n != "env" {
				t.Errorf("%s: left %s beside it", c.name, n)
			}
		}
	}
}

// ~/.gemrc: sch adds RubyGems' waiting period and keeps the rest, a second
// apply changes nothing, another --release-age-hours changes sch's own line,
// and remove gives the file back. A file that sch cannot add to, or that is a
// link, stays as it is and does not stop the apply.
func TestGemrc(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	const home = "/var/roothome/"
	line := func(days string) string {
		return "# Added by supply-chain-hardening: days that a release must be old (RubyGems 4.1 and later)\n:cooldown: " + days + "\n"
	}
	for _, c := range []struct{ name, file, theirs, want, note string }{
		{"none", ".gemrc", "", line("2"), ""},
		{"a usual one", ".gemrc", "gem: --no-document\n", "gem: --no-document\n" + line("2"), "added :cooldown:"},
		{"their own wait", ".gemrc", ":cooldown: 1\n", ":cooldown: 1\n", "sets :cooldown: itself"},
		{"no mapping", ".gemrc", "{gem: -N}\n", "{gem: -N}\n", "sch cannot tell where to add :cooldown:"},
		{"the XDG place", ".config/gem/gemrc", "gem: -N\n", "gem: -N\n" + line("2"), "added :cooldown:"},
		{"a link", "dotfiles/gemrc", "gem: -N\n", "gem: -N\n", "sch leaves " + root.RootHome + "/.gemrc as it is"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := fakeHost(t)
			tr.Dirs("/etc", filepath.Dir(home+c.file))
			if c.theirs != "" {
				tr.File(home+c.file, c.theirs, 0, 0, 0o600)
			}
			if c.name == "a link" {
				tr.Link(home+".gemrc", "dotfiles/gemrc", 0, 0)
			}
			code, out, errs := runSch("", "sch", "apply", "--home-only")
			if got, _ := tr.Read(home + c.file); code != 0 || got != c.want || !strings.Contains(out, c.note) {
				t.Fatalf("apply %d, %q\n%s%s", code, got, out, errs)
			}
			if _, there := tr.Read(home + ".gemrc"); there && c.file == ".config/gem/gemrc" {
				t.Error("a new ~/.gemrc hides the file")
			}
			if code, out, _ := runSch("", "sch", "apply", "--home-only"); code != 0 || !strings.Contains(out, " 0 changed") {
				t.Errorf("second apply %d\n%s", code, out)
			}
			if got, _ := tr.Read(home + c.file); got != c.want {
				t.Errorf("second apply: %q", got)
			}
			if strings.HasSuffix(c.want, line("2")) {
				if code, out, _ := runSch("", "sch", "apply", "--home-only", "--release-age-hours=168"); code != 0 {
					t.Errorf("a longer wait: %d\n%s", code, out)
				}
				if got, _ := tr.Read(home + c.file); got != strings.Replace(c.want, ": 2\n", ": 7\n", 1) {
					t.Errorf("a longer wait: %q", got)
				}
			}
			if code, out, errs := runSch("", "sch", "remove", "--home-only"); code != 0 {
				t.Fatalf("remove %d\n%s%s", code, out, errs)
			}
			if got, _ := tr.Read(home + c.file); got != c.theirs {
				t.Errorf("remove gave back %q", got)
			}
		})
	}
}

// Root looks for a gemrc only in a folder that its own files may go to. The
// root check (tests/privsep, v3-03 and v3-06) found that it looked below a home
// of another account, which it then refused.
func TestGemrcRootLooksInTrustedFolders(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	for _, c := range []struct {
		name          string
		homeUID, conf int
		homeMode      uint32
		want          string
	}{
		{"root's own", 0, 0, 0o700, "/h/.config/gem/gemrc"},
		{"another account's home", testfs.UID, 0, 0o755, "/h/.gemrc"},
		{"a home that a group can write", 0, 0, 0o770, "/h/.gemrc"},
		{"another account's .config", 0, testfs.UID, 0o700, "/h/.gemrc"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dir("/h", c.homeUID, 0, c.homeMode)
			tr.Dir("/h/.config", c.conf, 0, 0o755)
			tr.Dir("/h/.config/gem", c.conf, 0, 0o755)
			tr.File("/h/.config/gem/gemrc", "gem: -N\n", c.conf, 0, 0o644)
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			p, _, err := buildUserPlan(r, trust.RootCallerReadOnly(), 0, 0, "/h", "/h", flags{homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}, probe.Result{})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range p.Steps {
				if s.Merge == plan.MergeGemrc {
					got = append(got, s.Dest)
				}
			}
			if len(got) != 1 || got[0] != c.want {
				t.Errorf("gemrc steps %q, want %q", got, c.want)
			}
		})
	}
}

// Every per-user file v2's harden.sh
// --home-only wrote (testdata/v2-harden-home-only, MEASURED from 9afc687) is
// taken as v2's by the step that writes its path: replaced, merged or kept,
// never refused as the person's own. One subtest per file. CONTROL: on
// 0460de3 .cargo/cooldown.toml (v2's harden.sh header) and .config/go/env
// were refused.
func TestV2HardenFilesAreRecognised(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	const src = "testdata/v2-harden-home-only"
	var files []string
	if err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && d.Name() != "README" {
			files = append(files, strings.TrimPrefix(p, src+"/"))
		}
		return err
	}); err != nil || len(files) < 15 {
		t.Fatalf("testdata: %v, %d files", err, len(files))
	}
	// What sch does with each: a file no step writes is left as it is.
	notWritten := map[string]string{
		".gradle/init.gradle.kts": "sch writes gradle's init.d/supply-chain-security.gradle, not this file",
	}
	kept := map[string]bool{
		".config/pypoetry/config.toml": true, // create-only
		".config/go/env":               true, // sets every key sch writes (decision 39)
	}

	tr := fakeHost(t)
	tr.Dirs("/etc")
	const home = "/var/roothome"
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		tr.Dirs(filepath.Dir(filepath.Join(home, rel)))
		tr.File(filepath.Join(home, rel), string(data), 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, ok := parseFlags("apply", []string{"--home-only"}, io.Discard, true)
	if !ok {
		t.Fatal("flags")
	}
	f.homeOnly = true
	pr := probe.Result{Probed: true, HasMaven: true, HasGradle: true, HasDotnet: true}
	p, _, err := buildUserPlan(r, trust.RootCaller(), 0, 0, "/root", "/root", f, pr)
	if err != nil {
		t.Fatal(err)
	}
	ex := &plan.Executor{Resolver: r, Policy: trust.RootCaller(), UID: 0, GID: 0, Home: "/root"}
	rs := ex.Apply(p)
	byDest := map[string]report.Result{}
	for _, res := range rs {
		byDest[res.Dest] = res
	}
	for _, rel := range files {
		t.Run(rel, func(t *testing.T) {
			res, stepped := byDest[filepath.Join(root.RootHome, rel)]
			if why, ok := notWritten[rel]; ok {
				if stepped {
					t.Fatalf("a step writes it (%s): %+v", why, res)
				}
				return
			}
			if !stepped {
				t.Fatalf("no step writes it")
			}
			switch {
			case res.Outcome == report.Refused:
				t.Fatalf("refused: %s", res.Detail)
			case strings.Contains(res.Detail, "foreign") || strings.Contains(res.Detail, "--accept-user-overwrite"):
				t.Fatalf("taken as the person's own: %s", res.Detail)
			case kept[rel] && res.Outcome != "unchanged":
				t.Fatalf("%s; want it kept as it is", res.Outcome)
			case !kept[rel] && res.Outcome != "replaced" && res.Outcome != "unchanged":
				t.Fatalf("outcome %s", res.Outcome)
			}
		})
	}
}

// An account whose recorded Bundler and bun files are the ones v2 and earlier
// builds wrote, frozen settings and all: apply replaces them, a second apply
// changes nothing, and remove gives back the files the person had before the
// first apply. CONTROL: the same file with a line the person added is refused.
func TestOldFrozenFilesReplacedAndRemoved(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	const home = "/var/roothome"
	files := []struct{ path, old, setting, orig string }{
		{home + "/.bundle/config", "user-bundler-b79177ca7552d9f6", "BUNDLE_FROZEN", "---\nBUNDLE_JOBS: \"4\"\n"},
		{home + "/.bunfig.toml", "user-bun-2b90a4fa0b689f58", "frozenLockfile", "[install]\nexact = false\n"},
	}
	for _, edited := range []bool{false, true} {
		tr := fakeHost(t)
		tr.Dirs("/etc", home+"/.bundle")
		for _, f := range files {
			tr.File(f.path, f.orig, 0, 0, 0o640)
		}
		if code, out, errs := runSch("", "sch", "apply", "--home-only", "--accept-user-overwrite"); code != 0 {
			t.Fatalf("first apply: %d %s%s", code, out, errs)
		}
		const record = home + "/.config/supply-chain-hardening/record.json"
		sha := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
		for _, f := range files {
			b, err := os.ReadFile("../../internal/render/testdata/v2/blobs/" + f.old)
			if err != nil {
				t.Fatal(err)
			}
			old := string(b)
			now, _ := tr.Read(f.path)
			rec, _ := tr.Read(record)
			if !strings.Contains(old, f.setting) || strings.Contains(now, f.setting) || !strings.Contains(rec, sha(now)) {
				t.Fatalf("%s: invalid control", f.path)
			}
			// Only this file: bun's file for the other kind of session has the
			// same content and is not an old one.
			at := strings.Index(rec, `"/root`+strings.TrimPrefix(f.path, home)+`"`)
			tr.File(record, rec[:at]+strings.Replace(rec[at:], sha(now), sha(old), 1), 0, 0, 0o600)
			if edited {
				old += "# mine\n"
			}
			tr.File(f.path, old, 0, 0, 0o640)
		}
		code, out, errs := runSch("", "sch", "apply", "--home-only")
		if edited {
			for _, f := range files {
				if got, _ := tr.Read(f.path); code == 0 || !strings.HasSuffix(got, "# mine\n") {
					t.Errorf("exit %d, an edited %s was replaced: %s%s", code, f.path, out, errs)
				}
			}
			continue
		}
		if code != 0 {
			t.Fatalf("apply over the old files: %d %s%s", code, out, errs)
		}
		for _, f := range files {
			got, _ := tr.Read(f.path)
			if strings.Contains(got, f.setting) || !strings.Contains(got, "self-check sha256:") {
				t.Errorf("%s:\n%s", f.path, got)
			}
		}
		before := tr.Snapshot()
		if code, out, errs := runSch("", "sch", "apply", "--home-only"); code != 0 {
			t.Errorf("a second time: %d %s%s", code, out, errs)
		}
		tr.SameSnapshot(before)
		if code, out, errs := runSch("", "sch", "remove", "--home-only"); code != 0 {
			t.Fatalf("remove: %d %s%s", code, out, errs)
		}
		for _, f := range files {
			if got, _ := tr.Read(f.path); got != f.orig {
				t.Errorf("remove left %s as\n%s", f.path, got)
			}
		}
	}
}

func TestGoEnvRepeatKeepsEditsOnRemove(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	for _, existed := range []bool{false, true} {
		tr := fakeHost(t)
		const path = "/var/roothome/.config/go/env"
		tr.Dirs("/etc", filepath.Dir(path))
		if existed {
			tr.File(path, "GOSUMDB=sum.golang.org\n", 0, 0, 0o600)
		}
		apply := func() {
			t.Helper()
			if code, out, err := runSch("", "sch", "apply", "--home-only"); code != 0 {
				t.Fatalf("apply returned %d: %s%s", code, out, err)
			}
		}
		apply()
		raw, ok := tr.Read(path)
		if !ok || !strings.Contains(raw, "GOPROXY=") {
			t.Fatalf("missing initial Go file: %q", raw)
		}
		lines := strings.Split(raw, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "GOPROXY=") {
				lines[i] = "GOPROXY=https://example.test,direct"
			}
		}
		edited := strings.Join(lines, "\n")
		tr.File(path, edited, 0, 0, 0o600)
		apply()
		apply()
		if got, ok := tr.Read(path); !ok || got != edited {
			t.Fatal("apply changed a personal edit")
		}
		code, _, _ := runSch("", "sch", "remove", "--home-only")
		if got, ok := tr.Read(path); code == 0 || !ok || got != edited {
			t.Errorf("preexisting=%t: remove returned %d, file present=%t, edit preserved=%t", existed, code, ok, got == edited)
		}
	}
}

// A merge must leave a file that apply and remove can read back.
func TestGoEnvMergeLimit(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	want, err := render.GoEnv(render.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	merged, _ := goenv.Merge([]byte("#\n"), want)
	room := plan.MaxPlanBytes - len(merged)
	for _, tc := range []struct{ dry, over bool }{{true, true}, {false, true}, {false, false}} {
		dry := tc.dry
		tr := fakeHost(t)
		const dir = "/var/roothome/.config/go"
		tr.Dirs("/etc", dir)
		padding := room
		if tc.over {
			padding++
		}
		before := "#" + strings.Repeat("x", padding) + "\n"
		tr.File(dir+"/env", before, 0, 0, 0o600)
		args := []string{"sch", "apply", "--home-only"}
		if dry {
			args = append(args, "--dry-run")
		}
		code, out, errs := runSch("", args...)
		if !tc.over {
			if got, _ := tr.Read(dir + "/env"); code != 0 || len(got) != plan.MaxPlanBytes {
				t.Fatalf("at limit: apply exit %d, got %d bytes", code, len(got))
			}
			if code, _, _ := runSch("", args...); code != 0 {
				t.Fatalf("at limit: repeat apply exit %d", code)
			}
			if code, _, _ := runSch("", "sch", "verify", "--home-only", "--quiet", "--fail-on=config"); code != 0 {
				t.Errorf("at limit: matching Go file failed verification (exit %d)", code)
			}
			if code, _, _ := runSch("", "sch", "remove", "--home-only"); code != 0 {
				t.Fatalf("at limit: remove exit %d", code)
			}
		} else if code == 0 || !strings.Contains(out+errs, "merged Go env file exceeds") {
			t.Errorf("dry=%v: expected a size error, got exit %d", dry, code)
		}
		if got, _ := tr.Read(dir + "/env"); got != before || len(tr.Entries(dir)) != 1 {
			t.Errorf("dry=%v: changed the original or made a backup", dry)
		}
	}
}

// A saved edit of a generated file must not become the pre-apply original.
// Removing a key, unlike changing its value, forces the next apply to write.
func TestGoEnvEditedGeneratedCopy(t *testing.T) {
	t.Run("one edit", func(t *testing.T) { goEnvEditedCopies(t, []string{"GOSUMDB"}) })
	t.Run("two edits", func(t *testing.T) { goEnvEditedCopies(t, []string{"GOSUMDB", "GOTOOLCHAIN"}) })
}

func goEnvEditedCopies(t *testing.T, keys []string) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	tr := fakeHost(t)
	const dir = "/root/.config/go"
	const path = dir + "/env"
	const record = "/var/roothome/.config/supply-chain-hardening/record.json"
	tr.Dirs("/etc", "/var/roothome/.config/go")
	apply := func() {
		t.Helper()
		if code, out, err := runSch("", "sch", "apply", "--home-only"); code != 0 {
			t.Fatalf("apply returned %d: %s%s", code, out, err)
		}
	}
	read := func(p string) string {
		t.Helper()
		b, ok := tr.Read(p)
		if !ok {
			t.Fatalf("missing %s", p)
		}
		return b
	}
	apply()
	var copies []string
	for _, key := range keys {
		raw := read(path)
		var kept []string
		for _, line := range strings.Split(raw, "\n") {
			if !strings.HasPrefix(line, key+"=") {
				kept = append(kept, line)
			}
		}
		edited := strings.Join(kept, "\n")
		if edited == raw {
			t.Fatalf("no %s line", key)
		}
		tr.File(path, edited, 0, 0, 0o600)
		apply()
		apply()
		if got := read(path); !strings.HasPrefix(got, edited) || !strings.Contains(got, "\n"+key+"=") {
			t.Fatalf("missing key was not restored by apply: %s", key)
		}
		cp := xf1UserCopies(tr, dir, "env.")[edited]
		if cp == "" {
			t.Fatalf("no copy of edit removing %s", key)
		}
		copies = append(copies, cp)
	}
	live := read(path)
	before := read(record)
	for _, extra := range [][]string{{"--dry-run"}, nil, nil} {
		args := append([]string{"sch", "remove", "--home-only"}, extra...)
		code, out, err := runSch("", args...)
		if code == 0 || !strings.Contains(out+err, root.WhatEdited) {
			t.Fatalf("%v: expected refusal; exit %d\n%s%s", args, code, out, err)
		}
		for _, name := range copies {
			if !tr.Exists(dir+"/"+name) || !strings.Contains(out+err, dir+"/"+name) {
				t.Errorf("missing edited copy or refusal detail: %s", name)
			}
		}
		if read(path) != live {
			t.Fatal("remove changed the edited file")
		}
		raw := read(record)
		if len(extra) > 0 && raw != before {
			t.Fatal("preview changed the record")
		}
		rec, parseErr := root.ParseRecord([]byte(raw))
		if parseErr != nil || rec.Files[path].Prior != root.PriorAbsent || len(rec.Files[path].EditedBackups) != len(keys) {
			t.Fatalf("original absence or edits lost: %+v (%v)", rec.Files[path], parseErr)
		}
	}
	if code, out, err := runSch("", "sch", "remove", "--home-only", "--forget="+path); code != 0 || read(path) != live || tr.Exists(record) {
		t.Fatalf("forget returned %d: %s%s", code, out, err)
	}
	for _, name := range copies {
		if !tr.Exists(dir + "/" + name) {
			t.Fatal("forget removed an edited copy")
		}
	}
}

// A new write after the first merge must update the comparison digest.
// The prior file and later edits each keep their own recovery copy.
func TestGoEnvRepeatAfterPartialFile(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	tr := fakeHost(t)
	const dir = "/var/roothome/.config/go"
	const path = dir + "/env"
	const record = "/var/roothome/.config/supply-chain-hardening/record.json"
	const original = "GOPROXY=https://example.test,direct\n"
	tr.Dirs("/etc", dir)
	tr.File(path, original, 0, 0, 0o600)
	apply := func() {
		t.Helper()
		if code, out, err := runSch("", "sch", "apply", "--home-only"); code != 0 {
			t.Fatalf("apply returned %d: %s%s", code, out, err)
		}
	}
	verify := func(want int) {
		t.Helper()
		if code, out, err := runSch("", "sch", "verify", "--home-only", "--fail-on=config"); code != want {
			t.Errorf("verify returned %d, want %d: %s%s", code, want, out, err)
		}
	}
	read := func(name string) string {
		t.Helper()
		data, ok := tr.Read(name)
		if !ok {
			t.Fatalf("missing %s", name)
		}
		return data
	}
	apply()
	verify(0)
	first := read(path)
	edited := strings.Replace(first, "GOSUMDB=sum.golang.org\n", "", 1)
	if edited == first {
		t.Fatal("missing GOSUMDB")
	}
	tr.File(path, edited, 0, 0, 0o600)
	apply()
	verify(0)
	merged, saved := read(path), read(record)
	apply()
	verify(0)
	if read(path) != merged || read(record) != saved {
		t.Fatal("unchanged apply rewrote Go data or record")
	}
	rec, err := root.ParseRecord([]byte(saved))
	if err != nil {
		t.Fatal(err)
	}
	entry := rec.Files["/root/.config/go/env"]
	if entry.Prior != root.PriorBackup || len(entry.EditedBackups) != 1 ||
		read(dir+"/"+entry.Backup) != original || read(dir+"/"+entry.EditedBackups[0]) != edited {
		t.Fatalf("lost original or edit: %+v", entry)
	}
	if code, out, errs := runSch("", "sch", "remove", "--home-only", "--dry-run"); code == 0 ||
		!strings.Contains(out+errs, root.WhatEdited) || read(path) != merged || read(record) != saved {
		t.Fatal("matching digest must not allow automatic removal over edited copies")
	}
	// A manual edit that needs no merge must still differ from the record.
	tr.File(path, merged+"# local change\n", 0, 0, 0o600)
	apply()
	verify(1)
	if code, out, errs := runSch("", "sch", "remove", "--home-only"); code == 0 ||
		!strings.Contains(out+errs, root.WhatEdited) || read(path) != merged+"# local change\n" ||
		read(dir+"/"+entry.Backup) != original || read(dir+"/"+entry.EditedBackups[0]) != edited {
		t.Fatal("removal did not preserve both copies and the edited Go file")
	}
}
