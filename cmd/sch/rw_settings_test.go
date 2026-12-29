//go:build linux || darwin || windows

package main

import (
	"fmt"
	"os"
	filepath "path"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// ordinaryUser is a person with a home, and a runner for sch --home-only in a
// session with the given XDG_CONFIG_HOME ("" for a session without it).
func ordinaryUser(t *testing.T) (*testfs.Tree, func(xdg string, code int, args ...string) string) {
	t.Helper()
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	return tr, func(xdg string, code int, args ...string) string {
		t.Helper()
		args = append([]string{tr.Root, xdg, args[0], "--home-only"}, args[1:]...)
		out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithXDG", args...)
		if err != nil || !strings.Contains(out, fmt.Sprintf("EXIT %d\n", code)) {
			t.Fatalf("%q, want exit %d: %v\n%s", args[1:], code, err, out)
		}
		return out
	}
}

// userDirs makes folders of u, with the missing ones above them.
func userDirs(tr *testfs.Tree, dirs ...string) {
	for _, dir := range dirs {
		if !tr.Exists(dir) {
			userDirs(tr, filepath.Dir(dir))
			tr.Dir(dir, testfs.UID, testfs.UserGID, 0o700)
		}
	}
}

// sessionFiles are the files that the tools read in a session of u with the
// given XDG_CONFIG_HOME ("" without it), and a text that sch writes there.
func sessionFiles(xdg string) map[string]string {
	const ordinary, app = "/home/u/.config", "/home/u/Library/Application Support"
	config, bun, pnpm, poetry := xdg, xdg, xdg, xdg
	if xdg == "" {
		config, bun, pnpm, poetry = ordinary, "/home/u", ordinary, ordinary
		if runtime.GOOS == "darwin" {
			pnpm, poetry = "/home/u/Library/Preferences", app
		}
	}
	pip, golang := config, config
	if runtime.GOOS == "darwin" {
		pip, golang = ordinary, app // whatever the variable says
	}
	return map[string]string{
		bun + "/.bunfig.toml":            "minimumReleaseAge = 172800",
		pnpm + "/pnpm/config.yaml":       "minimumReleaseAge: 2880",
		pnpm + "/pnpm/rc":                "minimum-release-age=2880",
		pip + "/pip/pip.conf":            "uploaded-prior-to = ",
		poetry + "/pypoetry/config.toml": "min-release-age = 2",
		config + "/uv/uv.toml":           "exclude-newer",
		golang + "/go/env":               "GOPROXY=",
	}
}

// XDG_CONFIG_HOME moves the files of Bun, on macOS those of pnpm and Poetry
// too, and with an unusual folder those of pip, uv and Go. Many people set the
// variable in a shell start file only, so one apply writes both places. It
// does not matter which session applies again or removes.
func TestFilesForBothKindsOfSession(t *testing.T) {
	for _, tc := range []struct{ xdg, other string }{
		{"", "/home/u/.config"},
		{"/home/u/.config", ""},
		{"/home/u/.cfg", "/home/u/.cfg"},
		{"/home/u", "/home/u"},
	} {
		t.Run("XDG_CONFIG_HOME="+tc.xdg, func(t *testing.T) {
			tr, run := ordinaryUser(t)
			before := tr.Snapshot()
			preview := run(tc.xdg, 0, "preflight")
			tr.SameSnapshot(before)
			run(tc.xdg, 0, "apply")
			for _, xdg := range []string{tc.xdg, tc.other, ""} {
				for file, text := range sessionFiles(xdg) {
					if got, _ := tr.Read(file); !strings.Contains(got, text) {
						t.Errorf("with XDG_CONFIG_HOME=%s, %s:\n%s", xdg, file, got)
					}
					if !strings.Contains(preview, file+" (") {
						t.Errorf("preflight does not name %s:\n%s", file, preview)
					}
				}
			}
			applied := tr.Snapshot()
			for _, xdg := range []string{tc.xdg, tc.other} {
				if out := run(xdg, 0, "apply"); !strings.Contains(out, "already up to date") {
					t.Errorf("apply again with %q:\n%s", xdg, out)
				}
				tr.SameSnapshot(applied)
			}
			run(tc.other, 0, "remove")
			tr.SameSnapshot(before)
		})
	}
}

// One folder under two names gets one file, also before the tool's folder in
// it exists.
func TestOneFolderForBothKindsOfSession(t *testing.T) {
	for _, link := range []struct{ name, at, to string }{
		{"the whole folder", "/home/u/.config", "/home/u/.cfg"},
		{"the folder of uv", "/home/u/.config/uv", "/home/u/.cfg/uv"},
	} {
		t.Run(link.name, func(t *testing.T) {
			tr, run := ordinaryUser(t)
			userDirs(tr, link.to, filepath.Dir(link.at))
			tr.Link(link.at, link.to, testfs.UID, testfs.UserGID)
			out := run("/home/u/.cfg", 0, "apply")
			if strings.Count(out, "/uv.toml (") != 1 || strings.Contains(out, "note: sch leaves") {
				t.Errorf("written under both names:\n%s", out)
			}
			if got, _ := tr.Read("/home/u/.cfg/uv/uv.toml"); !strings.Contains(got, "exclude-newer") {
				t.Errorf("uv.toml:\n%s", got)
			}
			if out := run("/home/u/.cfg", 0, "apply"); !strings.Contains(out, "already up to date") {
				t.Errorf("apply again:\n%s", out)
			}
			run("/home/u/.cfg", 0, "remove")
			if tr.Exists("/home/u/.cfg/uv/uv.toml") {
				t.Error("uv.toml is still there")
			}
		})
	}
}

// A person's own files for the other kind of session stay, each with its own
// note, and take no other file along.
func TestOwnFilesForTheOtherKindOfSession(t *testing.T) {
	tr, run := ordinaryUser(t)
	other := map[string]string{}
	for file := range sessionFiles("") {
		other[filepath.Base(file)] = file
	}
	if runtime.GOOS == "darwin" {
		delete(other, "pip.conf") // both kinds of session read these two
		delete(other, "env")
	}
	own := map[string]string{"rc": "color=never\n", "config.toml": "[installer]\nparallel = false\n"}
	for name, text := range own {
		userDirs(tr, filepath.Dir(other[name]))
		tr.File(other[name], text, testfs.UID, testfs.UserGID, 0o600)
	}
	for _, cmd := range []string{"preflight", "apply", "apply"} {
		out := run("/home/u/.cfg", 0, cmd)
		for _, want := range []string{
			"note: sch leaves " + trust.Quote(other["rc"]) + " as it is: exists and is not ours (foreign); ",
			"It is for pnpm 10 in sessions without XDG_CONFIG_HOME, such as cron jobs. Run sch verify",
			"note: Poetry has no wait from sch: " + trust.Quote(other["config.toml"]) + " holds settings of yours, and sch does not change such a file. This session does not read it. It is for Poetry in sessions without XDG_CONFIG_HOME, such as cron jobs. To set the wait, run this in such a session: poetry config solver.min-release-age 2",
		} {
			if strings.Count(out, want) != 1 {
				t.Errorf("%s: not once: %s\n%s", cmd, want, out)
			}
		}
		if strings.Count(out, "note: sch leaves") != 1 || strings.Contains(out, "refused ") {
			t.Errorf("%s:\n%s", cmd, out)
		}
	}
	for name, file := range other {
		got, _ := tr.Read(file)
		if text, mine := own[name]; mine && got != text || !mine && got == "" {
			t.Errorf("%s:\n%s", file, got)
		}
	}
	for file, text := range sessionFiles("/home/u/.cfg") {
		if got, _ := tr.Read(file); !strings.Contains(got, text) {
			t.Errorf("CONTROL %s:\n%s", file, got)
		}
	}
	run("/home/u/.cfg", 0, "remove")
	for name, text := range own {
		if got, _ := tr.Read(other[name]); got != text {
			t.Errorf("%s after remove:\n%s", other[name], got)
		}
	}
}

// What is at the place that this session does not read stops nothing, whatever
// it is and with either option: it stays, the rest is written, and a note says
// why. At the place that the session reads, the refusal is as before.
func TestUnreadBunfigStopsNothing(t *testing.T) {
	const linked = "is a symbolic link, and sch does not write through links. Replace the link by a copy of the file it points to, or put the settings into that file. This session"
	const own, foreign, edit = "[install]\nexact = true\n", "exists and is not ours (foreign); move it aside or pass --accept-user-overwrite", "--accept-user-overwrite"
	copies := func(tr *testfs.Tree, file string) (out []string) {
		for _, n := range tr.Entries(filepath.Dir(file)) {
			if strings.HasPrefix(n, ".bunfig.toml.") {
				out = append(out, filepath.Join(filepath.Dir(file), n))
			}
		}
		return out
	}
	type apply func(code int, args ...string) string
	replaced := func(t *testing.T, tr *testfs.Tree, file string, run apply) string {
		tr.File(file, own, testfs.UID, testfs.UserGID, 0o600)
		run(0, "apply", edit)
		all := copies(tr, file)
		if got, _ := tr.Read(file); !strings.Contains(got, "minimumReleaseAge") || len(all) != 1 {
			t.Fatalf("not replaced after one copy: %v\n%s", all, got)
		}
		return all[0]
	}
	link := func(to string) func(*testing.T, *testfs.Tree, string, apply) {
		return func(t *testing.T, tr *testfs.Tree, file string, run apply) {
			tr.Dir("/home/u/dot", testfs.UID, testfs.UserGID, 0o755)
			tr.File("/home/u/dot/bunfig", own, testfs.UID, testfs.UserGID, 0o600)
			tr.Link(file, to, testfs.UID, testfs.UserGID)
		}
	}
	for _, state := range []struct {
		name, option, reason string
		make                 func(t *testing.T, tr *testfs.Tree, file string, run apply)
	}{
		{"own", "", foreign, func(t *testing.T, tr *testfs.Tree, file string, run apply) {
			tr.File(file, own, testfs.UID, testfs.UserGID, 0o600)
		}},
		{"changed after an apply", "", "was changed after sch wrote it; pass --accept-user-overwrite to replace it after a 0600 copy. This session", func(t *testing.T, tr *testfs.Tree, file string, run apply) {
			run(0, "apply")
			text, _ := tr.Read(file)
			tr.File(file, text+"exact = true\n", testfs.UID, testfs.UserGID, 0o600)
		}},
		{"link", "", linked, link("/home/u/dot/bunfig")},
		{"link", edit, linked, link("/home/u/dot/bunfig")},
		{"dangling link", edit, linked, link("/home/u/dot/none")},
		{"folder", edit, "exists and is a directory", func(t *testing.T, tr *testfs.Tree, file string, run apply) {
			tr.Dir(file, testfs.UID, testfs.UserGID, 0o755)
		}},
		{"replaced, then gone", "", "sch's record names this file, and it is gone", func(t *testing.T, tr *testfs.Tree, file string, run apply) {
			replaced(t, tr, file, run)
			if err := os.Remove(tr.Path(file)); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced, then the copy gone", edit, "sch's copy of the file from before sch, ", func(t *testing.T, tr *testfs.Tree, file string, run apply) {
			if err := os.Remove(tr.Path(replaced(t, tr, file, run))); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for _, tc := range []struct{ xdg, unread, read, says string }{
			{"", "/home/u/.config/.bunfig.toml", "/home/u/.bunfig.toml", "Bun in sessions with XDG_CONFIG_HOME set to /home/u/.config."},
			{"/home/u/.config", "/home/u/.bunfig.toml", "/home/u/.config/.bunfig.toml", "Bun in sessions without XDG_CONFIG_HOME, such as cron jobs."},
		} {
			t.Run(state.name+state.option+"/"+tc.xdg, func(t *testing.T) {
				tr, session := ordinaryUser(t)
				tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o700)
				run := func(code int, args ...string) string { t.Helper(); return session(tc.xdg, code, args...) }
				state.make(t, tr, tc.unread, run)
				tr.File("/home/u/.yarnrc.yml", "defaultSemverRangePrefix: \"\"\n", testfs.UID, testfs.UserGID, 0o644)
				args := []string{"--release-age-hours=72", edit}
				if state.option == "" { // the rest has nothing of the person's
					args = args[:1]
					if err := os.Remove(tr.Path("/home/u/.yarnrc.yml")); err != nil {
						t.Fatal(err)
					}
				}
				look := func() string {
					all := ""
					if tr.Exists("/home/u/dot") {
						all = fmt.Sprint(tr.Entries("/home/u/dot"))
					}
					for _, p := range append(copies(tr, tc.unread), tc.unread) {
						to, _ := os.Readlink(tr.Path(p))
						text, _ := tr.Read(p)
						all += fmt.Sprintf("\n%s %v %q\n%s", p, tr.Exists(p), to, text)
					}
					return all
				}
				before := look()
				for _, cmd := range []string{"preflight", "apply", "apply"} {
					out := run(0, append([]string{cmd}, args...)...)
					if strings.Count(out, "note: sch leaves "+tc.unread+" as it is: "+state.reason) != 1 || !strings.Contains(out, "It is for "+tc.says+" Run sch verify") || strings.Contains(out, "refused ") || strings.Contains(out, "skip-refused") {
						t.Errorf("%s:\n%s", cmd, out)
					}
				}
				if now := look(); now != before {
					t.Errorf("at the unread place:\n%s\nbefore:\n%s", now, before)
				}
				for _, p := range []string{tc.read, "/home/u/.yarnrc.yml"} {
					if got, _ := tr.Read(p); !strings.Contains(got, "259200") && !strings.Contains(got, "4320") {
						t.Errorf("%s has not the wait of this apply:\n%s", p, got)
					}
				}
				if state.name != "own" {
					return
				}
				// What the note names works, and remove gives the file back.
				replaced(t, tr, tc.unread, run)
				run(0, "remove")
				if got, _ := tr.Read(tc.unread); got != own {
					t.Errorf("after remove:\n%s", got)
				}
				tr.File(tc.read, own, testfs.UID, testfs.UserGID, 0o600) // CONTROL
				if out := run(1, "apply"); !strings.Contains(out, foreign) {
					t.Errorf("CONTROL:\n%s", out)
				}
			})
		}
	}
}

// The same for root's own home, and for a file that changes after the check:
// the full apply goes on with root's files.
func TestUnreadBunfigChangedAfterTheCheck(t *testing.T) {
	tr := fakeHost(t)
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	const unread, own = "/var/roothome/.config/.bunfig.toml", "[install]\nexact = true\n"
	hook := betweenCheckAndWrite
	t.Cleanup(func() { betweenCheckAndWrite = hook })
	if code, out, errs := runSch("", "sch", "apply"); code != 0 {
		t.Fatal(out, errs)
	}
	betweenCheckAndWrite = func() { tr.File(unread, own, 0, 0, 0o600) }
	before, _ := tr.Read(root.PipConfigDir + "/pip.conf")
	code, out, errs := runSch("", "sch", "apply", "--release-age-hours=72")
	if code != 0 || strings.Count(out, "note: sch leaves /root/.config/.bunfig.toml as it is: was changed after sch wrote it; ") != 1 {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	if got, _ := tr.Read(unread); got != own {
		t.Errorf("the file became:\n%s", got)
	}
	if got, _ := tr.Read(root.PipConfigDir + "/pip.conf"); before == "" || got == before {
		t.Errorf("root's files were not written:\n%s", got)
	}
}

// leaveUnread keeps the line of a folder that the run already made, and a
// step that a stop signal kept from starting.
func TestLeaveUnread(t *testing.T) {
	p := &plan.Plan{Steps: []plan.Step{
		{Op: plan.WriteFile, Dest: "/a"},
		{Op: plan.EnsureDir, Dest: "/d", Unread: "X"},
		{Op: plan.WriteFile, Dest: "/d/f", Unread: "X"},
		{Op: plan.WriteFile, Dest: "/e", Unread: "Y"},
	}}
	var notes []string
	rs := leaveUnread(p, []report.Result{{Dest: "/a", Outcome: report.Refused}, {Dest: "/d", Outcome: "created"},
		{Dest: "/d/f", Outcome: report.Refused, Detail: "/d/f: full"}, {Dest: "/e", Outcome: report.Refused, Detail: report.Interrupted}}, &notes)
	if len(rs) != 3 || len(p.Steps) != 3 || rs[0].Dest != "/a" || rs[1].Dest != "/d" || rs[2].Dest != "/e" || p.Steps[2].Dest != "/e" {
		t.Errorf("left: %+v\n%+v", rs, p.Steps)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "sch leaves /d/f as it is: full. This session does not read it. It is for X.") {
		t.Errorf("notes: %q", notes)
	}
}

// Without /etc/xdg Composer looks at the XDG variables before it chooses its
// folder: ~/.composer in a session that has none of them.
func TestComposerFileForBothKindsOfSession(t *testing.T) {
	tr := fakeHost(t)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v := policy.MustVersion("2.11.0")
	const config, dot = "/home/u/.config/composer/config.json", "/home/u/.composer/config.json"
	plans := func(pr probe.Result) (string, string) {
		t.Helper()
		f := flags{homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}
		p, notes, err := buildUserPlan(r, trust.User(testfs.UID), testfs.UID, testfs.UserGID, "/home/u", "/home/u", f, pr)
		if err != nil {
			t.Fatal(err)
		}
		var dests []string
		for _, s := range p.Steps {
			if filepath.Base(filepath.Dir(s.Dest)) == "composer" || strings.Contains(s.Dest, ".composer/") {
				dests = append(dests, s.Dest)
			}
		}
		return strings.Join(dests, " "), strings.Join(notes, "\n")
	}
	session := probe.Result{Probed: true, HasXDGEnv: true, ComposerVersion: &v}
	if got, notes := plans(session); got != config+" "+dot || strings.Contains(notes, "Composer:") {
		t.Errorf("a session with an XDG variable: %s\n%s", got, notes)
	}
	withEtc := session
	withEtc.HasEtcXDG = true
	if got, _ := plans(withEtc); got != config {
		t.Errorf("CONTROL with /etc/xdg: %s", got)
	}
	unset := session
	unset.HasXDGEnv = false
	if got, _ := plans(unset); got != dot {
		t.Errorf("CONTROL without a variable: %s", got)
	}
	absent := session
	absent.ComposerVersion = nil
	if got, _ := plans(absent); got != config {
		t.Errorf("CONTROL without Composer: %s", got)
	}
	// When ~/.composer is the only one, both kinds of session read it, and
	// nothing is made beside it.
	tr.Dir("/home/u/.composer", testfs.UID, testfs.UserGID, 0o755)
	if got, _ := plans(session); got != dot {
		t.Errorf("only ~/.composer: %s", got)
	}
}

// TestHelperWithComposer is TestHelperWithXDG on a computer with Composer.
func TestHelperWithComposer(t *testing.T) {
	testfs.ChildArgs(t)
	ask := runProbe
	runProbe = func(r *trust.Resolver, pol trust.Policy, home string) probe.Result {
		pr := ask(r, pol, home)
		v := policy.MustVersion("2.11.0")
		pr.ComposerVersion = &v
		return pr
	}
	TestHelperWithXDG(t)
}

// ~/.composer stops nothing either in a session that reads ~/.config/composer:
// after "sudo composer" it can belong to root.
func TestUnreadComposerFolderStopsNothing(t *testing.T) {
	const read, dot = "/home/u/.config/composer", "/home/u/.composer"
	const own = "{\"config\": {\"sort-packages\": true}}\n"
	type apply func(code int, args ...string) string
	replaced := func(t *testing.T, tr *testfs.Tree, run apply) {
		tr.Dir(dot, testfs.UID, testfs.UserGID, 0o755)
		tr.File(dot+"/config.json", own, testfs.UID, testfs.UserGID, 0o600)
		run(0, "apply", "--accept-user-overwrite")
		if len(tr.Entries(dot)) != 2 {
			t.Fatalf("no copy: %v", tr.Entries(dot))
		}
	}
	for _, tc := range []struct {
		name, reason string
		make         func(t *testing.T, tr *testfs.Tree, run apply)
	}{
		{"own file", "exists and is not ours (foreign)", func(t *testing.T, tr *testfs.Tree, run apply) {
			tr.Dir(dot, testfs.UID, testfs.UserGID, 0o755)
			tr.File(dot+"/config.json", own, testfs.UID, testfs.UserGID, 0o600)
		}},
		{"of root", "cannot be written by this account", func(t *testing.T, tr *testfs.Tree, run apply) { tr.Dir(dot, 0, 0, 0o755) }},
		{"mode 0777", "untrusted directory", func(t *testing.T, tr *testfs.Tree, run apply) {
			tr.Dir(dot, testfs.UID, testfs.UserGID, 0o777)
		}},
		{"link out of the home", "is outside the home directory", func(t *testing.T, tr *testfs.Tree, run apply) {
			tr.Dir("/srv", 0, 0, 0o755)
			tr.Dir("/srv/composer", testfs.UID, testfs.UserGID, 0o755)
			tr.Link(dot, "/srv/composer", testfs.UID, testfs.UserGID)
		}},
		{"dangling link", "exists and is a symbolic link, not a directory. This session", func(t *testing.T, tr *testfs.Tree, run apply) {
			tr.Link(dot, "/home/u/none", testfs.UID, testfs.UserGID)
		}},
		{"a file", "untrusted directory", func(t *testing.T, tr *testfs.Tree, run apply) {
			tr.File(dot, "x", testfs.UID, testfs.UserGID, 0o644)
		}},
		{"replaced, then the file gone", "sch's record names this file, and it is gone", func(t *testing.T, tr *testfs.Tree, run apply) {
			replaced(t, tr, run)
			if err := os.Remove(tr.Path(dot + "/config.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced, then the folder gone", "sch's record names this file, and it is gone", func(t *testing.T, tr *testfs.Tree, run apply) {
			replaced(t, tr, run)
			if err := os.RemoveAll(tr.Path(dot)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := ordinaryUser(t)
			run := func(code int, args ...string) string {
				t.Helper()
				out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithComposer", append([]string{tr.Root, "/home/u/.config", args[0], "--home-only"}, args[1:]...)...)
				if err != nil || !strings.Contains(out, fmt.Sprintf("EXIT %d\n", code)) {
					t.Fatalf("%q, want exit %d: %v\n%s", args, code, err, out)
				}
				return out
			}
			tr.Dir("/home/u/.config", testfs.UID, testfs.UserGID, 0o700)
			tr.Dir(read, testfs.UID, testfs.UserGID, 0o755)
			tc.make(t, tr, run)
			look := func() string {
				to, _ := os.Readlink(tr.Path(dot))
				text, _ := tr.Read(dot + "/config.json")
				return fmt.Sprintf("%v %q\n%s", tr.Exists(dot), to, text)
			}
			before := look()
			for _, cmd := range []string{"preflight", "apply", "apply"} {
				out := run(0, cmd, "--release-age-hours=72")
				if strings.Count(out, "note: sch leaves "+dot+"/config.json as it is: ") != 1 || !strings.Contains(out, tc.reason) ||
					!strings.Contains(out, "It is for Composer in sessions without an XDG variable, such as cron jobs. ") || strings.Contains(out, "refused ") || strings.Contains(out, "skip-refused") {
					t.Errorf("%s:\n%s", cmd, out)
				}
			}
			if now := look(); now != before {
				t.Errorf("~/.composer:\n%s\nbefore:\n%s", now, before)
			}
			if got, _ := tr.Read(read + "/config.json"); !strings.Contains(got, "259200") {
				t.Errorf("this session's file:\n%s", got)
			}
			// CONTROL: the folder that the session reads still stops the apply.
			tr.Dir("/home/u/.config/composer", testfs.UID, testfs.UserGID, 0o777)
			run(1, "apply", "--release-age-hours=96")
		})
	}
}

// The same with two records, one of them for a XDG_CONFIG_HOME outside the
// home: the first run wrote ~/.composer, which anybody can write to now.
func TestUnreadComposerFolderOfTheOtherRecord(t *testing.T) {
	tr, _ := ordinaryUser(t)
	tr.Dir("/ext", testfs.UID, testfs.UserGID, 0o755)
	for _, args := range [][]string{{"apply", "--home-only"}, {"apply"}, {"apply"}} {
		out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithComposer", append([]string{tr.Root, "/ext"}, args...)...)
		if err != nil || !strings.Contains(out, "EXIT 0\n") || strings.Contains(out, "sch leaves /home/u/.composer/config.json as it is") != (len(args) == 1) {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		if err := os.Chmod(tr.Path("/home/u/.composer"), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := tr.Read("/ext/composer/config.json"); !strings.Contains(got, "172800") {
		t.Errorf("this session's file:\n%s", got)
	}
}

// TestHelperWithVariables is TestHelperWithXDG for a session with the
// variables among the arguments: root, sch's command, NAME=value and options.
func TestHelperWithVariables(t *testing.T) {
	args := testfs.ChildArgs(t)
	xdg, rest := "", args[1:2]
	for _, a := range args[2:] {
		name, value, _ := strings.Cut(a, "=")
		switch {
		case strings.HasPrefix(a, "-"):
			rest = append(rest, a)
		case name == "XDG_CONFIG_HOME":
			xdg = value
		default:
			t.Setenv(name, value)
		}
	}
	sessionWithXDG(t, append([]string{args[0], xdg}, rest...))
}

// A person who already waits longer than sch is told that the shorter wait
// will count, by the name of the file, and how to keep the longer one.
func TestNoteForALongerWait(t *testing.T) {
	const own, old, uvOwn, uvEtc = "/home/u/.config/pip/pip.conf", "/home/u/.pip/pip.conf", "/home/u/.config/uv/uv.toml", "/etc/uv/uv.toml"
	const etc = root.PipConfigDir + "/pip.conf"
	pip := func(v string) string {
		return "[global]\nindex-url = https://u:SECRET@pip.example.test/simple\nuploaded-prior-to = " + v + "\n"
	}
	uv := func(v string) string { return "exclude-newer = \"" + v + "\"\n" }
	note := func(tool, file, wait string, hours int) string {
		return fmt.Sprintf("%s: %s waits %s for new releases. %s will use the shorter wait of sch, 2 days. "+
			"To keep the longer wait, use --release-age-hours=%d. It is then the wait of every tool", tool, trust.Quote(file), wait, tool, hours)
	}
	type files map[string]string
	var outside []string
	if runtime.GOOS == "darwin" { // pip does not follow XDG_CONFIG_HOME there
		outside = []string{note("pip", old, "7 days", 168)}
	}
	const xdgPip, xdgUV = "/etc/xdg/pip/pip.conf", "/etc/xdg/uv/uv.toml"
	for _, tc := range []struct {
		name  string
		files files
		args  string // variables of the session, then options
		want  []string
	}{
		{"another pip file", files{old: pip("P7D")}, "--home-only", []string{note("pip", old, "7 days", 168)}},
		{"the computer's pip file", files{etc: pip("P14D")}, "--home-only", []string{note("pip", etc, "14 days", 336)}},
		{"the first of two files counts", files{old: pip("P7D"), etc: pip("P14D")}, "--home-only", []string{note("pip", old, "7 days", 168)}},
		{"a file without a wait does not count", files{old: "[global]\ntimeout = 9\n", etc: pip("P14D")}, "--home-only", []string{note("pip", etc, "14 days", 336)}},
		{"pip reads the file in /etc/xdg too", files{xdgPip: pip("P7D")}, "--home-only", []string{note("pip", xdgPip, "7 days", 168)}},
		{"/etc/pip.conf comes before it", files{xdgPip: pip("P7D"), etc: pip("P14D")}, "--home-only", []string{note("pip", etc, "14 days", 336)}},
		{"uv reads /etc/xdg and not /etc/uv", files{xdgUV: uv("7 days"), uvEtc: uv("14 days")}, "--home-only", []string{note("uv", xdgUV, "7 days", 168)}},
		{"uv", files{uvEtc: uv("100 hours")}, "--home-only", []string{note("uv", uvEtc, "100 hours", 100)}},
		{"one option for two tools", files{old: pip("P7D"), uvEtc: uv("14 days")}, "--home-only",
			[]string{note("pip", old, "7 days", 336), note("uv", uvEtc, "14 days", 336)}},
		{"his own file is replaced", files{own: pip("P7D"), uvOwn: uv("P9D")}, "--home-only --accept-user-overwrite",
			[]string{note("pip", own, "7 days", 216), note("uv", uvOwn, "9 days", 216)}},
		{"his own file is left out, the variable counts", files{own: pip("P7D"), uvOwn: uv("P9D")}, "--skip-refused", []string{note("pip", own, "7 days", 168)}},
		{"the variable for uv too", files{own: pip("P7D"), uvOwn: uv("P9D")}, "--skip-refused --uv-exclude-newer-env",
			[]string{note("pip", own, "7 days", 216), note("uv", uvOwn, "9 days", 216)}},

		{"CONTROL: his own file stops the apply", files{own: pip("P7D"), uvOwn: uv("P9D")}, "--home-only", nil},
		{"CONTROL: his own file is left out and counts", files{own: pip("P7D"), uvOwn: uv("P9D")}, "--home-only --skip-refused", nil},
		{"CONTROL: no env layer", files{own: pip("P7D")}, "--skip-refused --env-layer=false", nil},
		{"CONTROL: the option that the note names", files{old: pip("P7D"), uvEtc: uv("7 days")}, "--home-only --release-age-hours=168", nil},
		{"CONTROL: the same wait or a shorter one", files{old: pip("P2D"), uvEtc: uv("1 day")}, "--home-only", nil},
		{"CONTROL: a variable names the file", files{old: pip("P7D"), uvEtc: uv("7 days")}, "PIP_CONFIG_FILE=/home/u/my.conf UV_CONFIG_FILE=/home/u/my.toml --home-only", nil},
		{"CONTROL: pip's folder is outside the home", files{old: pip("P7D")}, "XDG_CONFIG_HOME=/srv --home-only", outside},
		{"CONTROL: a date", files{old: pip("2026-01-01"), etc: pip("P14D"), uvEtc: uv("2026-01-01T00:00:00Z")}, "--home-only", nil},
		{"CONTROL: only for one command", files{old: "[install]\nuploaded-prior-to = P7D\n"}, "--home-only", nil},
		{"CONTROL: not clear", files{old: pip("P7D") + "uploaded-prior-to = P9D\n", uvEtc: uv("7 days") + uv("9 days")}, "--home-only", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := ordinaryUser(t)
			tr.Dirs("/etc/uv", "/etc/xdg/uv", "/etc/xdg/pip")
			tr.Dir("/srv", testfs.UID, testfs.UserGID, 0o755)
			for _, d := range []string{".config", ".config/pip", ".config/uv", ".pip"} {
				tr.Dir("/home/u/"+d, testfs.UID, testfs.UserGID, 0o755)
			}
			for p, s := range tc.files {
				uid, gid := testfs.UID, testfs.UserGID
				if !strings.HasPrefix(p, "/home/") {
					uid, gid = 0, 0
				}
				tr.File(p, s, uid, gid, 0o644)
			}
			for i, cmd := range []string{"preflight", "apply", "apply"} {
				if cmd == "preflight" && strings.Contains(tc.args, "--skip-refused") {
					continue // an option of apply
				}
				out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperWithVariables",
					append([]string{tr.Root, cmd}, strings.Fields(tc.args)...)...)
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				if strings.Contains(out, "SECRET") {
					t.Fatalf("%s prints a line of the file:\n%s", cmd, out)
				}
				want := tc.want
				if i == 2 && strings.Contains(tc.args, "overwrite") {
					want = nil // his file is sch's now
				}
				if n := strings.Count(out, "for new releases"); n != len(want) {
					t.Errorf("%s %s: %d notes, want %d:\n%s", cmd, tc.args, n, len(want), out)
				}
				for _, w := range want {
					if !strings.Contains(out, w+"\n") {
						t.Errorf("%s %s: no %q in\n%s", cmd, tc.args, w, out)
					}
				}
			}
		})
	}
}

// Root may read few files outside its home (internal/root/allowlist.go), and
// none in /etc/xdg. CONTROL: a file that is on the list gives the note.
func TestRootLooksAtNoWaitInEtcXDG(t *testing.T) {
	testfs.RequireRoot(t)
	const pip, uv = "[global]\nuploaded-prior-to = P7D\n", "exclude-newer = \"7 days\"\n"
	const etcPip = root.PipConfigDir + "/pip.conf"
	for _, tc := range []struct {
		name  string
		files map[string]string
		notes []string
	}{
		{"in /etc/xdg", map[string]string{"/etc/xdg/pip/pip.conf": pip, "/etc/xdg/uv/uv.toml": uv}, nil},
		{"CONTROL: in /etc", map[string]string{etcPip: pip, "/etc/uv/uv.toml": uv}, []string{etcPip, "/etc/uv/uv.toml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := fakeHost(t)
			t.Setenv("XDG_CONFIG_HOME", "")
			tr.Dirs("/etc/uv", "/etc/xdg/pip", "/etc/xdg/uv")
			for p, s := range tc.files {
				tr.File(p, s, 0, 0, 0o644)
			}
			code, out, errs := runSch("", "sch", "preflight", "--home-only")
			if code != 0 || strings.Count(out+errs, "for new releases") != len(tc.notes) {
				t.Errorf("exit %d, want %d notes:\n%s%s", code, len(tc.notes), out, errs)
			}
			for _, p := range tc.notes {
				if !strings.Contains(out+errs, trust.Quote(p)+" waits 7 days") {
					t.Errorf("no note about %s:\n%s%s", p, out, errs)
				}
			}
		})
	}
}
