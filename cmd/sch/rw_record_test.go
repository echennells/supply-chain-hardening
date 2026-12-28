//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

const (
	rwHome   = "/var/roothome"
	rwRecord = rwHome + "/.config/supply-chain-hardening/record.json"
)

// rwHost is a home of its own and a runner for sch with --home-only. The
// recorded names are under /root, the link the account's home goes through.
func rwHost(t *testing.T) (*testfs.Tree, func(code int, args ...string) string) {
	t.Helper()
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	tr := fakeHost(t)
	tr.Dirs("/etc")
	return tr, func(code int, args ...string) string {
		t.Helper()
		got, out, errs := runSch("", append([]string{"sch", args[0], "--home-only"}, args[1:]...)...)
		if got != code {
			t.Fatalf("sch %q: exit %d, want %d\n%s%s", args, got, code, out, errs)
		}
		return out + errs
	}
}

func rwEntry(t *testing.T, tr *testfs.Tree, path string) root.RecordEntry {
	t.Helper()
	raw, _ := tr.Read(rwRecord)
	rec, err := root.ParseRecord([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return rec.Files["/root"+strings.TrimPrefix(path, rwHome)]
}

// A person edits a settings file, and a later apply replaces the edit after a
// copy. The state from before sch stays the one recorded, the copy is named,
// and the file sch wrote is known again: the next apply goes through, and
// remove refuses the file instead of putting an edit with sch's settings back
// and calling that complete.
func TestAcceptedEditKeepsTheStateFromBefore(t *testing.T) {
	for _, f := range []struct{ path, before, edit string }{
		{"/.config/uv/uv.toml", "preview = true\n", "preview = false\n"},
		{"/.config/pip/pip.conf", "[global]\ntimeout = 60\n", "retries = 7\n"},
		{"/.bunfig.toml", "[install]\nexact = false\n", "[run]\nbun = true\n"},
		{"/.yarnrc.yml", "enableTelemetry: 0\n", "npmAuthToken: MINE\n"},
		{"/.bundle/config", "---\nBUNDLE_JOBS: \"4\"\n", "BUNDLE_RETRY: \"3\"\n"},
		{"/.cargo/config.toml", "[net]\nretry = 3\n", "# mine\n"},
		{"/.cargo/cooldown.toml", "# mine\n", "\n[[allow.exact]]\nname = \"mine\"\n"},
		{"/.config/pnpm/rc", "color=never\n", "# mine\n"},
	} {
		for _, prior := range []string{"none", "own file"} {
			t.Run(filepath.Base(f.path)+"/"+prior, func(t *testing.T) {
				tr, run := rwHost(t)
				path := rwHome + f.path
				if prior != "none" {
					tr.Dirs(filepath.Dir(path))
					tr.File(path, f.before, 0, 0, 0o644)
				}
				run(0, "apply", "--accept-user-overwrite")
				first, _ := tr.Read(path)
				edited := first + f.edit
				tr.File(path, edited, 0, 0, 0o644)
				run(0, "apply", "--accept-user-overwrite", "--release-age-hours=72")
				second, _ := tr.Read(path)
				if second == edited {
					t.Fatal("the edit was not replaced")
				}
				again := tr.Snapshot()
				if out := run(0, "apply", "--release-age-hours=72"); !strings.Contains(out, "already up to date") {
					t.Errorf("the next apply:\n%s", out)
				}
				tr.SameSnapshot(again)
				run(0, "apply", "--release-age-hours=96")

				e := rwEntry(t, tr, path)
				copies := xf1UserCopies(tr, filepath.Dir(path), filepath.Base(path)+".")
				want := root.PriorAbsent
				if prior != "none" {
					want = root.PriorBackup
				}
				if e.Prior != want || e.Backup != copies[f.before] || !slices.Equal(e.EditedBackups, []string{copies[edited]}) {
					t.Fatalf("recorded %+v, copies %v", e, copies)
				}
				live, _ := tr.Read(path)
				out := run(1, "remove")
				if !strings.Contains(out, copies[edited]) || !strings.Contains(out, e.Backup) || strings.Contains(out, "remove complete") {
					t.Errorf("remove does not name the copies:\n%s", out)
				}
				if got, _ := tr.Read(path); got != live || !tr.Exists(filepath.Dir(path)+"/"+copies[edited]) {
					t.Errorf("remove changed the file or its copy")
				}
			})
		}
	}
}

// The person, or a tool that manages dotfiles, puts exactly the file from
// before sch back, and the next apply replaces it once more. That is no edit:
// the applies after it go through, and remove gives the file back.
func TestOriginalPutBackIsNoEdit(t *testing.T) {
	tr, run := rwHost(t)
	path, before := rwHome+"/.config/pip/pip.conf", "[global]\ntimeout = 60\n"
	tr.Dirs(filepath.Dir(path))
	tr.File(path, before, 0, 0, 0o644)
	run(0, "apply", "--accept-user-overwrite")
	tr.File(path, before, 0, 0, 0o644)
	run(0, "apply", "--accept-user-overwrite", "--release-age-hours=72")
	run(0, "apply", "--release-age-hours=72")
	run(0, "remove")
	if got, _ := tr.Read(path); got != before || len(tr.Entries(filepath.Dir(path))) != 1 {
		t.Fatalf("after remove %q, beside it %v", got, tr.Entries(filepath.Dir(path)))
	}
}

// A settings file its owner had narrowed (0600: it holds a token) keeps its
// mode and its group when sch replaces it, on every later apply, and when
// remove gives it back; so does one that sch made and the person narrowed.
func TestReplacedFilesKeepNarrowerAccess(t *testing.T) {
	files := []string{"/.config/uv/uv.toml", "/.config/pip/pip.conf", "/.bunfig.toml", "/.yarnrc.yml", "/.bundle/config",
		"/.cargo/config.toml", "/.cargo/cooldown.toml", "/.composer/config.json", "/.config/pnpm/rc", "/.config/pnpm/config.yaml"}
	const before, group = "# a token of mine\n", 4711
	access := func(tr *testfs.Tree, path string) string {
		st, ok := tr.Stat(path)
		if !ok {
			return "missing"
		}
		return fmt.Sprintf("%04o of group %d", st.Mode&0o777, st.Gid)
	}
	for _, mode := range []uint32{0o600, 0o640, 0o644} {
		t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
			tr, run := rwHost(t)
			want := fmt.Sprintf("%04o of group %d", mode, group)
			for _, f := range files {
				tr.Dirs(filepath.Dir(rwHome + f))
				tr.File(rwHome+f, before, 0, group, mode)
			}
			start := tr.Snapshot()
			run(0, "apply", "--accept-user-overwrite")
			applied := tr.Snapshot()
			run(0, "apply")
			tr.SameSnapshot(applied)
			run(0, "apply", "--release-age-hours=72")
			for _, f := range files {
				if got, _ := tr.Read(rwHome + f); got == before || access(tr, rwHome+f) != want {
					t.Errorf("%s after apply: %s, replaced %v; want %s", f, access(tr, rwHome+f), got != before, want)
				}
			}
			run(0, "remove")
			assertSameFS(t, tr, start)
		})
	}
	t.Run("made by sch", func(t *testing.T) {
		tr, run := rwHost(t)
		run(0, "apply")
		for _, f := range files {
			if tr.Exists(rwHome + f) {
				if err := os.Chmod(tr.Path(rwHome+f), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		run(0, "apply", "--release-age-hours=72")
		for _, f := range files {
			if got := access(tr, rwHome+f); got != "missing" && !strings.HasPrefix(got, "0600") {
				t.Errorf("%s: %s after another apply; want 0600", f, got)
			}
		}
		run(0, "remove")
	})
}

const rwNpmrc = rwHome + "/.npmrc"

// npmSet is what `npm config set` leaves of a file: every setting, no comment
// and no empty line, and the new one last.
func npmSet(tr *testfs.Tree, add string, drop ...string) {
	old, _ := tr.Read(rwNpmrc)
	var out strings.Builder
	for line := range strings.Lines(old) {
		if t := strings.TrimSpace(line); t != "" && t[0] != ';' && t[0] != '#' && !slices.Contains(drop, strings.SplitN(t, "=", 2)[0]) {
			out.WriteString(t + "\n")
		}
	}
	tr.File(rwNpmrc, out.String()+add, 0, 0, 0o600)
}

const rwToken = "//registry.example.invalid/:_authToken=EXAMPLE\n"

// npm drops the marks around sch's settings with every `npm config set`. The
// settings are still there: apply puts the marks back and renews the other
// files, and remove takes sch's settings out and keeps everything else.
func TestNpmrcMarksPutBack(t *testing.T) {
	const reg = "registry=https://registry.example.invalid/\n"
	for _, c := range []struct{ name, before, add, after string }{
		{"no file before", "", rwToken, rwToken},
		{"own lines before", reg + "color=false\n", rwToken, reg + "color=false\n" + rwToken},
		{"own longer wait before", reg + "min-release-age=14\n", rwToken, "min-release-age=14\n" + reg + rwToken},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, run := rwHost(t)
			if c.before != "" {
				tr.File(rwNpmrc, c.before, 0, 0, 0o600)
			}
			run(0, "apply")
			if strings.Contains(c.before, "min-release-age") {
				// npm keeps one line for a key: at the place of the first,
				// with the value of the last.
				text, _ := tr.Read(rwNpmrc)
				tr.File(rwNpmrc, strings.Replace(strings.Replace(text, "min-release-age=14\n", "", 1), "min-release-age=2\n", "min-release-age=14\n", 1), 0, 0, 0o600)
			}
			npmSet(tr, c.add)
			uv, _ := tr.Read(rwHome + "/.config/uv/uv.toml")
			run(0, "apply", "--release-age-hours=72")
			got, _ := tr.Read(rwNpmrc)
			if !strings.Contains(got, npmrc.BeginPrefix) || strings.Count(got, "ignore-scripts=true\n") != 1 || !strings.Contains(got, "\nmin-release-age=3\n") || !strings.Contains(got, c.add) {
				t.Fatalf("after apply:\n%s", got)
			}
			if now, _ := tr.Read(rwHome + "/.config/uv/uv.toml"); now == uv {
				t.Error("the other files were not renewed")
			}
			again := tr.Snapshot()
			run(0, "apply", "--release-age-hours=72")
			tr.SameSnapshot(again)
			out := run(0, "remove")
			if got, _ := tr.Read(rwNpmrc); got != c.after || !strings.Contains(out, "remove complete") {
				t.Errorf("after remove %q; want %q\n%s", got, c.after, out)
			}
			if n := xf1UserCopies(tr, rwHome, ".npmrc."); len(n) != 0 {
				t.Errorf("copies left: %v", n)
			}
		})
	}
}

// Decision 83: npm makes one line of the person's ignore-scripts=true and
// sch's. The record knows that it is the person's too, so it stays, also when
// sch goes.
func TestNpmrcMarksPutBackOwnScriptBlock(t *testing.T) {
	const own = "ignore-scripts=true\n"
	tr, run := rwHost(t)
	tr.File(rwNpmrc, own, 0, 0, 0o600)
	run(0, "apply")
	text, _ := tr.Read(rwNpmrc)
	if strings.Count(text, own) != 2 {
		t.Fatalf("no line of each: %q", text)
	}
	tr.File(rwNpmrc, strings.Replace(text, own, "", 1), 0, 0, 0o600)
	npmSet(tr, rwToken)
	run(0, "apply")
	if got, _ := tr.Read(rwNpmrc); !strings.HasSuffix(got, npmrc.End+"\n"+own+rwToken) {
		t.Fatalf("after apply:\n%s", got)
	}
	run(0, "remove")
	if got, _ := tr.Read(rwNpmrc); got != own+rwToken {
		t.Errorf("after remove %q", got)
	}
}

// One of sch's settings was the person's own before sch: apply took it out
// after a copy, so only the copy says so. Apply goes on, and remove refuses
// the file and names the copy instead of losing the setting or the token.
func TestNpmrcMarksPutBackOwnSettingBefore(t *testing.T) {
	tr, run := rwHost(t)
	tr.File(rwNpmrc, "audit=true\ncolor=false\n", 0, 0, 0o600)
	run(0, "apply")
	npmSet(tr, rwToken)
	run(0, "apply", "--release-age-hours=72")
	run(0, "apply", "--release-age-hours=72")
	live, _ := tr.Read(rwNpmrc)
	out := run(1, "remove")
	cp := xf1UserCopies(tr, rwHome, ".npmrc.")["audit=true\ncolor=false\n"]
	if got, _ := tr.Read(rwNpmrc); got != live || !strings.Contains(live, rwToken) || cp == "" || !strings.Contains(out, cp) || strings.Contains(out, "remove complete") {
		t.Fatalf("copy %q\n%s\n%s", cp, live, out)
	}
}

// Not all of sch's settings are there with their value: apply refuses, names
// them, and goes on once the lines it names are back.
func TestNpmrcMissingSettingIsNamed(t *testing.T) {
	for _, c := range []struct {
		drop, add string
		want      []string
	}{
		{"audit", "", []string{"audit=true"}},
		{"min-release-age", "min-release-age=1\n", []string{"min-release-age=2"}},
		{"ignore-scripts", "ignore-scripts=false\n", []string{"ignore-scripts=true"}},
	} {
		t.Run(c.drop, func(t *testing.T) {
			tr, run := rwHost(t)
			run(0, "apply")
			npmSet(tr, c.add+rwToken, c.drop)
			before := tr.Snapshot()
			for _, args := range [][]string{{"preflight"}, {"apply"}, {"apply", "--accept-user-overwrite"}} {
				out := run(1, args...)
				if !strings.Contains(out, "missing or have another value: "+strings.Join(c.want, ", ")+". ") || strings.Contains(out, "EXAMPLE") {
					t.Fatalf("%q:\n%s", args, out)
				}
				tr.SameSnapshot(before)
			}
			npmSet(tr, strings.Join(c.want, "\n")+"\n", c.drop)
			run(0, "apply")
			run(0, "remove")
			if got, _ := tr.Read(rwNpmrc); got != rwToken {
				t.Errorf("after remove %q", got)
			}
		})
	}
}

// None of sch's settings are left (the person wrote the file anew): the file is
// theirs, and the way out leaves it as it is.
func TestNpmrcWithNoneOfSchsSettings(t *testing.T) {
	tr, run := rwHost(t)
	run(0, "apply")
	tr.File(rwNpmrc, rwToken, 0, 0, 0o600)
	out := run(1, "apply")
	if !strings.Contains(out, "none of sch's settings are in this file any more") ||
		!strings.Contains(out, "leave the file as it is, and run sch remove --forget=/root/.npmrc --home-only (") {
		t.Fatal(out)
	}
	run(0, "remove", "--forget=/root/.npmrc")
	run(0, "apply")
	if out := run(0, "remove"); !strings.Contains(out, "remove complete") {
		t.Error(out)
	}
	if got, _ := tr.Read(rwNpmrc); got != rwToken {
		t.Errorf("after remove %q", got)
	}
}

// No record names the file: it was dropped with --forget, or it came from
// another computer. sch's settings in it are still sch's and are not copied as
// the person's own; remove takes them out, and says what it cannot know.
func TestNpmrcMarksPutBackWithoutRecord(t *testing.T) {
	for _, how := range []string{"forget", "copied", "copied, sch's lines only"} {
		t.Run(how, func(t *testing.T) {
			tr, run := rwHost(t)
			run(0, "apply")
			want := rwToken
			if strings.HasSuffix(how, "only") {
				want = ""
			}
			npmSet(tr, want)
			text, _ := tr.Read(rwNpmrc)
			if how == "forget" {
				run(0, "remove", "--forget=/root/.npmrc")
			} else {
				os.Remove(tr.Path(rwNpmrc))
				run(0, "remove")
				tr.File(rwNpmrc, text, 0, 0, 0o600)
			}
			if got, _ := tr.Read(rwNpmrc); got != text {
				t.Fatalf("setup: %q", got)
			}
			run(0, "apply")
			if n := xf1UserCopies(tr, rwHome, ".npmrc."); len(n) != 0 {
				t.Errorf("sch's settings were copied as the person's: %v", n)
			}
			run(0, "apply", "--release-age-hours=72")
			out := run(0, "remove")
			got, ok := tr.Read(rwNpmrc)
			if got != want || ok != (want != "") {
				t.Errorf("after remove %q (there %v); want %q", got, ok, want)
			}
			if strings.Contains(out, "remove complete") || !strings.Contains(out, "sch had no record of this file") || !strings.Contains(out, "ignore-scripts, audit, ") {
				t.Errorf("remove does not say what it cannot know:\n%s", out)
			}
		})
	}
}

// A setting that beats sch's came with the rewrite: apply takes it out after
// a copy, as it does where the marks are there. The copy holds sch's settings
// without marks, so remove refuses to put it back.
func TestNpmrcMarksPutBackBeside(t *testing.T) {
	tr, run := rwHost(t)
	run(0, "apply")
	npmSet(tr, "before=2026-01-01\n"+rwToken)
	run(0, "apply")
	run(0, "apply")
	got, _ := tr.Read(rwNpmrc)
	if strings.Contains(got, "before=") || !strings.Contains(got, rwToken) {
		t.Fatalf("after apply:\n%s", got)
	}
	out := run(1, "remove")
	if now, _ := tr.Read(rwNpmrc); now != got || len(xf1UserCopies(tr, rwHome, ".npmrc.")) != 1 {
		t.Fatalf("remove changed the file or its copy:\n%s", out)
	}
}

// sch's settings were in the file before the record began: the block with its
// marks (an earlier --forget left it), or all lines but one that the person
// changed (from another computer). They stay, as documented, but remove does
// not say that everything is gone.
func TestNpmrcBlockLeftIsSaid(t *testing.T) {
	check := func(t *testing.T, tr *testfs.Tree, out string) {
		t.Helper()
		if got, _ := tr.Read(rwNpmrc); !strings.Contains(got, rwToken) || !strings.Contains(got, "ignore-scripts=true") {
			t.Fatalf("setup: %s", got)
		}
		if strings.Contains(out, "remove complete") || !strings.Contains(out, "holds them still") {
			t.Errorf("remove claims more than it did:\n%s", out)
		}
	}
	t.Run("with its marks", func(t *testing.T) {
		tr, run := rwHost(t)
		tr.File(rwNpmrc, "audit=true\n", 0, 0, 0o600)
		run(0, "apply")
		npmSet(tr, rwToken)
		run(0, "apply")
		run(0, "remove", "--forget=/root/.npmrc")
		run(0, "apply", "--release-age-hours=72")
		check(t, tr, run(0, "remove"))
	})
	t.Run("one line changed", func(t *testing.T) {
		tr, run := rwHost(t)
		run(0, "apply")
		npmSet(tr, "fund=true\n"+rwToken, "fund")
		text, _ := tr.Read(rwNpmrc)
		run(1, "remove")
		os.Remove(tr.Path(rwRecord))
		tr.File(rwNpmrc, text, 0, 0, 0o600)
		run(0, "apply")
		check(t, tr, run(0, "remove"))
	})
	t.Run("CONTROL: a person's own settings that sch writes too", func(t *testing.T) {
		tr, run := rwHost(t)
		const own = "audit=true\nfund=false\nignore-scripts=true\n" + rwToken
		tr.File(rwNpmrc, own, 0, 0, 0o600)
		run(0, "apply")
		out := run(0, "remove")
		if got, _ := tr.Read(rwNpmrc); got != own || !strings.Contains(out, "remove complete") {
			t.Errorf("%q\n%s", got, out)
		}
	})
}

// Poetry's config.toml: an empty one is written like a missing one and comes
// back; one with content stays, and the run goes on and says that Poetry has
// no wait from sch, unless the file sets one that is long enough.
func TestPoetryFile(t *testing.T) {
	path := poetryTestDir(rwHome) + "/config.toml"
	const note3, says = "poetry config solver.min-release-age 3", "Poetry has no wait from sch"
	for _, c := range []struct{ name, before string }{{"empty", ""}, {"blank lines", "\n  \n"}} {
		t.Run(c.name, func(t *testing.T) {
			tr, run := rwHost(t)
			tr.Dirs(poetryTestDir(rwHome))
			tr.File(path, c.before, 0, 0, 0o600)
			start := tr.Snapshot()
			if out := run(0, "preflight"); strings.Contains(out, says) {
				t.Errorf("preflight:\n%s", out)
			}
			tr.SameSnapshot(start)
			run(0, "apply")
			if got, _ := tr.Read(path); got != "[solver]\nmin-release-age = 2\n" {
				t.Fatalf("after apply %q", got)
			}
			applied := tr.Snapshot()
			run(0, "apply")
			tr.SameSnapshot(applied)
			run(0, "apply", "--release-age-hours=72")
			if out := run(0, "remove"); !strings.Contains(out, "remove complete") {
				t.Error(out)
			}
			assertSameFS(t, tr, start)
		})
	}
	for _, c := range []struct {
		name, content string
		noWait        bool
	}{
		{"other settings", "[virtualenvs]\nin-project = true\n", true},
		{"a shorter wait", "[solver]\nmin-release-age = 2\n[virtualenvs]\nin-project = true\n", true},
		{"not readable", "[solver\nmin-release-age = 9\n", true},
		{"a longer wait", "[solver]\nmin-release-age = 9\n", false},
	} {
		for _, tracked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, made by sch %v", c.name, tracked), func(t *testing.T) {
				tr, run := rwHost(t)
				if tracked {
					run(0, "apply")
				}
				tr.Dirs(poetryTestDir(rwHome))
				tr.File(path, c.content, 0, 0, 0o644)
				for _, cmd := range []string{"preflight", "apply", "apply"} {
					out := run(0, cmd, "--release-age-hours=72")
					if strings.Contains(out, says) != c.noWait || strings.Contains(out, note3) != c.noWait {
						t.Errorf("%s:\n%s", cmd, out)
					}
				}
				if uv, _ := tr.Read(rwHome + "/.config/uv/uv.toml"); uv == "" {
					t.Error("the other files were not written")
				}
				want := 0
				if tracked {
					want = 1
				}
				out := run(want, "remove")
				if got, _ := tr.Read(path); got != c.content {
					t.Errorf("after remove %q", got)
				}
				if tracked && (strings.Contains(out, "remove complete") || !strings.Contains(out, "--forget="+strings.Replace(path, rwHome, "/root", 1))) {
					t.Errorf("remove does not name the file:\n%s", out)
				}
			})
		}
	}
	t.Run("emptied after sch made it", func(t *testing.T) {
		tr, run := rwHost(t)
		run(0, "apply")
		tr.File(path, "", 0, 0, 0o644)
		run(0, "apply")
		if got, _ := tr.Read(path); got != "[solver]\nmin-release-age = 2\n" {
			t.Fatalf("after apply %q", got)
		}
		if run(0, "remove"); tr.Exists(path) {
			t.Error("still there after remove")
		}
	})
}

// Each refusal of apply that has to do with the record says what is wrong with
// the file and names a way out; taking it ends in a clean apply and remove.
func TestApplyRefusalsNameAWayOut(t *testing.T) {
	const pip, own = rwHome + "/.config/pip/pip.conf", "[global]\ntimeout = 60\n"
	const forget = "sch remove --forget=/root/.config/pip/pip.conf --home-only"
	// refused runs apply, which must change nothing and say all of want.
	refused := func(t *testing.T, tr *testfs.Tree, run func(int, ...string) string, want ...string) {
		t.Helper()
		before := tr.Snapshot()
		for _, args := range [][]string{{"preflight"}, {"apply"}, {"apply", "--accept-user-overwrite"}} {
			out := run(1, args...)
			for _, w := range want {
				if !strings.Contains(out, w) {
					t.Errorf("%q does not say %q:\n%s", args, w, out)
				}
			}
			tr.SameSnapshot(before)
		}
	}
	// wayOut puts own back (or leaves the file away), forgets, applies again and
	// removes: everything is as it was before sch, but for sch's old copy.
	wayOut := func(t *testing.T, tr *testfs.Tree, run func(int, ...string) string, own string) {
		t.Helper()
		os.Remove(tr.Path(pip))
		if own != "" {
			tr.File(pip, own, 0, 0, 0o644)
		}
		run(0, "remove", "--forget=/root/.config/pip/pip.conf")
		run(0, "apply", "--accept-user-overwrite")
		if out := run(0, "remove"); !strings.Contains(out, "remove complete") {
			t.Error(out)
		}
		if got, _ := tr.Read(pip); got != own {
			t.Errorf("after the way out and remove: %q; want %q", got, own)
		}
	}
	withOwn := func(t *testing.T) (*testfs.Tree, func(int, ...string) string, string) {
		tr, run := rwHost(t)
		tr.Dirs(filepath.Dir(pip))
		tr.File(pip, own, 0, 0, 0o644)
		run(0, "apply", "--accept-user-overwrite")
		cp := rwEntry(t, tr, pip).Backup
		if cp == "" {
			t.Fatal("no copy in the record")
		}
		return tr, run, cp
	}
	t.Run("a link", func(t *testing.T) {
		for _, when := range []string{"before sch", "after a first apply", "in place of the person's own file"} {
			t.Run(when, func(t *testing.T) {
				tr, run := rwHost(t)
				tr.Dirs(filepath.Dir(pip), rwHome+"/dot")
				if when != "before sch" {
					if when != "after a first apply" {
						tr.File(pip, own, 0, 0, 0o644)
					}
					run(0, "apply", "--accept-user-overwrite")
				}
				text, ok := tr.Read(pip)
				if !ok {
					text = own
				}
				os.Remove(tr.Path(pip))
				tr.File(rwHome+"/dot/pip.conf", text, 0, 0, 0o644)
				tr.Link(pip, "/var/roothome/dot/pip.conf", 0, 0)
				refused(t, tr, run, "is a symbolic link", "Replace the link by a copy of the file", "--skip-refused")
				run(1, "apply", "--skip-refused")
				if got, _ := tr.Read(rwHome + "/dot/pip.conf"); got != text || !tr.Exists(rwHome+"/.config/uv/uv.toml") {
					t.Error("--skip-refused wrote through the link, or not the rest")
				}
				os.Remove(tr.Path(pip))
				tr.File(pip, text, 0, 0, 0o644)
				run(0, "apply", "--accept-user-overwrite")
				run(0, "remove")
			})
		}
	})
	t.Run("the file is gone", func(t *testing.T) {
		for _, back := range []string{"", own} {
			tr, run, cp := withOwn(t)
			os.Remove(tr.Path(pip))
			refused(t, tr, run, "it is gone", cp, forget, "--skip-refused")
			wayOut(t, tr, run, back)
		}
	})
	t.Run("the copy is gone", func(t *testing.T) {
		tr, run, cp := withOwn(t)
		os.Remove(tr.Path(filepath.Dir(pip) + "/" + cp))
		refused(t, tr, run, cp, "is gone", forget, "--skip-refused")
		wayOut(t, tr, run, own)
	})
	t.Run("sch's file with another wait in its place", func(t *testing.T) {
		tr, run := rwHost(t)
		run(0, "apply", "--release-age-hours=72")
		other, _ := tr.Read(pip)
		run(0, "remove")
		tr.Dirs(filepath.Dir(pip))
		tr.File(pip, own, 0, 0, 0o644)
		run(0, "apply", "--accept-user-overwrite")
		tr.File(pip, other, 0, 0, 0o644)
		refused(t, tr, run, "changed since the last apply", forget, "--skip-refused")
		wayOut(t, tr, run, own)
	})
	t.Run("an edited file cannot just be moved aside", func(t *testing.T) {
		tr, run, _ := withOwn(t)
		tr.File(pip, own+"retries = 9\n", 0, 0, 0o644)
		if out := run(1, "apply"); strings.Contains(out, "move it aside") || !strings.Contains(out, "--accept-user-overwrite") {
			t.Error(out)
		}
		run(0, "apply", "--accept-user-overwrite")
	})
	t.Run("a damaged record", func(t *testing.T) {
		tr, run, cp := withOwn(t)
		whole, _ := tr.Read(rwRecord)
		tr.File(rwRecord, whole[:len(whole)/2], 0, 0, 0o600)
		refused(t, tr, run, "cannot be parsed", "move the record away")
		if out := run(1, "remove"); !strings.Contains(out, "move the record away") {
			t.Error(out)
		}
		saved, _ := tr.Read(filepath.Dir(pip) + "/" + cp)
		if saved != own {
			t.Fatalf("the copy: %q", saved)
		}
		tr.File(pip, saved, 0, 0, 0o644)
		for _, f := range []string{"/.yarnrc.yml", "/.npmrc", "/.bunfig.toml", "/.config/uv/uv.toml", "/.config/pnpm/rc", "/.config/pnpm/config.yaml",
			"/.bundle/config", "/.cargo/config.toml", "/.cargo/cooldown.toml", "/.config/composer/config.json", "/.composer/config.json", "/.config/go/env",
			strings.TrimPrefix(poetryTestDir(rwHome), rwHome) + "/config.toml"} {
			os.Remove(tr.Path(rwHome + f))
		}
		if err := os.Rename(tr.Path(rwRecord), tr.Path(rwRecord+".old")); err != nil {
			t.Fatal(err)
		}
		run(0, "apply", "--accept-user-overwrite")
		if out := run(0, "remove"); !strings.Contains(out, "remove complete") {
			t.Error(out)
		}
		if got, _ := tr.Read(pip); got != own || tr.Exists(rwNpmrc) {
			t.Errorf("after remove: %q", got)
		}
		tr.File(rwRecord, whole, 0, 0, 0o600)
	})
}

// Two installations of one account, with and without --home-only, name the
// same file, and the person's edit of it was accepted in between: each refusal
// names the command for the installation that still has the file.
func TestSharedEditNamesAWayOut(t *testing.T) {
	tr, run := mixedUser(t)
	run(0, "apply", "--home-only", "--accept-user-overwrite")
	run(0, "apply", "--accept-user-overwrite")
	live, _ := tr.Read(sharedConfig)
	tr.File(sharedConfig, live+"# mine\n", testfs.UID, testfs.UserGID, 0o600)
	word := " --forget=" + sharedConfig
	for i, args := range [][]string{{"apply", "--accept-user-overwrite"}, {"apply", "--accept-user-overwrite"}} {
		out := run(1, args...)
		want := "sch remove" + word + " ("
		if i == 1 {
			want = "sch remove" + word + " --home-only ("
		}
		if !strings.Contains(out, want) {
			t.Fatalf("step %d does not say %q:\n%s", i, want, out)
		}
		if i == 0 {
			run(0, "remove", "--forget="+sharedConfig)
		} else {
			run(0, "remove", "--forget="+sharedConfig, "--home-only")
		}
	}
	tr.File(sharedConfig, sharedBefore, testfs.UID, testfs.UserGID, 0o600)
	run(0, "apply", "--accept-user-overwrite")
	run(0, "remove")
	if got, _ := tr.Read(sharedConfig); got != sharedBefore {
		t.Errorf("after remove %q", got)
	}
}

// An .npmrc that the other installation still uses keeps sch's settings, and
// remove gives no advice to take them out.
func TestSharedNpmrcStaysWithoutAdvice(t *testing.T) {
	_, run := mixedUser(t)
	run(0, "apply", "--home-only", "--accept-user-overwrite")
	run(0, "apply", "--accept-user-overwrite")
	out := run(0, "remove")
	if !strings.Contains(out, ".npmrc: still in use by the other installation\n") || strings.Contains(out, "delete sch's lines") {
		t.Error(out)
	}
}

// A ~/.yarnrc.yml that names the Yarn to run (yarnPath) is replaced like any
// other, and the refusal that names the option, preflight and apply all say
// that the line has to go back. Its value is not printed.
func TestYarnPathIsSaid(t *testing.T) {
	const path, says = rwHome + "/.yarnrc.yml", "this file chooses your Yarn version: put the yarnPath line back afterwards"
	for _, c := range []struct {
		content string
		want    bool
	}{
		{"nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-EXAMPLE.cjs\n", true},
		{"\"yarnPath\" : '.yarn/releases/yarn-EXAMPLE.cjs'\n", true},
		{"nodeLinker: node-modules\n# yarnPath: .yarn/releases/yarn-EXAMPLE.cjs\n", false},
	} {
		tr, run := rwHost(t)
		tr.File(path, c.content, 0, 0, 0o644)
		for _, step := range []struct {
			code int
			args []string
		}{{1, []string{"preflight"}}, {1, []string{"apply"}}, {0, []string{"preflight", "--accept-user-overwrite"}}, {0, []string{"apply", "--accept-user-overwrite"}}} {
			out := run(step.code, step.args...)
			if strings.Contains(out, says) != c.want || strings.Contains(out, "EXAMPLE") {
				t.Errorf("%q with %q:\n%s", step.args, c.content, out)
			}
		}
		if got, _ := tr.Read(path); strings.Contains(got, "yarnPath") {
			t.Error("not replaced")
		}
		if out := run(0, "apply"); strings.Contains(out, says) {
			t.Error("said again when nothing is replaced")
		}
		run(0, "remove")
		if got, _ := tr.Read(path); got != c.content {
			t.Errorf("after remove %q", got)
		}
	}
}
