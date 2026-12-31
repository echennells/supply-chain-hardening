//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// A file that apply only looked at is the person's own: they may change or delete it.
func TestFileOnlyLookedAt(t *testing.T) {
	testfs.RequireRoot(t)
	clearPrivEnv(t)
	run := func(args ...string) (int, string) {
		c, o, e := runSch("", append([]string{"sch", args[0], "--home-only"}, args[1:]...)...)
		return c, o + e
	}
	tr := fakeHost(t)
	tr.Dirs("/etc")
	run("apply")
	goenv, _ := tr.Read(rwHome + "/.config/go/env")
	if !strings.Contains(goenv, "GOSUMDB=sum.golang.org") {
		t.Fatalf("go/env: %q", goenv)
	}
	goenv = "# mine\n" + strings.Replace(goenv, "GOSUMDB=sum.golang.org", "GOSUMDB=sum.golang.google.cn", 1)
	for _, f := range []struct{ path, theirs, later string }{
		{"/.gemrc", ":cooldown: 5\n", ":cooldown: 9\ngem: -N\n"},
		{"/.gemrc", "{gem: -N}\n", "{gem: -N, a: 1}\n"},
		{"/.config/go/env", goenv, goenv + "GONOPROXY=x.invalid\n"},
	} {
		for _, later := range []string{f.theirs, "", f.later} {
			tr := fakeHost(t)
			tr.Dirs("/etc")
			p := rwHome + f.path
			tr.Dirs(filepath.Dir(p))
			tr.File(p, f.theirs, 0, 0, 0o600)
			run("apply")
			if got, _ := tr.Read(p); got != f.theirs {
				t.Fatalf("%s: apply changed it: %q", f.path, got)
			}
			if later == "" {
				os.Remove(tr.Path(p))
			} else {
				tr.File(p, later, 0, 0, 0o600)
			}
			if c, out := run("apply", "--release-age-hours=72"); c != 0 {
				t.Errorf("%s, then %q: apply %d\n%s", f.path, later, c, out)
			}
			if c, out := run("remove"); c != 0 {
				t.Errorf("%s, then %q: remove %d\n%s", f.path, later, c, out)
			}
			if got, there := tr.Read(p); later != "" && got != later || later == "" && there {
				t.Errorf("%s, then %q: %q after remove", f.path, later, got)
			}
		}
	}
}
