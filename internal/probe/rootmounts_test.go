//go:build linux || darwin

package probe

import (
	"errors"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/mounttab"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 46 (review AVM2-4), for apply and preflight: with --home-only,
// root runs no tool while the mount table shows a mount below HOME, and the
// note names it. HOME itself a mount, a mount above it, and one beside it
// whose name only starts like HOME's are fine (CONTROLs). A table that
// cannot be read runs no tool either.
func TestRootHomeOnlyRunsNoToolWithAMountBelowHome(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/r", 0, 0, 0o700)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	home := tr.Root + "/home/r"
	saved := mountTable
	t.Cleanup(func() { mountTable = saved })
	table := func(points ...string) func() ([]mounttab.Mount, error) {
		return func() ([]mounttab.Mount, error) {
			ms := []mounttab.Mount{{ID: 1, Point: "/"}}
			for i, p := range points {
				ms = append(ms, mounttab.Mount{ID: uint64(i + 2), Point: p})
			}
			return ms, nil
		}
	}
	for _, c := range []struct {
		name string
		tab  func() ([]mounttab.Mount, error)
		want string // "" : tools run
	}{
		{"CONTROL no mount below HOME", table("/tmp", tr.Root+"/home"), ""},
		{"CONTROL HOME itself a mount", table(home), ""},
		{"CONTROL a sibling named like HOME", table(home+"x", home+"-cfg"), ""},
		{"a bind below HOME", table(home, home+"/.config"), "the mount table shows " + trust.Quote(home+"/.config")},
		{"a name with a space and a tab", table(home + "/my dir\tx"), "the mount table shows " + trust.Quote(home+"/my dir\tx")},
		{"deep below HOME", table(home + "/a/b/c"), trust.Quote(home + "/a/b/c")},
		{"the table cannot be read", func() ([]mounttab.Mount, error) { return nil, errors.New("no table") }, "cannot read the mount table"},
	} {
		mountTable = c.tab
		err := RootHomeMounts(r, trust.RootCaller(), "/home/r")
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "decision 46")):
			t.Errorf("%s: %v; want %q", c.name, err, c.want)
		}
		if c.want == "" {
			continue
		}
		got := RunRootHomeOnly(r, trust.RootCaller(), "/home/r")
		if got.Probed || len(got.NotRun) != 1 || !strings.Contains(got.NotRun[0], "no tool was run as root") || !strings.Contains(got.NotRun[0], c.want) {
			t.Errorf("%s: RunRootHomeOnly ran tools or did not say why: %+v", c.name, got)
		}
	}
	many := []string{}
	for i := 0; i < maxMountsNamed+3; i++ {
		many = append(many, home+"/m"+string(rune('a'+i)))
	}
	mountTable = table(many...)
	if err := RootHomeMounts(r, trust.RootCaller(), "/home/r"); err == nil || !strings.Contains(err.Error(), "and 3 more") {
		t.Errorf("more mounts than are named: %v", err)
	}
}
