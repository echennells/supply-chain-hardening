//go:build linux || darwin || windows

package main

import (
	filepath "path"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// On macOS pip 26.2 and newer read their settings below XDG_DATA_HOME.
func TestPipFileForXDGDataHome(t *testing.T) {
	testfs.RequireRoot(t)
	const usual, note = "/home/u/.config/pip/pip.conf", "pip 26.2 and newer get no settings in this session"
	for _, c := range []struct {
		dir    string
		want   []string
		noted  bool
		exists string
	}{
		{"", nil, false, ""},
		{"/home/u/d", nil, false, ""}, // no folder pip in it: pip uses ~/.config/pip
		{"/home/u/d", []string{"/home/u/d/pip/pip.conf"}, false, "/home/u/d/pip"},
		{"/work/d", nil, true, "/work/d/pip"},
	} {
		t.Run(c.dir+" "+c.exists, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/home", "/work", "/work/d")
			for _, d := range []string{"/home/u", "/home/u/d", c.exists} {
				if d != "" {
					tr.Dir(d, testfs.UID, testfs.UserGID, 0o755)
				}
			}
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			f := flags{homeOnly: true, opts: root.Options{ReleaseAgeHours: 48, Configs: true}}
			p, notes, err := buildUserPlan(r, trust.User(testfs.UID), testfs.UID, testfs.UserGID, "/home/u", "/home/u", f, probe.Result{XDGDataHome: c.dir})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range p.Steps {
				if filepath.Base(s.Dest) == "pip.conf" {
					got = append(got, s.Dest)
				}
			}
			want, noted := append([]string{usual}, c.want...), c.noted
			if runtime.GOOS != "darwin" {
				want, noted = []string{usual}, false
			}
			if !slices.Equal(got, want) || strings.Contains(strings.Join(notes, "\n"), note) != noted {
				t.Errorf("%q, want %q; notes %q", got, want, notes)
			}
		})
	}
}
