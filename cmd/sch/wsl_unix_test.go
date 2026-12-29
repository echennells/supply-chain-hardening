//go:build linux || darwin

package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// WSL 1: the preflight found nothing wrong, and only the apply was refused.
func TestKernelWithoutRename(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	defer func(saved func(*trust.Handle) error) { canRename = saved }(canRename)
	for _, bad := range []bool{false, true} {
		canRename = func(*trust.Handle) error {
			if bad {
				return errors.New("function not implemented")
			}
			return nil
		}
		for _, cmd := range []string{"preflight", "apply"} {
			if cmd == "apply" && !bad {
				continue
			}
			before := tr.Snapshot()
			code, out, errs := runSch("", "sch", cmd, "--home-only")
			tr.SameSnapshot(before)
			if said := strings.Contains(errs, "This is so in WSL 1; sch works in WSL 2. Nothing was changed."); said != bad || (code == 1) != bad {
				t.Errorf("%s, kernel without it %v: exit %d\n%s%s", cmd, bad, code, out, errs)
			}
		}
	}
}

// Each of these variables was passed over without a word.
func TestFoldersOutsideHomeAreNamed(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range []struct {
		homeOnly bool
		pr       probe.Result
		want     string
	}{
		{true, probe.Result{Probed: true, CargoHome: "/opt/cargo"}, "Cargo gets no settings in this session, because CARGO_HOME"},
		{true, probe.Result{Probed: true, XDGConfigHome: "/opt/xdg"}, "pnpm, Bun and other tools that follow XDG_CONFIG_HOME"},
		{true, probe.Result{Probed: true, CargoHome: "/home/u/c", XDGConfigHome: "/home/u/x"}, ""},
		{false, probe.Result{Probed: true, CargoHome: "/opt/cargo", XDGConfigHome: "/opt/xdg"}, ""},
	} {
		f := flags{homeOnly: tc.homeOnly}
		f.opts.Configs, f.opts.ReleaseAgeHours = true, 48
		_, notes, err := buildUserPlan(r, trust.Root(), testfs.UID, testfs.UserGID, "/home/u", "/home/u", f, tc.pr)
		if err != nil {
			t.Fatal(err)
		}
		n := slices.IndexFunc(notes, func(s string) bool {
			return strings.Contains(s, "get no settings") || strings.Contains(s, "gets no settings")
		})
		if (n >= 0) != (tc.want != "") || n >= 0 && !strings.Contains(notes[n], tc.want) {
			t.Errorf("%+v: %q", tc, notes)
		}
	}
}
