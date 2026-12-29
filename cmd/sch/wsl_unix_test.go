//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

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

// A distribution that is changed to WSL 1 after the apply: remove took back
// root's files, and then refused the person's.
func TestRemoveWithoutRename(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	clearPrivEnv(t)
	defer func(saved func(*trust.Handle) error) { canRename = saved }(canRename)
	before := tr.Snapshot()
	if code, out, errs := runSch("", "sch", "apply"); code != 0 {
		t.Fatalf("apply: %d\n%s%s", code, out, errs)
	}
	applied := tr.Snapshot()
	canRename = func(*trust.Handle) error { return errors.New("function not implemented") }
	for _, how := range [][]string{nil, {"--dry-run"}, {"--home-only"}, {"--forget=/etc/npmrc"}} {
		code, out, errs := runSch("", append([]string{"sch", "remove"}, how...)...)
		if code != 1 || out != "" || !strings.Contains(errs, "Nothing was changed.") || !strings.Contains(errs, "wsl --export NAME copy.tar") || !strings.Contains(errs, "wsl --set-version NAME 2") {
			t.Errorf("remove %v: exit %d\n%s%s", how, code, out, errs)
		}
		tr.SameSnapshot(applied)
	}
	canRename = func(*trust.Handle) error { return nil }
	if code, out, errs := runSch("", "sch", "remove"); code != 0 {
		t.Errorf("remove: %d\n%s%s", code, out, errs)
	}
	assertSameFS(t, tr, before)
}

// As root, sch does not look which tools are the copies of Windows, so it says
// how to see that. The sentence changes no row and no exit code.
func TestRootInWSL(t *testing.T) {
	testfs.RequireRoot(t)
	if runtime.GOOS != "linux" {
		t.Skip("WSL is Linux")
	}
	tr := fakeHost(t)
	clearPrivEnv(t)
	defer func(saved func() time.Time) { nowUTC = saved }(nowUTC)
	nowUTC = func() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) }
	// The PATH of the session is not looked at.
	t.Setenv("PATH", "/mnt/c/nodejs:"+os.Getenv("PATH"))
	tr.Dirs("/proc", "/proc/self", "/mnt", "/mnt/c", "/mnt/c/nodejs")
	tr.File("/mnt/c/nodejs/npm", "MZ", 0, 0, 0o755)
	const noDrive = "81 85 0:34 / /mnt/wsl rw,relatime shared:1 - tmpfs none rw\n"
	const drive = `373 292 0:111 / /mnt/c rw,noatime - 9p C:\134 rw,aname=drvfs;path=C:\;uid=0;gid=0;symlinkroot=/mnt/,trans=fd` + "\n"
	for _, args := range [][]string{{"preflight"}, {"apply", "--dry-run"}, {"apply"}, {"verify"}, {"verify", "--json"}, {"verify", "--quiet"}, {"verify", "--home-only"}} {
		var codes []int
		var outs []string
		for _, mounts := range []string{noDrive, drive} {
			tr.File("/proc/self/mountinfo", mounts, 0, 0, 0o444)
			if args[0] == "apply" { // the same start for both
				runSch("", "sch", "remove")
			}
			code, out, errs := runSch("", append([]string{"sch"}, args...)...)
			if errs != "" {
				t.Errorf("%v: %s", args, errs)
			}
			codes, outs = append(codes, code), append(outs, out)
		}
		note := "note: " + rootInWSLNote
		if args[0] == "verify" {
			note = "\n" + note + "."
		}
		note += "\n"
		if len(args) > 1 && (args[1] == "--json" || args[1] == "--quiet") {
			note = ""
		}
		if strings.Contains(outs[0], "in WSL") || !strings.Contains(outs[1], note) || strings.Replace(outs[1], note, "", 1) != outs[0] || codes[0] != codes[1] {
			t.Errorf("%v: exit %v\n%s\n--- in WSL\n%s", args, codes, outs[0], outs[1])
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
