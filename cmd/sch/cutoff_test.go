//go:build linux || darwin || windows

package main

import (
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

// Decision 82, a person's whole run: the files say the wait itself, so that
// the next apply has nothing to change on any later day. They say a date
// where a uv or pip needs one, or the person asks for it, and change over
// with the tools.
func TestOwnFilesSayTheWaitItself(t *testing.T) {
	tr, run := ordinaryUser(t)
	const uvBin = "/usr/local/bin/uv"
	uvIs := func(version string) {
		tr.File(uvBin, "#!/bin/sh\necho uv "+version+"\n", 0, 0, 0o755)
	}
	const date = `[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z`
	check := func(out, uv, pip string) {
		t.Helper()
		for file, line := range map[string]string{"uv/uv.toml": `exclude-newer = "` + uv + `"`, "pip/pip.conf": "uploaded-prior-to = " + pip} {
			got, _ := tr.Read("/home/u/.config/" + file)
			if n := len(regexp.MustCompile(`(?m)^`+line+`$`).FindAllString(got, -1)); n != 1 {
				t.Fatalf("%s has %d lines %s:\n%s\n%s", file, n, line, got, out)
			}
		}
	}
	uvIs("0.14.0")
	out := run("", 0, "apply")
	check(out, "48 hours", "P2D")
	if strings.Contains(out, "Only the next sch apply moves it") {
		t.Errorf("a note on a date:\n%s", out)
	}
	same := tr.Snapshot()
	run("", 0, "apply")
	tr.SameSnapshot(same)
	check(run("", 0, "apply", "--release-age-hours=100"), "100 hours", "P5D")

	out = run("", 0, "apply", "--fixed-cutoff")
	check(out, date, date)
	if !strings.Contains(out, "Only the next sch apply --fixed-cutoff moves it") {
		t.Errorf("no note on the date:\n%s", out)
	}
	// sch verify names the command with the option from the record, and an
	// apply without it says that the date is gone.
	recorded := func() bool {
		got, _ := tr.Read(verify.UserRecordPath("/home/u/.config"))
		return strings.Contains(got, `"fixed_cutoff": true`)
	}
	if !recorded() {
		t.Error("the option is not in the record")
	}
	const gone = "the apply before this one had --fixed-cutoff, this one does not"
	if out = run("", 0, "apply"); !strings.Contains(out, gone) {
		t.Errorf("no note:\n%s", out)
	}
	check(out, "48 hours", "P2D")
	if out = run("", 0, "apply"); strings.Contains(out, gone) {
		t.Errorf("the note stays:\n%s", out)
	}
	if recorded() {
		t.Error("the option stays in the record")
	}

	uvIs("0.9.16")
	out = run("", 0, "apply")
	check(out, date, "P2D")
	if !strings.Contains(out, uvBin+", which is uv 0.9.16") {
		t.Errorf("no reason for the date:\n%s", out)
	}
	uvIs("0.9.17")

	// uv.lock keeps the form, so the file has it as a login of this computer.
	const layer = "/etc/profile.d/supply-chain-hardening.sh"
	if runtime.GOOS != "darwin" {
		tr.File(layer, "export UV_LINK_MODE=copy\nexport UV_EXCLUDE_NEWER=2026-12-01T00:00:00Z\n", 0, 0, 0o644)
		out = run("", 0, "apply")
		check(out, date, "P2D")
		if !strings.Contains(out, "because of UV_EXCLUDE_NEWER in "+layer) {
			t.Errorf("no reason for the date:\n%s", out)
		}
		tr.File(layer, "export UV_LINK_MODE=copy\n", 0, 0, 0o644)
	}
	userDirs(tr, "/home/u/.local/lib/python3.12/site-packages/pip-26.0.1.dist-info")
	check(run("", 0, "apply"), "48 hours", date)

	before := tr.Snapshot()
	run("", 0, "preflight")
	tr.SameSnapshot(before)
	run("", 0, "remove")
	for _, f := range []string{"uv/uv.toml", "pip/pip.conf"} {
		if tr.Exists("/home/u/.config/" + f) {
			t.Errorf("%s stays after sch remove", f)
		}
	}
}

// A full apply writes the login's settings, so its options say what is there.
func TestUVCutoffAtLogin(t *testing.T) {
	r, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range []struct {
		agent, layer, homeOnly bool
		want                   bool
	}{{true, true, false, true}, {false, true, false, false}, {true, false, false, false}, {true, true, true, false}} {
		s := render.Defaults()
		s.AgentHost = tc.agent
		if got := uvCutoffAtLogin(r, s, flags{opts: root.Options{EnvLayer: tc.layer}, homeOnly: tc.homeOnly}); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

// Root asks no tool, so nothing is known about its uv and pip: the date.
func TestRootsFilesHoldADate(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("root's home is another one there")
	}
	testfs.RequireRoot(t)
	t.Setenv("SUDO_UID", "") // the tests themselves can run through sudo
	tr := fakeHost(t)
	tr.File("/usr/local/bin/uv", "#!/bin/sh\necho uv 0.14.0\n", 0, 0, 0o755)
	code, out, errs := runSch("", "sch", "apply", "--home-only")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	got, _ := tr.Read("/root/.config/pip/pip.conf")
	if !regexp.MustCompile(`(?m)^uploaded-prior-to = [0-9-]+T00:00:00Z$`).MatchString(got) {
		t.Errorf("root's pip.conf:\n%s", got)
	}
}
