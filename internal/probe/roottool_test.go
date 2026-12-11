//go:build linux || darwin

package probe

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 38: a tool root runs for --home-only passes the root tool rule,
// and so does its interpreter, to the depth Linux follows; one named through
// env is the first of that name along the PATH root gives it. Each case
// below has a CONTROL beside it that differs in the one thing judged.
func TestRootToolExecJudgesTheWholeChain(t *testing.T) {
	testfs.RequireRoot(t)
	const elf = "\x7fELF"
	for _, c := range []struct {
		name  string
		setup func(tr *testfs.Tree)
		path  []string
		why   string // "" accepted
	}{
		{"root binary", func(tr *testfs.Tree) { tr.File("/a/tool", elf, 0, 0, 0o755) }, nil, ""},
		{"binary not root's", func(tr *testfs.Tree) { tr.File("/a/tool", elf, 1000, 1000, 0o755) }, nil, "not owned by root"},
		{"group-writable dir", func(tr *testfs.Tree) {
			tr.Dir("/g", 0, 1000, 0o775)
			tr.File("/g/t", elf, 0, 0, 0o755)
			tr.Link("/a/tool", "/g/t", 0, 0)
		}, nil, "writable"},
		{"link not root's", func(tr *testfs.Tree) {
			tr.File("/a/t", elf, 0, 0, 0o755)
			tr.Link("/a/tool", "t", 1000, 1000)
		}, nil, "a link not owned by root"},
		{"CONTROL link root's", func(tr *testfs.Tree) {
			tr.File("/a/t", elf, 0, 0, 0o755)
			tr.Link("/a/tool", "t", 0, 0)
		}, nil, ""},
		{"interpreter root's", func(tr *testfs.Tree) {
			tr.File("/b/interp", elf, 0, 0, 0o755)
			tr.File("/a/tool", "#!/b/interp -x\n", 0, 0, 0o755)
		}, nil, ""},
		{"interpreter not root's", func(tr *testfs.Tree) {
			tr.File("/b/interp", elf, 1000, 1000, 0o755)
			tr.File("/a/tool", "#!/b/interp -x\n", 0, 0, 0o755)
		}, nil, "runs /b/interp"},
		{"interpreter relative", func(tr *testfs.Tree) {
			tr.File("/a/tool", "#!interp\n", 0, 0, 0o755)
		}, nil, "not a clean absolute path"},
		{"env: first node is root's", func(tr *testfs.Tree) {
			tr.File("/usr/bin/env", elf, 0, 0, 0o755)
			tr.File("/a/node", elf, 0, 0, 0o755)
			tr.File("/b/node", elf, 1000, 1000, 0o755)
			tr.File("/a/tool", "#!/usr/bin/env node\n", 0, 0, 0o755)
		}, []string{"/a", "/b"}, ""},
		{"env: first node is not root's", func(tr *testfs.Tree) {
			tr.File("/usr/bin/env", elf, 0, 0, 0o755)
			tr.File("/a/node", elf, 0, 0, 0o755)
			tr.File("/b/node", elf, 1000, 1000, 0o755)
			tr.File("/a/tool", "#!/usr/bin/env node\n", 0, 0, 0o755)
		}, []string{"/b", "/a"}, "runs /b/node from PATH"},
		{"env: node on no directory given", func(tr *testfs.Tree) {
			tr.File("/usr/bin/env", elf, 0, 0, 0o755)
			tr.File("/a/tool", "#!/usr/bin/env node\n", 0, 0, 0o755)
		}, []string{"/b"}, "on none of the directories"},
		{"env -S", func(tr *testfs.Tree) {
			tr.File("/usr/bin/env", elf, 0, 0, 0o755)
			tr.File("/a/node", elf, 0, 0, 0o755)
			tr.File("/a/tool", "#!/usr/bin/env -S node\n", 0, 0, 0o755)
		}, []string{"/a"}, "form sch does not follow"},
		{"interpreter chain too deep", func(tr *testfs.Tree) {
			tr.File("/a/i5", elf, 0, 0, 0o755)
			for i := 4; i >= 0; i-- {
				tr.File("/a/i"+string(rune('0'+i)), "#!/a/i"+string(rune('1'+i))+"\n", 0, 0, 0o755)
			}
			tr.Link("/a/tool", "i0", 0, 0)
		}, nil, "more than 4 interpreters"},
		{"CONTROL chain at the limit", func(tr *testfs.Tree) {
			tr.File("/a/i4", elf, 0, 0, 0o755)
			for i := 3; i >= 0; i-- {
				tr.File("/a/i"+string(rune('0'+i)), "#!/a/i"+string(rune('1'+i))+"\n", 0, 0, 0o755)
			}
			tr.Link("/a/tool", "i0", 0, 0)
		}, nil, ""},
	} {
		tr := testfs.New(t)
		tr.Dirs("/a", "/b", "/usr/bin")
		c.setup(tr)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		exe, err := RootToolExec(r, tr.Root, "/a/tool", c.path)
		r.Close()
		switch {
		case c.why == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.why == "" && !strings.HasPrefix(exe, tr.Root+"/a/"): // a fake root: the file reached, never outside it
			t.Errorf("%s: exe %q", c.name, exe)
		case c.why != "" && (err == nil || !strings.Contains(err.Error(), c.why)):
			t.Errorf("%s: err %v; want %q", c.name, err, c.why)
		}
	}
}

// The probe of root's --home-only (sch apply/preflight --home-only as root)
// runs only tools that pass the rule, with PYTHONNOUSERSITE set, and no
// Corepack cache below a HOME the rule refuses. CONTROL: the same tree
// probed for uid 1000 reads the version of the tool root refuses.
func TestRootToolsProbeRunsOnlyRuleTools(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/bin", "/t", "/home/r")
	tr.File("/bin/sh", "\x7fELF", 0, 0, 0o755) // judged here; the kernel runs the host's
	tr.File("/t/pnpm", "#!/bin/sh\necho 10.34.6\n", 0, 0, 0o755)
	tr.File("/t/yarn", "#!/bin/sh\necho 4.9.4\n", 1000, 1000, 0o755)
	tr.File("/t/python3", "#!/bin/sh\n[ \"$1\" = --version ] && echo \"Python 3.1${PYTHONNOUSERSITE}\"\n", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sys := &sysDirs{etcXDG: "/no", binDirs: []string{"/t"}, pnpmDirs: []string{"/t"}, nPrefixRoot: "/no"}
	env := map[string]string{"PATH": "/t"}
	got := runWith(r, trust.RootCaller(), "/home/r", 0, env, sys, true)
	if got.PnpmVersion == nil || got.PnpmVersion.String() != "10.34.6" {
		t.Errorf("pnpm (root's) not read: %v", got.PnpmVersion)
	}
	if got.YarnVersion != nil {
		t.Errorf("decision 38: root ran a yarn owned by uid 1000: %v", got.YarnVersion)
	}
	if len(got.NotRun) != 1 || !strings.HasPrefix(got.NotRun[0], "/t/yarn: not run as root") {
		t.Errorf("the yarn root did not run is not named once: %q", got.NotRun)
	}
	if got.PythonVersion == nil || got.PythonVersion.String() != "3.11" {
		t.Errorf("python3 not given PYTHONNOUSERSITE=1: %v", got.PythonVersion)
	}
	ctl := runWith(r, trust.User(1000), "/home/r", 1000, env, sys, false)
	if ctl.YarnVersion == nil || ctl.YarnVersion.String() != "4.9.4" {
		t.Errorf("CONTROL: uid 1000 did not read its own yarn: %v", ctl.YarnVersion)
	}
	if ctl.PythonVersion == nil || ctl.PythonVersion.String() != "3.1" {
		t.Errorf("CONTROL: PYTHONNOUSERSITE given to a non-root probe: %v", ctl.PythonVersion)
	}
	if len(ctl.NotRun) != 0 {
		t.Errorf("CONTROL: a non-root probe named tools not run: %q", ctl.NotRun)
	}
}
