//go:build linux || darwin

package probe

import (
	"fmt"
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

// A candidate that is not there gets no note, even below a home that fails
// the rule (hatch's home is group-writable: every candidate under it was
// named as "not run"). CONTROL: one that is there is named.
func TestRootToolsProbeNamesOnlyToolsThatAreThere(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/bin", "/t", "/home/r")
	tr.File("/bin/sh", "\x7fELF", 0, 0, 0o755)
	tr.Dir("/home/r", 0, 0, 0o2770)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sys := &sysDirs{etcXDG: "/no", binDirs: []string{"/t"}, pnpmDirs: []string{"/t"}, nPrefixRoot: "/no"}
	env := map[string]string{"PATH": "/t"}
	got := runWith(r, trust.RootCaller(), "/home/r", 0, env, sys, true)
	if len(got.NotRun) != 0 {
		t.Errorf("tools that are not there were named: %q", got.NotRun)
	}
	tr.Dirs("/home/r/.bun", "/home/r/.bun/bin")
	tr.File("/home/r/.bun/bin/bun", "#!/bin/sh\necho 1.3.0\n", 0, 0, 0o755)
	r2, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	ctl := runWith(r2, trust.RootCaller(), "/home/r", 0, env, sys, true)
	if len(ctl.NotRun) != 1 || !strings.HasPrefix(ctl.NotRun[0], "/home/r/.bun/bin/bun: not run as root") ||
		!strings.Contains(ctl.NotRun[0], "the members of its group, gid 0, may write it") || !strings.Contains(ctl.NotRun[0], "sch can't confirm that only root can change /home/r") {
		t.Errorf("CONTROL: the bun below the home is not named once, with what fstat showed: %q", ctl.NotRun)
	}
	if ctl.BunVersion != nil {
		t.Errorf("CONTROL: root ran a bun below a group-writable home: %v", ctl.BunVersion)
	}
}

// Decision 40 (review AVM1-1): root's --home-only takes no location for a
// tool's data from root's environment. The Corepack cache a shim root runs
// is given is only HOME's ~/.cache/node/corepack, and only when every file
// in it is root's: COREPACK_HOME and XDG_CACHE_HOME, which a user can set
// for root (plain su keeps them), name nothing. On 4b5d652 the child got
// the cache COREPACK_HOME named. CONTROL: for uid 1000 the cache its own
// environment names is still given (round 1, item 4).
func TestRootCorepackCacheIsHomesOnly(t *testing.T) {
	testfs.RequireRoot(t)
	shim := "#!/bin/sh\ncase \"$COREPACK_HOME\" in */home/r/.cache/node/corepack) echo 10.0.1;; /dev/null/corepack) echo 10.0.2;; */home/m/cp) echo 10.0.3;; *) echo 10.0.9;; esac\n"
	probeAs := func(tr *testfs.Tree, uid int) *Result {
		t.Helper()
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		sys := &sysDirs{etcXDG: "/no", binDirs: []string{"/t"}, pnpmDirs: []string{"/t"}, nPrefixRoot: "/no"}
		env := map[string]string{"PATH": "/t", "COREPACK_HOME": "/home/m/cp", "XDG_CACHE_HOME": "/home/m"}
		var got Result
		if uid == 0 {
			got = runWith(r, trust.RootCaller(), "/home/r", 0, env, sys, true)
		} else {
			got = runWith(r, trust.User(uid), "/home/r", uid, env, sys, false)
		}
		return &got
	}
	base := func() *testfs.Tree {
		tr := testfs.New(t)
		tr.Dirs("/bin", "/t", "/home/r")
		tr.File("/bin/sh", "\x7fELF", 0, 0, 0o755)
		tr.File("/t/pnpm", shim, 0, 0, 0o755)
		tr.Dir("/home/m", 1000, 1000, 0o755)
		tr.Dir("/home/m/cp", 1000, 1000, 0o755)
		return tr
	}
	for _, c := range []struct {
		name string
		tree func(*testfs.Tree)
		want string
	}{
		{"no cache below HOME: none, whatever the environment names", func(*testfs.Tree) {}, "10.0.2"},
		{"HOME's cache, all root's", func(tr *testfs.Tree) {
			tr.Dirs("/home/r/.cache/node/corepack/v1/pnpm/10.34.6")
			tr.File("/home/r/.cache/node/corepack/lastKnownGood.json", "{}", 0, 0, 0o644)
			tr.File("/home/r/.cache/node/corepack/v1/pnpm/10.34.6/package.json", "{}", 0, 0, 0o644)
		}, "10.0.1"},
		{"CONTROL a file in it another account owns", func(tr *testfs.Tree) {
			tr.Dirs("/home/r/.cache/node/corepack/v1/pnpm/10.34.6")
			tr.File("/home/r/.cache/node/corepack/v1/pnpm/10.34.6/package.json", "{}", 1000, 1000, 0o644)
		}, "10.0.2"},
		{"CONTROL a file in it others may write", func(tr *testfs.Tree) {
			tr.Dirs("/home/r/.cache/node/corepack")
			tr.File("/home/r/.cache/node/corepack/lastKnownGood.json", "{}", 0, 0, 0o666)
		}, "10.0.2"},
		{"CONTROL a link in it", func(tr *testfs.Tree) {
			tr.Dirs("/home/r/.cache/node/corepack/v1")
			tr.Link("/home/r/.cache/node/corepack/v1/pnpm", "/home/m/cp", 0, 0)
		}, "10.0.2"},
		{"CONTROL the cache directory is a link", func(tr *testfs.Tree) {
			tr.Dirs("/home/r/.cache/node")
			tr.Link("/home/r/.cache/node/corepack", "/home/m/cp", 0, 0)
		}, "10.0.2"},
	} {
		tr := base()
		c.tree(tr)
		got := probeAs(tr, 0)
		if got.PnpmVersion == nil || got.PnpmVersion.String() != c.want {
			t.Errorf("%s: root's shim saw cache answer %v; want %s", c.name, got.PnpmVersion, c.want)
		}
	}
	ctl := probeAs(base(), 1000)
	if ctl.PnpmVersion == nil || ctl.PnpmVersion.String() != "10.0.3" {
		t.Errorf("CONTROL: uid 1000's own COREPACK_HOME was not given: %v", ctl.PnpmVersion)
	}
}

// RootEnv leaves out every XDG_ variable and every other one whose value is
// an absolute path, keeps PATH and values that are not places.
func TestRootEnvKeepsNoPlaces(t *testing.T) {
	in := map[string]string{
		"PATH": "/usr/bin:/bin", "COREPACK_HOME": "/home/m/cp", "XDG_CACHE_HOME": "/home/m", "XDG_CONFIG_HOME": "/root/.config",
		"XDG_RUNTIME_DIR": "x", "CARGO_HOME": "/home/m/cargo", "GRADLE_USER_HOME": "/g", "DOTNET_CLI_HOME": "/d", "COMPOSER_HOME": "/c",
		"JAVA_HOME": "/j", "NVM_DIR": "/n", "FNM_DIR": "/f", "VOLTA_HOME": "/v", "N_PREFIX": "/np", "NPM_CONFIG_USERCONFIG": "/u",
		"PIP_CONFIG_FILE": "/p", "UV_CONFIG_FILE": "/uv", "BUNDLE_USER_CONFIG": "/b", "GOENV": "/ge", "PYTHONPATH": "/py",
		"npm_config_ignore_scripts": "false", "UV_NO_BUILD": "0", "BUNDLE_COOLDOWN": "1", "GOFLAGS": "-mod=mod", "HOME": "/root", "SHELL": "/bin/bash",
	}
	got := RootEnv(in)
	for _, k := range []string{"PATH", "npm_config_ignore_scripts", "UV_NO_BUILD", "BUNDLE_COOLDOWN", "GOFLAGS"} {
		if got[k] != in[k] {
			t.Errorf("%s dropped", k)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "XDG_") || (k != "PATH" && strings.HasPrefix(got[k], "/")) {
			t.Errorf("%s=%s kept", k, got[k])
		}
	}
}

// Decision 41's first reason in Decision 56's words: what fstat showed that
// keeps a part of the tool's path from being root's alone, the rule, and
// what would settle it; a refusal of another kind gives the rule and the
// reason, and RootToolChangeable tells the two apart, through wrapping too.
func TestRootToolRefusalSaysWhatFstatShowed(t *testing.T) {
	const rule = "root never runs a program another account could change, since that account could then run code as root"
	for _, c := range []struct {
		err  *trust.Error
		want string
	}{
		{&trust.Error{Path: "/opt/x", Reason: "not owned by root", Owner: 65534}, "it is owned by uid 65534, not by root"},
		{&trust.Error{Path: "/opt/x/npm", Reason: "a link not owned by root", Owner: 1000}, "that link is owned by uid 1000, not by root"},
		{&trust.Error{Path: "/opt/x", Reason: "writable by others"}, "every account may write it"},
		{&trust.Error{Path: "/opt/x", Reason: "writable by group", Group: 100}, "the members of its group, gid 100, may write it"},
		{&trust.Error{Path: "/opt/x", Reason: "writable by group", Group: 100, ACL: true}, "its ACL lets other users or groups write it"},
		{&trust.Error{Path: "/opt/x", Reason: "on a filesystem mounted nosuid (a user mount); root does not run or copy executables from there"}, "it is on a filesystem mounted nosuid"},
		{&trust.Error{Path: "/opt/x", Reason: "on an idmapped mount, which shows that mount's view of who owns it"}, "it is on an idmapped mount"},
	} {
		for _, err := range []error{c.err, fmt.Errorf("/opt/x/npm runs /opt/x/node: %w", c.err)} {
			got := RootToolRefusal(err)
			if !strings.HasPrefix(got, "sch can't confirm that only root can change "+trust.Quote(c.err.Path)+": "+c.want) || !strings.Contains(got, "; "+rule) ||
				!strings.Contains(got, "what would settle it: that path root's and not writable by group or others") || !RootToolChangeable(err) {
				t.Errorf("%v: %q (changeable %v)", err, got, RootToolChangeable(err))
			}
		}
	}
	for _, err := range []error{
		&trust.Error{Path: "/opt/x/npm", Reason: "not executable"},
		fmt.Errorf("/opt/x/npm: its interpreter node is on none of the directories root gives it"),
	} {
		got := RootToolRefusal(err)
		if RootToolChangeable(err) || strings.Contains(got, "sch can't confirm") || !strings.Contains(got, "sch could not establish that for this one: "+err.Error()) {
			t.Errorf("another kind: %v: %q", err, got)
		}
	}
}
