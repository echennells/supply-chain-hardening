//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// userRun is verify as uid 1000 with HOME /home/u over a fake root, the tools
// answering through stub.
func userRun(t *testing.T, tr *testfs.Tree, env map[string]string, stub func(bin string, env []string, args ...string) (string, bool)) Report {
	t.Helper()
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if env == nil {
		env = map[string]string{"PATH": "/usr/bin"}
	}
	rep := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow, Env: env, RunToolFn: stub})
	assertCountInvariant(t, rep)
	return rep
}

// gapClass is the class of the GAP row for protection, as --fail-on=config sees it.
func gapClass(t *testing.T, rep Report, protection string) string {
	t.Helper()
	for i, row := range rep.Rows {
		if row.Protection == protection {
			if row.Status != StatusGAP {
				t.Fatalf("%s = %+v; want GAP", protection, row)
			}
			return rep.meta[i].class
		}
	}
	t.Fatalf("missing row %q", protection)
	return ""
}

// Item 5 of the agent-VM round: cargo reads config.toml, not cooldown.toml
// (MEASURED, cargo 1.100.1), and nothing routes cargo through cargo-cooldown
// before Phase 3, so a cooldown.toml with the right window is a gap no re-run
// closes, not WEAK. CONTROL: a missing or short one stays a config gap.
func TestCargoCooldownNothingReadsItIsAGap(t *testing.T) {
	testfs.RequireRoot(t)
	none := func(string, []string, ...string) (string, bool) { return "", false }
	for _, c := range []struct {
		name, file, class, detail string
	}{
		{"read by nothing", "[cooldown]\n[registry]\nglobal-min-publish-age = \"48 hours\"\n", ClassToolchain, "nothing in force reads it"},
		{"CONTROL short window", "[registry]\nglobal-min-publish-age = \"12 hours\"\n", ClassConfig, "run sch apply"},
		{"CONTROL missing", "", ClassConfig, "cooldown.toml missing"},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.cargo")
		tr.File("/usr/bin/cargo", "#!/bin/sh\n", 0, 0, 0o755)
		if c.file != "" {
			tr.File("/home/u/.cargo/cooldown.toml", c.file, 0, 0, 0o644)
		}
		rep := userRun(t, tr, nil, none)
		if got := gapClass(t, rep, "cargo publish-age gate"); got != c.class {
			t.Errorf("%s: class %q; want %q", c.name, got, c.class)
		}
		if row := findRow(t, rep, "cargo publish-age gate"); !strings.Contains(row.Detail, c.detail) || strings.Contains(row.Detail, "enforced once") {
			t.Errorf("%s: detail %q", c.name, row.Detail)
		}
	}
}

// Item 6: `bun run` auto-install and bunx fetch-and-execute are gaps that need
// a wrapper, reported whether or not wrappers were asked for; the wrapper rows
// themselves stay as they were. CONTROL: no bun and no bunx, N/A.
func TestBunRunTimeHolesAreGaps(t *testing.T) {
	testfs.RequireRoot(t)
	stub := func(bin string, _ []string, args ...string) (string, bool) {
		if strings.HasSuffix(bin, "/bun") && strings.Join(args, " ") == "--version" {
			return "1.4.4\n", true
		}
		return "", false
	}
	for _, c := range []struct {
		name  string
		tools []string
		bunx  string // what the bunx row's detail must hold; "" = N/A
	}{
		{"bun and bunx", []string{"bun", "bunx"}, "bunx at /usr/bin/bunx is not wrapped"},
		{"bun only", []string{"bun"}, "bunx is not on PATH, but bun at"},
		{"bunx only", []string{"bunx"}, "bunx at /usr/bin/bunx is not wrapped"},
		{"CONTROL neither", nil, ""},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u")
		for _, tool := range c.tools {
			tr.File("/usr/bin/"+tool, "#!/bin/sh\n", 0, 0, 0o755)
		}
		rep := userRun(t, tr, nil, stub)
		hasBun := len(c.tools) > 0 && c.tools[0] == "bun"
		rt := findRow(t, rep, "bun runtime auto-install blocked")
		switch {
		case hasBun && gapClass(t, rep, "bun runtime auto-install blocked") != ClassToolchain:
			t.Errorf("%s: runtime row is not a toolchain gap", c.name)
		case hasBun && !strings.Contains(rt.Detail, "Phase 3"):
			t.Errorf("%s: runtime detail %q", c.name, rt.Detail)
		case !hasBun && rt.Status != StatusNA:
			t.Errorf("%s: runtime row %+v; want N/A", c.name, rt)
		}
		bx := findRow(t, rep, "bunx fetch-and-execute blocked")
		if c.bunx == "" {
			if bx.Status != StatusNA {
				t.Errorf("%s: bunx row %+v; want N/A", c.name, bx)
			}
		} else if gapClass(t, rep, "bunx fetch-and-execute blocked") != ClassToolchain || !strings.Contains(bx.Detail, c.bunx) {
			t.Errorf("%s: bunx row %+v", c.name, bx)
		}
		// The wrapper row is untouched: N/A BYDESIGN, wrappers not asked for.
		if w := findRow(t, rep, "bun PATH wrapper"); w.Status != StatusNA || w.Evidence != EvidenceByDesign {
			t.Errorf("%s: wrapper row changed: %+v", c.name, w)
		}
	}
}

// Decision 39: a weak value the go/env file sets is a gap whose row names
// the file and says a re-run keeps it. CONTROL: the same weak value with no
// go/env file says re-run sch apply. The verifier asks GOTOOLCHAIN only with
// `go env GOTOOLCHAIN` and pins GOTOOLCHAIN=local for `go env -json`, so a
// go/env naming another go downloads nothing (MEASURED, go 1.25.14).
func TestGoWeakValueFromGoEnvFile(t *testing.T) {
	testfs.RequireRoot(t)
	for _, c := range []struct {
		name, file, want string
	}{
		{"file sets it", "GOSUMDB=off\nGOTOOLCHAIN=go1.99.0\n", "sets GOSUMDB there; sch apply keeps"},
		{"CONTROL no file", "", "re-run sch apply"},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.config/go")
		tr.File("/usr/bin/go", "#!/bin/sh\n", 0, 0, 0o755)
		if c.file != "" {
			tr.File("/home/u/.config/go/env", c.file, 0, 0, 0o644)
		}
		var calls []string
		rep := userRun(t, tr, nil, func(bin string, env []string, args ...string) (string, bool) {
			j := strings.Join(args, " ")
			if !strings.HasSuffix(bin, "/go") {
				return "", false
			}
			calls = append(calls, j)
			switch {
			case j == "env GOTOOLCHAIN":
				for _, e := range env {
					if strings.HasPrefix(e, "GOTOOLCHAIN=") {
						t.Errorf("go env GOTOOLCHAIN ran with %s", e)
					}
				}
				return "go1.99.0\n", true
			case strings.HasPrefix(j, "env -json"):
				if strings.Contains(j, "GOTOOLCHAIN") || env[len(env)-1] != "GOTOOLCHAIN=local" {
					t.Errorf("go env -json would switch toolchains: %q %v", j, env)
				}
				return `{"GOSUMDB":"off","GONOSUMDB":"","GOPRIVATE":"","GOENV":"/home/u/.config/go/env","GOFLAGS":""}`, true
			}
			return "", false
		})
		if len(calls) != 2 {
			t.Errorf("%s: go ran %v", c.name, calls)
		}
		row := findRow(t, rep, "go checksum verification")
		if row.Status != StatusGAP || !strings.Contains(row.Detail, c.want) {
			t.Errorf("%s: %+v; want %q", c.name, row, c.want)
		}
		tc := findRow(t, rep, "go toolchain switching")
		if tc.Status != StatusGAP || (c.file != "" && !strings.Contains(tc.Detail, "sets GOTOOLCHAIN there")) {
			t.Errorf("%s: toolchain row %+v", c.name, tc)
		}
	}
}

// Item 4 (Grokbot): pnpm is a Corepack shim whose cache is not in the default
// place. The child gets COREPACK_HOME naming the cache the caller's own
// environment names (COREPACK_HOME, else XDG_CACHE_HOME/node/corepack) when
// that directory passes the caller's policy, and is still kept offline; a
// pnpm that then prints no version is a gap sch cannot confirm (decision
// 41), saying why and what would settle it: running pnpm once to fill a
// cache that is missing or empty, but not one the rule refused, which a
// filled cache would not change (review AVM2-3). On 0460de3 the child had no
// COREPACK_HOME (CONTROL: then the first three cases were gaps too).
func TestCorepackShimGetsTheCallersCache(t *testing.T) {
	testfs.RequireRoot(t)
	for _, c := range []struct {
		name    string
		env     map[string]string
		cache   string // where the stub's Corepack finds pnpm
		mode    uint32 // the cache directory's mode
		checked bool
		why     string
		section string // of NotConfirmedDoc (decision 56)
	}{
		{"COREPACK_HOME", map[string]string{"COREPACK_HOME": "/home/u/cp"}, "/home/u/cp", 0o755, true, "", ""},
		{"XDG_CACHE_HOME", map[string]string{"XDG_CACHE_HOME": "/home/u/xc"}, "/home/u/xc/node/corepack", 0o755, true, "", ""},
		{"default", nil, "/home/u/.cache/node/corepack", 0o755, true, "", ""},
		{"empty cache", map[string]string{"COREPACK_HOME": "/home/u/cp"}, "", 0o755, false, `Corepack found no pnpm it could run in its cache /home/u/cp`, docCorepackNoCache},
		{"no cache", map[string]string{"COREPACK_HOME": "/home/u/none"}, "", 0o755, false, `it was given no Corepack cache: /home/u/none`, docCorepackNoCache},
		{"untrusted cache", map[string]string{"COREPACK_HOME": "/home/u/cp"}, "/home/u/cp", 0o777, false, "it was given no Corepack cache: /home/u/cp: writable by others", docCorepackDistrust},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/local/bin", "/usr/local/lib/node_modules/corepack/dist", "/home/u/.cache/node/corepack", "/home/u/xc/node/corepack")
		tr.Dir("/home/u/cp", 0, 0, c.mode)
		tr.File("/usr/local/lib/node_modules/corepack/dist/pnpm.js", "#!/usr/bin/env node\n", 0, 0, 0o755)
		tr.Link("/usr/local/bin/pnpm", "../lib/node_modules/corepack/dist/pnpm.js", 0, 0)
		env := map[string]string{"PATH": "/usr/local/bin"}
		for k, v := range c.env {
			env[k] = v
		}
		var sawEnv []string
		rep := userRun(t, tr, env, func(bin string, cenv []string, args ...string) (string, bool) {
			if !strings.HasSuffix(bin, "/pnpm.js") { // in a fake root, the link's target
				return "", false
			}
			home := ""
			for _, e := range cenv {
				if v, ok := strings.CutPrefix(e, "COREPACK_HOME="); ok {
					home = v
				}
				if e == "COREPACK_ENABLE_NETWORK=1" || strings.HasPrefix(e, "XDG_CACHE_HOME=") {
					t.Errorf("%s: child env holds %s", c.name, e)
				}
			}
			sawEnv = append(sawEnv, home)
			if c.cache == "" || home != tr.Root+c.cache {
				return "", true // offline Corepack with no pnpm: prints nothing
			}
			switch j := strings.Join(args, " "); {
			case j == "--version":
				return "10.34.6\n", true
			case strings.Contains(j, "ignore-scripts"):
				return "true\n", true
			case strings.Contains(j, "minimum-release-age"):
				return "2880\n", true
			}
			return "", true
		})
		if len(sawEnv) == 0 {
			t.Fatalf("%s: pnpm never ran", c.name)
		}
		for _, prot := range []string{"pnpm lifecycle scripts blocked", "pnpm age gate"} {
			assertExplained(t, c.name, rep, prot, c.section)
			row := findRow(t, rep, prot)
			switch {
			case c.checked && strings.Contains(row.Detail, "cannot confirm"):
				t.Errorf("%s: %s not checked: %+v (child COREPACK_HOME %v)", c.name, prot, row, sawEnv)
			case !c.checked && (row.Status != StatusGAP || gapClass(t, rep, prot) != ClassToolchain || !strings.Contains(row.Detail, "sch cannot confirm this") || !strings.Contains(row.Detail, c.why) || !strings.Contains(row.Detail, "Corepack shim")):
				t.Errorf("%s: %s = %+v; want GAP (toolchain), cannot confirm, %q", c.name, prot, row, c.why)
			case !c.checked && c.mode == 0o777 && (strings.Contains(row.Detail, "once with the network on") || !strings.Contains(row.Detail, "would not change this") || !strings.Contains(row.Detail, "what would settle it: a Corepack cache that every directory")):
				t.Errorf("review AVM2-3: %s: %s tells the caller to fill a cache sch refused: %s", c.name, prot, row.Detail)
			case !c.checked && c.mode != 0o777 && !strings.Contains(row.Detail, "run `pnpm --version` once with the network on"):
				t.Errorf("%s: %s does not say what to run: %s", c.name, prot, row.Detail)
			}
		}
		if !c.checked && sawEnv[0] != "/dev/null/corepack" && c.mode == 0o777 {
			t.Errorf("%s: an untrusted cache reached the child: %v", c.name, sawEnv)
		}
	}
}
