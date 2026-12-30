//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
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
	rep := Run(Options{blockSource: true, Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000, Home: "/home/u", Now: fixedNow, Env: env, RunToolFn: askedBy(stub)})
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

// Cargo has read a waiting period from config.toml since 1.100.0 (MEASURED,
// 1.100.0; 1.99.1 says that it ignores it). It has no way to say what it uses,
// so a good one is WEAK.
func TestCargoWait(t *testing.T) {
	const good = "[registry]\nglobal-min-publish-age = \"48 hours\"\n"
	const off = "[resolver]\nincompatible-publish-age = \"allow\"\n"
	const long = "[x]\ny = \"\"\"\na\n\"\"\"\n"
	wait := map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "48 hours"}
	with := func(k, v string) map[string]string {
		env := maps.Clone(wait)
		env[k] = v
		return env
	}
	for _, tc := range []struct {
		name, version, file, body string
		env                       map[string]string
		status, class, detail     string
	}{
		{"sch's file", "1.100.0", "config.toml", good, nil, StatusWEAK, "", "cargo 1.100.0 and /home/u/.cargo/config.toml sets a wait of 48h"},
		{"cargo install does not wait", "1.100.0", "config.toml", good, nil, StatusWEAK, "", "`cargo install NAME` does not wait"},
		{"too old", "1.99.1", "config.toml", good, nil, StatusGAP, ClassToolchain, "cargo 1.99.1 has no waiting period (added in cargo 1.100.0)"},
		{"no version", "", "config.toml", good, nil, StatusGAP, ClassToolchain, "returned no version"},
		{"short", "1.100.0", "config.toml", "[registry]\nglobal-min-publish-age = \"12 hours\"\n", nil, StatusGAP, ClassConfig, "run sch apply"},
		{"no file", "1.100.0", "", "", nil, StatusGAP, ClassConfig, "run sch apply"},
		{"cargo-cooldown's file", "1.100.0", "cooldown.toml", good, nil, StatusGAP, ClassConfig, "run sch apply"},
		{"the old name", "1.100.0", "config", good, nil, StatusWEAK, "", "/home/u/.cargo/config sets a wait of 48h"},
		{"the variable", "1.100.0", "", "", map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "48 hours"}, StatusWEAK, "", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE sets a wait of 48h"},
		{"switched off", "1.100.0", "config.toml", good + "[resolver]\nincompatible-publish-age = \"allow\"\n", nil, StatusGAP, ClassConfig, "turns the wait off"},
		{"one registry", "1.100.0", "config.toml", good + "[registries.crates-io]\nmin-publish-age = \"0\"\n", nil, StatusGAP, ClassConfig, "for one registry"},
		{"a byte order mark", "1.100.0", "config.toml", "\ufeff" + good, nil, StatusWEAK, "", "sets a wait of 48h"},
		{"switched off after a byte order mark", "1.100.0", "config.toml", "\ufeff" + off, wait, StatusGAP, ClassConfig, "turns the wait off"},
		{"switched off in a file with a long string", "1.100.0", "config.toml", long + off, wait, StatusGAP, ClassConfig, "cannot tell"},
		{"one registry with an escape", "1.100.0", "config.toml", good + "[registries.crates-io]\n\"min-publish-ag\\u0065\" = \"0\"\n", nil, StatusGAP, ClassConfig, "an escape"},
		{"one registry in one line with an escape", "1.100.0", "config.toml", good + "registries = {crates-io = {\"min-publish-ag\\x65\" = \"0\"}}\n", nil, StatusGAP, ClassConfig, "an escape"},
		{"escapes that name no setting", "1.100.0", "config.toml", good + "[target.x]\nlinker = \"C:\\\\users\\\\x\"\nar = \"\\u00e9\"\n", nil, StatusWEAK, "", "a wait of 48h"},
		{"switched off with an escape", "1.100.0", "config.toml", "[resolver]\nincompatible-publish-age = \"\\u0061llow\"\n", wait, StatusGAP, ClassConfig, "cannot tell"},
		{"switched off in an escaped table", "1.100.0", "config.toml", "[\"res\\u006flver\"]\nincompatible-publish-age = \"allow\"\n", wait, StatusGAP, ClassConfig, "an escape"},
		{"switched off in one line", "1.100.0", "config.toml", "resolver = {incompatible-publish-age = \"allow\"}\n", wait, StatusGAP, ClassConfig, "turns the wait off"},
		{"switched off with a dot", "1.100.0", "config.toml", "resolver.incompatible-publish-age = \"allow\"\n", wait, StatusGAP, ClassConfig, "turns the wait off"},
		{"a long string alone", "1.100.0", "config.toml", long, wait, StatusWEAK, "", "a wait of 48h"},
		{"the session says deny", "1.100.0", "config.toml", off, with("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", "deny"), StatusWEAK, "", "a wait of 48h"},
		{"the session says a space", "1.100.0", "config.toml", off, with("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", " "), StatusGAP, ClassConfig, "turns the wait off"},
		{"too large", "1.100.0", "config.toml", strings.Repeat("#", maxConfigBytes) + "\n" + off, wait, StatusGAP, ClassConfig, "could not read /home/u/.cargo/config.toml"},
		{"the old name too large", "1.100.0", "config", strings.Repeat("#", maxConfigBytes) + "\n" + off, wait, StatusGAP, ClassConfig, "could not read /home/u/.cargo/config,"},
		{"other files", "1.100.0", "config.toml", "include = [\"o.toml\"]\n" + good, nil, StatusWEAK, "", "other files too (include)"},
		{"another home", "1.100.0", "", "", map[string]string{"CARGO_HOME": "/work/zzv-c"}, StatusGAP, ClassConfig, "$CARGO_HOME/config.toml has no confirmed"},
	} {
		s := d631Setup{tools: map[string]map[string]string{"cargo": {}}, files: map[string]string{}, env: tc.env}
		if tc.version != "" {
			s.tools["cargo"]["--version"] = "cargo " + tc.version + " (3acc79c0c 2026-11-05)\n"
		}
		if tc.file != "" {
			s.files["/home/u/.cargo/"+tc.file] = tc.body
		}
		rep, _ := d631Run(t, s)
		r := findRow(t, rep, "cargo publish-age gate")
		if r.Status != tc.status || !strings.Contains(r.Detail, tc.detail) || strings.Contains(r.Detail, "zzv") {
			t.Errorf("%s: %+v", tc.name, r)
		}
		if tc.status == StatusGAP && gapClass(t, rep, r.Protection) != tc.class {
			t.Errorf("%s: class %s", tc.name, gapClass(t, rep, r.Protection))
		}
	}
}

// rustup starts cargo: sch asks the one of the session, starts no program that
// a path names, has rustup download nothing, and does not start a rustup that
// has no folder, because it would make one (MEASURED, 1.29.3).
func TestCargoFromRustup(t *testing.T) {
	const good = "[registry]\nglobal-min-publish-age = \"48 hours\"\n"
	setup := func(env map[string]string) d631Setup {
		return d631Setup{tools: map[string]map[string]string{"cargo": {"--version": "cargo 1.100.0\n"}}, env: env,
			files: map[string]string{"/usr/bin/rustup": "#!/bin/sh\n", "/home/u/.cargo/config.toml": good, "/home/u/.rustup/settings.toml": "", "/opt/rustup/settings.toml": ""}}
	}
	for _, tc := range []struct {
		env    map[string]string
		passed string
		not    string
		detail string
	}{
		{nil, "RUSTUP_AUTO_INSTALL=0", "RUSTUP_TOOLCHAIN=", "a wait of 48h"},
		{map[string]string{"RUSTUP_TOOLCHAIN": "1.100"}, "RUSTUP_TOOLCHAIN=1.100", "zz", "a wait of 48h"},
		{map[string]string{"RUSTUP_TOOLCHAIN": "/work/zz"}, "RUSTUP_AUTO_INSTALL=0", "RUSTUP_TOOLCHAIN=", "RUSTUP_TOOLCHAIN names another cargo, which sch did not start"},
		{map[string]string{"RUSTUP_HOME": "/opt/rustup"}, "/opt/rustup", "zz", "a wait of 48h"},
		{map[string]string{"RUSTUP_HOME": "/work/ws/zz"}, "RUSTUP_AUTO_INSTALL=0", "RUSTUP_HOME=", "a wait of 48h"},
	} {
		s := setup(tc.env)
		s.files["/work/ws/.git/config"] = ""
		rep, seen := d631Run(t, s)
		env := strings.Join(seen["cargo"], "\n")
		if r := findRow(t, rep, "cargo publish-age gate"); r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.detail) || strings.Contains(r.Detail, "zz") {
			t.Errorf("%v: %+v", tc.env, r)
		}
		if !strings.Contains(env, tc.passed) || strings.Contains(env, tc.not) {
			t.Errorf("%v: asked with %q", tc.env, env)
		}
	}
	s := setup(nil)
	delete(s.files, "/home/u/.rustup/settings.toml")
	rep, seen := d631Run(t, s)
	if r := findRow(t, rep, "cargo publish-age gate"); r.Status != StatusGAP || seen["cargo"] != nil {
		t.Errorf("no rustup folder: asked with %q, %+v", seen["cargo"], r)
	}
}

// deno has read min-release-age from ~/.npmrc since 2.8.0 (MEASURED).
func TestDenoWait(t *testing.T) {
	for _, tc := range []struct{ name, version, npmrc, status, class, detail string }{
		{"sch's line", "2.9.10", "min-release-age=2\n", StatusWEAK, "", "deno 2.9.10 takes min-release-age = 2 day(s) from /home/u/.npmrc"},
		{"first", "2.8.0", "min-release-age=2\n", StatusWEAK, "", "Code from other web addresses has no release date"},
		{"too old", "2.7.14", "min-release-age=2\n", StatusGAP, ClassToolchain, "deno 2.7.14 does not read min-release-age"},
		{"short", "2.9.10", "min-release-age=1\n", StatusGAP, ClassConfig, "run sch apply"},
		{"none", "2.9.10", "", StatusGAP, ClassConfig, "run sch apply"},
		{"no version", "", "min-release-age=2\n", StatusGAP, ClassToolchain, "returned no version"},
	} {
		s := d631Setup{tools: map[string]map[string]string{"deno": {}}, files: map[string]string{"/home/u/.npmrc": tc.npmrc}}
		if tc.version != "" {
			s.tools["deno"]["--version"] = "deno " + tc.version + " (stable, release, x86_64-unknown-linux-gnu)\nv8 14.6\ntypescript 6.0.1\n"
		}
		rep, _ := d631Run(t, s)
		if r := findRow(t, rep, "deno publish-age gate"); r.Status != tc.status || !strings.Contains(r.Detail, tc.detail) {
			t.Errorf("%s: %+v", tc.name, r)
		}
		if tc.status == StatusGAP && gapClass(t, rep, "deno publish-age gate") != tc.class {
			t.Errorf("%s: class", tc.name)
		}
	}
}

// Deno asks the registries that two variables name, in this spelling alone
// (MEASURED, 2.8.0 and 2.9.10). A session's age and another npmrc do not go
// before the line in ~/.npmrc.
func TestDenoVariables(t *testing.T) {
	small := []string(nil)
	if goosWindows { // it finds a variable in any letters
		small = denoRows
	}
	for name, tools := range map[string][]string{"NPM_CONFIG_REGISTRY": denoRows, "JSR_URL": denoRows, "DENO_CERT": denoRows, "LD_PRELOAD": denoRows,
		"npm_config_registry": small, "DENO_NO_UPDATE_CHECK": nil, "DENO_VERSION": nil} {
		s := d631Setup{tools: map[string]map[string]string{"deno": {"--version": "deno 2.9.10\n"}}, files: map[string]string{"/home/u/.npmrc": "min-release-age=2\n"}, env: map[string]string{name: "/zzv"}}
		rep, _ := d631Run(t, s)
		named := slices.ContainsFunc(rep.Rows, func(r Row) bool { return r.Protection == "env unvouched variables" && strings.Contains(r.Detail, name) })
		if named != (tools != nil) || named && !slices.Equal(toolRows["deno"], tools) || strings.Contains(d54Text(t, rep), "zzv") {
			t.Errorf("%s: named %v", name, named)
		}
	}
}

// Bundler 4.1 takes the longer of its own wait and RubyGems' (MEASURED), so
// one in ~/.gemrc holds where a project sets BUNDLE_COOLDOWN to 0.
func TestBundlerTakesGemrcToo(t *testing.T) {
	const missing = "so a project can shorten the wait"
	for _, tc := range []struct {
		version, file, body string
		env                 map[string]string
		named               string
	}{
		{"4.1.4", "/home/u/.gemrc", ":cooldown: 2\n", nil, ""},
		{"4.1.4", "/home/u/.gemrc", ":cooldown: 1\n", nil, "~/.gemrc has no"},
		{"4.1.4", "", "", nil, "~/.gemrc has no"},
		{"4.1.4", "/home/u/.config/gem/gemrc", "cooldown: 2\n", nil, ""},
		{"4.1.4", "/work/zzv/gem/gemrc", ":cooldown: 0\n", map[string]string{"XDG_CONFIG_HOME": "/work/zzv"}, "$XDG_CONFIG_HOME/gem/gemrc has no"},
		{"4.0.13", "", "", nil, ""},
	} {
		s := d631Setup{tools: map[string]map[string]string{"bundle": {"--version": "Bundler version " + tc.version + "\n"}}, env: tc.env,
			files: map[string]string{"/home/u/.bundle/config": "---\nBUNDLE_COOLDOWN: \"2\"\n"}}
		if tc.file != "" {
			s.files[tc.file] = tc.body
		}
		rep, _ := d631Run(t, s)
		r := findRow(t, rep, "bundler publish-age gate")
		if r.Status != StatusWEAK || strings.Contains(r.Detail, missing) != (tc.named != "") || !strings.Contains(r.Detail, tc.named) || strings.Contains(r.Detail, "zzv") {
			t.Errorf("%s %s %q: %+v", tc.version, tc.file, tc.body, r)
		}
	}
}

// `bun run` auto-install and bunx fetch-and-execute are gaps that need
// a wrapper, reported whether or not wrappers were asked for; the wrapper rows
// themselves stay as they were. CONTROL: no bun and no bunx, N/A.
func TestBunRunTimeHolesAreGaps(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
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
		{"bun and bunx", []string{"bun", "bunx"}, "bunx at /usr/bin/bunx"},
		{"bun only", []string{"bun"}, "bunx is not on PATH, but bun at"},
		{"bunx only", []string{"bunx"}, "bunx at /usr/bin/bunx"},
		{"CONTROL neither", nil, ""},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u")
		for _, tool := range c.tools {
			tr.File("/usr/bin/"+tool, "#!/bin/sh\n", 0, 0, 0o755)
		}
		rep := userRun(t, tr, nil, stub)
		for _, tool := range []string{"bun", "bunx"} {
			if slices.Contains(rep.Result.ToolsSeen, tool) != slices.Contains(c.tools, tool) {
				t.Errorf("%s: tools_seen = %v, installed %v", c.name, rep.Result.ToolsSeen, c.tools)
			}
		}
		hasBun := len(c.tools) > 0 && c.tools[0] == "bun"
		rt := findRow(t, rep, "bun runtime auto-install blocked")
		switch {
		case hasBun && gapClass(t, rep, "bun runtime auto-install blocked") != ClassToolchain:
			t.Errorf("%s: runtime row is not a toolchain gap", c.name)
		case hasBun && !strings.Contains(rt.Detail, " --wrappers and activate"):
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
		for _, row := range []Row{rt, bx} {
			if row.Status == StatusGAP && (!strings.Contains(row.Detail, "cannot confirm") || strings.Contains(row.Detail, "is not wrapped")) {
				t.Errorf("%s: unexpected claim about an unverified wrapper: %q", c.name, row.Detail)
			}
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
		{"file sets it", "GOSUMDB=off\nGONOSUMDB=\nGOPRIVATE=\nGOTOOLCHAIN=go1.99.0\n", "sets GOSUMDB there; sch apply keeps"},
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
			if !slices.Contains(env, "TEST_TELEMETRY_DIR=/dev/null") {
				t.Errorf("go env can initialize telemetry: %s", j)
			}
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
				return `{"GOSUMDB":"off","GONOSUMDB":"","GOPRIVATE":"","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOWORK":"","GO111MODULE":""}`, true
			}
			return "", false
		})
		if len(calls) != 2 {
			t.Errorf("%s: go ran %v", c.name, calls)
		}
		var table strings.Builder
		FormatTable(&table, rep, FormatOptions{})
		if !strings.Contains(table.String(), "configuration gap(s)") || strings.Contains(table.String(), "fixable by re-running") {
			t.Errorf("%s: summary must distinguish configuration from toolchain gaps without promising a repair", c.name)
		}
		row := findRow(t, rep, "go checksum verification")
		if strings.Contains(row.Detail, "GONOSUMDB") || strings.Contains(row.Detail, "GOPRIVATE") {
			t.Errorf("listed a default as conflicting: %+v", row)
		}
		if row.Status != StatusGAP || !strings.Contains(row.Detail, c.want) {
			t.Errorf("%s: %+v; want %q", c.name, row, c.want)
		}
		tc := findRow(t, rep, "go toolchain switching")
		if tc.Status != StatusGAP || (c.file != "" && !strings.Contains(tc.Detail, "sets GOTOOLCHAIN there")) {
			t.Errorf("%s: toolchain row %+v", c.name, tc)
		}
	}
}

// Go preserves a carriage return in a file value. Only the linefeed
// terminating the answer to go env is part of the output format.
func TestGoToolchainExact(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{
		{"local\n", StatusOK}, {"local\r\n", StatusGAP}, {" local\n", StatusGAP},
		{"local \n", StatusGAP}, {"local\nextra\n", StatusGAP},
	} {
		goTool := map[string]string{"env GOTOOLCHAIN": tc.answer, d60GoEnvArgs: d60GoEnvOut}
		rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": goTool}})
		if r := findRow(t, rep, "go toolchain switching"); r.Status != tc.want {
			t.Errorf("%q: got %+v, want %s", tc.answer, r, tc.want)
		}
	}
}

func TestBunRuntimeProjectCopy(t *testing.T) {
	const runtimeRow = "bun runtime auto-install blocked"
	const bunxRow = "bunx fetch-and-execute blocked"
	for _, tc := range []struct {
		project, installed string
		rows               []string
	}{
		{"bun", "", []string{runtimeRow, bunxRow}},
		{"bunx", "", []string{bunxRow}},
		{"bunx", "bun", []string{bunxRow}},
		{"bun", "bunx", []string{runtimeRow}},
	} {
		s := d631Setup{
			env:   map[string]string{"PATH": "/work/ws/bin:/usr/bin"},
			files: map[string]string{"/work/ws/.git/config": "", "/work/ws/bin/" + tc.project: "#!/bin/sh\n"},
			tools: map[string]map[string]string{},
		}
		if tc.installed != "" {
			s.tools[tc.installed] = map[string]string{"--version": "1.4.5\n"}
		}
		rep, _ := d631Run(t, s)
		if tc.project == "bunx" && !slices.Contains(rep.Result.ToolsSeen, "bunx") {
			t.Error("the skipped bunx copy is missing from tools_seen")
		}
		for _, p := range tc.rows {
			if r := findRow(t, rep, p); r.Status != StatusGAP || r.Evidence != EvidencePresent || !strings.Contains(r.Detail, "project directory") {
				t.Errorf("project %s, installed %q: %+v", tc.project, tc.installed, r)
			}
		}
	}
}

// Go reports the same effective exemption for both keys in these cases.
// Only the final nonempty assignment requires changing GONOSUMDB too.
func TestGoChecksumInherited(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		name, settings, want string
	}{
		{"absent", "", "GOPRIVATE"},
		{"empty", "GONOSUMDB=\n", "GOPRIVATE"},
		{"cleared", "GONOSUMDB=corp.example.test\nGONOSUMDB=\n", "GOPRIVATE"},
		{"explicit", "GONOSUMDB=\nGONOSUMDB=corp.example.test\n", "GONOSUMDB, GOPRIVATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/etc", "/usr/bin", "/home/u/.config/go")
			tr.File("/usr/bin/go", "#!/bin/sh\n", 0, 0, 0o755)
			tr.File("/home/u/.config/go/env", "GOPRIVATE=corp.example.test\n"+tc.settings, 0, 0, 0o600)
			rep := userRun(t, tr, nil, func(bin string, env []string, args ...string) (string, bool) {
				switch strings.Join(args, " ") {
				case "env GOTOOLCHAIN":
					return "local\n", true
				case d60GoEnvArgs:
					return `{"GOSUMDB":"sum.golang.org","GONOSUMDB":"corp.example.test","GOPRIVATE":"corp.example.test","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOWORK":"","GO111MODULE":""}`, true
				}
				return "", false
			})
			row := findRow(t, rep, "go checksum verification")
			if row.Status != StatusGAP || !strings.Contains(row.Detail, "sets "+tc.want+" there") ||
				strings.Contains(row.Detail, "corp.example.test") || (tc.want == "GOPRIVATE" && strings.Contains(row.Detail, "GONOSUMDB")) {
				t.Errorf("wrong file guidance: %+v", row)
			}
			var table strings.Builder
			FormatTable(&table, rep, FormatOptions{})
			if !strings.Contains(table.String(), tc.want) {
				t.Errorf("table omitted %q: %s", tc.want, condenseDetail(row.Detail))
			}
		})
	}
}

func TestGoChecksumReadLimit(t *testing.T) {
	testfs.RequireRoot(t)
	for _, size := range []int{maxConfigBytes, maxConfigBytes + 1} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/home/u/.config/go")
		tr.File("/usr/bin/go", "#!/bin/sh\n", 0, 0, 0o755)
		const start = "GOPRIVATE=corp.example.test\nGONOSUMDB=\nGOTOOLCHAIN=auto\n#"
		tr.File("/home/u/.config/go/env", start+strings.Repeat("x", size-len(start)), 0, 0, 0o600)
		rep := userRun(t, tr, nil, func(bin string, env []string, args ...string) (string, bool) {
			switch strings.Join(args, " ") {
			case "env GOTOOLCHAIN":
				return "auto\n", true
			case d60GoEnvArgs:
				return `{"GOSUMDB":"sum.golang.org","GONOSUMDB":"corp.example.test","GOPRIVATE":"corp.example.test","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOWORK":"","GO111MODULE":""}`, true
			}
			return "", false
		})
		for _, name := range []string{"go checksum verification", "go toolchain switching"} {
			row := findRow(t, rep, name)
			if row.Status != StatusGAP || strings.Contains(row.Detail, "re-run sch apply") ||
				strings.Contains(row.Detail, "GONOSUMDB") || strings.Contains(row.Detail, "corp.example.test") {
				t.Errorf("%d bytes: %+v", size, row)
			}
			if size == maxConfigBytes && !strings.Contains(row.Detail, "sets ") ||
				size > maxConfigBytes && !strings.Contains(row.Detail, "could not confirm") {
				t.Errorf("%d bytes: unexpected source guidance: %+v", size, row)
			}
		}
	}
}

// The toolchain answer and the caller's settings remain usable when the
// separate JSON command fails or produces incomplete output.
func TestGoIndependentResults(t *testing.T) {
	for _, tc := range []struct {
		name, answer, raw, key, value string
		wantTC, tcClass, sumClass     string
	}{
		{"local", "local\n", "", "", "", StatusOK, "", ClassToolchain},
		{"truncated", "auto\n", `{"GOENV":"/tmp/somewhere",`, "", "", StatusGAP, ClassConfig, ClassToolchain},
		{"both failed", "", "", "", "", StatusGAP, ClassToolchain, ClassToolchain},
		{"caller toolchain", "local\n", "", "GOTOOLCHAIN", "auto", StatusGAP, ClassConfig, ClassToolchain},
		{"caller checksum", "local\n", "", "GOSUMDB", "off", StatusWEAK, "", ClassConfig},
		{"truncated with override", "local\n", `{"GOENV":`, "GOTOOLCHAIN", "auto", StatusGAP, ClassConfig, ClassToolchain},
		{"trailing space", "local\n", d60GoEnvOut, "GOTOOLCHAIN", "local ", StatusGAP, ClassConfig, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool, env := map[string]string{}, map[string]string{}
			if tc.answer != "" {
				tool["env GOTOOLCHAIN"] = tc.answer
			}
			if tc.raw != "" {
				tool[d60GoEnvArgs] = tc.raw
			}
			if tc.key != "" {
				env[tc.key] = tc.value
			}
			rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}, env: env})
			check := func(name, status, class string) {
				t.Helper()
				r := findRow(t, rep, name)
				i := slices.Index(rep.Rows, r)
				evidence := EvidenceParsed
				if class == ClassToolchain || class == ClassConfig && tc.key != "" {
					evidence = EvidencePresent
				}
				if r.Evidence != evidence {
					t.Errorf("%s: want %s evidence, got %+v", name, evidence, r)
				}
				if r.Status != status || rep.meta[i].class != class {
					t.Errorf("want %s/%s, got %+v class %q", status, class, r, rep.meta[i].class)
				}
			}
			check("go toolchain switching", tc.wantTC, tc.tcClass)
			if tc.sumClass == "" {
				check("go checksum verification", StatusWEAK, "")
			} else {
				check("go checksum verification", StatusGAP, tc.sumClass)
			}
			wantExit := 0
			if tc.tcClass == ClassConfig || tc.sumClass == ClassConfig {
				wantExit = 1
			}
			if got := rep.ExitCode(false, "config"); got != wantExit {
				t.Errorf("--fail-on=config exit %d, want %d", got, wantExit)
			}
			if tc.key != "" && !strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, tc.key) {
				t.Errorf("missing session warning for %s", tc.key)
			}
			if tc.answer == "auto\n" && !strings.Contains(findRow(t, rep, "go toolchain switching").Detail, "could not confirm") {
				t.Error("missing source uncertainty")
			}
		})
	}
}
