//go:build linux || darwin

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The control is the same session with no platform variables. The note
// counts as N/A, never as an extra verified tool or a strict-mode failure.
func TestD69_PlatformNames(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	env := map[string]string{
		"WORKSPACE_INSTANCE": "private-value", "AGENT_TRANSCRIPTS": "private-value",
		"SAND_SESSION": "private-value", "EDITOR_PLATFORM_PIP_MODE": "private-value",
		"NODE_DISABLE_COMPILE_CACHE": "1",
	}
	rep, calls := d631Run(t, d631With(s, env))
	note := zfu3Row(rep, "env other variables")
	want := "AGENT_TRANSCRIPTS, EDITOR_PLATFORM_PIP_MODE, SAND_SESSION, WORKSPACE_INSTANCE"
	if note.Status != StatusNA || note.Evidence != EvidenceByDesign || !strings.HasPrefix(note.Detail, want) ||
		strings.Contains(note.Detail, "NODE_DISABLE_COMPILE_CACHE") {
		t.Errorf("unexpected informational row: %+v", note)
	}
	if strings.Contains(d54Text(t, rep), "private-value") {
		t.Error("a session value was printed")
	}
	for tool, child := range calls {
		if strings.Contains(strings.Join(child, "\n"), "private-value") {
			t.Errorf("%s inherited a platform setting", tool)
		}
	}
	withoutNote := slices.DeleteFunc(slices.Clone(rep.Rows), func(r Row) bool { return r.Protection == note.Protection })
	if !slices.Equal(withoutNote, base.Rows) || !slices.Equal(rep.Result.ToolsSeen, base.Result.ToolsSeen) ||
		rep.Result.NADesign != base.Result.NADesign+1 || rep.ExitCode(true, "any") != base.ExitCode(true, "any") {
		t.Errorf("platform names changed coverage: %+v vs %+v", rep.Result, base.Result)
	}
}

// Near misses of reviewed prefixes stay visible but do not affect grades.
func TestD69_PrefixBoundaries(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, name := range []string{"LCZZ", "LC_", "SDKMANZZ"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "x"}))
		if vouchFor(name) != nil || !invNames(zfu3Row(rep, "env other variables").Detail, name) ||
			!slices.Equal(d631GateOK(base), d631GateOK(rep)) {
			t.Errorf("%s should be informational only", name)
		}
	}
}

func TestD69_SessionGitConfig(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	safe := map[string]string{
		"GIT_CONFIG_COUNT": "2",
		"GIT_CONFIG_KEY_0": "advice.detachedHead", "GIT_CONFIG_VALUE_0": "false",
		"GIT_CONFIG_KEY_1": "advice.statusHints", "GIT_CONFIG_VALUE_1": "true",
	}
	display := maps.Clone(safe)
	display["GIT_CONFIG_KEY_1"] = "core.quotePath"
	for _, env := range []map[string]string{
		safe, display, {"GIT_CONFIG_COUNT": "0"}, {"NODE_DISABLE_COMPILE_CACHE": "1"},
		{"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.quotePath", "GIT_CONFIG_VALUE_0": "false"},
		{"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "CORE.QUOTEPATH", "GIT_CONFIG_VALUE_0": "true"},
	} {
		rep, calls := d631Run(t, d631With(s, env))
		if !slices.Equal(rep.Rows, base.Rows) {
			t.Errorf("unexpected change for %v: %+v", slices.Sorted(maps.Keys(env)), zfu3Row(rep, "env unvouched variables"))
		}
		for tool, child := range calls {
			if strings.Contains(strings.Join(child, "\n"), "GIT_CONFIG_KEY_") {
				t.Errorf("%s inherited Git settings", tool)
			}
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"GIT_CONFIG_COUNT", ""}, {"GIT_CONFIG_COUNT", "-1"}, {"GIT_CONFIG_COUNT", "02"},
		{"GIT_CONFIG_COUNT", "999999999999999999999"}, {"GIT_CONFIG_COUNT", "3"},
		{"GIT_CONFIG_COUNT", "1"}, {"GIT_CONFIG_KEY_1", "other.private-key"},
		{"GIT_CONFIG_KEY_1", "core.quotePathExtra"}, {"GIT_CONFIG_KEY_1", "core.otherSetting"},
		{"GIT_CONFIG_KEY_0", "other.private-key"}, {"GIT_CONFIG_VALUE_1", "yes"},
		{"GIT_CONFIG_VALUE_1", "private-value"}, {"GIT_CONFIG_KEY_00", "advice.statusHints"},
		{"GIT_CONFIG_VALUE_3", "private-value"}, {"GIT_CONFIG_KEY_0", ""}, {"GIT_CONFIG_VALUE_0", ""},
	} {
		env := maps.Clone(display)
		if tc.value == "" {
			delete(env, tc.key)
		} else {
			env[tc.key] = tc.value
		}
		rep, _ := d631Run(t, d631With(s, env))
		if got := d631GateOK(rep); len(got) != 0 {
			t.Errorf("invalid group (%s) left OK rows %v", tc.key, got)
		}
		note := zfu3Row(rep, "env unvouched variables")
		for k := range env {
			if !strings.Contains(note.Detail, k) {
				t.Errorf("invalid group (%s) omitted %s", tc.key, k)
			}
		}
		text := d54Text(t, rep)
		if strings.Contains(text, "private-") || strings.Contains(text, "core.") {
			t.Errorf("reported a Git key or value for %s", tc.key)
		}
	}
}

func TestD69_Scope(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, tc := range []struct{ name, row string }{
		{"GO_FUTURE", "go checksum verification"}, {"PNPM_FUTURE", "pnpm age gate"},
		{"pnpm_config_futureKey", "pnpm age gate"},
		{"PROMPT_COMMAND", "npm age gate"}, {"XDG_FUTURE", "npm age gate"}, {"GIT_FUTURE", "pip native age gate"},
		{"PHP_FUTURE", "composer config in effect"}, {"nPm_cOnFiG_future", "npm age gate"},
		{"PYTHONFUTURE", "pip native age gate"}, {"NODE_FUTURE", "npm age gate"},
	} {
		rep, _ := d631Run(t, d631With(s, map[string]string{tc.name: "1", "AGENT_INSTANCE": "1"}))
		r := zfu3Row(rep, tc.row)
		if r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.name) || strings.Contains(r.Detail, "AGENT_INSTANCE") {
			t.Errorf("%s: unexpected row %+v", tc.name, r)
		}
	}
	for _, name := range []string{"GO_FUTURE", "PNPM_FUTURE", "COMPOSER_FUTURE"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "1"}))
		if row := "pip native age gate"; zfu3Row(rep, row) != zfu3Row(base, row) {
			t.Errorf("unrelated %s changed pip", name)
		}
	}
	rep, _ := d631Run(t, d631With(s, map[string]string{"PIP_FIND_LINKS": "/work/wheels", "AGENT_INSTANCE": "1"}))
	if r := zfu3Row(rep, "pip native age gate"); r.Status != StatusGAP {
		t.Errorf("known GAP changed: %+v", r)
	}
}

// An inventory entry for output, metadata or parallelism alone does not
// give a name readers in unrelated tools. Keep both gates and strict exit
// stable in a Go session, even with a Python interpreter but no pip.
func TestD69_ReaderScope(t *testing.T) {
	all := d631All(t)
	s := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": all.tools["go"], "python3": {}}}
	base := d631Base(t, s, "go checksum verification", "go toolchain switching")
	if base.ExitCode(true, "any") != 0 {
		t.Fatalf("invalid strict control: %+v", base.Result)
	}
	for _, name := range []string{"PNPM_WORKERS", "RUSTUP_LOG", "GITHUB_CUSTOM_LABEL", "DEBUG_APP", "PYTHON_FUTURE", "PIP_FUTURE", "PIP_NO_INPUT", "path", "Home", "prefix", "TmpDir", "cc"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "2"}))
		if rep.ExitCode(true, "any") != 0 || !slices.Equal(d631GateOK(base), d631GateOK(rep)) {
			t.Errorf("%s changed an unrelated gate or strict exit: %+v", name, zfu3Row(rep, "env unvouched variables"))
		}
		if (name == "GITHUB_CUSTOM_LABEL" || name == "DEBUG_APP") && !invNames(zfu3Row(rep, "env other variables").Detail, name) {
			t.Errorf("missing informational name %s", name)
		}
	}
	rep, _ := d631Run(t, d631With(s, map[string]string{"GIT_FUTURE": "1"}))
	if rep.ExitCode(true, "any") != 1 || len(d631GateOK(rep)) != 0 {
		t.Error("shared setting left the Go gates OK")
	}
	for _, tc := range []struct{ name, row string }{
		{"PNPM_WORKERS", "pnpm age gate"}, {"GO_FUTURE", "go checksum verification"},
		{"GOFUTURE", "go checksum verification"},
	} {
		rep, _ := d631Run(t, d631With(all, map[string]string{tc.name: "2"}))
		if r := zfu3Row(rep, tc.row); r.Status != StatusWEAK || !invNames(r.Detail, tc.name) {
			t.Errorf("%s: missing scoped warning: %+v", tc.name, r)
		}
		if r := zfu3Row(rep, "pip native age gate"); r.Status != StatusOK {
			t.Errorf("%s changed pip: %+v", tc.name, r)
		}
	}
}

// Decision 52 applies at inventory lookup too. Exact readers must not
// acquire an alias just because the inventory contains a similar name.
func TestD69_InventorySpelling(t *testing.T) {
	s := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": d631All(t).tools["go"]}}
	base := d631Base(t, s, "go checksum verification", "go toolchain switching")
	for _, name := range []string{"path", "Home", "prefix", "TmpDir", "cc", "gosumdb", "Gotoolchain", "gotoolchain", "goflags", "Goproxy", "goenv"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "off"}))
		if rep.ExitCode(true, "any") != 0 || !slices.Equal(d631GateOK(base), d631GateOK(rep)) || !invNames(zfu3Row(rep, "env other variables").Detail, name) {
			t.Errorf("Go ignored %s, verify did not: %+v", name, rep.Result)
		}
	}
	for _, name := range []string{"cargo_home", "uv_index_demo_username", "pythonpath", "node_options", "bundle_build__gem"} {
		if tools := invReaders(name); len(tools) != 0 {
			t.Errorf("unexpected readers for %s: %v", name, tools)
		}
	}
	for _, pair := range [][2]string{
		{"npm_config_ignore_scripts", "Npm_Config_Ignore_Scripts"},
		{"YARN_ENABLE_SCRIPTS", "yarn_enable_scripts"},
		{"PIP_ONLY_BINARY", "PIP_Only_Binary"},
		{"PNPM_CONFIG_MINIMUM_RELEASE_AGE", "pnpm_config_minimum_release_age"},
	} {
		want, got := invReaders(pair[0]), invReaders(pair[1])
		if len(want) == 0 || !slices.Equal(want, got) {
			t.Errorf("reader mismatch %q: %v and %v", pair, want, got)
		}
	}
}

func TestD69_EnterpriseEndpoints(t *testing.T) {
	all := d631All(t)
	onlyGo := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": all.tools["go"]}}
	base := d631Base(t, all, d631Need...)
	for _, tc := range []struct{ name, tools string }{
		{"GITHUB_API_URL", "bun"}, {"GITHUB_SERVER_URL", "bun, pnpm"},
	} {
		env := map[string]string{tc.name: "https://enterprise.example.test"}
		rep, _ := d631Run(t, d631With(onlyGo, env))
		if rep.ExitCode(true, "any") != 0 {
			t.Errorf("%s changed Go-only strict status", tc.name)
		}
		rep, _ = d631Run(t, d631With(all, env))
		r := zfu3Row(rep, "env unvouched variables")
		if r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.name+" ("+tc.tools+")") || strings.Contains(d54Text(t, rep), "enterprise.example.test") {
			t.Errorf("%s: wrong readers or value shown: %+v", tc.name, r)
		}
		for _, p := range d631GateOK(base) {
			row := zfu3Row(rep, p)
			if tc.name == "GITHUB_SERVER_URL" && slices.Contains(pnpmRows, p) || slices.Contains(bunRows, p) {
				if row.Status != StatusWEAK || !invNames(row.Detail, tc.name) {
					t.Errorf("%s: missing scoped warning for %q", tc.name, p)
				}
			} else if row != zfu3Row(base, p) {
				t.Errorf("%s changed %q", tc.name, p)
			}
		}
	}
}

func TestD69_VoltaEmptySelector(t *testing.T) {
	const shim = "/home/u/.volta/bin"
	s := d631Setup{
		applyRun: true,
		tools:    map[string]map[string]string{"npm": d59NpmPrefix["npm"]},
		files:    map[string]string{shim + "/npm": "#!/bin/sh\n"},
		env:      map[string]string{"PATH": shim + ":/usr/bin"},
	}
	base := d631Base(t, s, "npm lifecycle scripts blocked", "npm age gate")
	for _, v := range []string{"", "1"} {
		s.env["VOLTA_BYPASS"] = v
		rep, calls := d631Run(t, s)
		row := zfu3Row(rep, d64Selectors)
		if !slices.Contains(calls["npm"], "VOLTA_BYPASS="+v) || row.Status != StatusOK || !invNames(row.Detail, "VOLTA_BYPASS") {
			t.Errorf("selector not followed for %q: %+v", v, row)
		}
		if rep.ExitCode(true, "any") != base.ExitCode(true, "any") || !slices.Equal(d631GateOK(base), d631GateOK(rep)) {
			t.Errorf("unexpected result for %q: %+v", v, rep.Result)
		}
	}
	delete(s.env, "VOLTA_BYPASS")
	_, calls := d631Run(t, s)
	if slices.Contains(calls["npm"], "VOLTA_BYPASS=") {
		t.Error("absent selector passed as empty")
	}
}

func TestD69_SharedRegistry(t *testing.T) {
	const npm = "https://registry.npmjs.org/"
	const pnpm = "https://pnpm.example.test/"
	tools := d59Pnpm("10.34.10")
	tools["npm"] = d59NpmPrefix["npm"]
	tools["pnpm"]["config get registry"] = pnpm + "\n"
	s := d631Setup{tools: tools}
	base := d631Base(t, s, "npm age gate", "pnpm age gate")
	for _, v := range []string{npm, pnpm, "https://other.example.test/"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{"npm_config_registry": v}))
		for row, own := range map[string]string{"npm age gate": npm, "pnpm age gate": pnpm} {
			r := zfu3Row(rep, row)
			if v == own && r != zfu3Row(base, row) || v != own && (r.Status != StatusWEAK || !invNames(r.Detail, "npm_config_registry")) {
				t.Errorf("%s changed incorrectly for registry %s: %+v", row, v, r)
			}
		}
	}
}

func TestD69_NamesWithMultipleMatches(t *testing.T) {
	s := d631Setup{tools: map[string]map[string]string{"go": d631All(t).tools["go"]}}
	base := d631Base(t, s, "go checksum verification", "go toolchain switching")
	for _, k := range []string{"Pip___NO_BINARY", "PnPm_CoNfIg_foo__bar"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{k: "1"}))
		if !slices.Equal(d631GateOK(base), d631GateOK(rep)) || !invNames(zfu3Row(rep, "env non-canonical names").Detail, k) {
			t.Errorf("wrong tool scope for %s", k)
		}
	}
	rep, _ := d631Run(t, d631With(s, map[string]string{"GO_FUTURE_PREBUILD": "1"}))
	if zfu3Row(rep, "go checksum verification").Status != StatusWEAK {
		t.Error("inventory suffix hid a Go prefix")
	}
}

func TestD69_RegistryReadersIndependent(t *testing.T) {
	for _, tc := range []struct {
		tool, ver string
		warn      bool
	}{
		{"pnpm", "11.29.1", false},
		{"pnpm", "12.29.0", true},
		{"yarn", "4.19.0", false},
		{"yarn", "1.22.22", true},
		{"bun", "", true},
	} {
		for _, st := range invSetups(t)[tc.tool] {
			if st.ver != tc.ver {
				continue
			}
			for _, npm := range []bool{false, true} {
				s := d631Setup{tools: maps.Clone(st.tools), files: st.files}
				if npm {
					s.tools["npm"] = d59NpmPrefix["npm"]
				}
				const key = "npm_config_registry"
				base, _ := d631Run(t, s)
				rep, _ := d631Run(t, d631With(s, map[string]string{key: "https://registry.npmjs.org/"}))
				warn := invNames(zfu3Row(rep, "env unreviewed tool variables").Detail, key)
				if warn != tc.warn || npm && zfu3Row(rep, "npm age gate") != zfu3Row(base, "npm age gate") {
					t.Errorf("%s %s with npm=%t: warning %t, want %t and unchanged npm", tc.tool, tc.ver, npm, warn, tc.warn)
				}
				if !tc.warn && !slices.Equal(d631GateOK(rep), d631GateOK(base)) {
					t.Errorf("%s %s with npm=%t: inactive registry changed gates", tc.tool, tc.ver, npm)
				}
			}
		}
	}
}

func TestProxySpellingKeepsNpmReader(t *testing.T) {
	s := d631Setup{applyRun: true, tools: map[string]map[string]string{"npm": d59NpmPrefix["npm"]}}
	gates := []string{"npm age gate", "npm lifecycle scripts blocked"}
	base := d631Base(t, s, gates...)
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "Http_Proxy", "Http_proxy", "Http_PROXY", "Https_proxy", "HTTPS_proxy", "https_PROXY", "PrOxY"} {
		readers := invReaders(name)
		if !slices.Contains(readers, "npm") || !slices.Contains(readers, "yarn") {
			t.Errorf("missing case-insensitive reader for %s: %v", name, readers)
		}
		if strings.HasSuffix(asciiLower(name), "_proxy") && (!slices.Contains(readers, "pip") || !slices.Contains(readers, "poetry")) {
			t.Errorf("missing proxy suffix reader for %s: %v", name, readers)
		}
		if name != asciiLower(name) && name != asciiUpper(name) && slices.Contains(readers, "go") {
			t.Errorf("exact reader gained an alias for %s", name)
		}
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "http://proxy.example.test"}))
		for _, label := range gates {
			row := zfu3Row(rep, label)
			if row.Status != StatusWEAK || !invNames(row.Detail, name) || strings.Contains(row.Detail, "example.test") {
				t.Errorf("%s: %+v", name, row)
			}
		}
		if rep.Result.OK != base.Result.OK-2 || rep.Result.Weaks != base.Result.Weaks+3 || rep.Result.Gaps != base.Result.Gaps {
			t.Errorf("%s: %+v vs %+v", name, rep.Result, base.Result)
		}
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "example.test"}))
		if !slices.Equal(d631GateOK(rep), d631GateOK(base)) {
			t.Errorf("%s changed gate grades: %+v", name, rep.Result)
		}
	}
}

func TestD69_ProxyExemptionAndStrictExit(t *testing.T) {
	all := d631All(t)
	base := d631Base(t, all, "pip native age gate", "npm age gate", "go checksum verification")
	for _, key := range []string{"NO_PROXY", "no_proxy", "No_Proxy", "nO_pRoXY"} {
		rep, _ := d631Run(t, d631With(all, map[string]string{key: "localhost"}))
		if !slices.Equal(rep.Rows, base.Rows) {
			t.Errorf("%s changed grades: %+v", key, zfu3Row(rep, "pip native age gate"))
		}
	}
	for _, key := range []string{"HTTP_PROXY", "No_Proxy_Extra", "xNo_Proxy", "No-Proxy"} {
		if vouchFor(key) != nil {
			t.Errorf("unexpected exemption for %s", key)
		}
	}

	// The redirect row is global, even when Go ignores this spelling.
	s := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": all.tools["go"]}}
	control := d631Base(t, s, "go checksum verification", "go toolchain switching")
	rep, _ := d631Run(t, d631With(s, map[string]string{"Http_Proxy": "localhost"}))
	if !slices.Equal(d631GateOK(rep), d631GateOK(control)) || rep.Result.Weaks != 1 ||
		zfu3Row(rep, "env config-redirect vars").Status != StatusWEAK ||
		rep.ExitCode(false, "any") != 0 || rep.ExitCode(true, "any") != 1 {
		t.Errorf("unexpected redirect result: %+v", rep.Result)
	}
}
