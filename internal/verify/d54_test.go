//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"maps"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// d54Gates are the settings verify judges by a session variable in a
// normalising tool's family: the tool, the key the tool's own code reads,
// and the name verify asks envSpellings with.
var d54Gates = []struct{ tool, key, canonical string }{
	{"yarn", "enableScripts", "YARN_ENABLE_SCRIPTS"},
	{"yarn", "npmMinimalAgeGate", "YARN_NPM_MINIMAL_AGE_GATE"},
	{"yarn", "npmPreapprovedPackages", "YARN_NPM_PREAPPROVED_PACKAGES"},
	{"npm", "ignore-scripts", "npm_config_ignore_scripts"},
	{"npm", "min-release-age", "npm_config_min_release_age"},
	{"npm", "save-exact", "NPM_CONFIG_SAVE_EXACT"},
	{"npm", "block-exotic-subdeps", "npm_config_block_exotic_subdeps"},
	{"pip", "uploaded-prior-to", "PIP_UPLOADED_PRIOR_TO"},
	{"pip", "no-binary", "PIP_NO_BINARY"},
	{"pip", "only-binary", "PIP_ONLY_BINARY"},
}

// d54Plain reports whether name is ASCII with no ${: the names whose key
// verify computes exactly as the tool does (decision 54).
func d54Plain(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return false
		}
	}
	return !strings.Contains(name, "${")
}

// ZFU2b-1..4, decision 54: every name the tools' own code was handed
// (d54oracle_test.go). Where the name is plain ASCII, verify's key is the
// tool's; a name the tool reads as a gate setting is matched to it, or named
// by the catch-all; and no name is matched to a gate setting the tool does
// not read it as. CONTROL: on c76ce60 YARN_ENABLE__SCRIPTS,
// PIP___UPLOADED_PRIOR_TO and npm_config_ignore-${x}scripts are neither.
func TestD54_EachToolsOwnNameCode(t *testing.T) {
	for _, o := range d54Oracle {
		tool := o.tool
		if strings.HasPrefix(tool, "npm") {
			tool = "npm"
		}
		if d54Plain(o.name) && o.name != "PIP_CONFIG_FILE" && o.key != "" {
			if got, want := envKey(o.name), tool+" "+o.key; got != want {
				t.Errorf("%s %q: verify's key %q, the tool's %q", o.tool, o.name, got, want)
			}
		}
		one := map[string]string{o.name: "v"}
		for _, g := range d54Gates {
			if g.tool != tool {
				continue
			}
			matched := len(envSpellings(one, g.canonical)) == 1
			switch {
			case o.key == g.key && !matched && envNonCanonical(o.name) < 0:
				t.Errorf("%s %q: the tool reads it as %s; verify neither matches nor names it", o.tool, o.name, g.key)
			case o.key != g.key && matched:
				t.Errorf("%s %q: the tool reads it as %q; verify matches it to %s", o.tool, o.name, o.key, g.canonical)
			}
		}
	}
	// npm does not take these at all (its /i match folds no non-ASCII
	// letter to ASCII, though Go's ToUpper takes \u0131 to I and ToLower
	// takes \u0130 to i): not matched, not in npm's family (MEASURED, absent
	// from the oracle's output).
	for _, n := range []string{"npm_conf\u0131g_ignore_scripts", "npm_conf\u0130g_ignore_scripts", "NPM_CONF\u0130G_IGNORE_SCRIPTS"} {
		if len(envSpellings(map[string]string{n: "false"}, "npm_config_ignore_scripts")) != 0 || envNonCanonical(n) >= 0 {
			t.Errorf("%q matched or named", n)
		}
	}
}

// Decision 54's catch-all: which names are not in canonical form, and in
// which family.
func TestD54_CanonicalForm(t *testing.T) {
	const npm, pnpm, yarn, pip = 0, 1, 2, 3
	for _, tc := range []struct {
		name string
		ns   int
	}{
		{"npm_config_ignore_scripts", -1}, {"NPM_CONFIG_IGNORE-SCRIPTS", -1}, {"Npm_Config_Ignore_Scripts", -1},
		{"npm_config_@scope:registry", -1}, {"npm_config_//registry.npmjs.org/:_authToken", -1},
		{"npm_config_ignore-${x}scripts", npm}, {"npm_config_ignore-${x?}scripts", npm}, {"npm_config_${K}", npm},
		{"NPM_CONFIG_IGNORE__SCRIPTS", npm}, {"npm_config__auth", -1}, {"npm_config_ignore_scripts_", npm},
		{"npm_config_ignore.scripts", npm}, {"npm_config_ignore scripts", npm}, {"npm_config_a\tb", npm},
		{"npm_config_bloc\u212a_exotic_subdeps", npm}, {"npm_config_", npm}, {"npm_config_a--b", npm}, {"npm_config_a_-b", npm},
		{"npm_conf\u0131g_ignore_scripts", -1}, {"npm_conf\u0130g_ignore_scripts", -1}, {"pnpm_conf\u0130g_x", -1}, {"npm_configx", -1},
		{"npm_config_a//b.c", npm}, {"pnpm_config_//registry.npmjs.org/:_authToken", pnpm}, {"yarn_//a.b", yarn}, {"PIP_//a.b", pip},
		{"pnpm_config_minimum_release_age", -1}, {"PNPM_CONFIG_MINIMUM_RELEASE_AGE", -1}, {"Pnpm_Config_Minimum_Release_Age", -1},
		{"pnpm_config_minimum-release-age", -1}, {"pnpm_config_minimum__release_age", pnpm}, {"pnpm_config__minimum_release_age", -1},
		{"pnpm_config_minimum_release_age_", pnpm}, {"pnpm_config_minimum.release.age", pnpm}, {"pnpm_config_${x}", pnpm},
		{"YARN_ENABLE_SCRIPTS", -1}, {"yarn_enable-scripts", -1}, {"YARN_ENABLESCRIPTS", -1},
		{"YARN_ENABLE__SCRIPTS", yarn}, {"YARN__ENABLE_SCRIPTS", yarn}, {"YARN_ENABLE_SCRIPTS_", yarn}, {"YARN_ENABLE.SCRIPTS", yarn},
		{"YARN_ENABLE SCRIPTS", yarn}, {"YARN_ENABLE_SCRIPTS\t", yarn}, {"YARN_ENABLE_SCRIPTS\u00a0", yarn},
		{"YARN_NPM_PREAPPROVED_PAC\u212aAGES", yarn}, {"yarn_", yarn}, {"yarn_enable_\u017fcripts", yarn},
		{"PIP_UPLOADED_PRIOR_TO", -1}, {"PIP_no-binary", -1}, {"pip_no_binary", -1}, {"PIP_Only_Binary", -1},
		{"PIP___UPLOADED_PRIOR_TO", pip}, {"PIP_--uploaded-prior-to", pip}, {"PIP_-_UPLOADED_PRIOR_TO", pip},
		{"PIP_UPLOADED_PR\u0131OR_TO", pip}, {"Pip___NO_BINARY", pip}, {"PIP_ONLY BINARY", pip}, {"PIP_ONLY.BINARY", pip},
		{"GOSUMDB", -1}, {"gosumdb", -1}, {"UV__NO_CONFIG", -1}, {"NODE_OPTIONS", -1}, {"COMPOSER__NO_AUDIT", -1}, {"PIPX_HOME", -1},
	} {
		if got := envNonCanonical(tc.name); got != tc.ns {
			t.Errorf("%q: family %d, want %d", tc.name, got, tc.ns)
		}
	}
}

// d54Tools is a yarn 4.19.0 and a pip 26.3.1 whose own config has the gates.
func d54Tools(t *testing.T) map[string]map[string]string {
	t.Helper()
	tools := zfu3Pip(t)
	maps.Copy(tools, zfu3Yarn)
	return tools
}

// d54Text renders rep as the table (verbose) and as JSON.
func d54Text(t *testing.T, rep Report) string {
	t.Helper()
	var b bytes.Buffer
	FormatTable(&b, rep, FormatOptions{Verbose: true})
	if err := FormatJSON(&b, rep); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// ZFU2b-1 and ZFU2b-2: Yarn collapses and strips separators, pip strips a
// leading -- (MEASURED by the review: YARN_ENABLE__SCRIPTS=true runs a
// postinstall and YARN_NPM__MINIMAL_AGE_GATE=0 installs a young release;
// PIP___UPLOADED_PRIOR_TO=2099... installs one and PIP___NO_BINARY=:all:
// picks an sdist), and verify said what it says on a protected host. Each
// is now its row's GAP (or the redirect row's WEAK), named, no value
// printed. CONTROL: on c76ce60 each row below is OK, or pip's usual WEAK.
func TestD54_SeparatorSpellingsCount(t *testing.T) {
	for _, tc := range []struct {
		name, val, row, status string
	}{
		{"YARN_ENABLE__SCRIPTS", "true", "yarn lifecycle scripts blocked", StatusGAP},
		{"YARN__ENABLE_SCRIPTS", "true", "yarn lifecycle scripts blocked", StatusGAP},
		{"YARN_ENABLE_SCRIPTS_", "true", "yarn lifecycle scripts blocked", StatusGAP},
		{"YARN_ENABLE.SCRIPTS", "true", "yarn lifecycle scripts blocked", StatusGAP},
		{"YARN_ENABLE SCRIPTS", "1", "yarn lifecycle scripts blocked", StatusGAP},
		{"yarn_enable__scripts", "true", "yarn lifecycle scripts blocked", StatusGAP},
		{"YARN_NPM__MINIMAL_AGE_GATE", "0", "yarn age gate", StatusGAP},
		{"YARN_NPM_MINIMAL_AGE_GATE_", "0", "yarn age gate", StatusGAP},
		{"YARN_NPM.MINIMAL.AGE.GATE", "0", "yarn age gate", StatusGAP},
		{"YARN_NPM_PREAPPROVED__PACKAGES", "electron-to-chromium", "env config-redirect vars", StatusWEAK},
		{"YARN__NPM_PREAPPROVED_PACKAGES", "electron-to-chromium", "env config-redirect vars", StatusWEAK},
		{"PIP___UPLOADED_PRIOR_TO", "2099-12-31T00:00:00Z", "pip native age gate", StatusGAP},
		{"PIP_--uploaded-prior-to", "2099-12-31T00:00:00Z", "pip native age gate", StatusGAP},
		{"PIP_-_UPLOADED_PRIOR_TO", "2099-12-31T00:00:00Z", "pip native age gate", StatusGAP},
		{"PIP___NO_BINARY", ":all:", "pip source-build blocking", StatusGAP},
		{"PIP_--no-binary", ":all:", "pip source-build blocking", StatusGAP},
		{"PIP___ONLY_BINARY", ":none:", "pip source-build blocking", StatusGAP},
	} {
		rep := zfu3Run(t, d54Tools(t), map[string]string{tc.name: tc.val})
		row := findRow(t, rep, tc.row)
		if row.Status != tc.status || !strings.Contains(row.Detail, envNameList([]string{tc.name})) {
			t.Errorf("%s=%s: want %s naming it: %+v", tc.name, tc.val, tc.status, row)
		}
		if tc.row != "env config-redirect vars" {
			if r := findRow(t, rep, "env config-redirect vars"); r.Status != StatusWEAK || !strings.Contains(r.Detail, envNameList([]string{tc.name})) {
				t.Errorf("%s: no redirect row: %+v", tc.name, r)
			}
		}
		if out := d54Text(t, rep); strings.Contains(out, "2099") || strings.Contains(out, "electron-to-chromium") || strings.Contains(out, ":none:") {
			t.Errorf("%s: a value is printed", tc.name)
		}
	}
	// Controls: spellings the tools do not read leave the rows alone.
	for _, tc := range []struct{ name, val, row, status string }{
		{"YARN_ENABLESCRIPTS", "true", "yarn lifecycle scripts blocked", StatusOK},
		{"yarn_enable_\u017fcripts", "true", "yarn lifecycle scripts blocked", StatusOK},
		{"YARN_NPM_MINIMAL_AGE_GATES", "0", "yarn age gate", StatusOK},
		{"PIP____UPLOADED_PRIOR_TO", "2099-12-31T00:00:00Z", "pip native age gate", StatusWEAK},
		{"PIP_UPLOADED__PRIOR_TO", "2099-12-31T00:00:00Z", "pip native age gate", StatusWEAK},
		{"PIP_UPLOADED_PR\u0131OR_TO", "2099-12-31T00:00:00Z", "pip native age gate", StatusWEAK},
		{"pip_no_binary", ":all:", "pip source-build blocking", StatusWEAK},
	} {
		rep := zfu3Run(t, d54Tools(t), map[string]string{tc.name: tc.val})
		// Decision 63.1: a spelling no tool reads is not vouched for either,
		// so an OK row is WEAK naming it as unvouched, and nothing else.
		if row := findRow(t, rep, tc.row); pre631(row).Status != tc.status || strings.Contains(pre631(row).Detail, tc.name) || row.Status == StatusOK {
			t.Errorf("%q=%s: want %s not naming it but as unvouched: %+v", tc.name, tc.val, tc.status, row)
		}
		if out := d54Text(t, rep); strings.Contains(out, "2099") {
			t.Errorf("%q: a value is printed", tc.name)
		}
	}
}

// Decision 54's catch-all row (ZFU2b-3, and the separator and non-ASCII
// forms): WEAK, each non-canonical name in a family named once
// or counted when unsafe to display, with the tools whose settings it may change;
// names only. CONTROL: on c76ce60 there is no such row, and
// npm_config_ignore-${x}scripts=false (with x= set) leaves every row OK
// although npm 10 and 11 and pnpm 10 then run install scripts (MEASURED by
// the review).
func TestD54_NonCanonicalNamesRow(t *testing.T) {
	env := map[string]string{
		"x":                                  "",
		"npm_config_ignore-${x}scripts":      "false",
		"npm_config_min-release-age${x?}":    "0",
		"NPM_CONFIG_IGNORE__SCRIPTS":         "zzmark-a",
		"pnpm_config_minimum__release_age":   "1",
		"YARN_ENABLE__SCRIPTS":               "zzmark-b",
		"YARN_ENABLE SCRIPTS":                "zzmark-c",
		"YARN_NPM_PREAPPROVED_PAC\u212aAGES": "zzmark-d",
		"PIP___NO_BINARY":                    "zzmark-e",
		"PIP_UPLOADED_PR\u0131OR_TO":         "2099-12-31T00:00:00Z",
		// canonical, or in no family: not named
		"npm_config_//registry.npmjs.org/:_authToken": "zzmark-f",
		"npm_config_ignore_scripts":                   "true",
		"YARN_ENABLE_SCRIPTS":                         "false",
		"UV__NO_CONFIG":                               "1",
	}
	rep := zfu3Run(t, d54Tools(t), env)
	row := findRow(t, rep, "env non-canonical names")
	if row.Status != StatusWEAK {
		t.Fatalf("want WEAK: %+v", row)
	}
	for _, want := range []string{
		"NPM_CONFIG_IGNORE__SCRIPTS, 2 names omitted (may change npm's, pnpm 10's or Yarn Classic's settings)",
		"pnpm_config_minimum__release_age (may change pnpm's settings)",
		`YARN_ENABLE__SCRIPTS, 2 names omitted (may change Yarn's settings)`,
		`PIP___NO_BINARY, 1 name omitted (may change pip's settings)`,
	} {
		if !strings.Contains(row.Detail, want) {
			t.Errorf("row lacks %q: %s", want, row.Detail)
		}
	}
	for _, not := range []string{"authToken", "npm_config_ignore_scripts,", "YARN_ENABLE_SCRIPTS,", "UV__NO_CONFIG"} {
		if strings.Contains(row.Detail, not) {
			t.Errorf("row names %q: %s", not, row.Detail)
		}
	}
	if out := d54Text(t, rep); strings.Contains(out, "zzmark") || strings.Contains(out, "2099") {
		t.Errorf("a value is printed")
	}
	// A session with only canonical names has no such row.
	for _, r := range zfu3Run(t, d54Tools(t), map[string]string{"YARN_ENABLE_SCRIPTS": "false", "PIP_No_Binary": ""}).Rows {
		if r.Protection == "env non-canonical names" {
			t.Errorf("canonical names gave %+v", r)
		}
	}
}

// ZFU2b-4: case is folded for ASCII letters only, so a name with a dotless
// i or a long s is not taken for a real setting (none of the tools takes it:
// MEASURED by the review, npm_conf\u0131g_ignore_scripts=false left npm's
// scripts off and PIP_UPLOADED_PR\u0131OR_TO left pip's gate on); the
// catch-all names it where it is in a family. CONTROL: on c76ce60 each of
// these matched.
func TestD54_CaseFoldsASCIIOnly(t *testing.T) {
	for _, tc := range []struct{ name, canonical string }{
		{"npm_conf\u0131g_ignore_scripts", "npm_config_ignore_scripts"},
		{"npm_config_\u0131gnore_scripts", "npm_config_ignore_scripts"},
		{"PIP_UPLOADED_PR\u0131OR_TO", "PIP_UPLOADED_PRIOR_TO"},
		{"YARN_ENABLE_\u017fCRIPTS", "YARN_ENABLE_SCRIPTS"},
		{"pnpm_config_m\u0131nimum_release_age_strict", pnpmStrictEnv},
		{"NPM_CONFIG_\u017fAVE_EXACT", "NPM_CONFIG_SAVE_EXACT"},
		{"npm_conf\u0130g_ignore_scripts", "npm_config_ignore_scripts"},
		{"pnpm_conf\u0130g_minimum_release_age_strict", pnpmStrictEnv},
	} {
		if got := envSpellings(map[string]string{tc.name: "v"}, tc.canonical); len(got) != 0 {
			t.Errorf("%q matched %s", tc.name, tc.canonical)
		}
	}
}

// ZFU2b-4: a cutoff from the session is never printed, whatever its
// variable's name looks like; one from a file still is. CONTROL: on c76ce60
// the non-ASCII name printed the date (MEASURED by the review, text and
// JSON).
func TestD54_CutoffFromEnvNeverPrinted(t *testing.T) {
	grade := func(src, val string, isUV, fromEnv bool) Row {
		c := &runCtx{report: &Report{}, opts: Options{Now: fixedNow}, wantHours: 48}
		c.gradeCutoffRow("pip native age gate", policy.MustVersion("26.3.1"), "26.3.1", src, val, isUV, fromEnv, EvidencePresent)
		return c.report.Rows[0]
	}
	for _, src := range []string{"PIP_UPLOADED_PR\u0131OR_TO", "PIP UPLOADED", "/not/a/name", "PIP_UPLOADED_PRIOR_TO"} {
		for _, val := range []string{"2099-12-31T00:00:00Z", "2026-12-06T00:00:00Z", "2020-12-06T00:00:00Z"} {
			if row := grade(src, val, false, true); strings.Contains(row.Detail, val[:10]) || !strings.Contains(row.Detail, "value omitted") {
				t.Errorf("%q=%s from the environment: %+v", src, val, row)
			}
		}
		if row := grade(src, "72 hours", true, true); strings.Contains(row.Detail, "72") {
			t.Errorf("%q: a relative span is printed: %+v", src, row)
		}
	}
	if row := grade("/etc/pip.conf", "2099-12-31T00:00:00Z", false, false); !strings.Contains(row.Detail, "2099-12-31") {
		t.Errorf("a file's cutoff is no longer shown: %+v", row)
	}
	// Through Run, in text and JSON.
	rep := zfu3Run(t, d54Tools(t), map[string]string{"PIP_UPLOADED_PR\u0131OR_TO": "2099-12-31T00:00:00Z", "PIP_Uploaded_Prior_To": "2098-12-31T00:00:00Z"})
	if out := d54Text(t, rep); strings.Contains(out, "2099") || strings.Contains(out, "2098") {
		t.Errorf("a value is printed")
	}
}

// yarnEnvKey against cases the oracle has no gate for (Yarn's camelcase,
// MEASURED in d54oracle_test.go): digits, a separator before a non-word
// character, a lone character.
func TestD54_YarnCamelcase(t *testing.T) {
	for in, want := range map[string]string{
		"2fa": "2Fa", "a2b_c": "a2BC", "a._$": "a_$", "a_$b": "a_$b", "e": "e", "": "", "_": "_",
		"enable__": "enable", " enable_scripts\t": "enableScripts", "enable_ _scripts": "enableScripts",
		// \w is ASCII to yarn's camelcase: a separator before another
		// character stays (MEASURED: yarn_enable_\u017fcripts is enable_\u017fcripts).
		"enable_\u017fcripts": "enable_\u017fcripts", "a.\u00e9": "a.\u00e9",
	} {
		if got := yarnEnvKey(in); got != want {
			t.Errorf("yarnEnvKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// d54RunFiles is zfu3Run with files (root's, 0644) in the tree.
func d54RunFiles(t *testing.T, tools map[string]map[string]string, env, files map[string]string) Report {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr", "/usr/bin", "/home", "/home/u", "/home/u/.config", "/home/u/.config/uv", "/home/u/.config/pip", "/work/ws")
	for name := range tools {
		tr.File("/usr/bin/"+name, "#!/bin/sh\n", 0, 0, 0o755)
	}
	for p, body := range files {
		tr.Dirs(parentDir(fixturePath(p)))
		tr.File(fixturePath(p), body, 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := map[string]string{"PATH": "/usr/bin"}
	maps.Copy(e, env)
	return Run(Options{blockSource: true,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: askedBy(func(bin string, _ []string, args ...string) (string, bool) {
			if strings.HasSuffix(bin, "/python3") && asked(args) == "-I -S -B -c "+pythonLayoutQuery {
				return fixtureLayout(cleanPythonLayout), true
			}
			out, ok := tools[bin[strings.LastIndex(bin, "/")+1:]][asked(args)]
			return out, ok
		}),
	})
}

// ZFU2b-4 through Run: uv's and pip's cutoffs from a session variable are
// never printed; one read from a file still is (uv.toml, and pip.conf where
// pip config list gives no answer).
func TestD54_CutoffSources(t *testing.T) {
	uv := map[string]map[string]string{"uv": {"--version": "uv 0.11.16\n"}}
	uvToml := map[string]string{"/home/u/.config/uv/uv.toml": "no-build = true\nexclude-newer = \"2026-12-03T12:00:00Z\"\n"}
	rep := d54RunFiles(t, uv, map[string]string{"UV_EXCLUDE_NEWER": "2099-12-31T00:00:00Z"}, uvToml)
	if row := findRow(t, rep, "uv age gate"); strings.Contains(d54Text(t, rep), "2099") || !strings.Contains(row.Detail, "UV_EXCLUDE_NEWER") {
		t.Errorf("UV_EXCLUDE_NEWER: %+v", row)
	}
	rep = d54RunFiles(t, uv, nil, uvToml)
	if row := findRow(t, rep, "uv age gate"); !strings.Contains(row.Detail, "2026-12-03") {
		t.Errorf("uv.toml's cutoff is no longer shown: %+v", row)
	}
	pip := map[string]map[string]string{"python3": {"-m pip --version": "pip 26.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n"}}
	rep = d54RunFiles(t, pip, nil, map[string]string{"/home/u/.config/pip/pip.conf": "[global]\nuploaded-prior-to = 2026-12-06T00:00:00Z\n"})
	if row := findRow(t, rep, "pip native age gate"); !strings.Contains(row.Detail, "2026-12-06") {
		t.Errorf("pip.conf's cutoff is no longer shown: %+v", row)
	}
}
