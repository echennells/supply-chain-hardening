package verify

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Review 2E-zshenv-followup2-3: ZFU2c-1 (decision 55: a session switch that
// makes a tool run other code makes its gate rows GAP), ZFU2c-2 (npm's and
// pnpm's leading-underscore names are not non-canonical), ZFU2c-3 (no number
// from a session value is printed) and ZFU2c-4 (the D52 table's labels).

// d55Run runs verify as uid 1000 with the session env, fake tools (as
// zfu3Run) and root-owned files, their directories made as needed.
func d55Run(t *testing.T, tools map[string]map[string]string, env, files map[string]string) Report {
	t.Helper()
	tr := testfs.New(t)
	dirs := []string{"/etc", "/usr", "/usr/bin", "/home", "/home/u", "/work", "/work/ws"}
	for p := range files {
		for d := filepath.Dir(p); d != "/" && !slices.Contains(dirs, d); d = filepath.Dir(d) {
			dirs = append(dirs, d)
		}
	}
	slices.SortFunc(dirs, func(a, b string) int { return strings.Count(a, "/") - strings.Count(b, "/") })
	tr.Dirs(dirs...)
	for name := range tools {
		tr.File("/usr/bin/"+name, "#!/bin/sh\n", 0, 0, 0o755)
	}
	for p, body := range files {
		tr.File(p, body, 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := map[string]string{"PATH": "/usr/bin"}
	maps.Copy(e, env)
	return Run(Options{
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			answers, ok := tools[bin[strings.LastIndex(bin, "/")+1:]]
			if !ok {
				return "", false
			}
			out, ok := answers[testQueryArgs(tr.Root, args)]
			return out, ok
		},
	})
}

var d55Pnpm = map[string]map[string]string{"pnpm": {
	"config get global-pnpmfile --json":          "null",
	"config get pnpmfile --json":                 "null",
	"config get minimumReleaseAgeExclude --json": "null",
	"--version":                          "11.29.1\n",
	"config get ignore-scripts":          "true\n",
	"config get minimum-release-age":     "2880\n",
	"config get minimumReleaseAge":       "2880\n",
	"config get minimumReleaseAgeStrict": "true\n",
	"config get block-exotic-subdeps":    "true\n",
	"config get blockExoticSubdeps":      "true\n",
}}

var d55Bundle = map[string]map[string]string{"bundle": {"--version": "Bundler version 4.1.2\n"}}

const d55BundleConfig = "---\nBUNDLE_FROZEN: \"true\"\nBUNDLE_COOLDOWN: \"2\"\n"

// d55Case: with env in the session, each of rows is a GAP naming every one
// of names and printing no value (want true), or keeps the status it has
// with a clean session (want false). The redirect row names names either
// way when want is true.
type d55Case struct {
	label string
	env   map[string]string
	want  bool
	names []string
}

func d55Check(t *testing.T, tools map[string]map[string]string, files map[string]string, rows []string, cases []d55Case) {
	t.Helper()
	base := d55Run(t, tools, nil, files)
	for _, p := range rows {
		if r := zfu3Row(base, p); r.Protection == "" || r.Status == StatusGAP || r.Status == StatusNA {
			t.Fatalf("clean session: %q is %+v; the stub should make it OK or WEAK", p, r)
		}
	}
	for _, tc := range cases {
		rep := d55Run(t, tools, tc.env, files)
		out := d54Text(t, rep)
		for _, v := range tc.env {
			if strings.HasPrefix(v, "/zz/") && strings.Contains(out, v) {
				t.Errorf("%s: value %q printed", tc.label, v)
			}
		}
		for _, p := range rows {
			r := zfu3Row(rep, p)
			if !tc.want {
				if b := zfu3Row(base, p); pre631(r).Status != b.Status || strings.Contains(r.Detail, "decision 55") {
					t.Errorf("%s: %q is %+v, want %s as with a clean session", tc.label, p, r, b.Status)
				}
				continue
			}
			if r.Status != StatusGAP || !strings.Contains(r.Detail, "decision 55") || !strings.Contains(r.Detail, zfu3Row(base, p).Detail) {
				t.Errorf("%s: %q is %+v, want a decision-55 GAP keeping the tool's answer", tc.label, p, r)
			}
			for _, n := range tc.names {
				if !strings.Contains(r.Detail, n) {
					t.Errorf("%s: %q does not name %q: %s", tc.label, p, n, r.Detail)
				}
			}
		}
		red := zfu3Row(rep, "env config-redirect vars")
		for _, n := range tc.names {
			if tc.want && !strings.Contains(red.Detail, n) {
				t.Errorf("%s: redirect row does not name %q: %+v", tc.label, n, red)
			}
		}
		if !tc.want && strings.Contains(red.Detail, "decision 55") {
			t.Errorf("%s: redirect row %+v", tc.label, red)
		}
	}
}

// ZFU2c-1, decision 55, yarn: with YARN_YARN_PATH yarn 4.19.0 execs another
// yarn (4.9.4 installed a 43-hour-old release), and YARN_PLUGINS runs a
// plugin on every command, while verify, asking yarn with a clean
// environment, said OK (MEASURED by the review and in this round, Linux and
// macos-15). YARN_IGNORE_PATH=1 or true, in every spelling set, turns
// yarnPath off; 0, false or any other value does not (MEASURED). CONTROL: on
// 7c6ee9d every row keeps its clean-session status and no env row names a
// switch.
func TestD55_YarnSwitchesMakeRowsGAP(t *testing.T) {
	const p, pl = "/zz/yarn-path-val.cjs", "/zz/plugin-val.cjs"
	d55Check(t, zfu3Yarn, nil, []string{"yarn lifecycle scripts blocked", "yarn age gate"}, []d55Case{
		{"YARN_YARN_PATH", map[string]string{"YARN_YARN_PATH": p}, true, []string{"YARN_YARN_PATH"}},
		{"yarn_yarn_path", map[string]string{"yarn_yarn_path": p}, true, []string{"yarn_yarn_path"}},
		{"YARN_YARN__PATH", map[string]string{"YARN_YARN__PATH": p}, true, []string{"YARN_YARN__PATH"}},
		{"Yarn_Yarn_Path", map[string]string{"Yarn_Yarn_Path": p}, true, []string{"Yarn_Yarn_Path"}},
		{"YARN_IGNORE_PATH=0", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": "0"}, true, []string{"YARN_YARN_PATH"}},
		{"YARN_IGNORE_PATH=false", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": "false"}, true, []string{"YARN_YARN_PATH"}},
		{"YARN_IGNORE_PATH=TRUE", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": "TRUE"}, true, []string{"YARN_YARN_PATH"}},
		{"YARN_IGNORE_PATH empty", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": ""}, true, []string{"YARN_YARN_PATH"}},
		{"one ignore spelling 0", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": "1", "yarn_ignore_path": "0"}, true, []string{"YARN_YARN_PATH"}},
		{"YARN_IGNORE_PATH=1", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": "1"}, false, nil},
		{"YARN_IGNORE_PATH=true", map[string]string{"YARN_YARN_PATH": p, "YARN_IGNORE_PATH": "true"}, false, nil},
		{"yarn_ignore_path=1", map[string]string{"YARN_YARN_PATH": p, "yarn_ignore_path": "1"}, false, nil},
		{"YARN_YARN_PATH empty", map[string]string{"YARN_YARN_PATH": ""}, false, nil},
		{"YARN_YARNPATH", map[string]string{"YARN_YARNPATH": p}, false, nil},
		{"YARN_PLUGINS", map[string]string{"YARN_PLUGINS": pl}, true, []string{"YARN_PLUGINS"}},
		{"yarn_plugins", map[string]string{"yarn_plugins": pl}, true, []string{"yarn_plugins"}},
		{"YARN_PLUGINS beside ignorePath", map[string]string{"YARN_PLUGINS": pl, "YARN_IGNORE_PATH": "1"}, true, []string{"YARN_PLUGINS"}},
		{"both", map[string]string{"YARN_PLUGINS": pl, "yarn_yarn_path": p}, true, []string{"YARN_PLUGINS", "yarn_yarn_path"}},
		// ZFU2d-2: this yarn is no Corepack shim (TestD58_CorepackHomeOnlyForAShim).
		{"COREPACK_HOME", map[string]string{"COREPACK_HOME": "/zz/corepack-val"}, false, nil},
		{"corepack_home", map[string]string{"corepack_home": "/zz/corepack-val"}, false, nil},
		{"COREPACK_HOME empty", map[string]string{"COREPACK_HOME": ""}, false, nil},
		{"Yarn Classic's YARN_CONFIG", map[string]string{"YARN_CONFIG": "/zz/rc-val"}, false, nil},
	})
}

// ZFU2c-1, Yarn Classic: 1.22.22 reads an rc file named by YARN_CONFIG, this
// exact name, and that file's yarn-path ran another yarn; it reads no
// spelling of YARN_YARN_PATH (MEASURED). Its row is a GAP already; it now
// names the switch, and counts as a config GAP. CONTROL: on 7c6ee9d the row
// does not name it, and no env row does.
func TestD55_YarnClassicConfig(t *testing.T) {
	tools := map[string]map[string]string{"yarn": {"--version": "1.22.22\n"}}
	rep := d55Run(t, tools, map[string]string{"YARN_CONFIG": "/zz/rc-val"}, nil)
	if r := zfu3Row(rep, "yarn hardening"); r.Status != StatusGAP || !strings.Contains(r.Detail, "YARN_CONFIG") || strings.Contains(r.Detail, "/zz/") {
		t.Errorf("yarn hardening: %+v", r)
	}
	// A session switch is fixed in the session, not by a newer tool: it
	// counts as a config GAP (--fail-on=config), where the old yarn was a
	// toolchain one.
	bc, bt := d55Run(t, tools, nil, nil).GapCounts()
	if rc, rt := rep.GapCounts(); rc != bc+1 || rt != bt-1 {
		t.Errorf("gap counts: clean %d+%d, YARN_CONFIG %d+%d", bc, bt, rc, rt)
	}
	if r := zfu3Row(rep, "env config-redirect vars"); !strings.Contains(r.Detail, "YARN_CONFIG") {
		t.Errorf("redirect row: %+v", r)
	}
	rep = d55Run(t, tools, map[string]string{"yarn_config": "/zz/rc-val", "YARN_YARN_PATH": "/zz/p"}, nil)
	if r := zfu3Row(rep, "yarn hardening"); strings.Contains(r.Detail, "yarn_config") || !strings.Contains(r.Detail, "yarn 1.22.22 is Yarn Classic") {
		t.Errorf("yarn hardening, lower-case: %+v", r)
	}
}

// ZFU2c-1, pnpm: a pnpmfile named in the session (pnpm 10 reads the
// npm_config_ names, 11 and 12 the pnpm_config_ ones) is loaded, and its
// updateConfig hook set minimumReleaseAge to 0: the young release installed
// (MEASURED, pnpm 10.34.10, 11.29.1, 12.29.0). verify matches both families
// at every version. CONTROL: on 7c6ee9d every pnpm row keeps its status.
func TestD55_PnpmfileMakesRowsGAP(t *testing.T) {
	const f = "/zz/pnpmfile-val.cjs"
	d55Check(t, d55Pnpm, nil, []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}, []d55Case{
		{"pnpm_config_pnpmfile", map[string]string{"pnpm_config_pnpmfile": f}, true, []string{"pnpm_config_pnpmfile"}},
		{"PNPM_CONFIG_GLOBAL_PNPMFILE", map[string]string{"PNPM_CONFIG_GLOBAL_PNPMFILE": f}, true, []string{"PNPM_CONFIG_GLOBAL_PNPMFILE"}},
		{"npm_config_global_pnpmfile", map[string]string{"npm_config_global_pnpmfile": f}, true, []string{"npm_config_global_pnpmfile"}},
		{"Npm_Config_Pnpmfile", map[string]string{"Npm_Config_Pnpmfile": f}, true, []string{"Npm_Config_Pnpmfile"}},
		{"npm_config_global-pnpmfile", map[string]string{"npm_config_global-pnpmfile": f}, true, []string{"npm_config_global-pnpmfile"}},
		{"COREPACK_HOME, no Corepack shim (ZFU2d-2)", map[string]string{"COREPACK_HOME": "/zz/corepack-val"}, false, nil},
		{"Pnpm_Config_Pnpmfile", map[string]string{"Pnpm_Config_Pnpmfile": f}, false, nil},
		{"pnpm_config_pnpmfile empty", map[string]string{"pnpm_config_pnpmfile": ""}, false, nil},
		{"YARN_YARN_PATH", map[string]string{"YARN_YARN_PATH": f}, false, nil},
	})
}

// ZFU2c-1, pip and Bundler: PIP_PYTHON runs pip under any program named
// (pip 26.3.1, MEASURED), and BUNDLER_VERSION, this exact name, makes
// RubyGems run that installed Bundler (2.4.20, with no cooldown, over 4.1.2;
// MEASURED). CONTROL: on 7c6ee9d both tools' rows keep their status.
func TestD55_PipPythonAndBundlerVersion(t *testing.T) {
	d55Check(t, zfu3Pip(t), nil, []string{"pip native age gate", "pip source-build blocking"}, []d55Case{
		{"PIP_PYTHON", map[string]string{"PIP_PYTHON": "/zz/python-val"}, true, []string{"PIP_PYTHON"}},
		{"PIP___PYTHON", map[string]string{"PIP___PYTHON": "/zz/python-val"}, true, []string{"PIP___PYTHON"}},
		{"pip_python", map[string]string{"pip_python": "/zz/python-val"}, false, nil},
	})
	d55Check(t, d55Bundle, map[string]string{"/home/u/.bundle/config": d55BundleConfig},
		[]string{"bundler publish-age gate", "bundler lockfile pinning"}, []d55Case{
			{"BUNDLER_VERSION", map[string]string{"BUNDLER_VERSION": "2.4.20"}, true, []string{"BUNDLER_VERSION"}},
			{"bundler_version", map[string]string{"bundler_version": "2.4.20"}, false, nil},
		})
}

// Decision 55's other switches, on the redirect row only: the runtimes'
// hooks (as NODE_OPTIONS), RUSTUP_TOOLCHAIN and RUSTUP_HOME (the cargo row
// reads a file and never asks cargo) and BUN_OPTIONS (changes bun's config,
// runs no other code). Each MEASURED to run code in, or change, the tool.
// CONTROL: on 7c6ee9d none is named.
func TestD55_RedirectOnlySwitches(t *testing.T) {
	names := []string{"PYTHONUSERBASE", "PYTHONHOME", "RUBYOPT", "RUBYLIB", "PHP_INI_SCAN_DIR", "PHPRC", "RUSTUP_TOOLCHAIN", "RUSTUP_HOME", "BUN_OPTIONS"}
	base := d55Run(t, zfu3Yarn, nil, nil)
	for _, n := range names {
		rep := d55Run(t, zfu3Yarn, map[string]string{n: "/zz/val"}, nil)
		if r := zfu3Row(rep, "env config-redirect vars"); r.Status != StatusWEAK || !strings.Contains(r.Detail, n) || strings.Contains(r.Detail, "/zz/") {
			t.Errorf("%s: redirect row %+v", n, r)
		}
		if strings.Contains(d54Text(t, rep), "/zz/val") {
			t.Errorf("%s: value printed", n)
		}
		for _, p := range []string{"yarn lifecycle scripts blocked", "yarn age gate"} {
			if zfu3Row(rep, p) != zfu3Row(base, p) {
				t.Errorf("%s: %q changed: %+v", n, p, zfu3Row(rep, p))
			}
		}
		if rep := d55Run(t, zfu3Yarn, map[string]string{strings.ToLower(n): "/zz/val"}, nil); zfu3Row(rep, "env config-redirect vars").Protection != "" {
			t.Errorf("%s: lower case named", n)
		}
	}
}

// A decision-55 GAP counts as a config GAP (fails --fail-on=config), and a
// tool that is not installed keeps its N/A rows; the redirect row still
// names the switch. CONTROL: on 7c6ee9d the yarn rows are OK and the exit
// code is 0.
func TestD55_GapCountsAndNA(t *testing.T) {
	env := map[string]string{"YARN_YARN_PATH": "/zz/p"}
	base, rep := d55Run(t, zfu3Yarn, nil, nil), d55Run(t, zfu3Yarn, env, nil)
	bc, bt := base.GapCounts()
	rc, rt := rep.GapCounts()
	if rc != bc+2 || rt != bt || rep.Result.Gaps != base.Result.Gaps+2 || rep.ExitCode(false, "config") != 1 {
		t.Errorf("gap counts: clean %d+%d, switch %d+%d (result %d), exit %d", bc, bt, rc, rt, rep.Result.Gaps, rep.ExitCode(false, "config"))
	}
	assertCountInvariant(t, rep)
	none := d55Run(t, zfu3Pip(t), map[string]string{"YARN_YARN_PATH": "/zz/p", "PIP_PYTHON": "/zz/p", "pnpm_config_pnpmfile": "/zz/p", "BUNDLER_VERSION": "9"}, nil)
	for _, p := range []string{"yarn lifecycle scripts blocked", "yarn age gate", "pnpm age gate", "bundler publish-age gate"} {
		if r := zfu3Row(none, p); r.Status != StatusNA {
			t.Errorf("%q without the tool: %+v", p, r)
		}
	}
	if r := zfu3Row(none, "pip native age gate"); r.Status != StatusGAP || !strings.Contains(r.Detail, "PIP_PYTHON") {
		t.Errorf("pip native age gate: %+v", r)
	}
	if r := zfu3Row(none, "env config-redirect vars"); !strings.Contains(r.Detail, "YARN_YARN_PATH") || !strings.Contains(r.Detail, "BUNDLER_VERSION") {
		t.Errorf("redirect row: %+v", r)
	}
}

// ZFU2c-2: npm and Yarn Classic keep a leading _ in the key, so
// npm_config__x is the setting _x, which no gate is, and pnpm 11 and 12
// ignore pnpm_config__x (MEASURED by the review); pnpm 10 and Yarn Classic
// put npm_config__jsr_registry and npm_config__<scope>_registry in every
// script's environment, and CI sets NPM_CONFIG__AUTH. None is named now; a
// non-canonical gate name still is. CONTROL: on 7c6ee9d each _ name is named.
func TestD55_LeadingUnderscoreNotNonCanonical(t *testing.T) {
	for _, n := range []string{"npm_config__auth", "NPM_CONFIG__AUTH", "Npm_Config__Auth", "npm_config__jsr_registry",
		"npm_config__acme_registry", "npm_config___ignore_scripts", "npm_config__ignore-${x}scripts", "pnpm_config__auth",
		"PNPM_CONFIG__MINIMUM_RELEASE_AGE", "Pnpm_Config__x", "npm_config__a\u00a0b"} {
		if got := envNonCanonical(n); got != -1 {
			t.Errorf("%q: family %d", n, got)
		}
	}
	for _, n := range []string{"YARN__ENABLE_SCRIPTS", "PIP___NO_BINARY", "yarn__x", "PIP__x"} {
		if envNonCanonical(n) == -1 {
			t.Errorf("%q: no longer named", n)
		}
	}
	env := map[string]string{"npm_config__jsr_registry": "https://npm.jsr.io/", "npm_config__acme_registry": "https://r.example/",
		"NPM_CONFIG__AUTH": "zz-auth-val", "pnpm_config__x": "1", "npm_config_//r.example/:_authToken": "zz-tok-val"}
	if r := zfu3Row(d55Run(t, zfu3Yarn, env, nil), "env non-canonical names"); r.Protection != "" {
		t.Errorf("row raised: %+v", r)
	}
	env["npm_config_ignore__scripts"] = "false"
	if r := zfu3Row(d55Run(t, zfu3Yarn, env, nil), "env non-canonical names"); r.Status != StatusWEAK ||
		!strings.Contains(r.Detail, "npm_config_ignore__scripts") || strings.Contains(r.Detail, "_auth") || strings.Contains(r.Detail, "registry") {
		t.Errorf("a gate name beside them: %+v", r)
	}
}

// ZFU2c-3: Composer's cooldown seconds and pip's P<n>D days were printed
// when they came from COMPOSER_POLICY_COOLDOWN_PERIOD or
// PIP_UPLOADED_PRIOR_TO. Now "(value omitted)"; a value from a file or the
// tool's own config is still shown. CONTROL: on 7c6ee9d the text and JSON
// carry 987654, 98765, 77 day(s) and 1 day(s).
func TestD55_SessionNumbersNeverPrinted(t *testing.T) {
	compFiles := map[string]string{"/home/u/.composer/config.json": `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`}
	comp := map[string]map[string]string{"composer": {
		"--no-ansi --no-plugins --version":                                                 "Composer version 2.11.4 2026-12-01\n",
		"--no-ansi --no-plugins config --list --file /home/u/.composer/config.json":        "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n",
		"--no-ansi --no-plugins config --list --file /home/u/.composer/config.json --json": "",
	}}
	for _, tc := range []struct {
		tools      map[string]map[string]string
		env        map[string]string
		row, st, n string
	}{
		{comp, map[string]string{"COMPOSER_POLICY_COOLDOWN_PERIOD": "987654"}, "composer publish-age gate", StatusOK, "987654"},
		{comp, map[string]string{"COMPOSER_POLICY_COOLDOWN_PERIOD": "98765"}, "composer publish-age gate", StatusGAP, "98765"},
		{zfu3Pip(t), map[string]string{"PIP_UPLOADED_PRIOR_TO": "P77D"}, "pip native age gate", StatusOK, "77"},
		{zfu3Pip(t), map[string]string{"PIP_Uploaded_Prior_To": "P1D"}, "pip native age gate", StatusWEAK, "1 day"},
	} {
		rep := d55Run(t, tc.tools, tc.env, compFiles)
		r := zfu3Row(rep, tc.row)
		if r.Status != tc.st || !strings.Contains(r.Detail, "value omitted") || strings.Contains(r.Detail, tc.n) {
			t.Errorf("%v: %+v", tc.env, r)
		}
		if out := d54Text(t, rep); strings.Contains(out, tc.n+"s") || strings.Contains(out, tc.n+" day") {
			t.Errorf("%v: printed in text or JSON", tc.env)
		}
	}
	files := map[string]string{"/home/u/.config/pip/pip.conf": "[global]\nuploaded-prior-to = P77D\n"}
	tools := map[string]map[string]string{"python3": {"-m pip --version": "pip 26.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n"}}
	if r := zfu3Row(d55Run(t, tools, nil, files), "pip native age gate"); !strings.Contains(r.Detail, "77 day") {
		t.Errorf("a file's duration is no longer shown: %+v", r)
	}
	if r := zfu3Row(d55Run(t, comp, nil, compFiles), "composer publish-age gate"); !strings.Contains(r.Detail, "period=172800s from global config") {
		t.Errorf("composer's own period is no longer shown: %+v", r)
	}
}

// ZFU2c-4: yarn 4.19.0 reads these two spellings (JavaScript's trim drops
// the no-break space; toLowerCase turns the Kelvin sign into k), so they are
// not "ignored": verify's per-tool rule leaves them, as every non-ASCII
// name, to the catch-all row (decision 54).
var d52CatchAll = []struct {
	tools, name string
	spellings   []string
}{
	{"yarn 4.19.0", "YARN_ENABLE_SCRIPTS", []string{"YARN_ENABLE_SCRIPTS\u00a0"}},
	{"yarn 4.19.0", "YARN_NPM_PREAPPROVED_PACKAGES", []string{"YARN_NPM_PREAPPROVED_PAC\u212aAGES"}},
}

func TestD52_ReadButLeftToTheCatchAll(t *testing.T) {
	for _, tc := range d52CatchAll {
		for _, s := range tc.spellings {
			if got := envSpellings(map[string]string{s: "x"}, tc.name); len(got) != 0 {
				t.Errorf("%s, %s: %q matched by the per-tool rule", tc.tools, tc.name, s)
			}
			if envNonCanonical(s) != 2 {
				t.Errorf("%s, %s: %q not named by the catch-all as Yarn's", tc.tools, tc.name, s)
			}
		}
	}
}
