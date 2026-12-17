package verify

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Review 2E-zshenv-followup2-5 (ZFU2e-1..10) and decision 59: a session
// variable that points a tool at a file, directory, prefix or env file
// verify does not read and judge makes that tool's gate rows GAP, with no
// holds; and each tool's own variable family is checked against a reviewed
// list. Each vector below is the review's (MEASURED there, and again in
// round 2E-zshenv-followup2-6, r6-case.sh). Every value carries "zzv", which
// no output may show. CONTROL: each test fails on b336f3b.

const d59Unrev = "env unreviewed tool variables"

// d59Pnpm is d58PnpmAt, with pnpm's own npm config files where it reads
// them (pnpm 10.34.10 said these, x6-src.sh).
func d59Pnpm(ver string) map[string]map[string]string {
	p := d58PnpmAt(ver)
	if strings.HasPrefix(ver, "10.") {
		p["pnpm"]["config get npm-globalconfig"] = "/usr/etc/npmrc\n"
		p["pnpm"]["config get globalconfig"] = "/home/u/.config/pnpm/rc\n"
	}
	return p
}

// d59Gap: with env, each of gap is a GAP naming every one of names and
// giving decision 55 (code) or 59 (file); the redirect row names them.
func d59Gap(t *testing.T, label string, rep Report, gap, names []string, code bool) {
	t.Helper()
	if out := d54Text(t, rep); strings.Contains(out, "zzv") {
		t.Errorf("%s: a value is printed", label)
	}
	for _, p := range gap {
		r := zfu3Row(rep, p)
		why := has58(r.Detail)
		if code {
			why = strings.Contains(r.Detail, "(decision 55)") || strings.Contains(r.Detail, "(decisions 55 ")
		}
		if r.Status != StatusGAP || !why {
			t.Errorf("%s: %q is %+v, want a GAP for the switch", label, p, r)
		}
		for _, n := range names {
			if !strings.Contains(r.Detail, n) {
				t.Errorf("%s: %q does not name %q: %s", label, p, n, r.Detail)
			}
		}
	}
	red := zfu3Row(rep, "env config-redirect vars")
	for _, n := range names {
		if red.Status != StatusWEAK || !strings.Contains(red.Detail, n) {
			t.Errorf("%s: redirect row does not name %q: %+v", label, n, red)
		}
	}
}

// d59NoGap: none of rows gives a switch as its reason.
func d59NoGap(t *testing.T, label string, rep Report, rows []string) {
	t.Helper()
	for _, p := range rows {
		if r := pre631(zfu3Row(rep, p)); strings.Contains(r.Detail, "caller environment sets") {
			t.Errorf("%s: %q is %+v, want no switch", label, p, r)
		}
	}
}

// ZFU2e-1: pnpm 10.34.10 reads the lockfile directory from
// npm_config_lockfile_dir (npm's rule), pnpm 11.29.1 and 12.29.0 from
// pnpm_config_lockfile_dir (pnpm's rule, and not the npm spelling), and
// loads the .pnpmfile.cjs there: the age and scripts gates went off while
// verify said OK.
func TestD59_PnpmLockfileDir(t *testing.T) {
	all := []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}
	for _, tc := range []struct {
		ver   string
		env   map[string]string
		names []string
	}{
		{"10.34.10", map[string]string{"npm_config_lockfile_dir": "/zzv/l"}, []string{"npm_config_lockfile_dir"}},
		{"10.34.10", map[string]string{"NPM_CONFIG_LOCKFILE_DIR": "/zzv/l"}, []string{"NPM_CONFIG_LOCKFILE_DIR"}},
		{"10.34.10", map[string]string{"Npm_Config_Lockfile_Dir": "/zzv/l", "NPM_CONFIG_IGNORE_SCRIPTS": "true"}, []string{"Npm_Config_Lockfile_Dir"}},
		{"11.29.1", map[string]string{"pnpm_config_lockfile_dir": "/zzv/l"}, []string{"pnpm_config_lockfile_dir"}},
		{"12.29.0", map[string]string{"PNPM_CONFIG_LOCKFILE_DIR": "/zzv/l"}, []string{"PNPM_CONFIG_LOCKFILE_DIR"}},
		{"11.29.1", d58With(d58PnpmTrio, "pnpm_config_lockfile_dir", "/zzv/l"), []string{"pnpm_config_lockfile_dir"}},
	} {
		label := tc.ver + " " + tc.names[0]
		rows := all
		if strings.HasPrefix(tc.ver, "10.") {
			rows = all[:2] // pnpm 10's exotic-dep row is N/A
		}
		d59Gap(t, label, d58Run(t, d59Pnpm(tc.ver), tc.env, nil, nil), rows, tc.names, true)
	}
	// The spelling a version does not read, and a mixed-case pnpm_ name.
	for _, tc := range []struct {
		ver string
		env map[string]string
	}{
		{"11.29.1", map[string]string{"npm_config_lockfile_dir": "/zzv/l"}},
		{"10.34.10", map[string]string{"pnpm_config_lockfile_dir": "/zzv/l"}},
		{"12.29.0", map[string]string{"Pnpm_Config_Lockfile_Dir": "/zzv/l"}},
	} {
		d59NoGap(t, tc.ver+" not read", d58Run(t, d59Pnpm(tc.ver), tc.env, nil, nil), all)
	}
}

// d59NpmPrefix is npm 11.21.3 whose clean-environment config says its own
// user config, global config and prefix (npm run passes them on).
var d59NpmPrefix = map[string]map[string]string{"npm": {
	"--version": "11.21.3\n",
	"config list --json --logs-dir=/dev/null/x --logs-max=0": `{"ignore-scripts":true,"min-release-age":2,"before":null,` +
		`"userconfig":"/home/u/.npmrc","globalconfig":"/usr/etc/npmrc","prefix":"/usr","cache":"/home/u/.npm","init-module":"/home/u/.npm-init.js","registry":"https://registry.npmjs.org/"}`,
	"config list --logs-dir=/dev/null/x --logs-max=0": "ignore-scripts = true\nmin-release-age = 2\n",
}}

// ZFU2e-2: npm and pnpm 10 take the global prefix from PREFIX, else node's
// own under DESTDIR, and read <prefix>/etc/npmrc: there minimum-release-age=0
// set pnpm 10's age to 0, and min-release-age-exclude let a young pin past
// npm 11. A prefix with no npmrc, or npm's own, changes nothing.
func TestD59_PrefixAndDestdir(t *testing.T) {
	files := map[string]string{"/work/zzv-p/etc/npmrc": "min-release-age-exclude[]=zzv\n", "/work/zzv-d/usr/etc/npmrc": "minimum-release-age=0\n", "/usr/etc/npmrc": "ignore-scripts=true\n"}
	tools := maps.Clone(d59NpmPrefix)
	maps.Copy(tools, d59Pnpm("10.34.10"))
	npmRows := []string{"npm lifecycle scripts blocked", "npm age gate"}
	both := append([]string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, npmRows...)
	for _, tc := range []struct {
		label string
		env   map[string]string
		gap   []string
	}{
		{"PREFIX", map[string]string{"PREFIX": "/work/zzv-p"}, both},
		{"PREFIX, env layer set", map[string]string{"PREFIX": "/work/zzv-p", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}, both},
		{"DESTDIR", map[string]string{"DESTDIR": "/work/zzv-d"}, both},
		{"PREFIX, no npmrc", map[string]string{"PREFIX": "/work/zzv-d"}, nil},
		{"DESTDIR, no npmrc", map[string]string{"DESTDIR": "/work/zzv-p"}, nil},
		{"PREFIX, npm's own", map[string]string{"PREFIX": "/usr"}, nil},
		{"npm_config_prefix, npm's own", map[string]string{"npm_config_prefix": "/usr"}, nil},
		{"prefix lower case", map[string]string{"prefix": "/work/zzv-p", "Prefix": "/work/zzv-p", "destdir": "/work/zzv-d"}, nil},
	} {
		rep := d58Run(t, tools, tc.env, files, nil)
		if tc.gap == nil {
			d59NoGap(t, tc.label, rep, both)
			continue
		}
		var names []string
		for n := range tc.env {
			if n == "PREFIX" || n == "DESTDIR" {
				names = append(names, n)
			}
		}
		d59Gap(t, tc.label, rep, tc.gap, names, false)
	}
	// pnpm 11 and 12 read no npmrc under a prefix.
	tools11 := maps.Clone(d59NpmPrefix)
	maps.Copy(tools11, d59Pnpm("11.29.1"))
	for _, n := range []string{"PREFIX", "DESTDIR"} {
		v := map[string]string{"PREFIX": "/work/zzv-p", "DESTDIR": "/work/zzv-d"}[n]
		rep := d58Run(t, tools11, map[string]string{n: v}, files, nil)
		d59Gap(t, n+", pnpm 11", rep, npmRows, []string{n}, false)
		d59NoGap(t, n+", pnpm 11", rep, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"})
	}
}

// ZFU2e-3: a Corepack shim (0.36.0) loads the COREPACK_ keys of the file
// COREPACK_ENV_FILE names (relative to the working directory), unless it is
// "0", so it counts where COREPACK_HOME does.
func TestD59_CorepackEnvFile(t *testing.T) {
	yarnRows := []string{"yarn lifecycle scripts blocked", "yarn age gate"}
	shim := map[string]map[string]string{"yarn.js": zfu3Yarn["yarn"]}
	files := map[string]string{"/usr/lib/node_modules/corepack/dist/yarn.js": "#!/usr/bin/env node\n", "/work/zzv-e/cp.env": "COREPACK_HOME=/zzv\n"}
	links := map[string]string{"/usr/bin/yarn": "../lib/node_modules/corepack/dist/yarn.js"}
	for _, tc := range []struct {
		label string
		tools map[string]map[string]string
		links map[string]string
		v     string
		gap   bool
	}{
		{"shim, a file", shim, links, "/work/zzv-e/cp.env", true},
		{"shim, relative", shim, links, "zzv-e/cp.env", true},
		{"shim, 0", shim, links, "0", false},
		{"shim, no such file", shim, links, "/work/zzv-none/cp.env", false},
		{"plain yarn", zfu3Yarn, nil, "/work/zzv-e/cp.env", false},
	} {
		rep := d58Run(t, tc.tools, map[string]string{"COREPACK_ENV_FILE": tc.v}, files, tc.links)
		if tc.gap {
			d59Gap(t, tc.label, rep, yarnRows, []string{"COREPACK_ENV_FILE"}, false)
		} else {
			d59NoGap(t, tc.label, rep, yarnRows)
		}
	}
}

// ZFU2e-4: round 5's holds are gone. (a) a pnpmfile= in the npmrc
// npm_config_userconfig or npm_config_globalconfig names ran under pnpm 10
// with NPM_CONFIG_IGNORE_SCRIPTS=true; (b) min-release-age-exclude there let
// a young pin past npm 11 with NPM_CONFIG_MIN_RELEASE_AGE set; (c) a
// .pnpmfile.cjs beside the workspace yaml ran under pnpm 11 and 12 with the
// whole age trio set.
func TestD59_NoHolds(t *testing.T) {
	files := map[string]string{"/work/zzv-g/npmrc": "pnpmfile=/zzv/pf.cjs\n"}
	layer := map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}
	tools := maps.Clone(d59NpmPrefix)
	maps.Copy(tools, d59Pnpm("10.34.10"))
	for _, n := range []string{"npm_config_userconfig", "npm_config_globalconfig"} {
		rep := d58Run(t, tools, d58With(layer, n, "/work/zzv-g/npmrc"), files, nil)
		d59Gap(t, "(a,b) "+n, rep, []string{"pnpm lifecycle scripts blocked", "pnpm age gate", "npm age gate", "npm lifecycle scripts blocked"}, []string{n}, false)
	}
	for _, v := range []string{"11.29.1", "12.29.0"} {
		rep := d58Run(t, d59Pnpm(v), d58With(d58PnpmTrio, "PNPM_CONFIG_WORKSPACE_DIR", "/zzv/ws"), nil, nil)
		d59Gap(t, "(c) "+v, rep, []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}, []string{"PNPM_CONFIG_WORKSPACE_DIR"}, false)
	}
	// The values npm run and pnpm run pass to every script are the tools'
	// own (MEASURED, x6-scriptenv.sh): no redirect.
	own := map[string]string{"npm_config_userconfig": "/home/u/.npmrc", "npm_config_globalconfig": "/usr/etc/npmrc", "npm_config_prefix": "/usr"}
	pn := maps.Clone(tools)
	pn["pnpm"] = maps.Clone(pn["pnpm"])
	pn["pnpm"]["config get npm-globalconfig"] = "/usr/etc/npmrc\n"
	pn["pnpm"]["config get globalconfig"] = "/home/u/.config/pnpm/rc\n"
	rep := d58Run(t, pn, own, map[string]string{"/usr/etc/npmrc": "ignore-scripts=true\n"}, nil)
	d59NoGap(t, "npm run's own values", rep, []string{"npm age gate", "npm lifecycle scripts blocked", "pnpm age gate", "pnpm lifecycle scripts blocked"})
	if r := zfu3Row(rep, "env config-redirect vars"); strings.Contains(r.Detail, "npm_config_") {
		t.Errorf("own values on the redirect row: %+v", r)
	}
	rep = d58Run(t, pn, map[string]string{"npm_config_globalconfig": "/home/u/.config/pnpm/rc", "npm_config_npm_globalconfig": "/usr/etc/npmrc"},
		map[string]string{"/usr/etc/npmrc": "ignore-scripts=true\n", "/home/u/.config/pnpm/rc": "ignore-scripts=true\n"}, nil)
	d59NoGap(t, "pnpm run's own values, pnpm rows", rep, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"})
	// npm itself reads pnpm's rc as its global config inside a pnpm 10 script.
	d59Gap(t, "pnpm run's own values, npm rows", rep, []string{"npm age gate"}, []string{"npm_config_globalconfig"}, false)
}

// ZFU2e-5: pnpm takes XDG_CONFIG_HOME as it is ("~/.config" is relative to
// the working directory), while verify fell back to ~/.config for a value
// that is not a clean absolute path; go's os.UserConfigDir refuses a
// relative one. Every row whose file is under it is then a GAP.
func TestD59_XdgNotClean(t *testing.T) {
	tools := maps.Clone(d59Pnpm("11.29.1"))
	maps.Copy(tools, map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}})
	rows := []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "uv sdist builds blocked", "uv age gate"}
	for _, v := range []string{"~/.config", "/home/u/../zzv/.config", "zzv"} {
		d59Gap(t, v, d58Run(t, tools, map[string]string{"XDG_CONFIG_HOME": v}, nil, nil), rows, []string{"XDG_CONFIG_HOME"}, false)
	}
	for _, v := range []string{"/home/u/.config", "/work/zzv-x", ""} {
		d59NoGap(t, "clean "+v, d58Run(t, tools, map[string]string{"XDG_CONFIG_HOME": v}, nil, nil), rows)
	}
	cargo := map[string]map[string]string{"cargo": {"--version": "cargo 1.95.0\n"}}
	d59Gap(t, "CARGO_HOME", d58Run(t, cargo, map[string]string{"CARGO_HOME": "~/.cargo"}, nil, nil),
		[]string{"cargo publish-age gate"}, []string{"CARGO_HOME"}, false)
	d59NoGap(t, "clean CARGO_HOME", d58Run(t, cargo, map[string]string{"CARGO_HOME": "/work/zzv-c"}, nil, nil), []string{"cargo publish-age gate"})
}

// ZFU2e-7: pnpm 11.29.1 loads a project .pnpmfile.mjs (before
// .pnpmfile.cjs); the repo row named neither.
func TestD59_ProjectPnpmfileMjs(t *testing.T) {
	rep := d58Run(t, d59Pnpm("11.29.1"), nil, map[string]string{"/work/.pnpmfile.mjs": "export default {}\n"}, nil)
	if r := zfu3Row(rep, "pnpm repo config override"); r.Status != StatusWEAK || !strings.Contains(r.Detail, ".pnpmfile.mjs") {
		t.Errorf("repo row: %+v", r)
	}
	rep = d58Run(t, d59Pnpm("11.29.1"), nil, nil, nil)
	if r := zfu3Row(rep, "pnpm repo config override"); !strings.Contains(r.Detail, ".pnpmfile.mjs") {
		t.Errorf("repo row, nothing there: %+v", r)
	}
}

// ZFU2e-10: the official ruby images export BUNDLE_APP_CONFIG=/usr/local/bundle,
// a root-owned directory of mode 1777 with no config in it (MEASURED,
// x6-ruby.sh, ruby:3.4). The walk refuses that directory, so the switch
// counted as "may exist" and both Bundler rows were a GAP for any user but
// root. A config there, or a directory that is not root's and sticky, still
// counts. CONTROL: on b336f3b the empty sticky directory makes both rows GAP.
func TestD59_BundleAppConfigStickyDir(t *testing.T) {
	rows := []string{"bundler publish-age gate", "bundler lockfile pinning"}
	for _, tc := range []struct {
		label string
		setup func(tr *testfs.Tree)
		gap   bool
	}{
		{"empty, root's, 1777", func(tr *testfs.Tree) { tr.Dir("/usr/local/bundle", 0, 0, 0o1777) }, false},
		{"a config, root's, 1777", func(tr *testfs.Tree) {
			tr.Dir("/usr/local/bundle", 0, 0, 0o1777)
			tr.File("/usr/local/bundle/config", "---\nBUNDLE_FROZEN: \"false\"\n", testfs.Nobody, testfs.Nobody, 0o644)
		}, true},
		{"empty, root's, 0777", func(tr *testfs.Tree) { tr.Dir("/usr/local/bundle", 0, 0, 0o777) }, true},
		{"empty, another user's, 1777", func(tr *testfs.Tree) { tr.Dir("/usr/local/bundle", testfs.Nobody, testfs.Nobody, 0o1777) }, true},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/usr/bin", "/usr/local", "/home/u/.bundle", "/work/ws")
		tr.File("/usr/bin/bundle", "#!/bin/sh\n", 0, 0, 0o755)
		tr.File("/home/u/.bundle/config", d55BundleConfig, 0, 0, 0o644)
		tc.setup(tr)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
			Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow,
			Env: map[string]string{"PATH": "/usr/bin", "BUNDLE_APP_CONFIG": "/usr/local/bundle", "BUNDLE_SILENCE_ROOT_WARNING": "1"},
			RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
				out, ok := d55Bundle[bin[strings.LastIndex(bin, "/")+1:]][strings.Join(args, " ")]
				return out, ok
			},
		})
		r.Close()
		if tc.gap {
			d59Gap(t, tc.label, rep, rows, []string{"BUNDLE_APP_CONFIG"}, false)
			continue
		}
		d59NoGap(t, tc.label, rep, rows)
		if u := zfu3Row(rep, d59Unrev); u.Protection != "" {
			t.Errorf("%s: %+v", tc.label, u)
		}
	}
}

// ZFU2e-8, M07: a yarn or pnpm verify cannot open counts as a Corepack
// shim (the safe side). It passes on b336f3b too: the review's mutant M07
// (such a tool counted as not a shim) survived for want of it.
func TestD59_CorepackUnopenableCounts(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr", "/usr/bin")
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c := &runCtx{opts: Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root()}, checkedTools: map[string]string{"yarn": "/usr/bin/zzv-missing"}}
	if !corepackFound(c, "yarn age gate") {
		t.Error("an unopenable yarn counted as not a shim")
	}
}

// d59Family is one table row: in the session env, with tools found, the
// unreviewed-variables row names exactly names (none: no row).
type d59Family struct {
	label string
	tools map[string]map[string]string
	env   map[string]string
	names []string
}

func d59FamilyCheck(t *testing.T, cases []d59Family) {
	t.Helper()
	for _, tc := range cases {
		rep := d58Run(t, tc.tools, tc.env, nil, nil)
		if out := d54Text(t, rep); strings.Contains(out, "zzv") {
			t.Errorf("%s: a value is printed", tc.label)
		}
		r := zfu3Row(rep, d59Unrev)
		if len(tc.names) == 0 {
			if r.Protection != "" {
				t.Errorf("%s: %+v, want no row", tc.label, r)
			}
			continue
		}
		if r.Status != StatusWEAK || r.Evidence != EvidenceFunctional || !strings.Contains(r.Detail, "decision 59") {
			t.Errorf("%s: %+v, want a WEAK decision-59 row", tc.label, r)
		}
		for _, n := range tc.names {
			if !strings.Contains(r.Detail, n) {
				t.Errorf("%s: row does not name %q: %s", tc.label, n, r.Detail)
			}
		}
		if got := d59Named(r.Detail); len(got) != len(tc.names) {
			t.Errorf("%s: row names %q, want %q", tc.label, got, tc.names)
		}
	}
}

// d59Named returns the names the row lists: "...decision 59): a, b (npm);
// c (pip)".
func d59Named(detail string) []string {
	_, list, _ := strings.Cut(detail, "decision 59): ")
	var names []string
	for _, part := range strings.Split(list, "; ") {
		if i := strings.LastIndex(part, " ("); i >= 0 {
			part = part[:i]
		}
		names = append(names, strings.Split(part, ", ")...)
	}
	return names
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Decision 59's table: each family by its tool's own name rule; a name on
// the list (at any value, or only at the tool's own), a name verify judges
// elsewhere (the redirect row, a switch, the non-canonical row) and a family
// whose tool was not found give no row; any other name is named, value
// omitted. CONTROL: on b336f3b no such row exists.
func TestD59_FamilyAllowlist(t *testing.T) {
	npm := d59NpmPrefix
	pnpm10 := d59Pnpm("10.34.10")
	d59FamilyCheck(t, []d59Family{
		// npm's family: npm's rule (any case, _ to -).
		{"npm allowlisted", npm, map[string]string{"npm_config_audit": "false", "NPM_CONFIG_FUND": "zzv", "npm_config_user_agent": "zzv", "npm_config_loglevel": "silent",
			"npm_config_noproxy": "", "npm_config_npm_version": "zzv", "npm_config_global_prefix": "/zzv", "npm_config_local_prefix": "/zzv", "npm_config_update_notifier": "zzv",
			"npm_config_frozen_lockfile": "", "npm_config_reporter": "silent", "npm_config_verify_deps_before_run": "false", "NPM_CONFIG__AUTH": "zzv", "npm_config__authToken": "zzv",
			"npm_config_//r.example/:_authToken": "zzv"}, nil},
		{"npm own values", npm, map[string]string{"npm_config_cache": "/home/u/.npm", "npm_config_init_module": "/home/u/.npm-init.js", "npm_config_registry": "https://registry.npmjs.org/",
			"npm_config_save_exact": "true", "npm_config_verify_store_integrity": "true", "npm_config__jsr_registry": "https://npm.jsr.io/"}, nil},
		{"npm other values", npm, map[string]string{"NPM_CONFIG_REGISTRY": "https://zzv.example/", "npm_config_save_exact": "false",
			"npm_config__jsr_registry": "https://zzv.example/", "npm_config_node_gyp": "/zzv/node-gyp.js", "npm_config_minimum_release_age_strict": "false"},
			[]string{"NPM_CONFIG_REGISTRY", "npm_config_save_exact", "npm_config__jsr_registry", "npm_config_node_gyp", "npm_config_minimum_release_age_strict"}},
		{"npm strict true", npm, map[string]string{"npm_config_minimum_release_age_strict": "true"}, nil},
		{"npm unlisted", npm, map[string]string{"npm_config_yes": "true", "npm_config_call": "zzv", "Npm_Config_Script_Shell": "/zzv/sh", "npm_config_//r.example/:registry": "zzv"},
			[]string{"npm_config_yes", "npm_config_call", "Npm_Config_Script_Shell", "npm_config_//r.example/:registry"}},
		{"npm judged elsewhere", npm, map[string]string{"npm_config_ignore_scripts": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2", "npm_config_before": "zzv", "npm_config_pnpmfile": "/zzv",
			"npm_config_userconfig": "/zzv/u", "NPM_CONFIG_IGNORE__SCRIPTS": "zzv", "npm_config_allow_git": "none", "npm_config_ignore_extension": "true"}, nil},
		{"npm, no node tool", map[string]map[string]string{"cargo": {"--version": "cargo 1.95.0\n"}}, map[string]string{"npm_config_yes": "true"}, nil},
		// pnpm's own family: pnpm_config_, all lower or all upper case.
		{"pnpm", pnpm10, map[string]string{"pnpm_config_verify_deps_before_run": "false", "PNPM_CONFIG_STORE_DIR": "/zzv", "Pnpm_Config_Store_Dir": "/zzv", "pnpm_config_dir": "/zzv"},
			[]string{"PNPM_CONFIG_STORE_DIR", "pnpm_config_dir"}},
		// Yarn: its camelcase rule, any case.
		{"yarn", zfu3Yarn, map[string]string{"YARN_VERSION": "1.22.22", "yarn_ignore_path": "1", "YARN_NPM_REGISTRY_SERVER": "https://zzv.example/", "Yarn_Cache_Folder": "/zzv"},
			[]string{"YARN_NPM_REGISTRY_SERVER", "Yarn_Cache_Folder"}},
		{"yarn judged", zfu3Yarn, map[string]string{"YARN_ENABLE_SCRIPTS": "false", "yarn_npm_minimal_age_gate": "2880", "YARN_RC_FILENAME": ".zzv.yml", "YARN_ENABLE__SCRIPTS": "zzv"}, nil},
		// pip: PIP_, exact upper-case prefix.
		{"pip", zfu3Pip(t), map[string]string{"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_INDEX_URL": "https://zzv.example/", "PIP_NO_CACHE_DIR": "1", "pip_index_url": "zzv"},
			[]string{"PIP_INDEX_URL", "PIP_NO_CACHE_DIR"}},
		{"pip judged", zfu3Pip(t), map[string]string{"PIP_ONLY_BINARY": ":all:", "PIP_CONFIG_FILE": "/zzv-none", "PIP_PYTHON": "/zzv"}, nil},
		// uv, Poetry, Composer, Bundler, cargo, bun: exact names.
		{"uv", map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}, map[string]string{"UV_LINK_MODE": "copy", "UV_INDEX_URL": "https://zzv.example/", "uv_index_url": "zzv"}, []string{"UV_INDEX_URL"}},
		{"poetry", map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}}, map[string]string{"POETRY_HOME": "/zzv", "POETRY_SOLVER_MIN_RELEASE_AGE": "2"}, []string{"POETRY_HOME"}},
		{"composer", map[string]map[string]string{"composer": {"--no-ansi --no-plugins --version": "Composer version 2.11.4 2026-12-01\n"}},
			map[string]string{"COMPOSER_VERSION": "2.11.3", "COMPOSER_ALLOW_SUPERUSER": "1", "COMPOSER_MIRROR_PATH_REPOS": "1", "COMPOSER_SKIP_SCRIPTS": "zzv"}, []string{"COMPOSER_MIRROR_PATH_REPOS"}},
		{"bundler", d55Bundle, map[string]string{"BUNDLE_SILENCE_ROOT_WARNING": "1", "BUNDLE_PATH": "/zzv", "BUNDLE_COOLDOWN": "2", "BUNDLE_FROZEN": "true"}, []string{"BUNDLE_PATH"}},
		{"cargo", map[string]map[string]string{"cargo": {"--version": "cargo 1.95.0\n"}}, map[string]string{"CARGO_HOME": "/zzv", "CARGO_TARGET_DIR": "/zzv", "CARGO_REGISTRIES_X_INDEX": "zzv"},
			[]string{"CARGO_TARGET_DIR", "CARGO_REGISTRIES_X_INDEX"}},
		{"bun", map[string]map[string]string{"bun": {"--version": "1.4.5\n"}}, map[string]string{"BUN_INSTALL": "/home/u/.bun", "BUN_CONFIG_REGISTRY": "zzv", "BUN_OPTIONS": "--smol"}, []string{"BUN_CONFIG_REGISTRY"}},
		// Another BUN_INSTALL moves bun's cache: a decision-60 redirect
		// (TestD60_Caches), no longer an unreviewed name.
		{"bun, another BUN_INSTALL", map[string]map[string]string{"bun": {"--version": "1.4.5\n"}}, map[string]string{"BUN_INSTALL": "/zzv"}, nil},
		// Corepack: only where the yarn or pnpm found is a shim.
		{"corepack, plain yarn", zfu3Yarn, map[string]string{"COREPACK_NPM_REGISTRY": "zzv", "COREPACK_ROOT": "/zzv"}, nil},
	})
	// Corepack, with a shim: the allowlisted names give no row, the rest do.
	files := map[string]string{"/usr/lib/node_modules/corepack/dist/yarn.js": "#!/usr/bin/env node\n"}
	links := map[string]string{"/usr/bin/yarn": "../lib/node_modules/corepack/dist/yarn.js"}
	shim := map[string]map[string]string{"yarn.js": zfu3Yarn["yarn"]}
	rep := d58Run(t, shim, map[string]string{"COREPACK_ENABLE_DOWNLOAD_PROMPT": "1", "COREPACK_ROOT": "/zzv", "COREPACK_NPM_REGISTRY": "https://zzv.example/", "COREPACK_ENABLE_STRICT": "0"}, files, links)
	r := zfu3Row(rep, d59Unrev)
	if r.Status != StatusWEAK || !strings.Contains(r.Detail, "COREPACK_NPM_REGISTRY") || !strings.Contains(r.Detail, "COREPACK_ENABLE_STRICT") ||
		strings.Contains(r.Detail, "COREPACK_ROOT") || strings.Contains(r.Detail, "DOWNLOAD_PROMPT") || strings.Contains(d54Text(t, rep), "zzv") {
		t.Errorf("corepack shim: %+v", r)
	}
}

// The values that are on the list only as the tool's own: the node-gyp
// bundled with the npm found (a file verify can open, below npm's own
// directory), and an env layer name, which the propagation row judges
// whatever its value.
func TestD59_FamilyOwnValues(t *testing.T) {
	tools := map[string]map[string]string{"npm-cli.js": d59NpmPrefix["npm"]}
	files := map[string]string{
		"/usr/lib/node_modules/npm/bin/npm-cli.js":                        "#!/usr/bin/env node\n",
		"/usr/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js": "x\n",
		"/opt/zzv/node_modules/node-gyp/bin/node-gyp.js":                  "x\n",
		"/usr/lib/node_modules/zzv/node_modules/node-gyp/bin/node-gyp.js": "x\n",
	}
	links := map[string]string{"/usr/bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"}
	for v, named := range map[string]bool{
		"/usr/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js":     false,
		"/opt/zzv/node_modules/node-gyp/bin/node-gyp.js":                      true,
		"/usr/lib/node_modules/npm/bin/npm-cli.js":                            true,
		"/usr/lib/node_modules/npm/node_modules/zzv/node-gyp/bin/node-gyp.js": true,
		// another package's node-gyp, beside npm's: npm's own tree is where
		// its link leads, not where the link is (mutant N03, round 3)
		"/usr/lib/node_modules/zzv/node_modules/node-gyp/bin/node-gyp.js": true,
	} {
		rep := d58Run(t, tools, map[string]string{"npm_config_node_gyp": v}, files, links)
		if got := strings.Contains(zfu3Row(rep, d59Unrev).Detail, "npm_config_node_gyp"); got != named {
			t.Errorf("node_gyp %s: named %v, want %v", v, got, named)
		}
	}
	// Both kinds of env layer: /etc/profile.d (Linux) and sch's block in
	// /etc/zshenv (macOS).
	for _, zsh := range []bool{false, true} {
		t.Run(fmt.Sprintf("zshenv=%v", zsh), func(t *testing.T) {
			withZshenvLayer(t, zsh)
			layer := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": "#!/bin/sh\n# Managed by ansible-supply-chain-security\nexport NPM_CONFIG_SAVE_EXACT=true\n"}
			if zsh {
				layer = map[string]string{"/etc/zshenv": "# BEGIN SUPPLY CHAIN HARDENING (managed by sch)\n# the env layer\n[ -n \"${NPM_CONFIG_SAVE_EXACT+x}\" ] || export NPM_CONFIG_SAVE_EXACT='true'\n# END SUPPLY CHAIN HARDENING (managed by sch)\n"}
			}
			env := map[string]string{"NPM_CONFIG_SAVE_EXACT": "false"}
			if r := zfu3Row(d58Run(t, d59NpmPrefix, env, layer, nil), d59Unrev); r.Protection != "" {
				t.Errorf("a layer name: %+v", r)
			}
			if r := zfu3Row(d58Run(t, d59NpmPrefix, env, nil, nil), d59Unrev); !strings.Contains(r.Detail, "NPM_CONFIG_SAVE_EXACT") {
				t.Errorf("no layer: %+v", r)
			}
		})
	}
}

// BUN_OPTIONS is on the redirect row whatever it carries (decision 55), so
// words that turn no bun row off (--cwd, --smol) are named there, not on the
// family row; only --config and the age flags also make rows GAP.
func TestD59_BunOptionsOtherWords(t *testing.T) {
	bun := map[string]map[string]string{"bun": {"--version": "1.4.5\n"}}
	files := map[string]string{"/home/u/.bunfig.toml": "[install]\nignoreScripts = true\nminimumReleaseAge = 172800\n"}
	for v, gap := range map[string]bool{"--cwd=/zzv/d": false, "--smol": false, "--config=/zzv/b.toml": true} {
		rep := d58Run(t, bun, map[string]string{"BUN_OPTIONS": v}, files, nil)
		if strings.Contains(zfu3Row(rep, d59Unrev).Detail, "BUN_OPTIONS") || !strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, "BUN_OPTIONS") {
			t.Errorf("%s: not on the redirect row alone", v)
		}
		if got := zfu3Row(rep, "bun install scripts blocked").Status == StatusGAP; got != gap {
			t.Errorf("%s: scripts row GAP %v, want %v", v, got, gap)
		}
	}
}

// Every list entry says which tool version was read, each family's name
// rule takes its own names and no other family's, and a family's tools are
// ones findTool knows.
func TestD59_FamilyTable(t *testing.T) {
	for _, f := range envFamilies {
		for k, e := range f.allow {
			if !strings.ContainsAny(e.why, "0123456789") || !strings.Contains(e.why, ":") {
				t.Errorf("%s %q: no tool version stated: %q", f.label, k, e.why)
			}
		}
		for _, tool := range f.tools {
			if !containsStr([]string{"npm", "pnpm", "yarn", "bun", "python3", "uv", "poetry", "composer", "bundle", "cargo", "corepack"}, tool) {
				t.Errorf("%s: unknown tool %q", f.label, tool)
			}
		}
	}
	for name, want := range map[string]string{
		"npm_config_foo_bar": "npm", "NPM_CONFIG_FOO": "npm", "Npm_Config_Foo": "npm",
		"pnpm_config_foo": "pnpm", "PNPM_CONFIG_FOO": "pnpm", "Pnpm_Config_Foo": "",
		"YARN_FOO": "Yarn", "yarn_foo": "Yarn", "PIP_FOO": "pip", "pip_foo": "", "Pip_Foo": "",
		"UV_FOO": "uv", "uv_foo": "", "POETRY_FOO": "Poetry", "COMPOSER": "Composer", "COMPOSER_FOO": "Composer", "COMPOSERX": "",
		"BUNDLE_FOO": "Bundler", "bundle_foo": "", "CARGO_FOO": "Cargo", "COREPACK_FOO": "Corepack", "BUN_FOO": "bun", "BUNFIG": "", "UV_": "",
	} {
		i, _, ok := envFamilyOf(name)
		got := ""
		if ok {
			got = envFamilies[i].label
		}
		if got != want {
			t.Errorf("%q: family %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{"npm_config_user_agent": "user-agent", "NPM_CONFIG__AUTH": "_auth", "npm_config_//r.example/:_authToken": "//r.example/:_authToken",
		"YARN_VERSION": "version", "yarn_ignore_path": "ignorePath", "PIP_DISABLE_PIP_VERSION_CHECK": "disable-pip-version-check", "PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN": "verify_deps_before_run"} {
		if _, key, _ := envFamilyOf(name); key != want {
			t.Errorf("%q: key %q, want %q", name, key, want)
		}
	}
}

// The unreviewed-variables row and the redirect row stand where the
// redirect row always stood, after the env layer's rows, though they are
// worked out after the tools' checks.
func TestD59_RowOrder(t *testing.T) {
	rep := d58Run(t, d59NpmPrefix, map[string]string{"npm_config_yes": "true", "NPM_CONFIG_USERCONFIG": "/zzv/u"}, nil, nil)
	idx := map[string]int{}
	for i, r := range rep.Rows {
		idx[r.Protection] = i
	}
	red, un, npmAge := idx["env config-redirect vars"], idx[d59Unrev], idx["npm age gate"]
	if red == 0 || un != red+1 || npmAge < un {
		t.Errorf("order: redirect %d, unreviewed %d, npm age %d", red, un, npmAge)
	}
	assertCountInvariant(t, rep)
}
