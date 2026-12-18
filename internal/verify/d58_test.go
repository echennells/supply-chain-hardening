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

// Review 2E-zshenv-followup2-4: ZFU2d-1 (decision 58: a session variable
// that makes a tool read a settings file verify does not read, measured to
// turn a gate off, makes that gate's rows GAP) and ZFU2d-2 (COREPACK_HOME
// counts only when the yarn or pnpm found is a Corepack shim). Each switch
// and each hold below was MEASURED in round 2E-zshenv-followup2-5 with the
// real tools (x5-explore.sh, x5-follow.sh; codeswitch.go lists them).
// Every path value carries "zzv", which no output may show.

// d58Run is d55Run with symbolic links (path -> target) and executable
// files (a body starting "#!").
func d58Run(t *testing.T, tools map[string]map[string]string, env, files, links map[string]string) Report {
	t.Helper()
	return d58RunWith(t, tools, env, files, links, nil)
}

// d58RunWith is d58Run with mod applied to the options first.
func d58RunWith(t *testing.T, tools map[string]map[string]string, env, files, links map[string]string, mod func(*Options)) Report {
	t.Helper()
	tr := testfs.New(t)
	dirs := []string{"/etc", "/usr", "/usr/bin", "/home", "/home/u", "/work", "/work/ws"}
	for _, p := range append(slices.Collect(maps.Keys(files)), slices.Collect(maps.Keys(links))...) {
		for d := filepath.Dir(p); d != "/" && !slices.Contains(dirs, d); d = filepath.Dir(d) {
			dirs = append(dirs, d)
		}
	}
	slices.SortFunc(dirs, func(a, b string) int { return strings.Count(a, "/") - strings.Count(b, "/") })
	tr.Dirs(dirs...)
	for name := range tools {
		if _, ok := links["/usr/bin/"+name]; !ok {
			tr.File("/usr/bin/"+name, "#!/bin/sh\n", 0, 0, 0o755)
		}
	}
	for p, body := range files {
		mode := uint32(0o644)
		if strings.HasPrefix(body, "#!") {
			mode = 0o755
		}
		tr.File(p, body, 0, 0, mode)
	}
	for p, target := range links {
		tr.Link(p, target, 0, 0)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := map[string]string{"PATH": "/usr/bin"}
	maps.Copy(e, env)
	opts := Options{
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			out, ok := tools[bin[strings.LastIndex(bin, "/")+1:]][testQueryArgs(tr.Root, args)]
			return out, ok
		},
	}
	if mod != nil {
		mod(&opts)
	}
	return Run(opts)
}

// has58 reports whether a row's detail gives a settings file as the reason:
// decision 58, bounded by decision 59.
func has58(detail string) bool {
	for _, w := range []string{"(decision 59)", "(decision 60)", "(decisions 55 and 59)", "(decisions 55 and 60)", "(decisions 59 and 60)", "(decisions 55, 59 and 60)"} {
		if strings.Contains(detail, w) {
			return true
		}
	}
	return false
}

// d58Case: with env in the session, each row in gap is a decision-58 GAP
// naming every one of names and keeping the tool's answer, and the redirect
// row names them; every other row of the test keeps the status it has
// without the switch (with a clean session where names is empty) and gives
// no decision-58 reason.
type d58Case struct {
	label string
	env   map[string]string
	gap   []string
	names []string
}

type d58Setup struct {
	tools        map[string]map[string]string
	files, links map[string]string
	rows         []string
	gapAtRest    bool // the tool by itself already reports a GAP
}

func d58Check(t *testing.T, s d58Setup, cases []d58Case) {
	t.Helper()
	base := d58Run(t, s.tools, nil, s.files, s.links)
	for _, p := range s.rows {
		r := zfu3Row(base, p)
		if r.Protection == "" || r.Status == StatusNA || (r.Status == StatusGAP) != s.gapAtRest || has58(r.Detail) {
			t.Fatalf("clean session: %q is %+v, want a tool answer with gapAtRest=%t", p, r, s.gapAtRest)
		}
	}
	for _, tc := range cases {
		rep := d58Run(t, s.tools, tc.env, s.files, s.links)
		if out := d54Text(t, rep); strings.Contains(out, "zzv") {
			t.Errorf("%s: a value is printed", tc.label)
		}
		// ctl: the same session without the switch named.
		envNo := maps.Clone(tc.env)
		for _, n := range tc.names {
			delete(envNo, n)
		}
		ctl := d58Run(t, s.tools, envNo, s.files, s.links)
		for _, p := range s.rows {
			// Decision 63.1: an unvouched variable makes an OK row WEAK
			// around the tool's own answer; pre631 takes the answer back.
			r, b, c := zfu3Row(rep, p), pre631(zfu3Row(base, p)), pre631(zfu3Row(ctl, p))
			if !slices.Contains(tc.gap, p) {
				// Held: as without the switch; named nothing: as a clean session.
				want := b
				if len(tc.names) > 0 {
					want = c
				}
				if pre631(r).Status != want.Status || has58(r.Detail) {
					t.Errorf("%s: %q is %+v, want %s", tc.label, p, r, want.Status)
				}
				continue
			}
			if r.Status != StatusGAP || !has58(r.Detail) || has58(c.Detail) || !strings.HasSuffix(r.Detail, "; the installed tool: "+c.Detail) {
				t.Errorf("%s: %q is %+v, want a decision-58 GAP keeping the tool's answer %q", tc.label, p, r, c.Detail)
			}
			for _, n := range tc.names {
				if !strings.Contains(r.Detail, n) {
					t.Errorf("%s: %q does not name %q: %s", tc.label, p, n, r.Detail)
				}
			}
		}
		// Round 8: a name held to WEAK (gap empty) is named on the redirect
		// row too.
		if len(tc.gap) > 0 || len(tc.names) > 0 {
			red := zfu3Row(rep, "env config-redirect vars")
			for _, n := range tc.names {
				if red.Status != StatusWEAK || !strings.Contains(red.Detail, n) {
					t.Errorf("%s: redirect row does not name %q: %+v", tc.label, n, red)
				}
			}
		}
	}
}

func d58PnpmAt(ver string) map[string]map[string]string {
	p := maps.Clone(d55Pnpm["pnpm"])
	p["--version"] = ver + "\n"
	return map[string]map[string]string{"pnpm": p}
}

var (
	d58PnpmTrio = map[string]string{"pnpm_config_minimum_release_age": "2880", "pnpm_config_minimum_release_age_strict": "true", "pnpm_config_minimum_release_age_exclude": "[]"}
	d58NpmFiles = map[string]string{"/work/zzv-g/npmrc": "minimum-release-age=0\n", "/work/zzv-p/etc/npmrc": "minimum-release-age=0\n"}
)

func d58With(a map[string]string, kv ...string) map[string]string {
	m := maps.Clone(a)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// ZFU2d-1: a session NPM_CONFIG_WORKSPACE_DIR or npm_config_workspace_dir
// (the only spellings pnpm 10.34.10 reads) makes pnpm read the
// pnpm-workspace.yaml there; its minimumReleaseAge: 0 let a young release in
// while verify said OK. npm_config_userconfig, npm_config_globalconfig and
// npm_config_prefix (prefix/etc/npmrc) make pnpm 10 read another npmrc:
// minimum-release-age=0 there let a young release in too. pnpm 10 reads no
// pnpm_config_ name, so the env layer's age trio holds nothing. Decision 59:
// NPM_CONFIG_IGNORE_SCRIPTS=true holds nothing either, as that npmrc can name
// a pnpmfile (review 2E-zshenv-followup2-5, ZFU2e-4a). CONTROL: on 8465114
// every pnpm row keeps its status.
func TestD58_Pnpm10ReadsAnotherFile(t *testing.T) {
	d58Check(t, d58Setup{tools: d58PnpmAt("10.34.10"), files: d58NpmFiles, rows: []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}}, []d58Case{
		{"NPM_CONFIG_WORKSPACE_DIR", map[string]string{"NPM_CONFIG_WORKSPACE_DIR": "/zzv/ws"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"NPM_CONFIG_WORKSPACE_DIR"}},
		{"npm_config_workspace_dir", map[string]string{"npm_config_workspace_dir": "/zzv/ws"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"npm_config_workspace_dir"}},
		{"workspace dir, trio set", d58With(d58PnpmTrio, "NPM_CONFIG_WORKSPACE_DIR", "/zzv/ws"), []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"NPM_CONFIG_WORKSPACE_DIR"}},
		{"workspace dir, ignore-scripts set", map[string]string{"NPM_CONFIG_WORKSPACE_DIR": "/zzv/ws", "NPM_CONFIG_IGNORE_SCRIPTS": "true"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"NPM_CONFIG_WORKSPACE_DIR"}},
		{"Npm_Config_Workspace_Dir", map[string]string{"Npm_Config_Workspace_Dir": "/zzv/ws"}, nil, nil},
		{"NPM_CONFIG_WORKSPACE__DIR", map[string]string{"NPM_CONFIG_WORKSPACE__DIR": "/zzv/ws"}, nil, nil},
		{"npm_config_workspace-dir", map[string]string{"npm_config_workspace-dir": "/zzv/ws"}, nil, nil},
		{"PNPM_CONFIG_WORKSPACE_DIR", map[string]string{"PNPM_CONFIG_WORKSPACE_DIR": "/zzv/ws"}, nil, nil},
		{"pnpm_config_workspace_dir", map[string]string{"pnpm_config_workspace_dir": "/zzv/ws"}, nil, nil},
		{"workspace dir empty", map[string]string{"NPM_CONFIG_WORKSPACE_DIR": ""}, nil, nil},
		{"NPM_CONFIG_USERCONFIG", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"NPM_CONFIG_USERCONFIG"}},
		{"Npm_Config_Userconfig", map[string]string{"Npm_Config_Userconfig": "/zzv/u"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"Npm_Config_Userconfig"}},
		{"userconfig, ignore-scripts set", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u", "NPM_CONFIG_IGNORE_SCRIPTS": "true"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"NPM_CONFIG_USERCONFIG"}},
		{"globalconfig", map[string]string{"npm_config_globalconfig": "/work/zzv-g/npmrc"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"npm_config_globalconfig"}},
		{"globalconfig, no such file", map[string]string{"npm_config_globalconfig": "/work/zzv-none/npmrc"}, nil, nil},
		{"globalconfig, relative", map[string]string{"npm_config_globalconfig": "zzv-g/npmrc"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"npm_config_globalconfig"}},
		{"prefix", map[string]string{"NPM_CONFIG_PREFIX": "/work/zzv-p"}, []string{"pnpm age gate", "pnpm lifecycle scripts blocked"}, []string{"NPM_CONFIG_PREFIX"}},
		{"prefix, no etc/npmrc", map[string]string{"NPM_CONFIG_PREFIX": "/work/zzv-g"}, nil, nil},
		{"pnpm_config_userconfig", map[string]string{"pnpm_config_userconfig": "/zzv/u", "pnpm_config_globalconfig": "/work/zzv-g/npmrc"}, nil, nil},
	})
}

// ZFU2d-1, pnpm 11.29.1 and 12.29.0: they read the workspace directory from
// all four exact names (PNPM_ and NPM_, upper and lower case). Its
// pnpm-workspace.yaml turned ignoreScripts and blockExoticSubdeps off (a
// postinstall ran, 12.29.0) under the env layer too. Decision 59: the age
// trio in the session holds nothing, as a .pnpmfile.cjs beside that yaml
// runs (ZFU2e-4c). They read no npm user or global config. CONTROL: on
// 8465114 every pnpm row keeps its status.
func TestD58_Pnpm11WorkspaceDir(t *testing.T) {
	all := []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}
	d58Check(t, d58Setup{tools: d58PnpmAt("11.29.1"), files: d58NpmFiles, rows: all}, []d58Case{
		{"PNPM_CONFIG_WORKSPACE_DIR", map[string]string{"PNPM_CONFIG_WORKSPACE_DIR": "/zzv/ws"}, all, []string{"PNPM_CONFIG_WORKSPACE_DIR"}},
		{"pnpm_config_workspace_dir", map[string]string{"pnpm_config_workspace_dir": "/zzv/ws"}, all, []string{"pnpm_config_workspace_dir"}},
		{"NPM_CONFIG_WORKSPACE_DIR", map[string]string{"NPM_CONFIG_WORKSPACE_DIR": "/zzv/ws"}, all, []string{"NPM_CONFIG_WORKSPACE_DIR"}},
		{"npm_config_workspace_dir", map[string]string{"npm_config_workspace_dir": "/zzv/ws"}, all, []string{"npm_config_workspace_dir"}},
		{"two names", map[string]string{"npm_config_workspace_dir": "/zzv/ws", "PNPM_CONFIG_WORKSPACE_DIR": "/zzv/ws2"}, all, []string{"npm_config_workspace_dir", "PNPM_CONFIG_WORKSPACE_DIR"}},
		{"trio set", d58With(d58PnpmTrio, "PNPM_CONFIG_WORKSPACE_DIR", "/zzv/ws"), all, []string{"PNPM_CONFIG_WORKSPACE_DIR"}},
		{"trio set, upper case", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE": "2880", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT": "true", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[]", "npm_config_workspace_dir": "/zzv/ws"}, all, []string{"npm_config_workspace_dir"}},
		{"no exclude", d58With(d58PnpmTrio, "pnpm_config_minimum_release_age_exclude", " ", "PNPM_CONFIG_WORKSPACE_DIR", "/zzv/ws"), all, []string{"PNPM_CONFIG_WORKSPACE_DIR"}},
		{"no strict", d58With(d58PnpmTrio, "pnpm_config_minimum_release_age_strict", "", "PNPM_CONFIG_WORKSPACE_DIR", "/zzv/ws"), all, []string{"PNPM_CONFIG_WORKSPACE_DIR"}},
		{"Pnpm_Config_Workspace_Dir", map[string]string{"Pnpm_Config_Workspace_Dir": "/zzv/ws"}, nil, nil},
		{"PNPM_CONFIG_WORKSPACE__DIR", map[string]string{"PNPM_CONFIG_WORKSPACE__DIR": "/zzv/ws"}, nil, nil},
		{"userconfig", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u"}, nil, nil},
		{"globalconfig", map[string]string{"npm_config_globalconfig": "/work/zzv-g/npmrc"}, nil, nil},
		{"prefix", map[string]string{"npm_config_prefix": "/work/zzv-p"}, nil, nil},
	})
}

var d58Npm = map[string]map[string]string{"npm": {
	"--version": "11.21.3\n",
	"config list --json --logs-dir=/dev/null/x --logs-max=0": `{"ignore-scripts":true,"min-release-age":2,"before":null}`,
	"config list --logs-dir=/dev/null/x --logs-max=0":        "ignore-scripts = true\nmin-release-age = 2\n",
}}

// npm 11.21.3 reads the user config npm_config_userconfig names (npm's
// name rule) instead of ~/.npmrc: a young release installed and a
// postinstall ran. Decision 59: the env layer's NPM_CONFIG_IGNORE_SCRIPTS and
// NPM_CONFIG_MIN_RELEASE_AGE hold nothing, as a min-release-age-exclude in
// that file let a young pin in (ZFU2e-4b); the same for another global
// config or prefix with an npmrc (ZFU2e-2). CONTROL: on 8465114 both npm
// rows keep their status where the env layer's two are set, and with a
// global config or prefix.
func TestD58_NpmUserconfig(t *testing.T) {
	rows := []string{"npm lifecycle scripts blocked", "npm age gate"}
	d58Check(t, d58Setup{tools: d58Npm, files: d58NpmFiles, rows: rows}, []d58Case{
		{"NPM_CONFIG_USERCONFIG", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u"}, rows, []string{"NPM_CONFIG_USERCONFIG"}},
		{"npm_config_userconfig", map[string]string{"npm_config_userconfig": "/zzv/u"}, rows, []string{"npm_config_userconfig"}},
		{"ignore-scripts set", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u", "NPM_CONFIG_IGNORE_SCRIPTS": "true"}, rows, []string{"NPM_CONFIG_USERCONFIG"}},
		{"age set", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}, rows, []string{"NPM_CONFIG_USERCONFIG"}},
		{"both set", map[string]string{"NPM_CONFIG_USERCONFIG": "/zzv/u", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "npm_config_min_release_age": "2"}, rows, []string{"NPM_CONFIG_USERCONFIG"}},
		{"globalconfig", map[string]string{"npm_config_globalconfig": "/work/zzv-g/npmrc"}, rows, []string{"npm_config_globalconfig"}},
		{"prefix", map[string]string{"NPM_CONFIG_PREFIX": "/work/zzv-p"}, rows, []string{"NPM_CONFIG_PREFIX"}},
		{"prefix, no etc/npmrc", map[string]string{"NPM_CONFIG_PREFIX": "/work/zzv-g"}, nil, nil},
	})
}

// yarn 4.19.0 reads project config files named by YARN_RC_FILENAME, in any
// case (it compares the lower-cased name), instead of .yarnrc.yml; one with
// npmMinimalAgeGate: 0 let a young release in, with the env layer too.
// CONTROL: on 8465114 both yarn rows keep their status.
func TestD58_YarnRcFilename(t *testing.T) {
	rows := []string{"yarn lifecycle scripts blocked", "yarn age gate"}
	d58Check(t, d58Setup{tools: zfu3Yarn, rows: rows}, []d58Case{
		{"YARN_RC_FILENAME", map[string]string{"YARN_RC_FILENAME": ".zzv.yml"}, rows, []string{"YARN_RC_FILENAME"}},
		{"yarn_rc_filename", map[string]string{"yarn_rc_filename": ".zzv.yml"}, rows, []string{"yarn_rc_filename"}},
		{"Yarn_Rc_FileName", map[string]string{"Yarn_Rc_FileName": ".zzv.yml"}, rows, []string{"Yarn_Rc_FileName"}},
		{"YARN_RC__FILENAME", map[string]string{"YARN_RC__FILENAME": ".zzv.yml"}, nil, nil},
		{"YARN_RCFILENAME", map[string]string{"YARN_RCFILENAME": ".zzv.yml"}, nil, nil},
		{"empty", map[string]string{"YARN_RC_FILENAME": ""}, nil, nil},
	})
	// A row both kinds of switch turn off gives both decisions.
	rep := d58Run(t, zfu3Yarn, map[string]string{"YARN_RC_FILENAME": ".zzv.yml", "YARN_PLUGINS": "/zzv/p.cjs"}, nil, nil)
	if r := zfu3Row(rep, "yarn age gate"); r.Status != StatusGAP || !strings.Contains(r.Detail, "(decisions 55 and 59)") ||
		!strings.Contains(r.Detail, "YARN_PLUGINS") || !strings.Contains(r.Detail, "YARN_RC_FILENAME") {
		t.Errorf("both: %+v", r)
	}
	rep = d58Run(t, zfu3Yarn, map[string]string{"YARN_PLUGINS": "/zzv/p.cjs"}, nil, nil)
	if r := zfu3Row(rep, "yarn age gate"); !strings.Contains(r.Detail, "(decision 55)") || has58(r.Detail) {
		t.Errorf("code only: %+v", r)
	}
}

// uv 0.13.15 reads the file UV_CONFIG_FILE names instead of uv.toml, or none
// with UV_NO_CONFIG, these exact names: an sdist then built where no-build
// had refused it, and UV_NO_BUILD=1 did not keep it refused. CONTROL: on
// 8465114 both uv rows keep their status.
func TestD58_UvConfigFile(t *testing.T) {
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	s := d58Setup{
		tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
		files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build = true\nexclude-newer = \"" + cut + "\"\n"},
		rows:  []string{"uv sdist builds blocked", "uv age gate"},
	}
	d58Check(t, s, []d58Case{
		{"UV_CONFIG_FILE", map[string]string{"UV_CONFIG_FILE": "/zzv/uv.toml"}, s.rows, []string{"UV_CONFIG_FILE"}},
		{"UV_NO_CONFIG=1", map[string]string{"UV_NO_CONFIG": "1"}, s.rows, []string{"UV_NO_CONFIG"}},
		{"UV_NO_CONFIG=true", map[string]string{"UV_NO_CONFIG": "true"}, s.rows, []string{"UV_NO_CONFIG"}},
		{"UV_CONFIG_FILE beside UV_NO_BUILD=1", map[string]string{"UV_CONFIG_FILE": "/zzv/uv.toml", "UV_NO_BUILD": "1"}, s.rows, []string{"UV_CONFIG_FILE"}},
		{"UV_NO_CONFIG=0", map[string]string{"UV_NO_CONFIG": "0"}, nil, nil},
		{"UV_NO_CONFIG=false", map[string]string{"UV_NO_CONFIG": "false"}, nil, nil},
		{"UV_NO_CONFIG blank", map[string]string{"UV_NO_CONFIG": " "}, nil, nil},
		{"uv_config_file", map[string]string{"uv_config_file": "/zzv/uv.toml", "Uv_No_Config": "1"}, nil, nil},
	})
}

// pip 26.3.1 reads the file PIP_CONFIG_FILE (this exact name) names last,
// and no file for /dev/null: an sdist then built and no cutoff was read
// back. Decision 59: PIP_UPLOADED_PRIOR_TO in the session holds nothing, as
// that file's python= runs pip under another interpreter (ZFU2e-6). A file
// that does not exist adds nothing. CONTROL: on 8465114 both pip rows keep
// their status.
func TestD58_PipConfigFile(t *testing.T) {
	s := d58Setup{tools: zfu3Pip(t), files: map[string]string{"/work/zzv-pip/pip.conf": "[install]\nonly-binary = :none:\n"},
		rows: []string{"pip native age gate", "pip source-build blocking"}}
	d58Check(t, s, []d58Case{
		{"/dev/null", map[string]string{"PIP_CONFIG_FILE": "/dev/null"}, s.rows, []string{"PIP_CONFIG_FILE"}},
		{"a file", map[string]string{"PIP_CONFIG_FILE": "/work/zzv-pip/pip.conf"}, s.rows, []string{"PIP_CONFIG_FILE"}},
		{"relative", map[string]string{"PIP_CONFIG_FILE": "zzv-pip.conf"}, s.rows, []string{"PIP_CONFIG_FILE"}},
		{"cutoff set", map[string]string{"PIP_CONFIG_FILE": "/dev/null", "PIP_UPLOADED_PRIOR_TO": "P3D"}, s.rows, []string{"PIP_CONFIG_FILE"}},
		{"no such file", map[string]string{"PIP_CONFIG_FILE": "/work/zzv-none/pip.conf"}, nil, nil},
		{"pip_config_file", map[string]string{"pip_config_file": "/dev/null", "PIP_Config_File": "/dev/null"}, nil, nil},
	})
}

// Poetry 2.5.3 reads config.toml in POETRY_CONFIG_DIR: min-release-age read
// back 0 from a lax file or an empty directory. Decision 59: the env layer's
// POETRY_SOLVER_MIN_RELEASE_AGE holds nothing (that file can exclude
// packages). Its own directory is no redirect. CONTROL: on 8465114 the row
// keeps its status.
func TestD58_PoetryConfigDir(t *testing.T) {
	s := d58Setup{tools: map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}},
		files: map[string]string{testPoetryDir() + "/config.toml": "[solver]\nmin-release-age = 2\n"},
		rows:  []string{"poetry publish-age gate"}}
	d58Check(t, s, []d58Case{
		{"POETRY_CONFIG_DIR", map[string]string{"POETRY_CONFIG_DIR": "/zzv/p"}, s.rows, []string{"POETRY_CONFIG_DIR"}},
		{"age set", map[string]string{"POETRY_CONFIG_DIR": "/zzv/p", "POETRY_SOLVER_MIN_RELEASE_AGE": "2"}, s.rows, []string{"POETRY_CONFIG_DIR"}},
		{"its own directory", map[string]string{"POETRY_CONFIG_DIR": testPoetryDir()}, nil, nil},
		{"poetry_config_dir", map[string]string{"poetry_config_dir": "/zzv/p", "POETRY_HOME": "/zzv/h"}, nil, nil},
	})
}

// Composer 2.11.4 reads config.json in COMPOSER_HOME, which verify's global
// config read does not follow: cooldown 0, allow-plugins true and
// block-insecure false read back, with the env layer too. COMPOSER names the
// project composer.json, whose config read back the same from outside its
// directory. CONTROL: on 8465114 every composer row keeps its status.
func TestD58_ComposerHome(t *testing.T) {
	comp := map[string]map[string]string{"composer": {
		"--no-ansi --no-plugins --version":                                          "Composer version 2.11.4 2026-12-01\n",
		"--no-ansi --no-plugins config --list --file /home/u/.composer/config.json": "[audit.block-insecure] true\n[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n",
	}}
	s := d58Setup{tools: comp, files: map[string]string{"/home/u/.composer/config.json": `{"config":{"policy":{"cooldown":{"period":172800,"block":true}}}}`},
		rows: []string{"composer config in effect", "composer plugin execution blocked", "composer audit blocking", "composer publish-age gate"}}
	d58Check(t, s, []d58Case{
		{"COMPOSER_HOME", map[string]string{"COMPOSER_HOME": "/zzv/c"}, s.rows, []string{"COMPOSER_HOME"}},
		{"COMPOSER", map[string]string{"COMPOSER": "/zzv/c/composer.json"}, s.rows[1:], []string{"COMPOSER"}},
		{"composer_home", map[string]string{"composer_home": "/zzv/c", "Composer": "/zzv/c.json"}, nil, nil},
	})
}

// Bundler 4.1.2 reads the user config BUNDLE_USER_CONFIG names, or
// BUNDLE_USER_HOME/config, instead of ~/.bundle/config: frozen false and
// cooldown 0. Decision 59: BUNDLE_FROZEN and BUNDLE_COOLDOWN in the session
// hold nothing; ~/.bundle itself is no redirect. An app config, at
// BUNDLE_APP_CONFIG or beside BUNDLE_GEMFILE, outranked them both; it counts
// while it may exist. CONTROL: on 8465114 both bundler rows keep their
// status where the session sets both.
func TestD58_BundlerConfig(t *testing.T) {
	s := d58Setup{tools: d55Bundle, rows: []string{"bundler publish-age gate", "bundler lockfile pinning"}, files: map[string]string{
		"/home/u/.bundle/config":       d55BundleConfig,
		"/work/zzv-bac/config":         "---\nBUNDLE_FROZEN: \"false\"\n",
		"/work/zzv-app/.bundle/config": "---\nBUNDLE_COOLDOWN: \"0\"\n",
		"/work/zzv-bare/Gemfile":       "source \"https://rubygems.org\"\n",
	}}
	held := map[string]string{"BUNDLE_FROZEN": "true", "BUNDLE_COOLDOWN": "2"}
	d58Check(t, s, []d58Case{
		{"BUNDLE_USER_CONFIG", map[string]string{"BUNDLE_USER_CONFIG": "/zzv/b"}, s.rows, []string{"BUNDLE_USER_CONFIG"}},
		{"BUNDLE_USER_HOME", map[string]string{"BUNDLE_USER_HOME": "/zzv/h"}, s.rows, []string{"BUNDLE_USER_HOME"}},
		{"user config, frozen set", map[string]string{"BUNDLE_USER_CONFIG": "/zzv/b", "BUNDLE_FROZEN": "true"}, s.rows, []string{"BUNDLE_USER_CONFIG"}},
		{"user config, frozen f", map[string]string{"BUNDLE_USER_CONFIG": "/zzv/b", "BUNDLE_FROZEN": "f"}, s.rows, []string{"BUNDLE_USER_CONFIG"}},
		{"user config, cooldown set", map[string]string{"BUNDLE_USER_HOME": "/zzv/h", "BUNDLE_COOLDOWN": "2"}, s.rows, []string{"BUNDLE_USER_HOME"}},
		{"user config, both set", d58With(held, "BUNDLE_USER_CONFIG", "/zzv/b"), s.rows, []string{"BUNDLE_USER_CONFIG"}},
		{"its own user config", map[string]string{"BUNDLE_USER_CONFIG": "/home/u/.bundle/config", "BUNDLE_USER_HOME": "/home/u/.bundle/"}, nil, nil},
		{"BUNDLE_APP_CONFIG", d58With(held, "BUNDLE_APP_CONFIG", "/work/zzv-bac"), s.rows, []string{"BUNDLE_APP_CONFIG"}},
		{"BUNDLE_APP_CONFIG relative", map[string]string{"BUNDLE_APP_CONFIG": "zzv-bac"}, s.rows, []string{"BUNDLE_APP_CONFIG"}},
		{"BUNDLE_APP_CONFIG, no config", map[string]string{"BUNDLE_APP_CONFIG": "/work/zzv-app"}, nil, nil},
		{"BUNDLE_GEMFILE", d58With(held, "BUNDLE_GEMFILE", "/work/zzv-app/Gemfile"), s.rows, []string{"BUNDLE_GEMFILE"}},
		{"BUNDLE_GEMFILE, no app config", map[string]string{"BUNDLE_GEMFILE": "/work/zzv-bare/Gemfile"}, nil, nil},
		{"BUNDLE_GEMFILE beside BUNDLE_APP_CONFIG", map[string]string{"BUNDLE_GEMFILE": "/work/zzv-app/Gemfile", "BUNDLE_APP_CONFIG": "/work/zzv-bare"}, nil, nil},
		{"bundle_user_config", map[string]string{"bundle_user_config": "/zzv/b", "Bundle_App_Config": "zzv-bac"}, nil, nil},
	})
}

// go 1.25.14 reads the env file GOENV names instead of its own: GONOSUMDB=*
// and GOPRIVATE=* there held beside the env layer's empty exports. Decision
// 59: GOENV=off, or a file that is not there, reads none, and GOTOOLCHAIN in
// the session holds nothing; go's own file is no redirect. CONTROL: on
// 8465114 both go rows keep their status where GOTOOLCHAIN is set.
func TestD58_GoEnv(t *testing.T) {
	s := d58Setup{tools: map[string]map[string]string{"go": {
		"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut,
	}}, files: map[string]string{"/work/zzv-go/env": "GONOSUMDB=*\n"}, links: map[string]string{"/work/zzv-loop": "zzv-loop"},
		rows: []string{"go checksum verification", "go toolchain switching"}}
	d58Check(t, s, []d58Case{
		{"GOENV", map[string]string{"GOENV": "/work/zzv-go/env"}, s.rows, []string{"GOENV"}},
		{"GOENV, toolchain set", map[string]string{"GOENV": "/work/zzv-go/env", "GOTOOLCHAIN": "local"}, s.rows, []string{"GOENV"}},
		{"GOENV=off", map[string]string{"GOENV": "off"}, s.rows, []string{"GOENV"}},
		{"GOENV, no such file", map[string]string{"GOENV": "/work/zzv-none/env"}, s.rows, []string{"GOENV"}},
		{"GOENV, a path that cannot be examined", map[string]string{"GOENV": "/work/zzv-loop"}, s.rows, []string{"GOENV"}},
		{"GOENV=off, toolchain set", map[string]string{"GOENV": "off", "GOTOOLCHAIN": "local"}, s.rows, []string{"GOENV"}},
		{"go's own file", map[string]string{"GOENV": map[bool]string{false: "/home/u/.config/go/env", true: "/home/u/Library/Application Support/go/env"}[goosDarwin]}, nil, nil},
		{"goenv", map[string]string{"goenv": "/work/zzv-go/env"}, nil, nil},
	})
}

// bun 1.4.5 takes BUN_OPTIONS (this exact name) as arguments: --config=<file>
// (quoted too) let a young release in, and a postinstall ran
// (NPM_CONFIG_IGNORE_SCRIPTS=true holds nothing, decision 59); --minimum-release-age=0 and
// --minimum-release-age-excludes=<pkg> let a young release in. The separate
// forms "--config <f>" and "-c <f>" are taken too (decision 58 names -c);
// "-c=<f>", "-c<f>", --cwd and --smol are not. CONTROL: on 8465114 both
// bun rows keep their status.
func TestD58_BunOptions(t *testing.T) {
	s := d58Setup{tools: map[string]map[string]string{"bun": {"--version": "1.4.5\n"}},
		files: map[string]string{"/home/u/.bunfig.toml": "[install]\nignoreScripts = true\nminimumReleaseAge = 172800\n"},
		rows:  []string{"bun install scripts blocked", "bun install age gate"}}
	both, age := s.rows, s.rows[1:]
	opt := func(v string, kv ...string) map[string]string {
		return d58With(map[string]string{"BUN_OPTIONS": v}, kv...)
	}
	d58Check(t, s, []d58Case{
		{"--config=", opt("--config=/zzv/b.toml"), both, []string{"BUN_OPTIONS"}},
		{"quoted, after another", opt(`--smol "--config=/zzv/b.toml"`), both, []string{"BUN_OPTIONS"}},
		{"--config <f>", opt("--config /zzv/b.toml"), both, []string{"BUN_OPTIONS"}},
		{"-c <f>", opt("-c /zzv/b.toml"), both, []string{"BUN_OPTIONS"}},
		{"scripts set", opt("--config=/zzv/b.toml", "NPM_CONFIG_IGNORE_SCRIPTS", "true"), both, []string{"BUN_OPTIONS"}},
		{"scripts not held by false", opt("--config=/zzv/b.toml", "NPM_CONFIG_IGNORE_SCRIPTS", "false"), both, []string{"BUN_OPTIONS"}},
		{"--minimum-release-age=0", opt("--minimum-release-age=0"), age, []string{"BUN_OPTIONS"}},
		{"--minimum-release-age-excludes=", opt("--minimum-release-age-excludes=zzv-pkg"), age, []string{"BUN_OPTIONS"}},
		{"--smol", opt("--smol"), nil, nil},
		{"-c=<f>", opt("-c=/zzv/b.toml"), nil, nil},
		{"-c<f>", opt("-c/zzv/b.toml"), nil, nil},
		{"--cwd", opt("--cwd=/zzv/d"), nil, nil},
		{"bun_options", map[string]string{"bun_options": "--config=/zzv/b.toml"}, nil, nil},
	})
}

// ZFU2d-2: COREPACK_HOME changes what runs only where the yarn or pnpm found
// is a Corepack shim (corepack's dist/yarn.js or pnpm.js, which `corepack
// enable` links, or its shims/); a yarn installed on its own stayed
// hardened (MEASURED by review 2E-zshenv-followup2-4). CONTROL: on 8465114
// the plain yarn's and pnpm's rows are a GAP with COREPACK_HOME set.
func TestD58_CorepackHomeOnlyForAShim(t *testing.T) {
	yarnRows := []string{"yarn lifecycle scripts blocked", "yarn age gate"}
	pnpmRows := []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}
	env := map[string]string{"COREPACK_HOME": "/zzv/cp"}
	for _, tc := range []struct {
		label        string
		tools        map[string]map[string]string
		files, links map[string]string
		rows         []string
		gap          bool
	}{
		{"corepack enable, yarn", map[string]map[string]string{"yarn.js": zfu3Yarn["yarn"]},
			map[string]string{"/usr/lib/node_modules/corepack/dist/yarn.js": "#!/usr/bin/env node\n"},
			map[string]string{"/usr/bin/yarn": "../lib/node_modules/corepack/dist/yarn.js"}, yarnRows, true},
		{"corepack shims, yarn", map[string]map[string]string{"yarn": zfu3Yarn["yarn"]},
			map[string]string{"/usr/lib/node_modules/corepack/shims/yarn": "#!/bin/sh\n"},
			map[string]string{"/usr/bin/yarn": "/usr/lib/node_modules/corepack/shims/yarn"}, yarnRows, true},
		{"corepack enable, pnpm", map[string]map[string]string{"pnpm.js": d55Pnpm["pnpm"]},
			map[string]string{"/usr/lib/node_modules/corepack/dist/pnpm.js": "#!/usr/bin/env node\n"},
			map[string]string{"/usr/bin/pnpm": "../lib/node_modules/corepack/dist/pnpm.js"}, pnpmRows, true},
		{"plain yarn", zfu3Yarn, nil, nil, yarnRows, false},
		{"plain pnpm", d55Pnpm, nil, nil, pnpmRows, false},
		{"npm -g yarn", map[string]map[string]string{"yarn.js": zfu3Yarn["yarn"]},
			map[string]string{"/usr/lib/node_modules/yarn/bin/yarn.js": "#!/usr/bin/env node\n"},
			map[string]string{"/usr/bin/yarn": "../lib/node_modules/yarn/bin/yarn.js"}, yarnRows, false},
		{"a dist that is not corepack's", map[string]map[string]string{"yarn.js": zfu3Yarn["yarn"]},
			map[string]string{"/usr/lib/node_modules/other/dist/yarn.js": "#!/usr/bin/env node\n"},
			map[string]string{"/usr/bin/yarn": "../lib/node_modules/other/dist/yarn.js"}, yarnRows, false},
		{"corepack's own command", map[string]map[string]string{"corepack.js": zfu3Yarn["yarn"]},
			map[string]string{"/usr/lib/node_modules/corepack/dist/corepack.js": "#!/usr/bin/env node\n"},
			map[string]string{"/usr/bin/yarn": "../lib/node_modules/corepack/dist/corepack.js"}, yarnRows, false},
	} {
		base := d58Run(t, tc.tools, nil, tc.files, tc.links)
		rep := d58Run(t, tc.tools, env, tc.files, tc.links)
		for _, p := range tc.rows {
			b, r := zfu3Row(base, p), zfu3Row(rep, p)
			if b.Status != StatusOK {
				t.Fatalf("%s: clean %q is %+v", tc.label, p, b)
			}
			if got := r.Status == StatusGAP && strings.Contains(r.Detail, "COREPACK_HOME") && strings.Contains(r.Detail, "(decision 55)"); got != tc.gap {
				t.Errorf("%s: %q is %+v, want a GAP %v", tc.label, p, r, tc.gap)
			}
		}
		if out := d54Text(t, rep); strings.Contains(out, "zzv") {
			t.Errorf("%s: value printed", tc.label)
		}
	}
	// Decision 60 (ZFU2f-2): `corepack enable npm` makes npm and npx shims.
	if !corepackShim("/opt/node/lib/node_modules/corepack/dist/pnpm.js") || !corepackShim("/opt/node/lib/node_modules/corepack/dist/npm.js") ||
		!corepackShim("/x/corepack/shims/npx") || corepackShim("/opt/node/lib/node_modules/npm/bin/npm-cli.js") ||
		corepackShim("/usr/bin/yarn") || !corepackShim("/x/corepack/shims/pnpx") || corepackShim("/x/corepack/bin/yarn") {
		t.Error("corepackShim")
	}
}

// A decision-58 GAP counts as a config GAP, a tool not installed keeps its
// N/A rows, and the redirect row names a switch whatever the tool; a file
// that cannot exist is named nowhere. CONTROL: on 8465114 the counts do not
// move.
func TestD58_CountsAndNA(t *testing.T) {
	env := map[string]string{"YARN_RC_FILENAME": ".zzv.yml"}
	base, rep := d58Run(t, zfu3Yarn, nil, nil, nil), d58Run(t, zfu3Yarn, env, nil, nil)
	bc, bt := base.GapCounts()
	if rc, rt := rep.GapCounts(); rc != bc+2 || rt != bt || rep.ExitCode(false, "config") != 1 {
		t.Errorf("gap counts: clean %d+%d, switch %d+%d", bc, bt, rc, rt)
	}
	assertCountInvariant(t, rep)
	none := d58Run(t, zfu3Pip(t), map[string]string{"NPM_CONFIG_WORKSPACE_DIR": "/zzv/ws", "GOENV": "off", "COMPOSER_HOME": "/zzv/c", "NPM_CONFIG_PREFIX": "/zzv-none"}, nil, nil)
	for _, p := range []string{"pnpm age gate", "go toolchain switching", "composer publish-age gate"} {
		if r := zfu3Row(none, p); r.Status != StatusNA {
			t.Errorf("%q without the tool: %+v", p, r)
		}
	}
	r := zfu3Row(none, "env config-redirect vars")
	for _, n := range []string{"NPM_CONFIG_WORKSPACE_DIR", "GOENV", "COMPOSER_HOME"} {
		if !strings.Contains(r.Detail, n) {
			t.Errorf("redirect row does not name %s: %+v", n, r)
		}
	}
	if strings.Contains(r.Detail, "NPM_CONFIG_PREFIX") {
		t.Errorf("redirect row names a prefix with no npmrc: %+v", r)
	}
}

// A pnpm that reports no version may be any release: each workspace-dir
// spelling and pnpm 10's npm config files count (the safe side), and the
// rows, already a GAP, give decision 58 too. CONTROL: on 8465114 neither
// row names a switch.
func TestD58_PnpmVersionUnknown(t *testing.T) {
	tools := map[string]map[string]string{"pnpm": {"--version": "not a version\n"}}
	for _, env := range []map[string]string{
		{"PNPM_CONFIG_WORKSPACE_DIR": "/zzv/ws"},
		{"npm_config_workspace_dir": "/zzv/ws"},
		{"NPM_CONFIG_USERCONFIG": "/zzv/u"},
		{"npm_config_globalconfig": "/work/zzv-g/npmrc"},
	} {
		rep := d58Run(t, tools, env, d58NpmFiles, nil)
		for _, p := range []string{"pnpm age gate", "pnpm lifecycle scripts blocked"} {
			if r := zfu3Row(rep, p); r.Status != StatusGAP || !strings.Contains(r.Detail, "pnpm --version returned no version") {
				t.Errorf("%v: %q is %+v", env, p, r)
			} else if !has58(r.Detail) {
				t.Errorf("%v: %q gives no decision 59: %s", env, p, r.Detail)
			}
		}
	}
}
