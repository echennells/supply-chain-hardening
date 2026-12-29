//go:build linux || darwin || windows

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// Round 2E-zshenv-followup2-8: decision 64 (nothing silent) and review 7's
// ZFU2g-1..12. Every value carries "zzv", which no output may show.
// CONTROL: each test fails on 890fd24, except where its comment says it
// passes on both (round-8 notes).

const d64Redirect = "env config-redirect vars"
const d64Selectors = "env version-manager selectors"

// d64Case: with env (and files, links) in the session, row names each of
// named and none of unnamed; row "" with no named means neither the
// redirect nor the selector row names unnamed.
type d64Case struct {
	label        string
	tools        map[string]map[string]string
	env          map[string]string
	files, links map[string]string
	row          string
	named        []string
	unnamed      []string
	detail       string // a phrase the row must carry, if any
}

func d64Check(t *testing.T, cases []d64Case) {
	t.Helper()
	for _, tc := range cases {
		rep := d58Run(t, tc.tools, tc.env, tc.files, tc.links)
		rows := []string{tc.row}
		if tc.row == "" {
			rows = []string{d64Redirect, d64Selectors}
		}
		for _, row := range rows {
			r := zfu3Row(rep, row)
			for _, n := range tc.named {
				if !invNames(r.Detail, n) {
					t.Errorf("%s: %q does not name %s: %+v", tc.label, row, n, r)
				}
			}
			if len(tc.named) > 0 && r.Status != StatusWEAK {
				t.Errorf("%s: %q is %s, want WEAK", tc.label, row, r.Status)
			}
			for _, n := range tc.unnamed {
				if invNames(r.Detail, n) {
					t.Errorf("%s: %q names %s: %+v", tc.label, row, n, r)
				}
			}
			if tc.detail != "" && !strings.Contains(r.Detail, tc.detail) {
				t.Errorf("%s: %q lacks %q: %+v", tc.label, row, tc.detail, r)
			}
			if strings.Contains(r.Detail, "zzv") {
				t.Errorf("%s: %q shows a value: %+v", tc.label, row, r)
			}
		}
	}
}

func d64Shim(dir, tool string) (map[string]string, map[string]string) {
	return map[string]string{dir + "/" + tool: "#!/bin/sh\n"}, map[string]string{"PATH": dir + ":/usr/bin"}
}

func d64Env(base map[string]string, kv ...string) map[string]string {
	e := map[string]string{}
	for k, v := range base {
		e[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		e[kv[i]] = kv[i+1]
	}
	return e
}

// ZFU2g-1, decision 64: a version manager's selector, set while the tool
// verify found is that manager's shim, is named on a WEAK row of its own
// (review 7 MEASURED NODENV_VERSION running npm 11.9.0 and PYENV_VERSION
// pip 24.3.1 while verify said OK). The row says verify asked the release
// the manager picks by default. Set elsewhere, or at its default, it is not.
func TestD64_VersionSelectors(t *testing.T) {
	testfs.NotOnWindows(t, "the managers have other folders there and .cmd files for shims")
	npmShim, npmPath := d64Shim("/home/u/.nodenv/shims", "npm")
	pyShim, pyPath := d64Shim("/home/u/.pyenv/shims", "python3")
	rbShim, rbPath := d64Shim("/home/u/.rbenv/shims", "bundle")
	rbShim["/home/u/.bundle/config"] = d55BundleConfig
	asdfShim, asdfPath := d64Shim("/home/u/.asdf/shims", "npm")
	miseShim, misePath := d64Shim("/home/u/.local/share/mise/shims", "npm")
	voltaShim, voltaPath := d64Shim("/home/u/.volta/bin", "npm")
	movedShim, movedPath := d64Shim("/opt/zzv-nodenv/shims", "npm")
	rootBin, rootBinPath := d64Shim("/home/u/.nodenv/bin", "npm")
	const says = "verify asked each shim without them, so that tool's rows describe the release the manager picks by default"
	d64Check(t, []d64Case{
		{label: "nodenv", tools: d59NpmPrefix, env: d64Env(npmPath, "NODENV_VERSION", "zzv-11.9.0"), files: npmShim, row: d64Selectors,
			named: []string{"NODENV_VERSION"}, detail: "(nodenv shim: npm)"},
		{label: "nodenv says what it asked", tools: d59NpmPrefix, env: d64Env(npmPath, "NODENV_DIR", "/work/zzv"), files: npmShim, row: d64Selectors,
			named: []string{"NODENV_DIR"}, detail: says},
		{label: "pyenv", tools: zfu3Pip(t), env: d64Env(pyPath, "PYENV_VERSION", "zzv-24.3.1", "PYENV_HOOK_PATH", "/work/zzv"), files: pyShim, row: d64Selectors,
			named: []string{"PYENV_VERSION", "PYENV_HOOK_PATH"}, detail: "(pyenv shim: python3)"},
		{label: "rbenv", tools: d55Bundle, env: d64Env(rbPath, "RBENV_VERSION", "zzv"), files: rbShim, row: d64Selectors, named: []string{"RBENV_VERSION"}},
		{label: "asdf", tools: d59NpmPrefix, env: d64Env(asdfPath, "ASDF_NODEJS_VERSION", "zzv", "ASDF_DATA_DIR", "/work/zzv-a"), files: asdfShim, row: d64Selectors,
			named: []string{"ASDF_NODEJS_VERSION", "ASDF_DATA_DIR"}},
		{label: "asdf at its default", tools: d59NpmPrefix, env: d64Env(asdfPath, "ASDF_DATA_DIR", "/home/u/.asdf"), files: asdfShim, unnamed: []string{"ASDF_DATA_DIR"}},
		{label: "mise", tools: d59NpmPrefix, env: d64Env(misePath, "MISE_NODE_VERSION", "zzv", "MISE_DATA_DIR", "/work/zzv-m", "MISE_ENV", "zzv"), files: miseShim, row: d64Selectors,
			named: []string{"MISE_NODE_VERSION", "MISE_DATA_DIR", "MISE_ENV"}},
		{label: "mise activate's own", tools: d59NpmPrefix, env: d64Env(misePath, "MISE_SHELL", "bash"), files: miseShim, unnamed: []string{"MISE_SHELL"}},
		{label: "volta", tools: d59NpmPrefix, env: d64Env(voltaPath, "VOLTA_HOME", "/work/zzv-v"), files: voltaShim, row: d64Selectors, named: []string{"VOLTA_HOME"}},
		{label: "volta at its default", tools: d59NpmPrefix, env: d64Env(voltaPath, "VOLTA_HOME", "/home/u/.volta"), files: voltaShim, unnamed: []string{"VOLTA_HOME"}},
		{label: "a moved root", tools: d59NpmPrefix, env: d64Env(movedPath, "NODENV_ROOT", "/opt/zzv-nodenv", "NODENV_VERSION", "zzv"), files: movedShim, row: d64Selectors, named: []string{"NODENV_VERSION"}},
		{label: "in the manager's root, not its shims", tools: d59NpmPrefix, env: d64Env(rootBinPath, "NODENV_VERSION", "zzv"), files: rootBin, unnamed: []string{"NODENV_VERSION"}},
		{label: "npm not a shim", tools: d59NpmPrefix, env: map[string]string{"NODENV_VERSION": "zzv", "PYENV_VERSION": "zzv"}, unnamed: []string{"NODENV_VERSION", "PYENV_VERSION"}},
		{label: "another manager's selector", tools: d59NpmPrefix, env: d64Env(npmPath, "PYENV_VERSION", "zzv"), files: npmShim, unnamed: []string{"PYENV_VERSION"}},
	})
	// A tool found through a link into the shim directory counts too.
	rep := d58Run(t, d59NpmPrefix, map[string]string{"NODENV_VERSION": "zzv"}, npmShim, map[string]string{"/usr/bin/npm": "/home/u/.nodenv/shims/npm"})
	if r := zfu3Row(rep, d64Selectors); !invNames(r.Detail, "NODENV_VERSION") {
		t.Errorf("linked shim: %+v", r)
	}
}

// ZFU2g-12, ZFU2g-8: node's compile cache runs compiled code whose source
// hash matches, from NODE_COMPILE_CACHE or, by default, under os.tmpdir()
// (TMPDIR, else TMP, else TEMP; MEASURED in node 24.22.3). Named where npm,
// yarn, a pnpm before 12 or a Corepack shim is found; /tmp and macOS's
// per-user temporary directory are no redirect.
func TestD64_NodeCompileCache(t *testing.T) {
	testfs.NotOnWindows(t, "the account's folder for temporary files is another one there (TestWindowsVariables)")
	d64Check(t, []d64Case{
		{label: "NODE_COMPILE_CACHE", tools: d59NpmPrefix, env: map[string]string{"NODE_COMPILE_CACHE": "/work/zzv"}, row: d64Redirect, named: []string{"NODE_COMPILE_CACHE"}},
		{label: "TMPDIR, npm", tools: d59NpmPrefix, env: map[string]string{"TMPDIR": "/work/zzv"}, row: d64Redirect, named: []string{"TMPDIR"}},
		{label: "TMP where TMPDIR is empty", tools: d59NpmPrefix, env: map[string]string{"TMPDIR": "", "TMP": "/work/zzv"}, row: d64Redirect, named: []string{"TMP"}},
		{label: "TEMP", tools: zfu3Yarn, env: map[string]string{"TEMP": "zzv-rel"}, row: d64Redirect, named: []string{"TEMP"}},
		{label: "TMPDIR /tmp", tools: d59NpmPrefix, env: map[string]string{"TMPDIR": "/tmp"}, unnamed: []string{"TMPDIR"}},
		{label: "TMPDIR /tmp/", tools: d59NpmPrefix, env: map[string]string{"TMPDIR": "/tmp/"}, unnamed: []string{"TMPDIR"}},
		{label: "macOS's own", tools: d59NpmPrefix, env: map[string]string{"TMPDIR": "/var/folders/zz/zzvx/T/"}, unnamed: map[bool][]string{true: {"TMPDIR"}}[goosDarwin]},
		{label: "TMP behind TMPDIR /tmp", tools: d59NpmPrefix, env: map[string]string{"TMPDIR": "/tmp", "TMP": "/work/zzv"}, unnamed: []string{"TMP", "TMPDIR"}},
		{label: "pnpm 11", tools: d59Pnpm("11.29.1"), env: map[string]string{"TMPDIR": "/work/zzv"}, row: d64Redirect, named: []string{"TMPDIR"}},
		{label: "pnpm 12 only", tools: d59Pnpm("12.29.0"), env: map[string]string{"TMPDIR": "/work/zzv"}, unnamed: []string{"TMPDIR"}},
		{label: "a Corepack pnpm shim", tools: d60PnpmShim.tools, files: d60PnpmShim.files, links: d60PnpmShim.links, env: map[string]string{"TMPDIR": "/work/zzv"}, row: d64Redirect, named: []string{"TMPDIR"}},
		{label: "a Corepack shim running pnpm 12", tools: map[string]map[string]string{"pnpm.js": d59Pnpm("12.29.0")["pnpm"]}, files: d60PnpmShim.files, links: d60PnpmShim.links, env: map[string]string{"TMPDIR": "/work/zzv"}, row: d64Redirect, named: []string{"TMPDIR"}},
		{label: "no node tool", tools: map[string]map[string]string{"cargo": {"--version": "cargo 1.100.1\n"}}, env: map[string]string{"TMPDIR": "/work/zzv"}, unnamed: []string{"TMPDIR"}},
	})
}

// Decision 64: go's module and build caches, pnpm 10 and 11's home, uv's and
// Poetry's data directories, the Python a session picks: WEAK, named, where
// they are not the tool's default, and only while that tool is found. The
// golang images' GOPATH=/go is named.
func TestD64_Locations(t *testing.T) {
	testfs.NotOnWindows(t, "the tools ask Windows for these folders and not the XDG variables")
	gotool := map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}
	poetry := map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}}
	uv := map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}
	cases := []d64Case{
		{label: "GOMODCACHE", tools: gotool, env: map[string]string{"GOMODCACHE": "/work/zzv"}, row: d64Redirect, named: []string{"GOMODCACHE"}},
		{label: "GOPATH, golang image", tools: gotool, env: map[string]string{"GOPATH": "/go"}, row: d64Redirect, named: []string{"GOPATH"}},
		{label: "GOPATH its default", tools: gotool, env: map[string]string{"GOPATH": "/home/u/go"}, unnamed: []string{"GOPATH"}},
		{label: "GOMODCACHE under GOPATH's default", tools: gotool, env: map[string]string{"GOMODCACHE": "/home/u/go/pkg/mod"}, unnamed: []string{"GOMODCACHE"}},
		{label: "GOCACHE", tools: gotool, env: map[string]string{"GOCACHE": "/work/zzv"}, row: d64Redirect, named: []string{"GOCACHE"}},
		{label: "GOCACHE off", tools: gotool, env: map[string]string{"GOCACHE": "off"}, unnamed: []string{"GOCACHE"}},
		{label: "GOMODCACHE, no go", tools: d59NpmPrefix, env: map[string]string{"GOMODCACHE": "/work/zzv"}, unnamed: []string{"GOMODCACHE"}},
		{label: "pnpm 10 PNPM_HOME", tools: d59Pnpm("10.34.10"), env: map[string]string{"PNPM_HOME": "/work/zzv"}, row: d64Redirect, named: []string{"PNPM_HOME"}},
		{label: "pnpm 11 XDG_DATA_HOME", tools: d59Pnpm("11.29.1"), env: map[string]string{"XDG_DATA_HOME": "/work/zzv"}, row: d64Redirect, named: []string{"XDG_DATA_HOME"}},
		{label: "uv XDG_DATA_HOME", tools: uv, env: map[string]string{"XDG_DATA_HOME": "/work/zzv"}, row: d64Redirect, named: []string{"XDG_DATA_HOME"}},
		{label: "VIRTUAL_ENV", tools: poetry, env: map[string]string{"VIRTUAL_ENV": "/work/zzv"}, row: d64Redirect, named: []string{"VIRTUAL_ENV"}},
		{label: "VIRTUAL_ENV activated", tools: map[string]map[string]string{"poetry": poetry["poetry"], "python3": {}}, env: map[string]string{"VIRTUAL_ENV": "/work/venv", "PATH": "/work/venv/bin:/usr/bin"},
			files: map[string]string{"/work/venv/bin/python3": "#!/bin/sh\n"}, unnamed: []string{"VIRTUAL_ENV"}},
		{label: "PYENV_ROOT, Poetry", tools: poetry, env: map[string]string{"PYENV_ROOT": "/work/zzv"}, row: d64Redirect, named: []string{"PYENV_ROOT"}},
		// The review's mutant T-class: a location or weak switch counts only
		// while its tool is found (PYENV_ROOT was named with no Poetry).
		{label: "PYENV_ROOT, no Poetry", tools: d59NpmPrefix, env: map[string]string{"PYENV_ROOT": "/work/zzv"}, unnamed: []string{"PYENV_ROOT"}},
		// Review 7's surviving mutant T10: only the XDG default itself is
		// exempt, not any path under HOME.
		{label: "XDG_CACHE_HOME under HOME", tools: zfu3Pip(t), env: map[string]string{"XDG_CACHE_HOME": "/home/u/zzv/.cache"}, row: d64Redirect, named: []string{"XDG_CACHE_HOME"}},
	}
	if !goosDarwin {
		cases = append(cases, d64Case{label: "go, XDG_CACHE_HOME", tools: gotool, env: map[string]string{"XDG_CACHE_HOME": "/work/zzv"}, row: d64Redirect, named: []string{"XDG_CACHE_HOME"}})
	}
	d64Check(t, cases)
}

// Decision 61 as decision 64 keeps it, and the names round 8 added: a proxy,
// a pnpm 11 remote cache, a VIRTUALENV_ option, a GEM_REQUIREMENT_, a
// <PACKAGE>_PREBUILD and the redirect row's new names are named; no_proxy is
// not.
func TestD64_NamedFamilies(t *testing.T) {
	poetry := map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}}
	d64Check(t, []d64Case{
		{label: "proxies", tools: d59NpmPrefix, env: map[string]string{"HTTPS_PROXY": "http://zzv", "all_proxy": "http://zzv", "no_proxy": "zzv", "NO_PROXY": "zzv"}, row: d64Redirect,
			named: []string{"HTTPS_PROXY", "all_proxy"}, unnamed: []string{"no_proxy", "NO_PROXY"}},
		{label: "pnpm 11 remote cache", tools: d59Pnpm("11.29.1"), env: map[string]string{"PNPM_SIDE_EFFECTS_CACHE_REMOTE_PUBLISH": "zzv"}, row: d64Redirect, named: []string{"PNPM_SIDE_EFFECTS_CACHE_REMOTE_PUBLISH"}},
		{label: "pnpm 10 has none", tools: d59Pnpm("10.34.10"), env: map[string]string{"PNPM_SIDE_EFFECTS_CACHE_REMOTE_PUBLISH": "zzv"}, unnamed: []string{"PNPM_SIDE_EFFECTS_CACHE_REMOTE_PUBLISH"}},
		{label: "pnpm prebuild", tools: d59Pnpm("11.29.1"), env: map[string]string{"MSGPACKR_EXTRACT_PREBUILD": "/work/zzv"}, row: d64Redirect, named: []string{"MSGPACKR_EXTRACT_PREBUILD"}},
		{label: "virtualenv option", tools: poetry, env: map[string]string{"VIRTUALENV_EXTRA_SEARCH_DIR": "/work/zzv"}, row: d64Redirect, named: []string{"VIRTUALENV_EXTRA_SEARCH_DIR"}},
		{label: "GEM_REQUIREMENT_", tools: d55Bundle, files: map[string]string{"/home/u/.bundle/config": d55BundleConfig}, env: map[string]string{"GEM_REQUIREMENT_RAKE": "= 0.zzv"}, row: d64Redirect, named: []string{"GEM_REQUIREMENT_RAKE"}},
		{label: "PYTHONWARNINGS", tools: zfu3Pip(t), env: map[string]string{"PYTHONWARNINGS": "error::zzv.W"}, row: d64Redirect, named: []string{"PYTHONWARNINGS"}},
		{label: "GEM_HOME, ruby image", tools: d55Bundle, files: map[string]string{"/home/u/.bundle/config": d55BundleConfig}, env: map[string]string{"GEM_HOME": "/usr/local/bundle"}, row: d64Redirect, named: []string{"GEM_HOME"}},
		{label: "RUSTUP_HOME, GEMRC", tools: map[string]map[string]string{"cargo": {"--version": "cargo 1.100.1\n"}}, env: map[string]string{"RUSTUP_HOME": "/work/zzv", "GEMRC": "/work/zzv"}, row: d64Redirect, named: []string{"RUSTUP_HOME", "GEMRC"}},
		// Bundler takes only a whole number of days (rubyDays).
		{label: "BUNDLE_COOLDOWN 1", tools: d55Bundle, env: map[string]string{"BUNDLE_COOLDOWN": "1"}, row: d64Redirect, named: []string{"BUNDLE_COOLDOWN"}},
		{label: "BUNDLE_COOLDOWN 2.5 (ignored)", tools: d55Bundle, env: map[string]string{"BUNDLE_COOLDOWN": "2.5"}, row: d64Redirect, named: []string{"BUNDLE_COOLDOWN"}},
		{label: "BUNDLE_COOLDOWN +1_0", tools: d55Bundle, env: map[string]string{"BUNDLE_COOLDOWN": " +1_0 "}, unnamed: []string{"BUNDLE_COOLDOWN"}},
	})
}

// ZFU2g-7, ZFU2g-9, ZFU2g-8: PIP_FIND_LINKS is GAP like UV_FIND_LINKS;
// BUNDLE_CONFIG, cargo's overlay and a CARGO_SOURCE_ key are GAP; GOFLAGS
// is split as go splits it.
func TestD64_Switches(t *testing.T) {
	d58Check(t, d58Setup{tools: zfu3Pip(t), rows: pipRows}, []d58Case{
		{"PIP_FIND_LINKS", map[string]string{"PIP_FIND_LINKS": "/work/zzv"}, pipRows[:1], []string{"PIP_FIND_LINKS"}},
	})
	d58Check(t, d58Setup{tools: d55Bundle, rows: bundlerRows, files: map[string]string{"/home/u/.bundle/config": d55BundleConfig}}, []d58Case{
		{"BUNDLE_CONFIG", map[string]string{"BUNDLE_CONFIG": "/work/zzv/config"}, bundlerRows, []string{"BUNDLE_CONFIG"}},
		{"BUNDLE_CONFIG its own", map[string]string{"BUNDLE_CONFIG": "/home/u/.bundle/config"}, nil, nil},
	})
	cargo := d58Setup{tools: map[string]map[string]string{"cargo": {"--version": "cargo 1.100.1\n"}}, rows: cargoRows, gapAtRest: true,
		files: map[string]string{"/home/u/.cargo/cooldown.toml": "[registry]\nglobal-min-publish-age = \"3 days\"\n"}}
	d58Check(t, cargo, []d58Case{
		{"overlay", map[string]string{"__CARGO_TEST_DEPENDENCY_CONFUSION_VULNERABILITY_DO_NOT_USE_THIS": "sparse+https://index.crates.io/=/work/zzv"}, cargoRows, []string{"__CARGO_TEST_DEPENDENCY_CONFUSION_VULNERABILITY_DO_NOT_USE_THIS"}},
		{"source replacement", map[string]string{"CARGO_SOURCE_CRATES_IO_REPLACE_WITH": "zzv"}, cargoRows, []string{"CARGO_SOURCE_CRATES_IO_REPLACE_WITH"}},
	})
	gotool := map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}
	d58Check(t, d58Setup{tools: gotool, rows: goRows[:1]}, []d58Case{
		{"GOFLAGS quoted -modfile", map[string]string{"GOFLAGS": `-mod=mod "-modfile=/work/zzv a/go.mod"`}, goRows[:1], []string{"GOFLAGS"}},
		{"GOFLAGS unclosed quote", map[string]string{"GOFLAGS": `'-mod=mod`}, goRows[:1], []string{"GOFLAGS"}},
		{"GOFLAGS a quoted word that only mentions it", map[string]string{"GOFLAGS": `"-tags=zzvmodfile"`}, nil, nil},
	})
	for _, tc := range []struct {
		in    string
		words []string
		ok    bool
	}{
		{"-a  -b", []string{"-a", "-b"}, true},
		{"\t-a\n'-b c'\r", []string{"-a", "-b c"}, true},
		{`"-a`, nil, false},
		{`-a"b"`, []string{`-a"b"`}, true},
		{"", nil, true},
	} {
		w, ok := goFlagsWords(tc.in)
		if ok != tc.ok || strings.Join(w, "|") != strings.Join(tc.words, "|") {
			t.Errorf("goFlagsWords(%q) = %q, %v; want %q, %v", tc.in, w, ok, tc.words, tc.ok)
		}
	}
}

// ZFU2g-5: GOENV at go's own default for the platform (darwin:
// ~/Library/Application Support/go/env) is no switch; the other platform's
// path is. CONTROL: on Linux it passes on 890fd24 too (the Linux default
// was right there); the darwin case is the fix, run by the macOS CI.
func TestD64_GoenvDefault(t *testing.T) {
	gotool := map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}
	own, other := fixturePath("/home/u/.config/go/env"), "/home/u/Library/Application Support/go/env"
	if goosDarwin {
		own, other = other, own
	}
	d58Check(t, d58Setup{tools: gotool, rows: goRows[:2]}, []d58Case{
		{"its own", map[string]string{"GOENV": own}, nil, nil},
		{"the other platform's", map[string]string{"GOENV": other}, goRows[:2], []string{"GOENV"}},
	})
}

// ZFU2g-4, ZFU2g-5: platformdirs 4.12.4 strips XDG_DATA_HOME as Python's
// str.strip() does, and pip on macOS takes its user config from
// <XDG_DATA_HOME>/pip only where that directory exists. pip answers for both
// cases itself. pyStrip and the directory lists, unit by unit.
func TestD64_PlatformdirsStrip(t *testing.T) {
	for in, want := range map[string]string{
		" /a ": "/a", "\t/a\x0b\x0c\r\n": "/a", " /a ": "/a", "　/a ": "/a", "\x1c/a\x1f": "/a",
		"​/a":  "​/a", // not whitespace to Python
		"/a b": "/a b",
	} {
		if got := pyStrip(in); got != want {
			t.Errorf("pyStrip(%q) = %q, want %q", in, got, want)
		}
	}
	if got := uvConfigDirs(" /a::b"); strings.Join(got, "|") != " /a|b" {
		t.Errorf("uvConfigDirs = %q", got)
	}
	pipTool := zfu3Pip(t)
	files := map[string]string{"/work/zzv-d/pip/.keep": "x\n"}
	d58Check(t, d58Setup{tools: pipTool, rows: pipRows, files: files}, []d58Case{
		{"a pip dir, spaces around", map[string]string{"XDG_DATA_HOME": " /work/zzv-d\t"}, nil, nil},
		{"no pip dir", map[string]string{"XDG_DATA_HOME": "/work/zzv-none"}, nil, nil},
		{"relative", map[string]string{"XDG_DATA_HOME": "work/zzv-d"}, nil, nil},
	})
}

// Review 7's surviving mutant T13: Corepack 0.36.0 takes its home as
// COREPACK_HOME ?? ... (dist/lib/corepack.cjs:13018, CHECKED), so an empty
// COREPACK_HOME is kept, and the home is the working directory: it is a
// switch like any other value. CONTROL: passes on 890fd24 too (it pins the
// behaviour the mutant changed).
func TestD64_EmptyCorepackHome(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	rep := d58Run(t, d60PnpmShim.tools, map[string]string{"COREPACK_HOME": ""}, d60PnpmShim.files, d60PnpmShim.links)
	for _, p := range pnpmRows {
		if r := zfu3Row(rep, p); r.Status != StatusGAP || !invNames(r.Detail, "COREPACK_HOME") {
			t.Errorf("an empty COREPACK_HOME: %+v", r)
		}
	}
}
