//go:build linux || darwin || windows

package verify

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Review 2E-zshenv-followup2-6 (ZFU2f-1..10) and decision 60: the location
// variables outside the families are redirects for the tools that read
// them, worked out as the tool does; a non-default Corepack home counts as
// COREPACK_HOME, for npm and npx shims too; a metadata cache the session
// picks is a redirect. Each vector is the review's or round 7's, MEASURED
// (x7-cache.sh, x7-cache2.sh, and the review's e1..e3). Every value carries
// "zzv", which no output may show. CONTROL: each test fails on ad6f60f,
// except where its comment says it passes on both.

var (
	d60YarnShim = d60Shim{tools: map[string]map[string]string{"yarn.js": zfu3Yarn["yarn"]}, rows: yarnBerryRows,
		files: map[string]string{"/usr/lib/node_modules/corepack/dist/yarn.js": "#!/usr/bin/env node\n"},
		links: map[string]string{"/usr/bin/yarn": "../lib/node_modules/corepack/dist/yarn.js"}}
	d60PnpmShim = d60Shim{tools: map[string]map[string]string{"pnpm.js": d55Pnpm["pnpm"]}, rows: pnpmRows,
		files: map[string]string{"/usr/lib/node_modules/corepack/dist/pnpm.js": "#!/usr/bin/env node\n"},
		links: map[string]string{"/usr/bin/pnpm": "../lib/node_modules/corepack/dist/pnpm.js"}}
	d60NpmShim = d60Shim{tools: map[string]map[string]string{"npm.js": d59NpmPrefix["npm"]}, rows: npmRows,
		files: map[string]string{"/usr/lib/node_modules/corepack/dist/npm.js": "#!/usr/bin/env node\n"},
		links: map[string]string{"/usr/bin/npm": "../lib/node_modules/corepack/dist/npm.js"}}
)

type d60Shim struct {
	tools        map[string]map[string]string
	files, links map[string]string
	rows         []string
}

const d60CorepackDoes = "a Corepack shim runs the release named in the Corepack home that picks"

// ZFU2f-1, -2: Corepack 0.36.0 takes its home from COREPACK_HOME, else
// XDG_CACHE_HOME, else LOCALAPPDATA (on Linux and macOS too), else
// ~/.cache, then node/corepack; with XDG_CACHE_HOME or LOCALAPPDATA there a
// yarn shim ran yarn 4.9.4 and a pnpm shim pnpm 10.0.0, and an npm shim
// (`corepack enable npm`) ran npm 11.9.0, while verify said OK. Only a home
// other than the default counts, and only for a shim.
func TestD60_CorepackHome(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	for label, s := range map[string]d60Shim{"yarn": d60YarnShim, "pnpm": d60PnpmShim, "npm": d60NpmShim} {
		base := d58Run(t, s.tools, nil, s.files, s.links)
		for _, p := range s.rows {
			if r := zfu3Row(base, p); r.Status == StatusGAP || r.Status == StatusNA {
				t.Fatalf("%s clean: %q is %+v", label, p, r)
			}
		}
		for _, tc := range []struct {
			env  map[string]string
			name string // "" for no Corepack switch
		}{
			{map[string]string{"XDG_CACHE_HOME": "/zzv-x"}, "XDG_CACHE_HOME"},
			{map[string]string{"LOCALAPPDATA": "/zzv-l"}, "LOCALAPPDATA"},
			{map[string]string{"XDG_CACHE_HOME": ""}, "XDG_CACHE_HOME"}, // ?? takes it: node/corepack, from the working directory
			{map[string]string{"XDG_CACHE_HOME": "zzv-rel"}, "XDG_CACHE_HOME"},
			{map[string]string{"COREPACK_HOME": "/zzv-h", "XDG_CACHE_HOME": "/zzv-x"}, "COREPACK_HOME"},
			{map[string]string{"COREPACK_HOME": "/home/u/.cache/node/corepack"}, ""},
			{map[string]string{"COREPACK_HOME": "/home/u/.cache/node/corepack/", "LOCALAPPDATA": "/zzv-l"}, ""},
			{map[string]string{"XDG_CACHE_HOME": "/home/u/.cache"}, ""},
			{map[string]string{"LOCALAPPDATA": "/home/u/.cache"}, ""},
		} {
			rep := d58Run(t, s.tools, tc.env, s.files, s.links)
			lab := label + " " + strings.Join(slices.Sorted(maps.Keys(tc.env)), ",")
			if tc.name == "" {
				for _, p := range s.rows {
					if r := zfu3Row(rep, p); strings.Contains(r.Detail, d60CorepackDoes) {
						t.Errorf("%s: %q is %+v, want no Corepack switch", lab, p, r)
					}
				}
				if strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, "COREPACK_HOME") {
					t.Errorf("%s: the default home is named", lab)
				}
				continue
			}
			d59Gap(t, lab, rep, s.rows, []string{tc.name}, true)
			for _, p := range s.rows {
				if r := zfu3Row(rep, p); !strings.Contains(r.Detail, tc.name+" ("+d60CorepackDoes+")") {
					t.Errorf("%s: %q does not give %s as the Corepack switch: %s", lab, p, tc.name, r.Detail)
				}
			}
			if tc.name == "COREPACK_HOME" && strings.Contains(zfu3Row(rep, s.rows[0]).Detail, "XDG_CACHE_HOME ("+d60CorepackDoes) {
				t.Errorf("%s: XDG_CACHE_HOME named where COREPACK_HOME picks the home", lab)
			}
		}
	}
	// Not a shim: an npm, yarn or pnpm of its own reads no Corepack home.
	for label, tools := range map[string]map[string]map[string]string{"npm": d59NpmPrefix, "yarn": zfu3Yarn} {
		rep := d58Run(t, tools, map[string]string{"XDG_CACHE_HOME": "/zzv-x", "LOCALAPPDATA": "/zzv-l", "COREPACK_HOME": "/zzv-h"}, nil, nil)
		if out := d54Text(t, rep); strings.Contains(out, d60CorepackDoes) || strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, "LOCALAPPDATA") {
			t.Errorf("plain %s: a Corepack switch is taken", label)
		}
	}
}

// ZFU2f-4 and round 7's measurement: a metadata cache the session picks
// answers the age gate. pnpm 10.34.10, 11.29.1 and 12.29.0 take it from
// XDG_CACHE_HOME (and their cache-dir: npm_config_cache_dir for 10,
// pnpm_config_cache_dir for 11 and 12), npm 11.21.3 from npm_config_cache,
// yarn 4.19.0 from XDG_DATA_HOME and YARN_GLOBAL_FOLDER. Each tool's own
// default directory is no redirect, nor is YARN_CACHE_FOLDER (MEASURED: yarn
// 4 keeps its global cache in the global folder).
func TestD60_MetadataCache(t *testing.T) {
	// XDG_CACHE_HOME spelled out as its XDG default: on macOS pnpm then
	// uses ~/.cache/pnpm, not ~/Library/Caches/pnpm, but both are the
	// user's own defaults (locNames).
	ownCache := []d58Case{{"XDG_CACHE_HOME the default", map[string]string{"XDG_CACHE_HOME": "/home/u/.cache/"}, nil, nil}}
	pnpmDefault, npmDefault := "/home/u/.cache/pnpm", "/home/u/.npm"
	switch {
	case goosDarwin:
		pnpmDefault = "/home/u/Library/Caches/pnpm"
	case goosWindows:
		pnpmDefault, npmDefault = "/home/u/AppData/Local/pnpm-cache", "/home/u/AppData/Local/npm-cache"
	}
	for _, v := range []string{"10.34.10", "11.29.1", "12.29.0"} {
		ten := strings.HasPrefix(v, "10.")
		var npmDir, pnpmDir []string
		if ten {
			npmDir = pnpmRows
		} else {
			pnpmDir = pnpmRows
		}
		cases := append([]d58Case{
			{v + " XDG_CACHE_HOME", map[string]string{"XDG_CACHE_HOME": "/zzv-c"}, pnpmRows, []string{"XDG_CACHE_HOME"}},
			{v + " XDG_CACHE_HOME relative", map[string]string{"XDG_CACHE_HOME": "zzv-c"}, pnpmRows, []string{"XDG_CACHE_HOME"}},
			{v + " XDG_CACHE_HOME empty", map[string]string{"XDG_CACHE_HOME": ""}, nil, nil},
			{v + " npm_config_cache_dir", map[string]string{"npm_config_cache_dir": "/zzv-c"}, npmDir, nameIf(ten, "npm_config_cache_dir")},
			{v + " NPM_CONFIG_CACHE_DIR", map[string]string{"NPM_CONFIG_CACHE_DIR": "/zzv-c"}, npmDir, nameIf(ten, "NPM_CONFIG_CACHE_DIR")},
			{v + " pnpm_config_cache_dir", map[string]string{"pnpm_config_cache_dir": "/zzv-c"}, pnpmDir, nameIf(!ten, "pnpm_config_cache_dir")},
			{v + " own cache-dir", map[string]string{"npm_config_cache_dir": pnpmDefault, "pnpm_config_cache_dir": pnpmDefault + "/"}, nil, nil},
		}, ownCache...)
		d58Check(t, d58Setup{tools: d59Pnpm(v), rows: pnpmRows[:2]}, cases) // pnpm 10: the exotic-dep row is N/A
	}
	d58Check(t, d58Setup{tools: d59NpmPrefix, rows: npmRows}, []d58Case{
		{"npm_config_cache", map[string]string{"npm_config_cache": "/zzv-n"}, npmRows, []string{"npm_config_cache"}},
		{"NPM_CONFIG_CACHE", map[string]string{"NPM_CONFIG_CACHE": "/zzv-n"}, npmRows, []string{"NPM_CONFIG_CACHE"}},
		{"npm_config_cache relative", map[string]string{"npm_config_cache": "zzv-n"}, npmRows, []string{"npm_config_cache"}},
		{"npm's own", map[string]string{"npm_config_cache": npmDefault}, nil, nil},
		{"XDG_CACHE_HOME", map[string]string{"XDG_CACHE_HOME": "/zzv-c"}, nil, nil},
	})
	yarnDefault, dataRows, dataNames := "/home/u/.yarn/berry", yarnBerryRows, []string{"XDG_DATA_HOME"}
	if goosWindows { // Yarn reads no XDG variable there
		yarnDefault, dataRows, dataNames = "/home/u/AppData/Local/Yarn/Berry", nil, nil
	}
	d58Check(t, d58Setup{tools: zfu3Yarn, rows: yarnBerryRows}, []d58Case{
		{"XDG_DATA_HOME", map[string]string{"XDG_DATA_HOME": "/zzv-d"}, dataRows, dataNames},
		{"XDG_DATA_HOME relative", map[string]string{"XDG_DATA_HOME": "zzv-d"}, dataRows, dataNames},
		{"XDG_DATA_HOME empty", map[string]string{"XDG_DATA_HOME": ""}, nil, nil},
		{"XDG_DATA_HOME its XDG default", map[string]string{"XDG_DATA_HOME": "/home/u/.local/share"}, nil, nil},
		{"YARN_GLOBAL_FOLDER", map[string]string{"YARN_GLOBAL_FOLDER": "/zzv-g"}, yarnBerryRows, []string{"YARN_GLOBAL_FOLDER"}},
		{"yarn_global_folder", map[string]string{"yarn_global_folder": "/zzv-g"}, yarnBerryRows, []string{"yarn_global_folder"}},
		{"yarn's own", map[string]string{"YARN_GLOBAL_FOLDER": yarnDefault}, nil, nil},
		{"XDG_CACHE_HOME", map[string]string{"XDG_CACHE_HOME": "/zzv-c"}, nil, nil},
	})
	// A tool that is not installed: its location rule names nothing.
	rep := d58Run(t, map[string]map[string]string{"cargo": {"--version": "cargo 1.95.0\n"}}, map[string]string{"XDG_CACHE_HOME": "/zzv-c", "XDG_DATA_HOME": "/zzv-d"}, nil, nil)
	if r := zfu3Row(rep, "env config-redirect vars"); strings.Contains(r.Detail, "XDG_") {
		t.Errorf("no node tool: %+v", r)
	}
}

// onLinux is s on Linux and nil on macOS, where pip takes its site config
// from XDG_DATA_DIRS, not XDG_CONFIG_DIRS (round 8).
func onLinux(s []string) []string {
	if goosDarwin {
		return nil
	}
	return s
}

func nameIf(ok bool, name string) []string {
	if ok {
		return []string{name}
	}
	return nil
}

// ZFU2f-3: pip 26.3.1 reads <dir>/pip/pip.conf in each directory
// XDG_CONFIG_DIRS lists (a python= there ran another pip while verify said
// OK), and uv 0.13.15 <dir>/uv/uv.toml. Only a listed directory other than
// /etc/xdg (which they read in verify's environment too) that may hold that
// file counts: an Ubuntu desktop's /etc/xdg/xdg-ubuntu:/etc/xdg holds none.
func TestD60_ConfigDirs(t *testing.T) {
	ubuntu := "/etc/xdg/xdg-ubuntu:/etc/xdg"
	pip := []string{"pip native age gate", "pip source-build blocking"}
	d58Check(t, d58Setup{tools: zfu3Pip(t), rows: pip, files: map[string]string{"/etc/xdg/pip/pip.conf": "[global]\n", "/work/zzv-s/pip/pip.conf": "[global]\npython = /zzv\n"}}, []d58Case{
		{"Ubuntu desktop", map[string]string{"XDG_CONFIG_DIRS": ubuntu}, nil, nil},
		{"/etc/xdg/", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg/"}, nil, nil},
		{"blank", map[string]string{"XDG_CONFIG_DIRS": " "}, nil, nil},
		{"a dir with no pip.conf", map[string]string{"XDG_CONFIG_DIRS": "/work/zzv-none:/etc/xdg"}, nil, nil},
		{"a dir with one", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg:/work/zzv-s"}, onLinux(pip), onLinux([]string{"XDG_CONFIG_DIRS"})},
		// Round 8 (ZFU2g-4): pip 26.3.1's platformdirs 4.12.4 strips each
		// entry and drops a relative or empty one; pip 25.3 and 24.3.1 use
		// them as they are (below).
		{"relative", map[string]string{"XDG_CONFIG_DIRS": "zzv-s:/etc/xdg"}, nil, nil},
		{"an empty entry", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg::/work/zzv-none"}, nil, nil},
		{"spaces around one", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg: /work/zzv-s\t"}, onLinux(pip), onLinux([]string{"XDG_CONFIG_DIRS"})},
	})
	pip25 := invVersion(zfu3Pip(t), "python3", "-m pip --version", "pip 25.3 from /usr/lib/python3/dist-packages/pip (python 3.12)\n")
	d58Check(t, d58Setup{tools: pip25, rows: pip[1:], files: map[string]string{"/etc/xdg/pip/pip.conf": "[global]\n", "/work/zzv-s/pip/pip.conf": "[global]\npython = /zzv\n"}}, []d58Case{
		{"pip 25, relative", map[string]string{"XDG_CONFIG_DIRS": "zzv-s:/etc/xdg"}, onLinux(pip[1:]), onLinux([]string{"XDG_CONFIG_DIRS"})},
		{"pip 25, an empty entry", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg::/work/zzv-none"}, onLinux(pip[1:]), onLinux([]string{"XDG_CONFIG_DIRS"})},
		{"pip 25, spaces around one (not stripped)", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg: /work/zzv-none"}, onLinux(pip[1:]), onLinux([]string{"XDG_CONFIG_DIRS"})},
		{"pip 25, blank", map[string]string{"XDG_CONFIG_DIRS": " \t"}, nil, nil},
		{"pip 25, Ubuntu desktop", map[string]string{"XDG_CONFIG_DIRS": ubuntu}, nil, nil},
	})
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	uv := []string{"uv sdist builds blocked", "uv age gate"}
	d58Check(t, d58Setup{tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}, rows: uv,
		files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build = true\nexclude-newer = \"" + cut + "\"\n", "/etc/xdg/xdg-ubuntu/uv/uv.toml": "no-build = false\n"}}, []d58Case{
		{"Ubuntu desktop with a uv.toml", map[string]string{"XDG_CONFIG_DIRS": ubuntu}, uv, []string{"XDG_CONFIG_DIRS"}},
		{"/etc/xdg", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg"}, nil, nil},
	})
}

// ZFU2f-6 and the review's surviving mutants F20, F24: the node-gyp a
// Corepack pnpm shim runs is its own only under the default Corepack home,
// in pnpm's own folder, and only as a file that is there. One
// under a home the session picks is named (and that home is a switch).
func TestD60_CorepackNodeGyp(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const gyp = "node_modules/node-gyp/bin/node-gyp.js"
	files := maps.Clone(d60PnpmShim.files)
	own := "/home/u/.cache/node/corepack/v1/pnpm/10.34.10/dist/" + gyp
	files[own] = "x\n"
	files["/home/u/.cache/node/corepack/v1/yarn/zzv/"+gyp] = "x\n"
	files["/zzv-x/node/corepack/v1/pnpm/10.34.10/dist/"+gyp] = "x\n"
	for _, tc := range []struct {
		env   map[string]string
		named bool
	}{
		{map[string]string{"npm_config_node_gyp": own}, false},
		{map[string]string{"npm_config_node_gyp": "/home/u/.cache/node/corepack/v1/yarn/zzv/" + gyp}, true},                               // F24
		{map[string]string{"npm_config_node_gyp": "/home/u/.cache/node/corepack/v1/pnpm/zzv-none/dist/" + gyp}, true},                     // F20: no such file
		{map[string]string{"npm_config_node_gyp": "/zzv-x/node/corepack/v1/pnpm/10.34.10/dist/" + gyp, "XDG_CACHE_HOME": "/zzv-x"}, true}, // ZFU2f-6
	} {
		rep := d58Run(t, d60PnpmShim.tools, tc.env, files, d60PnpmShim.links)
		if got := strings.Contains(zfu3Row(rep, d59Unrev).Detail, "npm_config_node_gyp"); got != tc.named {
			t.Errorf("%v: named %v, want %v", tc.env, got, tc.named)
		}
		if strings.Contains(d54Text(t, rep), "zzv") {
			t.Errorf("%v: a value is printed", tc.env)
		}
	}
}

// The review's other surviving mutants (ZFU2f-5): F05 strict-ssl and F21
// init-module only at their own values, F13 an env layer that holds some
// names leaves the others unreviewed, C07 a pnpm that gave no version
// counts for npm_config_lockfile_dir. These pass on ad6f60f too: they test
// what it already did.
func TestD60_ReviewerMutants(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	d59FamilyCheck(t, []d59Family{
		{"F05 strict-ssl", d59NpmPrefix, map[string]string{"npm_config_strict_ssl": "false"}, []string{"npm_config_strict_ssl"}},
		{"F05 strict-ssl true", d59NpmPrefix, map[string]string{"npm_config_strict_ssl": "true"}, nil},
		{"F21 init-module", d59NpmPrefix, map[string]string{"npm_config_init_module": "/zzv/init.js"}, []string{"npm_config_init_module"}},
	})
	withZshenvLayer(t, false)
	layer := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": "#!/bin/sh\n# Managed by ansible-supply-chain-security\nexport NPM_CONFIG_SAVE_EXACT=true\n"}
	rep := d58Run(t, d59NpmPrefix, map[string]string{"NPM_CONFIG_SAVE_EXACT": "false", "npm_config_yes": "true"}, layer, nil)
	if got := d59Named(zfu3Row(rep, d59Unrev).Detail); len(got) != 1 || got[0] != "npm_config_yes" {
		t.Errorf("F13: the unreviewed row names %q, want npm_config_yes alone", got)
	}
	noVer := d58PnpmAt("")
	noVer["pnpm"]["--version"] = "\n"
	for _, n := range []string{"npm_config_lockfile_dir", "pnpm_config_lockfile_dir"} {
		rep := d58Run(t, noVer, map[string]string{n: "/zzv-l"}, nil, nil)
		if !strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, n) {
			t.Errorf("C07: a pnpm with no version: %s not named", n)
		}
	}
}

// ZFU2f-10: an env layer name counts as reviewed only where the propagation
// row compared its value: not with --apply-run, where that row is N/A.
func TestD60_LayerNamesOnlyWhereCompared(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	withZshenvLayer(t, false)
	layer := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": "#!/bin/sh\n# Managed by ansible-supply-chain-security\nexport NPM_CONFIG_SAVE_EXACT=true\n"}
	env := map[string]string{"NPM_CONFIG_SAVE_EXACT": "false"}
	if r := zfu3Row(d58Run(t, d59NpmPrefix, env, layer, nil), d59Unrev); r.Protection != "" {
		t.Errorf("compared: %+v", r)
	}
	rep := d58RunWith(t, d59NpmPrefix, env, layer, nil, func(o *Options) { o.ApplyRun = true })
	if p := zfu3Row(rep, "env layer propagation"); p.Status != StatusNA {
		t.Fatalf("propagation with --apply-run: %+v", p)
	}
	if r := zfu3Row(rep, d59Unrev); !strings.Contains(r.Detail, "NPM_CONFIG_SAVE_EXACT") {
		t.Errorf("not compared: %+v", r)
	}
}

// The go env query and a stub answer for it: go's own GOROOT, module mode.
const (
	d60GoEnvArgs = "env -json GOSUMDB GONOSUMDB GOPRIVATE GOENV GOFLAGS GOROOT GO111MODULE GOWORK GOVERSION"
	d60GoEnvOut  = `{"GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GOENV":"/home/u/.config/go/env","GOFLAGS":"","GOROOT":"/usr/local/go","GO111MODULE":"","GOWORK":""}`
)

// Decision 60, go 1.25.14 (MEASURED, x7-go.sh): GOROOT naming another tree
// made go read its go.env (GONOSUMDB=* there); GOFLAGS=-modfile= let a module
// the checksum database refused build and run. CHECKED: GOWORK names a
// go.work whose replacements no checksum covers. Each is a GAP while it
// points anywhere but go's own; GOROOT where go reports it is no redirect.
// CONTROL: on ad6f60f none of them is named and both rows keep their status.
func TestD60_GoSwitches(t *testing.T) {
	s := d58Setup{tools: map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}},
		rows: []string{"go checksum verification", "go toolchain switching"}}
	sum := s.rows[:1]
	d58Check(t, s, []d58Case{
		{"GOROOT another tree", map[string]string{"GOROOT": "/work/zzv-goroot"}, s.rows, []string{"GOROOT"}},
		{"GOROOT relative", map[string]string{"GOROOT": "zzv-goroot"}, s.rows, []string{"GOROOT"}},
		{"GOROOT go's own", map[string]string{"GOROOT": "/usr/local/go/"}, nil, nil},
		{"GOFLAGS -modfile", map[string]string{"GOFLAGS": "-mod=mod -modfile=/work/zzv-f/go.mod"}, sum, []string{"GOFLAGS"}},
		{"GOFLAGS --modfile", map[string]string{"GOFLAGS": "--modfile=/work/zzv-f/go.mod"}, sum, []string{"GOFLAGS"}},
		{"GOFLAGS -mod only", map[string]string{"GOFLAGS": "-mod=mod"}, nil, nil},
		{"GOWORK a file", map[string]string{"GOWORK": "/work/zzv-w/go.work"}, sum, []string{"GOWORK"}},
		{"GOWORK off", map[string]string{"GOWORK": "off"}, nil, nil},
		{"GOWORK auto", map[string]string{"GOWORK": "auto"}, nil, nil},
		{"goroot", map[string]string{"goroot": "/work/zzv-goroot"}, nil, nil},
	})
	// GO111MODULE=off (GOPATH mode: no go.sum, no checksum database), in the
	// session or reported by go from its env file; GOFLAGS words that run
	// other programs are named on the redirect row, as RUSTC_WRAPPER.
	for _, tc := range []struct {
		label string
		env   map[string]string
		out   string
		gap   bool
		named string
	}{
		{"session GO111MODULE=off", map[string]string{"GO111MODULE": "off"}, d60GoEnvOut, true, "GO111MODULE"},
		{"session GO111MODULE=on", map[string]string{"GO111MODULE": "on"}, d60GoEnvOut, false, ""},
		{"env file GO111MODULE=off", nil, strings.Replace(d60GoEnvOut, `"GO111MODULE":""`, `"GO111MODULE":"off"`, 1), true, ""},
		{"GOFLAGS -toolexec", map[string]string{"GOFLAGS": "-toolexec=/work/zzv-t"}, d60GoEnvOut, false, "GOFLAGS"},
		{"GOFLAGS -mod=readonly", map[string]string{"GOFLAGS": "-mod=readonly"}, d60GoEnvOut, false, ""},
		{"GOCACHEPROG", map[string]string{"GOCACHEPROG": "/work/zzv-c"}, d60GoEnvOut, false, "GOCACHEPROG"},
		{"GOPROXY", map[string]string{"GOPROXY": "https://zzv.example"}, d60GoEnvOut, false, ""},
	} {
		rep := d58Run(t, map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: tc.out}}, tc.env, nil, nil)
		r := zfu3Row(rep, "go checksum verification")
		if (r.Status == StatusGAP) != tc.gap {
			t.Errorf("%s: go checksum verification is %+v, want GAP %v", tc.label, r, tc.gap)
		}
		red := zfu3Row(rep, "env config-redirect vars")
		if tc.named != "" && !strings.Contains(red.Detail, tc.named) {
			t.Errorf("%s: redirect row does not name %s: %+v", tc.label, tc.named, red)
		}
		if tc.named == "" && tc.env != nil && red.Protection != "" {
			t.Errorf("%s: redirect row names something: %+v", tc.label, red)
		}
		if strings.Contains(d54Text(t, rep), "zzv") {
			t.Errorf("%s: a value is printed", tc.label)
		}
	}
}

// Decision 60, pnpm 12.29.0 (CHECKED, config/src/dirs.rs): the pnpm home
// (PNPM_HOME, else XDG_DATA_HOME/pnpm), the state directory (an absolute
// XDG_STATE_HOME/pnpm) and PNPM_CONFIG_HOME hold settings or code verify does
// not read: GAP on pnpm 12 (and a pnpm that did not say) while one moves
// them. pnpm 10 and 11 keep their global packages there, and pnpm 11 its
// global config: WEAK, named (decision 64; its keys are decision 63.2).
// pnpm setup's own PNPM_HOME, and an XDG default spelled out, are no
// redirect.
func TestD60_Pnpm12Dirs(t *testing.T) {
	home := "/home/u/.local/share/pnpm"
	switch {
	case goosDarwin:
		home = "/home/u/Library/pnpm"
	case goosWindows:
		home = "/home/u/AppData/Local/pnpm"
	}
	for _, ver := range []string{"12.29.0", "11.29.1"} {
		s := d58Setup{tools: d58PnpmAt(ver), rows: pnpmRows[:2]}
		want := func(n string) ([]string, []string) {
			if ver == "11.29.1" {
				return nil, nil
			}
			return s.rows, []string{n}
		}
		// Decision 64: pnpm 11's home is WEAK, named (round 8).
		weak := func(n string) ([]string, []string) {
			if ver == "11.29.1" {
				return nil, []string{n}
			}
			return s.rows, []string{n}
		}
		g1, n1 := weak("PNPM_HOME")
		g2, n2 := weak("XDG_DATA_HOME")
		g3, n3 := want("XDG_STATE_HOME")
		g4, n4 := want("PNPM_CONFIG_HOME")
		t.Run(ver, func(t *testing.T) {
			d58Check(t, s, []d58Case{
				{"PNPM_HOME elsewhere", map[string]string{"PNPM_HOME": "/work/zzv-ph"}, g1, n1},
				{"PNPM_HOME relative", map[string]string{"PNPM_HOME": "zzv-ph"}, g1, n1},
				{"PNPM_HOME pnpm setup's", map[string]string{"PNPM_HOME": home}, nil, nil},
				{"XDG_DATA_HOME elsewhere", map[string]string{"XDG_DATA_HOME": "/work/zzv-xd"}, g2, n2},
				{"XDG_STATE_HOME elsewhere", map[string]string{"XDG_STATE_HOME": "/work/zzv-xs"}, g3, n3},
				{"XDG_STATE_HOME relative (ignored)", map[string]string{"XDG_STATE_HOME": "zzv-xs"}, nil, nil},
				{"XDG_STATE_HOME its default", map[string]string{"XDG_STATE_HOME": "/home/u/.local/state"}, nil, nil},
				{"PNPM_CONFIG_HOME", map[string]string{"PNPM_CONFIG_HOME": "/work/zzv-pc"}, g4, n4},
			})
		})
	}
}

// Decision 60, as decision 64 revises it (ZFU2g-11): the metadata caches of
// pip, uv, Poetry, bun and Composer under XDG_CACHE_HOME (CHECKED in their
// source) are WEAK, named on the redirect row while the session moves the
// cache, and leave the gate rows as they are: no gate-off was measured
// (pnpm's and yarn's, which were, stay GAP). None for the XDG default
// spelled out. bun's cache moves with BUN_INSTALL too; Composer's only where
// neither COMPOSER_CACHE_DIR nor COMPOSER_HOME is set, and on Linux.
// CONTROL: fails on 890fd24 (GAP there).
func TestD60_Caches(t *testing.T) {
	testfs.NotOnWindows(t, "pip, uv, Poetry and Composer keep their caches in LOCALAPPDATA there, not in XDG_CACHE_HOME")
	xdg := map[string]string{"XDG_CACHE_HOME": "/work/zzv-c"}
	own := map[string]string{"XDG_CACHE_HOME": "/home/u/.cache"}
	d58Check(t, d58Setup{tools: zfu3Pip(t), rows: pipRows}, []d58Case{
		{"pip, XDG_CACHE_HOME", xdg, nil, []string{"XDG_CACHE_HOME"}},
		{"pip, its default", own, nil, nil},
	})
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	uv := uvRows[:2]
	d58Check(t, d58Setup{tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}, rows: uv,
		files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build = true\nexclude-newer = \"" + cut + "\"\n"}}, []d58Case{
		{"uv, XDG_CACHE_HOME", xdg, nil, []string{"XDG_CACHE_HOME"}},
		{"uv, a relative one", map[string]string{"XDG_CACHE_HOME": "zzv-c"}, nil, nil},
		{"uv, its default", own, nil, nil},
	})
	d58Check(t, d58Setup{tools: map[string]map[string]string{"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"}}, rows: poetryRows,
		files: map[string]string{testPoetryDir() + "/config.toml": "[solver]\nmin-release-age = 2\n"}}, []d58Case{
		{"poetry, XDG_CACHE_HOME", xdg, nil, []string{"XDG_CACHE_HOME"}},
		{"poetry, its default", own, nil, nil},
	})
	bun := map[string]map[string]string{"bun": {"--version": "1.4.5\n"}}
	bunfig := map[string]string{"/home/u/.bunfig.toml": "[install]\nignoreScripts = true\nminimumReleaseAge = 172800\n"}
	d58Check(t, d58Setup{tools: bun, rows: bunRows, files: bunfig}, []d58Case{
		{"bun, XDG_CACHE_HOME", xdg, nil, []string{"XDG_CACHE_HOME"}},
		{"bun, BUN_INSTALL", map[string]string{"BUN_INSTALL": "/work/zzv-b"}, nil, []string{"BUN_INSTALL"}},
		{"bun, BUN_INSTALL its own", map[string]string{"BUN_INSTALL": "/home/u/.bun"}, nil, nil},
		{"bun, its default", map[string]string{"XDG_CACHE_HOME": "/home/u/.cache", "BUN_INSTALL": "/home/u/.bun"}, nil, nil},
	})
	comp := map[string]map[string]string{"composer": nil}
	crow := []string{"composer config in effect", "composer plugin execution blocked", "composer audit blocking", "composer publish-age gate"}
	// Composer on macOS keeps ~/Library/Caches/composer: nothing named there.
	d58Check(t, d58Setup{tools: comp, rows: crow, files: map[string]string{"/home/u/.composer/config.json": `{"config":{"audit":{"block-insecure":true,"abandoned":"fail"},"policy":{"cooldown":{"period":172800,"block":true}}}}`}}, []d58Case{
		{"composer, XDG_CACHE_HOME", xdg, nil, map[bool][]string{true: nil, false: {"XDG_CACHE_HOME"}}[goosDarwin]},
		{"composer, its default", own, nil, nil},
	})
	// The location functions themselves, as each tool works its cache out.
	home := "/home/u"
	for _, tc := range []struct {
		label    string
		f        locFunc
		env      map[string]string
		lin, mac string
		by       string
	}{
		{"pip default", pipCacheDir, nil, "/home/u/.cache/pip", "/home/u/Library/Caches/pip", ""},
		{"pip XDG", pipCacheDir, map[string]string{"XDG_CACHE_HOME": "/x"}, "/x/pip", "/x/pip", "XDG_CACHE_HOME"},
		{"pip XDG relative", pipCacheDir, map[string]string{"XDG_CACHE_HOME": "x"}, "x/pip", "/home/u/Library/Caches/pip", "XDG_CACHE_HOME"},
		{"pip XDG blank", pipCacheDir, map[string]string{"XDG_CACHE_HOME": " "}, "/home/u/.cache/pip", "/home/u/Library/Caches/pip", ""},
		{"uv default", uvCacheDir, nil, "/home/u/.cache/uv", "/home/u/.cache/uv", ""},
		{"uv XDG relative", uvCacheDir, map[string]string{"XDG_CACHE_HOME": "x"}, "/home/u/.cache/uv", "/home/u/.cache/uv", ""},
		{"uv XDG", uvCacheDir, map[string]string{"XDG_CACHE_HOME": "/x"}, "/x/uv", "/x/uv", "XDG_CACHE_HOME"},
		{"poetry default", poetryCacheDir, nil, "/home/u/.cache/pypoetry", "/home/u/Library/Caches/pypoetry", ""},
		{"poetry XDG", poetryCacheDir, map[string]string{"XDG_CACHE_HOME": "/x"}, "/x/pypoetry", "/x/pypoetry", "XDG_CACHE_HOME"},
		{"bun default", bunCacheDir, nil, "/home/u/.bun/install/cache", "/home/u/.bun/install/cache", ""},
		{"bun XDG", bunCacheDir, map[string]string{"XDG_CACHE_HOME": "/x"}, "/x/.bun/install/cache", "/x/.bun/install/cache", "XDG_CACHE_HOME"},
		{"bun BUN_INSTALL first", bunCacheDir, map[string]string{"XDG_CACHE_HOME": "/x", "BUN_INSTALL": "/b"}, "/b/install/cache", "/b/install/cache", "BUN_INSTALL"},
		{"composer default", composerCacheDir, nil, "/home/u/.cache/composer", "/home/u/Library/Caches/composer", ""},
		{"composer XDG", composerCacheDir, map[string]string{"XDG_CACHE_HOME": "/x"}, "/x/composer", "/home/u/Library/Caches/composer", "XDG_CACHE_HOME"},
		{"pnpm home default", pnpmHomeDir, nil, "/home/u/.local/share/pnpm", "/home/u/Library/pnpm", ""},
		{"pnpm home XDG", pnpmHomeDir, map[string]string{"XDG_DATA_HOME": "/x"}, "/x/pnpm", "/x/pnpm", "XDG_DATA_HOME"},
		{"pnpm home PNPM_HOME first", pnpmHomeDir, map[string]string{"XDG_DATA_HOME": "/x", "PNPM_HOME": "/p"}, "/p", "/p", "PNPM_HOME"},
		{"pnpm state relative", pnpmStateDir, map[string]string{"XDG_STATE_HOME": "x"}, "/home/u/.local/state/pnpm", "/home/u/.local/state/pnpm", ""},
		{"pnpm state", pnpmStateDir, map[string]string{"XDG_STATE_HOME": "/x"}, "/x/pnpm", "/x/pnpm", "XDG_STATE_HOME"},
		{"pnpm config", pnpmConfigDir, map[string]string{"PNPM_CONFIG_HOME": "/c", "XDG_CONFIG_HOME": "/x"}, "/c", "/c", "PNPM_CONFIG_HOME"},
		{"pnpm config XDG", pnpmConfigDir, map[string]string{"XDG_CONFIG_HOME": "/x"}, "/x/pnpm", "/x/pnpm", ""},
		{"pnpm config default", pnpmConfigDir, nil, "/home/u/.config/pnpm", "/home/u/Library/Preferences/pnpm", ""},
	} {
		want := tc.lin
		if goosDarwin {
			want = tc.mac
			if tc.mac != tc.lin && strings.Contains(tc.mac, "/Library/") {
				tc.by = "" // the tool's macOS default picked it
			}
		}
		d, by := tc.f(tc.env, home)
		if d != want || (by != "") != (tc.by != "") || (by != "" && by != tc.by) {
			t.Errorf("%s: (%q, %q), want (%q, %q)", tc.label, d, by, want, tc.by)
		}
	}
}

// Decision 60, Bundler 4.1.2 and RubyGems (CHECKED): BUNDLE_IGNORE_CONFIG
// drops the config files sch writes the cooldown into; BUNDLE_VERSION and
// GEM_REQUIREMENT_BUNDLER pick another Bundler (2.x has no cooldown). GAP
// while set; BUNDLE_VERSION=system keeps the running one. BUNDLER_SETUP and
// BUNDLER_ORIG_<KEY> are named on the redirect row (hooks, as RUBYOPT).
func TestD60_Bundler(t *testing.T) {
	s := d58Setup{tools: map[string]map[string]string{"bundle": {"--version": "Bundler version 4.1.2\n", "config get cooldown": "7\n"}},
		files: map[string]string{"/home/u/.bundle/config": d55BundleConfig},
		rows:  bundlerRows}
	d58Check(t, s, []d58Case{
		{"BUNDLE_IGNORE_CONFIG", map[string]string{"BUNDLE_IGNORE_CONFIG": "1"}, s.rows, []string{"BUNDLE_IGNORE_CONFIG"}},
		{"BUNDLE_VERSION=system", map[string]string{"BUNDLE_VERSION": "system"}, nil, nil},
	})
	// Another Bundler is other code: a decision-55 GAP.
	for n, v := range map[string]string{"BUNDLE_VERSION": "2.4.20", "GEM_REQUIREMENT_BUNDLER": "= 2.4.20"} {
		rep := d58Run(t, s.tools, map[string]string{n: v}, s.files, nil)
		for _, p := range s.rows {
			if r := zfu3Row(rep, p); r.Status != StatusGAP || !strings.Contains(r.Detail, "(decision 55)") || !strings.Contains(r.Detail, n) {
				t.Errorf("%s: %q is %+v, want a decision-55 GAP naming it", n, p, r)
			}
		}
	}
	for _, n := range []string{"BUNDLER_SETUP", "BUNDLER_ORIG_RUBYOPT", "PHP_BINARY", "NODE_EXTRA_CA_CERTS", "GOAUTH"} {
		rep := d58Run(t, s.tools, map[string]string{n: "/work/zzv"}, s.files, nil)
		if red := zfu3Row(rep, "env config-redirect vars"); red.Status != StatusWEAK || !strings.Contains(red.Detail, n) {
			t.Errorf("%s: redirect row %+v, want WEAK naming it", n, red)
		}
	}
}

// Decision 60, cargo 1.100.1 (CHECKED): a session minimum publish age shorter
// than the window, an incompatible-publish-age policy of allow, and the two
// test hooks cargo reads in release builds (the time it takes as now, another
// crates.io index) turn the gate off: the cargo row is a GAP that names
// them, value omitted, as does the redirect row. A minimum
// at or above the window is no flag.
func TestD60_CargoAgeEnv(t *testing.T) {
	tools := map[string]map[string]string{"cargo": {"--version": "cargo 1.100.1\n"}}
	files := map[string]string{"/home/u/.cargo/config.toml": "[registry]\nglobal-min-publish-age = \"3 days\"\n"}
	for _, tc := range []struct {
		env   map[string]string
		named string
	}{
		{map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "0"}, "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"},
		{map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "1 day"}, "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"},
		{map[string]string{"CARGO_REGISTRIES_CRATES_IO_MIN_PUBLISH_AGE": "0"}, "CARGO_REGISTRIES_CRATES_IO_MIN_PUBLISH_AGE"},
		{map[string]string{"CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE": "allow"}, "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"},
		{map[string]string{"__CARGO_TEST_INVOCATION_TIME": "1"}, "__CARGO_TEST_INVOCATION_TIME"},
		{map[string]string{"__CARGO_TEST_CRATES_IO_URL_DO_NOT_USE_THIS": "file:///zzv"}, "__CARGO_TEST_CRATES_IO_URL_DO_NOT_USE_THIS"},
		{map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "3 days"}, ""},
		{map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "7d"}, "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"},
		{map[string]string{"CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE": "deny"}, ""},
		{map[string]string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": ""}, ""},
	} {
		rep := d58Run(t, tools, tc.env, files, nil)
		r := zfu3Row(rep, "cargo publish-age gate")
		if tc.named == "" {
			if r.Status != StatusWEAK || !strings.Contains(r.Detail, "a wait of 72h") {
				t.Errorf("%v: %+v, want the wait", tc.env, r)
			}
		} else if r.Status != StatusGAP || !strings.Contains(r.Detail, tc.named) {
			t.Errorf("%v: %+v, want a GAP naming %s", tc.env, r, tc.named)
		}
		if red := zfu3Row(rep, "env config-redirect vars"); tc.named != "" && (red.Status != StatusWEAK || !strings.Contains(red.Detail, tc.named)) {
			t.Errorf("%v: the redirect row does not name it: %+v", tc.env, red)
		}
		if strings.Contains(d54Text(t, rep), "zzv") {
			t.Errorf("%v: a value is printed", tc.env)
		}
	}
}

// Decision 60, pip 26.3.1 on macOS (CHECKED, platformdirs 4.12.4): pip reads
// XDG_DATA_HOME/pip/pip.conf and pip.conf in each absolute XDG_DATA_DIRS
// entry. On Linux pip reads neither: no flag there. verify gives the first to
// pip's query, so that one is no gap by itself (TestPipOfThisSession).
func TestD60_PipDataDirs(t *testing.T) {
	pip := []string{"pip native age gate", "pip source-build blocking"}
	files := map[string]string{"/work/zzv-d/pip/pip.conf": "[global]\n"}
	var gap []string
	if goosDarwin {
		gap = pip
	}
	names := func(n string) []string {
		if goosDarwin {
			return []string{n}
		}
		return nil
	}
	d58Check(t, d58Setup{tools: zfu3Pip(t), rows: pip, files: files}, []d58Case{
		{"XDG_DATA_HOME with a pip.conf", map[string]string{"XDG_DATA_HOME": "/work/zzv-d"}, nil, nil},
		{"XDG_DATA_HOME that sch does not follow", map[string]string{"XDG_DATA_HOME": "/work/x/../zzv-d"}, gap, names("XDG_DATA_HOME")},
		{"XDG_DATA_DIRS with a pip.conf", map[string]string{"XDG_DATA_DIRS": "/usr/share:/work/zzv-d"}, gap, names("XDG_DATA_DIRS")},
		{"XDG_DATA_DIRS without", map[string]string{"XDG_DATA_DIRS": "/usr/local/share:/usr/share"}, nil, nil},
		{"XDG_DATA_HOME relative", map[string]string{"XDG_DATA_HOME": "zzv-d"}, nil, nil},
	})
}

// Decision 60, uv 0.13.15 and pnpm 11 and 12 (CHECKED in their source):
// each switch the reading found is a GAP on its rows at a value that turns
// the gate off, and none at a value that keeps it. UV_NO_SYSTEM_CONFIG
// counts only where verify read the gate from /etc/uv/uv.toml (no user
// uv.toml can exist); PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS is not read by
// pnpm 10.
func TestD60_UvAndPnpmSwitches(t *testing.T) {
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	uvTool := map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}
	toml := "no-build = true\nexclude-newer = \"" + cut + "\"\nindex-strategy = \"first-index\"\n"
	user := d58Setup{tools: uvTool, rows: uvRows, files: map[string]string{"/home/u/.config/uv/uv.toml": toml}}
	d58Check(t, user, []d58Case{
		{"UV_INDEX_STRATEGY unsafe", map[string]string{"UV_INDEX_STRATEGY": "unsafe-best-match"}, uvRows[2:], []string{"UV_INDEX_STRATEGY"}},
		{"UV_INDEX_STRATEGY first-index", map[string]string{"UV_INDEX_STRATEGY": "First-Index"}, nil, nil},
		{"UV_FIND_LINKS", map[string]string{"UV_FIND_LINKS": "/work/zzv-wheels"}, uvRows[1:2], []string{"UV_FIND_LINKS"}},
		{"UV_INTERNAL__TEST_CURRENT_TIMESTAMP", map[string]string{"UV_INTERNAL__TEST_CURRENT_TIMESTAMP": "2030-01-01T00:00:00Z"}, uvRows[1:2], []string{"UV_INTERNAL__TEST_CURRENT_TIMESTAMP"}},
		{"UV_NO_SYSTEM_CONFIG, a user uv.toml", map[string]string{"UV_NO_SYSTEM_CONFIG": "1"}, nil, nil},
	})
	sys := d58Setup{tools: uvTool, rows: uvRows, files: map[string]string{"/etc/uv/uv.toml": toml}}
	if goosWindows { // the folder there is of the machine, not of this tree
		sys = user
	}
	d58Check(t, sys, []d58Case{
		// TestUVInheritedPolicy covers the true case. The skipped file's
		// answer must disappear, so d58Check's same-answer rule cannot apply.
		{"UV_NO_SYSTEM_CONFIG false", map[string]string{"UV_NO_SYSTEM_CONFIG": "false"}, nil, nil},
	})
	for _, tc := range []struct {
		ver string
		gap bool
	}{{"10.34.10", false}, {"11.29.1", true}, {"12.29.0", true}} {
		rep := d58Run(t, d59Pnpm(tc.ver), map[string]string{"PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS": "1"}, nil, nil)
		r := zfu3Row(rep, "pnpm lifecycle scripts blocked")
		if gap := r.Status == StatusGAP && strings.Contains(r.Detail, "PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS"); gap != tc.gap {
			t.Errorf("pnpm %s: %+v, want a GAP naming it %v", tc.ver, r, tc.gap)
		}
		if a := zfu3Row(rep, "pnpm age gate"); a.Status == StatusGAP {
			t.Errorf("pnpm %s: the age row is %+v", tc.ver, a)
		}
	}
}

// Round 7 mutants that survived the tests above: the kind of switch is in
// the reason (a directory: decision 60; a setting that turns the gate off:
// decision 60, said so), an npm Corepack shim alone is a Corepack tool for
// the Corepack family, pip on macOS takes only absolute XDG_DATA_DIRS
// entries (platformdirs, CHECKED), and an env layer value sch cannot read
// is not compared, so its name is not reviewed. CONTROL: fails on ad6f60f
// (none of it exists there), except the layer case, which passes on both.
func TestD60_RoundSevenMutants(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	dir := d58Run(t, d59Pnpm("10.34.10"), map[string]string{"XDG_CACHE_HOME": "/work/zzv-c"}, nil, nil)
	if r := zfu3Row(dir, "pnpm age gate"); r.Status != StatusGAP || !strings.Contains(r.Detail, "verify cannot confirm what that directory holds (decision 60)") {
		t.Errorf("a cache directory: %+v", r)
	}
	uv := map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}}
	off := d58Run(t, uv, map[string]string{"UV_INDEX_STRATEGY": "unsafe-best-match"}, map[string]string{"/home/u/.config/uv/uv.toml": "index-strategy = \"first-index\"\n"}, nil)
	if r := zfu3Row(off, uvRows[2]); r.Status != StatusGAP || !strings.Contains(r.Detail, "that setting turns the gate off (decision 60)") {
		t.Errorf("a setting that turns the gate off: %+v", r)
	}
	for _, tc := range []struct {
		code, file, dir, off bool
		want                 string
	}{
		{false, false, true, false, "verify cannot confirm what that directory holds (decision 60)"},
		{false, true, false, false, "verify cannot confirm what that file sets (decision 59)"},
		{true, false, false, false, "verify cannot confirm what that other code enforces (decision 55)"},
		{false, false, false, true, "that setting turns the gate off (decision 60)"},
		{true, false, true, false, "verify cannot confirm what that other code or directory enforces (decisions 55 and 60)"},
		{false, true, true, true, "verify cannot confirm what that file, directory or setting enforces (decisions 59 and 60)"},
	} {
		if got := switchWhy(tc.code, tc.file, tc.dir, tc.off); got != tc.want {
			t.Errorf("switchWhy(%v, %v, %v, %v) = %q", tc.code, tc.file, tc.dir, tc.off, got)
		}
	}

	npm := d58Run(t, d60NpmShim.tools, map[string]string{"COREPACK_ENABLE_STRICT": "0"}, d60NpmShim.files, d60NpmShim.links)
	if r := zfu3Row(npm, d59Unrev); !strings.Contains(r.Detail, "COREPACK_ENABLE_STRICT") {
		t.Errorf("an npm Corepack shim alone: %+v", r)
	}

	tr := testfs.New(t)
	tr.Dirs("/zzv-d", "/zzv-d/pip")
	tr.File("/zzv-d/pip/pip.conf", "[global]\n", os.Getuid(), os.Getgid(), 0o644)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range []struct {
		dirs string
		want bool
	}{{"zzv-rel", false}, {" zzv-rel : ", false}, {"zzv-rel:/zzv-d", true}, {"/zzv-d/", true}} {
		c := &runCtx{env: map[string]string{"XDG_DATA_DIRS": tc.dirs}, opts: Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root()}}
		if got := c.dataDirsHold("pip", "pip.conf"); got != tc.want {
			t.Errorf("XDG_DATA_DIRS %q: %v, want %v", tc.dirs, got, tc.want)
		}
	}

	layer := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": "#!/bin/sh\n# Managed by ansible-supply-chain-security\nexport NPM_CONFIG_SAVE_EXACT=\"$(true)\"\n"}
	unread := d58Run(t, d59NpmPrefix, map[string]string{"NPM_CONFIG_SAVE_EXACT": "false"}, layer, nil)
	if p := zfu3Row(unread, "env layer propagation"); p.Status == StatusNA {
		t.Fatalf("propagation: %+v", p)
	}
	if r := zfu3Row(unread, d59Unrev); !strings.Contains(r.Detail, "NPM_CONFIG_SAVE_EXACT") {
		t.Errorf("a layer value sch cannot read: %+v", r)
	}
}
