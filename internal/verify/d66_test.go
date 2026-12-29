//go:build linux || darwin || windows

package verify

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const d66Project = "the shell would run npm from a project directory; verify does not run project code (decision 66)"

// d66Case is a session for decision 66: PATH, files (root-owned unless
// prep makes them), the working directory and the trust policy.
type d66Case struct {
	name    string
	path    string
	files   map[string]string
	prep    func(tr *testfs.Tree)
	env     map[string]string
	workDir string
	user    bool // the trust policy is the user's (uid testfs.UID), as for sch verify
}

func d66Run(t *testing.T, tc d66Case) (Report, []string) {
	t.Helper()
	s := d631All(t)
	s.files = maps.Clone(s.files)
	maps.Copy(s.files, tc.files)
	s.prep = tc.prep
	s.workDir = tc.workDir
	if tc.user {
		p := trust.User(testfs.UID)
		s.policy = &p
	}
	var ran []string
	s.ran = &ran
	env := map[string]string{"PATH": tc.path}
	maps.Copy(env, tc.env)
	rep, _ := d631Run(t, d631With(s, env))
	return rep, ran
}

// d66Rows checks each of tool's gate rows: GAP with want when want is set,
// else not GAP (and OK where ok).
func d66Check(t *testing.T, rep Report, tool, want string, ok bool) {
	t.Helper()
	for _, p := range d66Rows(tool) {
		r := zfu3Row(rep, p)
		switch {
		case want != "":
			if r.Status != StatusGAP || r.Detail != want {
				t.Errorf("%s: want GAP %q, got %+v", p, want, r)
			}
		case r.Status == StatusGAP:
			t.Errorf("%s: GAP: %+v", p, r)
		case ok && r.Status != StatusOK:
			t.Errorf("%s: want OK, got %+v", p, r)
		}
	}
}

func d66RanUnder(ran []string, dir string) []string {
	var out []string
	for _, b := range ran {
		if strings.HasPrefix(b, dir+"/") {
			out = append(out, b)
		}
	}
	return out
}

// Decision 66, review cases A1, A2 and ed.sh, with decision 67's project
// directory: where the shell would run npm from a project directory (a
// relative entry, an empty entry, an absolute entry inside the working
// directory's tree, node_modules there included whoever owns it, or below a
// checkout's marker, node_modules there included), verify runs no npm and
// the npm gate rows are GAP, naming no directory. CONTROL: on c132e1c every
// case grades the trusted /usr/bin/npm OK (and runs the checkout's npm in
// the absolute cases). Decision 67's shared tool directories, which this
// test made GAP in round 2, are TestD67_SharedToolDirsAsked's.
func TestD66_ShellCopyVerifyMayNotAsk(t *testing.T) {
	for _, tc := range []struct {
		d66Case
		want, dir string
		every     bool // the entry is taken as holding every tool
	}{
		{d66Case: d66Case{name: "A1 relative entry", path: "node_modules/.bin:/usr/bin", files: map[string]string{"/work/ws/node_modules/.bin/npm": "#!/bin/sh\n"}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "A2 empty entry", path: ":/usr/bin", files: map[string]string{"/work/ws/npm": "#!/bin/sh\n"}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "dot entry", path: ".:/usr/bin", files: map[string]string{"/work/ws/npm": "#!/bin/sh\n"}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "dotdot entry", path: "/work/ws/x/../node_modules/.bin:/usr/bin", files: map[string]string{"/work/ws/node_modules/.bin/npm": "#!/bin/sh\n", "/work/ws/x/f": "x"}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "dotdot after a link", path: "/opt/link/../bin:/usr/bin", files: map[string]string{"/work/ws/bin/npm": "#!/bin/sh\n"},
			prep: func(tr *testfs.Tree) {
				tr.Dirs("/opt", "/work/ws/sub")
				tr.Link("/opt/link", "/work/ws/sub", 0, 0)
			}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "empty entry, working directory unknown", path: ":/usr/bin", workDir: "-", files: map[string]string{"/work/ws/npm": "#!/bin/sh\n"}},
			want: "the shell would run npm from a directory named from the working directory, which verify could not read; verify does not ask a different copy instead (decision 66)", dir: "/work/ws", every: true},
		{d66Case: d66Case{name: "ed.sh node_modules by absolute path", path: "/work/ws/node_modules/.bin:/usr/bin", files: map[string]string{"/work/ws/node_modules/.bin/npm": "#!/bin/sh\n"}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "the checkout's node_modules, the user's own", path: "/work/ws/node_modules/.bin:/usr/bin", user: true,
			prep: func(tr *testfs.Tree) {
				tr.Dir("/work/ws/node_modules", testfs.UID, testfs.UserGID, 0o755)
				tr.Dir("/work/ws/node_modules/.bin", testfs.UID, testfs.UserGID, 0o755)
				tr.File("/work/ws/node_modules/.bin/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
			}}, want: d66Project, dir: "/work/ws"},
		{d66Case: d66Case{name: "node_modules below a marker, working directory elsewhere", path: "/srv/app/node_modules/.bin:/usr/bin", workDir: "/",
			files: map[string]string{"/srv/app/node_modules/.bin/npm": "#!/bin/sh\n", "/srv/app/.git/HEAD": "ref: x\n"}}, want: d66Project, dir: "/srv/app"},
		{d66Case: d66Case{name: "below a checkout's marker", path: "/home/u/src/p/bin:/usr/bin", files: map[string]string{"/home/u/src/p/bin/npm": "#!/bin/sh\n", "/home/u/src/p/.git/HEAD": "ref: refs/heads/main\n"}}, want: d66Project, dir: "/home/u/src"},
		{d66Case: d66Case{name: "hg marker", path: "/srv/p/bin:/usr/bin", files: map[string]string{"/srv/p/bin/npm": "#!/bin/sh\n", "/srv/p/.hg/requires": "store\n"}}, want: d66Project, dir: "/srv/p"},
		{d66Case: d66Case{name: "inside the working directory's tree", path: "/work/ws/tools:/usr/bin", user: true,
			prep: func(tr *testfs.Tree) {
				tr.Dir("/work/ws/tools", testfs.UID, testfs.UserGID, 0o755)
				tr.File("/work/ws/tools/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
			}}, want: d66Project, dir: "/work/ws"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "dotdot after a link" {
				testfs.NotOnWindows(t, "the text of a path counts there: /opt/link/../bin is /opt/bin")
			}
			rep, ran := d66Run(t, tc.d66Case)
			d66Check(t, rep, "npm", tc.want, false)
			if got := d66RanUnder(ran, tc.dir); len(got) > 0 {
				t.Errorf("verify ran %v", got)
			}
			if slices.Contains(ran, "/usr/bin/npm") {
				t.Error("verify asked a different npm (/usr/bin/npm)")
			}
			for _, p := range d66Rows("npm") {
				if strings.Contains(zfu3Row(rep, p).Detail, tc.dir) {
					t.Errorf("%s names the directory: %q", p, zfu3Row(rep, p).Detail)
				}
			}
			// The other tools are asked as before; PATH is not vouched.
			if r := zfu3Row(rep, "pnpm age gate"); tc.every && r.Status != StatusGAP || !tc.every && (r.Status != StatusWEAK || !strings.Contains(r.Detail, "PATH")) {
				t.Errorf("pnpm age gate: want WEAK naming PATH, got %+v", r)
			}
		})
	}
}

// Decision 66 controls: the shell's npm is the trusted one verify asks,
// with a project directory after it on PATH, a versioned home, a version
// manager's own clone, a global node_modules reached through a link, and
// the working directory at HOME or "/". npm stays OK and verify asks the
// shell's copy, and nothing else.
func TestD66_ShellCopyAsked(t *testing.T) {
	for _, tc := range []struct {
		d66Case
		asked string
	}{
		{d66Case: d66Case{name: "project dir after", path: "/usr/bin:/work/ws/node_modules/.bin", files: map[string]string{"/work/ws/node_modules/.bin/npm": "#!/bin/sh\n"}}, asked: "/usr/bin/npm"},
		{d66Case: d66Case{name: "versioned home", path: "/home/u/.local/bin:/usr/bin", files: map[string]string{"/home/u/.local/bin/npm": "#!/bin/sh\n", "/home/u/.git/HEAD": "ref: x\n"}}, asked: "/home/u/.local/bin/npm"},
		{d66Case: d66Case{name: "nvm clone", path: "/home/u/.nvm/versions/node/v24.1.0/bin:/usr/bin", files: map[string]string{"/home/u/.nvm/versions/node/v24.1.0/bin/npm": "#!/bin/sh\n", "/home/u/.nvm/.git/HEAD": "ref: x\n"}}, asked: "/home/u/.nvm/versions/node/v24.1.0/bin/npm"},
		{d66Case: d66Case{name: "global node_modules through a link", path: "/usr/local/bin:/usr/bin", files: map[string]string{"/usr/local/lib/node_modules/npm/bin/npm": "#!/bin/sh\n"},
			prep: func(tr *testfs.Tree) {
				tr.Dirs("/usr/local/bin")
				tr.Link("/usr/local/bin/npm", "../lib/node_modules/npm/bin/npm", 0, 0)
			}}, asked: "/usr/local/lib/node_modules/npm/bin/npm"},
		{d66Case: d66Case{name: "working directory at HOME", path: "/home/u/bin:/usr/bin", workDir: "/home/u", user: true,
			prep: func(tr *testfs.Tree) {
				tr.Dir("/home/u/bin", testfs.UID, testfs.UserGID, 0o755)
				tr.File("/home/u/bin/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
			}}, asked: "/home/u/bin/npm"},
		{d66Case: d66Case{name: "working directory a root-owned tree", path: "/usr/local/bin:/usr/bin", workDir: "/usr/local", files: map[string]string{"/usr/local/bin/npm": "#!/bin/sh\n"}}, asked: "/usr/local/bin/npm"},
		{d66Case: d66Case{name: "empty entry last (A3)", path: "/usr/bin:", files: map[string]string{"/work/ws/npm": "#!/bin/sh\n"}}, asked: "/usr/bin/npm"},
		{d66Case: d66Case{name: "not executable first", path: "/work/ws/node_modules/.bin:/usr/bin",
			prep: func(tr *testfs.Tree) {
				tr.Dirs("/work/ws/node_modules/.bin")
				tr.File("/work/ws/node_modules/.bin/npm", "#!/bin/sh\n", 0, 0, 0o644)
			}}, asked: "/usr/bin/npm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.workDir == "/usr/local" {
				testfs.NotOnWindows(t, "the account owns the files of a fixture there, and the system none")
			}
			rep, ran := d66Run(t, tc.d66Case)
			d66Check(t, rep, "npm", "", false)
			var npms []string
			for _, b := range ran {
				if strings.HasSuffix(b, "/npm") {
					npms = append(npms, b)
				}
			}
			if len(npms) == 0 || slices.ContainsFunc(npms, func(b string) bool { return !strings.HasSuffix(b, tc.asked) }) {
				t.Errorf("verify asked %v, want only %s", npms, tc.asked)
			}
			if r := zfu3Row(rep, "npm age gate"); r.Status == StatusGAP || strings.Contains(r.Detail, "decision 66") {
				t.Errorf("npm age gate: %+v", r)
			}
		})
	}
}

// Decision 66: the interpreter a tool's "#!/usr/bin/env" line names is found
// on PATH; where the shell would run it from a project directory, verify
// does not ask the tool. CONTROL: on c132e1c npm is OK.
func TestD66_EnvInterpreter(t *testing.T) {
	rep, ran := d66Run(t, d66Case{name: "node in the project", path: "/work/ws/node_modules/.bin:/usr/bin",
		files: map[string]string{"/usr/bin/npm": "#!/usr/bin/env node\n", "/work/ws/node_modules/.bin/node": "#!/bin/sh\n"}})
	d66Check(t, rep, "npm", "the shell would run npm with node from a project directory; verify does not run project code (decision 66)", false)
	if slices.Contains(ran, "/usr/bin/npm") {
		t.Error("verify ran /usr/bin/npm")
	}
	// Control: the shell's node is the trusted one.
	rep, _ = d66Run(t, d66Case{name: "node trusted", path: "/usr/bin:/work/ws/node_modules/.bin",
		files: map[string]string{"/usr/bin/npm": "#!/usr/bin/env node\n", "/usr/bin/node": "#!/bin/sh\n", "/work/ws/node_modules/.bin/node": "#!/bin/sh\n"}})
	d66Check(t, rep, "npm", "", true)
	if got, _ := probe.EnvInterpreter("#!/usr/bin/env -S node --no-warnings\n"); got != "node" {
		t.Errorf("env -S: %q", got)
	}
	for _, h := range []string{"#!/bin/sh\n", "#!/usr/bin/node\n", "\x7fELF", "#!/usr/bin/env\n", "#!/usr/bin/env ./x\n"} {
		if got, _ := probe.EnvInterpreter(h); got != "" {
			t.Errorf("%q: %q", h, got)
		}
	}
}

// Decision 66, VOLTA_BYPASS and the "system" release: a shim that hands
// over to the next copy on PATH goes through the same rule as the shell's
// own copy. CONTROL: on c132e1c the shim is asked and npm (python3's pip)
// is OK.
func TestD66_ShimHandOver(t *testing.T) {
	const volta = "/home/u/.volta/bin:/work/ws/node_modules/.bin:/usr/bin"
	vfiles := func(platform bool) map[string]string {
		f := map[string]string{"/home/u/.volta/bin/npm": "#!/bin/sh\n", "/work/ws/node_modules/.bin/npm": "#!/bin/sh\n"}
		if platform {
			f["/home/u/.volta/tools/user/platform.json"] = `{"node":{"runtime":"24.1.0","npm":null}}`
		}
		return f
	}
	const vgap = "the shell would run the npm that the volta shim hands over to (the next one on PATH) from a project directory; verify does not run project code (decision 66)"
	const asdf = "/home/u/.asdf/shims:/work/ws/node_modules/.bin:/usr/bin"
	const mise = "/home/u/.local/share/mise/shims:/work/ws/node_modules/.bin:/usr/bin"
	afiles := func(f, body string) map[string]string {
		return map[string]string{"/home/u/.asdf/shims/npm": "#!/usr/bin/env bash\n# asdf-plugin: nodejs 22.1.0\nexec /usr/local/bin/asdf exec \"npm\" \"$@\" # asdf_allow: ' asdf '\n",
			"/work/ws/node_modules/.bin/npm": "#!/bin/sh\n", "/home/u/" + f: body}
	}
	mfiles := func(f, body string) map[string]string {
		return map[string]string{"/home/u/.local/share/mise/shims/npm": "#!/bin/sh\n", "/work/ws/node_modules/.bin/npm": "#!/bin/sh\n", "/home/u/" + f: body}
	}
	agap := func(m string) string {
		return "the shell would run the npm that the " + m + " shim hands over to (the next one on PATH) from a project directory; verify does not run project code (decision 66)"
	}
	for _, tc := range []struct {
		d66Case
		tool, want string
	}{
		{d66Case: d66Case{name: "VOLTA_BYPASS", path: volta, files: vfiles(true), env: map[string]string{"VOLTA_BYPASS": "1"}}, tool: "npm", want: vgap},
		{d66Case: d66Case{name: "VOLTA_BYPASS empty", path: volta, files: vfiles(true), env: map[string]string{"VOLTA_BYPASS": ""}}, tool: "npm", want: vgap},
		{d66Case: d66Case{name: "volta without a platform", path: volta, files: vfiles(false)}, tool: "npm", want: vgap},
		{d66Case: d66Case{name: "volta control", path: volta, files: vfiles(true)}, tool: "npm"},
		{d66Case: d66Case{name: "volta platform not readable", path: volta, files: vfiles(false), prep: func(tr *testfs.Tree) {
			tr.Dirs("/home/u/.volta/tools/user")
			tr.File("/home/u/.volta/tools/user/platform.json", `{"node":{"runtime":"24.1.0","npm":null}}`, 0, 0, 0o666)
		}}, tool: "npm", want: vgap},
		{d66Case: d66Case{name: "asdf system", path: asdf, files: afiles(".tool-versions", "python 3.12.1\nnodejs system\n")}, tool: "npm", want: agap("asdf")},
		{d66Case: d66Case{name: "asdf control", path: asdf, files: afiles(".tool-versions", "nodejs 22.1.0\n")}, tool: "npm"},
		{d66Case: d66Case{name: "mise system", path: mise, files: mfiles(".config/mise/config.toml", "[tools]\nnode = \"system\"\n")}, tool: "npm", want: agap("mise")},
		{d66Case: d66Case{name: "mise control", path: mise, files: mfiles(".config/mise/config.toml", "[tools]\nnode = \"22.1.0\"\n")}, tool: "npm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, ran := d66Run(t, tc.d66Case)
			d66Check(t, rep, tc.tool, tc.want, false)
			if got := d66RanUnder(ran, "/work/ws"); len(got) > 0 {
				t.Errorf("verify ran %v", got)
			}
		})
	}
	const shims = "/home/u/.pyenv/shims"
	pfiles := func(version string) map[string]string {
		f := map[string]string{shims + "/python3": d631Shim("pyenv", "/home/u/.pyenv"), "/home/u/.pyenv/versions/3.12.1/bin/python3": "#!/bin/sh\n",
			"/work/ws/.git/HEAD": "ref: x\n", "/work/ws/.venv/bin/python3": "#!/bin/sh\n"}
		if version != "" {
			f["/home/u/.pyenv/version"] = version
		}
		return f
	}
	pgap := "the shell would run the python3 that the pyenv shim hands over to (the next one on PATH) from a project directory; verify does not run project code (decision 66)"
	ppath := shims + ":/work/ws/.venv/bin:/usr/bin"
	for _, tc := range []struct {
		d66Case
		want string
	}{
		{d66Case: d66Case{name: "PYENV_VERSION=system", path: ppath, files: pfiles("3.12.1\n"), env: map[string]string{"PYENV_VERSION": "system"}}, want: pgap},
		{d66Case: d66Case{name: "PYENV_VERSION=3.12.1:system", path: ppath, files: pfiles("3.12.1\n"), env: map[string]string{"PYENV_VERSION": "3.12.1:system"}}, want: pgap},
		{d66Case: d66Case{name: "global system", path: ppath, files: pfiles("system\n")}, want: pgap},
		{d66Case: d66Case{name: "no version file", path: ppath, files: pfiles("")}, want: pgap},
		{d66Case: d66Case{name: "empty version file", path: ppath, files: pfiles("\n")}, want: pgap},
		{d66Case: d66Case{name: "global release", path: ppath, files: pfiles("3.12.1\n")}},
		{d66Case: d66Case{name: "PYENV_VERSION release", path: ppath, files: pfiles("system\n"), env: map[string]string{"PYENV_VERSION": "3.12.1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, ran := d66Run(t, tc.d66Case)
			d66Check(t, rep, "python3", tc.want, false)
			if got := d66RanUnder(ran, "/work/ws"); len(got) > 0 {
				t.Errorf("verify ran %v", got)
			}
		})
	}
}

// Decision 66: PATH is vouched only where the shell's copies are the ones
// verify asks: an empty or relative entry anywhere, or a program the tools
// start (here node) that the shell would run from a project directory,
// leaves PATH unvouched, so the OK gate rows are WEAK naming PATH. CONTROL:
// on c132e1c the rows stay OK. Decision 67: one the shell would run from a
// directory other accounts can write (here git) leaves it vouched; CONTROL:
// on 367e5f6 that case is WEAK.
func TestD66_PathVouched(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, tc := range []d66Case{
		{name: "empty entry last", path: "/usr/bin:"},
		{name: "relative entry last", path: "/usr/bin:bin"},
		{name: "node in a project after", path: "/usr/bin:/work/ws/node_modules/.bin", files: map[string]string{"/work/ws/node_modules/.bin/node": "#!/bin/sh\n"}},
		{name: "git below a marker", path: "/srv/p/bin:/usr/bin", files: map[string]string{"/srv/p/bin/git": "#!/bin/sh\n", "/srv/p/.hg/requires": "store\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, _ := d66Run(t, tc)
			for _, p := range d631GateOK(base) {
				if r := zfu3Row(rep, p); r.Status != StatusWEAK || !strings.Contains(r.Detail, "PATH") {
					t.Errorf("%s: want WEAK naming PATH, got %+v", p, r)
				}
			}
		})
	}
	for _, tc := range []d66Case{
		{name: "plain", path: "/usr/bin"},
		{name: "node trusted, project after", path: "/usr/bin:/work/ws/node_modules/.bin", files: map[string]string{"/usr/bin/node": "#!/bin/sh\n", "/work/ws/node_modules/.bin/node": "#!/bin/sh\n"}},
		{name: "missing dir", path: "/nonexistent/bin:/usr/bin"},
		{name: "git in a group-writable dir (decision 67)", path: "/opt/team/bin:/usr/bin", prep: func(tr *testfs.Tree) {
			tr.Dirs("/opt")
			tr.Dir("/opt/team", 0, 0, 0o755)
			tr.Dir("/opt/team/bin", 0, testfs.OtherGID, 0o2775)
			tr.File("/opt/team/bin/git", "#!/bin/sh\n", 0, 0, 0o755)
		}},
		{name: "git in a tool's own node_modules (decision 67)", path: "/home/u/setup-pnpm/node_modules/.bin:/usr/bin", files: map[string]string{"/home/u/setup-pnpm/node_modules/.bin/git": "#!/bin/sh\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, _ := d66Run(t, tc)
			if got := d631GateOK(rep); !slices.Equal(got, d631GateOK(base)) {
				t.Errorf("OK rows %v, want %v", got, d631GateOK(base))
			}
		})
	}
}

// Decision 66: a project directory on PATH is not on the PATH verify gives
// the tools it asks, so a program a tool starts by name comes from where
// verify trusts. CONTROL: with project directories kept on it (mutant S31),
// npm's PATH holds /work/ws/bin.
func TestD66_ToolsPathHasNoProjectDir(t *testing.T) {
	s := d631All(t)
	s.files = maps.Clone(s.files)
	s.files["/work/ws/bin/sh"] = "#!/bin/sh\n"
	s.files["/work/ws/.git/HEAD"] = "ref: x\n"
	rep, seen := d631Run(t, d631With(s, map[string]string{"PATH": "/work/ws/bin:/usr/bin"}))
	if len(seen["npm"]) == 0 {
		t.Fatal("npm was not asked")
	}
	for _, kv := range seen["npm"] {
		if strings.HasPrefix(kv, "PATH=") && strings.Contains(kv, "/work/ws") {
			t.Errorf("npm ran with %s", kv)
		}
	}
	if r := zfu3Row(rep, "npm lifecycle scripts blocked"); r.Status != StatusWEAK || !strings.Contains(r.Detail, "PATH") {
		t.Errorf("sh in a project directory: want WEAK naming PATH, got %+v", r)
	}
}

// Derive the rows from genuinely absent tools. Using the grading table here
// would let a missing row go unnoticed in both the check and its test.
func TestD66_AbsentAndSkippedTools(t *testing.T) {
	absent, _ := d631Run(t, d631Setup{})
	files := map[string]string{}
	for _, name := range []string{"npm", "yarn", "pnpm", "bun", "bunx", "uv", "python3", "poetry", "go", "composer", "bundle", "cargo", "deno", "mvn", "gradle", "dotnet"} {
		files["/work/ws/node_modules/.bin/"+name] = "#!/bin/sh\n"
	}
	skipped, seen := d631Run(t, d631Setup{
		files: files,
		env:   map[string]string{"PATH": "/work/ws/node_modules/.bin:/usr/bin"},
	})
	if len(seen) != 0 {
		t.Fatalf("unexpected tool calls: %v", slices.Sorted(maps.Keys(seen)))
	}
	for _, label := range []string{"uv", "bundler publish-age gate"} {
		if r := zfu3Row(absent, label); r.Status != StatusNA || !strings.HasSuffix(r.Detail, " not installed") {
			t.Fatalf("absent control for %s: %+v", label, r)
		}
	}
	for _, r := range absent.Rows {
		if r.Status != StatusNA || !strings.HasSuffix(r.Detail, " not installed") {
			continue
		}
		got := zfu3Row(skipped, r.Protection)
		if got.Status != StatusGAP || got.Evidence != EvidencePresent || !strings.Contains(got.Detail, "from a project directory") {
			t.Errorf("%s: want GAP explaining the skipped copy, got %+v", r.Protection, got)
		}
	}
}

func TestD66_SkippedUVCounts(t *testing.T) {
	s := d631Setup{
		files: map[string]string{"/work/ws/node_modules/.bin/uv": "#!/bin/sh\n"},
		env:   map[string]string{"PATH": "/work/ws/node_modules/.bin:/usr/bin"},
	}
	rep, _ := d631Run(t, s)
	if r := findRow(t, rep, "uv"); r.Status != StatusGAP || r.Evidence != EvidencePresent {
		t.Errorf("skipped uv: %+v", r)
	}
	if !slices.Contains(rep.Result.ToolsSeen, "uv") || rep.ExitCode(false, "config") != 1 {
		t.Errorf("skipped uv missing from result: %+v", rep.Result)
	}
	s.files = nil
	control, _ := d631Run(t, s)
	if slices.Contains(control.Result.ToolsSeen, "uv") || rep.Result.Gaps != control.Result.Gaps+1 {
		t.Errorf("skipped %+v, absent %+v", rep.Result, control.Result)
	}
}

func TestProjectAliases(t *testing.T) {
	const dir = "/work/ws/node_modules/.bin"
	for _, tc := range []struct {
		name, wd, path string
		links          map[string]string
	}{
		{"working directory", "/work/alias", dir, map[string]string{"/work/alias": "/work/ws"}},
		{"search directory", "/work/ws", "/work/tools", map[string]string{"/work/tools": dir}},
		{"both aliases", "/work/alias", "/work/tools", map[string]string{"/work/alias": "/work/ws", "/work/tools": dir}},
		{"executable", "/work/ws", "/opt/bin", map[string]string{"/opt/bin/npm": dir + "/npm", "/opt/bin/git": dir + "/git"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631All(t)
			s.workDir = tc.wd
			s.files[dir+"/npm"] = "#!/bin/sh\n"
			s.files[dir+"/git"] = "#!/bin/sh\n"
			s.links = tc.links
			var ran []string
			s.ran = &ran
			rep, env := d631Run(t, d631With(s, map[string]string{"PATH": tc.path + ":/usr/bin"}))
			d66Check(t, rep, "npm", d66Project, false)
			if len(d66RanUnder(ran, dir)) != 0 || slices.Contains(ran, "/usr/bin/npm") {
				t.Errorf("unexpected launch %v", ran)
			}
			if len(env) == 0 {
				t.Fatal("unrelated tools skipped")
			}
			for tool, vars := range env {
				for _, v := range vars {
					if strings.HasPrefix(v, "PATH=") && (strings.Contains(v, dir) || strings.Contains(v, tc.path+":")) {
						t.Fatalf("%s inherited project path %s", tool, v)
					}
				}
			}
		})
	}
}

func TestLinkedHomeIsNotAProject(t *testing.T) {
	s := d631All(t)
	s.workDir = "/home/u"
	s.prep = func(tr *testfs.Tree) {
		if err := os.Rename(tr.Path("/home/u"), tr.Path("/data")); err != nil {
			t.Fatal(err)
		}
		tr.Link("/home/u", "/data", 0, 0)
		tr.Dir("/data/.local", testfs.UID, testfs.UserGID, 0755)
		tr.Dir("/data/.local/bin", testfs.UID, testfs.UserGID, 0755)
		tr.File("/data/.local/bin/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0755)
		tr.File("/data/.npmrc", "registry=https://example.invalid/\n", testfs.UID, testfs.UserGID, 0600)
	}
	p := trust.User(testfs.UID)
	s.policy = &p
	_, env := d631Run(t, d631With(s, map[string]string{"PATH": "/home/u/.local/bin:/usr/bin"}))
	if _, ok := env["npm"]; !ok {
		t.Errorf("home tool was skipped")
	}
}

func TestFilteredInterpreterDirectory(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	s := d631All(t)
	for _, p := range []string{"/early/git", "/work/ws/node_modules/.bin/git", "/runtime/node", "/usr/bin/node"} {
		s.files[p] = "#!/bin/sh\n"
	}
	s.files["/usr/bin/npm"] = "#!/usr/bin/env node\n"
	s.links = map[string]string{"/runtime/git": "/work/ws/node_modules/.bin/git"}
	rep, seen := d631Run(t, d631With(s, map[string]string{"PATH": "/early:/runtime:/usr/bin"}))
	if _, ok := seen["npm"]; ok {
		t.Fatal("ran with another interpreter")
	}
	if row := findRow(t, rep, "npm age gate"); row.Status != StatusGAP || !strings.Contains(row.Detail, "excluded") {
		t.Errorf("%+v", row)
	}
}

func TestD66FallbackInterpreter(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	testfs.RequireRoot(t)
	for _, project := range []bool{false, true} {
		files := map[string]string{
			"/home/u/tool/python3.12": "#!/bin/sh\n",
		}
		if project {
			files["/home/u/tool/.git"] = "fixture"
		}
		links := map[string]string{"/home/u/.local/bin/python3.12": "/home/u/tool/python3.12"}
		seen := false
		files["/usr/bin/bundle"] = "#!/usr/bin/env python3.12\n"
		d58RunWith(t, nil, nil, files, links, func(o *Options) {
			o.RunToolFn = func(bin string, _ []string, _ ...string) (string, bool) {
				if strings.HasSuffix(bin, "/bundle") {
					seen = true
				}
				return "Bundler version 4.1.2", true
			}
		})
		if seen == project {
			t.Errorf("project=%t queried Bundler=%t", project, seen)
		}
	}
}

func TestD66OmittedInterpreterDirectory(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	testfs.RequireRoot(t)
	for _, unsafe := range []bool{false, true} {
		target := "/home/u/installed"
		if unsafe {
			target += ":extra"
		}
		files := map[string]string{
			"/usr/bin/bundle":            "#!/usr/bin/env python3.12\n",
			target + "/python3.12":       "#!/bin/sh\n",
			"/home/u/project/python3.12": "#!/bin/sh\n",
			"/home/u/project/.git":       "fixture",
		}
		links := map[string]string{
			"/home/u/alias":                 target,
			"/home/u/.local/bin/python3.12": "/home/u/project/python3.12",
		}
		seen := false
		d58RunWith(t, nil, map[string]string{"PATH": "/home/u/alias:/usr/bin"}, files, links, func(o *Options) {
			o.RunToolFn = func(bin string, _ []string, _ ...string) (string, bool) {
				if strings.HasSuffix(bin, "/bundle") {
					seen = true
				}
				return "Bundler version 4.1.2", true
			}
		})
		if seen == unsafe {
			t.Errorf("unsafe=%t queried Bundler=%t", unsafe, seen)
		}
	}
}

func TestD66ChildPathInterpreterChain(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	testfs.RequireRoot(t)
	for _, project := range []bool{false, true} {
		files := map[string]string{
			"/home/u/helper/python":     "#!/usr/bin/env python3.12\n",
			"/home/u/helper/python3.12": "#!/missing/interpreter\n",
			"/home/u/later/python3.12":  "#!/bin/sh\n",
			"/usr/bin/bundle":           "#!/bin/sh\npython --version\n",
		}
		if project {
			files["/home/u/later/.git"] = "fixture"
		}
		links := map[string]string{"/home/u/bin/python3.12": "/home/u/later/python3.12"}
		seen := false
		env := map[string]string{"PATH": "/usr/bin:/home/u/helper:/home/u/bin"}
		d58RunWith(t, nil, env, files, links, func(o *Options) {
			o.RunToolFn = func(bin string, child []string, _ ...string) (string, bool) {
				if strings.HasSuffix(bin, "/bundle") {
					for _, v := range child {
						if path, ok := strings.CutPrefix(v, "PATH="); ok {
							seen = true
							if strings.Contains(path, "/home/u/bin") == project {
								t.Errorf("project=%t wrong interpreter directory selection", project)
							}
						}
					}
				}
				return "Bundler version 4.1.2", true
			}
		})
		if !seen {
			t.Fatal("expected installed Bundler")
		}
	}
}

func TestD66DirectToolInOmittedDirectory(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	testfs.RequireRoot(t)
	files := map[string]string{
		"/home/u/first/python3.12":    "#!/missing/interpreter\n",
		"/home/u/bin/bundle":          "#!/usr/bin/env python3.12\n",
		"/home/u/bin/python3.12":      "#!/bin/sh\n",
		"/home/u/checkout/npm":        "#!/bin/sh\n",
		"/home/u/checkout/python3.12": "#!/bin/sh\n",
		"/home/u/checkout/.git":       "fixture",
	}
	links := map[string]string{
		"/home/u/bin/npm":          "/home/u/checkout/npm",
		"/home/u/later/python3.12": "/home/u/checkout/python3.12",
	}
	env := map[string]string{"PATH": "/home/u/first:/home/u/bin:/home/u/later"}
	seen := false
	d58RunWith(t, nil, env, files, links, func(o *Options) {
		o.RunToolFn = func(bin string, child []string, _ ...string) (string, bool) {
			if strings.HasSuffix(bin, "/bundle") {
				for _, v := range child {
					if path, ok := strings.CutPrefix(v, "PATH="); ok {
						seen = true
						if strings.Contains(path, "/home/u/later") {
							t.Error("project interpreter left on child PATH")
						}
					}
				}
			}
			return "Bundler version 4.1.2", true
		}
	})
	if !seen {
		t.Fatal("expected installed Bundler")
	}
}

func TestD66_DirectInterpreter(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	for _, tc := range []struct {
		name, interpreter string
		allow             bool
	}{
		{"outside", "/opt/bin/installed", true},
		{"checkout", "/work/ws/bin/runner", false},
		{"link", "/opt/bin/alias", false},
		{"nested", "/opt/bin/launcher", false},
		{"relative", "./runner", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ran := d66Run(t, d66Case{path: "/usr/bin", user: true, files: map[string]string{
				"/usr/bin/npm":        "#!" + tc.interpreter + "\n",
				"/opt/bin/installed":  "fixture",
				"/opt/bin/launcher":   "#!/opt/bin/alias\n",
				"/work/ws/.git/HEAD":  "fixture",
				"/work/ws/bin/runner": "fixture",
			}, prep: func(tr *testfs.Tree) { tr.Link("/opt/bin/alias", "/work/ws/bin/runner", 0, 0) }})
			row := findRow(t, r, "npm age gate")
			if slices.Contains(ran, "/usr/bin/npm") != tc.allow || (row.Status == StatusGAP) == tc.allow || strings.Contains(row.Detail, "/work/ws") {
				t.Errorf("unexpected interpreter selection: %+v", row)
			}
		})
	}
}

// Use the kernel's read permissions. The verifier's tool runner is a spy,
// so the fixture never starts an executable from the fake filesystem.
func TestD66HeaderAccess(t *testing.T) {
	for _, tc := range []struct {
		name             string
		launcher, helper uint32
		wantQuery        bool
	}{
		{"readable", 0755, 0755, true},
		{"launcher", 0111, 0755, false},
		{"helper", 0755, 0111, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/etc", "/home", "/home/u", "/work", "/usr", "/usr/bin", "/opt", "/opt/bin")
			tr.File("/usr/bin/env", "fixture", 0, 0, 0755)
			tr.File("/usr/bin/npm", "#!/usr/bin/env node\n", 0, 0, tc.launcher)
			tr.File("/opt/bin/node", "fixture", 0, 0, tc.helper)
			want := "blocked"
			if tc.wantQuery {
				want = "asked"
			}
			if out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHeaderAccessChild", tr.Root, want, tc.name); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

func TestHeaderAccessChild(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, p := range []string{"/usr/bin/npm", "/opt/bin/node"} {
		if _, exec, err := r.Look(p); err != nil || !exec {
			t.Fatalf("expected executable %s, got %v", p, err)
		}
	}
	c := runCtx{opts: Options{Resolver: r}, projects: probe.NewProjectPaths(r, "/home/u", "/work")}
	bad := c.projects.UnsafeChildDirs([]string{"/opt/bin"}, c.interpreterHead)
	if bad["/opt/bin"] != (args[2] == "helper") {
		t.Fatal("unexpected helper directory decision")
	}
	asked := false
	rep := Run(Options{blockSource: true,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.User(testfs.UID), EUID: testfs.UID,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work", Hostname: "h", Now: fixedNow,
		Env: map[string]string{"PATH": "/usr/bin:/opt/bin"},
		RunToolFn: func(bin string, env []string, args ...string) (string, bool) {
			if strings.HasSuffix(bin, "/usr/bin/npm") {
				asked = true
			}
			return "", false
		},
	})
	row := findRow(t, rep, "npm age gate")
	if asked != (args[1] == "asked") || !asked && (row.Status != StatusGAP || !strings.Contains(row.Detail, "decision 66")) {
		t.Fatalf("asked=%v, got %+v", asked, row)
	}
}
