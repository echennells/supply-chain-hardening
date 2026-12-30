//go:build linux || darwin || windows

package verify

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// d67Run is d66Run, with the environment of verify's last call to each tool.
func d67Run(t *testing.T, tc d66Case) (Report, []string, map[string][]string) {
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
	rep, seen := d631Run(t, d631With(s, env))
	return rep, ran, seen
}

// d67Shared lays out the tool directories decision 67 names: Homebrew's
// prefix (the user's own, writable by the admin group), a runner's tool
// cache (mode 0777), a shared directory writable by a group, the node
// images' yarn (another account's files, reached through a link), and
// pnpm/action-setup's ~/setup-pnpm (a tool's own node_modules, outside any
// checkout).
func d67Shared(tr *testfs.Tree) {
	tr.Dirs("/opt", "/usr/local", "/usr/local/bin")
	tr.Dir("/opt/homebrew", testfs.UID, testfs.OtherGID, 0o775)
	tr.Dir("/opt/homebrew/bin", testfs.UID, testfs.OtherGID, 0o775)
	tr.File("/opt/homebrew/bin/npm", "#!/usr/bin/env node\n", testfs.UID, testfs.OtherGID, 0o755)
	tr.File("/opt/homebrew/bin/node", "\x7fELF", testfs.UID, testfs.OtherGID, 0o755)
	tr.File("/opt/homebrew/bin/git", "\x7fELF", testfs.UID, testfs.OtherGID, 0o755)
	tc := "/opt/hostedtoolcache"
	for _, d := range []string{tc, tc + "/node", tc + "/node/22.1.0", tc + "/node/22.1.0/x64", tc + "/node/22.1.0/x64/bin"} {
		tr.Dir(d, testfs.UID, testfs.UserGID, 0o777)
	}
	tr.File(tc+"/node/22.1.0/x64/bin/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o777)
	tr.Dir("/opt/team", 0, 0, 0o755)
	tr.Dir("/opt/team/bin", 0, testfs.OtherGID, 0o2775)
	tr.File("/opt/team/bin/npm", "#!/bin/sh\n", 0, 0, 0o755)
	tr.Dir("/opt/yarn-v1.22.22", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Dir("/opt/yarn-v1.22.22/bin", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.File("/opt/yarn-v1.22.22/bin/yarn", "#!/bin/sh\n", testfs.Nobody, testfs.OtherGID, 0o755)
	tr.Link("/usr/local/bin/yarn", "/opt/yarn-v1.22.22/bin/yarn", 0, 0)
	for _, d := range []string{"/home/u/setup-pnpm", "/home/u/setup-pnpm/node_modules", "/home/u/setup-pnpm/node_modules/.bin"} {
		tr.Dir(d, testfs.UID, testfs.UserGID, 0o755)
	}
	tr.File("/home/u/setup-pnpm/node_modules/.bin/pnpm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/srv", 0, 0, 0o755)
	tr.Dir("/srv/app", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/srv/app/node_modules", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/srv/app/node_modules/.bin", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/srv/app/node_modules/.bin/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
}

// Decision 67: verify, as the user, asks the copy of a tool the shell would
// run wherever other accounts could write it (d67Shared), and from a
// node_modules outside the working directory's tree with no marker above
// it. Its gate rows are OK, PATH is vouched (the other tools' rows stay OK),
// there is no "on this shell's PATH" row, it runs that copy and no other
// copy of the tool, the copy's "#!/usr/bin/env" program comes from the same
// place, and the tools it asks have that directory on their PATH where the
// shell has it. The working directory is a checkout. CONTROL: on 367e5f6
// every case is GAP ("a directory verify does not trust", "a file verify
// does not trust", or "a project directory") and verify runs no copy.
func TestD67_SharedToolDirsAsked(t *testing.T) {
	base := d631Base(t, d631All(t), d631Need...)
	for _, tc := range []struct {
		d66Case
		tool, asked, dir string
	}{
		{d66Case: d66Case{name: "Homebrew's prefix (admin group)", path: "/opt/homebrew/bin:/usr/bin"}, tool: "npm", asked: "/opt/homebrew/bin/npm", dir: "/opt/homebrew/bin"},
		{d66Case: d66Case{name: "a runner's tool cache (0777)", path: "/opt/hostedtoolcache/node/22.1.0/x64/bin:/usr/bin"}, tool: "npm", asked: "/opt/hostedtoolcache/node/22.1.0/x64/bin/npm", dir: "/opt/hostedtoolcache/node/22.1.0/x64/bin"},
		{d66Case: d66Case{name: "a group-writable shared dir", path: "/opt/team/bin:/usr/bin"}, tool: "npm", asked: "/opt/team/bin/npm", dir: "/opt/team/bin"},
		{d66Case: d66Case{name: "a link to another account's file (the node images' yarn)", path: "/usr/local/bin:/usr/bin"}, tool: "yarn", asked: "/opt/yarn-v1.22.22/bin/yarn", dir: "/usr/local/bin"},
		{d66Case: d66Case{name: "pnpm/action-setup's ~/setup-pnpm", path: "/home/u/setup-pnpm/node_modules/.bin:/usr/bin"}, tool: "pnpm", asked: "/home/u/setup-pnpm/node_modules/.bin/pnpm", dir: "/home/u/setup-pnpm/node_modules/.bin"},
		{d66Case: d66Case{name: "node_modules outside the working directory, no marker", path: "/srv/app/node_modules/.bin:/usr/bin"}, tool: "npm", asked: "/srv/app/node_modules/.bin/npm", dir: "/srv/app/node_modules/.bin"},
	} {
		for _, user := range []bool{false, true} {
			tc.user, tc.prep = user, d67Shared
			tc.files = map[string]string{"/work/ws/.git/HEAD": "ref: x\n"}
			t.Run(tc.name+map[bool]string{false: "", true: ", user's policy"}[user], func(t *testing.T) {
				rep, ran, seen := d67Run(t, tc.d66Case)
				d66Check(t, rep, tc.tool, "", false)
				var copies []string
				for _, b := range ran {
					if filepath.Base(b) == tc.tool {
						copies = append(copies, b)
					}
				}
				if len(copies) == 0 || slices.ContainsFunc(copies, func(b string) bool { return b != tc.asked }) {
					t.Errorf("verify ran %v, want only %s", copies, tc.asked)
				}
				for _, p := range d631GateOK(base) {
					if r := zfu3Row(rep, p); r.Status != StatusOK {
						t.Errorf("%s: %+v, want OK (PATH vouched)", p, r)
					}
				}
				if r := zfu3Row(rep, tc.tool+" on this shell's PATH"); r.Protection != "" {
					t.Errorf("%+v", r)
				}
				var path []string
				for _, kv := range seen[tc.tool] {
					if v, ok := strings.CutPrefix(kv, "PATH="); ok {
						path = strings.Split(v, ":")
					}
				}
				at := slices.IndexFunc(path, func(d string) bool { return strings.HasSuffix(d, tc.dir) })
				usr := slices.IndexFunc(path, func(d string) bool { return strings.HasSuffix(d, "/usr/bin") })
				if at < 0 || usr < 0 || at > usr {
					t.Errorf("%s ran with PATH %v, want %s before /usr/bin", tc.tool, path, tc.dir)
				}
			})
		}
	}
}

// Decision 67 with decision 66's "#!/usr/bin/env" rule: verify reads the
// head of the shell's copy wherever other accounts could write it. Its node
// in the same Homebrew prefix is asked as is; one the shell would run from
// the checkout makes npm GAP, and verify runs neither. CONTROL: on 367e5f6
// both are GAP "from a directory verify does not trust".
func TestD67_SharedCopyInterpreter(t *testing.T) {
	const gap = "the shell would run npm with node from a project directory; verify does not run project code (decision 66)"
	for _, tc := range []struct {
		d66Case
		want string
	}{
		{d66Case: d66Case{name: "node beside it", path: "/opt/homebrew/bin:/usr/bin"}},
		{d66Case: d66Case{name: "node from the checkout", path: "/work/ws/node_modules/.bin:/opt/homebrew/bin:/usr/bin",
			files: map[string]string{"/work/ws/node_modules/.bin/node": "#!/bin/sh\n"}}, want: gap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.prep, tc.user = d67Shared, true
			rep, ran := d66Run(t, tc.d66Case)
			d66Check(t, rep, "npm", tc.want, tc.want == "")
			if got := d66RanUnder(ran, "/work/ws"); len(got) > 0 {
				t.Errorf("verify ran %v", got)
			}
			if asked := slices.Contains(ran, "/opt/homebrew/bin/npm"); asked != (tc.want == "") {
				t.Errorf("asked /opt/homebrew/bin/npm: %v (ran %v)", asked, ran)
			}
		})
	}
}

// Decision 67: root's side keeps the strict trust policy. As root, verify
// runs nothing and reads no session PATH, with every shared tool directory
// there (CONTROL: as the user the same tree runs the Homebrew npm), and
// only shellFile may use Peek to read bytes (TestD67_ShellFileNotForRoot).
// User-side project exclusion uses metadata only. Discovery retains the
// strict policy for every executable (TestProbeRefusesSharedToolDirs).
// Neither the project checks nor decision 68's presence checks can run
// through probe.Run as root (TestRunAsRootReturnsEmpty).
func TestD67_RootSideStaysStrict(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr", "/usr/bin", "/home", "/home/u", "/work", "/work/ws")
	d67Shared(tr)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	run := func(euid int, pol trust.Policy) []string {
		var ran []string
		Run(Options{blockSource: true,
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: pol, EUID: euid,
			Home: "/home/u", WorkDir: "/work/ws", Now: fixedNow,
			Env: map[string]string{"PATH": "/opt/homebrew/bin:/opt/hostedtoolcache/node/22.1.0/x64/bin:/opt/team/bin:/usr/local/bin:/home/u/setup-pnpm/node_modules/.bin:/usr/bin"},
			RunToolFn: func(bin string, _ []string, _ ...string) (string, bool) {
				ran = append(ran, fixtureTool(strings.TrimPrefix(bin, tr.Root)))
				return "", false
			},
		})
		return ran
	}
	if ran := run(0, trust.Root()); len(ran) > 0 {
		t.Errorf("as root verify ran %v", ran)
	}
	if ran := run(testfs.UID, trust.User(testfs.UID)); !slices.Contains(ran, "/opt/homebrew/bin/npm") {
		t.Errorf("CONTROL: as the user verify ran %v, want the Homebrew npm", ran)
	}
	// Who calls the unjudged walks, by name, in every non-test file of the
	// module.
	mod, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	callers := map[string][]string{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(mod, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		pkg, _ := filepath.Rel(mod, filepath.Dir(p))
		pkg = filepath.ToSlash(pkg)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Peek" || sel.Sel.Name == "Look") {
						caller := pkg + "." + fd.Name.Name
						callers[sel.Sel.Name] = append(callers[sel.Sel.Name], caller)
						if sel.Sel.Name == "Peek" && caller == "internal/probe.location" {
							size, ok := call.Args[1].(*ast.BasicLit)
							if !ok || size.Kind != token.INT || size.Value != "0" {
								t.Error("project path checks must never read file contents")
							}
						}
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := callers["Peek"]; !slices.Equal(got, []string{"cmd/sch.uvCutoffAtLogin", "internal/probe.uvDateOnly", "internal/probe.pipDateOnly", "internal/probe.pipDateOnly", "internal/probe.composerArchive", "internal/probe.ForShell", "internal/probe.location", "internal/probe.Content", "internal/probe.there", "internal/probe.versionOf", "internal/probe.blockWhy", "internal/probe.firstOnPath", "internal/verify.kindOnWindows", "internal/verify.fileOnWindows", "internal/verify.pnpmAsked", "internal/verify.ownSettingsFiles", "internal/verify.shellLook", "internal/wrapper.look", "internal/wrapper.CheckDir"}) {
		t.Errorf("Peek is called from %v, want only sch.uvCutoffAtLogin, probe.uvDateOnly, probe.pipDateOnly, probe.Content, probe.there, probe.versionOf, probe.blockWhy, probe.firstOnPath, verify.kindOnWindows, verify.fileOnWindows, verify.pnpmAsked, probe.composerArchive, probe.ForShell, probe.location, verify.ownSettingsFiles, verify.shellLook, wrapper.look and wrapper.CheckDir", got)
	}
	if got := callers["Look"]; !slices.Equal(got, []string{"cmd/sch.wrapperSteps", "cmd/sch.wrapperSteps", "cmd/sch.wrapperSteps", "cmd/sch.wrapperPlan", "internal/probe.npmOfNode", "internal/probe.npmOfNode", "internal/probe.onPath", "internal/probe.hasMarker", "internal/probe.files", "internal/probe.files", "internal/verify.ownFolder", "internal/verify.ownSettingsFiles", "internal/verify.harmlessStart", "internal/wrapper.lookup", "internal/wrapper.Exec"}) {
		t.Errorf("Look is called from %v, want only probe.npmOfNode, probe.onPath, probe.hasMarker, probe.files, verify.ownFolder, verify.harmlessStart, verify.ownSettingsFiles, sch.wrapperSteps, sch.wrapperPlan, wrapper.lookup and wrapper.Exec", got)
	}
}

// The copy selected by the user may be a shim even when its shared
// prefix is not eligible for strict release-directory validation.
func TestSharedGoShimSelectors(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, explicit := range []bool{false, true} {
			for _, version := range []string{"1.25.0", "missing"} {
				tc := d66Case{user: true, path: "/opt/team/shims:/usr/bin", env: map[string]string{"GOENV_VERSION": version}}
				if explicit {
					tc.env["GOENV_ROOT"] = "/opt/team"
				}
				if linked {
					tc.path = "/opt/links:/usr/bin"
				}
				tc.prep = func(tr *testfs.Tree) {
					tr.Dirs("/opt", "/opt/team", "/opt/team/shims", "/opt/team/versions", "/opt/team/versions/1.25.0", "/opt/links")
					tr.Dir("/opt/team", 0, testfs.OtherGID, 0o775)
					tr.File("/opt/team/shims/go", "#!/bin/sh\nexport GOENV_ROOT=\"/opt/team\"\n", 0, 0, 0o755)
					tr.Link("/opt/links/go", "/opt/team/shims/go", 0, 0)
				}
				rep, _, seen := d67Run(t, tc)
				selector := zfu3Row(rep, d64Selectors)
				if selector.Status != StatusWEAK || !invNames(selector.Detail, "GOENV_VERSION") ||
					slices.Contains(seen["go"], "GOENV_VERSION="+version) ||
					zfu3Row(rep, "go checksum verification").Status != StatusWEAK ||
					zfu3Row(rep, "go toolchain switching").Status != StatusWEAK {
					t.Errorf("linked=%t explicit=%t version=%s: selector %+v, checksum %+v", linked, explicit, version, selector, zfu3Row(rep, "go checksum verification"))
				}
			}
		}
	}
}
