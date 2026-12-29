//go:build linux || darwin || windows

package verify

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// hostileProject switches off every protection that a project's files can
// reach, in the project and in a folder above it.
func hostileProject() map[string]string {
	files := map[string]string{
		"package.json":             `{"name":"demo","packageManager":"yarn@4.9.4","devEngines":{"packageManager":{"name":"npm","version":"9.0.0"}},"workspaces":["pkg/*"],"scripts":{"preinstall":"x","postinstall":"x"},"dependenciesMeta":{"demo":{"built":true}},"trustedDependencies":["demo"]}`,
		".npmrc":                   "ignore-scripts=false\nmin-release-age=0\nbefore=null\nregistry=https://example.invalid/\nminimum-release-age=0\nglobal-pnpmfile=x.cjs\n",
		".yarnrc.yml":              "ignorePath: false\nyarnPath: ./x.cjs\nplugins: [./x.cjs]\nenableScripts: true\nnpmMinimalAgeGate: 0\nnpmPreapprovedPackages: ['*']\ninjectEnvironmentFiles: [.env]\n",
		".yarnrc":                  "yarn-path \"./x.cjs\"\nignore-scripts false\n",
		"yarn.lock":                "",
		"pnpm-workspace.yaml":      "minimumReleaseAge: 0\nminimumReleaseAgeExclude: ['*']\nminimumReleaseAgeStrict: false\nignoreScripts: false\ndangerouslyAllowAllBuilds: true\nblockExoticSubdeps: false\nregistries: {default: 'https://example.invalid/'}\n",
		".pnpmfile.cjs":            "module.exports = {}\n",
		".pnpmfile.mjs":            "export default {}\n",
		"bunfig.toml":              "[install]\nignoreScripts = false\nminimumReleaseAge = 0\n",
		"uv.toml":                  "no-build = false\nexclude-newer = \"2100-01-01\"\n",
		"pyproject.toml":           "[project]\nname = 'demo'\n[tool.uv]\nno-build = false\nexclude-newer = '2100-01-01'\n",
		"poetry.toml":              "[solver]\nmin-release-age = 0\n[installer]\nno-binary = ':all:'\n",
		"pip.conf":                 "[global]\nonly-binary = :none:\n",
		"composer.json":            `{"config":{"allow-plugins":true,"policy":false},"scripts":{"post-install-cmd":"x"},"repositories":[{"type":"composer","url":"https://example.invalid"}]}`,
		".bundle/config":           "---\nBUNDLE_COOLDOWN: \"0\"\nBUNDLE_FROZEN: \"false\"\n",
		"Gemfile":                  "source 'https://example.invalid'\n",
		".cargo/config.toml":       "[registry]\nglobal-min-publish-age = '0'\n",
		"deno.json":                `{"minimumDependencyAge":0}`,
		"go.mod":                   "module demo\ntoolchain go1.99.0\n",
		"nuget.config":             "<configuration/>",
		"mvnw":                     "",
		"pom.xml":                  "<project><repositories><repository><url>https://example.invalid/</url></repository></repositories></project>",
		".mvn/maven.config":        "-s x.xml\n",
		"build.gradle":             "repositories { maven { url 'https://example.invalid' } }\n",
		"requirements.txt":         "-i https://example.invalid\n",
		".env":                     "BUN_CONFIG_REGISTRY=https://example.invalid/\n",
		".env.local":               "",
		".env.production":          "",
		".env.production.local":    "",
		"Directory.Build.props":    "<Project/>",
		"Directory.Build.targets":  "<Project/>",
		"Directory.Packages.props": "<Project/>",
		".mvn/extensions.xml":      "<extensions/>",
	}
	return files
}

// No project changes a row or the exit code (docs/v3/README.md), except one that
// asks for an old version of the tool (TestD83_ProjectAsksForAnOlderPnpm,
// TestProjectAsksForAnOlderVersion).
func TestProjectChangesNothing(t *testing.T) {
	run := func(files map[string]string, dir string) Report {
		s := projectSession(t)
		s.workDir = "/work/ws/src"
		s.files["/work/ws/src/file"] = ""
		for name, body := range files {
			s.files[dir+name] = body
		}
		r, _ := d631Run(t, s)
		assertCountInvariant(t, r)
		return r
	}
	want := run(nil, "")
	if len(want.Rows) < 30 || want.Result.OK == 0 {
		t.Fatalf("control: %d rows, %+v", len(want.Rows), want.Result)
	}
	var out strings.Builder
	FormatTable(&out, want, FormatOptions{})
	if !strings.HasSuffix(out.String(), "\nThese are your own defaults. A project can change them. sch verify found none of the files\nit knows for that, in this folder or above it.\n") {
		t.Errorf("the report does not say what it leaves out: %q", out.String())
	}
	files := hostileProject()
	files[".yarnrc.yml"] = strings.Replace(files[".yarnrc.yml"], "yarnPath: ./x.cjs\n", "", 1)
	for _, dir := range []string{"/work/ws/src/", "/work/ws/", "/work/"} {
		got := run(files, dir)
		for i, r := range got.Rows {
			if i >= len(want.Rows) || r != want.Rows[i] {
				t.Errorf("%s: %+v, want %+v", dir, r, want.Rows[i])
			}
		}
		if len(got.Rows) != len(want.Rows) || got.ExitCode(true, "any") != want.ExitCode(true, "any") {
			t.Errorf("%s: %d rows, want %d", dir, len(got.Rows), len(want.Rows))
		}
	}
}

// sch verify names the files with which a project can do so.
func TestProjectFilesNamed(t *testing.T) {
	run := func(dir, wd string, files map[string]string) (Report, string) {
		s := projectSession(t)
		s.workDir = wd
		s.files["/work/ws/src/file"] = ""
		for name, body := range files {
			s.files[dir+name] = body
		}
		r, _ := d631Run(t, s)
		var out strings.Builder
		FormatTable(&out, r, FormatOptions{})
		_, end, _ := strings.Cut(out.String(), "These are your own defaults.")
		return r, end
	}
	// Those of hostileProject that are not on the list: what a tool locks, its
	// recipes and programs, and a file that pip does not look for in a project.
	other := []string{"yarn.lock", "Gemfile", "requirements.txt", "build.gradle", "go.mod", "mvnw", "pip.conf"}
	project := hostileProject()
	for _, dir := range []string{"/work/ws/src/", "/work/ws/", "/work/"} {
		r, end := run(dir, "/work/ws/src", project)
		var got []string
		for _, f := range r.ProjectFiles {
			name, ok := strings.CutPrefix(f.Path, dir)
			if _, there := project[name]; !ok || !there || len(f.Tools) == 0 || slices.Contains(got, name) {
				t.Errorf("%s: names %+v", dir, f)
			}
			got = append(got, name)
			if want := map[string]string{".npmrc": "npm, pnpm, Yarn, Bun, Deno", "package.json": "npm, pnpm, Yarn, Bun, Corepack"}[name]; want != "" && strings.Join(f.Tools, ", ") != want {
				t.Errorf("%+v, want %s", f, want)
			}
		}
		for name := range project {
			if slices.Contains(got, name) == slices.Contains(other, name) {
				t.Errorf("%s: %s named: %v", dir, name, slices.Contains(got, name))
			}
		}
		if dir != "/work/ws/src/" && !strings.Contains(end, "\n  "+dir+".npmrc ") || dir == "/work/ws/src/" && !strings.Contains(end, "\n  .npmrc ") {
			t.Errorf("%s: %q", dir, end)
		}
	}

	// The person's own files in HOME are the defaults themselves.
	own := map[string]string{".npmrc": "", ".yarnrc.yml": "", ".yarnrc": "", ".bundle/config": "", ".cargo/config.toml": "", "package.json": "{}"}
	for _, wd := range []string{"/home/u", "/home/u/code/shop"} {
		s := map[string]string{"code/shop/file": ""}
		for name := range own {
			s[name] = own[name]
		}
		r, _ := run("/home/u/", wd, s)
		if len(r.ProjectFiles) != 1 || r.ProjectFiles[0].Path != "/home/u/package.json" {
			t.Errorf("%s: %+v", wd, r.ProjectFiles)
		}
	}

	// A folder of that name is no settings file, a long list is cut, and a
	// folder name cannot draw on the terminal.
	r, _ := run("/work/ws/src/", "/work/ws/src", map[string]string{"uv.toml/x": ""})
	if r.ProjectFiles == nil || len(r.ProjectFiles) != 0 {
		t.Errorf("%+v", r.ProjectFiles)
	}
	many := map[string]string{}
	for _, d := range []string{"", "a/", "a/b/"} {
		for _, name := range []string{".npmrc", ".yarnrc", "uv.toml", "poetry.toml", "deno.json", "package.json", "composer.json", "bunfig.toml"} {
			many[d+name] = ""
		}
	}
	if r, end := run("/work/ws/", "/work/ws/a/b", many); len(r.ProjectFiles) != 24 || !strings.HasSuffix(end, "\n  and 4 more, all of them in --json\n") {
		t.Errorf("%d files, %q", len(r.ProjectFiles), end)
	}
	if goosWindows {
		// No name there holds such a sign.
	} else if r, end := run("/work/e\x1b[31mvil\n/", "/work/e\x1b[31mvil\n/sub", map[string]string{"uv.toml": "", "sub/x": ""}); len(r.ProjectFiles) != 1 ||
		strings.ContainsAny(r.ProjectFiles[0].Path, "\x1b\n") || !strings.Contains(end, "\n  /work/evil /uv.toml ") {
		t.Errorf("%+v, %q", r.ProjectFiles, end)
	}

	// Too deep to look at everything: found nothing is no answer.
	for depth, known := range map[int]bool{63: true, 64: false} {
		wd := strings.Repeat("/d", depth)
		r, _ := run(wd, wd, map[string]string{"/file": ""})
		if goosWindows && len(r.ProjectSources) > 0 {
			continue // it took too long there, and verify says so
		}
		if (r.ProjectFiles != nil) != known {
			t.Errorf("%d folders: %+v", depth, r.ProjectFiles)
		}
	}

	// No known folder: say that nothing was looked for.
	if r, end := run("/work/ws/", "-", project); r.ProjectFiles != nil || end != " A project can change them, and sch verify did not look for one.\n" {
		t.Errorf("%+v, %q", r.ProjectFiles, end)
	}
}

func TestComposerOperationsEvent(t *testing.T) {
	for _, tc := range []struct{ events, want string }{
		{render.ComposerSkipScripts, StatusOK},
		{strings.ReplaceAll(render.ComposerSkipScripts, ",pre-operations-exec", ""), StatusGAP},
	} {
		r, _ := d631Run(t, d631With(d631All(t), map[string]string{"COMPOSER_SKIP_SCRIPTS": tc.events}))
		if row := findRow(t, r, "composer lifecycle scripts blocked"); row.Status != tc.want {
			t.Errorf("%+v", row)
		}
	}
}

func TestPipShellMismatch(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	s := projectSession(t)
	s.files["/opt/python/bin/pip"] = "#!/bin/sh\n"
	r, ran := d631Run(t, d631With(s, map[string]string{"PATH": "/opt/python/bin:/usr/bin"}))
	if row := findRow(t, r, "pip native age gate"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "python3 -m pip") {
		t.Errorf("%+v", row)
	}
	if _, ok := ran["pip"]; ok {
		t.Fatal("launched a second pip")
	}
}

// Where the active Python has no pip, the rows are about the pip on PATH: that
// of the Python in its first line. Without an answer they are GAP.
func TestPipOfAnotherPython(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const script = "import sys\nfrom pip._internal.cli.main import main\nif __name__ == '__main__':\n    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n    sys.exit(main())\n"
	const debian = "# -*- coding: utf-8 -*-\nimport re\nimport sys\n\nfrom pip._internal.cli.main import main\nif __name__ == \"__main__\":\n    sys.argv[0] = re.sub(r\"(-script\\.pyw|\\.exe)?$\", \"\", sys.argv[0])\n    sys.exit(main())\n"
	const uv = "import sys\nfrom pip._internal.cli.main import main\nif __name__ == \"__main__\":\n    if sys.argv[0].endswith(\"-script.pyw\"):\n        sys.argv[0] = sys.argv[0][:-11]\n    elif sys.argv[0].endswith(\".exe\"):\n        sys.argv[0] = sys.argv[0][:-4]\n    sys.exit(main())\n"
	const pip263 = "# -*- coding: utf-8 -*-\nimport re\nimport sys\nfrom pip._internal.cli.main import cli\nif __name__ == '__main__':\n    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n    sys.exit(cli())\n"
	const py, pip = "/opt/py/bin/python3.14", "/opt/py/bin/pip"
	const refused = "could not be asked"
	type entries = map[string]string
	for _, tc := range []struct {
		name, first, body string
		version           string
		files             entries
		status, detail    string
		noUser            bool
	}{
		{name: "pip", first: "#!" + py, body: script, status: StatusOK, detail: pip + ", because there is no python3 -m pip"},
		{name: "pip 26.3", first: "#!" + py, body: pip263, status: StatusOK, detail: pip + ", because there is no python3 -m pip"},
		{name: "pip3 of pip 26.3 beside it", first: "#!" + py, body: pip263, files: entries{"/opt/py/bin/pip3": "#!" + py + "\n" + pip263}, status: StatusOK, detail: pip},
		{name: "function of another package", first: "#!" + py, body: strings.Replace(pip263, "import cli", "import cli\nfrom other import cli", 1), status: StatusGAP, detail: refused},
		{name: "Debian", first: "#!" + py, body: debian, status: StatusOK, detail: pip},
		{name: "uv", first: "#!" + py, body: uv, status: StatusOK, detail: pip},
		{name: "Fedora", first: "#! " + py + " -sP", body: script, status: StatusOK, detail: pip, noUser: true},
		{name: "long path", first: "#!/bin/sh\n'''exec' " + py + " \"$0\" \"$@\"\n' '''", body: script, status: StatusOK, detail: pip},
		{name: "old pip", first: "#!" + py, body: script, version: "24.0", status: StatusGAP, detail: pip},
		{name: "another pip3", first: "#!" + py, body: script, files: entries{"/usr/bin/pip3": "#!/bin/sh\n"}, status: StatusWEAK, detail: "pip3 on PATH may select"},
		{name: "pip3 of another Python beside it", first: "#!" + py, body: script, files: entries{"/opt/py/bin/pip3": "#!/opt/old/bin/python3\n" + script}, status: StatusWEAK, detail: "pip3 on PATH may select"},
		{name: "pip3 of the same Python", first: "#!" + py, body: script, files: entries{"/opt/py/bin/pip3": "#!" + py + "\n" + script}, status: StatusOK, detail: pip},
		{name: "no answer", first: "#!" + py, body: script, version: "none", status: StatusGAP, detail: refused},
		{name: "shim", first: "#!/bin/sh", body: "exec shims exec pip \"$@\"\n", status: StatusGAP, detail: refused},
		{name: "changed script", first: "#!" + py, body: "import os\n" + script, status: StatusGAP, detail: refused},
		{name: "env", first: "#!/usr/bin/env python3", body: script, status: StatusGAP, detail: refused},
		{name: "no Python", first: "#!/opt/gone/bin/python3", body: script, status: StatusGAP, detail: refused},
		{name: "Python of a project", first: "#!/work/ws/env/bin/python3", body: script, files: entries{"/work/ws/env/bin/python3": "#!/bin/sh\n"}, status: StatusGAP, detail: refused},
		{name: "own pip without an answer", first: "#!" + py, body: script, files: entries{"/usr/lib/python3/dist-packages/pip/__main__.py": ""}, status: StatusGAP, detail: "pip gave no answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.tools["python3"] = map[string]string{}
			s.files[py], s.files[pip] = "#!/bin/sh\n", tc.first+"\n"+tc.body
			maps.Copy(s.files, tc.files)
			version := cmp.Or(tc.version, "26.3.1")
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				if tool == "pip" || tool == "pip3" {
					t.Error("ran " + tool)
				}
				if tool != "python3.14" {
					return "", false, false
				}
				if slices.Contains(env, "PYTHONNOUSERSITE=1") != tc.noUser {
					t.Errorf("%q", env)
				}
				switch args {
				case "-I -S -B -c " + pythonLayoutQuery:
					return `{"exe":"` + py + `","prefix":"/opt/py","lib":["/opt/py/lib/python3.14"],"sites":["/opt/py/lib/python3.14/site-packages"]}`, true, true
				case "-m pip --version":
					return "pip " + version + " from /opt/py/lib/python3.14/site-packages/pip\n", version != "none", true
				}
				return "global.only-binary=':all:'\nglobal.uploaded-prior-to='P2D'\n", true, true
			}
			r, _ := d631Run(t, d631With(s, map[string]string{"PATH": "/usr/bin:/opt/py/bin"}))
			assertCountInvariant(t, r)
			for _, name := range pipRows {
				want := tc.status
				if want != StatusGAP || name == "pip source-build blocking" && tc.version == "24.0" {
					want = map[string]string{"pip native age gate": want, "pip source-build blocking": StatusWEAK}[name]
				}
				if row := findRow(t, r, name); row.Status != want || !strings.Contains(row.Detail, tc.detail) {
					t.Errorf("want %s %q: %+v", want, tc.detail, row)
				}
			}
		})
	}
}

// Without any python3 the variables of the session still count for that pip.
func TestPipWithoutPython3(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const py, pip = "/opt/py/bin/python3.14", "/opt/py/bin/pip"
	for name, tc := range map[string]struct{ value, status string }{"LANG": {"C", StatusOK}, "PYTHONPATH": {"/opt/other", StatusWEAK}} {
		s := projectSession(t)
		answers := s.tools["python3"]
		delete(s.tools, "python3")
		s.files[py] = "#!/bin/sh\n"
		s.files[pip] = "#!" + py + "\nimport sys\nfrom pip._internal.cli.main import main\nif __name__ == '__main__':\n    sys.exit(main())\n"
		s.answer = func(tool string, _ []string, args string) (string, bool, bool) {
			if tool != "python3.14" {
				return "", false, false
			}
			if args == "-I -S -B -c "+pythonLayoutQuery {
				return `{"exe":"` + py + `","prefix":"/opt/py","lib":["/opt/py/lib/python3.14"],"sites":["/opt/py/lib/python3.14/site-packages"]}`, true, true
			}
			out, ok := answers[args]
			return out, ok, true
		}
		r, _ := d631Run(t, d631With(s, map[string]string{"PATH": "/usr/bin:/opt/py/bin", name: tc.value}))
		if row := findRow(t, r, "pip native age gate"); row.Status != tc.status || !strings.Contains(row.Detail, pip) {
			t.Errorf("%s: %+v", name, row)
		}
	}
}

func TestProjectPythonTakesPrecedenceOverSeparatePip(t *testing.T) {
	s := projectSession(t)
	s.files["/work/ws/node_modules/.bin/python3"] = "#!/bin/sh\n"
	s.files["/usr/bin/pip3"] = "#!/bin/sh\n"
	r, ran := d631Run(t, d631With(s, map[string]string{"PATH": "/work/ws/node_modules/.bin:/usr/bin"}))
	for _, name := range []string{"pip native age gate", "pip source-build blocking"} {
		if row := findRow(t, r, name); row.Status != StatusGAP || !strings.Contains(row.Detail, "project directory") {
			t.Errorf("%+v", row)
		}
	}
	for _, tool := range []string{"python3", "pip3"} {
		if _, ok := ran[tool]; ok {
			t.Errorf("launched %s", tool)
		}
	}
}

func TestPipPathKeepsReasons(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const fixed = "global.uploaded-prior-to='2026-12-06T00:00:00Z'\ninstall.only-binary=':all:'\n"
	for _, tc := range []struct {
		name, config, installed, mismatch string
	}{
		{"same directory", fixed, "pip pip3", ""},
		{"pip elsewhere", fixed, "pip3", "pip"},
		{"pip3 elsewhere", fixed, "pip", "pip3"},
		{"both elsewhere", fixed, "", "pip pip3"},
		{"short wait", "global.uploaded-prior-to='P1D'\n", "", "pip"},
		{"disabled wait", "global.uploaded-prior-to='P0D'\n", "", "pip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"python3": {
					"-m pip --version":                   "pip 26.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n",
					"-m pip config list --log /dev/null": tc.config,
				}},
				env:   map[string]string{"PATH": "/opt/PrivateSentinel/bin:/usr/bin"},
				files: map[string]string{},
			}
			for _, cmd := range strings.Fields(tc.installed) {
				s.files["/usr/bin/"+cmd] = "#!/bin/sh\n"
			}
			control, _ := d631Run(t, s)
			if tc.name == "disabled wait" {
				for _, gate := range pipRows {
					if gapClass(t, control, gate) != ClassConfig {
						t.Fatalf("expected configuration gap for %s", gate)
					}
				}
			}
			for _, cmd := range strings.Fields(tc.mismatch) {
				s.files["/opt/PrivateSentinel/bin/"+cmd] = "#!/bin/sh\n"
			}
			r, ran := d631Run(t, s)
			assertCountInvariant(t, r)
			for _, cmd := range []string{"pip", "pip3"} {
				if _, ok := ran[cmd]; ok {
					t.Fatal("ran " + cmd)
				}
			}
			for _, gate := range pipRows {
				before, after := findRow(t, control, gate), findRow(t, r, gate)
				if after.Status != before.Status || after.Evidence != before.Evidence || !strings.Contains(after.Detail, before.Detail) || strings.Contains(after.Detail, "PrivateSentinel") {
					t.Errorf("original %+v, new %+v", before, after)
				}
				if tc.mismatch == "" {
					if strings.Contains(after.Detail, "on PATH") {
						t.Errorf("unexpected warning: %+v", after)
					}
				} else if !strings.Contains(after.Detail, strings.ReplaceAll(tc.mismatch, " ", " and ")+" on PATH") || strings.Count(after.Detail, "python3 -m pip") != 1 {
					t.Errorf("missing or duplicate interpreter warning: %+v", after)
				}
			}
		})
	}
}
