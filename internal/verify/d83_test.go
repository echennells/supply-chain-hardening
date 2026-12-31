//go:build linux || darwin || windows

package verify

import (
	"maps"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 83: npm 12, pnpm 10 and later and bun run an install script of a
// dependency only if the project approves it, so sch leaves its block out there
// and verify accepts it. CONTROL: an older version without the block, and a
// setting that lets them all run, are gaps.
func TestD83_ToolsWithTheirOwnList(t *testing.T) {
	npm := func(ver, cfg string) map[string]map[string]string {
		return map[string]map[string]string{"npm": {"--version": ver + "\n",
			"config list --json --logs-dir=/dev/null/x --logs-max=0": cfg,
			"config list --logs-dir=/dev/null/x --logs-max=0":        "; no settings\n"}}
	}
	pnpm := func(ver, ignore, all string) map[string]map[string]string {
		return map[string]map[string]string{"pnpm": {"--version": ver + "\n",
			"config get ignore-scripts": ignore + "\n", "config get dangerously-allow-all-builds": all + "\n"}}
	}
	for _, tc := range []struct {
		name  string
		tools map[string]map[string]string
		env   map[string]string
		row   string
		want  string
		says  string
	}{
		{"npm 12", npm("12.2.3", `{"ignore-scripts":false,"dangerously-allow-all-scripts":false}`), nil, "npm lifecycle scripts blocked", StatusOK, "only if the project approves it"},
		{"npm 12 blocked", npm("12.2.3", `{"ignore-scripts":true,"dangerously-allow-all-scripts":false}`), nil, "npm lifecycle scripts blocked", StatusOK, "ignore-scripts=true"},
		{"npm 12 all", npm("12.2.3", `{"ignore-scripts":false,"dangerously-allow-all-scripts":true}`), nil, "npm lifecycle scripts blocked", StatusGAP, "dangerously-allow-all-scripts=true"},
		{"npm 12 all, variable", npm("12.2.3", `{"ignore-scripts":false,"dangerously-allow-all-scripts":false}`), map[string]string{"NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS": "true"}, "npm lifecycle scripts blocked", StatusGAP, "NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS lets every install script run"},
		{"npm 12 silent", npm("12.2.3", `{"ignore-scripts":false}`), nil, "npm lifecycle scripts blocked", StatusGAP, "ignore-scripts=false"},
		{"npm 11", npm("11.19.1", `{"ignore-scripts":false,"dangerously-allow-all-scripts":false}`), nil, "npm lifecycle scripts blocked", StatusGAP, "ignore-scripts=false"},
		{"pnpm 12", pnpm("12.29.0", "false", "undefined"), nil, "pnpm lifecycle scripts blocked", StatusWEAK, "only if the project approves it"},
		{"pnpm 10", pnpm("10.34.10", "undefined", "false"), nil, "pnpm lifecycle scripts blocked", StatusWEAK, "only if the project approves it"},
		{"pnpm 10 all", pnpm("10.34.10", "false", "true"), nil, "pnpm lifecycle scripts blocked", StatusGAP, "dangerously-allow-all-builds"},
		{"pnpm 12 all, variable", pnpm("12.29.0", "false", "false"), map[string]string{"pnpm_config_dangerously_allow_all_builds": "true"}, "pnpm lifecycle scripts blocked", StatusGAP, "pnpm_config_dangerously_allow_all_builds"},
		{"pnpm 9", pnpm("9.15.9", "false", "undefined"), nil, "pnpm lifecycle scripts blocked", StatusGAP, "did not report ignore-scripts=true"},
		{"bun", map[string]map[string]string{"bun": {"--version": "1.4.5\n"}}, nil, "bun install scripts blocked", StatusWEAK, "only if the project trusts it"},
		{"old bun", map[string]map[string]string{"bun": {"--version": "1.1.38\n"}}, nil, "bun install scripts blocked", StatusGAP, "added in bun 1.2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{}
			maps.Copy(env, tc.env)
			rep, _ := d631Run(t, d631Setup{tools: tc.tools, env: env, sourceAllowed: true})
			assertCountInvariant(t, rep)
			if row := findRow(t, rep, tc.row); row.Status != tc.want || !strings.Contains(row.Detail, tc.says) {
				t.Errorf("%+v; want %s with %q", row, tc.want, tc.says)
			}
		})
	}
}

// Decision 83: a pip or uv that may build from source is a choice, not a gap.
// A block that is there all the same is told as before.
func TestD83_SourceBuildsAreAChoice(t *testing.T) {
	run := func(allowed bool, pip, uv string) (Row, Row) {
		s := projectSession(t)
		s.sourceAllowed = allowed
		s.tools["uv"] = map[string]string{"--version": "uv 0.14.0\n"}
		s.tools["python3"]["-m pip config list --log /dev/null"] += pip
		if s.files == nil {
			s.files = map[string]string{}
		}
		s.files["/home/u/.config/uv/uv.toml"] = uv
		rep, _ := d631Run(t, s)
		assertCountInvariant(t, rep)
		return findRow(t, rep, "pip source-build blocking"), findRow(t, rep, "uv sdist builds blocked")
	}
	const pipOpen = "install.only-binary=':none:'\n"
	for _, r := range func() []Row { a, b := run(true, pipOpen, ""); return []Row{a, b} }() {
		if r.Status != StatusNA || r.Evidence != EvidenceByDesign || !strings.Contains(r.Detail, "--block-source-builds") {
			t.Errorf("source builds allowed: %+v", r)
		}
	}
	for _, r := range func() []Row { a, b := run(false, pipOpen, ""); return []Row{a, b} }() {
		if r.Status != StatusGAP {
			t.Errorf("CONTROL, the block was asked for: %+v", r)
		}
	}
	if _, u := run(true, pipOpen, "no-build = true\n"); u.Status != StatusWEAK {
		t.Errorf("a block that is there: %+v", u)
	}
}

// Decision 83: a record of --block-source-builds makes a missing block a gap.
// Without one, the files in /etc are asked for the wait.
func TestD83_WantedByTheRecord(t *testing.T) {
	const rec = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z","release_age_hours":48,"home_only":true@},"files":{}}`
	for want, extra := range map[string]string{StatusNA: "", StatusGAP: `,"block_source_builds":true`} {
		s := projectSession(t)
		s.sourceAllowed = true
		s.tools["uv"] = map[string]string{"--version": "uv 0.14.0\n"}
		s.tools["python3"]["-m pip config list --log /dev/null"] += "install.only-binary=':none:'\n"
		if s.files == nil {
			s.files = map[string]string{}
		}
		s.files["/home/u/.config/uv/uv.toml"] = ""
		s.files[UserRecordPath("/home/u/.config")] = strings.Replace(rec, "@", extra, 1)
		rep, _ := d631Run(t, s)
		for _, row := range []string{"pip source-build blocking", "uv sdist builds blocked"} {
			if r := findRow(t, rep, row); r.Status != want {
				t.Errorf("%q: %+v, want %s", extra, r, want)
			}
		}
	}
}

func TestD83_WaitInTheSystemFiles(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ pip, uv, want string }{
		{"[global]\nuploaded-prior-to = 2026-12-01T00:00:00Z\n", "exclude-newer = \"2026-12-01T00:00:00Z\"\n", StatusWEAK},
		{"[global]\nindex-url = https://pypi.org/simple\n", "offline = false\n", StatusGAP},
		{"[global]\nuploaded-prior-to =\n", "exclude-newer = \"\"\n", StatusGAP},
		{"# uploaded-prior-to = P2D\n[global]\n", "# exclude-newer = \"48 hours\"\n", StatusGAP},
		{"[install]\nuploaded-prior-to = P2D\n", "[pip]\nexclude-newer = \"48 hours\"\n", StatusGAP},
	} {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/etc/uv")
		tr.Dirs(root.PipConfigDir)
		tr.File("/etc/uv/uv.toml", tc.uv, 0, 0, 0o644)
		tr.File(root.PipConfigDir+"/pip.conf", tc.pip, 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		rep := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow})
		r.Close()
		for _, row := range []string{"pip system config", "uv system config"} {
			if got := findRow(t, rep, row); got.Status != tc.want {
				t.Errorf("%q %q: %+v, want %s", tc.pip, tc.uv, got, tc.want)
			}
		}
	}
}

// Decision 83: pnpm 10 and later hand over to the pnpm that a project asks for.
// An older one has no list of approved scripts and no wait, so the rows about
// the person's own pnpm are not a plain OK in such a project. What each host
// does with these files was measured with the real pnpm.
func TestD83_ProjectAsksForAnOlderPnpm(t *testing.T) {
	const scripts, wait = "pnpm lifecycle scripts blocked", "pnpm age gate"
	const p10, p11, p12 = "10.34.10", "11.29.1", "12.29.0"
	run := func(host string, files, env, says map[string]string) Report {
		all := map[string]string{"/work/ws/src/file": ""}
		maps.Copy(all, files)
		tool := map[string]string{"--version": host + "\n", "config get ignore-scripts": "false\n", "config get dangerously-allow-all-builds": "false\n",
			"config get minimum-release-age": "4320\n", "config get manage-package-manager-versions": "undefined\n", "config get pm-on-fail": "undefined\n"}
		maps.Copy(tool, says)
		rep, _ := d631Run(t, d631Setup{sourceAllowed: true, files: all, env: env, workDir: "/work/ws/src", tools: map[string]map[string]string{"pnpm": tool}})
		assertCountInvariant(t, rep)
		return rep
	}
	one := func(body string) map[string]string { return map[string]string{"/work/ws/package.json": body} }
	pm := func(v string) map[string]string { return one(`{"packageManager":"pnpm@` + v + `"}`) }
	dev := func(v string) map[string]string {
		return one(`{"devEngines":{"packageManager":{"name":"pnpm","version":"` + v + `"}}}`)
	}
	and := func(a map[string]string, path, body string) map[string]string {
		a = maps.Clone(a)
		a[path] = body
		return a
	}
	for _, tc := range []struct {
		name          string
		files, env    map[string]string
		says          map[string]string
		scripts, wait string // the hosts that hand over, by their first two digits
	}{
		{name: "9", files: pm("9.15.9+sha512.abc"), scripts: "10 11 12", wait: "10 11 12"},
		{name: "10.15", files: pm("10.15.0"), scripts: "10 11 12", wait: "10 11 12"},
		{name: "10.25", files: pm("10.25.0"), scripts: "10 11 12"},
		{name: "10.26", files: pm("10.26.0")},
		{name: "a byte-order mark", files: one("\ufeff" + `{"packageManager":"pnpm@9.15.9"}`), scripts: "10 11 12", wait: "10 11 12"},
		{name: "a second key in small letters", files: one(`{"packageManager":"pnpm@9.15.9","packagemanager":"yarn@4.0.0"}`), scripts: "10 11 12", wait: "10 11 12"},
		{name: "devEngines", files: dev("9.15.9"), scripts: "11 12", wait: "11 12"},
		{name: "^", files: dev("^9.1"), scripts: "11 12", wait: "11 12"},
		{name: "~", files: dev("~9.15"), scripts: "11 12", wait: "11 12"},
		{name: "x", files: dev("9.x"), scripts: "11 12", wait: "11 12"},
		{name: ">= <", files: dev(">=9 <10"), scripts: "11 12", wait: "11 12"},
		{name: "> = apart", files: dev(">= 9.0.0 < 10.0.0"), scripts: "11 12", wait: "11 12"},
		{name: "<", files: dev("<10"), scripts: "11 12", wait: "11 12"},
		{name: "||", files: dev("9.15.8 || 9.15.9"), scripts: "11 12", wait: "11 12"},
		{name: "-", files: dev("8.0 - 9"), scripts: "11 12", wait: "11 12"},
		{name: "up to 10.15", files: dev(">=9 <=10.15"), scripts: "11 12", wait: "11 12"},
		{name: "9 or 10", files: dev("9 || 10")},
		{name: "a tag", files: dev("latest-9"), scripts: "11 12", wait: "11 12"},
		{name: "a list", files: one(`{"devEngines":{"packageManager":[{"name":"npm","version":"10"},{"name":"pnpm","version":"8.x"}]}}`), scripts: "11 12", wait: "11 12"},
		{name: "both, devEngines is old", files: one(`{"packageManager":"pnpm@10.34.10","devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9"}}}`), scripts: "11 12", wait: "11 12"},
		{name: "both, packageManager is old", files: one(`{"packageManager":"pnpm@9.15.9","devEngines":{"packageManager":{"name":"pnpm","version":">=10"}}}`), scripts: "10", wait: "10"},
		{name: "the workspace asks, the package names another", files: and(and(pm("9.15.9"), "/work/ws/pnpm-workspace.yaml", ""), "/work/ws/src/package.json", `{"packageManager":"pnpm@10.34.10"}`), scripts: "10 11 12", wait: "10 11 12"},
		{name: "9, blocked in ~/.npmrc", files: and(pm("9.15.9"), "/home/u/.npmrc", "ignore-scripts=true\n"), wait: "10 11 12"},
		{name: "9, blocked by the variable", files: pm("9.15.9"), env: map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true"}, wait: "10 11 12"},
		{name: "a folder above without a workspace", files: and(pm("9.15.9"), "/work/ws/src/package.json", `{"name":"a"}`)},
		{name: "the package asks, the workspace does not", files: and(and(one(`{"name":"a"}`), "/work/ws/pnpm-workspace.yaml", ""), "/work/ws/src/package.json", `{"packageManager":"pnpm@9.15.9"}`)},
		{name: "package.yaml", files: map[string]string{"/work/ws/package.yaml": "name: a\npackageManager: pnpm@9.15.9\n"}, scripts: "10 11 12", wait: "10 11 12"},
		{name: "package.json5", files: map[string]string{"/work/ws/package.json5": "{name: 'a', packageManager: 'pnpm@9.15.9'}"}, scripts: "10 11 12", wait: "10 11 12"},
		{name: "package.yaml with a new one", files: map[string]string{"/work/ws/package.yaml": "packageManager: pnpm@10.34.10\n"}},
		{name: "package.yaml beside package.json", files: and(one(`{"name":"a"}`), "/work/ws/package.yaml", "packageManager: pnpm@9.15.9\n")},
		{name: "package.yaml, a line that is a comment", files: map[string]string{"/work/ws/package.yaml": "name: a\n# packageManager: pnpm@9.15.9\npackageManager: pnpm@10.34.10\n"}},
		{name: "package.json5, a comment", files: map[string]string{"/work/ws/package.json5": "{name: 'a', // packageManager: 'pnpm@9.15.9'\n}"}},
		{name: "package.yaml with another engine", files: map[string]string{"/work/ws/package.yaml": "devEngines:\n  runtime: {name: node, version: 9.15.9}\nscripts:\n  x: pnpm run y\n"}},
		{name: "package.yaml, both", files: map[string]string{"/work/ws/package.yaml": "packageManager: pnpm@10.34.10\ndevEngines:\n  runtime: {name: node, version: 22}\n  packageManager:\n    name: pnpm\n    version: 9.15.9\nversion: 1.0.0\n"}, scripts: "11 12", wait: "11 12"},
		{name: "package.yaml, quotes in a script", files: map[string]string{"/work/ws/package.yaml": "scripts:\n  t: \"jest \\\"a b\\\"\"\npackageManager: pnpm@9.15.9\n"}, scripts: "10 11 12", wait: "10 11 12"},
		{name: "package.json5, escapes in a script", files: map[string]string{"/work/ws/package.json5": "{scripts: {t: 'a\\nb \\\\.js$', u: 0x1}}"}},
		// pnpm 10.34.10 follows 3,000 levels and stops with an error at 5,000 (MEASURED).
		{name: "deep", files: one(`{"x":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + `,"packageManager":"pnpm@9.15.9"}`), scripts: "10 11 12", wait: "10 11 12"},
		{name: "package.json5, a number sign in a text", files: map[string]string{"/work/ws/package.json5": "{description: 'fix # 1', packageManager: 'pnpm@9.15.9',}"}, scripts: "10 11 12", wait: "10 11 12"},
		{name: "a form that is not read, with nothing about pnpm", files: map[string]string{"/work/ws/package.yaml": "name: &x a\nother: *x\n"}},
		{name: "no project"},
		{name: "this pnpm or newer", files: dev(">=10")},
		{name: "any", files: dev("*")},
		{name: "any from 9", files: dev(">=9")},
		{name: "latest", files: dev("latest")},
		{name: "only a warning", files: one(`{"devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9","onFail":"warn"}}}`)},
		{name: "Yarn", files: one(`{"packageManager":"yarn@4.9.4"}`)},
		{name: "switched off in 10", files: pm("9.15.9"), says: map[string]string{"config get manage-package-manager-versions": "false\n"}, scripts: "11 12", wait: "11 12"},
		{name: "switched off in 11", files: pm("9.15.9"), says: map[string]string{"config get pm-on-fail": "ignore\n"}, scripts: "10", wait: "10"},
		{name: "not JSON", files: one(`{"packageManager":"pnpm@9.15.9"`)},
	} {
		for _, host := range []string{p10, p11, p12} {
			rep := run(host, tc.files, tc.env, tc.says)
			for row, want := range map[string]bool{scripts: strings.Contains(tc.scripts, host[:2]), wait: strings.Contains(tc.wait, host[:2])} {
				r := findRow(t, rep, row)
				if got := strings.Contains(r.Detail, "this project asks for pnpm"); got != want || got && (r.Status == StatusOK || !strings.Contains(r.Detail, "/work/ws/package.")) {
					t.Errorf("%s, pnpm %s: %+v, want the project named: %v", tc.name, host, r, want)
				}
			}
		}
	}
	rep := run(p12, one(`{"x":"`+strings.Repeat("a", maxProjectFile)+`"}`), nil, nil)
	if r := findRow(t, rep, scripts); !strings.Contains(r.Detail, "sch could not read /work/ws/package.json") {
		t.Errorf("too long: %+v", r)
	}
	for _, text := range []string{"packageManager: &x pnpm@9.15.9\n", "packageManager: >-\n  pnpm@9.15.9\n"} {
		rep = run(p12, map[string]string{"/work/ws/package.yaml": text}, nil, nil)
		if r := findRow(t, rep, scripts); r.Status == StatusOK || !strings.Contains(r.Detail, "sch could not read /work/ws/package.yaml") {
			t.Errorf("%q: %+v", text, r)
		}
	}
}

// Decision 83: Corepack starts the version that a project asks for, by rules of
// its own (CHECKED, Corepack 0.36.0), for npm too. CONTROL: a tool that is no
// link of Corepack.
func TestD83_CorepackStartsAnOlderOne(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const p10, n12 = "pnpm 10.34.10", "npm 12.2.3"
	pm := func(v string) string { return `{"packageManager":"` + v + `"}` }
	dev := func(name, v string) string {
		return `{"devEngines":{"packageManager":{"name":"` + name + `","version":"` + v + `","onFail":"warn"}}}`
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		env   map[string]string
		off   bool
		asked string // the tools with a warning
	}{
		{name: "devEngines", files: map[string]string{"/work/ws/package.json": dev("pnpm", "9.15.9")}, asked: "pnpm"},
		{name: "a range", files: map[string]string{"/work/ws/package.json": dev("pnpm", "^9")}, asked: "pnpm"},
		{name: "a range over old and new ones", files: map[string]string{"/work/ws/package.json": dev("pnpm", "^9 || ^12")}, asked: "pnpm"},
		{name: "a range with this one", files: map[string]string{"/work/ws/package.json": dev("pnpm", ">=9")}},
		{name: "devEngines for npm", files: map[string]string{"/work/ws/package.json": dev("npm", "10.9.9")}, asked: "npm"},
		{name: "npm", files: map[string]string{"/work/ws/package.json": pm("npm@10.9.9")}, asked: "npm"},
		{name: "the topmost devEngines", files: map[string]string{"/work/package.json": dev("npm", "10.9.9"), "/work/ws/package.json": "{}"}, asked: "npm"},
		{name: "the nearest packageManager", files: map[string]string{"/work/package.json": pm("npm@10.9.9"), "/work/ws/package.json": pm("npm@12.2.3")}},
		{name: "packageManager before devEngines", files: map[string]string{"/work/ws/package.json": `{"packageManager":"npm@12.2.3","devEngines":{"packageManager":{"name":"npm","version":"10.9.9"}}}`}},
		{name: "a list, which it passes over", files: map[string]string{"/work/ws/package.json": `{"devEngines":{"packageManager":[{"name":"npm","version":"10.9.9"}]}}`}},
		{name: "switched off", files: map[string]string{"/work/ws/package.json": pm("npm@10.9.9")}, env: map[string]string{"COREPACK_ENABLE_PROJECT_SPEC": "0"}},
		{name: "blocked", files: map[string]string{"/work/ws/package.json": pm("npm@11.12.0"), "/home/u/.npmrc": "ignore-scripts=true\n"}},
		{name: "CONTROL, no Corepack", files: map[string]string{"/work/ws/package.json": dev("npm", "10.9.9")}, off: true},
	} {
		s := d631Setup{sourceAllowed: true, files: map[string]string{}, links: map[string]string{}, env: tc.env, tools: map[string]map[string]string{
			"npm": {"--version": n12[4:] + "\n", "config list --json --logs-dir=/dev/null/x --logs-max=0": `{"ignore-scripts":false,"dangerously-allow-all-scripts":false,"min-release-age":3}`,
				"config list --logs-dir=/dev/null/x --logs-max=0": "; no settings\n"},
			"pnpm": {"--version": p10[5:] + "\n", "config get ignore-scripts": "false\n", "config get dangerously-allow-all-builds": "false\n", "config get minimum-release-age": "4320\n"}}}
		maps.Copy(s.files, tc.files)
		if !tc.off {
			for _, tool := range []string{"npm", "pnpm"} {
				s.tools[tool+".js"] = s.tools[tool]
				s.files["/usr/lib/node_modules/corepack/dist/"+tool+".js"] = "#!/usr/bin/env node\n"
				s.links["/usr/bin/"+tool] = "../lib/node_modules/corepack/dist/" + tool + ".js"
			}
		}
		rep, _ := d631Run(t, s)
		assertCountInvariant(t, rep)
		for _, tool := range []string{"npm", "pnpm"} {
			r := findRow(t, rep, tool+" lifecycle scripts blocked")
			if got := strings.Contains(r.Detail, "this project asks for "+tool); got != (tc.asked == tool) || got && (r.Status == StatusOK || !strings.Contains(r.Detail, "Corepack hands over to it")) {
				t.Errorf("%s: %+v", tc.name, r)
			}
		}
	}
}

// Decision 83: an older npm or pnpm that came after the last apply, or that a
// version manager starts in some folder only, is named also where the shell
// starts a new one.
func TestD83_AnotherCopyNeedsTheBlock(t *testing.T) {
	const old = "/home/u/.nodenv/versions/20.0.0/lib/node_modules/"
	for _, tc := range []struct {
		files  map[string]string
		ignore string
		npm    string
		pnpm   string
		alone  bool // the shell starts no pnpm
	}{
		{files: map[string]string{old + "pnpm/package.json": "{\n  \"name\": \"pnpm\",\n  \"version\": \"9.15.9\"\n}\n"}, ignore: "false", npm: "pnpm 9.15.9 and runs every install script", alone: true},
		{files: map[string]string{old + "npm/package.json": "{\n  \"name\": \"npm\",\n  \"version\": \"10.9.9\"\n}\n"}, ignore: "false", npm: "npm 10.9.9 and runs every install script"},
		{files: map[string]string{old + "pnpm/package.json": "{\n  \"name\": \"pnpm\",\n  \"version\": \"9.15.9\"\n}\n"}, ignore: "false", pnpm: "pnpm 9.15.9 and runs every install script"},
		{files: map[string]string{old + "npm/package.json": "{\n  \"name\": \"npm\",\n  \"version\": \"12.0.1\"\n}\n"}, ignore: "false"},
		{files: map[string]string{old + "pnpm/package.json": "{\n  \"name\": \"pnpm\",\n  \"version\": \"9.15.9\"\n}\n", "/home/u/.npmrc": "ignore-scripts=true\n"}, ignore: "false"},
		{files: map[string]string{old + "npm/package.json": "{\n  \"name\": \"npm\",\n  \"version\": \"10.9.9\"\n}\n"}, ignore: "true"},
	} {
		tools := map[string]map[string]string{
			"npm": {"--version": "12.2.3\n", "config list --json --logs-dir=/dev/null/x --logs-max=0": `{"ignore-scripts":` + tc.ignore + `,"dangerously-allow-all-scripts":false}`,
				"config list --logs-dir=/dev/null/x --logs-max=0": "; no settings\n"},
			"pnpm": {"--version": "10.34.10\n", "config get ignore-scripts": tc.ignore + "\n", "config get dangerously-allow-all-builds": "false\n"}}
		if tc.alone {
			delete(tools, "pnpm")
		}
		rep, _ := d631Run(t, d631Setup{sourceAllowed: true, files: tc.files, tools: tools})
		assertCountInvariant(t, rep)
		for tool, want := range map[string]string{"npm": tc.npm, "pnpm": tc.pnpm} {
			r := findRow(t, rep, tool+" lifecycle scripts blocked")
			if got := strings.Contains(r.Detail, "sch also found"); got != (want != "") || got && (r.Status != StatusWEAK || !strings.Contains(r.Detail, want)) {
				t.Errorf("%v, ignore-scripts=%s: %+v", tc.files, tc.ignore, r)
			}
		}
	}
}
