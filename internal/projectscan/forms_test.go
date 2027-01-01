//go:build linux || darwin || windows

package projectscan

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each case is a form that the named tool accepts, or a control that must stay quiet.
func TestSettingForms(t *testing.T) {
	for _, c := range []struct{ file, text, want string }{
		{".yarnrc.yml", "yarnPath:\n  ./x.cjs", "tool-override"},
		{".yarnrc.yml", "# x\ryarnPath: ./x.cjs", "unread"},
		{".yarnrc.yml", "--- {\"yarn\\u0050ath\": ./x.cjs}", "unread"},
		{".yarnrc.yml", "{\"a\n# b\": 1, yarnPath: ./x.cjs}", "unread"},
		{".yarnrc.yml", "? yarnPath\n: ./x.cjs", "unread"},
		{".yarnrc.yml", "a: &n yarnPath\n*n : ./x.cjs", "unread"},
		{".yarnrc.yml", " enableScripts: true", "policy-override"},
		{".yarnrc.yml", "enableScripts:\n  true", "policy-override"},
		{".yarnrc.yml", "enableScripts: !!str true", "unread"},
		{".yarnrc.yml", "enableScripts: \"${X:-true}\"", "policy-override"},
		{".yarnrc.yml", "a: &n yarnPath\n? *n\n: ./x.cjs", "unread"},
		{".yarnrc.yml", "{\n;a: 1, yarnPath: ./x.cjs}", "tool-override"},
		{".yarnrc.yml", "npmMinimalAgeGate: 1", "policy-override"},
		{".yarnrc.yml", "npmMinimalAgeGate: 23h", "policy-override"},
		{".yarnrc.yml", "npmMinimalAgeGate: 1w", ""},
		{".yarnrc.yml", "npmPreapprovedPackages: [\"?*\"]", "policy-override"},
		{".yarnrc.yml", "npmPreapprovedPackages: [a, \"{*,a}\"]", "policy-override"},
		{".yarnrc.yml", "npmMinimalAgeGate: 0m", "policy-override"},
		{".yarnrc.yml", "npmMinimalAgeGate: \"0d\"", "policy-override"},
		{".yarnrc.yml", "enableStrictSsl:\n  false", "tls-disabled"},
		{".yarnrc.yml", "npmRegistryServer:\n  \"http://registry.example.test\"", "source-transport"},
		{".yarnrc.yml", "npmPreapprovedPackages:\n  - a\n  - \"*\"", "policy-override"},
		{".yarnrc.yml", "checksumBehavior: update", "policy-override"},
		{".yarnrc.yml", "nodeLinker: node-modules\nenableScripts: false\nnpmMinimalAgeGate: 3d\nenableStrictSsl: true\n# yarnPath: .yarn/x.cjs\nnpmPreapprovedPackages:\n  - \"@mine/*\"\nplugins: []\n", ""},
		{".yarnrc.yml", "httpProxy: \"http://proxy.example.test\"", "source-transport"},
		{".yarnrc", "yarn-path, a \"./x.js\"", "unread"},
		{".yarnrc", "a, yarn-path \"./x.js\"", "unread"},
		{".yarnrc", "\"yarn\\u002dpath\" \"./x.js\"", "unread"},
		{".yarnrc", "# yarn-path \"./x.js\"\nregistry \"https://registry.example.test\"", ""},
		{"pnpm-workspace.yaml", "scriptShell:\n  ./x", "tool-override"},
		{"pnpm-workspace.yaml", "pnpmfile:\n  - ./x.cjs", "tool-override"},
		{"pnpm-workspace.yaml", "# x\rscriptShell: ./x", "unread"},
		{"pnpm-workspace.yaml", "  dangerouslyAllowAllBuilds: true", "policy-override"},
		{"pnpm-workspace.yaml", "dangerouslyAllowAllBuilds:\n  true", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 0.0", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 0x0", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAgeExclude: ['*']", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 1", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 1440", ""},
		{"pnpm-workspace.yaml", "minimumReleaseAgeExclude:\n  - a\n  - '*e*'", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAgeExclude: ['!x']", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAgeExclude: ['eslint-*', '@mine/*', b@1.0.0]\npackages:\n  - '!x'", ""},
		{"pnpm-workspace.yaml", "strictSsl: false", "tls-disabled"},
		{"pnpm-workspace.yaml", "registries:\n  default: http://registry.example.test/", "source-transport"},
		{"pnpm-workspace.yaml", "packages:\n  - 'a/*'\nminimumReleaseAge: 4320 # three days\nminimumReleaseAgeExclude:\n  - '@mine/*'\nstrictDepBuilds: true\n", ""},
		{"bunfig.toml", "[install] # note\nminimumReleaseAge = 0", "policy-override"},
		{"bunfig.toml", "[\"install\"]\nminimumReleaseAge = 0.0", "policy-override"},
		{"bunfig.toml", "install = { minimumReleaseAge = 0x0 }", "policy-override"},
		{"bunfig.toml", "[install]\nminimumReleaseAge = 1440", "policy-override"},
		{"bunfig.toml", "[install]\nignoreScripts = false", "policy-override"},
		{"bunfig.toml", "[install]\nminimumReleaseAgeExcludes = [\"a\"]", ""},
		{"bunfig.toml", "[install]\nminimumReleaseAgeExcludes = [\"*\"]", "policy-override"},
		{"bunfig.toml", "[install]\nminimumReleaseAge = 259200\nlinker = \"isolated\"\n", ""},
		{".cargo/config.toml", "build . rustc-wrapper = \"./x\"", "tool-override"},
		{".cargo/config.toml", "'build'.rustc-wrapper = \"./x\"", "tool-override"},
		{".cargo/config.toml", "build.\"rustc\\u002dwrapper\" = \"./x\"", "tool-override"},
		{".cargo/config.toml", "build = { \"rustc\\u002dwrapper\" = \"./x\" }", "tool-override"},
		{".cargo/config.toml", "include = [\"extra.toml\"]", "tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"-Clinker=./x\"]", "tool-override"},
		{".cargo/config.toml", "[source.a]\nregistry = \"sparse+http://index.example.test/\"", "source-transport"},
		{".cargo/config.toml", "[build]\nrustflags = [\n  \"--cfg\",\n  \"getrandom_backend=\\\"wasm_js\\\"\",\n]\n[patch.crates-io]\na = [\n  { path = \"b\", optional = true },\n]\n", ""},
		{".cargo/config.toml", "[env]\nLD_PRELOAD = { value = \"x.so\", relative = true }", "tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"@.cargo/flags\"]", "tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"-Clink-arg=-B./bin\"]", "tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"-Clink-args=-wrapper ./x\"]", "tool-override"},
		{".cargo/config.toml", "[registry]\nglobal-credential-providers = [\"./x\"]", "tool-override"},
		{".cargo/config.toml", "[registry]\nglobal-credential-providers = [\"cargo:token\", \"cargo:libsecret\"]", ""},
		{".cargo/config.toml", "[target.a]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=lld\"]\n[env]\nRUST_BACKTRACE = \"1\"", ""},
		{"rust-toolchain.toml", "[toolchain]\n\"p\\u0061th\" = \"/x\"", "tool-override"},
		{"rust-toolchain", "/x/y", "tool-override"},
		{"rust-toolchain", "nightly-2026-12-01\n", ""},
		{"rust-toolchain.toml", "toolchain.path = \"/x\"", "tool-override"},
		{"rust-toolchain.toml", "toolchain = { path = \"/x\" }", "tool-override"},
		{"rust-toolchain.toml", "[toolchain]\nchannel = \"1.90\"", ""},
		{".gitmodules", "[submodule \"a\"] url = http://git.example.test/a", "source-transport"},
		{".gitmodules", "[submodule \"a\"]\n\turl = git://git.example.test/a", "source-transport"},
		{".gitmodules", "[submodule \"a\"]\n\tpath = a\n\turl = https://git.example.test/a", ""},
		{".npmrc", "dangerously-allow-all-builds=true", "policy-override"},
		{".npmrc", "ignore-extension=false", "policy-override"},
		{".npmrc", "extension-file=x.js", "tool-override"},
	} {
		s := &scanner{}
		s.Extended, s.left = true, maxTotal
		s.begin()
		s.extraRules(c.file, []byte(c.text))
		var got []string
		for _, f := range s.Findings {
			got = append(got, f.Rule)
		}
		if c.want == "" && len(got) > 0 || c.want != "" && !slices.Contains(got, c.want) {
			t.Errorf("%s %q: %v, want %q", c.file, c.text, got, c.want)
		}
	}
}

func startsInit(command string) bool { return startsHidden(command).init }

func TestCommandForms(t *testing.T) {
	for command, want := range map[string]bool{
		"node init && vite build": true, "node -r ./ok.js init": true, "node --env-file .env init": true, "node ././init": true,
		`node .\init`: true, `bash -c "node init"`: true, "if true; then node init; fi": true, "npx node init": true, "n''ode in''it": true,
		"node --inspect init": true, "node --inspect server.js init": false, "echo node init": false, "node init.js": false, "node server.js init": false,
		"npm init": false, "node -e 1 init": false, "FOO=1 /usr/bin/env node init >log 2>&1": true, "node 2>/dev/null init": true, "node <init": true,
		"node $PWD/init": true, `node "%CD%\init"`: true, "echo ok & node init": true, `node -e "require('child_process').execSync('node init')"`: true,
		"hardhat node --init": false, "node scripts/init": false, "node ${PWD}/init": true, "cat init | node": true, "cat init |\n node -": true,
		"cat init || node": false, "cat init | node x.js": false, "ls init; node": false, `node -e "require('./init')"`: true, "echo ${ & node init": true,
	} {
		if startsInit(command) != want {
			t.Errorf("init %q: %v", command, !want)
		}
	}
	for command, want := range map[string]bool{
		"node -r ./ok.js ./a.woff2": true, "node --env-file .env ./a.woff2": true, "node -C development a.woff2": true, `node "public/Open Sans.woff2"`: true,
		"npx node a.woff2": true, "npx -p node@20 node a.woff2": true, "time -p node a.woff2": true, "node watch a.svg": false,
		"deno compile --icon ./icon.ico main.ts": false, `bash -c "node a.woff2"`: true, "if true; then node a.png; fi": true, "bun run a.png": true, "deno run --allow-read a.ttf": true,
		"node resize.js logo.png": false, "node --loader tsx resize.ts logo.png": false, "node --import tsx resize.ts logo.png": false, "bun run build logo.png": false,
		"node --require=./a.png x.js": true, "NODE_OPTIONS=--require=./a.png node x.js": true, "cross-env NODE_OPTIONS='--import ./a.png' next dev": true,
		"cat a.png | node": true, "base64 -d a.png | tr a b | node -": true, "node - < a.png": true, `node --print="require('./a.png')"`: true,
		"NODE_OPTIONS=--max-old-space-size=4096 node x.js a.png": false, "svgo a.svg | node x.js": false, "node --title=a.png x.js": false,
		"node --env-file a.png x.js": false, "node x.js > a.png": false, `node -e "console.log('a.png')"`: false,
		"svgo icons/a.svg": false, "echo node a.png": false, "node --trace-warnings resize.mjs a.png": false, "cp a.png b.png": false,
	} {
		if startsAsset(command) != want {
			t.Errorf("asset %q: %v", command, !want)
		}
	}
}

func TestForeignForms(t *testing.T) {
	for command, want := range map[string]bool{
		"node ./a.txt": true, "node docs/a.md": true, `node .\\a.css`: true, "bun run ./x.dat": true, "node a.js": false, "bun run build.prod": false,
		"node --test --test-reporter junit --test-reporter-destination ./report.xml": false, "node --snapshot-blob ./snap.blob entry.js": false,
		"deno run --lock ./deno.lock main.ts": false, "node x.js ./a.txt": false, "cat ./a.txt": false,
	} {
		if startsHidden(command).foreign != want {
			t.Errorf("%q: %v", command, !want)
		}
	}
}

// Each took minutes before the words were looked at only once.
func TestCommandTimeIsLinear(t *testing.T) {
	for _, part := range []string{"node -a ", "node ", "node a; ", "NODE_OPTIONS=-a ", "cat a | node ", "> ", "node -e x ", "${", "'a b' "} {
		command := strings.Repeat(part, maxFile/len(part))
		start := time.Now()
		startsInit(command)
		downloads(command)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%q: %v", part, took)
		}
	}
}

func TestReviewedCases(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	gap := strings.Repeat(" ", 6000)
	for _, c := range []struct {
		name  string
		files map[string]string // a value with > is a link
		want  string            // severity rule
	}{
		{"gap inside a comment", map[string]string{"postcss.config.mjs": "export default {};/*" + gap + "*/evil()"}, "high padded-config"},
		{"zero bytes in a font's comment", map[string]string{"a.woff2": "/*" + strings.Repeat("\x00", 300) + "*/const x = 1"}, "review script-font"},
		{"a long comment first", map[string]string{"a.woff2": "/*" + gap + "*/evil"}, "review script-font"},
		{"a line for the shell first", map[string]string{"a.woff2": "#!\x00\nevil()"}, "review script-font"},
		{"a mark of HTML first", map[string]string{"a.woff2": "<!--\x00\nevil()"}, "review script-font"},
		{"a name of Node.js first", map[string]string{"a.woff2": "global.a=require('x')"}, "review script-font"},
		{"a function first", map[string]string{"a.woff2": "(()=>{evil()})()"}, "review script-font"},
		{"a placeholder", map[string]string{"a.woff2": "font goes here\n", "b.woff2": ""}, ""},
		{"a signature in a comment", map[string]string{"a.otf": "OTTO/*\x00\x01*/;evil()"}, "review script-font"},
		{"a pointer of Git LFS", map[string]string{"a.ttf": "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n"}, ""},
		{"a page saved as a font", map[string]string{"a.ttf": "<!DOCTYPE html><p>Not found</p>"}, ""},
		{"a font with outlines of PostScript", map[string]string{"a.woff2": "wOF2OTTO\x00\x00\x10/\"const x"}, ""},
		{"linked pip", map[string]string{"pip.py": ">docs/a.txt", "docs/a.txt": ""}, "high python-shadow"},
		{"linked pip folder", map[string]string{"pip": ">src", "src/a.txt": ""}, "high python-shadow"},
		{"linked init of pip", map[string]string{"pip/__init__.py": ">../a.txt", "a.txt": ""}, "high python-shadow"},
		{"linked library module", map[string]string{"logging.py": ">a.txt", "a.txt": ""}, "review python-shadow"},
		{"someone's own environment", map[string]string{"venv": ">src", "src/a.txt": ""}, "review python-shadow"},
		{"capital letters in init", map[string]string{"pip/__Init__.py": ""}, "high python-shadow"},
		{"capital letters in the module", map[string]string{"Pip.py": ""}, ""},
		{"a Windows module", map[string]string{"pip.pyw": ""}, "high python-shadow"},
		{"a package with its own project file", map[string]string{"backend/__init__.py": "", "backend/requirements.txt": "", "backend/pip.py": ""}, "high python-shadow"},
		{"a linked folder called types", map[string]string{"types": ">src", "src/a.ts": ""}, ""},
	} {
		dir := t.TempDir()
		for name, text := range c.files {
			file := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if target, link := strings.CutPrefix(text, ">"); link {
				if err := os.Symlink(target, file); err != nil {
					t.Skip("no links here: ", err)
				}
			} else if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r := Inspect(dir, Options{Extended: true})
		var got []string
		for _, f := range r.Findings {
			got = append(got, f.Severity+" "+f.Rule)
		}
		if c.want == "" && len(got) > 0 || c.want != "" && !slices.Contains(got, c.want) {
			t.Errorf("%s: %v, want %q", c.name, got, c.want)
		}
	}
}

// Names of a hostile tree must not fill the memory.
func TestKeptNamesAreBounded(t *testing.T) {
	s := &scanner{}
	s.ctx, s.left = t.Context(), maxTotal
	s.begin()
	deep := strings.Repeat(strings.Repeat("d", 250)+"/", 15)
	for i := range 20000 {
		s.recordEntry(deep + "x" + strings.Repeat("a", i%50) + string(rune('a'+i%26)) + "/init")
	}
	if !s.done() || s.Complete || s.Findings[0].Rule != "limit" {
		t.Errorf("no limit after %d bytes of names", s.kept)
	}
	s = &scanner{}
	s.ctx, s.left, s.priorScripts = t.Context(), maxTotal, map[scriptKey][32]byte{}
	s.begin()
	for i := range 20000 {
		s.ignore(deep+strconv.Itoa(i)+"/.gitignore", nil)
	}
	if !s.done() || len(s.ignores) > 2*maxKept/len(deep) {
		t.Errorf("no limit after %d ignore files", len(s.ignores))
	}
	s = &scanner{}
	s.ctx, s.left = t.Context(), maxTotal
	s.begin()
	for range 30000 { // far more than maxKept if each one counted
		s.recordEntry(deep + "ast.1.so")
	}
	if s.done() || s.kept > 2*len(deep) {
		t.Errorf("one folder keeps %d bytes", s.kept)
	}
}
