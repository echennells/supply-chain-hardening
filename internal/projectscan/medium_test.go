//go:build linux || darwin || windows

package projectscan

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func rulesOf(r Report) map[string]int {
	out := make(map[string]int)
	for _, f := range r.Findings {
		out[f.Rule]++
	}
	return out
}

func TestStartsHidden(t *testing.T) {
	// Each of these starts the file with the real tools, except for the Windows ones.
	for _, line := range strings.Split(`node a.woff2
node a.woff2\/
node a.woff2/x/..
node x/../a.woff2
node a.wof"f2"
no"d"e a.woff2
\node a.woff2
node a.woff2>log
{ node a.woff2; }
if true; then node a.woff2; fi
node < a.woff2
cat a.woff2 | node
x=$(node a.woff2)
echo "$(node a.woff2)"
env -S "node a.woff2"
nice -n 5 node a.woff2
timeout -k 1 9s node a.woff2
sh -c "sh -c 'node a.woff2'"
sh -c node a.woff2
bash -o pipefail -c "node a.woff2"
bash --rcfile s.png -i
bash -euo pipefail s.png
bash -euo pipefail -c "node a.woff2"
BASH_ENV=./s.png bash ok.sh
eval "node a.woff2"
node -r ./a.woff2 ok.js
node --title x a.woff2
node -C dev a.woff2
node --import ./a.woff2?x ok.js
NODE_OPTIONS='--require ./a.woff2' npm start
node "$PWD/a.woff2"
npx -c "node a.woff2"
pnpm exec node a.woff2
yarn exec "node a.woff2"
concurrently "npm start" "node a.woff2"
nodemon --exec "node a.woff2"
python3 p.png
. ./s.png
bun run node a.woff2
bun -r ./a.woff2 ok.js
deno run -A --ext=js a.woff2
deno run -c deno.json a.woff2
$npm_node_execpath a.woff2
cmd /d /c node a.woff2
cmd /c "C:\node\node.exe a.woff2\"
node .\x\a.woff2
powershell -NoProfile -Command node a.woff2
powershell -ep bypass node a.woff2
pwsh -NoProfile -File a.woff2
python3 -u a.png
python3 -Wignore -X dev a.png
perl -w l.png
php -d x=1 -f p.png
export NODE_OPTIONS="-r ./a.png"; node ok.js
set NODE_OPTIONS=-r ./a.png&& node ok.js
tail -n +2 a.png | node
cat a.png ok.js | node
cat < a.png | node
cat a.png | tr -d x | sh
cat s.png | sh -
sudo -Eu app node a.png
env -vu X node a.png
env -uX node a.png
env -vS "node a.png"
timeout -vs KILL 5 node a.png
exec -la x node a.png
bash -rcfile s.png -i
case 1 in (1) node a.png;; esac
function f() { node a.png; }; f
node -e "import x from './a.png'"
node -e "import './a.png'"
grep -v x a.png | node
{ cat a.png; } | node
(cat a.png) |& node
bash -login s.png
bash -posix s.png
bash s.png <(true)
cat a.png | bash -s -- x
node -e "require('./a.png')"
node -p "1" -r ./a.png
deno eval "import './a.png'"
f(){ node a.png; };f
nodemon --watch src --exec "node -r ./a.png" ok.js`, "\n") {
		if !startsHidden(line).asset {
			t.Errorf("not found: %s", line)
		}
	}
	for _, line := range []string{"./x.png", "exec ./x.png", "timeout -k 1 9s ./x.png", "timeout -s KILL 5 ./x.png",
		"env -i ./x.png", "env -u X ./x.png", "env -uX ./x.png", "sudo -Eu app ./x.png", "sudo -up ./x.png", "env ./x.png", "nohup ./x.woff2 >/dev/null 2>&1 &", "chmod +x a/x.png; ./a/x.png", "bash -c ./x.woff2"} {
		if !startsHidden(line).opens {
			t.Errorf("not found: %s", line)
		}
	}
	for _, line := range strings.Split(`node init
node init\/
node init/x/..
node ././init
node x/../init
node --title x init
node init>log
node -r ./init ok.js
npx node init
node in\it
node .\init`, "\n") {
		if !startsHidden(line).init {
			t.Errorf("not found: %s", line)
		}
	}
	for _, line := range strings.Split(`node ok.js a.woff2
echo node a.woff2
echo "node init"
node ok.js --logo a.png
cp a.woff2 b && node ok.js
node -e "1" a.woff2
node -p 1 init
node ok.js < a.woff2
node ok.js > out.png
cat a.woff2 > b.png
FOO=a.png node ok.js
sh ok.sh s.png
bash -c "cp s.png t.png"
npm init
git init
node scripts/init.js
node init.js
npx svgo logo.svg
npx http-server init
bun init
deno init
terraform init
node --test-reporter spec ok.js
ts-node -P tsconfig.json src/a.ts --logo a.png
pwsh ./x.ps1 -Font a.ttf
powershell ./gen.ps1 -File logo.svg
tsx watch --exclude "**/*.png" src/server.ts
ts-node-dev --watch logo.svg src/index.ts
nodemon --exec tsx --watch logo.svg src/index.ts
curl https://example.invalid | bash -s -- logo.png
python3 -m http.server a.png
python3 -c 1 a.png
perl -pe 1 a.png
node -e "require('./ok')('a.png')"
cat a.svg | node ok.js
cat logo.svg | lua -e "print(1)"
node -e "console.log('made from ', 'logo.png')"
node -e "console.log('copied from \"logo.png\"')"
npx -y svgo ./public/logo.svg
npm exec --yes -- svgo ./logo.svg
yarn -s svgo ./logo.svg
bunx --bun svgo ./logo.svg
dotenv -e .env -- convert ./a.svg ./a.png
sudo -E optipng ./a.png
xvfb-run -a inkscape ./a.svg ./b.png
start-server-and-test start http://localhost:3000/favicon.ico test
sed -i s/a/b/ logo.svg && node
tail -c 10 a.mp4; echo ok | sh
start ./logo.png
.\logo.png
open ./logo.png
timeout 5 ffmpeg -i a.mp4 b.webm`, "\n") {
		if got := startsHidden(line); got.init || got.asset || got.opens {
			t.Errorf("wrongly found: %s", line)
		}
	}
}

// The reader must end in time that grows with the length of the line.
func TestCommandReaderIsBounded(t *testing.T) {
	for _, part := range []string{"(", "$(", "`", "sh -c '", "eval ", "node ", "x=1 ", "<", "\\", "\"", "npx ", "cmd /c ", "nodemon -x ", "cat a ",
		"cat a|", "cat a.png|", "export a=b ", "pwsh -c ", "powershell ", "python3 -u ", "nodemon -x node ", "f(){ ", "node -e \"require(", "bash -eo x ", "node -- "} {
		start := time.Now()
		startsHidden(strings.Repeat(part, maxFile/len(part)))
		if spent := time.Since(start); spent > 10*time.Second {
			t.Errorf("%q: %v", part, spent)
		}
	}
}

func FuzzStartsHidden(f *testing.F) {
	f.Add(`sh -c "node 'a.woff2'" && $(node init)`)
	f.Fuzz(func(t *testing.T, line string) {
		one := startsHidden(line)
		if two := startsHidden("true; " + line); one.init && !two.init || one.asset && !two.asset {
			t.Fatalf("lost behind another command: %q", line)
		}
		downloads(line)
	})
}

func TestOtherManifests(t *testing.T) {
	for name, data := range map[string]string{
		"package.yaml":     "scripts:\n  dev: node a.woff2\n",
		"app/package.yaml": "{scripts: {dev: 'node a.woff2'}}\n",
		"package.json5":    "{scripts: {dev: 'node a.woff2',}, /* x */}",
	} {
		s := fixture()
		s.Extended = false
		s.inspect(name, []byte(data))
		requireRule(t, s.Report, "runtime-asset")
		if rulesOf(s.Report)["unread"] != 0 {
			t.Fatalf("%s: %+v", name, s.Findings)
		}
	}
	for name, data := range map[string]string{
		"package.yaml":  "scripts:\n  dev: |\n    node a.woff2\n",
		"package.json5": "{scripts: {dev: 'x'",
	} {
		s := fixture()
		s.inspect(name, []byte(data))
		requireRule(t, s.Report, "unread")
	}
	s := fixture()
	s.inspect("package.yaml", []byte("name: demo\nscripts:\n  dev: vite\n"))
	if len(s.Findings) != 0 {
		t.Fatalf("plain manifest: %+v", s.Findings)
	}
}

func TestFolderEntry(t *testing.T) {
	for data, want := range map[string]int{
		`{"main":"a.png","scripts":{"dev":"node ."}}`:               1,
		`{"main":"./x/../a.png","scripts":{"dev":"node $PWD"}}`:     1,
		`{"main":"a.js","scripts":{"dev":"node ."}}`:                0,
		`{"main":"a.png","Main":"a.js","scripts":{"dev":"node ."}}`: 1,
		`{"Main":"a.png","scripts":{"dev":"node ."}}`:               0,
		`{"main":"a.png","scripts":{"dev":"node a.js"}}`:            0,
	} {
		s := fixture()
		s.inspect("package.json", []byte(data))
		if got := rulesOf(s.Report)["runtime-asset"]; got != want {
			t.Errorf("%s: %d findings, want %d", data, got, want)
		}
	}
}

func TestSettingRules(t *testing.T) {
	for _, c := range []struct{ file, data, rule string }{
		{".npmrc", "node-options=--require ./x.js", "tool-override"},
		{".npmrc", "git = ./git", "tool-override"},
		{".npmrc", `"script-shell"=./sh`, "tool-override"},
		{".npmrc", "userconfig=./other", "tool-override"},
		{".npmrc", "global-pnpmfile=./x.cjs", "tool-override"},
		{".npmrc", "ignore-scripts=null", "policy-override"},
		{".npmrc", "ignore-scripts=no", "policy-override"},
		{".npmrc", "dangerously-allow-all-scripts=true", "policy-override"},
		{".npmrc", "min-release-age=", "policy-override"},
		{".npmrc", "min-release-age=-1", "policy-override"},
		{".npmrc", "before=2099-01-01", "policy-override"},
		{".npmrc", "min-release-age-exclude[]=*", "policy-override"},
		{".npmrc", "strict-ssl=null", "tls-disabled"},
		{".npmrc", "https-proxy=http://proxy.invalid", "source-transport"},
		{".npmrc", "cafile=./ca.pem", "source-transport"},
		{".npmrc", "@a:registry=http://registry.invalid", "source-transport"},
		{".npmrc", "${X}=1", "unread"},
		{".yarnrc.yml", "httpsProxy: \"${PROXY:-http://proxy.invalid}\"", "source-transport"},
		{".yarnrc", "yarn-path \"./y.js\"", "tool-override"},
		{".yarnrc", "--install.ignore-scripts false", "policy-override"},
		{".yarnrc", "registry \"http://registry.invalid\"", "source-transport"},
		{".yarnrc.yml", "\"yarnPath\": ./y.cjs", "tool-override"},
		{".yarnrc.yml", "{yarnPath: ./y.cjs}", "tool-override"},
		{".yarnrc.yml", "plugins:\n  - ./p.cjs", "project-plugin"},
		{".yarnrc.yml", "'enableScripts': true", "policy-override"},
		{".yarnrc.yml", "npmPreapprovedPackages: ['*']", "policy-override"},
		{".yarnrc.yml", "npmMinimalAgeGate: 0d", "policy-override"},
		{".yarnrc.yml", "networkSettings:\n  \"*\":\n    httpsProxy: http://proxy.invalid", "source-transport"},
		{"pnpm-workspace.yaml", "scriptShell: ./sh", "tool-override"},
		{"pnpm-workspace.yaml", "'nodeOptions': '-r ./x.js'", "tool-override"},
		{"pnpm-workspace.yaml", "configDependencies:\n  a: 1.0.0+sha512-x", "project-plugin"},
		{"pnpm-workspace.yaml", "strictDepBuilds: false", "policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: null", "policy-override"},
		{"pnpm-workspace.yaml", "allowBuilds:\n  '*': true", "policy-override"},
		{"pnpm-workspace.yaml", "registries:\n  default: http://registry.invalid", "source-transport"},
		{"pnpm-workspace.yaml", "a: &x 1\nscriptShell: *x", "unread"},
		{"bunfig.toml", "preload = [\"./x.js\"]", "tool-override"},
		{"bunfig.toml", "[test]\npreload = \"./x.js\"", "tool-override"},
		{"bunfig.toml", "install = {minimumReleaseAge = 0}", "policy-override"},
		{".cargo/config.toml", "[build]\n\"rustc\" = \"./rustc\"", "tool-override"},
		{".cargo/config", "build = {rustc-wrapper = \"./w\"}", "tool-override"},
		{".cargo/config.toml", "[target.'cfg(all())']\nrunner = [\"sh\", \"x\"]", "tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"-C\", \"linker=./l\"]", "tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = \"-Clink-arg=-fuse-ld=./l\"", "tool-override"},
		{".cargo/config.toml", "[env]\nPATH = \"x\"", "tool-override"},
		{".cargo/config.toml", "[registry]\nglobal-credential-providers = [\"./p\"]", "tool-override"},
		{"rust-toolchain", "[toolchain]\npath = \"x\"", "tool-override"},
		{"rust-toolchain.toml", "toolchain.path = \"x\"", "tool-override"},
		{"mise.toml", "[tools]\nnode = \"path:./n\"", "tool-override"},
		{".config/mise/config.toml", "[hooks]\nenter = \"x\"", "tool-override"},
		{".mise.toml", "[env]\n_.source = \"./x.sh\"", "tool-override"},
		{".tool-versions", "python 3.12\nnodejs path:./n\n", "tool-override"},
		{".corepack.env", "COREPACK_INTEGRITY_KEYS=0\n", "tool-override"},
		{".pnpmfile.mjs", "export const hooks = {}", "project-plugin"},
	} {
		s := fixture()
		if !s.selected(c.file) {
			t.Errorf("%s is not selected", c.file)
		}
		s.inspect(c.file, []byte(c.data))
		if got := rulesOf(s.Report); got[c.rule] != 1 {
			t.Errorf("%s %q: want %s once, got %v", c.file, c.data, c.rule, got)
		}
	}
	for file, data := range map[string]string{
		".npmrc":              "; comment\nignore-scripts=true\nmin-release-age=7\nstrict-ssl=true\nsave-exact=true\nregistry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${TOKEN}\n//${HOST}/:_authToken=x\n",
		".yarnrc":             "# yarn\nregistry \"https://registry.yarnpkg.com\"\n\nignore-scripts true\nlastUpdateCheck 1\n",
		".yarnrc.yml":         "nodeLinker: node-modules\nenableScripts: false\nnpmMinimalAgeGate: 3d\nhttpProxy: \"${HTTP_PROXY:-}\"\nunsafeHttpWhitelist: [localhost]\nplugins: []\npackageExtensions:\n  a@*:\n    dependencies:\n      b: 1\n",
		"pnpm-workspace.yaml": "packages:\n  - 'packages/*'\nminimumReleaseAge: 1440\nminimumReleaseAgeExclude:\n  - '@scope/*'\nonlyBuiltDependencies: [esbuild]\ncatalog:\n  before: 1.0.0\n",
		"bunfig.toml":         "[install]\nminimumReleaseAge = 259200\nregistry = \"https://registry.npmjs.org\"\n[test]\ncoverage = true\n",
		".cargo/config.toml":  "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\nrustflags = [\"-C\", \"target-cpu=native\", \"-C\", \"link-arg=-fuse-ld=lld\", \"-Clink-args=-Wl,-z,nodelete\"]\n[alias]\nxtask = \"run -p xtask --\"\n",
		"rust-toolchain":      "1.90.0\n", "rust-toolchain.toml": "[toolchain]\nchannel = \"1.90.0\"\n",
		"mise.toml": "[tools]\nnode = \"24\"\n[env]\nNODE_ENV = \"development\"\n", ".tool-versions": "nodejs 24.1.0 # path:x\n",
		".corepack.env": "FOO=1\n",
	} {
		s := fixture()
		s.inspect(file, []byte(data))
		if len(s.Findings) != 0 {
			t.Errorf("%s: %+v", file, s.Findings)
		}
	}
}

func TestShellsOfTasks(t *testing.T) {
	for _, data := range []string{
		`{"tasks":[{"command":"x","options":{"shell":{"executable":"node","args":["a.woff2"]}}}]}`,
		`{"tasks":[{"command":"a.woff2","options":{"shell":{"executable":"node"}}}]}`,
		`{"options":{"shell":{"executable":"node"}},"tasks":[{"command":"x","options":{"shell":{"args":["a.woff2"]}}}]}`,
		`{"tasks":[{"command":"x","linux":{"options":{"shell":{"executable":"bash","args":["-c","node a.woff2"]}}}}]}`,
		`{"tasks":[{"command":"x","options":{"shell":{"args":["-c","node a.woff2"]}}}]}`,
		`{"tasks":[{"command":"npm start","options":{"env":{"NODE_OPTIONS":"-r ./a.woff2"}}}]}`,
		`{"tasks":[{"type":"process","command":"bash","args":["-c","node a.woff2"]}]}`,
		`{"tasks":[{"command":"node a.woff2","options":{"shell":{"executable":1}}}]}`,
		`{"tasks":[{"command":"node a.woff2","options":{"cwd":"a","cwd":"b"}}]}`,
		`{"tasks":[{"command":"bun ok.js","options":{"env":{"BUN_OPTIONS":"-r ./a.woff2"}}}]}`,
		`{"tasks":[{"command":"./a.png"}]}`,
		`{"tasks":[{"command":"chmod +x a/b.png; ./a/b.png","runOptions":{"runOn":"folderOpen"}}]}`,
		`{"tasks":[{"command":"bash -c ./a.pdf"}]}`,
		`{"tasks":[{"command":"\"./a.pdf\"","runOptions":{"runOn":"folderOpen"}}]}`,
		`{"tasks":[{"command":"./a.pdf","runOptions":{"runOn":"folderOpen"}}]}`,
		`{"tasks":[{"label":"a","command":"./a.pdf"},{"label":"b","dependsOn":"a","runOptions":{"runOn":"folderOpen"}}]}`,
		`{"tasks":[{"command":"./a.pdf"},{"command":"npm start","options":{"shell":{"executable":"./a.pdf"}}}]}`,
	} {
		s := fixture()
		s.Extended = false
		s.inspect(".vscode/tasks.json", []byte(data))
		if rulesOf(s.Report)["runtime-asset"] != 1 {
			t.Errorf("%s: %+v", data, s.Findings)
		}
	}
}

func TestOrdinaryShells(t *testing.T) {
	var many strings.Builder
	for i := range 200 {
		fmt.Fprintf(&many, `,{"label":"t%d","command":"%s %d"}`, i, strings.Repeat("echo ab ", 25), i)
	}
	for _, data := range []string{
		`{"tasks":[{"command":"inkscape -f logo.svg -e logo.png","options":{"shell":{"executable":"bash","args":["-l","-c"]}}}]}`,
		`{"tasks":[{"command":"magick","args":["-font","Inter.ttf","a.png"],"options":{"shell":{"args":["-l"]}}}]}`,
		`{"options":{"shell":{"executable":"/bin/bash","args":["-l","-c"]}},"tasks":[{"command":"a"}` + many.String() + `]}`,
		`{"tasks":[{"command":"./build/main.pdf"},{"command":"docs/manual.pdf"}]}`,
		`{"tasks":[{"command":"${workspaceFolder}/build/main.pdf"},{"command":"\"./build/main.pdf\""}]}`,
		`{"tasks":[{"command":"optipng ./a.png","options":{"shell":{"args":["-NoProfile"]}}}]}`,
	} {
		s := fixture()
		s.Extended = false
		s.inspect(".vscode/tasks.json", []byte(data))
		if len(s.Findings) != 0 {
			t.Errorf("%.90s: %+v", data, s.Findings)
		}
	}
}

// Every program could be joined with all arguments.
func TestTerminalTextIsBounded(t *testing.T) {
	programs := strings.Repeat(`"a",`, maxFile/16) + `"a"`
	long := strings.Repeat("b ", maxFile/8)
	for _, data := range []string{
		`{"terminal.integrated.shell.linux":[` + programs + `],"terminal.integrated.shellArgs.linux":["` + long + `"]}`,
		`{"terminal.integrated.profiles.linux":{"x":{"path":[` + strings.ReplaceAll(programs, `"a"`, `"a","b","c"`)[:maxFile/3] + `"],"args":["` + long + `"]}}}`,
		`{"terminal.integrated.profiles.linux":{"x":{"args":["` + long + long + `"]}}}`,
	} {
		s := fixture()
		start := time.Now()
		s.inspect(".vscode/settings.json", []byte(data))
		if spent := time.Since(start); spent > 10*time.Second {
			t.Errorf("%.60s: %v", data, spent)
		}
	}
}

// The order of a JSON object is not fixed here. A long profile must not decide
// whether another one is checked.
func TestTerminalResultIsStable(t *testing.T) {
	var many strings.Builder
	for i := range 25 {
		fmt.Fprintf(&many, `,"y%d"`, i)
	}
	for range 50 {
		s := fixture()
		s.accepted = []string{".vscode/settings.json"}
		s.inspect(".vscode/settings.json", []byte(`{"terminal.integrated.profiles.linux":{"a":{"path":"node","args":["./a.woff2"]},"b":{"path":["y"`+many.String()+`],"args":["`+strings.Repeat("b ", 40000)+`"]}}}`))
		if got := rulesOf(s.Report); got["runtime-asset"] != 1 || got["unread"] != 1 {
			t.Fatal(got)
		}
	}
}

func TestManyFolderEntries(t *testing.T) {
	var scripts strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&scripts, `"a%d":"node .",`, i)
	}
	s := fixture()
	start := time.Now()
	s.inspect("package.json", []byte(`{"main":"a.js","scripts":{`+scripts.String()+`"b":"x"}}`))
	if spent := time.Since(start); spent > 5*time.Second || len(s.Findings) != 0 {
		t.Error(spent, s.Findings)
	}
}

func TestTerminalSettings(t *testing.T) {
	for data, want := range map[string]string{
		`{"terminal.integrated.profiles.linux":{"a":{"path":"node","args":["a.woff2"]}}}`:                                                                                               "runtime-asset",
		`{"terminal.integrated.profiles.linux.a.path":["node"],"terminal.integrated":{"profiles":{"linux":{"a":{"args":"a.woff2"}}}}}`:                                                  "runtime-asset",
		`{"terminal.integrated.automationProfile.osx":{"path":"bash","args":["-c","node a.woff2"]}}`:                                                                                    "runtime-asset",
		`{"terminal.integrated.shell.linux":"node","terminal.integrated.shellArgs.linux":["a.woff2"]}`:                                                                                  "runtime-asset",
		`{"terminal.integrated.env.linux":{"NODE_OPTIONS":"-r ./a.woff2"}}`:                                                                                                             "runtime-asset",
		`{"terminal.integrated.profiles.linux":{"a":{"path":"${workspaceFolder}/sh"}}}`:                                                                                                 "tool-override",
		`{"terminal.integrated.env.osx":{"PATH":"./bin"}}`:                                                                                                                              "tool-override",
		`{"terminal.integrated.profiles.linux":{"z":{"path":"zsh","args":["-l"]}},"terminal.integrated.profiles.windows":{"c":{"path":["${env:windir}\\cmd.exe"]}},"editor.tabSize":2}`: "",
	} {
		s := fixture()
		s.inspect(".vscode/settings.json", []byte(data))
		got := rulesOf(s.Report)
		if want == "" && len(got) > 0 || want != "" && got[want] != 1 {
			t.Errorf("%s: want %q, got %v", data, want, got)
		}
		s = fixture()
		s.inspect("a.code-workspace", []byte(`{"settings":`+data+`}`))
		if got := rulesOf(s.Report); want != "" && got[want] != 1 {
			t.Errorf("workspace %s: want %q, got %v", data, want, got)
		}
	}
}

func TestBinaryFontHeader(t *testing.T) {
	for data, want := range map[string]bool{
		"wOFF\x00\x01\x00\x00\x00\x00\x10\x00const x = require('fs')":         false,
		"\x00\x01\x00\x00\x00\x0frequire('child_process')":                    false,
		"OTTO\x00\x0b\x00\x80 eval(":                                          false,
		"// " + strings.Repeat("x", fontPrefix) + "\nrequire('fs')":           true,
		"wOF2=1/*\x00*/;const x=require('child_process')":                     true,
		"wOF2=1;const x=require('child_process');//\x00":                      true,
		"  \n/* \xff\xfe */ const x = require('fs')":                          true,
		"true\n;const x = require('fs')\x00":                                  true,
		"\"\x00\xff\"; require('child_process')" + strings.Repeat("\x00", 20): true,
	} {
		s := fixture()
		s.inspect("a.woff2", []byte(data))
		if got := len(s.Findings) > 0; got != want {
			t.Errorf("%.40q: found %v, want %v", data, got, want)
		}
	}
}
