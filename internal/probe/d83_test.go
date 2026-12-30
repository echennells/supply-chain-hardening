//go:build linux || darwin

package probe

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 83: the notes of an apply name the npm that keeps the block, and
// the way to run the script of one package.
func TestD83_ScriptNotes(t *testing.T) {
	ptr := func(s string) *policy.Version { v := policy.MustVersion(s); return &v }
	for _, tc := range []struct {
		name string
		r    Result
		want []string
	}{
		{"npm 12", Result{NpmVersions: []policy.Version{policy.MustVersion("12.2.3")}, PnpmVersion: ptr("10.34.10"), BunVersion: ptr("1.4.5")}, nil},
		{"npm 12 and 10", Result{NpmVersions: []policy.Version{policy.MustVersion("12.2.3"), policy.MustVersion("10.9.9")}}, []string{"npm 10.9.9 would run all of them, so sch blocks them. If a package needs its script, run npm rebuild NAME --ignore-scripts=false after the install. The block is for npm 12.2.3 too"}},
		{"npm 11, pnpm 10, bun", Result{NpmVersions: []policy.Version{policy.MustVersion("11.19.1")}, PnpmVersion: ptr("10.34.10"), BunVersion: ptr("1.4.5")}, []string{"npm rebuild NAME --ignore-scripts=false", "can reach pnpm 10.34.10 and bun 1.4.5 too, which then does not run the scripts that a project approves. To run these after the install: pnpm rebuild, or NPM_CONFIG_IGNORE_SCRIPTS=false bun install --force"}},
		{"npm 11, pnpm 12", Result{NpmVersions: []policy.Version{policy.MustVersion("11.19.1")}, PnpmVersion: ptr("12.29.0")}, []string{"npm 11.19.1 would run all"}},
		{"no npm, bun", Result{BunVersion: ptr("1.4.5")}, []string{"sch knows no npm version here, so npm's script block stays. npm's script block can reach bun 1.4.5 too"}},
		{"nothing", Result{}, nil},
		{"an npm that does not answer", Result{ScriptBlockWhy: "'/x/npm'" + noVersion}, []string{"sch blocks them all because of '/x/npm', whose version sch does not know. If a package needs its script, run npm install-scripts approve NAME (only npm 12 needs that)"}},
		{"npm 12, an early pnpm 10", Result{NpmVersions: []policy.Version{policy.MustVersion("12.2.3")}, PnpmVersion: ptr("10.25.0"), ScriptBlockWhy: "'/x/pnpm', which is pnpm 10.25.0"}, []string{"because of '/x/pnpm', which is pnpm 10.25.0", "can reach pnpm 10.25.0 too, which then does not run the scripts that a project approves. To run these after the install: pnpm rebuild"}},
		{"npm rewrote the global file", Result{NpmVersions: []policy.Version{policy.MustVersion("12.2.3")}, ScriptBlockRewritten: "/etc/npmrc"}, []string{"sch takes the line for its own, so the scripts that a project approves run"}},
		{"npm 12, pnpm 9", Result{NpmVersions: []policy.Version{policy.MustVersion("12.2.3")}, PnpmVersion: ptr("9.15.9"), ScriptBlockWhy: "'/usr/bin/pnpm', which is pnpm 9.15.9 and runs every install script"}, []string{"because of '/usr/bin/pnpm', which is pnpm 9.15.9 and runs every install script. npm and pnpm read the same settings, so npm 12.2.3 does not run the scripts that a project approves either. If a package needs its script, run npm install-scripts approve NAME (only npm 12 needs that) and then npm rebuild NAME --ignore-scripts=false, or pnpm rebuild NAME"}},
		{"npm 12, pnpm 10, a tool not known", Result{NpmVersions: []policy.Version{policy.MustVersion("12.2.3")}, PnpmVersion: ptr("10.34.10"), ScriptBlockWhy: "'/x/npm'" + noVersion}, []string{"because of '/x/npm', whose version sch does not know", "can reach pnpm 10.34.10 too"}},
	} {
		got := scriptNotes(tc.r)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %q", tc.name, got)
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], tc.want[i]) {
				t.Errorf("%s: %q lacks %q", tc.name, got[i], tc.want[i])
			}
		}
	}
	s := render.Defaults()
	s.PipOnlyBinary = false
	r := Result{Probed: true, PipCandidate: true}
	if got := strings.Join(SkippedProtections(s, r), "\n"); !strings.Contains(got, "A pip before 26.0 has no protection") {
		t.Errorf("no note on an old pip: %s", got)
	}
	s.PipOnlyBinary = true
	if got := strings.Join(SkippedProtections(s, r), "\n"); strings.Contains(got, "A pip before 26.0 has no protection") {
		t.Errorf("CONTROL, with the block: %s", got)
	}
}

// Decision 83: sch's script block goes only if each npm and pnpm that the
// person can start is known to have a list of approved scripts. One that sch
// does not run, or that does not answer, is not one that is not there.
func TestD83_ScriptBlockWhy(t *testing.T) {
	say := func(v string) string { return `[ "$1" = --version ] && echo ` + v }
	pkg := func(name, v string) string {
		return "{\n  \"name\": \"" + name + "\",\n  \"version\": \"" + v + "\"\n}\n"
	}
	for _, tc := range []struct {
		name  string
		tools map[string]string // the program, or the text of a package.json
		open  string            // a folder that everybody can write to
		links map[string]string
		env   map[string]string
		path  string
		npms  string
		why   string
	}{
		{name: "npm 12 and pnpm 10", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10")}, npms: "12.2.3"},
		{name: "no pnpm", tools: map[string]string{"/bin/npm": say("12.2.3")}, npms: "12.2.3"},
		{name: "pnpm 9", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("9.15.9")}, npms: "12.2.3", why: "/bin/pnpm, which is pnpm 9.15.9"},
		{name: "pnpm 9 first in PATH", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10"), "/home/u/old/pnpm": say("9.15.9")}, path: "/home/u/old:/bin", npms: "12.2.3", why: "/home/u/old/pnpm, which is pnpm 9.15.9"},
		{name: "pnpm 9 later in PATH", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10"), "/home/u/old/pnpm": say("9.15.9")}, path: "/bin:/home/u/old", npms: "12.2.3", why: "/home/u/old/pnpm, which is pnpm 9.15.9"},
		{name: "npm 11 later in PATH", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/old/npm": say("11.19.1")}, path: "/bin:/home/u/old/", npms: "12.2.3", why: "/home/u/old/npm, which is npm 11.19.1"},
		{name: "Homebrew's npm 11, not in PATH", tools: map[string]string{"/bin/npm": say("12.2.3"), "/opt/homebrew/bin/npm": say("11.19.1")}, npms: "12.2.3", why: "/opt/homebrew/bin/npm, which is npm 11.19.1"},
		{name: "npm 10 of Windows in the PATH of WSL", tools: map[string]string{"/bin/npm": say("12.2.3"), "/mnt/c/nodejs/npm": npmOfWindows, "/mnt/c/nodejs/node_modules/npm/package.json": pkg("npm", "10.9.9"), "/proc/self/mountinfo": mountedDrive}, path: "/bin:/mnt/c/nodejs", npms: "12.2.3"},
		{name: "npm 10 of Windows alone in the PATH of WSL", tools: map[string]string{"/mnt/c/nodejs/npm": npmOfWindows, "/mnt/c/nodejs/node_modules/npm/package.json": pkg("npm", "10.9.9"), "/proc/self/mountinfo": mountedDrive}, path: "/bin:/mnt/c/nodejs"},
		{name: "pnpm 9 of npm in Windows, which starts the node of Linux", tools: map[string]string{"/bin/npm": say("12.2.3"), "/mnt/c/npm/pnpm": shimOfWindows, "/mnt/c/npm/pnpm.cmd": "x", "/mnt/c/npm/node_modules/pnpm/package.json": pkg("pnpm", "9.15.9"), "/proc/self/mountinfo": mountedDrive}, path: "/bin:/mnt/c/npm", npms: "12.2.3", why: "/mnt/c/npm/pnpm, which is pnpm 9.15.9"},
		{name: "pnpm 9 of npm in Windows behind another pnpm", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("11.29.1"), "/mnt/c/npm/pnpm": shimOfWindows, "/mnt/c/npm/node_modules/pnpm/package.json": pkg("pnpm", "9.15.9"), "/proc/self/mountinfo": mountedDrive}, path: "/bin:/mnt/c/npm", npms: "12.2.3"},
		{name: "npm 10 in an ordinary folder with an npm.cmd", tools: map[string]string{"/bin/npm": say("12.2.3"), "/opt/n/npm": say("10.9.9"), "/opt/n/npm.cmd": "x"}, path: "/bin:/opt/n", npms: "12.2.3", why: "/opt/n/npm, which is npm 10.9.9"},
		{name: "npm 10 in a shared nvm folder", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/nvm/versions/node/v20.0.0/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, open: "/shared/nvm/versions", env: map[string]string{"NVM_DIR": "/shared/nvm"}, npms: "12.2.3", why: "which is npm 10.9.9"},
		{name: "npm 12 in a shared nvm folder", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/nvm/versions/node/v20.0.0/lib/node_modules/npm/package.json": pkg("npm", "12.0.1")}, open: "/shared/nvm/versions", env: map[string]string{"NVM_DIR": "/shared/nvm"}, npms: "12.2.3"},
		{name: "npm 10 of proto", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.proto/tools/node/20.0.0/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, npms: "12.2.3", why: "which is npm 10.9.9"},
		{name: "npm 10 of nvm.fish", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.local/share/nvm/v20.0.0/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, npms: "12.2.3", why: "which is npm 10.9.9"},
		{name: "npm 10 of fnm in a moved data folder", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/d/fnm/node-versions/v20.0.0/installation/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, env: map[string]string{"XDG_DATA_HOME": "/home/u/d"}, npms: "12.2.3", why: "which is npm 10.9.9"},
		{name: "npm 10 of pnpm env in PNPM_HOME", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/p/nodejs/20.0.0/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, env: map[string]string{"PNPM_HOME": "/home/u/p"}, npms: "12.2.3", why: "which is npm 10.9.9"},
		{name: "blocked in /etc/npmrc", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": "ignore-scripts=true\n"}, npms: "12.2.3", why: "/etc/npmrc, which has an ignore-scripts setting that is not from sch"},
		{name: "blocked by a company's tool", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": "; Managed by Puppet, do not edit\nignore-scripts=true\n"}, npms: "12.2.3", why: "/etc/npmrc, which has"},
		{name: "blocked in the global file of a moved prefix", tools: map[string]string{"/bin/npm": `[ "$1" = --version ] && echo 12.2.3 && exit
[ -n "$npm_config_userconfig" ] && echo /etc/npmrc || echo /home/u/g/etc/npmrc`, "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, npms: "12.2.3", why: "/home/u/g/etc/npmrc, which has"},
		{name: "blocked in the global file that a variable names", tools: map[string]string{"/bin/npm": `[ "$1" = --version ] && echo 12.2.3 && exit
echo "${NPM_CONFIG_PREFIX:-}/etc/npmrc"`, "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/g"}, npms: "12.2.3", why: "/home/u/g/etc/npmrc, which has"},
		{name: "pnpm 10's rc is sch's", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10"), "/home/u/.config/pnpm/rc": "; Managed by ansible-supply-chain-security; self-check sha256:0\nminimum-release-age=2880\nminimum-release-age-strict=true\nverify-store-integrity=true\nignore-scripts=true\n"}, npms: "12.2.3"},
		{name: "/etc/npmrc is sch's, and npm rewrote it", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": "ignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\nregistry=https://r.example/\n"}, npms: "12.2.3"},
		{name: "blocked in pnpm 10's rc, a newer pnpm first", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("12.29.0"), "/home/u/x/pnpm": say("10.34.10"), "/home/u/.config/pnpm/rc": "ignore-scripts=true\n"}, path: "/home/u/x:/bin", npms: "12.2.3", why: "/home/u/.config/pnpm/rc, which has"},
		{name: "/etc/npmrc is sch's", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": "; >>> supply-chain-hardening: Managed by x; self-check sha256:0\nignore-scripts=true\n; <<< supply-chain-hardening\nfund=true\n"}, npms: "12.2.3"},
		{name: "/etc/npmrc is of an old sch", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": "; Managed by ansible-supply-chain-security\nignore-scripts=true\n"}, npms: "12.2.3"},
		{name: "blocked in the global file beside an npm of nvm", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.nvm/versions/node/v24.0.0/lib/node_modules/npm/package.json": pkg("npm", "12.1.0"), "/home/u/.nvm/versions/node/v24.0.0/etc/npmrc": "ignore-scripts=true\n"}, npms: "12.2.3 12.1.0", why: "/home/u/.nvm/versions/node/v24.0.0/etc/npmrc, which has"},
		{name: "blocked in pnpm 10's rc", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10"), "/home/u/.config/pnpm/rc": "ignore-scripts=true\n"}, npms: "12.2.3", why: "/home/u/.config/pnpm/rc, which has"},
		{name: "pnpm 12 does not read that rc", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("12.29.0"), "/home/u/.config/pnpm/rc": "ignore-scripts=true\n"}, npms: "12.2.3"},
		{name: "pnpm 9 of mise", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10"), "/home/u/.local/share/mise/installs/pnpm/9.15.9/pnpm": say("9.15.9")}, npms: "12.2.3", why: "/home/u/.local/share/mise/installs/pnpm/9.15.9, which is pnpm 9.15.9"},
		{name: "pnpm 10 of mise with its links", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.local/share/mise/installs/pnpm/10.34.10/pnpm": say("10.34.10"), "/home/u/.local/share/mise/installs/pnpm/.lock": ""}, links: map[string]string{"/home/u/.local/share/mise/installs/pnpm/10": "10.34.10", "/home/u/.local/share/mise/installs/pnpm/latest": "10.34.10"}, npms: "12.2.3"},
		{name: "pnpm of asdf from a branch", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.asdf/installs/pnpm/ref-main/bin/pnpm": say("10.34.10")}, npms: "12.2.3", why: "/home/u/.asdf/installs/pnpm/ref-main, whose version sch does not know"},
		{name: "pnpm 9 of Volta in a folder of its own", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/v/bin/volta-shim": "exit 126", "/home/u/v/tools/image/packages/pnpm/lib/node_modules/pnpm/package.json": pkg("pnpm", "9.15.9")}, links: map[string]string{"/home/u/v/bin/pnpm": "volta-shim"}, env: map[string]string{"VOLTA_HOME": "/home/u/v"}, path: "/home/u/v/bin:/bin", npms: "12.2.3", why: "which is pnpm 9.15.9"},
		{name: "pnpm 9 of its own installer", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.34.10"), "/home/u/.local/share/pnpm/pnpm": say("9.15.9")}, npms: "12.2.3", why: "/home/u/.local/share/pnpm/pnpm, which is pnpm 9.15.9"},
		{name: "pnpm 8 of another Node.js", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.nvm/versions/node/v18.0.0/lib/node_modules/pnpm/package.json": pkg("pnpm", "8.15.9")}, npms: "12.2.3", why: "which is pnpm 8.15.9"},
		{name: "a pnpm that does not answer", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": "exit 1"}, npms: "12.2.3", why: "/bin/pnpm, whose version sch does not know"},
		{name: "a pnpm that sch does not run", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/pnpm": say("9.15.9")}, open: "/shared", path: "/shared:/bin", npms: "12.2.3", why: "/shared/pnpm, whose version sch does not know"},
		{name: "an npm that sch does not run", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/npm": say("10.9.9")}, open: "/shared", path: "/shared:/bin", npms: "12.2.3", why: "/shared/npm, whose version sch does not know"},
		{name: "an npm that sch does not run, with its package", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/lib/npm/bin/npm-cli.js": say("10.9.9"), "/shared/lib/npm/package.json": pkg("npm", "10.9.9")}, open: "/shared", links: map[string]string{"/shared/npm": "lib/npm/bin/npm-cli.js"}, path: "/shared:/bin", npms: "12.2.3", why: "/shared/npm, which is npm 10.9.9 and runs every install script"},
		{name: "a new npm that sch does not run, with its package", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/lib/npm/bin/npm-cli.js": say("12.1.0"), "/shared/lib/npm/package.json": pkg("npm", "12.1.0")}, open: "/shared", links: map[string]string{"/shared/npm": "lib/npm/bin/npm-cli.js"}, path: "/shared:/bin", npms: "12.2.3"},
		{name: "Homebrew's npm, the only one", tools: map[string]string{"/brew/Cellar/node/26.0.0/libexec/lib/node_modules/npm/bin/npm-cli.js": say("12.2.3"), "/brew/Cellar/node/26.0.0/libexec/lib/node_modules/npm/package.json": pkg("npm", "12.2.3")}, open: "/brew", links: map[string]string{"/brew/npm": "Cellar/node/26.0.0/libexec/lib/node_modules/npm/bin/npm-cli.js"}, path: "/brew:/bin", npms: "12.2.3"},
		{name: "Homebrew's npm and pnpm", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/brew/Cellar/pnpm/12.31.0_1/bin/pnpm": say("12.31.0")}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js", "/brew/pnpm": "Cellar/pnpm/12.31.0_1/bin/pnpm"}, path: "/brew:/bin", npms: "12.2.3"},
		{name: "Homebrew's npm 11 and pnpm 9", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("11.19.1"), "/brew/lib/npm/package.json": pkg("npm", "11.19.1"), "/brew/Cellar/pnpm/9.15.9/bin/pnpm": say("9.15.9")}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js", "/brew/pnpm": "Cellar/pnpm/9.15.9/bin/pnpm"}, path: "/brew:/bin", npms: "11.19.1", why: "/brew/npm, which is npm 11.19.1 and runs every install script"},
		{name: "pnpm 12 that npm installed in Homebrew's folder", tools: map[string]string{"/bin/npm": say("12.2.3"), "/brew/lib/node_modules/pnpm/pnpm": say("12.29.0"), "/brew/lib/node_modules/pnpm/package.json": pkg("pnpm", "12.29.0")}, open: "/brew", links: map[string]string{"/brew/pnpm": "lib/node_modules/pnpm/pnpm"}, path: "/brew:/bin", npms: "12.2.3"},
		{name: "Homebrew's older Node.js beside it", tools: map[string]string{"/bin/npm": say("12.2.3"), "/opt/homebrew/opt/node@22/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, npms: "12.2.3", why: "/opt/homebrew/opt/node@22/lib/node_modules/npm/package.json, which is npm 10.9.9"},
		{name: "a newer one", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/linuxbrew/.linuxbrew/opt/node@27/lib/node_modules/npm/package.json": pkg("npm", "12.1.0")}, npms: "12.2.3"},
		{name: "Homebrew's older pnpm beside it", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("12.29.0"), "/usr/local/opt/pnpm@9/libexec/lib/node_modules/pnpm/package.json": pkg("pnpm", "9.15.9")}, npms: "12.2.3", why: "/usr/local/opt/pnpm@9/libexec/lib/node_modules/pnpm/package.json, which is pnpm 9.15.9"},
		{name: "Homebrew in another folder", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/brew/opt/node@22/lib/node_modules/npm/package.json": pkg("npm", "10.9.9")}, env: map[string]string{"HOMEBREW_PREFIX": "/home/u/brew"}, npms: "12.2.3", why: "which is npm 10.9.9"},
		{name: "blocked in the global file of a prefix in ~/.npmrc, with an npm that sch does not run", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix = ~/g\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", npms: "12.2.3", why: "/home/u/g/etc/npmrc, which has"},
		{name: "the same with a variable in the prefix", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=${HOME}/g\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"HOME": "/home/u"}, npms: "12.2.3", why: "/home/u/g/etc/npmrc, which has"},
		{name: "the same with the name of the global file", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "globalconfig=/home/u/all\n", "/home/u/all/npmrc": "", "/home/u/g/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"npm_config_globalconfig": "/home/u/g/npmrc"}, npms: "12.2.3", why: "/home/u/g/npmrc, which has"},
		{name: "the same, and the session names another prefix", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=~/g\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"npm_config_prefix": "/home/u/new"}, npms: "12.2.3"},
		{name: "the same, and the session names no global file", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=~/g\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n", "/dev/null": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"NPM_CONFIG_GLOBALCONFIG": "/dev/null"}, npms: "12.2.3"},
		{name: "the same, and ~/.npmrc names no global file", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=~/g\nglobalconfig=/dev/null\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{}, npms: "12.2.3"},
		{name: "the same, and the session has another PREFIX", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=~/g\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"PREFIX": "/home/u/new"}, npms: "12.2.3", why: "/home/u/g/etc/npmrc, which has"},
		{name: "the same, and only the PREFIX that does not count has a block", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=~/g\n", "/home/u/new/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"PREFIX": "/home/u/new"}, npms: "12.2.3"},
		{name: "blocked in the global file of PREFIX", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "fund=false\n", "/home/u/g/etc/npmrc": "ignore-scripts=true\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", env: map[string]string{"PREFIX": "/home/u/g"}, npms: "12.2.3", why: "/home/u/g/etc/npmrc, which has"},
		{name: "the same with a prefix that has no block", tools: map[string]string{"/brew/lib/npm/bin/npm-cli.js": say("12.2.3"), "/brew/lib/npm/package.json": pkg("npm", "12.2.3"), "/home/u/.npmrc": "prefix=/home/u/g\n", "/home/u/g/etc/npmrc": "fund=false\n"}, open: "/brew", links: map[string]string{"/brew/npm": "lib/npm/bin/npm-cli.js"}, path: "/brew:/bin", npms: "12.2.3"},
		{name: "a package.json of something else", tools: map[string]string{"/bin/npm": say("12.2.3"), "/shared/pnpm/pnpm": say("9.15.9"), "/shared/pnpm/package.json": pkg("team-tools", "20.1.0")}, open: "/shared", path: "/shared/pnpm:/bin", npms: "12.2.3", why: "/shared/pnpm/pnpm, whose version sch does not know"},
		{name: "a folder named as Homebrew's, for another program", tools: map[string]string{"/bin/npm": say("12.2.3"), "/brew/Cellar/x/12.31.0/bin/pnpm": say("12.31.0")}, open: "/brew", links: map[string]string{"/brew/pnpm": "Cellar/x/12.31.0/bin/pnpm"}, path: "/brew:/bin", npms: "12.2.3", why: "/brew/pnpm, whose version sch does not know"},
		{name: "pnpm 10 before it asked its list for packages from Git", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.25.0")}, npms: "12.2.3", why: "/bin/pnpm, which is pnpm 10.25.0 and runs the prepare script of a package from Git without an approval"},
		{name: "pnpm 10 since then", tools: map[string]string{"/bin/npm": say("12.2.3"), "/bin/pnpm": say("10.26.0")}, npms: "12.2.3"},
		{name: "a line that sch does not understand in /etc/npmrc", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": "ignore-scripts=${BLOCK}\n"}, npms: "12.2.3", why: "/etc/npmrc, which has an ignore-scripts setting that is not from sch"},
		{name: "a file that is too long", tools: map[string]string{"/bin/npm": say("12.2.3"), "/etc/npmrc": strings.Repeat("; x\n", maxOutput/4+1) + "ignore-scripts=true\n"}, npms: "12.2.3", why: "/etc/npmrc, which sch cannot read or which is too long"},
		{name: "Volta without a pnpm", tools: map[string]string{"/home/u/.volta/bin/npm": say("12.2.3"), "/home/u/.volta/bin/volta-shim": "exit 126"}, links: map[string]string{"/home/u/.volta/bin/pnpm": "volta-shim"}, path: "/home/u/.volta/bin:/bin", npms: "12.2.3"},
		{name: "Volta with pnpm 9", tools: map[string]string{"/home/u/.volta/bin/npm": say("12.2.3"), "/home/u/.volta/bin/volta-shim": say("9.15.9")}, links: map[string]string{"/home/u/.volta/bin/pnpm": "volta-shim"}, path: "/home/u/.volta/bin:/bin", npms: "12.2.3", why: "/home/u/.volta/bin/pnpm, which is pnpm 9.15.9"},
		{name: "an npm that does not answer", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/old/npm": "exit 1"}, path: "/home/u/old:/bin", npms: "12.2.3", why: "/home/u/old/npm, whose version sch does not know"},
		{name: "an npm before its release", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.nvm/versions/node/v24.0.0/lib/node_modules/npm/package.json": pkg("npm", "12.4.0-next.1")}, npms: "12.2.3 12.4.0", why: "whose version sch does not know"},
		{name: "an npm without a version", tools: map[string]string{"/bin/npm": say("12.2.3"), "/home/u/.nvm/versions/node/v24.0.0/lib/node_modules/npm/package.json": pkg("npm", "")}, npms: "12.2.3", why: "whose version sch does not know"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tools["/proc/self/mountinfo"] != "" && runtime.GOOS != "linux" {
				t.Skip("WSL is Linux")
			}
			root := t.TempDir()
			if err := os.Chmod(root, 0o755); err != nil {
				t.Fatal(err)
			}
			for p, body := range tc.tools {
				p = filepath.Join(root, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if b := filepath.Base(p); b == "package.json" || b == "mountinfo" || b == "npmrc" || b == ".npmrc" || b == "rc" || b == "null" {
					if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
						t.Fatal(err)
					}
				} else {
					writeFakeTool(t, filepath.Dir(p), filepath.Base(p), body)
				}
			}
			for p, to := range tc.links {
				if err := os.Symlink(to, filepath.Join(root, p)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.open != "" {
				if err := os.Chmod(filepath.Join(root, tc.open), 0o777); err != nil {
					t.Fatal(err)
				}
			}
			resolver, err := trust.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			uid := os.Geteuid()
			pol := trust.User(uid)
			if uid == 0 {
				pol = trust.Root()
			}
			if tc.path == "" {
				tc.path = "/bin"
			}
			env := map[string]string{"PATH": tc.path}
			maps.Copy(env, tc.env)
			sys := &sysDirs{etcXDG: "/no-etc-xdg", binDirs: []string{"/bin"}, npmBins: []string{"/bin/npm"}, pnpmDirs: []string{"/bin"}, nPrefixRoot: "/no-n"}
			r := runWith(resolver, pol, "/home/u", "/", uid, env, sys)
			var npms []string
			for _, v := range r.NpmVersions {
				npms = append(npms, v.String())
			}
			if got := strings.Join(npms, " "); got != tc.npms || (r.ScriptBlockWhy == "") != (tc.why == "") || !strings.Contains(r.ScriptBlockWhy, tc.why) {
				t.Errorf("npm %q, why %q; want %q and %q", got, r.ScriptBlockWhy, tc.npms, tc.why)
			}
			if (r.ScriptBlockRewritten != "") != strings.Contains(tc.name, "npm rewrote it") {
				t.Errorf("rewritten: %q", r.ScriptBlockRewritten)
			}
			if r.Facts(time.Unix(1796301296, 0)).KeepScriptBlock != (tc.why != "") {
				t.Error("the renderer does not hear of it")
			}
		})
	}
}

// npm's older package of Deno is a script for Node, which sch does not start from
// a folder that others can write to. The package says the version.
func TestDenoVersion(t *testing.T) {
	for tool, want := range map[string]string{
		`echo "deno 2.9.10 (stable, release, x86_64-unknown-linux-gnu)"`: "2.9.10",
		"exec no-node-here":     "2.5.6",
		"#!/usr/bin/env node\n": "2.5.6",
		"exit 1":                "",
	} {
		root := t.TempDir()
		dir := filepath.Join(root, "home/u/lib/deno")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(root, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFakeTool(t, dir, "bin.cjs", tool)
		if strings.HasPrefix(tool, "#!") {
			if err := os.WriteFile(filepath.Join(dir, "bin.cjs"), []byte(tool), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if want != "" {
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"deno","version":"2.5.6"}`), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("../home/u/lib/deno/bin.cjs", filepath.Join(root, "bin/deno")); err != nil {
			t.Fatal(err)
		}
		r, err := trust.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		uid := os.Geteuid()
		pol := trust.User(uid)
		if uid == 0 {
			pol = trust.Root()
		}
		got := ""
		if v := runWith(r, pol, "/home/u", "/", uid, map[string]string{"PATH": "/bin"}, &sysDirs{binDirs: []string{"/bin"}}).DenoVersion; v != nil {
			got = v.String()
		}
		if got != want {
			t.Errorf("%s: version %q, want %q", tool, got, want)
		}
	}
}
