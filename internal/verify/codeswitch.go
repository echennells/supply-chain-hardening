package verify

import (
	"fmt"
	filepath "path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// Decision 55: a session variable that makes a tool run code other than the
// installed tool, or load hooks that can change its config. verify asks each
// tool with a clean environment (c.childEnv), so the answer describes the
// installed tool, not what runs in the caller's session; and verify never runs
// a tool in the caller's environment (decision 54). So while one of these is
// set, the gate rows it can turn off are GAP, and the variable is named on the
// redirect row, by name only. Each is matched with its tool's own name rule
// (envSpellings), so every spelling the tool reads counts.
//
// Each was MEASURED in round 2E-zshenv-followup2-4 (x4-explore.sh,
// x4-explore2.sh, x4-corepack.sh, r4-case.sh), with the gate in force and
// nothing else changed:
//   - YARN_YARN_PATH: yarn 4.19.0 execs that file (yarnPath); with yarn 4.9.4
//     there, a 43-hour-old release installed (review 2E-zshenv-followup2-3,
//     Linux and macos-15). Not while ignorePath is true (yarnIgnorePath).
//   - YARN_PLUGINS: yarn 4.19.0 loads and runs the plugin on every command,
//     ignorePath or not.
//   - YARN_CONFIG, this exact name: Yarn Classic 1.22.22 reads that rc file,
//     whose yarn-path made it run another yarn. It reads none of the
//     YARN_YARN_PATH spellings. Its row is GAP anyway; the name is still
//     worth reporting.
//   - npm_config_pnpmfile, npm_config_global_pnpmfile (pnpm 10.34.10) and
//     pnpm_config_pnpmfile, pnpm_config_global_pnpmfile (pnpm 11.29.1,
//     12.29.0): pnpm loads that pnpmfile, whose updateConfig hook set
//     minimumReleaseAge to 0, and the young release installed. verify
//     matches both families at every pnpm version, as for pnpm's other
//     settings. pnpm's ignore-pnpmfile turns them off; verify does not model
//     that, so it over-flags then.
//   - COREPACK_HOME, this exact name: a Corepack yarn or pnpm shim runs the
//     release that home names as its default (yarn 4.9.4 and pnpm 10.0.0
//     over 4.19.0 and 10.34.10), offline too. Only a shim reads it
//     (corepackShim, ZFU2d-2): a yarn installed on its own stayed hardened
//     (MEASURED by review 2E-zshenv-followup2-4). Decision 60: the home is
//     worked out as Corepack does (corepackHome), so XDG_CACHE_HOME and
//     LOCALAPPDATA count where they pick it (ZFU2f-1), an npm or npx shim
//     counts as yarn and pnpm do (ZFU2f-2), and COREPACK_HOME set to the
//     default home does not. A home that only the system can write does not
//     either: verify asks the release there (corepackSwitched).
//   - PIP_PYTHON: pip 26.3.1 runs itself under that interpreter (--python),
//     which can be any program.
//   - BUNDLER_VERSION, this exact name: RubyGems runs that installed Bundler
//     instead (2.4.20, which has no cooldown, over 4.1.2).
//
// Left out, as each can run code but cannot turn off a gate of the command
// it is set for, or is already reported (round 2E-zshenv-followup2-4 notes):
// npm's node-options (npm passes it to the scripts it runs, not to itself:
// the hook ran under npm run, not npm install), script-shell and git, cargo's
// RUSTC_WRAPPER (build time; on the redirect row) and Go's GOTOOLCHAIN (GAP
// on "go toolchain switching"). RUSTUP_TOOLCHAIN and RUSTUP_HOME do run
// another cargo: the cargo row asks that one for its version (cargoVersion),
// so they are on the redirect row only. BUN_OPTIONS runs no other code, but its
// --config names another bunfig: decision 58, below. The language runtimes'
// own hooks (NODE_OPTIONS, PYTHONPATH, PYTHONUSERBASE, PYTHONHOME, RUBYOPT,
// RUBYLIB, PHP_INI_SCAN_DIR, PHPRC) are on the redirect row only, as
// NODE_OPTIONS always was (decision 57).
//
// Decision 59 makes the rule bounded: a session variable that points a tool
// at a settings file, a directory, a prefix or an env file that verify does
// not itself read and judge makes that tool's gate rows GAP, with no
// exceptions for what the session sets beside it (round 5's "holds" are
// gone: the named file can carry keys the env layer does not override,
// ZFU2e-4). A switch is not taken only where it cannot point anywhere new:
// its value is the tool's own default (the file it reads anyway), or the
// file it names cannot exist. And a tool that does not read the variable at
// all (by version, or because it is not a Corepack shim) is left alone.
// Each was MEASURED (rounds 2E-zshenv-followup2-5 and -6, x5-*.sh, x6-*.sh,
// r6-case.sh, and review 5's e2..e7), after sch apply, in a login shell with
// the env layer and in one with no startup file:
//   - NPM_CONFIG_WORKSPACE_DIR and npm_config_workspace_dir, these exact
//     names (pnpm 10.34.10, 11.29.1, 12.29.0), and PNPM_CONFIG_WORKSPACE_DIR
//     and pnpm_config_workspace_dir (11 and 12): pnpm reads the
//     pnpm-workspace.yaml there, and runs the .pnpmfile.cjs there (review 5,
//     ZFU2e-4c), wherever the project is.
//   - npm_config_lockfile_dir (pnpm 10, npm's rule) and
//     pnpm_config_lockfile_dir (11 and 12, pnpm's rule; 11 ignores the npm
//     spelling): pnpm runs the .pnpmfile.cjs there (ZFU2e-1). A pnpm that
//     gave no version counts for both.
//   - npm_config_userconfig, npm_config_globalconfig and npm_config_prefix
//     (npm's rule), and PREFIX and DESTDIR (these exact names; @npmcli/config
//     and @pnpm/npm-conf take the global prefix from PREFIX, else from node's
//     own prefix under DESTDIR, ZFU2e-2): npm 11.21.3 and pnpm 10 read that
//     user or global npmrc; a min-release-age-exclude, a pnpmfile= or a
//     minimum-release-age=0 there let a young release or a postinstall in.
//     Not taken where the value is the tool's own (npm config list in a clean
//     environment; pnpm 10's globalconfig and npm-globalconfig): npm run
//     puts npm's own userconfig, globalconfig and prefix into every script's
//     environment, and pnpm 10 run its own rc as the globalconfig. pnpm 11
//     and 12 read none of these, and pnpm 10 does not read
//     npm_config_npm_globalconfig (MEASURED, x6-more.sh: a pnpmfile= and a
//     minimum-release-age=0 in the file were not taken).
//   - YARN_RC_FILENAME, its name in any case (yarn 4.19.0 compares the
//     lower-cased name): yarn reads project files of that name instead of
//     .yarnrc.yml.
//   - UV_CONFIG_FILE and UV_NO_CONFIG, PIP_CONFIG_FILE (its file can also
//     name another interpreter, python=, ZFU2e-6), POETRY_CONFIG_DIR,
//     COMPOSER_HOME, COMPOSER, BUNDLE_USER_CONFIG, BUNDLE_USER_HOME,
//     BUNDLE_APP_CONFIG and BUNDLE_GEMFILE (while that app config may
//     exist), GOENV (also off), these exact names: the tool reads that file,
//     or none, instead of the one sch wrote.
//   - COREPACK_ENV_FILE, this exact name, unless "0" (Corepack 0.36.0's own
//     test): a Corepack shim takes COREPACK_HOME and the other COREPACK_
//     settings from that file (ZFU2e-3), so it counts as COREPACK_HOME does.
//   - XDG_CONFIG_HOME and CARGO_HOME when set but not a clean absolute path
//     (probe.CleanAbsEnv): verify falls back to the default, while pnpm, pip
//     and the others take the value as it is ("~/.config" is relative to the
//     working directory), so the file verify reads is not theirs (ZFU2e-5).
//   - BUN_OPTIONS carrying --config=<file> or -c (another bunfig), and
//     --minimum-release-age(-excludes) (the age gate itself). bun 1.4.5 takes
//     quotes off.
//
// Left out, as each changes only where the tool works, like a cd, and is
// named on the unreviewed-variables row (envfamily.go): pnpm_config_dir
// (pnpm 11 installs into that directory) and BUN_OPTIONS=--cwd. The default
// .corepack.env in the working directory or above is a project or user file
// (decisions 51 and 53; README known limits). Already read by verify: a clean
// XDG_CONFIG_HOME (forwarded to the tools it asks) and a clean CARGO_HOME
// (the cargo row reads cooldown.toml there).
type codeSwitch struct {
	name  string   // the canonical spelling
	exact bool     // only this exact name, and also, are read (no name rule)
	also  []string // with exact: the tool's other exact spellings
	fold  bool     // the name in any ASCII case, and nothing else, is read
	pre   bool     // every name that starts with name (exact case), as cargo reads a table
	file  bool     // decisions 58 and 59: it names a settings file, directory or prefix, not code
	dir   bool     // decision 60: with file, it picks a directory of package metadata or a location
	off   bool     // decision 60: a known switch, whose value itself turns the gate off
	// weak (decision 64): named on the redirect row only, value omitted; its
	// rows keep their status. For a location not measured to turn a gate
	// off, or code verify cannot judge, where honest setups set it.
	weak bool
	does string   // what the tool then does, for the row detail
	rows []string // the gate rows it can turn off
	// when, if set, says whether the switch, set in the session, turns row
	// off: what its value says (BUN_OPTIONS), which tool was found and
	// whether it reads the switch (COREPACK_HOME, pnpm's version), or
	// whether the value is that tool's own default (it then points nowhere
	// new).
	when func(c *runCtx, row string) bool
	// present, if set, says whether the file the set value names may exist;
	// a switch whose file cannot exist is not taken at all.
	present func(c *runCtx, names []string) bool
	// loc, if set, makes this a location rule (decision 60, envlocation.go):
	// the switch is the variable that makes the directory loc works out in
	// the session differ from the one it works out in verify's environment,
	// whatever its value says, and it is taken only while a row it can turn
	// off is in the report (the tool was found).
	loc  locFunc
	vars []string // with loc: every variable loc reads (envinventory.go)
}

var (
	yarnBerryRows = []string{"yarn lifecycle scripts blocked", "yarn age gate"}
	yarnRows      = append([]string{"yarn hardening"}, yarnBerryRows...)
	pnpmRows      = []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}
	pnpmfileDoes  = "pnpm loads that pnpmfile, whose hooks can change its config"
	npmRows       = []string{"npm lifecycle scripts blocked", "npm age gate"}
	npmPnpmRows   = append(slices.Clone(npmRows), pnpmRows...)
	pipRows       = []string{"pip native age gate", "pip source-build blocking"}
	uvRows        = []string{"uv sdist builds blocked", "uv age gate", "uv dependency-confusion gate"}
	poetryRows    = []string{"poetry publish-age gate"}
	goRows        = []string{"go checksum verification", "go toolchain switching", "go module mode"}
	bunRows       = []string{"bun install scripts blocked", "bun install age gate"}
	bundlerRows   = []string{"bundler publish-age gate"}
	composerRows  = []string{"composer config in effect", "composer lifecycle scripts blocked", "composer plugin execution blocked", "composer audit blocking", "composer publish-age gate"}
	cargoRows     = []string{"cargo publish-age gate"}
	denoRows      = []string{"deno publish-age gate"}
	// The tools that read a file under XDG_CONFIG_HOME verify reads too.
	xdgRows      = slices.Concat(pnpmRows, uvRows, pipRows, poetryRows, goRows, bunRows, composerRows)
	wsDoes       = "pnpm reads the pnpm-workspace.yaml and runs the .pnpmfile.cjs there"
	npmrcDoes    = "npm and pnpm 10 read that npmrc"
	bundleUser   = "Bundler reads that user config instead of ~/.bundle/config"
	bundleApp    = "Bundler reads that app config, which outranks the environment"
	corepackRows = slices.Concat(yarnRows, pnpmRows, npmRows)
	cacheDoes    = "the tool takes package metadata, publish times included, from the cache there"
)

var codeSwitches = []codeSwitch{
	{name: "YARN_YARN_PATH", does: "yarn runs another yarn", rows: yarnBerryRows},
	{name: "YARN_PLUGINS", does: "yarn loads those plugins", rows: yarnBerryRows},
	{name: "YARN_CONFIG", exact: true, does: "Yarn Classic reads that rc file, which can name another yarn", rows: []string{"yarn hardening"}},
	{name: "npm_config_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "npm_config_global_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "pnpm_config_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "pnpm_config_global_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "npm_config_lockfile_dir", does: "pnpm runs the .pnpmfile.cjs there", rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return pnpmBelow11(c) }},
	{name: "pnpm_config_lockfile_dir", does: "pnpm runs the .pnpmfile.cjs there", rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return !pnpmIs10(c) }},
	{name: "COREPACK_HOME", exact: true, does: "a Corepack shim runs the release named in the Corepack home that picks", when: corepackSwitched, rows: corepackRows, loc: corepackHome,
		vars: []string{"COREPACK_HOME", "XDG_CACHE_HOME", "LOCALAPPDATA"}},
	{name: "PIP_PYTHON", does: "pip runs under another interpreter", rows: pipRows},
	{name: "BUNDLER_VERSION", exact: true, does: "RubyGems runs that Bundler release", rows: bundlerRows},

	// Decisions 58 and 59: a settings file, directory or prefix verify does
	// not read.
	{name: "NPM_CONFIG_WORKSPACE_DIR", exact: true, also: []string{"npm_config_workspace_dir"}, file: true, does: wsDoes, rows: pnpmRows},
	{name: "PNPM_CONFIG_WORKSPACE_DIR", exact: true, also: []string{"pnpm_config_workspace_dir"}, file: true, does: wsDoes, rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return !pnpmIs10(c) }},
	{name: "npm_config_userconfig", file: true, does: "npm and pnpm 10 read that user config instead of ~/.npmrc", rows: npmPnpmRows,
		when: func(c *runCtx, row string) bool { return c.npmrcSwitchOff("userconfig", row) }},
	{name: "npm_config_globalconfig", file: true, does: npmrcDoes, rows: npmPnpmRows,
		when:    func(c *runCtx, row string) bool { return c.npmrcSwitchOff("globalconfig", row) },
		present: func(c *runCtx, names []string) bool { return c.anyMayExist(names) }},
	{name: "npm_config_prefix", file: true, does: "npm and pnpm 10 read the global npmrc under that prefix", rows: npmPnpmRows,
		when:    func(c *runCtx, row string) bool { return c.npmrcSwitchOff("prefix", row) },
		present: func(c *runCtx, names []string) bool { return c.anyMayExist(names, "etc", "npmrc") }},
	{name: "PREFIX", exact: true, file: true, does: "npm and pnpm 10 read the global npmrc under that prefix", rows: npmPnpmRows,
		when:    func(c *runCtx, row string) bool { return c.npmrcSwitchOff("PREFIX", row) },
		present: func(c *runCtx, names []string) bool { return c.anyMayExist(names, "etc", "npmrc") }},
	{name: "DESTDIR", exact: true, file: true, does: "npm and pnpm 10 read the global npmrc under node's prefix there", rows: npmPnpmRows,
		when:    func(c *runCtx, row string) bool { return !strings.HasPrefix(row, "pnpm ") || pnpmBelow11(c) },
		present: func(c *runCtx, _ []string) bool { return c.destdirMayExist() }},
	{name: "YARN_RC_FILENAME", fold: true, file: true, does: "yarn reads project config files of that name", rows: yarnBerryRows},
	{name: "UV_CONFIG_FILE", exact: true, file: true, does: "uv reads that file instead of uv.toml", rows: uvRows},
	{name: "UV_NO_CONFIG", exact: true, file: true, does: "uv reads no uv.toml", rows: uvRows,
		present: func(c *runCtx, _ []string) bool {
			v := strings.TrimSpace(c.env["UV_NO_CONFIG"])
			return v != "" && !isComposerFalsy(v)
		}},
	// Decision 60 (envinventory.go, CHECKED in uv 0.13.15): UV_NO_SYSTEM_CONFIG
	// drops system settings. Without a user file this leaves no file
	// protection. Unsafe UV_INDEX_STRATEGY values undo the
	// dependency-confusion gate; uv merges UV_FIND_LINKS distributions with no
	// exclude-newer filter (REASONED from flat_index.rs); and
	// UV_INTERNAL__TEST_CURRENT_TIMESTAMP, read in release builds, moves
	// relative cutoffs.
	{name: "UV_NO_SYSTEM_CONFIG", exact: true, file: true, does: "uv skips system configuration", rows: uvRows,
		when: func(c *runCtx, row string) bool {
			// Judge independent session settings on their own merits.
			if row == "uv age gate" && strings.TrimSpace(c.env["UV_EXCLUDE_NEWER"]) != "" {
				return false
			}
			if row == "uv dependency-confusion gate" && c.env["UV_INDEX_STRATEGY"] == "first-index" {
				return false
			}
			return !c.uvUserFile
		},
		present: func(c *runCtx, _ []string) bool { return c.uvNoSystemConfig() }},
	{name: "UV_INDEX_STRATEGY", exact: true, off: true, does: "uv may consider later indexes for the same package", rows: uvRows[2:],
		present: func(c *runCtx, _ []string) bool { return unsafeUVIndex(c.env["UV_INDEX_STRATEGY"]) }},
	{name: "UV_FIND_LINKS", exact: true, dir: true, does: uvFindLinksDoes, rows: uvRows[1:2]},
	// Decision 64 (ZFU2g-7, MEASURED by review 7, pip 26.3.1): a young wheel
	// in a find-links directory installed under uploaded-prior-to, as
	// UV_FIND_LINKS does under exclude-newer. pip's own name rule.
	{name: "PIP_FIND_LINKS", dir: true, does: pipFindLinksDoes, rows: pipRows[:1]},
	{name: "UV_INTERNAL__TEST_CURRENT_TIMESTAMP", exact: true, off: true, does: "uv takes that time as now for a relative exclude-newer", rows: uvRows[1:2]},
	// pnpm 11.29.1 and 12.29.0 (CHECKED; not behind a debug build): every
	// pending dependency build is approved and run, in CI too.
	{name: "PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS", exact: true, off: true, does: "pnpm approves and runs every pending dependency build", rows: pnpmRows[1:2],
		when: func(c *runCtx, _ string) bool { return !pnpmBelow11(c) }},
	{name: "PIP_CONFIG_FILE", exact: true, file: true, does: "pip reads that file last (or none for /dev/null), which can name another interpreter", rows: pipRows,
		present: func(c *runCtx, _ []string) bool {
			v := c.env["PIP_CONFIG_FILE"]
			return v == "/dev/null" || goosWindows && strings.EqualFold(v, "nul") || c.mayExist(v) // pip's os.devnull
		}},
	{name: "POETRY_CONFIG_DIR", exact: true, file: true, does: "Poetry reads its config.toml there", rows: poetryRows,
		when: func(c *runCtx, _ string) bool { _, dir := c.pythonDirs(); return !c.sameDir("POETRY_CONFIG_DIR", dir) }},
	{name: "COMPOSER_HOME", exact: true, file: true, does: "Composer reads its global config.json there", rows: composerRows},
	{name: "COMPOSER", exact: true, file: true, does: "Composer reads that composer.json's config", rows: composerRows[1:]},
	{name: "BUNDLE_USER_CONFIG", exact: true, file: true, does: bundleUser, rows: bundlerRows,
		when: func(c *runCtx, _ string) bool {
			return !c.sameFile("BUNDLE_USER_CONFIG", c.homeOfNode(), ".bundle", "config")
		}},
	// Bundler 4.1.2 (CHECKED, settings.rb global_config_file, ZFU2g-9): a
	// non-empty BUNDLE_CONFIG names the global config, before
	// BUNDLE_USER_CONFIG.
	{name: "BUNDLE_CONFIG", exact: true, file: true, does: "Bundler reads that global config instead of ~/.bundle/config", rows: bundlerRows,
		when: func(c *runCtx, _ string) bool {
			return !c.sameFile("BUNDLE_CONFIG", c.homeOfNode(), ".bundle", "config")
		}},
	{name: "BUNDLE_USER_HOME", exact: true, file: true, does: bundleUser, rows: bundlerRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("BUNDLE_USER_HOME", c.homeOfNode(), ".bundle") }},
	{name: "BUNDLE_APP_CONFIG", exact: true, file: true, does: bundleApp, rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool { return c.mayExist(c.env["BUNDLE_APP_CONFIG"], "config") }},
	// Decision 60 (envinventory.go, CHECKED in Bundler 4.1.2 and RubyGems
	// 3.4.20 and 3.6.9): BUNDLE_IGNORE_CONFIG makes Bundler read neither its
	// global nor its app config, where sch writes the cooldown; a
	// BUNDLE_VERSION other than system makes bundle install that Bundler
	// and run it (any release, 2.x without a cooldown too), as
	// GEM_REQUIREMENT_BUNDLER limits which one RubyGems activates.
	{name: "BUNDLE_IGNORE_CONFIG", exact: true, off: true, does: "Bundler reads neither its global nor its app config", rows: bundlerRows},
	{name: "BUNDLE_VERSION", exact: true, does: "bundle runs the Bundler release that names", rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool { return c.env["BUNDLE_VERSION"] != "system" }},
	{name: "GEM_REQUIREMENT_BUNDLER", exact: true, does: "RubyGems activates the Bundler release that allows", rows: bundlerRows},
	{name: "BUNDLE_GEMFILE", exact: true, file: true, does: bundleApp, rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool {
			return c.env["BUNDLE_APP_CONFIG"] == "" && c.mayExist(filepath.Dir(c.env["BUNDLE_GEMFILE"]), ".bundle", "config")
		}},
	// Decision 64 (ZFU2g-5, MEASURED by review 7 on macos-15): go's own
	// default is os.UserConfigDir()/go/env, which on macOS is
	// ~/Library/Application Support, whatever XDG_CONFIG_HOME says.
	{name: "GOENV", exact: true, file: true, does: "go reads that env file instead (or none, for off)", rows: goRows,
		when: func(c *runCtx, _ string) bool { return !c.sameFile("GOENV", c.goEnvFile()) }},
	// Decision 60, MEASURED (round 2E-zshenv-followup2-7, x7-go.sh, go
	// 1.25.14): GOROOT naming another tree made go read that tree's go.env
	// (GONOSUMDB=* there, under a user env file that set GOSUMDB); and
	// a nonempty -modfile in GOFLAGS made go take module hashes from that go.mod's go.sum,
	// where a module the checksum database refused (from the same proxy,
	// without it) was built and ran. GOROOT counts unless it is the one the
	// go found reports in a clean environment.
	{name: "GOROOT", exact: true, file: true, does: "go reads the go.env of that tree", rows: goRows,
		when: func(c *runCtx, _ string) bool {
			return c.rowFound(goRows[0]) && (c.goRoot == "" || !sameLocDir(c.env["GOROOT"], c.goRoot))
		}},
	{name: "GOFLAGS", exact: true, file: true, does: "-modfile makes go take module hashes from the go.sum beside that go.mod", rows: goRows[:1],
		present: func(c *runCtx, _ []string) bool { return goFlags(c.env["GOFLAGS"]).module }},
	// CHECKED (go 1.25.14, cmd/go/internal/modload): a go.work names the
	// modules go builds and replaces others with local directories, which
	// no checksum covers; "auto" (the default) and "off" name none.
	{name: "GOWORK", exact: true, file: true, does: "go builds the modules and replacements that go.work names", rows: goRows[:1],
		present: func(c *runCtx, _ []string) bool { return goWorkspace(c.env["GOWORK"]) }},
	{name: "BUN_OPTIONS", exact: true, file: true, does: "bun takes another bunfig or release age from it", rows: bunRows, when: bunOptionsOff},
	// cargo 1.100.1 (CHECKED, workspace.rs:1829 local_overlays, read in
	// release builds; review 7): <url>=<path> lays a local registry
	// directory over that registry, whose crates carry no publish time
	// (REASONED: as UV_FIND_LINKS).
	{name: "__CARGO_TEST_DEPENDENCY_CONFUSION_VULNERABILITY_DO_NOT_USE_THIS", exact: true, dir: true, does: "cargo takes crates from that local registry directory", rows: cargoRows},
	// cargo 1.100.1 (CHECKED, the [source] table, ZFU2g-8): a
	// CARGO_SOURCE_<NAME>_ key replaces a source, crates.io included, with a
	// directory, a local registry or another registry or git repository.
	{name: "CARGO_SOURCE_", pre: true, dir: true, does: "cargo replaces a source with the one that names", rows: cargoRows},
	{name: "COREPACK_ENV_FILE", exact: true, file: true, does: "a Corepack shim takes COREPACK_HOME and its other settings from that file", rows: corepackRows,
		when: corepackFound,
		present: func(c *runCtx, _ []string) bool {
			v := c.env["COREPACK_ENV_FILE"]
			return v != "0" && c.mayExist(v)
		}},
	{name: "XDG_CONFIG_HOME", exact: true, file: true, does: "the tools read their config under that path as it is, verify under the default", rows: xdgRows,
		present: func(c *runCtx, _ []string) bool { return probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]) == "" }},
	{name: "CARGO_HOME", exact: true, file: true, does: "cargo reads its config under that path as it is, verify under the default", rows: cargoRows,
		present: func(c *runCtx, _ []string) bool { return probe.CleanAbsEnv(c.env["CARGO_HOME"]) == "" }},

	// Decision 60 (ZFU2f-4): a metadata cache the session chooses. Each was
	// MEASURED (round 2E-zshenv-followup2-7, x7-cache.sh, x7-cache2.sh): a
	// cache seeded by an older install, with the young release's publish
	// time set to 2020 in it, let that release in; without the variable the
	// gate refused it. npm 11.21.3 (its cacache entry, rewritten through
	// npm's own cacache); pnpm 10.34.10 (metadata-ff-v1.3/<registry>/
	// <name>.json); pnpm 11.29.1 and 12.29.0 (v12/metadata/<registry>/
	// <name>.jsonl, a "pnpm-meta-v1" header line, then JSON); yarn 4.19.0
	// (<global folder>/metadata/npm/). YARN_CACHE_FOLDER did not: yarn 4
	// keeps its global cache under the global folder. Not taken where the
	// value is the tool's own default directory. A forged cache at that
	// default answers too (npm's ~/.npm did): a file of the user's own,
	// deferred with decisions 51 and 53 (README known limits).
	{name: "npm_config_cache", file: true, dir: true, does: cacheDoes, rows: npmRows,
		when: func(c *runCtx, _ string) bool { return c.cacheSwitchOff("npm_config_cache", npmCacheDir) }},
	{name: "npm_config_cache_dir", file: true, dir: true, does: cacheDoes, rows: pnpmRows,
		when: func(c *runCtx, _ string) bool {
			return pnpmBelow11(c) && c.cacheSwitchOff("npm_config_cache_dir", pnpmCacheDir)
		}},
	{name: "pnpm_config_cache_dir", file: true, dir: true, does: cacheDoes, rows: pnpmRows,
		when: func(c *runCtx, _ string) bool {
			return !pnpmIs10(c) && c.cacheSwitchOff("pnpm_config_cache_dir", pnpmCacheDir)
		}},
	{name: "YARN_GLOBAL_FOLDER", file: true, dir: true, does: cacheDoes, rows: yarnBerryRows,
		when: func(c *runCtx, _ string) bool { return c.cacheSwitchOff("YARN_GLOBAL_FOLDER", yarnGlobalFolder) }},
	{name: "XDG_CACHE_HOME", exact: true, file: true, dir: true, does: "pnpm takes package metadata, publish times included, from its cache under that directory", rows: pnpmRows, loc: pnpmCacheDir,
		vars: []string{"XDG_CACHE_HOME"}},
	{name: "XDG_DATA_HOME", exact: true, file: true, dir: true, does: "yarn takes package metadata, publish times included, from its global folder under that directory", rows: yarnBerryRows, loc: yarnGlobalFolder,
		vars: []string{"XDG_DATA_HOME"}},

	// Decision 60: pnpm 12's own directories outside its config dir
	// (CHECKED in its source, tag v12.29.0, config/src/dirs.rs): the pnpm
	// home's pnpm-workspace.yaml holds the settings of every -g command
	// (minimumReleaseAge, allowBuilds), and its store holds the pnpm a
	// packageManager switch runs; the state directory holds what its global
	// shims trust and run; PNPM_CONFIG_HOME replaces the config dir whole.
	// verify reads none of them, so a session that moves one is GAP; the
	// default places are the user's own files (decisions 51 and 53).
	{name: "PNPM_HOME", exact: true, file: true, dir: true, does: "pnpm 12 takes the settings of -g commands, and the pnpm releases it switches to, from the pnpm home that picks", rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return pnpmFrom12(c) }, loc: pnpmHomeDir, vars: []string{"PNPM_HOME", "XDG_DATA_HOME"}},
	{name: "XDG_STATE_HOME", exact: true, file: true, dir: true, does: "pnpm 12's global shims run what its state directory under that path trusts", rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return pnpmFrom12(c) }, loc: pnpmStateDir, vars: []string{"XDG_STATE_HOME"}},
	{name: "PNPM_CONFIG_HOME", exact: true, file: true, does: "pnpm 12 reads its config.yaml there", rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return pnpmFrom12(c) }, loc: pnpmConfigDir, vars: []string{"PNPM_CONFIG_HOME"}},

	// Decision 60: the metadata caches of pip, uv, Poetry and bun under
	// XDG_CACHE_HOME (CHECKED in their source, envinventory.go): each keeps
	// index pages, upload or publish times included, that it uses without
	// asking the index while they are fresh (pip 26.3.1 does not revalidate
	// them at all). REASONED, not measured, that a forged entry answers the
	// gate, as the caches above were MEASURED to; so, by decision 64 (it
	// revises 61, ZFU2g-11: a Flatpak terminal sets XDG_CACHE_HOME), each
	// is named on the redirect row (weak), not GAP. The tools' own cache-dir
	// variables (PIP_CACHE_DIR, UV_CACHE_DIR, POETRY_CACHE_DIR,
	// BUN_INSTALL_CACHE_DIR) stay on the unreviewed-variables row.
	{name: "XDG_CACHE_HOME", exact: true, weak: true, file: true, dir: true, does: "pip takes index pages, upload times included, from its cache under that directory", rows: pipRows,
		loc: pipCacheDir, vars: []string{"XDG_CACHE_HOME"}},
	{name: "XDG_CACHE_HOME", exact: true, weak: true, file: true, dir: true, does: "uv takes index pages, upload times included, from its cache under that directory", rows: uvRows,
		loc: uvCacheDir, vars: []string{"XDG_CACHE_HOME"}},
	{name: "XDG_CACHE_HOME", exact: true, weak: true, file: true, dir: true, does: "Poetry takes index pages, upload times included, from its cache under that directory", rows: poetryRows,
		loc: poetryCacheDir, vars: []string{"XDG_CACHE_HOME"}},
	{name: "XDG_CACHE_HOME", exact: true, weak: true, file: true, dir: true, does: "bun takes package manifests, publish times included, from its cache under that directory", rows: bunRows,
		loc: bunCacheDir, vars: []string{"XDG_CACHE_HOME", "BUN_INSTALL"}},

	// Composer 2.11.4 on Linux (CHECKED): its cache is
	// (XDG_CACHE_HOME, else ~/.cache)/composer where neither
	// COMPOSER_CACHE_DIR nor COMPOSER_HOME is set (a legacy ~/.composer with
	// a cache in it comes first; counted here all the same, the safe side).
	{name: "XDG_CACHE_HOME", exact: true, weak: true, file: true, dir: true, does: "Composer takes package metadata from its cache under that directory", rows: composerRows,
		when: func(c *runCtx, _ string) bool {
			return c.env["COMPOSER_CACHE_DIR"] == "" && c.env["COMPOSER_HOME"] == ""
		},
		loc: composerCacheDir, vars: []string{"XDG_CACHE_HOME"}},

	// Decision 64: no name the inventory lists is silent. Each of these
	// picks where a tool takes code or packages from that runs without a
	// fresh hash check, and is named on the redirect row (weak) where the
	// session picks other than the tool's own default; following them is
	// decision 63. pnpm 10 and 11 (CHECKED, pnpmHomeDir): the pnpm home
	// holds the store, the releases a packageManager switch runs, and for
	// pnpm 11 the pnpm-workspace.yaml every -g command reads (ZFU2g-3,
	// MEASURED by review 7: minimumReleaseAge 0 there let a young release
	// in; judging that file is decision 63.2). go 1.25.14 (CHECKED,
	// envinventory.go): the module cache, whose files go trusts once
	// extracted (ZFU2g-6, MEASURED by review 7: an edited module there ran),
	// and the build cache. uv 0.13.15 and Poetry 2.5.3 (CHECKED): the
	// managed Pythons under the data directory, which they run.
	{name: "PNPM_HOME", exact: true, weak: true, file: true, dir: true, does: "pnpm 10 and 11 take the store, switched-to releases and -g settings from that pnpm home", rows: pnpmRows,
		when: func(c *runCtx, _ string) bool { return !pnpmFrom12(c) }, loc: pnpmHomeDir, vars: []string{"PNPM_HOME", "XDG_DATA_HOME"}},
	{name: "GOMODCACHE", exact: true, weak: true, file: true, dir: true, does: "go takes module source from that module cache", rows: goRows[:1],
		loc: goModCache, vars: []string{"GOMODCACHE", "GOPATH"}},
	{name: "GOCACHE", exact: true, weak: true, file: true, dir: true, does: "go takes compiled packages from that build cache", rows: goRows[:1],
		loc: goBuildCache, vars: []string{"GOCACHE", "XDG_CACHE_HOME"}},
	{name: "XDG_DATA_HOME", exact: true, weak: true, file: true, dir: true, does: "uv runs the managed Pythons under that directory", rows: uvRows,
		loc: uvDataDir, vars: []string{"XDG_DATA_HOME"}},
	{name: "XDG_DATA_HOME", exact: true, weak: true, file: true, dir: true, does: "Poetry runs the managed Pythons under that directory", rows: poetryRows,
		loc: poetryDataDir, vars: []string{"XDG_DATA_HOME"}},
	// uv 0.13.15 and Poetry 2.5.3 (CHECKED): the environment whose
	// interpreter they run and install into. An activated one is where the
	// python3 verify asked is (its bin first on PATH), and is not named.
	{name: "VIRTUAL_ENV", exact: true, weak: true, file: true, does: "uv and Poetry run that environment's interpreter", rows: slices.Concat(uvRows, poetryRows),
		present: func(c *runCtx, _ []string) bool { return !c.pythonIn(c.env["VIRTUAL_ENV"]) }},
	{name: "CONDA_PREFIX", exact: true, weak: true, file: true, does: "uv and Poetry run that environment's interpreter", rows: slices.Concat(uvRows, poetryRows),
		present: func(c *runCtx, _ []string) bool { return !c.pythonIn(c.env["CONDA_PREFIX"]) }},
	// Poetry 2.5.3's findpython 0.8.0 (CHECKED): where it looks for a
	// Python to run when the one on PATH does not fit the project.
	{name: "PYENV_ROOT", exact: true, weak: true, file: true, does: "Poetry may run a Python from there", rows: poetryRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("PYENV_ROOT", c.opts.Home, managerHome(".pyenv")) }},
	{name: "ASDF_DATA_DIR", exact: true, weak: true, file: true, does: "Poetry may run a Python from there", rows: poetryRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("ASDF_DATA_DIR", c.opts.Home, ".asdf") }},
	{name: "RYE_PY_ROOT", exact: true, weak: true, file: true, does: "Poetry may run a Python from there", rows: poetryRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("RYE_PY_ROOT", c.opts.Home, ".rye", "py") }},

	// Decision 60: pip 26.3.1 on macOS reads its user config dir from an
	// XDG_DATA_HOME that is absolute once stripped (pip there, when that
	// directory exists, whatever it holds: an empty one makes pip skip
	// ~/.config/pip, ZFU2g-4) and its site config from each XDG_DATA_DIRS
	// entry that is (CHECKED, platformdirs 4.12.4, pyStrip). verify gives the
	// first to pip's query (pipDirsEnv), so only a path that sch does not
	// follow counts here.
	{name: "XDG_DATA_HOME", exact: true, file: true, does: "pip takes its user config from that directory", rows: pipRows,
		present: func(c *runCtx, _ []string) bool {
			v := pyStrip(c.env["XDG_DATA_HOME"])
			return goosDarwin && absPath(v) && c.pipDataDir() == "" && c.mayExistDir(v, "pip")
		}},
	{name: "XDG_DATA_DIRS", exact: true, file: true, does: "pip reads the pip.conf in a directory that lists", rows: pipRows,
		present: func(c *runCtx, _ []string) bool { return goosDarwin && c.dataDirsHold("pip", "pip.conf") }},

	// Decision 60: a site configuration directory pip (on Linux; on macOS it
	// reads XDG_DATA_DIRS instead) or uv reads that verify's run of it does
	// not (ZFU2f-3: a pip.conf there whose python= ran another pip, MEASURED
	// by review 6). Each tool's own split (ZFU2g-4): pipConfigDirs,
	// uvConfigDirs.
	{name: "XDG_CONFIG_DIRS", exact: true, file: true, does: "pip reads the pip.conf in a directory that lists", rows: pipRows,
		present: func(c *runCtx, _ []string) bool {
			return !goosDarwin && c.configDirsHold(c.pipConfigDirs(), "pip", "pip.conf")
		}},
	{name: "XDG_CONFIG_DIRS", exact: true, file: true, does: "uv reads the uv.toml in a directory that lists", rows: uvRows,
		present: func(c *runCtx, _ []string) bool {
			return !c.uvNoSystemConfig() && c.configDirsHold(uvConfigDirs(c.env["XDG_CONFIG_DIRS"]), "uv", "uv.toml")
		}},
}

// goFlagsWords splits GOFLAGS as go 1.25.14 does (cmd/internal/quoted.Split,
// CHECKED; ZFU2g-9): fields separated by space, tab, newline or carriage
// return, where a field that starts with ' or " runs to the next same quote
// and loses both, with no escapes. ok is false where a quote is not closed
// (go then refuses the value).
func goFlagsWords(s string) (words []string, ok bool) {
	space := func(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }
	for len(s) > 0 {
		for len(s) > 0 && space(s[0]) {
			s = s[1:]
		}
		if len(s) == 0 {
			break
		}
		if q := s[0]; q == '"' || q == '\'' {
			i := strings.IndexByte(s[1:], q)
			if i < 0 {
				return nil, false
			}
			words = append(words, s[1:1+i])
			s = s[2+i:]
			continue
		}
		i := 0
		for i < len(s) && !space(s[i]) {
			i++
		}
		words = append(words, s[:i])
		s = s[i:]
	}
	return words, true
}

// yarnIgnorePath reports whether yarn ignores yarnPath in this session: some
// spelling of YARN_IGNORE_PATH is set, and every one is "1" or "true", the
// values yarn 4.19.0 parses as true. "0" and "false" leave yarnPath in force;
// any other value ("TRUE", "yes", "") makes yarn fail before it runs
// anything (MEASURED, x4-explore.sh).
func yarnIgnorePath(env map[string]string) bool {
	names := envSpellings(env, "YARN_IGNORE_PATH")
	for _, k := range names {
		if v := env[k]; v != "1" && v != "true" {
			return false
		}
	}
	return len(names) > 0
}

// codeSwitchNames returns the spellings of sw set to a non-empty value in
// the session (an empty one is not taken: yarn fails on an empty yarnPath,
// and the others read empty as unset), or none where the file it names
// cannot exist.
func (c *runCtx) codeSwitchNames(sw codeSwitch) []string {
	var names []string
	switch {
	case sw.loc != nil:
		names = c.locNames(sw.loc)
	case sw.exact:
		for _, n := range append([]string{sw.name}, sw.also...) {
			if c.env[n] != "" {
				names = append(names, n)
			}
		}
	case sw.fold:
		for k, v := range c.env {
			if v != "" && asciiLower(k) == asciiLower(sw.name) {
				names = append(names, k)
			}
		}
		sort.Strings(names)
	case sw.pre:
		for k, v := range c.env {
			if v != "" && strings.HasPrefix(k, sw.name) && len(k) > len(sw.name) {
				names = append(names, k)
			}
		}
		sort.Strings(names)
	case sw.name == "YARN_YARN_PATH" && yarnIgnorePath(c.env):
	default:
		names = envSpellingsWhere(c.env, sw.name, func(v string) bool { return v != "" })
	}
	if len(names) > 0 && sw.present != nil && !sw.present(c, names) {
		return nil
	}
	return names
}

// switchTaken returns codeSwitchNames(sw) when the switch turns at least
// one of its rows off (when), for the redirect row: a switch set to the tool's
// own value, or one only a tool version not found reads, points nowhere new.
// A location switch or a weak one counts only while a tool it is for was
// found (round 8: PYENV_ROOT was named on a host with no Poetry).
func (c *runCtx) switchTaken(sw codeSwitch) []string {
	names := c.codeSwitchNames(sw)
	if len(names) == 0 || (sw.when == nil && sw.loc == nil && !sw.weak) {
		return names
	}
	for _, r := range sw.rows {
		if (sw.when == nil || sw.when(c, r)) && (sw.loc == nil && !sw.weak || c.rowFound(r)) {
			return names
		}
	}
	return nil
}

// rowFound reports whether the report has row with a status other than N/A:
// the tool it belongs to was found.
func (c *runCtx) rowFound(row string) bool {
	for _, r := range c.report.Rows {
		if r.Protection == row && r.Status != StatusNA {
			return true
		}
	}
	return false
}

// uv rejects padded or mixed-case spellings. Never normalize them into
// a setting that overrides the file.
func unsafeUVIndex(strategy string) bool {
	return strategy == "unsafe-first-match" || strategy == "unsafe-best-match"
}

func (c *runCtx) uvNoSystemConfig() bool {
	return c.uvVer != nil && !c.uvVer.Less(policy.MustVersion("0.11.16")) && c.uvSystemOptOut()
}

func (c *runCtx) uvSystemOptOut() bool {
	// Only drop inherited settings on an explicit true value. uv
	// 0.13.15 also accepts n and f as false and rejects padded values.
	switch strings.ToLower(c.env["UV_NO_SYSTEM_CONFIG"]) {
	case "1", "true", "t", "yes", "y", "on":
		return true
	}
	return false
}

// gradeCodeSwitches makes GAP each gate row that a switch set in the session
// can turn off (decisions 55 and 58), naming the switch (value omitted) and
// keeping what the installed tool reported. It runs after the tools' own
// checks; a row of a tool that is not installed (N/A) is left alone.
func (c *runCtx) gradeCodeSwitches() {
	for i, row := range c.report.Rows {
		if row.Status == StatusNA {
			continue
		}
		var parts []string
		code, file, dir, off := false, false, false, false
		for _, sw := range codeSwitches {
			if sw.weak || !slices.Contains(sw.rows, row.Protection) {
				continue
			}
			names := c.codeSwitchNames(sw)
			if len(names) == 0 || (sw.when != nil && !sw.when(c, row.Protection)) {
				continue
			}
			sort.Strings(names)
			parts = append(parts, fmt.Sprintf("%s (%s)", envNameList(names), sw.does))
			switch {
			case sw.off:
				off = true
			case sw.dir:
				dir = true
			case sw.file:
				file = true
			default:
				code = true
			}
		}
		if len(parts) == 0 {
			continue
		}
		why := switchWhy(code, file, dir, off)
		c.report.Rows[i] = Row{
			Status:     StatusGAP,
			Evidence:   EvidencePresent,
			Protection: row.Protection,
			Detail: sanitizeText(fmt.Sprintf("caller environment sets %s, values omitted: %s; the installed tool: %s",
				strings.Join(parts, "; "), why, row.Detail)),
		}
		c.report.meta[i].class = ClassConfig
	}
}

// switchWhy is why a row with switches of these kinds is GAP: other code
// (decision 55), another settings file (decision 59), another directory of
// package metadata or another location (decision 60), or a setting whose
// value turns the gate off (decision 60).
func switchWhy(code, file, dir, off bool) string {
	if off && !code && !file && !dir {
		return "that setting turns the gate off (decision 60)"
	}
	var what, decs []string
	add := func(w, d string) {
		what = append(what, w)
		if !slices.Contains(decs, d) {
			decs = append(decs, d)
		}
	}
	if code {
		add("other code", "55")
	}
	if file {
		add("file", "59")
	}
	if dir {
		add("directory", "60")
	}
	if off {
		add("setting", "60")
	}
	if len(what) == 1 {
		switch {
		case code:
			return "verify cannot confirm what that other code enforces (decision 55)"
		case file:
			return "verify cannot confirm what that file sets (decision 59)"
		}
		return "verify cannot confirm what that directory holds (decision 60)"
	}
	last := len(what) - 1
	dec := "(decision " + decs[0] + ")"
	if n := len(decs) - 1; n > 0 {
		dec = "(decisions " + strings.Join(decs[:n], ", ") + " and " + decs[n] + ")"
	}
	return "verify cannot confirm what that " + strings.Join(what[:last], ", ") + " or " + what[last] + " enforces " + dec
}

// setIn reports whether env sets each of names, by its tool's name rule
// (envSpellings), to a value that is not blank.
func setIn(env map[string]string, names ...string) bool {
	for _, n := range names {
		if len(envSpellingsWhere(env, n, func(v string) bool { return strings.TrimSpace(v) != "" })) == 0 {
			return false
		}
	}
	return true
}

// corepackShim reports whether bin, the path the yarn, pnpm or npm verify
// found resolves to, is a Corepack shim: corepack's dist/<name>.js, which
// `corepack enable` and npm's bin links point at, or one of its shims/
// scripts (CHECKED, corepack 0.36.0; `corepack enable npm` links npm and
// npx, ZFU2f-2). ZFU2d-2: Corepack's home changes what runs only there; a
// yarn or pnpm installed on its own reads no COREPACK_HOME (MEASURED by the
// review: yarn 4.19.0 stayed hardened).
func corepackShim(bin string) bool {
	dir := filepath.Dir(bin)
	if d := filepath.Base(dir); (d != "dist" && d != "shims") || filepath.Base(filepath.Dir(dir)) != "corepack" {
		return false
	}
	return slices.Contains([]string{"yarn", "yarn.js", "yarnpkg", "yarnpkg.js", "pnpm", "pnpm.js", "pnpx", "pnpx.js", "npm", "npm.js", "npx", "npx.js"}, filepath.Base(bin))
}

// corepackFound: Corepack's home turns a yarn row off only when the yarn
// found is a Corepack shim, a pnpm row when the pnpm found is, and an npm
// row when the npm found is (decision 60): the file
// its PATH entry resolves to, links followed (`corepack enable` links
// yarn and pnpm to dist/). One that cannot be examined counts.
func corepackFound(c *runCtx, row string) bool {
	tool := "pnpm"
	switch {
	case strings.HasPrefix(row, "yarn "):
		if c.yarnCorepack && c.checkedTools["yarn"] != "" {
			return true
		}
		tool = "yarn"
	case strings.HasPrefix(row, "npm "):
		tool = "npm"
	}
	// Decision 67: the copy verify asked, whoever else could write it.
	f, ok := c.shellFile(c.checkedTools[tool], 0)
	if !ok {
		return true
	}
	return corepackShim(f.Path)
}

// pnpmBelow11 reports whether the pnpm found may be older than 11: it is, or
// it did not say (the safe side, for a setting only pnpm 10 reads).
func pnpmBelow11(c *runCtx) bool {
	return c.pnpmVer == nil || c.pnpmVer.Less(policy.MustVersion("11.0.0"))
}

// pnpmFrom12 reports whether the pnpm found may be 12 or later: it is, or it
// did not say (the safe side, for a setting only pnpm 12 reads).
func pnpmFrom12(c *runCtx) bool {
	return c.pnpmVer == nil || !c.pnpmVer.Less(policy.MustVersion("12.0.0"))
}

// pnpmIs10 reports whether the pnpm found said it is older than 11 (for a
// setting pnpm 10 does not read).
func pnpmIs10(c *runCtx) bool {
	return c.pnpmVer != nil && c.pnpmVer.Less(policy.MustVersion("11.0.0"))
}

// npmrcSwitchOff: npm_config_userconfig, npm_config_globalconfig,
// npm_config_prefix and PREFIX turn npm's rows off, and pnpm 10's (pnpm 11 and 12 read none of them; an unknown version
// counts), unless the value is that tool's own, asked in a clean environment:
// the switch then points at the file the tool reads anyway. npm run and pnpm
// run put their own values into every script's environment (MEASURED,
// x6-scriptenv.sh).
func (c *runCtx) npmrcSwitchOff(key, row string) bool {
	vals := envSpellingsWhere(c.env, "npm_config_"+strings.ReplaceAll(key, "-", "_"), func(v string) bool { return v != "" })
	if key == "PREFIX" {
		vals = []string{"PREFIX"}
	}
	pnpm := strings.HasPrefix(row, "pnpm ")
	if pnpm && !pnpmBelow11(c) {
		return false
	}
	for _, n := range vals {
		v := c.env[n]
		if v == "" {
			continue
		}
		var own []string
		switch {
		case !pnpm && key == "PREFIX":
			own = []string{c.npmOwn("prefix")}
		case !pnpm:
			own = []string{c.npmOwn(key)}
		case key == "userconfig":
			own = []string{c.homeFile(".npmrc")}
		case key == "prefix", key == "PREFIX":
			// pnpm 10 reads the npmrc under the prefix as npm's global config.
			v = filepath.Join(v, "etc", "npmrc")
			own = []string{c.pnpmOwn("npm-globalconfig")}
		default:
			// pnpm run sets npm_config_globalconfig to pnpm's own rc, and
			// npm run to npm's global npmrc: both are files pnpm 10 reads.
			own = []string{c.pnpmOwn("npm-globalconfig"), c.pnpmOwn("globalconfig")}
		}
		if !sameCleanPath(v, own...) {
			return true
		}
	}
	return false
}

// sameCleanPath reports whether v, a clean absolute path, is one of own.
func sameCleanPath(v string, own ...string) bool {
	cv := probe.CleanAbsEnv(v)
	if cv == "" {
		return false
	}
	for _, o := range own {
		if o != "" && samePath(probe.CleanAbsEnv(o), cv) {
			return true
		}
	}
	return false
}

// sameDir reports whether the session's name is set to the tool's own
// default, dir joined with elem (it then points nowhere new).
func (c *runCtx) sameDir(name, dir string, elem ...string) bool {
	if dir == "" {
		return false
	}
	return sameCleanPath(c.env[name], filepath.Join(append([]string{dir}, elem...)...))
}

// sameFile reports whether the session's name, a file the tool opens as
// given, is spelled exactly as the tool's own default file, dir joined with
// elem: go and Bundler open the value as it is, so "<default>/" or
// "<default>/." is no file at all (ZFU2h-5: go then reads no env file), and
// only the clean spelling is the default.
func (c *runCtx) sameFile(name, dir string, elem ...string) bool {
	v := c.env[name]
	if dir == "" || v != filepath.Clean(v) {
		return false
	}
	return sameCleanPath(v, filepath.Join(append([]string{dir}, elem...)...))
}

// noFile is a path that leads nowhere, whatever is on the disk.
const noFile = "/dev/null/x"

// globalNpmrcGone finds the variables of the session that lead npm or pnpm 10,
// by the row, to a global npmrc that is missing (names). They take the usual
// one away (MEASURED: npm 10.9.9 and 11.19.1, pnpm 10.34.10), except where the
// package's own npmrc names the file, as Ubuntu's does. So npm answers itself:
// env has these variables with a path that leads nowhere, and the ones that
// name npm's own file as they are.
func (c *runCtx) globalNpmrcGone(row string) (env, names []string) {
	for _, sw := range codeSwitches {
		if sw.name != "npm_config_globalconfig" && sw.name != "npm_config_prefix" && sw.name != "PREFIX" && sw.name != "DESTDIR" {
			continue
		}
		all := sw
		all.present = nil
		set := c.codeSwitchNames(all)
		if len(set) == 0 {
			continue
		}
		moved := sw.when(c, row)
		if moved && sw.present(c, set) {
			continue // the switch reports it
		}
		if !moved && sw.name == "npm_config_globalconfig" {
			return nil, nil // npm's own file, whatever the prefix is
		}
		for _, n := range set {
			if moved {
				env, names = append(env, n+"="+noFile), append(names, n)
			} else {
				env = append(env, n+"="+c.env[n])
			}
		}
	}
	return env, names
}

var wholeDays = regexp.MustCompile(`^[0-9]{1,5}$`)

func isTrue(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "true") }
func isDays(v string) bool { return wholeDays.MatchString(strings.TrimSpace(v)) }

// alsoInSession gives a query the session's own variable for a setting that the
// usual files hold too, as after the login script: a session with the variable
// and one without any are both protected then.
func (c *runCtx) alsoInSession(name string, good func(string) bool) []string {
	var env []string
	for _, k := range envSpellings(c.env, name) {
		if !good(c.env[k]) {
			return nil // its own check names it
		}
		env = append(env, k+"="+strings.TrimSpace(c.env[k]))
	}
	return env
}

// nameGoneNpmrc adds the variables to a gap that they opened: cfg is npm's
// answer with them, nil for pnpm.
func (c *runCtx) nameGoneNpmrc(names []string, cfg map[string]any) {
	why := envNameList(names) + " leads to a global npmrc that is missing, and the usual one is not read then (value omitted)"
	differs := func(keys ...string) bool {
		return slices.ContainsFunc(keys, func(k string) bool { return fmt.Sprint(cfg[k]) != fmt.Sprint(c.npmCfg[k]) })
	}
	if cfg == nil {
		c.addToGap("pnpm lifecycle scripts blocked", why)
		return
	}
	if differs("ignore-scripts", "dangerously-allow-all-scripts") {
		c.addToGap("npm lifecycle scripts blocked", why)
	}
	// npm can work before out from the wait, and it is then new on each query.
	if differs("min-release-age") || (cfg["before"] == nil) != (c.npmCfg["before"] == nil) {
		c.addToGap("npm age gate", why)
	}
}

// npmOwn is npm's own value of key, from npm config list in a clean
// environment, or "" when npm was not asked or did not say.
func (c *runCtx) npmOwn(key string) string {
	if v, ok := c.npmCfg[key].(string); ok {
		return unix.FromNative(v)
	}
	return ""
}

// pnpmOwn is the pnpm found's own value of key (pnpm config get, in a clean
// environment, asked once), or "".
func (c *runCtx) pnpmOwn(key string) string {
	if v, ok := c.pnpmGot[key]; ok {
		return v
	}
	v := ""
	if bin := c.pnpmBin; bin != "" {
		if out, ok := c.runPnpm(bin, "config", "get", key); ok {
			if l := strings.TrimSpace(firstLine(out)); l != "undefined" {
				v = l
			}
		}
	}
	if c.pnpmGot == nil {
		c.pnpmGot = map[string]string{}
	}
	c.pnpmGot[key] = v
	return v
}

// destdirMayExist: with DESTDIR set, npm and pnpm 10 take their global
// prefix as node's own under DESTDIR (@npmcli/config loadGlobalPrefix), so
// DESTDIR counts while <DESTDIR><prefix>/etc/npmrc may exist; with npm's
// prefix unknown, while DESTDIR itself may.
func (c *runCtx) destdirMayExist() bool {
	d := c.env["DESTDIR"]
	if p := probe.CleanAbsEnv(c.npmOwn("prefix")); p != "" && strings.HasPrefix(d, "/") {
		return c.mayExist(filepath.Join(d, p), "etc", "npmrc")
	}
	return c.mayExist(d)
}

// bunOptionsOff reads BUN_OPTIONS's words (bun takes quotes off): --config
// or -c names another bunfig, for both rows; --minimum-release-age and
// --minimum-release-age-excludes, for the age gate.
func bunOptionsOff(c *runCtx, row string) bool {
	cfg, age := false, false
	for _, w := range strings.Fields(c.env["BUN_OPTIONS"]) {
		w = strings.Trim(w, `"'`)
		switch {
		case w == "-c", w == "--config", strings.HasPrefix(w, "--config="):
			cfg = true
		case strings.HasPrefix(w, "--minimum-release-age"):
			age = true
		}
	}
	if row == "bun install age gate" {
		return cfg || age
	}
	return cfg
}

// mayExist reports whether dir joined with elem may name a file: a relative
// dir (taken from where the tool runs, which verify does not know), or a path
// that exists or cannot be examined (an untrusted directory on the way, a
// device), counts. Only a missing file or directory does not, including one
// missing from a root-owned sticky directory the walk itself refuses
// (trust.MissingInSticky): the official ruby images export
// BUNDLE_APP_CONFIG=/usr/local/bundle, mode 1777, with no config in it
// (ZFU2e-10, MEASURED: x6-ruby.sh, ruby:3.4).
func (c *runCtx) mayExist(dir string, elem ...string) bool {
	if !strings.HasPrefix(dir, "/") {
		return true
	}
	p := filepath.Join(append([]string{dir}, elem...)...)
	h, err := c.opts.Resolver.OpenFile(p, c.opts.Policy)
	if err == nil {
		h.Close()
		return true
	}
	return !isNotExist(err) && !c.opts.Resolver.MissingInSticky(filepath.Dir(p), filepath.Base(p), c.opts.Policy) && !c.absentOnWindows(p)
}

// mayExistDir is mayExist for a directory: one that exists or cannot be
// examined counts, a missing one does not.
func (c *runCtx) mayExistDir(dir string, elem ...string) bool {
	if !strings.HasPrefix(dir, "/") {
		return true
	}
	p := filepath.Join(append([]string{dir}, elem...)...)
	h, err := c.opts.Resolver.OpenDir(p, c.opts.Policy)
	if err == nil {
		h.Close()
		return true
	}
	return !isNotExist(err) && !c.opts.Resolver.MissingInSticky(filepath.Dir(p), filepath.Base(p), c.opts.Policy) && !c.absentOnWindows(p)
}

// anyMayExist is mayExist for any of names's values.
func (c *runCtx) anyMayExist(names []string, elem ...string) bool {
	for _, n := range names {
		if c.mayExist(c.env[n], elem...) {
			return true
		}
	}
	return false
}
