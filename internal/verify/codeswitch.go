package verify

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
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
//     (MEASURED by review 2E-zshenv-followup2-4).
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
// another cargo, but the cargo row reads a file and never asks cargo, so they
// are on the redirect row only. BUN_OPTIONS runs no other code, but its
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
	file  bool     // decisions 58 and 59: it names a settings file, directory or prefix, not code
	does  string   // what the tool then does, for the row detail
	rows  []string // the gate rows it can turn off
	// when, if set, says whether the switch, set in the session, turns row
	// off: what its value says (BUN_OPTIONS), which tool was found and
	// whether it reads the switch (COREPACK_HOME, pnpm's version), or
	// whether the value is that tool's own default (it then points nowhere
	// new).
	when func(c *runCtx, row string) bool
	// present, if set, says whether the file the set value names may exist;
	// a switch whose file cannot exist is not taken at all.
	present func(c *runCtx, names []string) bool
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
	bundlerRows   = []string{"bundler publish-age gate", "bundler lockfile pinning"}
	composerRows  = []string{"composer config in effect", "composer lifecycle scripts blocked", "composer plugin execution blocked", "composer audit blocking", "composer publish-age gate"}
	cargoRows     = []string{"cargo publish-age gate"}
	// The tools that read a file under XDG_CONFIG_HOME verify reads too.
	xdgRows      = slices.Concat(pnpmRows, uvRows, pipRows, poetryRows, goRows, bunRows, composerRows)
	wsDoes       = "pnpm reads the pnpm-workspace.yaml and runs the .pnpmfile.cjs there"
	npmrcDoes    = "npm and pnpm 10 read that npmrc"
	bundleUser   = "Bundler reads that user config instead of ~/.bundle/config"
	bundleApp    = "Bundler reads that app config, which outranks the environment"
	corepackRows = append(slices.Clone(yarnRows), pnpmRows...)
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
	{name: "COREPACK_HOME", exact: true, does: "a Corepack shim runs the release that home names", when: corepackFound, rows: corepackRows},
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
	{name: "PIP_CONFIG_FILE", exact: true, file: true, does: "pip reads that file last (or none for /dev/null), which can name another interpreter", rows: pipRows,
		present: func(c *runCtx, _ []string) bool {
			v := c.env["PIP_CONFIG_FILE"]
			return v == "/dev/null" || c.mayExist(v) // pip's os.devnull
		}},
	{name: "POETRY_CONFIG_DIR", exact: true, file: true, does: "Poetry reads its config.toml there", rows: poetryRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("POETRY_CONFIG_DIR", c.xdg, "pypoetry") }},
	{name: "COMPOSER_HOME", exact: true, file: true, does: "Composer reads its global config.json there", rows: composerRows},
	{name: "COMPOSER", exact: true, file: true, does: "Composer reads that composer.json's config", rows: composerRows[1:]},
	{name: "BUNDLE_USER_CONFIG", exact: true, file: true, does: bundleUser, rows: bundlerRows,
		when: func(c *runCtx, _ string) bool {
			return !c.sameDir("BUNDLE_USER_CONFIG", c.opts.Home, ".bundle", "config")
		}},
	{name: "BUNDLE_USER_HOME", exact: true, file: true, does: bundleUser, rows: bundlerRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("BUNDLE_USER_HOME", c.opts.Home, ".bundle") }},
	{name: "BUNDLE_APP_CONFIG", exact: true, file: true, does: bundleApp, rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool { return c.mayExist(c.env["BUNDLE_APP_CONFIG"], "config") }},
	{name: "BUNDLE_GEMFILE", exact: true, file: true, does: bundleApp, rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool {
			return c.env["BUNDLE_APP_CONFIG"] == "" && c.mayExist(filepath.Dir(c.env["BUNDLE_GEMFILE"]), ".bundle", "config")
		}},
	{name: "GOENV", exact: true, file: true, does: "go reads that env file instead (or none, for off)", rows: goRows,
		when: func(c *runCtx, _ string) bool { return !c.sameDir("GOENV", c.xdg, "go", "env") }},
	{name: "BUN_OPTIONS", exact: true, file: true, does: "bun takes another bunfig or release age from it", rows: bunRows, when: bunOptionsOff},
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
func (c *runCtx) switchTaken(sw codeSwitch) []string {
	names := c.codeSwitchNames(sw)
	if len(names) == 0 || sw.when == nil {
		return names
	}
	for _, r := range sw.rows {
		if sw.when(c, r) {
			return names
		}
	}
	return nil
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
		code, file := false, false
		for _, sw := range codeSwitches {
			if !slices.Contains(sw.rows, row.Protection) {
				continue
			}
			names := c.codeSwitchNames(sw)
			if len(names) == 0 || (sw.when != nil && !sw.when(c, row.Protection)) {
				continue
			}
			sort.Strings(names)
			parts = append(parts, fmt.Sprintf("%s (%s)", envNameList(names), sw.does))
			if sw.file {
				file = true
			} else {
				code = true
			}
		}
		if len(parts) == 0 {
			continue
		}
		why := "verify cannot confirm what that other code enforces (decision 55)"
		switch {
		case code && file:
			why = "verify cannot confirm what that other code or file enforces (decisions 55 and 59)"
		case file:
			why = "verify cannot confirm what that file sets (decision 59)"
		}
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

// corepackShim reports whether bin, the path the yarn or pnpm verify found
// resolves to, is a Corepack shim: corepack's dist/<name>.js, which
// `corepack enable` and npm's bin links point at, or one of its shims/
// scripts (CHECKED, corepack 0.36.0). ZFU2d-2: COREPACK_HOME changes what
// runs only there; a yarn or pnpm installed on its own reads no
// COREPACK_HOME (MEASURED by the review: yarn 4.19.0 stayed hardened).
func corepackShim(bin string) bool {
	dir := filepath.Dir(bin)
	if d := filepath.Base(dir); (d != "dist" && d != "shims") || filepath.Base(filepath.Dir(dir)) != "corepack" {
		return false
	}
	return slices.Contains([]string{"yarn", "yarn.js", "yarnpkg", "yarnpkg.js", "pnpm", "pnpm.js", "pnpx", "pnpx.js"}, filepath.Base(bin))
}

// corepackFound: COREPACK_HOME turns a yarn row off only when the yarn
// found is a Corepack shim, and a pnpm row when the pnpm found is: the file
// its PATH entry resolves to, links followed (`corepack enable` links
// yarn and pnpm to dist/). One that cannot be examined counts.
func corepackFound(c *runCtx, row string) bool {
	tool := "pnpm"
	if strings.HasPrefix(row, "yarn ") {
		tool = "yarn"
	}
	h, err := c.opts.Resolver.OpenFile(c.checkedTools[tool], c.opts.Policy)
	if err != nil {
		return true
	}
	defer h.Close()
	return corepackShim(h.Path())
}

// pnpmBelow11 reports whether the pnpm found may be older than 11: it is, or
// it did not say (the safe side, for a setting only pnpm 10 reads).
func pnpmBelow11(c *runCtx) bool {
	return c.pnpmVer == nil || c.pnpmVer.Less(policy.MustVersion("11.0.0"))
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
			own = []string{filepath.Join(c.opts.Home, ".npmrc")}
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
		if o != "" && probe.CleanAbsEnv(o) == cv {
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

// npmOwn is npm's own value of key, from npm config list in a clean
// environment, or "" when npm was not asked or did not say.
func (c *runCtx) npmOwn(key string) string {
	if v, ok := c.npmCfg[key].(string); ok {
		return v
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
		if out, ok := c.runTool(bin, c.childEnv, "config", "get", key); ok {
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
	return !isNotExist(err) && !c.opts.Resolver.MissingInSticky(filepath.Dir(p), filepath.Base(p), c.opts.Policy)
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
