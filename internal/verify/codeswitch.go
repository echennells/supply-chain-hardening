package verify

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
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
// Decision 58 widens this to a session variable that makes the tool read a
// settings file verify does not read, where it was measured to turn a gate
// off (round 2E-zshenv-followup2-5, x5-explore.sh and x5-follow.sh, after
// sch apply, in a login shell with the env layer and in one with no startup
// file). Where the session itself sets, by a variable the tool takes over
// that file, what a row judges, that row is left to its own checks (when):
//   - NPM_CONFIG_WORKSPACE_DIR and npm_config_workspace_dir, these exact
//     names (pnpm 10.34.10, 11.29.1, 12.29.0), and PNPM_CONFIG_WORKSPACE_DIR
//     and pnpm_config_workspace_dir (11 and 12): pnpm reads the
//     pnpm-workspace.yaml there, wherever the project is. Its
//     minimumReleaseAge: 0 let a young release in; its ignoreScripts: false
//     read back false and a dependency's postinstall ran (12.29.0); its
//     blockExoticSubdeps: false read back false. pnpm 11 and 12 keep the
//     age gate under the env layer's three pnpm_config_minimum_release_age*
//     names; pnpm 10 reads none of them, and its scripts setting went false
//     beside NPM_CONFIG_IGNORE_SCRIPTS=true.
//   - npm_config_userconfig, by npm's rule: npm 11.21.3 and pnpm 10 read that
//     file instead of ~/.npmrc. A young release installed and a postinstall
//     ran under npm; pnpm 10 installed a young release and read back
//     ignore-scripts false. npm keeps each gate while the session sets its
//     variable (NPM_CONFIG_IGNORE_SCRIPTS, NPM_CONFIG_MIN_RELEASE_AGE: a
//     user config's before=2099-01-01 then changed nothing); pnpm 10 keeps
//     its scripts setting so; pnpm 11 and 12 read none of these files.
//   - npm_config_globalconfig and npm_config_prefix, by npm's rule: pnpm 10
//     reads that global npmrc (prefix/etc/npmrc), above its own rc, and
//     minimum-release-age=0 there let a young release in. npm's own gates
//     held (its user config outranks a global one). npm_config_prefix counts
//     only while prefix/etc/npmrc may exist: NPM_CONFIG_PREFIX is a common
//     setting.
//   - YARN_RC_FILENAME, its name in any case (yarn 4.19.0 compares the
//     lower-cased name): yarn reads project files of that name instead of
//     .yarnrc.yml, which the repo config override row looks for; one setting
//     npmMinimalAgeGate: 0 let a young release in. ~/.yarnrc.yml is still
//     read (a name no file has changed nothing).
//   - UV_CONFIG_FILE and UV_NO_CONFIG, these exact names: uv 0.13.15 reads
//     that file, or none, instead of uv.toml, and an sdist built where
//     no-build had refused it; UV_NO_BUILD=1 did not keep it refused.
//   - PIP_CONFIG_FILE, this exact name: pip 26.3.1 reads that file last, or
//     no file for /dev/null, and then built an sdist and read back no
//     cutoff. PIP_UPLOADED_PRIOR_TO in the session keeps the cutoff.
//   - POETRY_CONFIG_DIR, this exact name: Poetry 2.5.3 read back
//     min-release-age 0; POETRY_SOLVER_MIN_RELEASE_AGE keeps it.
//   - COMPOSER_HOME, this exact name: Composer 2.11.4 read back that
//     config.json's cooldown 0, allow-plugins true and block-insecure
//     false. COMPOSER names the project composer.json, whose config read
//     back the same from outside the working directory. No hold: the env
//     layer's COMPOSER_POLICY_COOLDOWN_* outrank a file's period, but what
//     else such a file sets for the gate was not measured.
//   - BUNDLE_USER_CONFIG and BUNDLE_USER_HOME, these exact names: Bundler
//     4.1.2 reads that user config instead of ~/.bundle/config (frozen
//     false, cooldown 0); BUNDLE_FROZEN and BUNDLE_COOLDOWN keep theirs.
//     BUNDLE_APP_CONFIG and BUNDLE_GEMFILE name the app config, which
//     outranked BUNDLE_FROZEN=true and BUNDLE_COOLDOWN=2; they count while
//     that file may exist (bundle exec sets BUNDLE_GEMFILE).
//   - GOENV, this exact name: go 1.25.14 reads that file instead, and its
//     GONOSUMDB=* and GOPRIVATE=* held beside the env layer's empty exports;
//     GOENV=off, and that file's GOTOOLCHAIN=auto, only without the layer's
//     GOTOOLCHAIN=local.
//   - BUN_OPTIONS, this exact name, carrying --config=<file> (another bunfig;
//     quoted too) or --minimum-release-age(-excludes)= (bun 1.4.5): a young
//     release installed, and a postinstall ran unless
//     NPM_CONFIG_IGNORE_SCRIPTS=true was set. "--config <file>" and
//     "-c <file>" exited 0 and installed nothing; "-c=<file>" and
//     "-c<file>" were not taken; verify still takes the separate forms (the
//     safe side, and decision 58 names -c).
//
// Left out (measured not to turn a gate off): pnpm_config_userconfig,
// pnpm_config_globalconfig, PNPM_HOME, BUN_INSTALL, POETRY_HOME,
// PIP_ISOLATED_MODE, and npm_config_globalconfig and npm_config_prefix for
// npm itself. BUN_OPTIONS=--cwd=<dir> let a young release in through that
// project's bunfig.toml, which verify reads for no project (a known limit),
// so it changes nothing a cd would not. Already read by verify:
// XDG_CONFIG_HOME (forwarded to the tools it asks; the files it reads are
// under it) and CARGO_HOME (the cargo row reads cooldown.toml there).
type codeSwitch struct {
	name  string   // the canonical spelling
	exact bool     // only this exact name, and also, are read (no name rule)
	also  []string // with exact: the tool's other exact spellings
	fold  bool     // the name in any ASCII case, and nothing else, is read
	file  bool     // decision 58: it names a settings file or directory, not code
	does  string   // what the tool then does, for the row detail
	rows  []string // the gate rows it can turn off
	// when, if set, says whether the switch, set in the session, turns row
	// off: what its value says (BUN_OPTIONS), which tool was found
	// (COREPACK_HOME), or whether the session itself sets, by a variable
	// the tool takes over the file, what the row judges (the row's own
	// checks then judge that variable).
	when func(c *runCtx, row string) bool
	// present, if set, says whether the file the set value names may exist;
	// a switch whose file cannot exist is not taken at all.
	present func(c *runCtx, names []string) bool
}

var (
	yarnBerryRows = []string{"yarn lifecycle scripts blocked", "yarn age gate"}
	pnpmRows      = []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}
	pnpmfileDoes  = "pnpm loads that pnpmfile, whose hooks can change its config"
	npmRows       = []string{"npm lifecycle scripts blocked", "npm age gate"}
	pipRows       = []string{"pip native age gate", "pip source-build blocking"}
	bundlerRows   = []string{"bundler publish-age gate", "bundler lockfile pinning"}
	composerRows  = []string{"composer plugin execution blocked", "composer audit blocking", "composer publish-age gate"}
	wsDoes        = "pnpm reads the pnpm-workspace.yaml there"
	npmGlobalDoes = "pnpm 10 reads that global npmrc"
	bundleUser    = "Bundler reads that user config instead of ~/.bundle/config"
	bundleApp     = "Bundler reads that app config, which outranks the environment"
)

var codeSwitches = []codeSwitch{
	{name: "YARN_YARN_PATH", does: "yarn runs another yarn", rows: yarnBerryRows},
	{name: "YARN_PLUGINS", does: "yarn loads those plugins", rows: yarnBerryRows},
	{name: "YARN_CONFIG", exact: true, does: "Yarn Classic reads that rc file, which can name another yarn", rows: []string{"yarn hardening"}},
	{name: "npm_config_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "npm_config_global_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "pnpm_config_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "pnpm_config_global_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "COREPACK_HOME", exact: true, does: "a Corepack shim runs the release that home names", when: corepackFound,
		rows: append([]string{"yarn hardening"}, append(slices.Clone(yarnBerryRows), pnpmRows...)...)},
	{name: "PIP_PYTHON", does: "pip runs under another interpreter", rows: []string{"pip native age gate", "pip source-build blocking"}},
	{name: "BUNDLER_VERSION", exact: true, does: "RubyGems runs that Bundler release", rows: bundlerRows},

	// Decision 58: a settings file verify does not read.
	{name: "NPM_CONFIG_WORKSPACE_DIR", exact: true, also: []string{"npm_config_workspace_dir"}, file: true, does: wsDoes, rows: pnpmRows, when: pnpmWorkspaceOff},
	{name: "PNPM_CONFIG_WORKSPACE_DIR", exact: true, also: []string{"pnpm_config_workspace_dir"}, file: true, does: wsDoes, rows: pnpmRows,
		when: func(c *runCtx, row string) bool { return !pnpmIs10(c) && pnpmWorkspaceOff(c, row) }},
	{name: "npm_config_userconfig", file: true, does: "npm and pnpm 10 read that user config instead of ~/.npmrc",
		rows: append(slices.Clone(npmRows), pnpmRows...), when: npmUserconfigOff},
	{name: "npm_config_globalconfig", file: true, does: npmGlobalDoes, rows: []string{"pnpm age gate", "pnpm exotic-dep blocking"},
		when:    func(c *runCtx, _ string) bool { return pnpmBelow11(c) },
		present: func(c *runCtx, names []string) bool { return c.anyMayExist(names) }},
	{name: "npm_config_prefix", file: true, does: npmGlobalDoes, rows: []string{"pnpm age gate", "pnpm exotic-dep blocking"},
		when:    func(c *runCtx, _ string) bool { return pnpmBelow11(c) },
		present: func(c *runCtx, names []string) bool { return c.anyMayExist(names, "etc", "npmrc") }},
	{name: "YARN_RC_FILENAME", fold: true, file: true, does: "yarn reads project config files of that name", rows: yarnBerryRows},
	{name: "UV_CONFIG_FILE", exact: true, file: true, does: "uv reads that file instead of uv.toml", rows: []string{"uv sdist builds blocked", "uv age gate"}},
	{name: "UV_NO_CONFIG", exact: true, file: true, does: "uv reads no uv.toml", rows: []string{"uv sdist builds blocked", "uv age gate"},
		present: func(c *runCtx, _ []string) bool {
			v := strings.TrimSpace(c.env["UV_NO_CONFIG"])
			return v != "" && !isComposerFalsy(v)
		}},
	{name: "PIP_CONFIG_FILE", exact: true, file: true, does: "pip reads that file last, or none for /dev/null", rows: pipRows,
		when: func(c *runCtx, row string) bool {
			return row != "pip native age gate" || !setIn(c.env, "PIP_UPLOADED_PRIOR_TO")
		},
		present: func(c *runCtx, _ []string) bool {
			v := c.env["PIP_CONFIG_FILE"]
			return v == "/dev/null" || c.mayExist(v) // pip's os.devnull
		}},
	{name: "POETRY_CONFIG_DIR", exact: true, file: true, does: "Poetry reads its config.toml there", rows: []string{"poetry publish-age gate"},
		when: func(c *runCtx, _ string) bool { return !setIn(c.env, "POETRY_SOLVER_MIN_RELEASE_AGE") }},
	{name: "COMPOSER_HOME", exact: true, file: true, does: "Composer reads its global config.json there",
		rows: append([]string{"composer config in effect"}, composerRows...)},
	{name: "COMPOSER", exact: true, file: true, does: "Composer reads that composer.json's config", rows: composerRows},
	{name: "BUNDLE_USER_CONFIG", exact: true, file: true, does: bundleUser, rows: bundlerRows, when: bundleUserOff},
	{name: "BUNDLE_USER_HOME", exact: true, file: true, does: bundleUser, rows: bundlerRows, when: bundleUserOff},
	{name: "BUNDLE_APP_CONFIG", exact: true, file: true, does: bundleApp, rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool { return c.mayExist(c.env["BUNDLE_APP_CONFIG"], "config") }},
	{name: "BUNDLE_GEMFILE", exact: true, file: true, does: bundleApp, rows: bundlerRows,
		present: func(c *runCtx, _ []string) bool {
			return c.env["BUNDLE_APP_CONFIG"] == "" && c.mayExist(filepath.Dir(c.env["BUNDLE_GEMFILE"]), ".bundle", "config")
		}},
	{name: "GOENV", exact: true, file: true, does: "go reads that env file instead", rows: []string{"go checksum verification", "go toolchain switching"},
		when: func(c *runCtx, row string) bool {
			if row == "go checksum verification" {
				return c.env["GOENV"] != "off" && c.mayExist(c.env["GOENV"])
			}
			return !setIn(c.env, "GOTOOLCHAIN")
		}},
	{name: "BUN_OPTIONS", exact: true, file: true, does: "bun takes another bunfig or release age from it",
		rows: []string{"bun install scripts blocked", "bun install age gate"}, when: bunOptionsOff},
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
			why = "verify cannot confirm what that other code or file enforces (decisions 55 and 58)"
		case file:
			why = "verify cannot confirm what that file sets (decision 58)"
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

// pnpmWorkspaceOff: a workspace directory turns each pnpm row off, but the
// age gate of pnpm 11 and 12 while the session sets all three of the env
// layer's pnpm_config_minimum_release_age* names, which those versions take
// over pnpm-workspace.yaml (MEASURED); the age row then judges their values.
func pnpmWorkspaceOff(c *runCtx, row string) bool {
	if row != "pnpm age gate" || pnpmBelow11(c) {
		return true
	}
	return !setIn(c.env, "pnpm_config_minimum_release_age", "pnpm_config_minimum_release_age_strict", "pnpm_config_minimum_release_age_exclude")
}

// npmUserconfigOff: another user config turns npm's rows off unless the
// session sets the row's own variable, and pnpm 10's rows (its scripts row
// kept so too); pnpm 11 and 12 do not read it.
func npmUserconfigOff(c *runCtx, row string) bool {
	switch row {
	case "npm lifecycle scripts blocked":
		return !setIn(c.env, "npm_config_ignore_scripts")
	case "npm age gate":
		return !setIn(c.env, "npm_config_min_release_age")
	case "pnpm lifecycle scripts blocked":
		return pnpmBelow11(c) && !setIn(c.env, "npm_config_ignore_scripts")
	}
	return pnpmBelow11(c)
}

// bundleUserOff: another user config turns a Bundler row off unless the
// session sets that row's own variable, which Bundler takes over a user
// config (MEASURED).
func bundleUserOff(c *runCtx, row string) bool {
	if row == "bundler lockfile pinning" {
		// Bundler's own rule: false, f, no, n, 0 or empty, any case, is false.
		switch strings.ToLower(strings.TrimSpace(c.env["BUNDLE_FROZEN"])) {
		case "", "false", "f", "no", "n", "0":
			return true
		}
		return false
	}
	return !setIn(c.env, "BUNDLE_COOLDOWN")
}

// bunOptionsOff reads BUN_OPTIONS's words (bun takes quotes off): --config
// or -c names another bunfig, for both rows; --minimum-release-age and
// --minimum-release-age-excludes, for the age gate. A dependency's scripts
// stayed off beside NPM_CONFIG_IGNORE_SCRIPTS=true (MEASURED).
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
	return cfg && !strings.EqualFold(strings.TrimSpace(c.env["NPM_CONFIG_IGNORE_SCRIPTS"]), "true")
}

// mayExist reports whether dir joined with elem may name a file: a relative
// dir (taken from where the tool runs, which verify does not know), or a path
// that exists or cannot be examined (an untrusted directory on the way, a
// device), counts. Only a missing file or directory does not.
func (c *runCtx) mayExist(dir string, elem ...string) bool {
	if !strings.HasPrefix(dir, "/") {
		return true
	}
	h, err := c.opts.Resolver.OpenFile(filepath.Join(append([]string{dir}, elem...)...), c.opts.Policy)
	if err == nil {
		h.Close()
		return true
	}
	return !isNotExist(err)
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
