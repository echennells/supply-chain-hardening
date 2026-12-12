package verify

import (
	"fmt"
	"slices"
	"sort"
	"strings"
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
//     over 4.19.0 and 10.34.10), offline too.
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
// are on the redirect row only; so is BUN_OPTIONS, which changes bun's config
// (--config) and runs no other code. The language runtimes' own hooks
// (NODE_OPTIONS, PYTHONPATH, PYTHONUSERBASE, PYTHONHOME, RUBYOPT, RUBYLIB,
// PHP_INI_SCAN_DIR, PHPRC) are on the redirect row only, as NODE_OPTIONS
// always was.
type codeSwitch struct {
	name  string   // the canonical spelling
	exact bool     // only this exact name is read (no name rule)
	does  string   // what the tool then does, for the row detail
	rows  []string // the gate rows it makes GAP
}

var (
	yarnBerryRows = []string{"yarn lifecycle scripts blocked", "yarn age gate"}
	pnpmRows      = []string{"pnpm age gate", "pnpm lifecycle scripts blocked", "pnpm exotic-dep blocking"}
	pnpmfileDoes  = "pnpm loads that pnpmfile, whose hooks can change its config"
)

var codeSwitches = []codeSwitch{
	{name: "YARN_YARN_PATH", does: "yarn runs another yarn", rows: yarnBerryRows},
	{name: "YARN_PLUGINS", does: "yarn loads those plugins", rows: yarnBerryRows},
	{name: "YARN_CONFIG", exact: true, does: "Yarn Classic reads that rc file, which can name another yarn", rows: []string{"yarn hardening"}},
	{name: "npm_config_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "npm_config_global_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "pnpm_config_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "pnpm_config_global_pnpmfile", does: pnpmfileDoes, rows: pnpmRows},
	{name: "COREPACK_HOME", exact: true, does: "a Corepack shim runs the release that home names",
		rows: append([]string{"yarn hardening"}, append(slices.Clone(yarnBerryRows), pnpmRows...)...)},
	{name: "PIP_PYTHON", does: "pip runs under another interpreter", rows: []string{"pip native age gate", "pip source-build blocking"}},
	{name: "BUNDLER_VERSION", exact: true, does: "RubyGems runs that Bundler release", rows: []string{"bundler publish-age gate", "bundler lockfile pinning"}},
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

// codeSwitchNames returns the spellings of sw set to a non-empty value in env
// (an empty one is not taken: yarn fails on an empty yarnPath, and the others
// read empty as unset).
func codeSwitchNames(env map[string]string, sw codeSwitch) []string {
	if sw.exact {
		if env[sw.name] != "" {
			return []string{sw.name}
		}
		return nil
	}
	if sw.name == "YARN_YARN_PATH" && yarnIgnorePath(env) {
		return nil
	}
	return envSpellingsWhere(env, sw.name, func(v string) bool { return v != "" })
}

// gradeCodeSwitches makes GAP each gate row that a code switch set in the
// session can turn off, naming the switch (value omitted) and keeping what
// the installed tool reported. It runs after the tools' own checks; a row of
// a tool that is not installed (N/A) is left alone.
func (c *runCtx) gradeCodeSwitches() {
	for i, row := range c.report.Rows {
		if row.Status == StatusNA {
			continue
		}
		var parts []string
		for _, sw := range codeSwitches {
			if !slices.Contains(sw.rows, row.Protection) {
				continue
			}
			if names := codeSwitchNames(c.env, sw); len(names) > 0 {
				sort.Strings(names)
				parts = append(parts, fmt.Sprintf("%s (%s)", envNameList(names), sw.does))
			}
		}
		if len(parts) == 0 {
			continue
		}
		c.report.Rows[i] = Row{
			Status:     StatusGAP,
			Evidence:   EvidencePresent,
			Protection: row.Protection,
			Detail: sanitizeText(fmt.Sprintf("caller environment sets %s, values omitted: verify cannot confirm what that other code enforces (decision 55); the installed tool: %s",
				strings.Join(parts, "; "), row.Detail)),
		}
		c.report.meta[i].class = ClassConfig
	}
}
