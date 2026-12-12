package verify

import (
	"sort"
	"strings"
)

// Decision 52: verify matches a session variable's name the way the tool
// that reads it does, so a spelling the tool reads is judged and one it
// ignores is not. Each rule was MEASURED, by the tool's own readback or an
// effect, in round 2E-zshenv-followup2-2 (d52rules_test.go holds the table):
//
//   - npm (10.9.9, 11.21.3), pnpm 10 (10.34.10, which reads npm's names,
//     not pnpm_config_) and Yarn Classic (1.22.22): npm_config_ in any
//     case, and - for _ after it.
//   - Yarn (4.19.0, and Classic for its own names): YARN_ in any case, and
//     - for _ after it.
//   - pnpm 11 and 12: pnpm_config_ names in lower case, never mixed, and
//     no - for _; npm_config_ names not at all. 11.29.1, 12.2.1 and 12.29.0
//     read the upper-case name too, 11.0.2 to 11.0.4 do not: taking it
//     here is the conservative side (pnpmstrict.go asks pnpm where that
//     matters).
//   - pip (24.0, 26.3.1): PIP_ exactly, then any case, and - for _; but
//     the file in PIP_CONFIG_FILE is loaded under that name only.
//   - everything else verify reads matches exactly: Go (1.24.2, 1.25.14),
//     uv (0.13.10, 0.13.15), Poetry 2.5.3, Composer 2.11.3 (COMPOSER_HOME,
//     COMPOSER_CACHE_DIR), Bundler (2.4.20, 4.1.2), cargo 1.100.1
//     (CARGO_HOME, CARGO_TARGET_DIR, RUSTC_WRAPPER), bun 1.4.5 (its
//     BUN_CONFIG_ names), node 22 (NODE_OPTIONS) and Python 3.12
//     (PYTHONPATH, PYTHONSTARTUP, PYTHONSAFEPATH). .NET's DOTNET_ names were
//     not measured (no .NET in the test images): exact, as .NET reads the
//     environment on Linux and macOS (REASONED).

// envKey is the form of name its tool compares: two names that tool reads
// as one variable have the same key, and a spelling it does not read has
// a key of its own (the name itself).
func envKey(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.HasPrefix(u, "NPM_CONFIG_"), strings.HasPrefix(u, "YARN_"):
		return strings.ReplaceAll(u, "-", "_")
	case strings.HasPrefix(u, "PNPM_CONFIG_"):
		// Lower case; an upper-case name is its own key already.
		if name == strings.ToLower(name) {
			return u
		}
	case strings.HasPrefix(name, "PIP_"):
		if k := "PIP_" + strings.ReplaceAll(u[len("PIP_"):], "-", "_"); k != "PIP_CONFIG_FILE" || name == k {
			return k
		}
	}
	return name
}

// envSpellings returns, sorted, the session's variables that name's tool
// reads as name (decision 52).
func envSpellings(env map[string]string, name string) []string {
	want := envKey(name)
	var keys []string
	for k := range env {
		if envKey(k) == want {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// yarnScriptsOn reports whether a YARN_ENABLE_SCRIPTS value can turn
// Yarn's scripts on: anything but false or 0.
func yarnScriptsOn(v string) bool {
	tv := strings.TrimSpace(v)
	return !strings.EqualFold(tv, "false") && tv != "0"
}

// envSpellingsWhere returns, sorted, the session's spellings of name whose
// value bad reports.
func envSpellingsWhere(env map[string]string, name string, bad func(string) bool) []string {
	var keys []string
	for _, k := range envSpellings(env, name) {
		if bad(env[k]) {
			keys = append(keys, k)
		}
	}
	return keys
}
