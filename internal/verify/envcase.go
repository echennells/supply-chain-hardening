package verify

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Decisions 52 and 54: verify reads a session variable's name the way the
// tool that reads it does, so a spelling the tool reads is judged and one it
// ignores is not; and a name in a tool's family that is not in canonical
// form is named on its own row (envNonCanonical), since the tool may still
// read it. Each rule below is taken from the tool's own source at the stated
// versions (CHECKED in round 2E-zshenv-followup2-3) and was MEASURED against
// the tool (rounds 2 and 3; d52rules_test.go holds the table). Case folding
// is ASCII only: none of these tools folds a non-ASCII letter to an ASCII
// one in the part of the name verify compares, and where one could (Yarn's
// and npm's JavaScript toLowerCase turns the Kelvin sign into k; JavaScript's
// trim drops a non-breaking space) the name has a non-ASCII character and the
// catch-all names it.
//
//   - npm (10.9.9, 11.21.3; @npmcli/config loadEnv) and pnpm 10 (10.34.10):
//     a name matching /^npm_config_/i; the rest lower-cased, each _ but a
//     first one becoming -; a rest starting with // (a registry-scoped
//     credential) is taken as it is. npm and pnpm 10 then expand ${VAR} in
//     the key: not modelled, the catch-all names any ${.
//   - Yarn (4.19.0; bin/yarn.js, its bundled camelcase 5): the whole name
//     lower-cased, a name starting with yarn_; the rest trimmed, and if
//     longer than one character, leading runs of _ . - and space dropped,
//     each later run followed by a word character or the end replaced by that
//     character in upper case, and a word character after digits upper-cased.
//     So YARN_ENABLE__SCRIPTS, yarn_enable.scripts and YARN_ENABLE_SCRIPTS_
//     all read as enableScripts. Yarn Classic reads YARN_ names its own way;
//     verify does not judge Yarn Classic's environment (its rows are GAP).
//   - pnpm 11 and 12 (11.0.2 to 11.0.4, 11.29.1, 12.2.1, 12.29.0): a
//     pnpm_config_ name all in lower case, or all in upper case (read from
//     11.29.1, 12.2.1 and 12.29.0 on, not by 11.0.2 to 11.0.4: verify takes
//     it at every version, the safe side), with exactly the setting's
//     underscores; never mixed case, a -, a doubled or an outer _; and no
//     npm_config_ name for these settings. verify also takes the npm_config_
//     spelling at every pnpm version, which only pnpm 10 reads (safe side).
//   - pip (24.0, 26.3.1; configuration.py): a name starting with PIP_
//     exactly; the rest lower-cased, _ becoming -, and one leading -- then
//     dropped (_normalize_name), so PIP___UPLOADED_PRIOR_TO and
//     PIP_--uploaded-prior-to read as uploaded-prior-to. The file in
//     PIP_CONFIG_FILE is loaded under that name only (os.environ.get).
//   - everything else verify reads matches exactly: Go (1.24.2, 1.25.14),
//     uv (0.13.10, 0.13.15), Poetry 2.5.3, Composer 2.11.3 (COMPOSER_HOME,
//     COMPOSER_CACHE_DIR), Bundler (2.4.20, 4.1.2), cargo 1.100.1
//     (CARGO_HOME, CARGO_TARGET_DIR, RUSTC_WRAPPER), bun 1.4.5 (its
//     BUN_CONFIG_ names), node 22 (NODE_OPTIONS) and Python 3.12
//     (PYTHONPATH, PYTHONSTARTUP, PYTHONSAFEPATH). .NET's DOTNET_ names were
//     not measured (no .NET in the test images): exact, as .NET reads the
//     environment on Linux and macOS (REASONED).

// The name families a tool reads through a normaliser of its own.
const (
	nsNpm  = "npm_config_"
	nsPnpm = "pnpm_config_"
	nsYarn = "yarn_"
	nsPip  = "pip_"
)

// asciiLower lower-cases the ASCII letters of s and leaves every other byte
// as it is.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// asciiUpper upper-cases the ASCII letters of s and leaves every other byte
// as it is.
func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// hasPrefixFold reports whether s starts with prefix, a lower-case ASCII
// string, folding ASCII case only.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && asciiLower(s[:len(prefix)]) == prefix
}

// npmEnvKey is the setting npm and pnpm 10 read from npm_config_<rest>.
func npmEnvKey(rest string) string {
	if strings.HasPrefix(rest, "//") {
		return rest
	}
	b := []byte(asciiLower(rest))
	for i := 1; i < len(b); i++ {
		if b[i] == '_' {
			b[i] = '-'
		}
	}
	return string(b)
}

// Yarn's camelcase, as bundled in 4.19.0: \w and \d are ASCII there, as in
// Go's regexp, and Go picks the match a backtracking engine would.
var (
	yarnSepRe   = regexp.MustCompile(`[_.\- ]+(\w|$)`)
	yarnDigitRe = regexp.MustCompile(`\d+(\w|$)`)
)

// yarnEnvKey is the setting Yarn reads from yarn_<rest>, in any case.
func yarnEnvKey(rest string) string {
	t := strings.Trim(asciiLower(rest), " \t\n\v\f\r")
	if len(t) <= 1 {
		return t
	}
	t = strings.TrimLeft(t, "_.- ")
	var b strings.Builder
	last := 0
	for _, m := range yarnSepRe.FindAllStringSubmatchIndex(t, -1) {
		b.WriteString(t[last:m[0]])
		b.WriteString(asciiUpper(t[m[2]:m[3]]))
		last = m[1]
	}
	b.WriteString(t[last:])
	return yarnDigitRe.ReplaceAllStringFunc(b.String(), asciiUpper)
}

// pipEnvKey is the setting pip reads from PIP_<rest>.
func pipEnvKey(rest string) string {
	return strings.TrimPrefix(strings.ReplaceAll(asciiLower(rest), "_", "-"), "--")
}

// envKey is the form of name its tool compares: two names that tool reads
// as one setting have the same key, and a spelling it does not read has a
// key of its own (the name itself).
func envKey(name string) string {
	switch {
	case hasPrefixFold(name, nsNpm):
		return "npm " + npmEnvKey(name[len(nsNpm):])
	case hasPrefixFold(name, nsPnpm):
		if name == asciiLower(name) || name == asciiUpper(name) {
			return "pnpm " + asciiLower(name[len(nsPnpm):])
		}
	case hasPrefixFold(name, nsYarn):
		return "yarn " + yarnEnvKey(name[len(nsYarn):])
	case strings.HasPrefix(name, "PIP_") && name != "PIP_CONFIG_FILE":
		return "pip " + pipEnvKey(name[len("PIP_"):])
	}
	return "= " + name
}

// envSpellings returns, sorted, the session's variables that name's tool
// reads as name (decisions 52 and 54).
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

// envNamespaces are the families envNonCanonical judges, in the order its
// row names them, with the tools whose settings a name in one may change.
var envNamespaces = []struct{ prefix, tools string }{
	{nsNpm, "npm's, pnpm 10's or Yarn Classic's settings"},
	{nsPnpm, "pnpm's settings"},
	{nsYarn, "Yarn's settings"},
	{nsPip, "pip's settings"},
}

// envNonCanonical returns the index in envNamespaces of the family name is
// in, ASCII case folded, where the rest of name is not in canonical form
// (decision 54); -1 otherwise. Canonical: not empty, letters, digits and
// single _ or - between them, so no doubled, leading or trailing separator,
// no ., space or other control, no -- or ${, and nothing outside ASCII. A
// tool that collapses or strips separators, expands ${VAR} or folds a
// non-ASCII letter may read such a name as one of its settings, whatever
// verify's own matching says. Two kinds are left out:
//   - npm's registry-scoped names (//host/:key): npm takes them as they are
//     (loadEnv) and uses them for that registry's credentials only;
//   - npm_config_ and pnpm_config_ names whose rest starts with _ (any case;
//     decision 55's ZFU2c-2): npm and Yarn Classic keep that first _, so the
//     key is _x, which no gate setting is (CHECKED), and pnpm 11.29.1 and
//     12.29.0 ignore them (MEASURED by review 2E-zshenv-followup2-3). pnpm 10
//     and Yarn Classic put such names in every script's environment
//     (npm_config__jsr_registry for pnpm's own @jsr: registry,
//     npm_config__acme_registry for an @acme:registry line), and CI sets
//     NPM_CONFIG__AUTH; the row stayed WEAK inside every such script.
func envNonCanonical(name string) int {
	for i, ns := range envNamespaces {
		if !hasPrefixFold(name, ns.prefix) {
			continue
		}
		rest := name[len(ns.prefix):]
		if ns.prefix == nsNpm && strings.HasPrefix(rest, "//") {
			return -1
		}
		if (ns.prefix == nsNpm || ns.prefix == nsPnpm) && strings.HasPrefix(rest, "_") {
			return -1
		}
		if canonicalEnvRest(rest) {
			return -1
		}
		return i
	}
	return -1
}

// canonicalEnvRest reports whether rest, the part of a name after its
// family's prefix, is in canonical form (envNonCanonical).
func canonicalEnvRest(rest string) bool {
	if strings.Contains(rest, "${") {
		return false
	}
	// The prefix ends in _, so a leading separator doubles it, and an empty
	// rest ends in one.
	prevSep := true
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c >= 0x7f || c <= ' ' || c == '.':
			return false
		case c == '_' || c == '-':
			if prevSep {
				return false
			}
			prevSep = true
		default:
			prevSep = false
		}
	}
	return !prevSep
}

// A registry, URL or other arbitrary text can be part of the name
// itself. Count unusual names at display time only. Matching and grading
// always use the original names, including aliases (rule 1.9).
var displayEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,127}$`)

func envNameList(names []string) string {
	shown := make([]string, 0, len(names))
	for _, name := range names {
		if f, ok := shellFunction(name); ok && (displayEnvName.MatchString(f) || commandName(f)) {
			shown = append(shown, "function "+f)
		} else if displayEnvName.MatchString(name) {
			shown = append(shown, name)
		}
	}
	if n := len(names) - len(shown); n == 1 {
		shown = append(shown, "1 name omitted")
	} else if n > 1 {
		shown = append(shown, fmt.Sprintf("%d names omitted", n))
	}
	return strings.Join(shown, ", ")
}

func summarizeEnvNames(names []string, limit int) string {
	if len(names) <= limit {
		return envNameList(names)
	}
	return fmt.Sprintf("%s (+%d more)", envNameList(names[:limit]), len(names)-limit)
}
