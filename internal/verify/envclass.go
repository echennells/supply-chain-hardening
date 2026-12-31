//go:build linux || darwin || windows

package verify

import (
	"regexp"
	"strconv"
	"strings"
)

// Decision 43 (ZSH2-2): the "env layer propagation" row compares each
// variable's value in this shell with the env layer's, and only protective
// settings count. A protective setting is one whose other value lets in
// something the env layer's value keeps out: install scripts, a package
// younger than the window, a git dependency, a module the checksum database
// did not vouch for, a toolchain download, an unsigned NuGet package, a
// stdlib module shadowed from the working directory. A preference changes
// what a tool prints, how it lays out what it installed, or how it writes a
// manifest, and keeps nothing out. A preference that is this session's own
// (or unset) is a note in the row and does not count against the host; a
// protective one keeps the row WEAK (or GAP) as before. Values are never
// printed, only names (rule 1.9).
//
// Each preference, and why (the tool's own docs, read 2026-12-12):
//   - NPM_CONFIG_AUDIT: "When "true" submit audit reports alongside the
//     current npm command to the default registry" (docs.npmjs.com, npm 11
//     config). defaults/main.yml (npm_audit): "observability, NOT a control:
//     it prints "found N vulnerabilities" and blocks nothing";
//     docs/how-it-works.md: "not counted among the protections here".
//   - NPM_CONFIG_FUND: "displays the message at the end of each npm install
//     acknowledging the number of dependencies looking for funding" (npm
//     config).
//   - NPM_CONFIG_UPDATE_NOTIFIER: "Set to false to suppress the update
//     notification when using an older version of npm than the latest" (npm
//     config).
//   - PYTHONDONTWRITEBYTECODE: "Python won't try to write .pyc files on the
//     import of source modules" (docs.python.org, command line and
//     environment). A process that could plant a .pyc can plant the .py.
//   - PIP_DISABLE_PIP_VERSION_CHECK: "Don't periodically check PyPI to
//     determine whether a new version of pip is available for download"
//     (pip.pypa.io, pip options).
//   - UV_LINK_MODE: "The method to use when installing packages from the
//     global cache" (docs.astral.sh, uv settings, link-mode); copy, clone or
//     hardlink install the same files. Decision 43 names it as a preference.
//
// Every other variable is protective, and so is a name this table does not
// know (TestZSH2_2EveryVariableIsClassified keeps the table whole).
// NPM_CONFIG_SAVE_EXACT is protective (decision 47): it decides the range
// npm install <pkg> writes into package.json ("Dependencies saved to
// package.json will be configured with an exact version rather than using
// npm's default semver range operator", npm config), and with a caret range
// a later install without a lockfile can resolve a newer release; v2's docs
// list it among what the env layer covers. Those that are a judgement, for
// Eric's review: GOPROXY, GONOPROXY and
// GOINSECURE. Go's checksum database "makes untrusted proxies possible since
// they can't serve the wrong code without it going unnoticed", and
// "GOINSECURE does not disable module checksum database validation" (go.dev
// ref/mod). They count all the same: the env layer exports them so that no
// inherited value sends modules past the proxy (go then runs git or hg
// itself) or over http:// and git:// (templates.go), and for a module the
// checksum database does not cover (GOPRIVATE, GONOSUMDB) nothing else
// checks what came.
var envPreferences = map[string]bool{
	"NPM_CONFIG_AUDIT":              true,
	"NPM_CONFIG_FUND":               true,
	"NPM_CONFIG_UPDATE_NOTIFIER":    true,
	"PYTHONDONTWRITEBYTECODE":       true,
	"PIP_DISABLE_PIP_VERSION_CHECK": true,
	"UV_LINK_MODE":                  true,
}

// envProtective names the env layer's protective variables, for the test
// that every variable render writes is in one list or the other.
var envProtective = []string{
	"NPM_CONFIG_IGNORE_SCRIPTS",               // install scripts
	"NPM_CONFIG_SAVE_EXACT",                   // the range npm install writes (decision 47)
	"NPM_CONFIG_MIN_RELEASE_AGE",              // npm's age gate
	"NPM_CONFIG_ALLOW_GIT",                    // git dependencies
	"NPM_CONFIG_IGNORE_EXTENSION",             // npm 12's extension file
	"pnpm_config_minimum_release_age",         // pnpm's age gate
	"pnpm_config_minimum_release_age_exclude", // what pnpm's age gate exempts
	"pnpm_config_minimum_release_age_strict",  // whether it refuses or falls back (decision 50)
	"PYTHONSAFEPATH",                          // stdlib shadowing from the working directory
	"PIP_UPLOADED_PRIOR_TO",                   // pip's age gate
	"UV_EXCLUDE_NEWER",                        // uv's age gate
	"GOSUMDB",                                 // the checksum database
	"GONOSUMDB",                               // what it exempts
	"GOPRIVATE",                               // the same, and the proxy
	"GOPROXY",                                 // where modules come from
	"GONOPROXY",                               // what skips the proxy
	"GOINSECURE",                              // http:// and git:// fetches
	"GOFLAGS",                                 // -mod=, when goflags_mod is set
	"GOTOOLCHAIN",                             // toolchain downloads
	"COMPOSER_SKIP_SCRIPTS",                   // Composer's scripts
	"COMPOSER_POLICY_COOLDOWN_PERIOD",         // Composer's age gate
	"COMPOSER_POLICY_COOLDOWN_BLOCK",          // the same, blocking
	"BUNDLE_COOLDOWN",                         // Bundler's age gate
	"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE",   // Cargo's age gate
	"POETRY_SOLVER_MIN_RELEASE_AGE",           // Poetry's age gate
	"DOTNET_NUGET_SIGNATURE_VERIFICATION",     // NuGet's signature check
}

// envPreference reports whether the env layer's variable name is a
// preference (decision 43); any other name, a new one included, protects.
func envPreference(name string) bool { return envPreferences[name] }

// Decision 45: under decision 43, a protective variable whose session value
// is at least as strict as the env layer's is a note, not WEAK. A weaker
// value, or one sch cannot compare, stays WEAK. envOrders names the
// variables with a clear order; every other one has none, and any value
// other than the layer's counts against the host. Why each is ordered as it
// is (the tool's docs, read 2026-12-12, and this repo's templates):
//   - NPM_CONFIG_IGNORE_SCRIPTS: "If true, npm does not run scripts
//     specified in package.json files" (npm config, ignore-scripts). The
//     word true is stricter than false; only the two words the template
//     writes are compared (npm reads other words its own way).
//     NPM_CONFIG_SAVE_EXACT (decision 47) is ordered the same way: true
//     writes an exact version, false a range. So is
//     pnpm_config_minimum_release_age_strict (decision 50): true refuses a
//     release younger than the gate where no older one fits, false installs
//     it; only the word true turns it on (MEASURED, pnpmstrict.go).
//   - NPM_CONFIG_MIN_RELEASE_AGE (days), pnpm_config_minimum_release_age
//     (minutes), COMPOSER_POLICY_COOLDOWN_PERIOD (seconds), BUNDLE_COOLDOWN
//     (days), POETRY_SOLVER_MIN_RELEASE_AGE (days): the age a release must
//     reach before it is installed (templates.go and defaults/main.yml for
//     each unit), so a longer one refuses more. Only a plain decimal count
//     is compared (no sign, space, fraction or leading zero: Ruby's
//     Integer() reads "010" as octal), and only up to 100 years: a tool
//     whose date arithmetic overflows on a larger one might not refuse at
//     all.
//   - CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE: the same with its unit, such as
//     "48 hours" (cargoPeriodSeconds).
//   - PIP_UPLOADED_PRIOR_TO, UV_EXCLUDE_NEWER: packages uploaded before the
//     instant are taken, so an earlier one refuses more (pip:
//     --uploaded-prior-to; uv: exclude-newer). Only a real instant in the
//     form YYYY-MM-DDTHH:MM:SSZ is compared, on both sides, from 1970 on:
//     an offset, a fraction, a date or a span (uv) is not, as a tool may
//     read it otherwise.
//   - PYTHONSAFEPATH: "If this is set to a non-empty string, don't prepend a
//     potentially unsafe path to sys.path" (Python docs). Any non-empty
//     value is as strict as the layer's 1 (MEASURED on 3.12: 1, 0, yes and a
//     space each set sys.flags.safe_path; empty does not).
//   - COMPOSER_SKIP_SCRIPTS: the script events Composer skips (templates.go),
//     so a list holding every event of the layer's, each word as written,
//     skips at least as much.
//
// Not ordered: NPM_CONFIG_ALLOW_GIT, NPM_CONFIG_IGNORE_EXTENSION, COMPOSER_POLICY_COOLDOWN_BLOCK and
// DOTNET_NUGET_SIGNATURE_VERIFICATION and GOTOOLCHAIN (the layer's is
// already the strictest word: none, true, 1, true, local); GOSUMDB and GOPROXY
// (a database or proxy is not stricter than another; GOPROXY=off fetches
// nothing, but is not compared); GONOSUMDB, GOPRIVATE, GONOPROXY,
// GOINSECURE and pnpm_config_minimum_release_age_exclude (pattern lists
// whose matching sch does not model); GOFLAGS (a flag list).
var envOrders = map[string]func(layer, session string) bool{
	"NPM_CONFIG_IGNORE_SCRIPTS":              trueIsStricter,
	"NPM_CONFIG_SAVE_EXACT":                  trueIsStricter,
	"pnpm_config_minimum_release_age_strict": trueIsStricter,
	"NPM_CONFIG_MIN_RELEASE_AGE":             longerAge(86400),
	"pnpm_config_minimum_release_age":        longerAge(60),
	"COMPOSER_POLICY_COOLDOWN_PERIOD":        longerAge(1),
	"BUNDLE_COOLDOWN":                        longerAge(86400),
	"POETRY_SOLVER_MIN_RELEASE_AGE":          longerAge(86400),
	"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": func(layer, session string) bool {
		l, s := cargoPeriodSeconds(layer), cargoPeriodSeconds(session)
		return l > 0 && s >= l && s <= maxAgeSeconds
	},
	"PIP_UPLOADED_PRIOR_TO": earlierCutoff,
	"UV_EXCLUDE_NEWER":      earlierCutoff,
	"PYTHONSAFEPATH":        safePathSet,
	"COMPOSER_SKIP_SCRIPTS": moreEvents,
}

// envAtLeastAsStrict reports whether this session's value of the env layer's
// protective variable name is at least as strict as the layer's (decision
// 45); false where the variable has no order or a value cannot be compared.
func envAtLeastAsStrict(name, layer, session string) bool {
	f := envOrders[name]
	return f != nil && f(layer, session)
}

// AtLeastAsStrict is envAtLeastAsStrict for apply (Windows).
func AtLeastAsStrict(name, layer, own string) bool { return envAtLeastAsStrict(name, layer, own) }

// trueIsStricter: of the two words the template writes, true is the
// stricter (scripts off; an exact version saved).
func trueIsStricter(layer, session string) bool {
	return (layer == "true" || layer == "false") && session == "true"
}

// maxAgeSeconds is 100 years: the longest age gate taken as stricter.
const maxAgeSeconds = 100 * 365 * 86400

var envCountRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)

// envCount reads a plain decimal count.
func envCount(v string) (uint64, bool) {
	if !envCountRe.MatchString(v) {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

// longerAge compares two age gates counted in unit seconds.
func longerAge(unit uint64) func(layer, session string) bool {
	return func(layer, session string) bool {
		l, okL := envCount(layer)
		s, okS := envCount(session)
		return okL && okS && s >= l && s <= maxAgeSeconds/unit
	}
}

var envInstantRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// earlierCutoff compares two upload cutoffs, each a real instant written
// YYYY-MM-DDTHH:MM:SSZ: in that form the earlier instant is the lesser
// string, so no clock or zone is read.
func earlierCutoff(layer, session string) bool {
	for _, v := range []string{layer, session} {
		if !envInstantRe.MatchString(v) {
			return false
		}
		if _, ok := parseCutoffTime(v); !ok {
			return false
		}
	}
	return session <= layer && session >= "1970-01-01T00:00:00Z"
}

func safePathSet(layer, session string) bool { return layer != "" && session != "" }

// moreEvents reports whether session lists every event layer does.
func moreEvents(layer, session string) bool {
	have := map[string]bool{}
	for _, e := range strings.Split(session, ",") {
		have[e] = true
	}
	for _, e := range strings.Split(layer, ",") {
		if e == "" || !have[e] {
			return false
		}
	}
	return true
}
