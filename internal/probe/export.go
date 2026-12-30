//go:build linux || darwin || windows

package probe

import (
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// UserEnv returns a copy of the invoking non-root user's environment, or nil
// when euid == 0 (decision 1, rule 1.4). On Windows most names in it are in
// capitals (ourEnv).
func UserEnv() map[string]string {
	return ourEnv(readUserEnv())
}

// SessionEnv is UserEnv with the names and values as the session has them.
func SessionEnv() map[string]string {
	return readUserEnv()
}

// CleanAbsEnv validates that v is a clean absolute path with no control bytes
// or ".." segments, returning "" otherwise.
func CleanAbsEnv(v string) string {
	return cleanAbsEnv(v)
}

// SafePathDirs splits a colon-separated PATH keeping only unique, clean,
// absolute directory entries (dropping empty, relative, or ".." entries).
func SafePathDirs(raw string) []string {
	return safePathDirs(raw)
}

// DefaultSearchDirs returns fixed system and per-user tool directories searched
// independently of redirect env vars (POETRY_HOME, CARGO_HOME, BUN_INSTALL, etc.).
func DefaultSearchDirs(home string) []string {
	if onWindows {
		return installDirs(home)
	}
	dirs := []string{"/usr/local/bin", "/usr/bin", "/bin", "/usr/local/go/bin", "/usr/local/cargo/bin"}
	if home != "" {
		dirs = append(dirs,
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, ".local", "share", "pnpm"),
			filepath.Join(home, ".bun", "bin"),
			filepath.Join(home, ".deno", "bin"),
			filepath.Join(home, ".cargo", "bin"),
			filepath.Join(home, ".volta", "bin"),
			filepath.Join(home, "go", "bin"),
		)
	}
	return dirs
}

// MergeUniqueDirs merges two directory lists preserving first-seen order.
func MergeUniqueDirs(a, b []string) []string {
	return mergeUniqueDirs(a, b)
}

// SplitsPath reports whether the folder dir would be more than one entry of the PATH
// that a program of sch gets.
func SplitsPath(dir string) bool { return strings.ContainsAny(dir, listSigns) }

// FilterTrustedDirs keeps only directories judged trusted by r under pol.
func FilterTrustedDirs(r *trust.Resolver, pol trust.Policy, dirs []string) (relDirs, hostDirs []string) {
	return filterTrustedDirs(r, pol, dirs)
}

// LookPath finds the first trusted regular executable named name across dirs,
// returning its virtual path (under r) and executable host path.
func LookPath(r *trust.Resolver, pol trust.Policy, rootHost, name string, dirs []string) (virtPath, execPath string) {
	if r == nil || name == "" || strings.ContainsRune(name, '/') {
		return "", ""
	}
	search := toolSearch{r: r, pol: pol, rootHost: rootHost}
	for _, d := range dirs {
		for _, cand := range programFiles(filepath.Join(d, name)) {
			if bin := search.resolveUserExec(cand); bin != "" {
				return cand, bin
			}
		}
	}
	return "", ""
}

// ProgramFiles are the names under which a shell finds the program p: p
// itself, and on Windows p with each ending of a program. PowerShell runs a
// .ps1 in the same folder first, which npm, pnpm and Yarn write beside the
// .cmd and which starts the same program.
func ProgramFiles(p string) []string { return programFiles(p) }

// SystemFolders are the variables that Windows sets for every account, with
// their values. There are none elsewhere.
func SystemFolders() map[string]string { return systemFolders() }

// ProgramName is the name of a program without what its file adds to it.
func ProgramName(p string) string { return programName(p) }

// BuildVerifyEnv returns a hardened minimal child environment for read-only
// non-root verifier probes. Unlike buildChildEnv it does NOT override
// npm_config_userconfig to /dev/null so tools report the user's real config.
func BuildVerifyEnv(home string, pathDirs []string, extra ...string) []string {
	p := strings.Join(pathDirs, ":")
	if p == "" {
		p = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{
		"PATH=" + p,
		"LC_ALL=C",
		"LANG=C",
		"NO_COLOR=1",
		"PYTHONSAFEPATH=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"npm_config_logs_max=0",
		"npm_config_cache=/dev/null/x",
		"npm_config_update_notifier=false",
		"NODE_DISABLE_COMPILE_CACHE=1",
		"RUSTUP_AUTO_INSTALL=0",
		"COREPACK_ENV_FILE=0",
		"COREPACK_ENABLE_NETWORK=0",
		"COREPACK_ENABLE_AUTO_PIN=0",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"COMPOSER_DISABLE_NETWORK=1",
		"GOTELEMETRY=off",
		"DO_NOT_TRACK=1",
	}
	if home != "" && !onWindows {
		env = append(env, "HOME="+home)
	}
	env = append(env, systemEnv(home)...)
	env = append(env, extra...)
	return env
}

// PnpmProbeEnv disables pnpmfile hooks in the child, including during
// --version. pnpm 10 uses the npm prefix and newer releases use pnpm.
// Setting these on the command line is too late for some startup paths.
func PnpmProbeEnv(child []string) []string {
	return append(slices.Clone(child), "npm_config_ignore_pnpmfile=true", "pnpm_config_ignore_pnpmfile=true")
}

// ToolOutputLimit is the stdout cap. A result this long may be truncated.
const ToolOutputLimit = maxOutput

// RunTool runs a trusted executable at an explicit absolute path in "/" with
// childEnv, bounded time, WaitDelay, and 64 KiB stdout cap. Refuses immediately
// when euid == 0 (decision 1, rule 1.4).
func RunTool(bin string, childEnv []string, args ...string) (string, bool) {
	if unix.Geteuid() == 0 {
		return "", false
	}
	return runTool(bin, childEnv, args...)
}

// ReadSmallFile reads a trusted regular file up to max bytes through r under pol.
func ReadSmallFile(r *trust.Resolver, pol trust.Policy, path string, max int64) ([]byte, error) {
	return readSmallFile(r, pol, path, max)
}

// ExtractSemver parses the first X.Y.Z semver substring via policy.ParseVersion.
func ExtractSemver(s string) (policy.Version, string, bool) {
	return extractSemver(s)
}

// ParseMajorMinor parses the first X.Y or X.Y.Z version substring.
func ParseMajorMinor(s string) *policy.Version {
	return parseMajorMinorPtr(s)
}
