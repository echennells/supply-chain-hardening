//go:build linux || darwin

// Package probe detects installed package managers, their versions, and the
// invoking user's XDG/tool config directories for the user half of sch.
//
// Security invariant (rules 1.1, 1.4, decision 1): root MUST NEVER call this
// package. Run() checks os.Geteuid() == 0 and returns an empty Result without
// reading any environment variable, inspecting any path, or starting any
// process. Every path inspected or binary executed for a non-root user is
// judged through the ONE fd-based trust walk (internal/trust) under the user's
// policy (root or uid, never another account or world-writable directory), and
// every child process runs in "/" with a freshly built minimal environment
// (trusted PATH directories only, no caller NPM_CONFIG_*, PREFIX, DESTDIR,
// NODE_OPTIONS, or relative PATH entries), bounded timeout, and stdout cap.
package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/mounttab"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

const (
	toolTimeout = 5 * time.Second
	maxOutput   = 64 << 10
	// toolWaitDelay bounds how long a tool's output pipe is waited for after
	// the tool itself has exited or been killed: a grandchild that keeps it
	// open (a daemon, a background job) no longer holds the run (S3C2-5).
	toolWaitDelay = 2 * time.Second
)

// Result is everything the user half learned about installed tools and user
// config directories. Its zero value is the safe baseline used when running as
// root (euid == 0) or when no tools are installed.
type Result struct {
	Probed bool // false when skipped (euid == 0)

	// Tool versions (nil when not found or unreadable).
	NpmVersionLines []string
	NpmVersions     []policy.Version
	NpmVersion      *policy.Version // primary npm version, if detected
	PnpmVersion     *policy.Version
	YarnVersion     *policy.Version
	BunVersion      *policy.Version
	ComposerVersion *policy.Version
	PoetryVersion   *policy.Version
	BundlerVersion  *policy.Version
	PythonVersion   *policy.Version
	PipVersion      *policy.Version

	PipChecked            bool // true when python3 -m pip responded
	PipHasUploadedPriorTo bool // true when pip install --help lists --uploaded-prior-to

	HasUV     bool
	HasMaven  bool
	HasGradle bool
	HasDotnet bool

	// npm's resolved globalconfig path (when npm is found and globalconfig is
	// a clean absolute path other than /etc/npmrc).
	NpmGlobalConfig string
	NpmGlobalIsUser bool // true when user-owned / under home; false when root-owned

	// User config environment directories (clean absolute paths, "" if unset/invalid).
	XDGConfigHome     string
	HasXDGEnv         bool
	HasEtcXDG         bool
	CargoHome         string
	DotnetCLIHome     string
	GradleUserHome    string
	ComposerHome      string
	HasDotComposer    bool
	HasConfigComposer bool

	// NotRun (root's --home-only, decision 38): each tool found that root
	// did not run because it fails the root tool rule, with why. Its
	// version is not known.
	NotRun []string
}

// Facts converts the probed tool versions into render.Facts with the given UTC instant.
func (r Result) Facts(now time.Time) render.Facts {
	return render.Facts{
		Now:         now.UTC(),
		NpmVersions: r.NpmVersions,
		Yarn:        r.YarnVersion,
		Bun:         r.BunVersion,
		Composer:    r.ComposerVersion,
	}
}

// Run probes the host as the invoking non-root user, judging every directory,
// file, and executable through r under pol. When euid == 0 or r == nil it
// returns an empty Result immediately (decision 1, rule 1.4).
func Run(r *trust.Resolver, pol trust.Policy, home string) Result {
	if os.Geteuid() == 0 || r == nil {
		return Result{}
	}
	env := readUserEnv(false)
	if env == nil {
		return Result{}
	}
	return runWith(r, pol, home, os.Geteuid(), env, nil, false)
}

// RunRootHomeOnly is Run for root's own opt-in, sch apply or preflight
// --home-only as root (decision 38): root is treated as an ordinary user of
// its HOME, so its own environment is read and tools are run, but a tool is
// run only when it passes RootToolExec, the PATH it searches and is given
// keeps only the directories that pass trust.RootTool() (RootToolDirs), and
// no location for a tool's data is taken from that environment (decision
// 40, RootEnv): the Corepack cache is the one below HOME, given only when
// every file in it passes Root() (RootCorepack). pol judges the files read
// below HOME (trust.RootCaller, or RootCallerReadOnly for preflight and
// --dry-run). The tools run only when HOME passes RootHomeCheck, the same
// rule on every command (decision 56), and, decision 46, while no mount sits
// below HOME; otherwise none runs, and the one note says why. Without
// --home-only, root never calls this (decision 1).
func RunRootHomeOnly(r *trust.Resolver, pol trust.Policy, home string) Result {
	if os.Geteuid() != 0 || r == nil {
		return Result{}
	}
	if err := RootHomeCheck(r, home); err != nil {
		return Result{NotRun: []string{"no tool was run as root, so no tool's version is known: " + err.Error()}}
	}
	if err := RootHomeMounts(r, home); err != nil {
		return Result{NotRun: []string{"no tool was run as root, so no tool's version is known: " + err.Error()}}
	}
	env := readUserEnv(true)
	if env == nil {
		return Result{}
	}
	return runWith(r, pol, home, 0, env, nil, true)
}

// RootHomeCheck is the HOME rule for root's tools, the same for sch apply,
// preflight and verify --home-only (decisions 38 and 56): root runs a tool
// only when HOME, and every directory above it, is root's and not writable
// by group or others (trust.Root()). The tools read their configuration
// below HOME, and some of it names code to run (a yarnPath, a bunfig
// preload, a plugin), so a HOME another account may write is not one root
// runs tools in. Decision 17's exception, a group outside the user
// namespace's id map, is for root's own files only: sch apply asks the
// kernel before it writes them, and the read-only commands do not ask
// (decision 21), so they could not give apply's answer; for the tools,
// every command refuses such a HOME. The error is the whole reason.
func RootHomeCheck(r *trust.Resolver, home string) error {
	if !isCleanAbsPath(home) {
		return fmt.Errorf("as root, sch runs tools only with a HOME that is a clean absolute path, and %s is not (decisions 38, 56)", trust.Quote(home))
	}
	h, err := r.OpenDir(home, trust.Root())
	if err != nil {
		return fmt.Errorf("as root, sch runs tools only when HOME and every directory above it are root's and not writable by group or others, since a tool reads its settings below HOME and some settings name code to run (decisions 38, 56), and HOME is not: %v; what would settle it: a HOME that passes that rule", err)
	}
	h.Close()
	return nil
}

// mountTable is the mount table RootHomeMounts reads; a test may replace it.
var mountTable = mounttab.Read

// maxMountsNamed is how many mount points RootHomeMounts's refusal names.
const maxMountsNamed = 8

// RootHomeMounts is decision 46: as root, --home-only runs no tool while the
// mount table of the mount namespace sch runs in shows a mount point below
// HOME (Linux: /proc/self/mountinfo, its escapes decoded; macOS: getfsstat).
// A tool run as root reads its configuration below HOME, and some of it
// names code; a mount there is whatever its maker put in it, whoever that
// was (review AVM2-4: a volume a desktop user's label puts at
// $HOME/.config). HOME itself being a mount is fine, and so is a mount
// above it. HOME is compared as the trust walk resolved it (links
// followed), as the mount table gives paths. nil when there is none; the
// error names them, or says the table could not be read (then no tool runs
// either). It looks once, before the tools run: a mount made below HOME
// while they run is not seen (docs/v3/README.md).
func RootHomeMounts(r *trust.Resolver, home string) error {
	h, err := r.OpenDir(home, trust.Root())
	if err != nil {
		return fmt.Errorf("as root, sch runs no tool when it cannot place HOME to compare it with the mount table (decision 46): %v", err)
	}
	where := h.HostPath()
	h.Close()
	ms, err := mountTable()
	if err != nil {
		return fmt.Errorf("as root, sch runs no tool when it cannot read the mount table to rule out a mount below HOME (decision 46): %v", err)
	}
	below := mounttab.Below(ms, where)
	if len(below) == 0 {
		return nil
	}
	named := make([]string, 0, maxMountsNamed)
	for i, m := range below {
		if i == maxMountsNamed {
			named = append(named, fmt.Sprintf("and %d more", len(below)-maxMountsNamed))
			break
		}
		named = append(named, trust.Quote(m))
	}
	return fmt.Errorf("as root, sch runs no tool while a mount sits below HOME (decision 46): the mount table shows %s; a tool run there reads its configuration below HOME, and some of it names code, which that mount's maker chose; what would settle it: nothing mounted below HOME %s", strings.Join(named, ", "), trust.Quote(where))
}

// readUserEnv is the single place allowed to read the invoking user's
// environment. As root it reads nothing unless rootHomeOnly: root's own
// opt-in, --home-only (decision 38), and then only what RootEnv keeps.
func readUserEnv(rootHomeOnly bool) map[string]string {
	if (os.Geteuid() == 0) != rootHomeOnly {
		return nil
	}
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	if rootHomeOnly {
		return RootEnv(out)
	}
	return out
}

// RootEnv is what root's --home-only takes from root's own environment
// (decision 40): never a location for a tool's data or configuration. A
// user can choose root's environment (plain su keeps most of it, sudo -E and
// doas keepenv more), and a location taken from it was where root ran the
// user's code (review AVM1-1: XDG_CACHE_HOME or COREPACK_HOME naming a cache
// on a read-only mount the user made). So every XDG_ variable is left out,
// and so is every other variable whose value is an absolute path (sch takes
// a location only through cleanAbsEnv, which needs one): COREPACK_HOME,
// CARGO_HOME, GRADLE_USER_HOME, DOTNET_CLI_HOME, COMPOSER_HOME, JAVA_HOME,
// NVM_DIR, FNM_DIR, VOLTA_HOME, N_PREFIX and the like, today's and any
// later one. Every place is then the default one below the HOME already
// checked. PATH is kept: every directory in it must pass the root tool rule
// before a tool is found or run there. What else is kept are values sch
// compares (a setting a tool reads, overridden), never places.
func RootEnv(env map[string]string) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		if k != "PATH" && (strings.HasPrefix(k, "XDG_") || strings.HasPrefix(v, "/")) {
			continue
		}
		out[k] = v
	}
	return out
}

// runWith performs probing against an explicit resolver, policy, home, uid,
// env map, and optional override for system search directories (nil uses
// standard Linux/macOS system locations).
//
// rootTools (decision 38, root's --home-only): executables are judged by
// RootToolExec and the PATH by RootToolDirs, not by pol.
func runWith(r *trust.Resolver, pol trust.Policy, home string, uid int, env map[string]string, sysOverride *sysDirs, rootTools bool) Result {
	if r == nil {
		return Result{}
	}
	rootH, err := r.OpenDir("/", pol)
	if err != nil {
		return Result{}
	}
	rootHost := rootH.HostPath()
	rootH.Close()

	res := Result{Probed: true}
	if sysOverride == nil {
		sysOverride = defaultSysDirs()
	}

	// User environment directories (clean absolute paths only).
	res.XDGConfigHome = cleanAbsEnv(env["XDG_CONFIG_HOME"])
	res.CargoHome = cleanAbsEnv(env["CARGO_HOME"])
	res.DotnetCLIHome = cleanAbsEnv(env["DOTNET_CLI_HOME"])
	res.GradleUserHome = cleanAbsEnv(env["GRADLE_USER_HOME"])
	res.ComposerHome = cleanAbsEnv(env["COMPOSER_HOME"])
	for k, v := range env {
		if strings.HasPrefix(k, "XDG_") && v != "" {
			res.HasXDGEnv = true
			break
		}
	}
	res.HasEtcXDG = isTrustedDir(r, pol, sysOverride.etcXDG)
	if home != "" {
		res.HasDotComposer = isTrustedDir(r, pol, filepath.Join(home, ".composer"))
		res.HasConfigComposer = isTrustedDir(r, pol, filepath.Join(home, ".config", "composer"))
	}

	// Build safe PATH: absolute, clean, and trusted under pol (root or uid,
	// never another account or world-writable directory).
	pathDirs := safePathDirs(env["PATH"])
	defaultSearch := append([]string{}, sysOverride.binDirs...)
	if home != "" {
		defaultSearch = append(defaultSearch, filepath.Join(home, ".local", "bin"))
	}
	rawSearch := mergeUniqueDirs(defaultSearch, pathDirs)
	toolPol := pol
	if rootTools {
		toolPol = RootToolPolicy(pol)
		env = RootEnv(env) // decision 40, whoever gave env
	}
	searchPath, hostPath := filterTrustedDirs(r, toolPol, rawSearch)
	childHome := ""
	if home != "" {
		childHome = hostJoin(rootHost, home)
	}
	childEnv := buildChildEnv(childHome, hostPath)
	var cp Corepack
	if rootTools {
		cp = RootCorepack(r, rootHost, home)
	} else {
		cp = CorepackFor(r, toolPol, rootHost, env, home)
	}
	childEnv = append(childEnv, cp.Env)
	resolve := func(p string) string { return resolveUserExec(r, pol, rootHost, p) }
	if rootTools {
		childEnv = append(childEnv, RootChildEnv...)
		seen := map[string]bool{}
		resolve = func(p string) string {
			// Nothing there: no note (a home that fails the rule would
			// otherwise refuse, and name, every candidate below it). As in
			// LookRootTool, this only chooses what is judged.
			if !toolThere(rootHost, p) {
				return ""
			}
			exe, err := rootToolExec(r, toolPol, rootHost, p, searchPath, 0)
			if err != nil {
				if !notThere(err) && !seen[p] {
					seen[p] = true
					res.NotRun = append(res.NotRun, fmt.Sprintf("%s: not run as root, so its version is not known: %s", trust.Quote(p), RootToolRefusal(err)))
				}
				return ""
			}
			return exe
		}
	}

	// 1. npm (tasks/npm_versions.yml + ucf_npm_global).
	probeNpm(&res, r, pol, rootHost, home, uid, env, sysOverride, searchPath, childEnv, resolve)

	// 2. pnpm (tasks/pnpm.yml).
	pnpmCandidates := append([]string{}, joinEach(sysOverride.pnpmDirs, "pnpm")...)
	if home != "" {
		pnpmCandidates = append(pnpmCandidates, filepath.Join(home, ".local", "share", "pnpm", "pnpm"))
	}
	if bin := firstExec(resolve, pnpmCandidates, "pnpm", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.PnpmVersion = parseSemverPtr(out)
		}
	}

	// 3. yarn (tasks/yarn.yml).
	if bin := lookPath(resolve, "yarn", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.YarnVersion = parseSemverPtr(firstLine(out))
		}
	}

	// 4. bun (tasks/bun.yml).
	var bunCandidates []string
	if home != "" {
		bunCandidates = append(bunCandidates, filepath.Join(home, ".bun", "bin", "bun"))
	}
	bunCandidates = append(bunCandidates, joinEach(sysOverride.pnpmDirs, "bun")...)
	if bin := firstExec(resolve, bunCandidates, "bun", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.BunVersion = parseSemverPtr(firstLine(out))
		}
	}

	// 5. composer (tasks/composer.yml: --no-ansi --no-plugins in "/").
	if bin := lookPath(resolve, "composer", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version", "--no-ansi", "--no-plugins"); ok {
			res.ComposerVersion = parseComposerVersion(out)
		}
	}

	// 6. poetry (tasks/pip.yml).
	if bin := lookPath(resolve, "poetry", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.PoetryVersion = parseSemverPtr(out)
		}
	}

	// 7. bundler (tasks/bundler.yml).
	if bin := lookPath(resolve, "bundle", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.BundlerVersion = parseSemverPtr(out)
		}
	}

	// 8. python3 + pip (tasks/pip.yml).
	if bin := lookPath(resolve, "python3", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.PythonVersion = parseMajorMinorPtr(out)
		}
		if out, ok := runTool(bin, childEnv, "-m", "pip", "--version"); ok {
			if v := parseMajorMinorPtr(out); v != nil {
				res.PipChecked = true
				res.PipVersion = v
				if help, hok := runTool(bin, childEnv, "-m", "pip", "install", "--help"); hok {
					res.PipHasUploadedPriorTo = strings.Contains(help, "--uploaded-prior-to")
				}
			}
		}
	}

	// 9. uv (tasks/uv.yml).
	uvCandidates := append([]string{}, joinEach(sysOverride.pnpmDirs, "uv")...)
	if home != "" {
		uvCandidates = append(uvCandidates, filepath.Join(home, ".local", "bin", "uv"))
	}
	res.HasUV = firstExec(resolve, uvCandidates, "uv", searchPath) != ""

	// 10. Maven, Gradle, NuGet tool gates (tasks/{maven,gradle,nuget}.yml).
	javaBin := lookPath(resolve, "java", searchPath)
	if javaBin == "" {
		if jh := cleanAbsEnv(env["JAVA_HOME"]); jh != "" {
			javaBin = resolve(filepath.Join(jh, "bin", "java"))
		}
	}
	res.HasMaven = lookPath(resolve, "mvn", searchPath) != "" || javaBin != ""
	res.HasGradle = lookPath(resolve, "gradle", searchPath) != "" || javaBin != ""
	res.HasDotnet = lookPath(resolve, "dotnet", searchPath) != ""

	return res
}

type sysDirs struct {
	etcXDG      string
	binDirs     []string // PATH fallback order
	npmBins     []string // /usr/bin/npm, /usr/local/bin/npm (v2 npm_versions.yml order)
	pnpmDirs    []string // /usr/local/bin, /usr/bin
	nPrefixRoot string   // /usr/local
}

func defaultSysDirs() *sysDirs {
	return &sysDirs{
		etcXDG:      "/etc/xdg",
		binDirs:     []string{"/usr/local/bin", "/usr/bin", "/bin"},
		npmBins:     []string{"/usr/bin/npm", "/usr/local/bin/npm"},
		pnpmDirs:    []string{"/usr/local/bin", "/usr/bin"},
		nPrefixRoot: "/usr/local",
	}
}

func probeNpm(res *Result, r *trust.Resolver, pol trust.Policy, rootHost, home string, uid int, env map[string]string, sys *sysDirs, searchPath, childEnv []string, resolve func(string) string) {
	// Canonical order matching tasks/npm_versions.yml:19-25.
	var candidates []string
	candidates = append(candidates, sys.npmBins...)
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".volta", "bin", "npm"),
			filepath.Join(home, ".asdf", "shims", "npm"),
			filepath.Join(home, ".nodenv", "shims", "npm"),
		)
		candidates = append(candidates, globSorted(rootHost, filepath.Join(home, ".nvm", "versions", "node", "*", "bin", "npm"))...)
		fnmDir := cleanAbsEnv(env["FNM_DIR"])
		if fnmDir == "" {
			fnmDir = filepath.Join(home, ".local", "share", "fnm")
		}
		candidates = append(candidates, globSorted(rootHost, filepath.Join(fnmDir, "node-versions", "*", "installation", "bin", "npm"))...)
		candidates = append(candidates, globSorted(rootHost, filepath.Join(home, ".local", "share", "fnm", "node-versions", "*", "installation", "bin", "npm"))...)
		candidates = append(candidates, globSorted(rootHost, filepath.Join(home, ".fnm", "node-versions", "*", "installation", "bin", "npm"))...)
	}
	first := firstExec(resolve, candidates, "npm", searchPath)
	if first == "" {
		return
	}
	// The lines are tasks/npm_versions.yml's, as it prints them (S3C2-7, D7:
	// v2 parity): the first npm's first line when it looks like a version
	// (`[0-9]*.[0-9]*.[0-9]*`), else "-"; then the other system npms' first
	// lines and the package.json versions. policy.NpmVersionsFromProbe keeps
	// only the X.Y.Z ones, as sch_npm_versions does, so a pre-release line
	// (11.10.0-rc.1) is dropped, not read as 11.10.0, and the next npm is the
	// first. The npm named in the skipped-protection note is the one whose
	// whole answer is X.Y.Z (tasks/npm.yml).
	var lines []string
	out, ok := runTool(first, childEnv, "--version")
	l := headLine(out)
	if !ok || !npmVersionGlobRe.MatchString(l) {
		res.NpmVersionLines = []string{"-"}
		res.NpmVersions = policy.NpmVersionsFromProbe(res.NpmVersionLines)
		return
	}
	lines = append(lines, l)
	if t := strings.TrimSpace(out); npmExactRe.MatchString(t) {
		if v, err := policy.ParseVersion(t); err == nil {
			res.NpmVersion = &v
		}
	}

	// Check remaining system npms.
	for _, p := range sys.npmBins {
		if bin := resolve(p); bin != "" && bin != first {
			if o, ok := runTool(bin, childEnv, "--version"); ok {
				lines = append(lines, headLine(o))
			}
		}
	}

	// Read package.json versions of manager-installed npms without executing them
	// (tasks/npm_versions.yml:38-51).
	for _, pattern := range npmPackageJSONGlobs(home, env, sys) {
		for _, f := range globSorted(rootHost, pattern) {
			if data, err := readSmallFile(r, pol, f, maxOutput); err == nil {
				if s := extractPackageJSONVersion(data); s != "" {
					lines = append(lines, s)
				}
			}
		}
	}
	res.NpmVersionLines = lines
	res.NpmVersions = policy.NpmVersionsFromProbe(lines)

	// Resolve npm's globalconfig path (files/user-config.sh ucf_npm_global).
	if gout, ok := runTool(first, childEnv, "config", "get", "globalconfig"); ok {
		gpath := cleanAbsEnv(lastNonEmptyLine(gout))
		if gpath != "" && gpath != "/etc/npmrc" {
			res.NpmGlobalConfig = gpath
			res.NpmGlobalIsUser = isUserOwnedPath(r, pol, gpath, home, uid)
		}
	}
}

func npmPackageJSONGlobs(home string, env map[string]string, sys *sysDirs) []string {
	var globs []string
	if home != "" {
		nvmDir := cleanAbsEnv(env["NVM_DIR"])
		if nvmDir == "" {
			nvmDir = filepath.Join(home, ".nvm")
		}
		fnmDir := cleanAbsEnv(env["FNM_DIR"])
		if fnmDir == "" {
			fnmDir = filepath.Join(home, ".local", "share", "fnm")
		}
		voltaHome := cleanAbsEnv(env["VOLTA_HOME"])
		if voltaHome == "" {
			voltaHome = filepath.Join(home, ".volta")
		}
		asdfDir := cleanAbsEnv(env["ASDF_DATA_DIR"])
		if asdfDir == "" {
			asdfDir = filepath.Join(home, ".asdf")
		}
		nodenvRoot := cleanAbsEnv(env["NODENV_ROOT"])
		if nodenvRoot == "" {
			nodenvRoot = filepath.Join(home, ".nodenv")
		}
		miseDir := cleanAbsEnv(env["MISE_DATA_DIR"])
		if miseDir == "" {
			miseDir = filepath.Join(home, ".local", "share", "mise")
		}
		globs = append(globs,
			filepath.Join(nvmDir, "versions", "node", "*", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(fnmDir, "node-versions", "*", "installation", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(home, ".local", "share", "fnm", "node-versions", "*", "installation", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(home, ".fnm", "node-versions", "*", "installation", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(home, "Library", "Application Support", "fnm", "node-versions", "*", "installation", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(voltaHome, "tools", "image", "npm", "*", "package.json"),
			filepath.Join(voltaHome, "tools", "image", "node", "*", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(asdfDir, "installs", "nodejs", "*", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(nodenvRoot, "versions", "*", "lib", "node_modules", "npm", "package.json"),
			filepath.Join(miseDir, "installs", "node", "*", "lib", "node_modules", "npm", "package.json"),
		)
	}
	nPrefix := cleanAbsEnv(env["N_PREFIX"])
	if nPrefix == "" {
		nPrefix = sys.nPrefixRoot
	}
	if nPrefix != "" {
		globs = append(globs, filepath.Join(nPrefix, "n", "versions", "node", "*", "lib", "node_modules", "npm", "package.json"))
	}
	return globs
}

func isUserOwnedPath(r *trust.Resolver, pol trust.Policy, p, home string, uid int) bool {
	if uid == 0 {
		return false
	}
	if home != "" {
		h := strings.TrimRight(home, "/")
		if h != "" && strings.HasPrefix(p, h+"/") {
			return true
		}
	}
	d := filepath.Dir(p)
	for {
		h, err := r.OpenDir(d, pol)
		if err == nil {
			owner := int(h.Info().UID)
			h.Close()
			return owner == uid
		}
		if !errors.Is(err, unix.ENOENT) || d == "/" {
			return false
		}
		next := filepath.Dir(d)
		if next == d {
			return false
		}
		d = next
	}
}

// buildChildEnv is a probed tool's whole environment. PYTHONDONTWRITEBYTECODE
// keeps python3 (`python3 -m pip --version`) from writing bytecode next to a
// pip the user installed under HOME (S3C2-4: 344 .pyc files after one
// preflight, MEASURED in the step 3C-2 review). TMPDIR is not set: a tool
// keeps its own temporary files where it always does, and Composer creates a
// /tmp/temp-* file for `--version` and removes it (MEASURED there). sch itself
// writes nothing in a preflight.
func buildChildEnv(home string, pathDirs []string) []string {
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
		"npm_config_userconfig=/dev/null",
		"npm_config_logs_max=0",
		"npm_config_cache=/dev/null/x",
		"npm_config_update_notifier=false",
		"NODE_DISABLE_COMPILE_CACHE=1",
		"RUSTUP_AUTO_INSTALL=0",
		"COREPACK_ENV_FILE=0",
		"COREPACK_ENABLE_NETWORK=0",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"COREPACK_ENABLE_AUTO_PIN=0",
		"COMPOSER_DISABLE_NETWORK=1",
		"DO_NOT_TRACK=1",
	}
	if home != "" {
		env = append(env, "HOME="+home)
	}
	return env
}

// RootChildEnv is added to the environment of a tool root runs for
// --home-only (decision 38). PYTHONNOUSERSITE: python3 -m pip otherwise
// imports from ~/.local/lib/python3.*/site-packages (MEASURED, strace of
// python3 -m pip --version as root in localhost/sch-v220-privsep:pinned,
// 2026-12-11).
var RootChildEnv = []string{"PYTHONNOUSERSITE=1"}

// Corepack is the Corepack cache a child's Corepack shim is given.
type Corepack struct {
	Dir string // the cache the caller's Corepack uses, or "" when none can be named
	Env string // COREPACK_HOME=<Dir as the child sees it>, or COREPACK_HOME=NoCorepackHome
	Why string // why Dir is not given: "" when it is
	// Refused: Dir is not given because the trust rule refused a part of
	// it, not because it is not there. Running the tool once to fill the
	// cache would then not help (review AVM2-3).
	Refused bool
}

// NoCorepackHome is a COREPACK_HOME in which Corepack finds nothing and can
// create nothing (ENOTDIR), as npm_config_cache=/dev/null/x is for npm.
const NoCorepackHome = "/dev/null/corepack"

// CorepackFor names the Corepack cache the caller's own Corepack shims read
// and decides whether a child gets it. Corepack 0.36.0 takes COREPACK_HOME,
// else $XDG_CACHE_HOME/node/corepack, else ~/.cache/node/corepack (read in
// its dist/lib/corepack.cjs, getCorepackHomeFolder). The environment sch gives a child
// holds neither variable, so a shim whose cache was elsewhere found no
// package manager there and, kept offline, printed nothing (Grokbot,
// 2026-12-11). Only this location is passed, never XDG_CACHE_HOME itself,
// and only when the directory passes pol, the policy the tool itself was
// judged by: the cache holds the code the shim runs. Otherwise the child
// gets NoCorepackHome, so it runs no package manager from a cache pol does
// not trust and writes nothing under HOME. COREPACK_ENABLE_NETWORK=0 stays:
// nothing is downloaded either way.
func CorepackFor(r *trust.Resolver, pol trust.Policy, rootHost string, env map[string]string, home string) Corepack {
	dir := cleanAbsEnv(env["COREPACK_HOME"])
	if dir == "" {
		if x := cleanAbsEnv(env["XDG_CACHE_HOME"]); x != "" {
			dir = filepath.Join(x, "node", "corepack")
		} else if home != "" {
			dir = filepath.Join(home, ".cache", "node", "corepack")
		}
	}
	if dir == "" {
		return Corepack{Env: "COREPACK_HOME=" + NoCorepackHome, Why: "no Corepack cache can be named (no COREPACK_HOME, XDG_CACHE_HOME or HOME)"}
	}
	h, err := r.OpenDir(dir, pol)
	if err != nil {
		return Corepack{Dir: dir, Env: "COREPACK_HOME=" + NoCorepackHome, Why: err.Error(), Refused: !notThere(err)}
	}
	h.Close()
	return Corepack{Dir: dir, Env: "COREPACK_HOME=" + hostJoin(rootHost, dir)}
}

// MaxCorepackEntries bounds RootCorepack's walk of the cache (a pnpm
// release unpacked there is a few hundred files).
const MaxCorepackEntries = 20000

// RootCorepack is CorepackFor for root's --home-only (decision 40): the
// cache is never one root's environment names (COREPACK_HOME,
// XDG_CACHE_HOME), only HOME's own ~/.cache/node/corepack, and it is given
// only when it and every file in it pass trust.Root(), on no nosuid mount:
// the shim's node loads those files as code, in the process root runs
// (lastKnownGood.json, each v1/<name>/<version>/.corepack and package.json,
// and the package's JavaScript). It never takes decision 17's or decision
// 40's exception: a cache below a group-writable home is refused.
func RootCorepack(r *trust.Resolver, rootHost, home string) Corepack {
	if home == "" {
		return Corepack{Env: "COREPACK_HOME=" + NoCorepackHome, Why: "no HOME"}
	}
	dir := filepath.Join(home, ".cache", "node", "corepack")
	if err := r.CheckTree(dir, trust.Root(), MaxCorepackEntries); err != nil {
		return Corepack{Dir: dir, Env: "COREPACK_HOME=" + NoCorepackHome, Refused: !notThere(err),
			Why: "as root, sch gives a Corepack shim only the cache below HOME, and only when it, every directory above it and every file in it are root's and not writable by group or others (decision 40): " + err.Error()}
	}
	return Corepack{Dir: dir, Env: "COREPACK_HOME=" + hostJoin(rootHost, dir)}
}

// runTool executes bin at an explicit absolute path in "/" with childEnv and
// bounded time and output size. A tool killed at the timeout is a failure. A
// tool that exits 0 while something it started still holds its stdout keeps
// what it printed: after toolWaitDelay the pipe is closed and the run goes on
// (ErrWaitDelay is returned only when the tool itself succeeded). What it
// left running is left alone, as any other run of the tool would leave it.
func runTool(bin string, childEnv []string, args ...string) (string, bool) {
	if !isCleanAbsPath(bin) {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = "/"
	cmd.Env = childEnv
	lw := &limitWriter{max: maxOutput}
	cmd.Stdout = lw
	cmd.Stderr = io.Discard
	cmd.WaitDelay = toolWaitDelay
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return "", false
	}
	return lw.buf.String(), true
}

type limitWriter struct {
	buf bytes.Buffer
	max int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func safePathDirs(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, entry := range strings.Split(raw, ":") {
		if entry == "" || !strings.HasPrefix(entry, "/") || strings.Contains(entry, "\x00") {
			continue
		}
		if hasDotDot(entry) {
			continue
		}
		c := filepath.Clean(entry)
		if !strings.HasPrefix(c, "/") || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

func mergeUniqueDirs(a, b []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]string{a, b} {
		for _, d := range list {
			if d != "" && !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func filterTrustedDirs(r *trust.Resolver, pol trust.Policy, dirs []string) (relDirs, hostDirs []string) {
	for _, d := range dirs {
		if !isCleanAbsPath(d) {
			continue
		}
		h, err := r.OpenDir(d, pol)
		if err != nil {
			continue
		}
		if pol.IsRootTool() {
			// Root's tool searches this PATH for what it starts by name: a
			// directory on a nosuid mount (a user mount, whose owners are
			// whatever the user put there) is held to OpenExec's rule.
			if nosuid, err := h.OnNosuidMount(); err != nil || nosuid {
				h.Close()
				continue
			}
		}
		relDirs = append(relDirs, d)
		hostDirs = append(hostDirs, h.HostPath())
		h.Close()
	}
	return relDirs, hostDirs
}

func hasDotDot(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func cleanAbsEnv(v string) string {
	if !isCleanAbsPath(v) {
		return ""
	}
	return filepath.Clean(v)
}

func isCleanAbsPath(p string) bool {
	if p == "" || p[0] != '/' || len(p) > 4096 || hasDotDot(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	return true
}

func hostJoin(rootHost, p string) string {
	if rootHost == "" || rootHost == "/" {
		return p
	}
	return filepath.Join(rootHost, strings.TrimPrefix(p, "/"))
}

func isTrustedDir(r *trust.Resolver, pol trust.Policy, p string) bool {
	if !isCleanAbsPath(p) {
		return false
	}
	h, err := r.OpenDir(p, pol)
	if err != nil {
		return false
	}
	h.Close()
	return true
}

// resolveUserExec validates p through the fd-based trust walk under pol and
// returns the executable host path when p is a trusted regular executable.
func resolveUserExec(r *trust.Resolver, pol trust.Policy, rootHost, p string) string {
	if !isCleanAbsPath(p) {
		return ""
	}
	h, err := r.OpenFile(p, pol)
	if err != nil {
		return ""
	}
	info := h.Info()
	host := h.HostPath()
	h.Close()
	if !info.IsRegular() || info.Mode&0o111 == 0 {
		return ""
	}
	// On the real root preserve the symlink path (e.g. volta/venv shims rely on
	// argv[0]); inside a fake-root test use h.HostPath() so an absolute symlink
	// cannot leave the fake root.
	if rootHost == "/" {
		return p
	}
	return host
}

func lookPath(resolve func(string) string, name string, dirs []string) string {
	for _, d := range dirs {
		if bin := resolve(filepath.Join(d, name)); bin != "" {
			return bin
		}
	}
	return ""
}

func firstExec(resolve func(string) string, candidates []string, fallbackName string, pathDirs []string) string {
	for _, p := range candidates {
		if bin := resolve(p); bin != "" {
			return bin
		}
	}
	if fallbackName != "" {
		return lookPath(resolve, fallbackName, pathDirs)
	}
	return ""
}

func joinEach(dirs []string, name string) []string {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		out = append(out, filepath.Join(d, name))
	}
	return out
}

func globSorted(rootHost, pattern string) []string {
	ms, err := filepath.Glob(hostJoin(rootHost, pattern))
	if err != nil {
		return nil
	}
	if rootHost != "" && rootHost != "/" {
		prefix := strings.TrimRight(rootHost, "/")
		for i, m := range ms {
			if strings.HasPrefix(m, prefix+"/") {
				ms[i] = strings.TrimPrefix(m, prefix)
			}
		}
	}
	slices.Sort(ms)
	return ms
}

func readSmallFile(r *trust.Resolver, pol trust.Policy, path string, max int64) ([]byte, error) {
	if !isCleanAbsPath(path) {
		return nil, io.EOF
	}
	h, err := r.OpenFile(path, pol)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	info := h.Info()
	if !info.IsRegular() || info.Size > max {
		return nil, io.EOF
	}
	data, err := io.ReadAll(io.LimitReader(h.File(), max+1))
	if err != nil || int64(len(data)) > max {
		return nil, io.EOF
	}
	return data, nil
}

var (
	// npmVersionGlobRe is npm_versions.yml's `case "$v" in [0-9]*.[0-9]*.[0-9]*)`
	// and npmExactRe its `select('match', '^[0-9]+[.][0-9]+[.][0-9]+$')`.
	npmVersionGlobRe = regexp.MustCompile(`(?s)^[0-9].*\.[0-9].*\.[0-9].*$`)
	npmExactRe       = regexp.MustCompile(`^[0-9]+[.][0-9]+[.][0-9]+$`)
	semverRe         = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`)
	majorMinorRe     = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	composerVerRe    = regexp.MustCompile(`^Composer (?:version )?([0-9]+\.[0-9]+\.[0-9]+)`)
	// pkgJSONVerRe is npm_versions.yml's sed, line by line:
	// `s/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([0-9][0-9.]*\).*/\1/p`
	// (11.4.0-next.1 gives 11.4.0; 11.4 gives 11.4, which is then dropped).
	pkgJSONVerRe = regexp.MustCompile(`(?m)^[\t\v\f\r ]*"version"[\t\v\f\r ]*:[\t\v\f\r ]*"([0-9][0-9.]*)`)
)

// headLine is `head -n 1` inside `$(...)`: the text before the first newline,
// as printed.
func headLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func firstLine(s string) string {
	s = strings.TrimLeft(s, "\r\n")
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

func lastNonEmptyLine(s string) string {
	var last string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			last = t
		}
	}
	return last
}

// extractSemver parses the first X.Y.Z in s via policy.ParseVersion; a suffix
// after it is not read. pnpm, yarn, bun, poetry and bundler use it; npm's
// lines follow tasks/npm_versions.yml instead (probeNpm).
func extractSemver(s string) (policy.Version, string, bool) {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return nil, "", false
	}
	v, err := policy.ParseVersion(m[1])
	if err != nil {
		return nil, "", false
	}
	return v, m[1], true
}

func parseSemverPtr(s string) *policy.Version {
	v, _, ok := extractSemver(s)
	if !ok {
		return nil
	}
	return &v
}

func parseMajorMinorPtr(s string) *policy.Version {
	m := majorMinorRe.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	v, err := policy.ParseVersion(m[1])
	if err != nil {
		return nil
	}
	return &v
}

func parseComposerVersion(s string) *policy.Version {
	for _, line := range strings.Split(s, "\n") {
		if m := composerVerRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			if v, err := policy.ParseVersion(m[1]); err == nil {
				return &v
			}
		}
	}
	return nil
}

func extractPackageJSONVersion(data []byte) string {
	m := pkgJSONVerRe.FindSubmatch(data)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// SkippedProtections returns secret-safe notes for version-tier protections
// that the detected host toolchains do not enforce, matching v2's
// skipped_protections records.
func SkippedProtections(s render.Settings, r Result) []string {
	var out []string
	if d := render.DoublyExempt(s); len(d) > 0 && s.PnpmAllowlistConflictAction == "warn" {
		out = append(out, fmt.Sprintf("pnpm allowlist conflict (warn mode): %s exempt from both build-script blocking and age gate", strings.Join(d, ", ")))
	}
	if !r.Probed {
		return out
	}
	if r.NpmVersion != nil && r.NpmVersion.Less(policy.MustVersion("11.10.0")) {
		if policy.NpmWritesMinReleaseAge(r.NpmVersions) {
			out = append(out, fmt.Sprintf("npm publish-age gate: npm %s does not implement min-release-age (needs 11.10.0+; key is written and activates on upgrade)", r.NpmVersion))
		} else {
			out = append(out, fmt.Sprintf("npm publish-age gate: npm %s does not implement min-release-age and warns on unknown keys (11.2.0..11.9.0); key omitted until npm >= 11.10.0", r.NpmVersion))
		}
	}
	if r.PnpmVersion != nil && r.PnpmVersion.Less(policy.MustVersion("11.0.0")) && !s.Decisions.PnpmRCBlockExoticSubdeps {
		out = append(out, fmt.Sprintf("pnpm exotic-dependency blocking: pnpm %s does not read config.yaml (blockExoticSubdeps requires pnpm >= 11, or pass --pnpm-block-exotic-subdeps for pnpm 10.26+)", r.PnpmVersion))
	}
	if r.YarnVersion != nil {
		if r.YarnVersion.Less(policy.MustVersion("2.0.0")) {
			out = append(out, fmt.Sprintf("Yarn hardening: yarn %s is Yarn Classic and does not read .yarnrc.yml (no script blocking or age gate)", r.YarnVersion))
		} else if r.YarnVersion.Less(policy.MustVersion("4.10.0")) {
			out = append(out, fmt.Sprintf("Yarn publish-age gate: yarn %s does not implement npmMinimalAgeGate (needs 4.10.0+; key is written and activates on upgrade)", r.YarnVersion))
		}
	}
	if r.BunVersion != nil {
		if r.BunVersion.Less(policy.MustVersion("1.2.0")) {
			out = append(out, fmt.Sprintf("bun ignoreScripts: bun %s ignores [install] ignoreScripts (needs 1.2.0+; omitted from bunfig)", r.BunVersion))
		}
		if r.BunVersion.Less(policy.MustVersion("1.3.0")) {
			out = append(out, fmt.Sprintf("bun minimumReleaseAge: bun %s has no [install] minimumReleaseAge (needs 1.3.0+; omitted from bunfig)", r.BunVersion))
		}
	}
	if r.ComposerVersion != nil {
		if r.ComposerVersion.Less(policy.MustVersion("2.7.0")) {
			out = append(out, fmt.Sprintf("Composer audit blocking: Composer %s has no audit config (added in 2.7.0)", r.ComposerVersion))
		} else if r.ComposerVersion.Less(policy.MustVersion("2.9.0")) {
			out = append(out, fmt.Sprintf("Composer audit blocking: Composer %s lacks audit.block-insecure / block-abandoned (added in 2.9.0)", r.ComposerVersion))
		}
		if r.ComposerVersion.Less(policy.MustVersion("2.8.6")) {
			out = append(out, fmt.Sprintf("COMPOSER_SKIP_SCRIPTS: Composer %s ignores it (honoured from 2.8.6+)", r.ComposerVersion))
		}
		if r.ComposerVersion.Less(policy.MustVersion("2.11.0")) {
			out = append(out, fmt.Sprintf("Composer publish-age gate: Composer %s ignores config.policy.cooldown (added in 2.11.0; key written and activates on upgrade)", r.ComposerVersion))
		}
	}
	if r.PoetryVersion != nil && r.PoetryVersion.Less(policy.MustVersion("2.4.0")) {
		out = append(out, fmt.Sprintf("Poetry publish-age gate: Poetry %s has no solver.min-release-age (added in 2.4.0)", r.PoetryVersion))
	}
	if r.BundlerVersion != nil && r.BundlerVersion.Less(policy.MustVersion("4.0.13")) {
		out = append(out, fmt.Sprintf("Bundler publish-age gate: Bundler %s ignores BUNDLE_COOLDOWN (added in 4.0.13)", r.BundlerVersion))
	}
	if s.PipAgeGate && r.PipChecked && !r.PipHasUploadedPriorTo {
		out = append(out, fmt.Sprintf("pip native age gate: python3 -m pip %s does not implement --uploaded-prior-to (added in pip 26.0)", r.PipVersion))
	}
	pySafe := s.AgentHost
	if s.PythonSafePath != nil {
		pySafe = *s.PythonSafePath
	}
	if pySafe {
		if r.PythonVersion == nil {
			out = append(out, "PYTHONSAFEPATH: python3 is not installed, so python_safe_path could not be verified")
		} else if r.PythonVersion.Less(policy.MustVersion("3.11")) {
			out = append(out, fmt.Sprintf("PYTHONSAFEPATH: python %s ignores it (needs 3.11+)", r.PythonVersion))
		}
	}
	return out
}
