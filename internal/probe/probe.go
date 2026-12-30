//go:build linux || darwin || windows

// Package probe detects installed package managers, their versions, and the
// invoking user's XDG/tool config directories for the user half of sch.
//
// Security invariant (rules 1.1, 1.4, decision 1): root MUST NEVER call this
// package. Run() checks unix.Geteuid() == 0 and returns an empty Result without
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
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

const (
	maxOutput = 64 << 10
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
	// ScriptBlockWhy names what keeps sch's script block in ~/.npmrc and in the
	// login variable, "" for nothing (decision 83): an npm before 12, a pnpm
	// before 10, one whose version is not known, or a file with such a block of
	// somebody else. ScriptBlockRewritten is a file whose block sch takes for its
	// own, though its marks are gone. ScriptBlockEnv: the session has the variable.
	ScriptBlockWhy       string
	ScriptBlockRewritten string
	ScriptBlockEnv       bool
	YarnVersion          *policy.Version
	YarnWithheld         bool
	DiscoveryWithheld    bool
	OfWindows            []string // notes on tools that WSL takes from Windows
	BunVersion           *policy.Version
	ComposerVersion      *policy.Version
	ComposerLegacyHome   bool
	ComposerUnknown      bool // found, but not a tested build
	BundlerVersion       *policy.Version
	DenoVersion          *policy.Version // asked only for the wrappers

	// Set when a variable names the one settings file that the tool reads
	// for the account.
	PipConfigFile bool
	UVConfigFile  bool

	// Executable names only. Python may have pip without a pip launcher.
	PipCandidate bool
	HasPoetry    bool
	HasUV        bool

	// Why the person's own file has to say a wait as a date, "" if a relative
	// one will do (decision 82). They say something only when Probed is set.
	UVDateOnly  string
	PipDateOnly string
	HasMaven    bool
	HasGradle   bool
	HasDotnet   bool

	// npm's resolved globalconfig path (when npm is found and globalconfig is
	// a clean absolute path other than /etc/npmrc).
	NpmGlobalConfig string
	NpmGlobalIsUser bool // true when user-owned / under home; false when root-owned

	// User config environment directories (clean absolute paths, "" if unset/invalid).
	XDGConfigHome     string
	XDGDataHome       string // as the session has it
	HasXDGEnv         bool
	HasEtcXDG         bool
	CargoHome         string
	DotnetCLIHome     string
	GradleUserHome    string
	ComposerHome      string
	HasDotComposer    bool
	Places            Places // on Windows
	HasConfigComposer bool
}

// Places are the folders in which the tools of an account keep their settings
// on Windows, "" for one that sch cannot use, such as one on another machine.
type Places struct {
	Home                                       string // of npm, Bundler and RubyGems, where HOME names another one
	Pnpm, Pip, Poetry, UV, Go, Composer, NuGet string
	HomeAway                                   string   // HOME, where it names no folder on a drive
	Far                                        []string // other variables that name a folder of settings on no drive
}

// Facts converts the probed tool versions into render.Facts with the given UTC instant.
func (r Result) Facts(now time.Time) render.Facts {
	return render.Facts{
		Now:         now.UTC(),
		NpmVersions: r.NpmVersions,
		Yarn:        r.YarnVersion,
		Bun:         r.BunVersion,
		Composer:    r.ComposerVersion,
		Pnpm:        r.PnpmVersion,

		KeepScriptBlock: r.ScriptBlockWhy != "",
	}
}

// Run probes the host as the invoking non-root user, judging every directory,
// file, and executable through r under pol. When euid == 0 or r == nil it
// returns an empty Result immediately (decision 1, rule 1.4).
func Run(r *trust.Resolver, pol trust.Policy, home string) Result {
	if unix.Geteuid() == 0 || r == nil {
		return Result{}
	}
	env := UserEnv()
	if env == nil {
		return Result{}
	}
	if raw, ok := env["PATH"]; ok {
		env["PATH"] = wrapper.Unwrapped(raw, home)
	}
	return runWith(r, pol, home, UserWorkDir(), unix.Geteuid(), env, nil)
}

// UserWorkDir is shared by verification and discovery. Neither root
// path may consult the caller's working directory.
func UserWorkDir() string {
	if unix.Geteuid() == 0 {
		return ""
	}
	wd, _ := os.Getwd()
	return unix.FromNative(wd)
}

// readUserEnv is the single place allowed to read the invoking user's
// environment. It refuses to read anything when euid == 0.
func readUserEnv() map[string]string {
	if unix.Geteuid() == 0 {
		return nil
	}
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

// runWith performs probing against an explicit resolver, policy, home, uid,
// env map, and optional override for system search directories (nil uses
// standard Linux/macOS system locations).
func runWith(r *trust.Resolver, pol trust.Policy, home, wd string, uid int, env map[string]string, sysOverride *sysDirs) Result {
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
	res.XDGDataHome = env["XDG_DATA_HOME"]
	res.CargoHome = cleanAbsEnv(env["CARGO_HOME"])
	res.DotnetCLIHome = cleanAbsEnv(env["DOTNET_CLI_HOME"])
	res.GradleUserHome = cleanAbsEnv(env["GRADLE_USER_HOME"])
	res.ComposerHome = cleanAbsEnv(env["COMPOSER_HOME"])
	res.PipConfigFile, res.UVConfigFile = env["PIP_CONFIG_FILE"] != "", env["UV_CONFIG_FILE"] != ""
	for k, v := range env {
		if strings.HasPrefix(k, "XDG_") && v != "" {
			res.HasXDGEnv = true
			break
		}
	}
	res.Places = PlacesOf(home, env)
	res.HasEtcXDG = isTrustedDir(r, pol, sysOverride.etcXDG)
	if home != "" {
		res.HasDotComposer = isTrustedDir(r, pol, filepath.Join(home, ".composer"))
		res.HasConfigComposer = isTrustedDir(r, pol, filepath.Join(home, ".config", "composer"))
	}

	search, searchPath, childEnv := newToolSearch(r, pol, rootHost, home, wd, env, sysOverride)

	// 1. npm (tasks/npm_versions.yml + ucf_npm_global).
	search.probeNpm(&res, home, uid, env, sysOverride, searchPath, childEnv)

	// 2. pnpm (tasks/pnpm.yml).
	pnpmCandidates := append([]string{}, joinEach(sysOverride.pnpmDirs, "pnpm")...)
	if home != "" {
		pnpmCandidates = append(pnpmCandidates, filepath.Join(home, ".local", "share", "pnpm", "pnpm"))
	}
	if bin := search.firstExec(pnpmCandidates, "pnpm", searchPath); bin != "" {
		if out, ok := search.query("pnpm", bin, PnpmProbeEnv(childEnv), "--version"); ok {
			res.PnpmVersion = parseSemverPtr(out)
			search.asked[bin] = exactVersion(headLine(out))
		}
	}
	// What sch does not run says its version in its package.json.
	if len(res.NpmVersionLines) == 0 {
		if res.NpmVersions = search.readVersions("npm", home, env, sysOverride, childEnv); len(res.NpmVersions) > 0 {
			res.NpmVersion = &res.NpmVersions[0]
		}
	}
	if res.PnpmVersion == nil {
		if vs := search.readVersions("pnpm", home, env, sysOverride, PnpmProbeEnv(childEnv)); len(vs) > 0 {
			res.PnpmVersion = &vs[0]
		}
	}
	if res.ScriptBlockWhy = search.blockWhy("npm", home, env, sysOverride, childEnv); res.ScriptBlockWhy == "" {
		res.ScriptBlockWhy = search.blockWhy("pnpm", home, env, sysOverride, PnpmProbeEnv(childEnv))
	}
	if res.ScriptBlockWhy == "" {
		res.ScriptBlockWhy, res.ScriptBlockRewritten = search.ownBlockWhy(&res, home, env, sysOverride, childEnv)
	}
	for k, v := range env {
		on := !slices.Contains([]string{"", "0", "false", "null"}, strings.ToLower(strings.TrimSpace(v)))
		if on && strings.EqualFold(k, "npm_config_ignore_scripts") {
			res.ScriptBlockEnv = true
		}
	}

	// 3. yarn (tasks/yarn.yml).
	if bin := search.lookPath("yarn", searchPath); bin != "" {
		if env, startup := YarnProbeEnv(r, pol, home, "", childEnv, nil); startup == nil {
			res.YarnWithheld = true
		} else if out, ok := search.query("yarn", bin, env, "--version"); ok {
			res.YarnVersion = parseSemverPtr(firstLine(out))
		}
	}

	// 4. bun (tasks/bun.yml).
	var bunCandidates []string
	if home != "" {
		bunCandidates = append(bunCandidates, filepath.Join(home, ".bun", "bin", "bun"))
	}
	bunCandidates = append(bunCandidates, joinEach(sysOverride.pnpmDirs, "bun")...)
	if bin := search.firstExec(bunCandidates, "bun", searchPath); bin != "" {
		if out, ok := search.query("bun", bin, childEnv, "--version"); ok {
			res.BunVersion = parseSemverPtr(firstLine(out))
		}
	}

	// 5. Identify the installed build without starting Composer or PHP.
	build, unknown := search.composer(mergeUniqueDirs(absPathEntries(env["PATH"]), searchPath))
	res.ComposerVersion, res.ComposerUnknown = build.Version, unknown
	res.ComposerLegacyHome = build.LegacyHome

	// 6. bundler (tasks/bundler.yml).
	if bin := search.lookPath("bundle", searchPath); bin != "" {
		if out, ok := search.query("bundle", bin, childEnv, "--version"); ok {
			res.BundlerVersion = parseSemverPtr(out)
		}
	}

	// Deno's version decides on the flags of its wrapper. An older package of npm
	// starts it with a Node that sch may not run, but says its version.
	if bin := search.lookPath("deno", searchPath); bin != "" {
		if out, ok := search.query("deno", bin, append(slices.Clone(childEnv), "DENO_NO_UPDATE_CHECK=1"), "--version"); ok {
			res.DenoVersion = parseSemverPtr(firstLine(out))
		}
		search.asked[bin] = res.DenoVersion
	}
	for _, dir := range absPathEntries(env["PATH"]) {
		if p := filepath.Join(dir, "deno"); search.there(p) {
			if first := search.quiet().resolveUserExec(p); first == "" || search.asked[first] == nil {
				res.DenoVersion, _ = search.versionOf("deno", p, childEnv)
			}
			break // the one that a shell starts
		}
	}

	// 7. uv (tasks/uv.yml).
	// Any copy counts, also one in a folder where sch runs nothing: an older uv
	// there refuses the wait, and the note names it.
	uvDirs := mergeUniqueDirs(mergeUniqueDirs(sysOverride.pnpmDirs, DefaultSearchDirs(home)), absPathEntries(env["PATH"]))
	uvDirs = mergeUniqueDirs(uvDirs, uvOfTools(rootHost, home, env))
	if res.HasUV = onPath(r, "uv", uvDirs); res.HasUV {
		res.UVDateOnly = search.uvDateOnly(uvDirs, childEnv)
	}

	// 8. Maven, Gradle and NuGet: v2's role gates (tasks/maven.yml and
	// tasks/gradle.yml: the tool or java found by `command -v`, or an
	// executable $JAVA_HOME/bin/java; tasks/nuget.yml: `which dotnet`). They
	// decide only whether a per-user file is written, so the tool is looked
	// for in every absolute PATH entry as the kernel resolves it ("..", links)
	// and in the fixed search directories, whoever else could write them, and
	// nothing is run (decision 68).
	gateDirs := mergeUniqueDirs(fixedDirs(sysOverride, home), absPathEntries(env["PATH"]))
	java := onPath(r, "java", gateDirs) || javaHomeJava(r, env)
	res.HasMaven = onPath(r, "mvn", gateDirs) || java
	res.HasGradle = onPath(r, "gradle", gateDirs) || java
	res.HasDotnet = onPath(r, "dotnet", gateDirs)

	// Even a version query can start Python with installed startup hooks.
	// No Python version or capability affects rendering. Use presence only
	// to scope the requirements shown in the notes, never to infer support.
	res.PipCandidate = onPath(r, "python3", gateDirs) || onPath(r, "pip", gateDirs) || onPath(r, "pip3", gateDirs)
	res.HasPoetry = onPath(r, "poetry", gateDirs)
	res.PipDateOnly = pipDateOnly(r, rootHost, home, env, gateDirs)

	res.DiscoveryWithheld = search.withheld
	res.OfWindows = copiesOfWindows(r, env["PATH"])
	return res
}

type sysDirs struct {
	etcXDG      string
	binDirs     []string // PATH fallback order
	npmBins     []string // /usr/bin/npm, /usr/local/bin/npm (v2 npm_versions.yml order)
	pnpmDirs    []string // /usr/local/bin, /usr/bin
	nPrefixRoot string   // /usr/local
}

func (search *toolSearch) probeNpm(res *Result, home string, uid int, env map[string]string, sys *sysDirs, searchPath, childEnv []string) {
	r, pol, rootHost := search.r, search.pol, search.rootHost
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
	first := search.firstExec(candidates, "npm", searchPath)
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
	out, ok := search.query("npm", first, childEnv, "--version")
	l := headLine(out)
	if !ok || !npmVersionGlobRe.MatchString(l) {
		res.NpmVersionLines = []string{"-"}
		res.NpmVersions = policy.NpmVersionsFromProbe(res.NpmVersionLines)
		return
	}
	lines = append(lines, l)
	search.npm = first
	search.asked[first] = exactVersion(l)
	if t := strings.TrimSpace(out); npmExactRe.MatchString(t) {
		if v, err := policy.ParseVersion(t); err == nil {
			res.NpmVersion = &v
		}
	}

	// Check remaining system npms, and the one that the person starts: it can
	// lie in a folder that is not among the candidates.
	others := []string{first}
	for _, p := range sys.npmBins {
		others = append(others, search.resolveUserExec(p))
	}
	others = append(others, search.lookPath("npm", absPathEntries(env["PATH"])))
	for i, bin := range others {
		if i > 0 && bin != "" && !slices.Contains(others[:i], bin) {
			if o, ok := search.query("npm", bin, childEnv, "--version"); ok {
				lines = append(lines, headLine(o))
				search.asked[bin] = exactVersion(headLine(o))
			}
		}
	}

	// Read package.json versions of manager-installed npms without executing them
	// (tasks/npm_versions.yml:38-51).
	for _, pattern := range packageJSONGlobs("npm", home, env, sys) {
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
	if gout, ok := search.query("npm", first, childEnv, "config", "get", "globalconfig"); ok {
		gpath := cleanAbsEnv(lastNonEmptyLine(gout))
		if gpath != "" && gpath != "/etc/npmrc" {
			res.NpmGlobalConfig = gpath
			res.NpmGlobalIsUser = isUserOwnedPath(r, pol, gpath, home, uid)
		}
	}
}

// packageJSONGlobs are the places of an npm, or of a pnpm that npm installed for
// the account, in the folders of the version managers.
func packageJSONGlobs(tool, home string, env map[string]string, sys *sysDirs) []string {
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
			filepath.Join(nvmDir, "versions", "node", "*", "lib", "node_modules", tool, "package.json"),
			filepath.Join(fnmDir, "node-versions", "*", "installation", "lib", "node_modules", tool, "package.json"),
			filepath.Join(home, ".local", "share", "fnm", "node-versions", "*", "installation", "lib", "node_modules", tool, "package.json"),
			filepath.Join(home, ".fnm", "node-versions", "*", "installation", "lib", "node_modules", tool, "package.json"),
			filepath.Join(home, "Library", "Application Support", "fnm", "node-versions", "*", "installation", "lib", "node_modules", tool, "package.json"),
			filepath.Join(voltaHome, "tools", "image", tool, "*", "package.json"),
			filepath.Join(voltaHome, "tools", "image", "node", "*", "lib", "node_modules", tool, "package.json"),
			filepath.Join(asdfDir, "installs", "nodejs", "*", "lib", "node_modules", tool, "package.json"),
			filepath.Join(nodenvRoot, "versions", "*", "lib", "node_modules", tool, "package.json"),
			filepath.Join(miseDir, "installs", "node", "*", "lib", "node_modules", tool, "package.json"),
		)
	}
	nPrefix := cleanAbsEnv(env["N_PREFIX"])
	if nPrefix == "" {
		nPrefix = sys.nPrefixRoot
	}
	if nPrefix != "" {
		globs = append(globs, filepath.Join(nPrefix, "n", "versions", "node", "*", "lib", "node_modules", tool, "package.json"))
	}
	return append(globs, moreGlobs(tool, home, env)...)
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

// buildChildEnv supplies the common environment. PYTHONDONTWRITEBYTECODE
// keeps Python from writing bytecode next to a pip installed under HOME.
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
		"COREPACK_ENABLE_NETWORK=0",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"COMPOSER_DISABLE_NETWORK=1",
		"DO_NOT_TRACK=1",
	}
	if home != "" && !onWindows {
		env = append(env, "HOME="+home)
	}
	return append(env, systemEnv(home)...)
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
	lw := &limitWriter{max: maxOutput}
	var err error
	for _, argv := range [][]string{append([]string{bin}, args...), append([]string{"/bin/sh", bin}, args...)} {
		if err = runProgram(ctx, argv, childEnv, lw); onWindows || !errors.Is(err, syscall.ENOEXEC) || !hostForShell(bin) {
			break
		}
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return "", false
	}
	return toolText(lw.buf.String()), true
}

// ForShell reports whether a file that the kernel does not start is a text for
// a shell. Shells and execvp start such a file with /bin/sh. pnpm 12 is one if
// its own install script was left out. A program for another kind of machine
// has a NUL byte near its start.
func ForShell(r *trust.Resolver, path string) bool {
	p, err := r.Peek(path, 512)
	return err == nil && len(p.Head) > 0 && !bytes.Contains(p.Head, []byte{0})
}

func hostForShell(path string) bool {
	r, err := trust.System()
	if err != nil {
		return false
	}
	defer r.Close()
	return ForShell(r, path)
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
		// A link can resolve to one directory whose name would split
		// into multiple, unchecked entries in a serialized child PATH.
		if SplitsPath(h.HostPath()) {
			h.Close()
			continue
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

// The verifier applies its own session selection. Discovery also
// checks fixed paths outside PATH, such as version-manager installations.
// fixedDirs are the search directories that do not come from PATH.
func fixedDirs(sys *sysDirs, home string) []string {
	dirs := append([]string{}, sys.binDirs...)
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".local", "bin"))
	}
	return append(dirs, installDirs(home)...)
}

// newToolSearch prepares the search: the folders to look in, and the
// environment for the tools it asks.
func newToolSearch(r *trust.Resolver, pol trust.Policy, rootHost, home, wd string, env map[string]string, sys *sysDirs) (search *toolSearch, searchPath, childEnv []string) {
	// Build safe PATH: absolute, clean, and trusted under pol (root or uid,
	// never another account or world-writable directory).
	pathDirs := safePathDirs(env["PATH"])
	rawSearch := mergeUniqueDirs(fixedDirs(sys, home), pathDirs)
	search = &toolSearch{r: r, pol: pol, rootHost: rootHost, projects: NewProjectPaths(r, home, wd), path: env["PATH"], asked: map[string]*policy.Version{}, globals: map[string]string{}}
	searchPath, hostPath := filterTrustedDirs(r, pol, rawSearch)
	// Keep discovery's stricter ownership checks. A trusted directory
	// can still be part of a checkout or contain a link to its helper.
	search.untrusted = make(map[string]map[string]bool)
	unsafe := search.projects.UnsafeChildDirs(searchPath, search.trustedHead)
	var childPath []string
	for i, dir := range searchPath {
		if !unsafe[dir] {
			search.childDirs = append(search.childDirs, dir)
			childPath = append(childPath, hostPath[i])
		}
	}
	if len(childPath) == 0 {
		childPath = []string{noDirs} // never restore the default PATH
	}
	childHome := ""
	if home != "" {
		childHome = hostJoin(rootHost, home)
	}
	return search, searchPath, WithPythonUserSite(buildChildEnv(childHome, childPath), env["PYTHONNOUSERSITE"])
}

// RunFunc runs a tool, as RunTool does.
type RunFunc = func(bin string, env []string, args ...string) (string, bool)

type toolSearch struct {
	r         *trust.Resolver
	pol       trust.Policy
	rootHost  string
	projects  *ProjectPaths
	childDirs []string
	untrusted map[string]map[string]bool
	withheld  bool
	path      string                     // the session's PATH
	asked     map[string]*policy.Version // each npm and pnpm asked, nil for no clear answer
	run       RunFunc                    // nil: runTool
	npm       string                     // the npm that answered, as a path of the host
	pnpm10    bool                       // a pnpm before 11 is there
	globals   map[string]string          // npm's folder for global packages, by the npm.cmd and its environment
}

// queryDirs applies the same exclusions to the virtual directories
// used for interpreter checks and the host paths passed to the child.
// A shim may hand off to another copy of its own command.
func (search *toolSearch) queryDirs(name string, dirs []string) []string {
	skip := search.untrusted[name]
	if len(skip) == 0 {
		return dirs
	}
	if len(dirs) != len(search.childDirs) {
		return nil
	}
	var kept []string
	for i, dir := range search.childDirs {
		if !skip[dir] {
			kept = append(kept, dirs[i])
		}
	}
	return kept
}

func (search *toolSearch) query(name, bin string, env []string, args ...string) (string, bool) {
	if len(search.untrusted[name]) != 0 {
		env = slices.Clone(env)
		for i, entry := range env {
			path, ok := strings.CutPrefix(entry, "PATH=")
			if !ok {
				continue
			}
			kept := search.queryDirs(name, strings.Split(path, ":"))
			if len(kept) == 0 {
				kept = []string{noDirs}
			}
			env[i] = "PATH=" + strings.Join(kept, ":")
		}
	}
	if search.run != nil {
		return search.run(bin, env, args...)
	}
	if name == "npm" {
		if out, ok, done := search.npmOfNode(bin, env, args); done {
			return out, ok
		}
	}
	return runTool(bin, env, args...)
}

// resolveUserExec validates p through the fd-based trust walk under pol and
// returns the executable host path when p is a trusted regular executable.
func (search *toolSearch) resolveUserExec(p string) string {
	for _, f := range programFiles(p) {
		if bin := search.resolveProgram(f); bin != "" {
			return bin
		}
	}
	return ""
}

func (search *toolSearch) resolveProgram(p string) string {
	if !isCleanAbsPath(p) {
		return ""
	}
	h, err := search.r.OpenFile(p, search.pol)
	if err != nil {
		return ""
	}
	info := h.Info()
	defer h.Close()
	host, target := h.HostPath(), h.Path()
	if !info.IsRegular() || !h.Executable() || !search.partsOurs(p, h) {
		return ""
	}
	if projects := search.projects; projects != nil {
		if projects.WorkDir == "" || projects.Contains(filepath.Dir(p)) || projects.Contains(filepath.Dir(target)) ||
			!search.interpreterOK(h, search.queryDirs(programName(p), search.childDirs), 0, make(map[string]bool)) {
			search.withheld = true
			return ""
		}
	}
	// On the real root preserve the symlink path (e.g. volta/venv shims rely on
	// argv[0]); inside a fake-root test use h.HostPath() so an absolute symlink
	// cannot leave the fake root.
	if search.rootHost == "/" {
		return p
	}
	return host
}

func (search *toolSearch) lookPath(name string, dirs []string) string {
	for _, d := range dirs {
		if bin := search.resolveUserExec(filepath.Join(d, name)); bin != "" {
			return bin
		}
	}
	return ""
}

// absPathEntries is raw's absolute entries as they are, ".." and all, in
// order and once each: the entries a shell's PATH search reads from the
// root. Empty and relative entries, which it reads from the working
// directory, are left out (decision 68).
func absPathEntries(raw string) []string {
	var out []string
	for _, e := range strings.Split(raw, ":") {
		e = strings.TrimSuffix(e, OneShell)
		if strings.HasPrefix(e, "/") && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// onPath reports whether a directory in dirs (absolute) holds an executable
// regular file called name, the way a shell's PATH search finds one: the
// path walked as the kernel walks it, links followed whoever owns them, no
// trust rule, nothing opened but the directories walked, and nothing run
// (decision 68).
func onPath(r *trust.Resolver, name string, dirs []string) bool {
	for _, d := range dirs {
		for _, p := range programFiles(strings.TrimSuffix(d, "/") + "/" + name) {
			if _, exec, err := r.Look(p); err == nil && exec {
				return true
			}
		}
	}
	return false
}

// javaHomeJava reports whether $JAVA_HOME/bin/java is executable, as
// tasks/maven.yml's `[ -x "$JAVA_HOME/bin/java" ]` asks, for an absolute
// JAVA_HOME (decision 68).
func javaHomeJava(r *trust.Resolver, env map[string]string) bool {
	jh := env["JAVA_HOME"]
	return strings.HasPrefix(jh, "/") && onPath(r, "java", []string{strings.TrimSuffix(jh, "/") + "/bin"})
}

func (search *toolSearch) firstExec(candidates []string, fallbackName string, pathDirs []string) string {
	for _, p := range candidates {
		if bin := search.resolveUserExec(p); bin != "" {
			return bin
		}
	}
	if fallbackName != "" {
		return search.lookPath(fallbackName, pathDirs)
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
	ms, err := hostGlob(hostJoin(rootHost, pattern))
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

func extractPackageJSONVersion(data []byte) string {
	m := pkgJSONVerRe.FindSubmatch(data)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// dateWhy ends a note on a cutoff that is a date.
func dateWhy(why string) string {
	if why == "--fixed-cutoff" {
		return ". Only the next sch apply --fixed-cutoff moves it. A plain sch apply chooses again between the wait and a date"
	}
	if why != "" {
		why = ", because of " + why
	}
	return ". Only the next sch apply moves it" + why
}

// pnpm10Way: pnpm 10 rebuilds only what its own list names, and says nothing
// about the rest (MEASURED, 10.15.0).
const pnpm10Way = " (for pnpm 10, first write the name into pnpm.onlyBuiltDependencies in package.json)"

// scriptNotes say what keeps sch's script block, and the way to run the script
// of one package (decision 83).
func scriptNotes(r Result) []string {
	var out []string
	has12 := func(v policy.Version) bool { return !v.Less(policy.MustVersion("12.0.0")) }
	new12 := slices.IndexFunc(r.NpmVersions, has12)
	if policy.NpmBlocksScripts(r.NpmVersions) {
		if r.ScriptBlockWhy == "" {
			if f := r.ScriptBlockRewritten; f != "" {
				out = append(out, fmt.Sprintf("npm install scripts: %s has ignore-scripts=true. npm or pnpm has written that file again without comments, and sch takes the line for its own, so the scripts that a project approves run. If you set it yourself, put ignore-scripts=true into ~/.npmrc too", trust.Quote(f)))
			}
			if r.ScriptBlockEnv {
				out = append(out, "npm install scripts: this session has NPM_CONFIG_IGNORE_SCRIPTS=true, with which npm and pnpm 10 do not run the scripts that a project approves either. If it comes from an earlier sch apply, a full sch apply takes it out, and it is gone when you log in again")
			}
			return out
		}
		out = []string{fmt.Sprintf("npm install scripts: sch blocks them all because of %s. npm and pnpm read the same settings, so npm %s does not run the scripts that a project approves either. If a package needs its script, run npm install-scripts approve NAME (only npm 12 needs that) and then npm rebuild NAME --ignore-scripts=false, or pnpm rebuild NAME"+pnpm10Way, r.ScriptBlockWhy, r.NpmVersions[0])}
	}
	if len(r.NpmVersions) == 0 && r.ScriptBlockWhy != "" {
		out = []string{fmt.Sprintf("npm install scripts: sch blocks them all because of %s. If a package needs its script, run npm install-scripts approve NAME (only npm 12 needs that) and then npm rebuild NAME --ignore-scripts=false, or pnpm rebuild NAME"+pnpm10Way, r.ScriptBlockWhy)}
	}
	for _, v := range r.NpmVersions {
		if !has12(v) {
			out = []string{fmt.Sprintf("npm install scripts: npm %s would run all of them, so sch blocks them. If a package needs its script, run npm rebuild NAME --ignore-scripts=false after the install", v)}
			if new12 >= 0 {
				out[0] += fmt.Sprintf(". The block is for npm %s too, because both read ~/.npmrc: there, first approve the package in the project with npm install-scripts approve NAME", r.NpmVersions[new12])
			}
			break
		}
	}
	var also, how []string
	if v := r.PnpmVersion; v != nil && !v.Less(policy.MustVersion("10.0.0")) && v.Less(policy.MustVersion("11.0.0")) {
		also, how = append(also, fmt.Sprintf("pnpm %s", r.PnpmVersion)), append(how, "pnpm rebuild")
	}
	if r.BunVersion != nil {
		also = append(also, fmt.Sprintf("bun %s", r.BunVersion))
		how = append(how, "NPM_CONFIG_IGNORE_SCRIPTS=false bun install --force (with bun 1.4.5 or newer)")
	}
	if len(also) > 0 {
		why := ""
		if len(r.NpmVersions) == 0 && r.ScriptBlockWhy == "" {
			why = "sch knows no npm version here, so npm's script block stays. "
		}
		out = append(out, why+"npm's script block can reach "+strings.Join(also, " and ")+" too, which then does not run the scripts that a project approves. To run these after the install: "+strings.Join(how, ", or "))
	}
	return out
}

// SkippedProtections returns secret-safe notes on known limitations and
// version requirements that discovery deliberately leaves unchecked.
func SkippedProtections(s render.Settings, r Result) []string {
	var out []string
	if d := render.DoublyExempt(s); len(d) > 0 && s.PnpmAllowlistConflictAction == "warn" {
		out = append(out, fmt.Sprintf("pnpm allowlist conflict (warn mode): %s exempt from both build-script blocking and age gate", strings.Join(d, ", ")))
	}
	if !r.Probed {
		return out
	}
	out = append(out, r.OfWindows...)
	if r.DiscoveryWithheld {
		out = append(out, "Tool discovery skipped a program because its path, ownership or interpreter could not be confirmed")
	}
	if r.NpmVersion != nil && r.NpmVersion.Less(policy.MustVersion("11.10.0")) {
		if policy.NpmWritesMinReleaseAge(r.NpmVersions) {
			out = append(out, fmt.Sprintf("npm publish-age gate: npm %s does not implement min-release-age (needs 11.10.0+; key is written and activates on upgrade)", r.NpmVersion))
		} else {
			out = append(out, fmt.Sprintf("npm publish-age gate: npm %s does not implement min-release-age and warns on unknown keys (11.2.0..11.9.0), so sch left the key out. In the system files, which count for every account, it stays only if an earlier apply wrote it. Run sch apply again after you update npm", r.NpmVersion))
		}
	}
	if s.Decisions.ToolApprovals {
		out = append(out, scriptNotes(r)...)
	}
	if r.PnpmVersion != nil && r.PnpmVersion.Less(policy.MustVersion("11.0.0")) && !s.Decisions.PnpmRCBlockExoticSubdeps {
		out = append(out, fmt.Sprintf("pnpm exotic-dependency blocking: pnpm %s does not read config.yaml (blockExoticSubdeps requires pnpm >= 11, or pass --pnpm-block-exotic-subdeps for pnpm 10.26+)", r.PnpmVersion))
	}
	if r.YarnWithheld {
		out = append(out, "Yarn version not checked: review startup files for path selection, plugins or injected settings")
	}
	if r.YarnVersion != nil {
		if r.YarnVersion.Less(policy.MustVersion("2.0.0")) {
			out = append(out, fmt.Sprintf("Yarn hardening: yarn %s is Yarn Classic and does not enforce the modern script or age settings", r.YarnVersion))
		} else if !policy.YarnTakesAgeGate(r.YarnVersion) {
			out = append(out, fmt.Sprintf("Yarn publish-age gate: yarn %s has none (needs 4.10.0+), and it refuses every command with a key that it does not know. Key omitted. In root's own .yarnrc.yml it stays only if an earlier apply wrote it", r.YarnVersion))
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
	if r.ComposerUnknown {
		out = append(out, "Composer version unconfirmed (unrecognized build or wrapper). Version-specific audit settings cannot be selected. Composer was not run.")
	}
	if r.ComposerVersion != nil {
		if r.ComposerVersion.Less(policy.MustVersion("2.7.0")) {
			out = append(out, fmt.Sprintf("Composer audit blocking: Composer %s has no audit config (added in 2.7.0)", r.ComposerVersion))
		} else if r.ComposerVersion.Less(policy.MustVersion("2.9.0")) {
			out = append(out, fmt.Sprintf("Composer audit blocking: Composer %s lacks audit.block-insecure (added in 2.9.0)", r.ComposerVersion))
		}
		if r.ComposerVersion.Less(policy.MustVersion("2.8.6")) {
			out = append(out, fmt.Sprintf("COMPOSER_SKIP_SCRIPTS: Composer %s ignores it (honoured from 2.8.6+)", r.ComposerVersion))
		}
		if r.ComposerVersion.Less(policy.MustVersion("2.11.0")) {
			out = append(out, fmt.Sprintf("Composer publish-age gate: Composer %s ignores config.policy.cooldown (added in 2.11.0; key written and activates on upgrade)", r.ComposerVersion))
		}
	}
	if r.HasPoetry {
		out = append(out, "Poetry publish-age gate requires Poetry 2.4.0+ (version not checked)")
	}
	if r.BundlerVersion != nil && r.BundlerVersion.Less(policy.MustVersion("4.0.13")) {
		out = append(out, fmt.Sprintf("Bundler publish-age gate: Bundler %s ignores BUNDLE_COOLDOWN (added in 4.0.13)", r.BundlerVersion))
	}
	if s.PipAgeGate && r.PipCandidate {
		if s.Decisions.PipRelative {
			out = append(out, "The pip native age gate for a wait in days requires pip 26.1+ (support not checked). pip before 26.0 ignores it, and pip 26.0 stops with an error: then run sch apply --fixed-cutoff")
		} else {
			out = append(out, "The pip native age gate for a fixed date requires pip 26.0+ (support not checked)"+dateWhy(r.PipDateOnly))
		}
		if !s.PipOnlyBinary {
			out = append(out, "A pip before 26.0 has no protection from sch: it does not know the wait, and it may build packages from source, which runs their code. "+
				pythonCmd+" -m pip --version shows the version. sch apply --block-source-builds refuses such packages")
		}
	}
	if r.HasUV && !s.Decisions.UVRelative {
		out = append(out, "The uv age gate is a fixed date"+dateWhy(r.UVDateOnly))
	} else if r.Probed && !r.HasUV {
		out = append(out, "sch finds no uv, so the uv age gate is a fixed date. Run sch apply again after you install uv")
	}
	pySafe := s.AgentHost
	if s.PythonSafePath != nil {
		pySafe = *s.PythonSafePath
	}
	if pySafe {
		out = append(out, "PYTHONSAFEPATH requires Python 3.11+ (version not checked)")
	}
	return out
}
