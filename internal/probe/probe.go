//go:build linux || darwin

// Package probe detects installed package managers, their versions, and the
// invoking user's XDG/tool config directories for the user half of sch.
//
// Security invariant (rule 1.4, decision 1): root MUST NEVER call this
// package. Run() checks os.Geteuid() == 0 and returns an empty Result without
// reading any environment variable, inspecting any path, or starting any
// process. Every child process Run() starts for a non-root user runs in "/"
// with a freshly built minimal environment (no caller NPM_CONFIG_*, PREFIX,
// DESTDIR, NODE_OPTIONS, or relative PATH entries) and a bounded timeout and
// stdout cap.
package probe

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

const (
	toolTimeout = 5 * time.Second
	maxOutput   = 64 << 10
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

// Run probes the host as the invoking non-root user. When euid == 0 it returns
// an empty Result immediately (decision 1, rule 1.4).
func Run(home string) Result {
	if os.Geteuid() == 0 {
		return Result{}
	}
	env := readUserEnv()
	if env == nil {
		return Result{}
	}
	return runWith(home, os.Geteuid(), env, nil)
}

// readUserEnv is the single place allowed to read the invoking user's
// environment. It refuses to read anything when euid == 0.
func readUserEnv() map[string]string {
	if os.Geteuid() == 0 {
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

// runWith performs probing against an explicit home, uid, env map, and
// optional override for system search directories (nil uses standard Linux/macOS
// system locations).
func runWith(home string, uid int, env map[string]string, sysOverride *sysDirs) Result {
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
	res.HasEtcXDG = isDir(sysOverride.etcXDG)
	if home != "" {
		res.HasDotComposer = isDir(filepath.Join(home, ".composer"))
		res.HasConfigComposer = isDir(filepath.Join(home, ".config", "composer"))
	}

	// Build safe PATH (absolute, clean directories only — never "." or relative entries).
	pathDirs := safePathDirs(env["PATH"])
	defaultSearch := append([]string{}, sysOverride.binDirs...)
	if home != "" {
		defaultSearch = append(defaultSearch, filepath.Join(home, ".local", "bin"))
	}
	searchPath := mergeUniqueDirs(defaultSearch, pathDirs)
	childEnv := buildChildEnv(home, searchPath)

	// 1. npm (tasks/npm_versions.yml + ucf_npm_global).
	probeNpm(&res, home, uid, env, sysOverride, searchPath, childEnv)

	// 2. pnpm (tasks/pnpm.yml).
	pnpmCandidates := append([]string{}, joinEach(sysOverride.pnpmDirs, "pnpm")...)
	if home != "" {
		pnpmCandidates = append(pnpmCandidates, filepath.Join(home, ".local", "share", "pnpm", "pnpm"))
	}
	if bin := firstExec(pnpmCandidates, "pnpm", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.PnpmVersion = parseSemverPtr(out)
		}
	}

	// 3. yarn (tasks/yarn.yml).
	if bin := lookPath("yarn", searchPath); bin != "" {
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
	if bin := firstExec(bunCandidates, "bun", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.BunVersion = parseSemverPtr(firstLine(out))
		}
	}

	// 5. composer (tasks/composer.yml: --no-ansi --no-plugins in "/").
	if bin := lookPath("composer", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version", "--no-ansi", "--no-plugins"); ok {
			res.ComposerVersion = parseComposerVersion(out)
		}
	}

	// 6. poetry (tasks/pip.yml).
	if bin := lookPath("poetry", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.PoetryVersion = parseSemverPtr(out)
		}
	}

	// 7. bundler (tasks/bundler.yml).
	if bin := lookPath("bundle", searchPath); bin != "" {
		if out, ok := runTool(bin, childEnv, "--version"); ok {
			res.BundlerVersion = parseSemverPtr(out)
		}
	}

	// 8. python3 + pip (tasks/pip.yml).
	if bin := lookPath("python3", searchPath); bin != "" {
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
	res.HasUV = firstExec(uvCandidates, "uv", searchPath) != ""

	// 10. Maven, Gradle, NuGet tool gates (tasks/{maven,gradle,nuget}.yml).
	javaBin := lookPath("java", searchPath)
	if javaBin == "" {
		if jh := cleanAbsEnv(env["JAVA_HOME"]); jh != "" {
			cand := filepath.Join(jh, "bin", "java")
			if isExecutable(cand) {
				javaBin = cand
			}
		}
	}
	res.HasMaven = lookPath("mvn", searchPath) != "" || javaBin != ""
	res.HasGradle = lookPath("gradle", searchPath) != "" || javaBin != ""
	res.HasDotnet = lookPath("dotnet", searchPath) != ""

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

func probeNpm(res *Result, home string, uid int, env map[string]string, sys *sysDirs, searchPath, childEnv []string) {
	// Canonical order matching tasks/npm_versions.yml:19-25.
	var candidates []string
	candidates = append(candidates, sys.npmBins...)
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".volta", "bin", "npm"),
			filepath.Join(home, ".asdf", "shims", "npm"),
			filepath.Join(home, ".nodenv", "shims", "npm"),
		)
		candidates = append(candidates, globSorted(filepath.Join(home, ".nvm", "versions", "node", "*", "bin", "npm"))...)
		fnmDir := cleanAbsEnv(env["FNM_DIR"])
		if fnmDir == "" {
			fnmDir = filepath.Join(home, ".local", "share", "fnm")
		}
		candidates = append(candidates, globSorted(filepath.Join(fnmDir, "node-versions", "*", "installation", "bin", "npm"))...)
		candidates = append(candidates, globSorted(filepath.Join(home, ".local", "share", "fnm", "node-versions", "*", "installation", "bin", "npm"))...)
		candidates = append(candidates, globSorted(filepath.Join(home, ".fnm", "node-versions", "*", "installation", "bin", "npm"))...)
	}
	first := firstExec(candidates, "npm", searchPath)
	if first == "" {
		return
	}
	var lines []string
	out, ok := runTool(first, childEnv, "--version")
	if !ok {
		res.NpmVersionLines = []string{"-"}
		res.NpmVersions = policy.NpmVersionsFromProbe(res.NpmVersionLines)
		return
	}
	v, vs, vok := extractSemver(firstLine(out))
	if !vok {
		res.NpmVersionLines = []string{"-"}
		res.NpmVersions = policy.NpmVersionsFromProbe(res.NpmVersionLines)
		return
	}
	lines = append(lines, vs)
	res.NpmVersion = &v

	// Check remaining system npms.
	for _, p := range sys.npmBins {
		if p != first && isExecutable(p) {
			if o, ok := runTool(p, childEnv, "--version"); ok {
				if _, s, ok := extractSemver(firstLine(o)); ok {
					lines = append(lines, s)
				}
			}
		}
	}

	// Read package.json versions of manager-installed npms without executing them
	// (tasks/npm_versions.yml:38-51).
	for _, pattern := range npmPackageJSONGlobs(home, env, sys) {
		for _, f := range globSorted(pattern) {
			if data, err := readSmallFile(f, maxOutput); err == nil {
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
		gpath := lastNonEmptyLine(gout)
		if gpath != "" && gpath != "/etc/npmrc" && isCleanAbsPath(gpath) {
			res.NpmGlobalConfig = gpath
			res.NpmGlobalIsUser = isUserOwnedPath(gpath, home, uid)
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

func isUserOwnedPath(p, home string, uid int) bool {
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
	for !isDir(d) && d != "/" {
		next := filepath.Dir(d)
		if next == d {
			break
		}
		d = next
	}
	fi, err := os.Stat(d)
	if err != nil {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid) == uid
	}
	return false
}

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
		"npm_config_userconfig=/dev/null",
		"npm_config_logs_max=0",
		"npm_config_cache=/dev/null/x",
		"npm_config_update_notifier=false",
		"NODE_DISABLE_COMPILE_CACHE=1",
		"RUSTUP_AUTO_INSTALL=0",
	}
	if home != "" {
		env = append(env, "HOME="+home)
	}
	return env
}

// runTool executes bin at an explicit absolute path in "/" with childEnv and
// bounded time and output size.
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
	if err := cmd.Run(); err != nil {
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

func isDir(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func isExecutable(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

func lookPath(name string, dirs []string) string {
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if isExecutable(p) {
			return p
		}
	}
	return ""
}

func firstExec(candidates []string, fallbackName string, pathDirs []string) string {
	for _, p := range candidates {
		if isExecutable(p) {
			return p
		}
	}
	if fallbackName != "" {
		return lookPath(fallbackName, pathDirs)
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

func globSorted(pattern string) []string {
	ms, err := filepath.Glob(pattern)
	if err != nil {
		return nil
	}
	slices.Sort(ms)
	return ms
}

func readSmallFile(path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, io.EOF
	}
	return os.ReadFile(path)
}

var (
	semverRe      = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`)
	majorMinorRe  = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	composerVerRe = regexp.MustCompile(`^Composer (?:version )?([0-9]+\.[0-9]+\.[0-9]+)`)
	pkgJSONVerRe  = regexp.MustCompile(`(?m)^[ \t]*"version"[ \t]*:[ \t]*"([0-9]+\.[0-9]+\.[0-9]+)`)
)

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

// extractSemver strips pre-release/build suffixes (decision 16) and parses the
// first X.Y.Z component via policy.ParseVersion.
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
