//go:build linux || darwin

package verify

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

const (
	defaultAgeHours  = 48
	staleGraceHours  = 24
	maxConfigBytes   = 256 << 10
	maxNodeModScan   = 2000
	UserRecordSubdir = "supply-chain-hardening"
)

// Options configures a single sch verify evaluation.
type Options struct {
	Resolver        *trust.Resolver
	Allow           root.Allowlist
	Policy          trust.Policy
	EUID            int
	Home            string
	JVMHome         string
	GoEnvPath       string
	WorkDir         string
	Hostname        string
	Now             time.Time
	Surface         string // "role" (default) or "ci"
	ApplyRun        bool
	ReleaseAgeHours int // >0 overrides recorded intent window

	// Non-root test injection hooks. Ignored when EUID == 0 or os.Geteuid() == 0.
	Env       map[string]string
	RunToolFn func(bin string, childEnv []string, args ...string) (string, bool)
}

// context bundles resolved, immutable state for one verify pass.
type runCtx struct {
	opts         Options
	isRoot       bool
	rootHost     string
	env          map[string]string
	runTool      func(bin string, childEnv []string, args ...string) (string, bool)
	callerPath   []string
	searchPath   []string
	hostPath     []string
	childEnv     []string
	xdg          string
	wantHours    int
	sysRec       root.Record
	hasSysRec    bool
	sysRecErr    error
	userRec      root.Record
	hasUserRec   bool
	userRecErr   error
	intent       *root.Intent
	homeOnly     bool
	wantPodman   bool
	wantWrappers bool
	wantEnvLayer bool
	wantPnpmRC   bool
	wantPySafe   bool
	checkedTools map[string]string // tool -> virtual path graded
	report       *Report
	skipWorkdir  bool
	foundGradle  bool
	foundMaven   bool
}

// UserRecordPath returns the per-user record.json path under xdg.
func UserRecordPath(xdg string) string {
	return filepath.Join(xdg, UserRecordSubdir, root.RecordName)
}

// Run evaluates host and user protections and returns a complete Report.
// When opts.EUID == 0 (or real os.Geteuid() == 0 when opts.Env/RunToolFn are
// unset), Run executes zero subprocesses, reads zero caller env vars, and reads
// zero paths outside allowlisted root locations.
func Run(opts Options) Report {
	surface := opts.Surface
	if surface != "ci" {
		surface = "role"
	}
	scope := "on this host"
	if surface == "ci" {
		scope = "in this job"
	} else if h := sanitizeText(opts.Hostname); h != "" && opts.EUID != 0 {
		scope = "on " + h
	}
	now := opts.Now
	gen := ""
	if !now.IsZero() {
		gen = now.UTC().Format(time.RFC3339)
	}
	rep := Report{
		Surface:   surface,
		Scope:     scope,
		Generated: gen,
	}
	if opts.Resolver == nil {
		rep.add(StatusGAP, EvidencePresent, "hardening verifier", "internal error: nil trust resolver", rowMeta{class: ClassConfig, skipTools: true})
		rep.Result = ComputeResult(rep.Rows, rep.meta)
		return rep
	}
	if len(opts.Allow.Rules) == 0 {
		opts.Allow = root.DefaultAllowlist()
	}

	// Hard root gate (decision 1, rule 1.4): real root never reads caller env
	// or execs external binaries. Tests may simulate non-root with EUID != 0
	// and explicit Env + RunToolFn.
	isRoot := opts.EUID == 0
	if !isRoot && os.Geteuid() == 0 && opts.Env == nil && opts.RunToolFn == nil {
		isRoot = true
	}

	c := &runCtx{
		opts:         opts,
		isRoot:       isRoot,
		checkedTools: map[string]string{},
		report:       &rep,
	}

	if rh, err := opts.Resolver.OpenDir("/", opts.Policy); err == nil {
		c.rootHost = rh.HostPath()
		rh.Close()
	}

	if isRoot {
		c.env = nil
		c.runTool = func(string, []string, ...string) (string, bool) { return "", false }
		c.skipWorkdir = true
	} else {
		if opts.Env != nil {
			c.env = opts.Env
		} else {
			c.env = probe.UserEnv()
		}
		if c.env == nil {
			c.env = map[string]string{}
		}
		if opts.RunToolFn != nil {
			c.runTool = opts.RunToolFn
		} else {
			c.runTool = probe.RunTool
		}
		c.xdg = c.resolveXDG()
		rawCaller := probe.SafePathDirs(c.env["PATH"])
		c.callerPath, _ = probe.FilterTrustedDirs(opts.Resolver, opts.Policy, rawCaller)
		merged := probe.MergeUniqueDirs(rawCaller, probe.DefaultSearchDirs(opts.Home))
		c.searchPath, c.hostPath = probe.FilterTrustedDirs(opts.Resolver, opts.Policy, merged)
		childHome := ""
		if opts.Home != "" {
			childHome = hostJoin(c.rootHost, opts.Home)
		}
		var extraEnv []string
		if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
			extraEnv = append(extraEnv, "XDG_CONFIG_HOME="+hostJoin(c.rootHost, x))
		}
		c.childEnv = probe.BuildVerifyEnv(childHome, c.hostPath, extraEnv...)
	}

	c.loadRecords()
	c.checkOutsideIDMapNote()

	if isRoot {
		c.runRootChecks()
	} else {
		c.runUserChecks()
	}

	rep.Result = ComputeResult(rep.Rows, rep.meta)
	return rep
}

func (c *runCtx) resolveXDG() string {
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		return x
	}
	if c.opts.Home == "" {
		return ""
	}
	return filepath.Join(c.opts.Home, ".config")
}

func (c *runCtx) loadRecords() {
	c.sysRec, c.hasSysRec, c.sysRecErr = root.ReadRecord(c.opts.Resolver, c.opts.Allow)
	if !c.isRoot && c.xdg != "" {
		up := UserRecordPath(c.xdg)
		if raw, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, up, 1<<20); err == nil {
			if rec, perr := root.ParseRecord(raw); perr == nil {
				c.userRec = rec
				c.hasUserRec = true
			} else {
				c.userRecErr = perr
			}
		}
	}

	// Prefer the most recent declared intent across system and user records.
	if c.hasSysRec && c.sysRec.Intent != nil {
		cp := *c.sysRec.Intent
		c.intent = &cp
	}
	if c.hasUserRec && c.userRec.Intent != nil {
		if c.intent == nil || c.userRec.Intent.AppliedAt > c.intent.AppliedAt {
			cp := *c.userRec.Intent
			// Preserve system-only switches when both records exist and latest wasn't home-only.
			if c.hasSysRec && c.sysRec.Intent != nil && !cp.HomeOnly {
				cp.EnvLayer = c.sysRec.Intent.EnvLayer
				cp.Podman = c.sysRec.Intent.Podman
				cp.Wrappers = c.sysRec.Intent.Wrappers
			}
			c.intent = &cp
		}
	}

	c.wantHours = defaultAgeHours
	if c.intent != nil {
		if len(c.intent.AppliedAt) >= 10 {
			day := c.intent.AppliedAt[:10]
			c.report.DeclaredIntentRecorded = &day
		}
		if c.intent.ReleaseAgeHours > 0 {
			c.wantHours = c.intent.ReleaseAgeHours
			h := c.intent.ReleaseAgeHours
			c.report.MinAgeHours = &h
		}
		c.homeOnly = c.intent.HomeOnly && !c.hasSysRec
		c.wantPodman = c.intent.Podman
		c.wantWrappers = c.intent.Wrappers
		c.wantEnvLayer = c.intent.EnvLayer
		c.wantPnpmRC = c.intent.PnpmBlockExoticSubdeps
		if c.intent.PythonSafePath != nil {
			c.wantPySafe = *c.intent.PythonSafePath
		} else {
			c.wantPySafe = c.intent.AgentHost
		}
	} else {
		// No recorded intent yet: check env layer if /etc/profile.d file exists.
		c.wantEnvLayer = c.sysFileExists("/etc/profile.d", "supply-chain-hardening.sh")
	}

	if c.opts.ReleaseAgeHours > 0 {
		c.wantHours = c.opts.ReleaseAgeHours
		h := c.opts.ReleaseAgeHours
		c.report.MinAgeHours = &h
	}
}

func (c *runCtx) checkOutsideIDMapNote() {
	var dirs []string
	dirs = append(dirs, c.opts.Resolver.OutsideAcceptedDirs()...)
	dirs = append(dirs, c.opts.Resolver.OutsideUnverifiedDirs()...)
	if len(dirs) == 0 {
		return
	}
	slices.Sort(dirs)
	dirs = slices.Compact(dirs)
	quoted := make([]string, len(dirs))
	for i, d := range dirs {
		quoted[i] = trust.Quote(d)
	}
	c.report.add(StatusWEAK, EvidencePresent, "outside-idmap home group",
		fmt.Sprintf("group-writable directory with group outside the user-namespace id map: %s (decision 17/21)", strings.Join(quoted, ", ")),
		rowMeta{skipTools: true})
}

// runRootChecks performs strictly read-only, zero-exec verification restricted
// to V3_ROOT_WRITE_FILES and V3_WRAPPER_DIRS so root obeys decision 1 and v3-deny.
func (c *runCtx) runRootChecks() {
	c.report.add(StatusWEAK, EvidencePresent, "root zero-exec mode",
		"running as root (decision 1): checked allowlisted system configs and tool-dir ownership only; run sch verify as a normal user for live tool readback, shell env propagation, repo overrides, and /usr/local/lib/node_modules scan",
		rowMeta{skipTools: true})

	if c.sysRecErr != nil {
		c.report.add(StatusWEAK, EvidencePresent, "hardening run record",
			fmt.Sprintf("system record at %s could not be read: %s", root.RecordDir+"/"+root.RecordName, c.sysRecErr.Error()),
			rowMeta{skipTools: true})
	} else if c.hasSysRec {
		c.report.add(StatusOK, EvidencePresent, "hardening run record",
			fmt.Sprintf("trusted root record at %s (%d file(s) tracked)", root.RecordDir+"/"+root.RecordName, len(c.sysRec.Files)),
			rowMeta{skipTools: true})
	} else {
		c.report.add(StatusWEAK, EvidencePresent, "hardening run record",
			fmt.Sprintf("no system record at %s — run sch apply to record intent", root.RecordDir+"/"+root.RecordName),
			rowMeta{skipTools: true})
	}

	c.checkRootToolOwnership(false)
	c.checkSystemNpmrcCredentials()
	c.checkRootConfigFiles()
	c.checkPodmanConfigs()
	c.checkWrapperRows()
}

func (c *runCtx) runUserChecks() {
	if c.sysRecErr != nil {
		c.report.add(StatusWEAK, EvidencePresent, "hardening run record",
			fmt.Sprintf("system record at %s could not be read: %s", root.RecordDir+"/"+root.RecordName, c.sysRecErr.Error()),
			rowMeta{skipTools: true})
	}
	if c.userRecErr != nil {
		c.report.add(StatusWEAK, EvidencePresent, "hardening user record",
			fmt.Sprintf("user record at %s could not be parsed: %s", trust.Quote(UserRecordPath(c.xdg)), c.userRecErr.Error()),
			rowMeta{skipTools: true})
	}
	c.checkRebuildDrift()
	c.checkEnvLayerPropagation()
	c.checkRedirectEnvVars()
	c.checkRootToolOwnership(true)
	c.checkSystemNpmrcCredentials()
	c.checkUserNpmrcCredentials()

	c.checkNpm()
	c.checkYarn()
	c.checkPnpm()
	c.checkBun()
	c.checkUV()
	c.checkPipAndPoetry()
	c.checkGo()
	c.checkComposer()
	c.checkBundler()
	c.checkCargo()
	c.checkDeno()
	c.checkMavenGradleNuget()
	c.checkJVMHome()
	c.checkPodmanConfigs()
	c.checkWrapperRows()
	c.checkPathReachability()
}

func (c *runCtx) checkRebuildDrift() {
	if c.hasSysRec || c.sysFileExists("/etc", "npmrc") {
		return
	}
	if c.hasUserRec && c.userRec.Intent != nil && c.userRec.Intent.HomeOnly {
		return
	}
	userHardened := c.hasUserRec
	if !userHardened && c.opts.Home != "" {
		if data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(c.opts.Home, ".npmrc"), maxConfigBytes); err == nil {
			if strings.Contains(string(data), npmrc.BeginPrefix) {
				userHardened = true
			}
		}
	}
	if !userHardened {
		return
	}
	detail := "per-user hardening is present under HOME, but system files (/etc/npmrc and " + root.RecordDir + "/" + root.RecordName + ") are missing — if the container or host was rebuilt keeping only HOME, install sch as root and re-run sch apply (or use --home-only)"
	if c.hasUserRec && c.userRec.Intent != nil && !c.userRec.Intent.HomeOnly {
		c.report.add(StatusGAP, EvidencePresent, "system layer rebuild drift", detail, rowMeta{class: ClassConfig, skipTools: true})
		return
	}
	c.report.add(StatusWEAK, EvidencePresent, "system layer rebuild drift", detail, rowMeta{skipTools: true})
}

func (c *runCtx) checkEnvLayerPropagation() {
	if c.homeOnly || c.opts.ApplyRun || (c.intent != nil && !c.intent.EnvLayer) {
		reason := "not requested by this host's configuration"
		if c.homeOnly {
			reason = "applied with --home-only (writes no system env layer)"
		} else if c.opts.ApplyRun {
			reason = "skipped during --apply-run (start a new login shell to check propagation)"
		}
		c.report.add(StatusNA, EvidenceByDesign, "env layer propagation", reason, rowMeta{skipTools: true})
		return
	}
	data, ok := c.readTrustedRootFile("/etc/profile.d", "supply-chain-hardening.sh")
	if !ok {
		if c.wantEnvLayer {
			c.report.add(StatusGAP, EvidencePresent, "env layer propagation",
				"/etc/profile.d/supply-chain-hardening.sh is missing despite env_layer=true in declared intent; re-run sch apply",
				rowMeta{class: ClassConfig, skipTools: true})
		} else {
			c.report.add(StatusWEAK, EvidencePresent, "env layer propagation",
				"no /etc/profile.d/supply-chain-hardening.sh installed; config files still apply, shell env overrides do not",
				rowMeta{skipTools: true})
		}
		return
	}
	keys := parseExportedEnvKeys(string(data))
	if len(keys) == 0 {
		c.report.add(StatusWEAK, EvidencePresent, "env layer propagation",
			"/etc/profile.d/supply-chain-hardening.sh exports no recognized variables",
			rowMeta{skipTools: true})
		return
	}
	present := 0
	var missing []string
	for _, k := range keys {
		if _, set := c.env[k]; set {
			present++
		} else {
			missing = append(missing, k)
		}
	}
	switch {
	case present == len(keys):
		c.report.add(StatusOK, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("all %d variable(s) from /etc/profile.d/supply-chain-hardening.sh are set in this shell", len(keys)),
			rowMeta{skipTools: true})
	case present > 0:
		c.report.add(StatusWEAK, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("%d of %d env-layer variable(s) set in this shell (missing: %s) — non-login shell or stale session; config files still apply",
				present, len(keys), summarizeList(missing, 5)),
			rowMeta{skipTools: true})
	default:
		c.report.add(StatusGAP, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("0 of %d variable(s) from /etc/profile.d/supply-chain-hardening.sh are set in this shell — non-login shell loaded no startup file; config files still apply, repo-local overrides are not blocked by env vars", len(keys)),
			rowMeta{class: ClassConfig, skipTools: true})
	}
}

func parseExportedEnvKeys(body string) []string {
	var keys []string
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "export ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(t, "export "))
		k, _, ok := strings.Cut(rest, "=")
		if !ok || !isEnvKeyName(k) || seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isEnvKeyName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9' && i > 0) || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// redirectEnvVars lists variables that redirect tool configs, relax gates, or
// inject code loaders. Only names are checked and reported — never values (rule 1.9).
var redirectEnvVars = []string{
	"NPM_CONFIG_USERCONFIG",
	"NPM_CONFIG_GLOBALCONFIG",
	"NPM_CONFIG_IGNORE_SCRIPTS",
	"NPM_CONFIG_MIN_RELEASE_AGE",
	"NPM_CONFIG_BEFORE",
	"PIP_CONFIG_FILE",
	"UV_CONFIG_FILE",
	"BUNFIG_TOML",
	"BUNDLE_USER_CONFIG",
	"BUNDLE_APP_CONFIG",
	"POETRY_CONFIG_DIR",
	"GOENV",
	"NODE_OPTIONS",
	"PYTHONPATH",
	"PYTHONSTARTUP",
	"CARGO_HOME",
	"RUSTC_WRAPPER",
	"COMPOSER_HOME",
	"COMPOSER_ALLOW_SUPERUSER",
}

func (c *runCtx) checkRedirectEnvVars() {
	var set []string
	lowerSeen := map[string]bool{}
	for _, name := range redirectEnvVars {
		v, ok := c.env[name]
		if !ok || (v == "" && name != "NPM_CONFIG_BEFORE") {
			continue
		}
		if name == "NPM_CONFIG_IGNORE_SCRIPTS" && strings.EqualFold(strings.TrimSpace(v), "true") {
			continue // our own hardening env layer exports this exact safe value
		}
		if name == "NPM_CONFIG_MIN_RELEASE_AGE" {
			// Only flag if lower than wantDays (values are never printed).
			if days, err := parsePosFloat(v); err == nil && days >= float64(policy.NpmMinReleaseAgeDays(c.wantHours)) {
				continue
			}
		}
		set = append(set, name)
		lowerSeen[strings.ToLower(name)] = true
	}
	// npm also accepts lowercase npm_config_* variables.
	for _, k := range []string{"npm_config_userconfig", "npm_config_globalconfig", "npm_config_ignore_scripts", "npm_config_min_release_age", "npm_config_before"} {
		v, ok := c.env[k]
		if !ok || lowerSeen[k] || (v == "" && k != "npm_config_before") {
			continue
		}
		if k == "npm_config_ignore_scripts" && strings.EqualFold(strings.TrimSpace(v), "true") {
			continue
		}
		if k == "npm_config_min_release_age" {
			if days, err := parsePosFloat(v); err == nil && days >= float64(policy.NpmMinReleaseAgeDays(c.wantHours)) {
				continue
			}
		}
		set = append(set, k)
	}
	if v, ok := c.env["COMPOSER_POLICY"]; ok && v != "" && isComposerFalsy(v) {
		set = append(set, "COMPOSER_POLICY")
	}
	if len(set) == 0 {
		return
	}
	sort.Strings(set)
	c.report.add(StatusWEAK, EvidenceFunctional, "env config-redirect vars",
		fmt.Sprintf("caller environment sets variable(s) that can redirect or relax tool config (names only, values omitted): %s", strings.Join(set, ", ")),
		rowMeta{skipTools: true})
}

func (c *runCtx) checkSystemNpmrcCredentials() {
	paths := [][2]string{
		{"/etc", "npmrc"},
		{"/usr/etc", "npmrc"},
		{"/usr/local/etc", "npmrc"},
	}
	var findings []string
	for _, pair := range paths {
		dir, file := pair[0], pair[1]
		data, mode, ok := c.readTrustedRootFileMode(dir, file)
		if !ok {
			continue
		}
		if mode&0o004 == 0 {
			continue
		}
		if keys := npmrc.CredentialKeys(data); len(keys) > 0 {
			findings = append(findings, fmt.Sprintf("%s/%s (mode %04o: %s)", dir, file, mode&0o777, strings.Join(keys, ", ")))
		}
	}
	if len(findings) == 0 {
		return
	}
	// DECISION FOR ERIC (decision 22 B+): world-readable system npmrc with
	// credential keys emits WEAK listing canonical key labels only (no secrets).
	c.report.add(StatusWEAK, EvidencePresent, "system npmrc credentials",
		fmt.Sprintf("world-readable system npmrc contains credential key(s) (labels only, values omitted): %s — tighten permissions (e.g. chmod 0640 or 0600)", strings.Join(findings, "; ")),
		rowMeta{skipTools: true})
}

func (c *runCtx) checkUserNpmrcCredentials() {
	if c.opts.Home == "" {
		return
	}
	dh, err := c.opts.Resolver.OpenDir(c.opts.Home, c.opts.Policy)
	if err != nil {
		return
	}
	defer dh.Close()
	meta, err := safefs.Stat(dh, ".npmrc")
	if err != nil || meta.Kind != safefs.Regular || meta.Info.Mode&0o004 == 0 || meta.Info.Size > maxConfigBytes {
		return
	}
	data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(c.opts.Home, ".npmrc"), maxConfigBytes)
	if err != nil {
		return
	}
	if keys := npmrc.CredentialKeys(data); len(keys) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "npm user npmrc credentials",
			fmt.Sprintf("%s is world-readable (mode %04o) and holds credential key(s) (labels only): %s — run chmod 0600 ~/.npmrc",
				trust.Quote(filepath.Join(c.opts.Home, ".npmrc")), meta.Info.Mode&0o777, strings.Join(keys, ", ")),
			rowMeta{skipTools: false})
	}
}

func (c *runCtx) checkRootToolOwnership(scanNodeModules bool) {
	var bad []string
	for _, rule := range c.opts.Allow.Rules {
		if !rule.Dir || !slices.Contains(rule.Ops, root.OpWrap) {
			continue
		}
		dh, ok := c.openAllowedChildDir(rule.Path)
		if !ok {
			continue
		}
		for _, name := range rule.Names {
			meta, err := safefs.Stat(dh, name)
			if err != nil || meta.Kind == safefs.Missing {
				continue
			}
			if meta.Info.UID != 0 {
				bad = append(bad, fmt.Sprintf("%s (uid=%d)", trust.Quote(rule.Path+"/"+name), meta.Info.UID))
			} else if meta.Kind != safefs.Symlink && meta.Info.Mode&0o022 != 0 {
				bad = append(bad, fmt.Sprintf("%s (mode=%04o)", trust.Quote(rule.Path+"/"+name), meta.Info.Mode&0o777))
			}
		}
		dh.Close()
	}
	if scanNodeModules {
		bad = append(bad, c.scanRootTree("/usr/local/lib/node_modules", maxNodeModScan)...)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		c.report.add(StatusWEAK, EvidencePresent, "root tool directory ownership",
			fmt.Sprintf("%d non-root or group/world-writable entry(ies) under root tool/helper trees: %s", len(bad), summarizeList(bad, 5)),
			rowMeta{skipTools: true})
		return
	}
	scope := "root wrapper bin directories"
	if scanNodeModules {
		scope = "root wrapper bin directories and /usr/local/lib/node_modules"
	}
	c.report.add(StatusOK, EvidencePresent, "root tool directory ownership",
		fmt.Sprintf("checked entries in %s are root-owned and not group/world-writable", scope),
		rowMeta{skipTools: true})
}

// scanRootTree performs a bounded, read-only safefs.Stat walk (never opening
// regular files or following symlinks) looking for non-root or writable entries.
func (c *runCtx) scanRootTree(rootPath string, limit int) []string {
	dh, err := c.opts.Resolver.OpenDir(rootPath, trust.Root())
	if err != nil {
		return nil
	}
	defer dh.Close()
	var bad []string
	visited := 0
	var walk func(h *trust.Handle, dir string, depth int)
	walk = func(h *trust.Handle, dir string, depth int) {
		if depth > 4 || visited >= limit {
			return
		}
		names, err := h.File().Readdirnames(limit - visited)
		if err != nil && len(names) == 0 {
			return
		}
		sort.Strings(names)
		for _, n := range names {
			if visited >= limit {
				return
			}
			visited++
			meta, err := safefs.Stat(h, n)
			if err != nil || meta.Kind == safefs.Missing {
				continue
			}
			full := dir + "/" + n
			if meta.Info.UID != 0 {
				bad = append(bad, fmt.Sprintf("%s (uid=%d)", trust.Quote(full), meta.Info.UID))
				continue
			}
			if meta.Kind != safefs.Symlink && meta.Info.Mode&0o022 != 0 {
				bad = append(bad, fmt.Sprintf("%s (mode=%04o)", trust.Quote(full), meta.Info.Mode&0o777))
			}
			if meta.Kind == safefs.Directory && depth < 4 {
				sub, serr := h.OpenDirAt(n)
				if serr == nil {
					walk(sub, full, depth+1)
					sub.Close()
				}
			}
		}
	}
	walk(dh, rootPath, 0)
	return bad
}

func (c *runCtx) checkRootConfigFiles() {
	checkFile := func(dir, name, protection string, kind selfcheck.Kind, wantKey string) {
		data, ok := c.readTrustedRootFile(dir, name)
		full := dir + "/" + name
		if !ok {
			c.report.add(StatusGAP, EvidencePresent, protection,
				fmt.Sprintf("%s is absent or untrusted; run sch apply", full),
				rowMeta{class: ClassConfig})
			return
		}
		s := string(data)
		if kind != "" {
			if st := selfcheck.Classify(kind, data); st == selfcheck.Ours {
				c.report.add(StatusWEAK, EvidencePresent, protection,
					fmt.Sprintf("%s carries a valid sch self-check signature (file presence only; run sch verify as a normal user for tool readback)", full),
					rowMeta{})
				return
			}
		}
		if wantKey != "" && strings.Contains(s, wantKey) {
			c.report.add(StatusWEAK, EvidencePresent, protection,
				fmt.Sprintf("%s contains %s (file presence only; run sch verify as a normal user for tool readback)", full, wantKey),
				rowMeta{})
			return
		}
		c.report.add(StatusGAP, EvidencePresent, protection,
			fmt.Sprintf("%s exists but is missing expected hardening (%s)", full, wantKey),
			rowMeta{class: ClassConfig})
	}
	checkFile("/etc", "npmrc", "npm system config", "", "ignore-scripts=true")
	checkFile("/etc", "pip.conf", "pip system config", selfcheck.Pip, "only-binary")
	checkFile("/etc/uv", "uv.toml", "uv system config", selfcheck.UV, "no-build")
	if c.wantEnvLayer {
		checkFile("/etc/profile.d", "supply-chain-hardening.sh", "env layer profile script", "", "NPM_CONFIG_IGNORE_SCRIPTS")
	} else {
		c.report.add(StatusNA, EvidenceByDesign, "env layer propagation", "env_layer not enabled", rowMeta{skipTools: true})
	}
}

func (c *runCtx) checkPodmanConfigs() {
	if !c.wantPodman {
		c.report.add(StatusNA, EvidenceByDesign, "podman registry policy", "not requested (--podman not enabled)", rowMeta{skipTools: true})
		return
	}
	pData, pOK := c.readTrustedRootFile("/etc/containers", "policy.json")
	rData, rOK := c.readTrustedRootFile("/etc/containers", "registries.conf")
	if !pOK || !rOK {
		c.report.add(StatusGAP, EvidencePresent, "podman registry policy",
			"missing /etc/containers/policy.json or /etc/containers/registries.conf despite podman=true in declared intent",
			rowMeta{class: ClassConfig})
		return
	}
	if strings.Contains(string(pData), "reject") && strings.Contains(string(rData), "unqualified-search-registries") {
		c.report.add(StatusWEAK, EvidencePresent, "podman registry policy",
			"/etc/containers/policy.json and registries.conf present with expected hardening settings (file presence only)",
			rowMeta{})
		return
	}
	c.report.add(StatusWEAK, EvidencePresent, "podman registry policy",
		"/etc/containers/policy.json and registries.conf exist (custom or unverified content)",
		rowMeta{})
}

func (c *runCtx) checkWrapperRows() {
	for _, name := range wrapper.Names {
		prot := name + " PATH wrapper"
		if !c.wantWrappers {
			c.report.add(StatusNA, EvidenceByDesign, prot,
				"wrappers are not enabled in declared intent (v3 wrappers are scheduled for Phase 3)",
				rowMeta{skipTools: true})
			continue
		}
		c.report.add(StatusGAP, EvidencePresent, prot,
			"wrappers requested in intent, but v3 wrapper logic is not built yet",
			rowMeta{class: ClassToolchain, skipTools: true})
	}
}

func (c *runCtx) checkJVMHome() {
	if (!c.foundGradle && !c.foundMaven) || c.opts.Home == "" || c.opts.JVMHome == "" || c.opts.Home == c.opts.JVMHome {
		return
	}
	if !c.foundMaven && c.env["GRADLE_USER_HOME"] != "" {
		return
	}
	c.report.add(StatusWEAK, EvidenceParsed, "env JVM user home",
		fmt.Sprintf("HOME (%s) differs from passwd home (%s): Maven/Gradle read user.home from the account database, not HOME",
			trust.Quote(c.opts.Home), trust.Quote(c.opts.JVMHome)),
		rowMeta{skipTools: true})
}

func (c *runCtx) checkPathReachability() {
	if c.opts.ApplyRun {
		return
	}
	tools := make([]string, 0, len(c.checkedTools))
	for k := range c.checkedTools {
		tools = append(tools, k)
	}
	sort.Strings(tools)
	for _, tool := range tools {
		graded := c.checkedTools[tool]
		if graded == "" {
			continue
		}
		bareVirt, _ := probe.LookPath(c.opts.Resolver, c.opts.Policy, c.rootHost, tool, c.callerPath)
		if bareVirt == graded {
			continue
		}
		if bareVirt == "" {
			c.report.add(StatusWEAK, EvidenceParsed, tool+" on this shell's PATH",
				fmt.Sprintf("the %s rows grade %s, but that directory is not on this shell's PATH (found via fixed search dirs)", tool, trust.Quote(graded)),
				rowMeta{})
		} else {
			c.report.add(StatusWEAK, EvidenceParsed, tool+" on this shell's PATH",
				fmt.Sprintf("bare %s resolves to %s, which differs from the graded binary %s", tool, trust.Quote(bareVirt), trust.Quote(graded)),
				rowMeta{})
		}
	}
}

// openAllowedChildDir opens dir strictly under trust.Root() + Allow.Resolves,
// pre-statting the final component on its parent dirfd so a root-owned child
// symlink pointing outside the allowlist is never transiently opened (P1R2-3).
func (c *runCtx) openAllowedChildDir(dir string) (*trust.Handle, bool) {
	parent := filepath.Dir(dir)
	child := filepath.Base(dir)
	if parent != "/" && parent != dir {
		ph, err := c.opts.Resolver.OpenDir(parent, trust.Root())
		if err != nil {
			return nil, false
		}
		defer ph.Close()
		if !c.opts.Allow.Resolves(parent, ph.Path()) {
			return nil, false
		}
		meta, err := safefs.Stat(ph, child)
		if err != nil || meta.Kind != safefs.Directory {
			return nil, false
		}
	}
	dh, err := c.opts.Resolver.OpenDir(dir, trust.Root())
	if err != nil {
		return nil, false
	}
	if !c.opts.Allow.Resolves(dir, dh.Path()) {
		dh.Close()
		return nil, false
	}
	return dh, true
}

func (c *runCtx) sysFileExists(dir, name string) bool {
	dh, ok := c.openAllowedChildDir(dir)
	if !ok {
		return false
	}
	defer dh.Close()
	meta, err := safefs.Stat(dh, name)
	return err == nil && meta.Kind == safefs.Regular && meta.Info.UID == 0
}

func (c *runCtx) readTrustedRootFile(dir, name string) ([]byte, bool) {
	data, _, ok := c.readTrustedRootFileMode(dir, name)
	return data, ok
}

func (c *runCtx) readTrustedRootFileMode(dir, name string) ([]byte, uint32, bool) {
	dh, ok := c.openAllowedChildDir(dir)
	if !ok {
		return nil, 0, false
	}
	defer dh.Close()
	meta, err := safefs.Stat(dh, name)
	if err != nil || meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Size > maxConfigBytes {
		return nil, 0, false
	}
	fh, err := dh.OpenFileAt(name)
	if err != nil {
		return nil, 0, false
	}
	defer fh.Close()
	fi := fh.Info()
	if !fi.IsRegular() || fi.UID != 0 || !fi.SameFile(meta.Info) || fi.Size > maxConfigBytes {
		return nil, 0, false
	}
	data, err := io.ReadAll(io.LimitReader(fh.File(), maxConfigBytes+1))
	if err != nil || int64(len(data)) > maxConfigBytes {
		return nil, 0, false
	}
	return data, fi.Mode, true
}

func (c *runCtx) readUserFile(path string) ([]byte, bool) {
	if c.isRoot || path == "" {
		return nil, false
	}
	data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, path, maxConfigBytes)
	if err != nil {
		return nil, false
	}
	return data, true
}

func hostJoin(rootHost, p string) string {
	if rootHost == "" || rootHost == "/" {
		return p
	}
	return filepath.Join(rootHost, strings.TrimPrefix(p, "/"))
}

func summarizeList(items []string, capN int) string {
	if len(items) <= capN {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(items[:capN], ", "), len(items)-capN)
}
