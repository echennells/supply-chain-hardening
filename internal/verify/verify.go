//go:build linux || darwin || windows

package verify

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	filepath "path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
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
	WorkDir         string
	Hostname        string
	Self            string // the running sch, to compare wrappers with
	Now             time.Time
	Surface         string // "role" (default) or "ci"
	ApplyRun        bool
	ReleaseAgeHours int // >0 overrides recorded intent window

	// RootShell is for root alone: the few variables that root.Moved
	// names. Root takes nothing else from its caller, and opens nothing there.
	RootShell map[string]string

	// Variables is where Windows has the variables of the account.
	Variables winvars.Store

	blockSource bool // in-package tests: as if --block-source-builds was recorded

	// Non-root test injection hooks. Both must be set to simulate non-root when
	// unix.Geteuid() == 0; always ignored when EUID == 0.
	Env       map[string]string
	RunToolFn func(bin string, childEnv []string, args ...string) (string, bool)
}

// context bundles resolved, immutable state for one verify pass.
type runCtx struct {
	opts             Options
	isRoot           bool
	rootHost         string
	env              map[string]string
	names            map[string]string // on Windows: env with the names as the session has them
	runTool          func(bin string, childEnv []string, args ...string) (string, bool)
	askTool          probe.RunFunc // runTool without the session's selectors
	searchPath       []string
	hostPath         []string
	childEnv         []string
	xdg              string
	places           probe.Places // on Windows
	wantHours        int
	sysRec           root.Record
	hasSysRec        bool
	sysRecErr        error
	sysPrivErr       error // root's private record (XR1-2), read only as root
	userRec          root.Record
	hasUserRec       bool
	userRecNotes     []string
	extraHome        *root.Intent // separate home-only record alongside the active XDG record
	intent           *root.Intent
	homeOnly         bool
	wantPodman       bool
	wantWrappers     bool
	wantEnvLayer     bool
	wantNoSource     bool // --block-source-builds (decision 83)
	wantPnpmRC       bool
	checkedTools     map[string]string // tool -> virtual path graded
	yarnCorepack     bool              // a followed Yarn path reaches Corepack
	corepackSystem   map[string]bool   // corepackSwitched: may only the system write this tool's releases
	yarnModern       bool              // Yarn reported version 2 or later
	pnpmVer          policy.Version    // the pnpm found, when it reported a version (decision 58)
	denoVer          policy.Version    // reuse the existing version probe for the wrapper row
	bunVer           policy.Version    // the bun found, when it reported a version
	composerVer      policy.Version    // matched Composer archive, nil when unconfirmed
	uvUserFile       bool              // a user uv.toml was present or could not be ruled out
	uvVer            policy.Version    // UV_NO_SYSTEM_CONFIG requires uv 0.11.16 or newer
	pipBlocker       string            // the settings file that kept verify from asking pip
	pipVer           policy.Version    // the pip found, when it reported a version (pipConfigDirs)
	pnpmBin          string            // the pnpm found, asked for its own values (decision 59)
	pnpmEnv          []string          // made-up values for the variables in its settings files (standin.go)
	pnpmGot          map[string]string // pnpm config get answers, asked once (pnpmOwn)
	npmCfg           map[string]any    // npm config list --json in a clean environment (npmOwn)
	goRoot           string            // GOROOT the go found reports in a clean environment (decision 60)
	judgedEnv        map[string]bool   // envKey of each variable the redirect row judges by value (decision 59)
	omittedChildDirs map[string]bool

	otherWrapperRecord    *root.Record
	wrapperFirst, wrapped map[string]bool
	wrapperGaps           map[string]string
	wrapperless           map[string]string // a tool that apply gave no wrapper, and why
	wrapperOld            map[string]bool   // a copy of another build
	policyGap             string
	wrapperPolicy         wrapper.Policy

	// layerCompared: envKey of each env layer variable whose value the
	// propagation row compared with this session's (ZFU2f-10).
	layerCompared map[string]bool
	// Decision 63.1 (envvouch.go): envOK holds each session variable a rule
	// of verify's judged at its value and found to change nothing, envNamed
	// each one an env row names, and unvouchedEnv what the vouched list and
	// those judgements leave.
	envOK        map[string]bool
	envNamed     map[string]bool
	unvouchedEnv []unvouched
	// follow: the selectors verify passes to each version manager's shim it
	// runs, by host path (envselect.go).
	follow map[string][]string
	// shimPass records eligible selectors until the queries finish, by manager and
	// tool. Two tools can have different installations of one manager.
	shimPass map[string]map[string][]string
	// pendingShims tracks discovered shims by host path until the first query.
	pendingShims map[string]string
	// Decision 66 (shellpath.go): the session's PATH as the shell searches
	// it (cwdPath: an entry is empty, relative or has "..", or on Windows
	// leads to another machine), the project
	// directories seen, and why verify did not ask each tool it did not ask.
	pathEntries []pathEntry
	cwdPath     bool
	farHere     bool // Windows: the working folder is on another machine
	projects    *probe.ProjectPaths
	d66         map[string]string
	report      *Report
	foundGradle bool
	foundMaven  bool
}

// UserRecordPath returns the per-user record.json path under xdg.
func UserRecordPath(xdg string) string {
	return filepath.Join(xdg, UserRecordSubdir, root.RecordName)
}

func reportTimestamp(now time.Time) string {
	if now.IsZero() {
		return ""
	}
	return now.UTC().Format(time.RFC3339)
}

// Run evaluates host and user protections and returns a complete Report.
// When opts.EUID == 0 (or real unix.Geteuid() == 0 when opts.Env/RunToolFn are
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
	rep := Report{
		Surface:   surface,
		Scope:     scope,
		Generated: reportTimestamp(opts.Now),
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
	// or execs external binaries. Tests may simulate non-root only with
	// EUID != 0 and BOTH explicit Env and RunToolFn (P2B1-16).
	isRoot := opts.EUID == 0
	if !isRoot && unix.Geteuid() == 0 && (opts.Env == nil || opts.RunToolFn == nil) {
		isRoot = true
	}

	c := &runCtx{
		opts:         opts,
		isRoot:       isRoot,
		checkedTools: map[string]string{},
		envOK:        map[string]bool{},
		envNamed:     map[string]bool{},
		follow:       map[string][]string{},
		shimPass:     map[string]map[string][]string{},
		pendingShims: map[string]string{},
		report:       &rep,
	}

	if rh, err := opts.Resolver.OpenDir("/", opts.Policy); err == nil {
		c.rootHost = rh.HostPath()
		rh.Close()
	}

	if isRoot {
		c.env = nil
		c.runTool = func(string, []string, ...string) (string, bool) { return "", false }
	} else {
		if opts.Env != nil {
			c.env = opts.Env
		} else {
			c.env = probe.UserEnv()
		}
		if c.env == nil {
			c.env = map[string]string{}
		}
		if c.names = c.env; goosWindows && opts.Env == nil {
			c.names = probe.SessionEnv()
			c.weakestSpellings()
		}
		run := probe.RunTool
		if opts.RunToolFn != nil {
			run = opts.RunToolFn
		}
		c.askTool = run
		// Decision 63.1: a version manager's shim is asked with the
		// selectors verify follows (envselect.go), so it answers for the
		// release that runs in the session.
		c.runTool = func(bin string, env []string, args ...string) (string, bool) {
			delete(c.pendingShims, bin)
			return run(bin, append(slices.Clone(env), c.follow[bin]...), args...)
		}
		c.xdg = c.resolveXDG()
		c.places = probe.PlacesOf(opts.Home, c.env)
		// Decision 66: verify searches no project directory, so it runs
		// no tool, and no program a tool starts, from one. Decision 67:
		// the tools it asks start programs from the session's own PATH
		// directories, in its order, whoever else could write them; the
		// fixed search directories after them, and the copy verify picks
		// where the shell would run none, stay ones it trusts.
		c.projects = probe.NewProjectPaths(opts.Resolver, opts.Home, opts.WorkDir)
		c.opts.WorkDir = c.projects.WorkDir
		rep.ProjectFiles, rep.ProjectSources = c.readProject(context.Background())
		for i := range rep.ProjectFiles {
			rep.ProjectFiles[i].Path = sanitizeText(rep.ProjectFiles[i].Path)
		}
		c.readSessionPath()
		c.unwrapSession()
		rawCaller := c.notProject(probe.SafePathDirs(c.env["PATH"]))
		merged := probe.MergeUniqueDirs(rawCaller, c.notProject(probe.DefaultSearchDirs(opts.Home)))
		var trustedHost []string
		c.searchPath, trustedHost = probe.FilterTrustedDirs(opts.Resolver, opts.Policy, merged)
		c.hostPath = c.childPath(rawCaller, c.searchPath, trustedHost)
		childHome := ""
		if opts.Home != "" {
			childHome = hostJoin(c.rootHost, opts.Home)
		}
		var extraEnv []string
		if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
			extraEnv = append(extraEnv, "XDG_CONFIG_HOME="+hostJoin(c.rootHost, x))
		}
		extraEnv = append(extraEnv, c.windowsChildEnv()...)
		extraEnv = append(extraEnv, "COREPACK_HOME="+c.corepackChildHome())
		childEnv := probe.BuildVerifyEnv(childHome, c.hostPath, extraEnv...)
		c.childEnv = probe.WithPythonUserSite(childEnv, c.env["PYTHONNOUSERSITE"])
	}

	c.loadRecords()
	c.checkOutsideIDMapNote()

	if isRoot {
		c.runRootChecks()
	} else {
		c.inspectWrappers()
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
	if c.isRoot && c.hasSysRec {
		// Decision 2 as amended (XR1-2): the hashes of files others may not
		// read, and of every backup, are in root's 0600 private record.
		c.sysPrivErr = root.ReadPrivate(c.opts.Resolver, c.opts.Allow, &c.sysRec)
	}
	if !c.isRoot && c.xdg != "" {
		c.loadUserRecords()
	}

	// User policy wins a tie with the system. The active XDG record
	// wins a tie between user records.
	user := c.userRec.Intent
	if c.extraHome != nil && appliedLater(c.extraHome, user) {
		user = c.extraHome
	}
	sys := c.sysRec.Intent
	if c.hasSysRec && sys != nil {
		cp := *sys
		c.intent = &cp
	}
	if c.hasUserRec && user != nil {
		if c.intent == nil || !appliedLater(c.intent, user) {
			cp := *user
			c.intent = &cp
		}
		// The pnpm option controls a particular rc file. When the two
		// scopes have different directories, prefer the record for the
		// active directory, regardless of the shared window's date.
		c.intent.PnpmBlockExoticSubdeps = c.userRec.Intent.PnpmBlockExoticSubdeps
		// A separate home-only record cannot cancel the full install's
		// system checks, even if the system record has since disappeared.
		if sys == nil && c.extraHome != nil && !c.userRec.Intent.HomeOnly {
			sys = c.userRec.Intent
		}
		if sys != nil {
			c.intent.HomeOnly = false
			c.intent.EnvLayer = sys.EnvLayer
			c.intent.Podman = sys.Podman
			c.intent.Wrappers = sys.Wrappers || c.userRec.Intent.Wrappers || c.otherWrapperRecord != nil
			c.intent.AgentHost = sys.AgentHost
			c.intent.PythonSafePath = sys.PythonSafePath
			c.intent.UVExcludeNewerEnv = sys.UVExcludeNewerEnv
		}
	}

	c.wantHours = defaultAgeHours
	if c.intent != nil {
		if day, ok := formatAppliedDay(c.intent.AppliedAt); ok {
			c.report.DeclaredIntentRecorded = &day
		}
		if c.intent.ReleaseAgeHours > 0 && policy.CheckHours(c.intent.ReleaseAgeHours) == nil {
			c.wantHours = c.intent.ReleaseAgeHours
			h := c.intent.ReleaseAgeHours
			c.report.MinAgeHours = &h
		}
		c.homeOnly = c.intent.HomeOnly && !c.hasSysRec
		c.wantPodman = c.intent.Podman
		c.wantWrappers = c.intent.Wrappers
		c.wantEnvLayer = c.intent.EnvLayer
		c.wantPnpmRC = c.intent.PnpmBlockExoticSubdeps
		c.wantNoSource = c.intent.BlockSourceBuilds
	} else {
		// No recorded intent yet: check the env layer if sch's file (the
		// profile.d script, or its block in /etc/zshenv) is there.
		_, c.wantEnvLayer = c.envLayerVars()
	}

	c.wantNoSource = c.wantNoSource || c.opts.blockSource
	if c.opts.ReleaseAgeHours > 0 && policy.CheckHours(c.opts.ReleaseAgeHours) == nil {
		c.wantHours = c.opts.ReleaseAgeHours
		h := c.opts.ReleaseAgeHours
		c.report.MinAgeHours = &h
	}
	c.setAdvice()
}

// setAdvice keeps the options for the advice to apply again.
func (c *runCtx) setAdvice() {
	c.report.options = c.applyOptions(c.intent, c.homeOnly, c.wantHours, c.wantNoSource)
	c.report.sysOptions = c.report.options
	// A person's record for their own files beside that of the system: the advice
	// about their files must not change the machine, nor that about the machine
	// take over what they chose for themselves. Each comes from its own record.
	own, sys := c.userRec.Intent, c.sysRec.Intent
	if !c.hasUserRec || own == nil || !own.HomeOnly || c.homeOnly {
		return
	}
	options := func(in *root.Intent, homeOnly bool) string {
		hours := c.wantHours
		if c.opts.ReleaseAgeHours == 0 && in.ReleaseAgeHours > 0 && policy.CheckHours(in.ReleaseAgeHours) == nil {
			hours = in.ReleaseAgeHours
		}
		return c.applyOptions(in, homeOnly, hours, in.BlockSourceBuilds || c.opts.blockSource)
	}
	c.report.options = options(own, true)
	if c.hasSysRec && sys != nil {
		c.report.sysOptions = options(sys, false)
	}
}

// applyOptions are the options of the recorded apply, also of what was declined:
// sch apply remembers none of them itself. Without them the advice to run it
// again would shorten a longer wait, or change more than the person asked for.
func (c *runCtx) applyOptions(in *root.Intent, homeOnly bool, hours int, noSource bool) (options string) {
	recorded := in != nil
	if !recorded {
		in = &root.Intent{}
	}
	wait := ""
	if hours != defaultAgeHours {
		wait = fmt.Sprintf(" --release-age-hours=%d", hours)
	}
	set := func(name string, v *bool) string {
		if v == nil {
			return ""
		}
		return fmt.Sprintf(" --%s=%t", name, *v)
	}
	mine := c.userRec.Intent
	if !c.hasUserRec || mine == nil {
		mine = &root.Intent{} // what this account chose is not known
	}
	for _, o := range []struct {
		on   bool
		text string
	}{
		{homeOnly, " --home-only"},
		{wait != "", wait},
		{in.AgentHost && !homeOnly, " --agent-host"},
		{in.AgentHost && !homeOnly && mine.WrappersDeclined, " --wrappers=false"},
		{recorded && !in.EnvLayer && !homeOnly, " --env-layer=false"},
		{!homeOnly, set("python-safe-path", in.PythonSafePath) + set("uv-exclude-newer-env", in.UVExcludeNewerEnv)},
		{in.Podman && !homeOnly, " --podman"},
		{in.PnpmBlockExoticSubdeps, " --pnpm-block-exotic-subdeps"},
		{noSource, " --block-source-builds"},
		{in.FixedCutoff || mine.FixedCutoff, " --fixed-cutoff"},
	} {
		if o.on {
			options += o.text
		}
	}
	return options
}

// Records accept the same RFC3339 and calendar date formats as cutoffs.
// Compare instants so that equivalent offsets tie. Undated records sort first.
func appliedLater(a, b *root.Intent) bool {
	ta, aOK := parseCutoffTime(a.AppliedAt)
	tb, bOK := parseCutoffTime(b.AppliedAt)
	return aOK && (!bOK || ta.After(tb))
}

func formatAppliedDay(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return sanitizeText(t.UTC().Format("2006-01-02")), true
		}
	}
	return "", false
}

func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOENT)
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
		"No package tools were run. Root checks system files and tool directory ownership only. Run sch verify as a normal user for tool readback, shell environment checks and the /usr/local/lib/node_modules scan",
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

	c.checkRootRecordHashes()
	c.checkRootToolOwnership(false)
	c.checkSystemNpmrcCredentials()
	c.checkRootConfigFiles()
	c.checkRootMoved()
	c.checkPodmanConfigs()
	c.checkWrapperRows()
}

const rootMovedRow = "root's shell variables"

// checkRootMoved says which settings in root's home a variable leaves unread.
// Without a record of them there is nothing to say.
func (c *runCtx) checkRootMoved() {
	recorded := func(path string) bool { _, ok := c.sysRec.Files[path]; return ok }
	if !recorded(root.RootHome + "/.yarnrc.yml") {
		return
	}
	// What sch wrote for root as for any person is in a record in the home. With
	// sudo that can be the home of somebody else, where root looks at nothing.
	home := c.opts.RootShell["HOME"]
	var own root.Record
	err := errors.New("not root's home")
	if home == root.RootHome {
		var raw []byte
		if raw, err = probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, UserRecordPath(filepath.Join(home, ".config")), 1<<20); err == nil {
			own, err = root.ParseRecord(raw)
		}
	}
	for _, why := range root.Moved(c.opts.RootShell, func(path string) bool {
		_, mine := own.Files[path]
		return mine || recorded(path) || err != nil && !isNotExist(err) && within(path, home)
	}) {
		c.report.add(StatusGAP, EvidenceStatic, rootMovedRow, why, rowMeta{class: ClassConfig, skipTools: true})
	}
}

// checkRootRecordHashes, as root, compares each config file root's record
// lists with the hash recorded for it, the private ones included (decision 2
// as amended, XR1-2). A file changed since root wrote it is WEAK: sch remove
// leaves it alone. Wrappers and moved tools are judged by the wrapper rows.
func (c *runCtx) checkRootRecordHashes() {
	if !c.hasSysRec {
		return
	}
	if c.sysPrivErr != nil {
		c.report.add(StatusWEAK, EvidencePresent, "hardening run record hashes",
			fmt.Sprintf("root's private record at %s could not be used: %s; the files whose hashes it holds were not compared", root.RecordDir+"/"+root.PrivateName, c.sysPrivErr.Error()),
			rowMeta{skipTools: true})
	}
	paths := make([]string, 0, len(c.sysRec.Files))
	for p := range c.sysRec.Files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var changed, unknown []string
	same := 0
	for _, p := range paths {
		ent := c.sysRec.Files[p]
		if ent.Link != "" {
			continue
		}
		if _, _, ok := c.opts.Allow.MatchFileOp(p); !ok {
			continue
		}
		want, ok := root.ParseSHA256(ent.SHA256)
		if !ok {
			unknown = append(unknown, trust.Quote(p))
			continue
		}
		data, ok := c.readTrustedRootFile(filepath.Dir(p), filepath.Base(p))
		if !ok || sha256.Sum256(data) != want {
			changed = append(changed, trust.Quote(p))
			continue
		}
		same++
	}
	switch {
	case len(changed) > 0 || len(unknown) > 0:
		var parts []string
		if len(changed) > 0 {
			parts = append(parts, "changed or unreadable since root wrote them (sch remove leaves these alone): "+strings.Join(changed, ", "))
		}
		if len(unknown) > 0 {
			parts = append(parts, "no hash recorded: "+strings.Join(unknown, ", "))
		}
		c.report.add(StatusWEAK, EvidencePresent, "hardening run record hashes", strings.Join(parts, "; "), rowMeta{skipTools: true})
	case same > 0:
		c.report.add(StatusOK, EvidencePresent, "hardening run record hashes",
			fmt.Sprintf("%d recorded config file(s) hold what root wrote", same), rowMeta{skipTools: true})
	}
}

// noteRootPrivateHashes, for any account but root, names the files root's
// record lists whose hashes only root may read (decision 2 as amended,
// XR1-2): this account cannot read those files either, so they are checkable
// only with sudo sch verify.
func (c *runCtx) noteRootPrivateHashes() {
	if !c.hasSysRec {
		return
	}
	var priv []string
	for p, ent := range c.sysRec.Files {
		if ent.SHA256Private {
			priv = append(priv, trust.Quote(p))
		}
	}
	if len(priv) == 0 {
		return
	}
	slices.Sort(priv)
	c.report.add(StatusNA, EvidenceByDesign, "hardening run record hashes",
		fmt.Sprintf("%s: not readable by other accounts, and its hash is in root's private record; checkable only with sudo sch verify", strings.Join(priv, ", ")),
		rowMeta{skipTools: true})
}

func (c *runCtx) runUserChecks() {
	if c.sysRecErr != nil {
		c.report.add(StatusWEAK, EvidencePresent, "hardening run record",
			fmt.Sprintf("system record at %s could not be read: %s", root.RecordDir+"/"+root.RecordName, c.sysRecErr.Error()),
			rowMeta{skipTools: true})
	}
	c.noteRootPrivateHashes()
	if len(c.userRecNotes) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "hardening user record",
			strings.Join(c.userRecNotes, ". "), rowMeta{skipTools: true})
	}
	c.checkRecordedWindows()
	if !goosWindows { // sch writes nothing for all accounts there
		c.checkRebuildDrift()
		c.checkEnvLayerPropagation()
	}
	// The redirect row and decision 59's row stand here, but are worked out
	// after the tools' checks: a switch set to a tool's own value points
	// nowhere new, and that needs the tool's answer (codeswitch.go).
	envRowsAt := len(c.report.Rows)
	c.checkNonCanonicalEnvNames()
	if !goosWindows {
		c.checkRootToolOwnership(true)
		c.checkSystemNpmrcCredentials()
	}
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
	c.checkOpenFolders()
	c.checkFarFolders()
	c.checkJVMHome()
	if !goosWindows {
		c.checkPodmanConfigs()
		c.checkWrapperRows()
	}
	c.gradeShellCopies()
	c.checkPathReachability()
	n := len(c.report.Rows)
	if goosWindows {
		c.checkAccountVariables() // it asks for the version of pnpm
	}
	c.checkRedirectEnvVars()
	c.checkUnreviewedEnvNames()
	c.checkVersionSelectors()
	c.checkUnvouchedEnv()
	c.report.moveRows(n, envRowsAt)
	c.gradeCodeSwitches()
	c.gradeUnvouched()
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
	detail := "per-user hardening is present under HOME, but system files (/etc/npmrc and " + root.RecordDir + "/" + root.RecordName + ") are missing — if the container or host was rebuilt keeping only HOME, install sch as root and re-run " + c.report.againSystem() + " (or use --home-only)"
	if c.hasUserRec && c.userRec.Intent != nil && !c.userRec.Intent.HomeOnly {
		c.report.add(StatusGAP, EvidencePresent, "system layer rebuild drift", detail, rowMeta{class: ClassConfig, skipTools: true})
		return
	}
	c.report.add(StatusWEAK, EvidencePresent, "system layer rebuild drift", detail, rowMeta{skipTools: true})
}

// The platform's env layer (root.ZshenvLayer): a variable so a test runs
// the macOS rows on Linux.
var zshenvLayer = root.ZshenvLayer

// envLayerPath is the file the env layer's variables are in.
func envLayerPath() string {
	if zshenvLayer() {
		return root.ZshenvPath
	}
	return "/etc/profile.d/supply-chain-hardening.sh"
}

// envLayerName says where the variables are, in a row's words.
func envLayerName() string {
	if zshenvLayer() {
		return "sch's block in /etc/zshenv"
	}
	return envLayerPath()
}

// envVar is a variable of the env layer and the value it sets (known false
// where the profile.d script's word is not one render.ShellUnquote reads:
// then only its presence is compared). hours is not 0 for a cutoff that the
// shell counts at login, and says how far back (envfile.CutoffWord).
type envVar struct {
	name, value string
	known       bool
	hours       int
}

// loginCutoff gives a cutoff counted at login the value that a login gets
// now. An earlier login has an earlier date, which is as strict.
func (c *runCtx) loginCutoff(v envVar) envVar {
	if v.hours != 0 {
		if date, err := policy.RollingCutoff(c.opts.Now, v.hours); err == nil {
			v.value = date
		}
	}
	return v
}

// envLayerVars reads the env layer file as root's (readTrustedRootFile) and
// returns the variables sch wrote in it, with their values: the export lines
// of the profile.d script, or the fill lines of sch's block in /etc/zshenv
// (false when the file has none, or a block that is not only the lines
// envfile.ZshenvVars takes).
func (c *runCtx) envLayerVars() ([]envVar, bool) {
	if !zshenvLayer() {
		p := envLayerPath()
		data, ok := c.readTrustedRootFile(filepath.Dir(p), filepath.Base(p))
		if !ok {
			return nil, false
		}
		vars := parseExportedEnv(string(data))
		for i, v := range vars {
			vars[i] = c.loginCutoff(v)
		}
		return vars, true
	}
	data, ok := c.readZshenv()
	if !ok {
		return nil, false
	}
	b, ok, err := envfile.Zshenv.Block(data)
	if !ok || err != nil {
		return nil, false
	}
	zv, err := envfile.ZshenvVars(b)
	if err != nil {
		return nil, false
	}
	vars := make([]envVar, 0, len(zv))
	for _, v := range zv {
		vars = append(vars, c.loginCutoff(envVar{v.Name, v.Value, true, v.Hours}))
	}
	return vars, true
}

// readZshenv reads /etc/zshenv as root's (readTrustedRootFile), as far as
// root takes it (root.MaxZshenvBytes, ZSH2-3): a block root wrote in a file
// larger than verify's other files is read, not called a gap.
func (c *runCtx) readZshenv() ([]byte, bool) {
	data, _, ok := c.readTrustedRootFileCap(filepath.Dir(root.ZshenvPath), filepath.Base(root.ZshenvPath), root.MaxZshenvBytes)
	return data, ok
}

// zshNote is what a macOS propagation row adds (decision 33, ZSH1-4): which
// shells read /etc/zshenv, and whether this session's does.
const zshNote = "; only zsh reads /etc/zshenv (every zsh, login or not): a bash or sh not started from a zsh, and a GUI app or launchd job started without a shell, get none of the env layer"

// zshShells is zshNote, saying when $SHELL is not zsh (never its value:
// review EVV1-8).
func (c *runCtx) zshShells() string {
	if !zshenvLayer() {
		return ""
	}
	note := zshNote
	if sh := c.env["SHELL"]; sh != "" && filepath.Base(sh) != "zsh" {
		note += ", and this session's $SHELL is not zsh"
	}
	return note
}

// zshenvNotTaken is how verify says why a default apply wrote no block in
// /etc/zshenv (decision 36).
const zshenvNotTaken = "which sch does not take as it is, " + zshenvLeftOut

// zshenvLeftOut ends zshenvNotTaken, and why() replaces it where an earlier
// apply's block stays in the file (ZSH2-4): --env-layer=false does not take
// that out.
const zshenvLeftOut = "so sch apply leaves the env layer out (decision 36): change that and apply again, or apply with --env-layer=false to go without it"

// zshenvSeen is what this account finds at /etc/zshenv and beside it.
type zshenvSeen struct {
	ent     safefs.Entry
	data    []byte
	readErr error
	mode    uint32 // from a stat, when the file could not be read
	zwc     safefs.Kind
	zwcErr  error
	wrote   bool // root's record names /etc/zshenv: an earlier apply wrote sch's block in it
}

// zshenvWhyNot says why this account finds no block of sch's in /etc/zshenv
// that it can read (ZSH1-2, ZSH1-4), looking at the file as this account may,
// and whether applying again would give one.
func (c *runCtx) zshenvWhyNot() (why string, again bool) {
	dh, err := c.openAllowedChildDir("/etc")
	if err != nil {
		return "/etc cannot be checked (" + sanitizeText(err.Error()) + ")", false
	}
	defer dh.Close()
	var z zshenvSeen
	_, z.wrote = c.sysRec.Files[root.ZshenvPath]
	z.ent, z.data, z.readErr = safefs.ReadFile(dh, "zshenv", root.MaxZshenvBytes)
	if m, err := safefs.Stat(dh, "zshenv"); err == nil {
		z.mode = m.Info.Perm()
	}
	if m, err := safefs.Stat(dh, "zshenv.zwc"); err != nil {
		z.zwcErr = err
	} else {
		z.zwc = m.Kind
	}
	return z.why()
}

// why is zshenvWhyNot's answer for what was seen.
func (z zshenvSeen) why() (string, bool) {
	why, again := z.whyNot()
	if again || !z.wrote || errors.Is(z.readErr, unix.EACCES) || errors.Is(z.readErr, unix.EPERM) {
		return why, again
	}
	// ZSH2-4: the host changed a file sch wrote; the block an earlier apply
	// wrote is not gone with that, a default apply leaves it as it is, and
	// --env-layer=false does not take it out. (A file this account may not
	// read says so, and nothing of a block it cannot see.)
	if strings.HasSuffix(why, zshenvLeftOut) {
		return strings.TrimSuffix(why, zshenvLeftOut) + "so sch apply writes no new block in it (decision 36); " + z.earlierBlock() + ": to have this apply's values, change that and apply again", again
	}
	return why + "; " + z.earlierBlock(), again
}

// earlierBlock says what is in force of the block an earlier apply wrote in
// /etc/zshenv (root's record names the file) now that sch does not take it.
func (z zshenvSeen) earlierBlock() string {
	const keep = "; while the file is so, sch apply neither updates it nor, with --env-layer=false, takes it out"
	if z.readErr == nil && z.ent.Kind == safefs.Regular && envfile.Zshenv.Intact(z.data) {
		// ZFU1-2: in force only past the host's lines above it.
		return root.ZshenvBlockInForce(envfile.Zshenv.AboveIntact(z.data), z.zwcErr != nil || z.zwc != safefs.Missing) + keep
	}
	return "an earlier apply wrote sch's block in it (root's record names the file): what of that block the change kept is still in force, with that apply's values" + keep
}

// whyNot is why without what an earlier block leaves in force.
func (z zshenvSeen) whyNot() (string, bool) {
	switch err := z.readErr; {
	case (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) && z.mode&0o004 != 0:
		// ZFU1-7: the mode lets others read it, so something else denies
		// this account: an ACL, or another access policy.
		return fmt.Sprintf("this account cannot read /etc/zshenv, though its mode (%04o) lets every account read it: an ACL or another access policy denies it, so its zsh skips the file and sch's block with it; applying again does not change that, and sch does not take a file with an ACL", z.mode), false
	case errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM):
		// ZSH1-4: re-running apply does not help, it keeps the mode.
		return fmt.Sprintf("this account cannot read /etc/zshenv (mode %04o), so its zsh skips the file and sch's block with it; sch apply keeps the file's mode, so applying again does not change that: a mode every account may read (0644) does", z.mode), false
	case safefs.IsTooLarge(err):
		// ZSH2-3: verify reads as far as root takes it.
		return fmt.Sprintf("/etc/zshenv is larger than sch takes (%d MiB), %s", root.MaxZshenvBytes>>20, zshenvNotTaken), false
	case err != nil:
		return "/etc/zshenv cannot be read (" + sanitizeText(err.Error()) + ")", false
	case z.ent.Kind == safefs.Missing:
		return "there is no /etc/zshenv", true
	case z.ent.Kind == safefs.Symlink:
		return "/etc/zshenv is " + z.ent.Kind.String() + " (nix-darwin makes one there), " + zshenvNotTaken, false
	case z.ent.Kind != safefs.Regular:
		// ZSH2-5: the parenthesis on nix-darwin fits a link only.
		return "/etc/zshenv is " + z.ent.Kind.String() + ", " + zshenvNotTaken, false
	}
	if z.zwcErr != nil || z.zwc != safefs.Missing {
		return "/etc/zshenv.zwc is beside /etc/zshenv (or cannot be told), and zsh reads it in place of /etc/zshenv when it is not older, " + zshenvNotTaken, false
	}
	if z.ent.ACL || z.ent.ACLRefusal != "" {
		return "/etc/zshenv has an ACL, " + zshenvNotTaken, false
	}
	if z.ent.Info.UID != 0 || z.ent.Info.Mode&0o022 != 0 {
		return fmt.Sprintf("/etc/zshenv is not a file only root may write (uid %d, mode %04o), so a block in it is not taken as sch's", z.ent.Info.UID, z.ent.Info.Perm()), true
	}
	blk, has, err := envfile.Zshenv.Block(z.data)
	switch {
	case err != nil:
		return "/etc/zshenv holds what sch does not take as it is (" + err.Error() + "), " + zshenvLeftOut, false
	case !has:
		return "/etc/zshenv holds no block of sch's", true
	}
	if _, err := envfile.ZshenvVars(blk); err != nil {
		return "sch's block in /etc/zshenv is not as sch writes it (" + err.Error() + ")", true
	}
	return "sch's block in /etc/zshenv cannot be read", true
}

func (c *runCtx) checkEnvLayerPropagation() {
	if c.homeOnly || c.opts.ApplyRun || (c.intent != nil && !c.intent.EnvLayer) {
		reason := "not requested by this host's configuration"
		if c.homeOnly {
			reason = "applied with --home-only (writes no system env layer)"
		} else if c.opts.ApplyRun {
			reason = "skipped during --apply-run (start a new login shell to check propagation)"
		} else if left := c.earlierEnvLayer(); left != "" {
			c.report.add(StatusWEAK, EvidencePresent, "env layer propagation", left+c.zshShells(), rowMeta{skipTools: true})
			return
		}
		c.report.add(StatusNA, EvidenceByDesign, "env layer propagation", reason, rowMeta{skipTools: true})
		return
	}
	name, shells := envLayerName(), c.zshShells()
	vars, ok := c.envLayerVars()
	if !ok {
		why, again := "", true
		if zshenvLayer() {
			why, again = c.zshenvWhyNot()
		}
		if c.wantEnvLayer {
			detail := name + " is missing despite env_layer=true in declared intent; re-run " + c.report.againSystem()
			if zshenvLayer() {
				// Decision 36 and ZSH1-4: why, and whether applying again helps.
				detail = why
				if again {
					detail += "; re-run " + c.report.againSystem()
				}
				detail += "; config files still apply"
			}
			c.report.add(StatusGAP, EvidencePresent, "env layer propagation", detail+shells,
				rowMeta{class: ClassConfig, skipTools: true})
		} else {
			none := "no " + name + " installed"
			if zshenvLayer() {
				none = why
			}
			c.report.add(StatusWEAK, EvidencePresent, "env layer propagation",
				none+"; config files still apply, shell env overrides do not"+shells,
				rowMeta{skipTools: true})
		}
		return
	}
	if len(vars) == 0 {
		c.report.add(StatusWEAK, EvidencePresent, "env layer propagation",
			name+" exports no recognized variables"+shells,
			rowMeta{skipTools: true})
		return
	}
	// ZSH1-4: each variable's value is compared, not only its presence.
	// DECISION FOR ERIC: v2's row (action/verify.sh scv_env_presence)
	// compares presence only. A value other than the env layer's is named,
	// never printed (rule 1.9). Decision 43 (ZSH2-2): only protective
	// variables count (envclass.go); a preference of this session's own, or
	// one it lacks, is a note. DECISION FOR ERIC: v2 counted every missing
	// variable, a preference included; decision 43 speaks of a preference's
	// value, and an unset one is taken the same way here. Decision 45: a
	// protective variable at least as strict as the layer's (envOrders) is a
	// note too; a weaker value, or one sch cannot compare, counts.
	// Decision 52 (ZFU2-4): every spelling of the variable its tool reads
	// (envcase.go) is this session's value of it, and each is judged and
	// named: which wins where several are set depends on their order in the
	// environment, which sch does not see.
	present, protective := 0, 0
	var missing, differ, stricter, prefOwn, prefUnset []string
	c.layerCompared = map[string]bool{}
	for _, v := range vars {
		if v.known {
			c.layerCompared[envKey(v.name)] = true
		}
		spell := envSpellings(c.env, v.name)
		switch pref := envPreference(v.name); {
		case pref && len(spell) == 0:
			prefUnset = append(prefUnset, v.name)
		case pref:
			for _, k := range spell {
				// Decision 63.1: a preference changes no gate (envclass.go).
				c.envOK[k] = true
				if v.known && c.env[k] != v.value {
					prefOwn = append(prefOwn, k)
				}
			}
		case len(spell) == 0:
			protective++
			missing = append(missing, v.name)
		default:
			protective++
			present++
			for _, k := range spell {
				switch got := c.env[k]; {
				case !v.known:
				case got == v.value:
					c.envOK[k] = true
				case envAtLeastAsStrict(v.name, v.value, got):
					c.envOK[k] = true
					stricter = append(stricter, k)
				default:
					c.envNamed[k] = true
					differ = append(differ, k)
				}
			}
		}
	}
	sort.Strings(missing)
	sort.Strings(differ)
	sort.Strings(stricter)
	stale, none := "non-login shell or stale session", "non-login shell loaded no startup file"
	if zshenvLayer() {
		stale, none = "stale session, or a later startup file unset them", "this shell did not read /etc/zshenv"
	}
	other := ""
	if len(differ) > 0 {
		other = fmt.Sprintf("%d set to a value other than the env layer's (%s), weaker than it or not one sch can compare (decision 45): this session's own, a startup file read after the env layer, or a session from before the last apply", len(differ), summarizeEnvNames(differ, 5))
	}
	// what counts: "variable(s)", or "protective variable(s)" where the
	// layer also holds preferences.
	what := "variable(s)"
	if protective < len(vars) {
		what = "protective variable(s)"
	}
	note := stricterNote(stricter) + preferenceNote(prefOwn, prefUnset)
	values := "with its values"
	if len(stricter) > 0 {
		values = "with its values or ones at least as strict"
	}
	switch {
	case protective == 0:
		c.report.add(StatusWEAK, EvidencePresent, "env layer propagation",
			name+" exports no protective variable (decision 43)"+note+shells,
			rowMeta{skipTools: true})
	case present == protective && len(differ) == 0:
		c.report.add(StatusOK, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("all %d %s from %s are set in this shell, %s%s%s", protective, what, name, values, note, shells),
			rowMeta{skipTools: true})
	case present == protective:
		c.report.add(StatusWEAK, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("all %d %s from %s are set in this shell, %s; config files still apply, and the tool rows say what each tool reads%s%s", protective, what, name, other, note, shells),
			rowMeta{skipTools: true})
	case present > 0:
		if other != "" {
			other = "; " + other
		}
		c.report.add(StatusWEAK, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("%d of %d env-layer %s set in this shell (missing: %s) — %s%s; config files still apply%s%s",
				present, protective, what, summarizeEnvNames(missing, 5), stale, other, note, shells),
			rowMeta{skipTools: true})
	default:
		c.report.add(StatusGAP, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("0 of %d %s from %s are set in this shell — %s; config files still apply, repo-local overrides are not blocked by env vars%s", protective, what, name, none, shells),
			rowMeta{class: ClassConfig, skipTools: true})
	}
}

// earlierEnvLayer says, where this host's configuration does not ask for
// the env layer, what an earlier apply's env layer leaves in force (ZFU1-3):
// root's record names the env layer's file, and sch apply without the env
// layer (--env-layer=false) neither updates nor takes out what is in it, nor
// does an apply whose write of it failed. "" where the record does not name
// the file, or sch's variables are not in it.
func (c *runCtx) earlierEnvLayer() string {
	if _, ok := c.sysRec.Files[envLayerPath()]; !ok {
		return ""
	}
	const off = "this host's configuration does not ask for the env layer, but "
	// ZFU2-5: and the way out for a host that is to have no env layer.
	const keep = "; sch apply without the env layer (--env-layer=false) neither updates it nor takes it out: apply with the env layer to update it, or, to take it out, run sch remove, then sch apply --env-layer=false"
	if vars, ok := c.envLayerVars(); ok && len(vars) > 0 {
		return fmt.Sprintf("%s%s from an earlier apply is still there, with that apply's values (%d variable(s)), and a shell that reads it gets them%s", off, envLayerName(), len(vars), keep)
	}
	if !zshenvLayer() {
		return ""
	}
	// A /etc/zshenv sch does not take as it is: what of the block is in
	// force, as the rows say where the env layer is asked for (ZSH2-4).
	if why, again := c.zshenvWhyNot(); !again && strings.Contains(why, "earlier apply") {
		return off + why
	}
	return ""
}

// stricterNote is the propagation row's note on the protective variables
// this session sets to a value at least as strict as the env layer's, by
// name only (decision 45): they do not count against the host.
func stricterNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("; note: %d protective variable(s) set to a value at least as strict as the env layer's (%s): that does not count against the host (decision 45)", len(names), summarizeEnvNames(names, 7))
}

// preferenceNote is the propagation row's note on the env layer's
// preferences that this session sets otherwise (own) or lacks (unset), by
// name only (decision 43): they do not count against the host.
func preferenceNote(own, unset []string) string {
	var parts []string
	if len(own) > 0 {
		sort.Strings(own)
		parts = append(parts, fmt.Sprintf("%d with this session's own value (%s)", len(own), summarizeEnvNames(own, 7)))
	}
	if len(unset) > 0 {
		sort.Strings(unset)
		parts = append(parts, fmt.Sprintf("%d not set (%s)", len(unset), summarizeEnvNames(unset, 7)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; note: of the env layer's preference variables, " + strings.Join(parts, " and ") + ": a preference protects nothing, so this does not count against the host (decision 43)"
}

// parseExportedEnv reads the profile.d script's export lines: each variable
// once (the first line), and its value where render.ShellUnquote reads the
// word the template wrote.
func parseExportedEnv(body string) []envVar {
	var vars []envVar
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "export ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(t, "export "))
		k, raw, ok := strings.Cut(rest, "=")
		if !ok || !isEnvKeyName(k) || seen[k] {
			continue
		}
		seen[k] = true
		if hours, fixed, ok := envfile.ParseCutoffWord(raw); ok {
			vars = append(vars, envVar{k, fixed, true, hours})
			continue
		}
		v, known := render.ShellUnquote(raw)
		vars = append(vars, envVar{k, v, known, 0})
	}
	sort.Slice(vars, func(i, j int) bool { return vars[i].name < vars[j].name })
	return vars
}

func isEnvKeyName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9' && i > 0) || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// redirectEnvVars lists variables that redirect tool configs or
// inject code loaders. Only names are reported — never values (rule 1.9).
var redirectEnvVars = []string{
	"PIP_CONFIG_FILE",
	"UV_CONFIG_FILE",
	"BUNFIG_TOML",
	"BUNDLE_USER_CONFIG",
	"BUNDLE_APP_CONFIG",
	"POETRY_CONFIG_DIR",
	"GOENV",
	"NODE_OPTIONS",
	"PYTHONPATH",
	// PYTHONSTARTUP, named here from decision 57, is vouched since decision
	// 63.1: Python runs it only in an interactive session (envvouch.go).
	// Decision 55 (codeswitch.go): the language runtimes' own hooks, as
	// NODE_OPTIONS and PYTHONPATH. Each ran code in the tool's process
	// (MEASURED, round 2E-zshenv-followup2-4): a .pth file under
	// PYTHONUSERBASE ran in pip; PYTHONHOME replaces the standard library;
	// RUBYOPT and RUBYLIB loaded a file in bundle; PHP_INI_SCAN_DIR and PHPRC
	// added an ini whose auto_prepend_file ran in Composer. And two that
	// change which cargo runs, and the cargo row asks that one: RUSTUP_TOOLCHAIN
	// (a path is taken as a toolchain, which sch does not start) and RUSTUP_HOME
	// ran another cargo. BUN_OPTIONS is named whatever it carries; with
	// --config it also makes the bun rows GAP (decision 58, codeswitch.go).
	"PYTHONUSERBASE",
	"PYTHONHOME",
	"RUBYOPT",
	"RUBYLIB",
	"PHP_INI_SCAN_DIR",
	"PHPRC",
	"RUSTUP_TOOLCHAIN",
	"RUSTUP_HOME",
	"BUN_OPTIONS",
	"CARGO_HOME",
	"RUSTC_WRAPPER",
	"COMPOSER_HOME",
	"COMPOSER_ALLOW_SUPERUSER",
	// Decision 60 (envinventory.go): go's own hooks, as RUSTC_WRAPPER:
	// GOCACHEPROG runs a program that supplies build outputs; GOAUTH runs a
	// program on every module fetch (GOFLAGS is judged by value below). And
	// the variables that make a tool trust another TLS certificate
	// authority, or none, for a registry whose answers carry the publish
	// times the age gates read (go's checksum database is signed, so go is
	// not among them).
	"GOCACHEPROG",
	"GOAUTH",
	// Ruby's own hook, as RUBYOPT: every ruby that loads RubyGems requires
	// the file BUNDLER_SETUP names (RubyGems 3.4.20 and 3.6.9, CHECKED).
	// PHP_BINARY: the PHP Composer restarts itself and runs scripts with.
	"BUNDLER_SETUP",
	"PHP_BINARY",
	// Decision 60 (envinventory.go): more of the same kind. RubyGems
	// evaluates the Gemfile RUBYGEMS_GEMDEPS names at every start; GEMRC
	// replaces ~/.gemrc (sources, ssl_verify_mode); Composer restarts PHP
	// with the ini files COMPOSER_ORIGINAL_INIS lists; Python loads cached
	// bytecode from PYTHONPYCACHEPREFIX and its library from
	// PYTHONPLATLIBDIR; pip and Poetry import the keyring backend
	// PYTHON_KEYRING_BACKEND names; virtualenv seeds Poetry's environments
	// from VIRTUALENV_OVERRIDE_APP_DATA or the file VIRTUALENV_CONFIG_FILE
	// names; cargo runs RUSTC (and RUSTC_WORKSPACE_WRAPPER) to resolve too.
	"RUBYGEMS_GEMDEPS",
	"GEMRC",
	"COMPOSER_ORIGINAL_INIS",
	"PYTHONPYCACHEPREFIX",
	"PYTHONPLATLIBDIR",
	"PYTHON_KEYRING_BACKEND",
	"VIRTUALENV_OVERRIDE_APP_DATA",
	"VIRTUALENV_CONFIG_FILE",
	"RUSTC",
	"RUSTC_WORKSPACE_WRAPPER",
	"RUSTUP_OVERRIDE_UNIX_FALLBACK_SETTINGS",
	"DEBIAN_RUBY_STANDALONE",
	"NODE_EXTRA_CA_CERTS",
	"NODE_TLS_REJECT_UNAUTHORIZED",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"NODE_USE_SYSTEM_CA",
	"OPENSSL_CONF",
	"_PIP_STANDALONE_CERT",
	// Decision 64: nothing the inventory lists is silent (envinventory.go).
	// node's compile cache (ZFU2g-2, MEASURED by review 7: a forged entry
	// under NODE_COMPILE_CACHE ran in npm 11.21.3, a Corepack yarn and yarn
	// 4.19.0, and set the age gate to 0) and Yarn Classic's and Corepack's
	// v8-compile-cache (REASONED: the same check); Python imports the
	// module a PYTHONWARNINGS category names (CPython warnings.py
	// _getcategory, CHECKED); RubyGems and Bundler load gems from GEM_HOME
	// and GEM_PATH, and Debian's RubyGems moves its gem directory where
	// DEBIAN_DISABLE_RUBYGEMS_INTEGRATION is set (decision 57 kept the
	// first two off the row; 64 names them); node takes the proxy
	// variables where NODE_USE_ENV_PROXY is set (the proxy variables
	// themselves: proxyEnvName).
	"NODE_COMPILE_CACHE",
	"V8_COMPILE_CACHE_CACHE_DIR",
	"PYTHONWARNINGS",
	"GEM_HOME",
	"GEM_PATH",
	"DEBIAN_DISABLE_RUBYGEMS_INTEGRATION",
	"NODE_USE_ENV_PROXY",
	// CPython on macOS takes sys.executable from these, which pip re-runs
	// and Poetry builds its environments from (envinventory.go, CHECKED).
	"PYTHONEXECUTABLE",
	"__PYVENV_LAUNCHER__",
}

func (c *runCtx) checkRedirectEnvVars() {
	seen := map[string]bool{}
	// flag names each spelling of name its tool reads (decision 52) whose
	// value bad reports.
	if c.judgedEnv == nil {
		c.judgedEnv = map[string]bool{}
	}
	flag := func(name string, bad func(string) bool) {
		c.judgedEnv[envKey(name)] = true
		for _, k := range envSpellingsWhere(c.env, name, bad) {
			seen[k] = true
		}
	}
	// Decision 63.1: each spelling a value check here passed changes
	// nothing (envvouch.go), unless something names it.
	defer func() {
		for k := range c.env {
			if seen[k] {
				c.envNamed[k] = true
			} else if c.judgedEnv[envKey(k)] || c.judgedEnv[k] {
				c.envOK[k] = true
			}
		}
	}()
	set := func(v string) bool { return v != "" }
	setTrim := func(v string) bool { return strings.TrimSpace(v) != "" }
	for _, name := range redirectEnvVars {
		flag(name, set)
	}
	for _, name := range certificateEnv { // git's have no family that names them
		if strings.HasPrefix(name, "GIT_") {
			flag(name, set)
		}
	}
	// Decisions 55 and 58: switches that make a tool run other code or read
	// a settings file verify does not (codeswitch.go).
	for _, sw := range codeSwitches {
		for _, k := range c.switchTaken(sw) {
			seen[k] = true
		}
	}
	wantNpmDays := float64(policy.NpmMinReleaseAgeDays(c.wantHours))
	wantPnpmMin := policy.PnpmMinReleaseAgeMinutes(c.wantHours)
	flag("npm_config_before", func(string) bool { return true })
	notTrue := func(v string) bool { return !strings.EqualFold(strings.TrimSpace(v), "true") }
	flag("npm_config_ignore_scripts", notTrue)
	// sch writes ignore-extension=true (npm 12 runs .npm-extension.cjs
	// otherwise), and npm run passes it on to every script.
	flag("npm_config_ignore_extension", notTrue)
	flag("pnpm_config_ignore_scripts", notTrue)
	flag("npm_config_min_release_age", func(v string) bool {
		days, err := parsePosFloat(v)
		return err != nil || days < wantNpmDays
	})
	excludes := func(v string) bool { tv := strings.TrimSpace(v); return tv != "" && tv != "[]" }
	flag("npm_config_min_release_age_exclude", excludes)
	flag("npm_config_allow_git", func(v string) bool {
		tv := strings.TrimSpace(v)
		return tv != "" && !strings.EqualFold(tv, "none")
	})
	for _, name := range []string{"pnpm_config_minimum_release_age", "npm_config_minimum_release_age"} {
		flag(name, func(v string) bool {
			mins, err := parsePosFloat(v)
			return err != nil || mins < float64(wantPnpmMin)
		})
	}
	flag("pnpm_config_minimum_release_age_exclude", excludes)
	flag("npm_config_minimum_release_age_exclude", excludes)
	// Decision 48: anything but true can leave pnpm's age gate lenient
	// (pnpmStrictOff).
	flag(pnpmStrictEnv, func(v string) bool { return v != "true" })
	flag("pnpm_config_block_exotic_subdeps", isComposerFalsy)
	flag("npm_config_block_exotic_subdeps", isComposerFalsy)
	flag("GOSUMDB", func(v string) bool { return strings.TrimSpace(v) != "sum.golang.org" })
	flag("GOTOOLCHAIN", nonLocalGoToolchain)
	flag("GONOSUMDB", setTrim)
	flag("GOPRIVATE", setTrim)
	flag("GO111MODULE", func(v string) bool { return v == "off" })
	// Bundler 4.1.2 (CHECKED): each BUNDLER_ORIG_<KEY> becomes KEY
	// (RUBYOPT, RUBYLIB among them) for the Bundler it switches to.
	for k, v := range c.env {
		if strings.HasPrefix(k, "BUNDLER_ORIG_") && v != "" {
			seen[k] = true
		}
	}
	if c.rowFound("cargo publish-age gate") {
		// cargo 1.100.1 and cargo-cooldown 0.4.2 (CHECKED, envinventory.go):
		// cargo's own hooks, read in release builds (run argv[1] as rustc,
		// stop the config walk, nightly features on a stable cargo, no
		// known_hosts for git), and the cargo-cooldown settings that turn
		// off or move the gate the cargo row's file is for.
		for _, k := range []string{"__CARGO_FIX_PLZ", "__CARGO_TEST_ROOT", "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS",
			"__CARGO_TEST_DISABLE_GLOBAL_KNOWN_HOST", "RUSTC_BOOTSTRAP", "COOLDOWN_MINUTES", "COOLDOWN_ENFORCEMENT",
			"COOLDOWN_SKIP_REGISTRIES", "COOLDOWN_NOW", "COOLDOWN_FALLBACK_ACCEPT", "COOLDOWN_CARGO_COMPATIBLE_ACCEPT",
			"COOLDOWN_INCOMPATIBLE_PUBLISH_AGE", "COOLDOWN_LOCKFILE_BASELINE", "COOLDOWN_CACHE_DIR", "COOLDOWN_BACKEND",
			"COOLDOWN_TTL_SECONDS"} {
			if c.env[k] != "" {
				seen[k] = true
			}
		}
		for _, k := range c.cargoAgeEnvOff() {
			c.judgedEnv[k] = true
			seen[k] = true
		}
	}
	for _, k := range []string{"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", "__CARGO_TEST_INVOCATION_TIME", "__CARGO_TEST_CRATES_IO_URL_DO_NOT_USE_THIS"} {
		c.judgedEnv[k] = true
	}
	// A GOFLAGS word other than the env layer's own -mod= (goflags_mod) can
	// run another program for every build tool (-toolexec), swap source
	// files (-overlay), or take module hashes from another go.sum (-modfile,
	// also a switch: codeswitch.go). Split as go splits it (goFlagsWords).
	flag("GOFLAGS", func(v string) bool { return goFlags(v).redirect })
	for _, k := range composerPolicyKeys {
		flag(k, func(v string) bool {
			if invalidComposerSetting(k, v, c.composerVer) {
				return true
			}
			if !composerOptionApplies(k, c.composerVer, c.env) {
				return false
			}
			switch k {
			case "COMPOSER_AUDIT_ABANDONED":
				return v != "fail"
			case "COMPOSER_POLICY_ABANDONED_BLOCK", "COMPOSER_SECURITY_BLOCKING_ABANDONED":
				// sch does not block abandoned packages, so off changes
				// nothing. An invalid value was handled above.
				return false
			case "COMPOSER_POLICY_COOLDOWN_PERIOD":
				sec, ok := parseComposerPeriodSeconds(v)
				return v != "" && (!ok || sec < policy.ComposerCooldownSeconds(c.wantHours))
			}
			return isComposerFalsy(v)
		})
	}
	for _, k := range []string{"COMPOSER_NO_SECURITY_BLOCKING", "COMPOSER_NO_BLOCKING", "COMPOSER_NO_AUDIT"} {
		flag(k, func(v string) bool { return composerOptionApplies(k, c.composerVer, c.env) && composerCommandSwitch(v) })
	}
	flag("DOTNET_NUGET_SIGNATURE_VERIFICATION", func(v string) bool { return strings.TrimSpace(v) != "" && isComposerFalsy(v) })
	shorterDays := func(want int) func(string) bool {
		return func(v string) bool {
			if strings.TrimSpace(v) == "" {
				return false
			}
			d, err := parsePosFloat(v)
			return err != nil || d < float64(want)
		}
	}
	flag("POETRY_SOLVER_MIN_RELEASE_AGE", shorterDays(policy.PoetryMinReleaseAgeDays(c.wantHours)))
	// Bundler 4.1.2 takes only a whole number of days and ignores any other
	// value (Gem::CooldownSettings.days, CHECKED; ZFU2g-9).
	flag("BUNDLE_COOLDOWN", func(v string) bool {
		if strings.TrimSpace(v) == "" {
			return false
		}
		d, ok := rubyDays(v)
		return !ok || d < policy.BundlerCooldownDays(c.wantHours)
	})
	flag("YARN_ENABLE_SCRIPTS", yarnScriptsOn)
	flag("YARN_NPM_MINIMAL_AGE_GATE", func(v string) bool {
		return strings.TrimSpace(v) != "" && !yarnAgeCoversHours(policy.MustVersion("4.11.0"), strings.TrimSpace(v), c.wantHours)
	})
	flag("UV_EXCLUDE_NEWER", func(v string) bool {
		return strings.TrimSpace(v) != "" && !cutoffCoversWindow(v, c.opts.Now, c.wantHours, true, false)
	})
	flag("PIP_ONLY_BINARY", pipOnlyBinaryOverride)
	flag("PIP_NO_BINARY", pipNoBinaryOverride)
	flag("PIP_UPLOADED_PRIOR_TO", func(v string) bool {
		return strings.TrimSpace(v) != "" && !cutoffCoversWindow(v, c.opts.Now, c.wantHours, false, true)
	})
	// Decision 48's question asked of the other tools: each of these, in the
	// caller's environment, let an exact pin younger than the gate install,
	// while the tool's own config query still reported the gate (MEASURED:
	// uv 0.13.15, Poetry 2.5.3, yarn 4.19.0). UV_NO_CONFIG drops uv.toml
	// whole; the others exempt the packages or indexes they name.
	for _, k := range []string{"UV_NO_CONFIG", "POETRY_SOLVER_MIN_RELEASE_AGE_EXCLUDE", "POETRY_SOLVER_MIN_RELEASE_AGE_EXCLUDE_SOURCE", "YARN_NPM_PREAPPROVED_PACKAGES"} {
		flag(k, setTrim)
	}
	// Decision 64 (ZFU2g-2): node's compile cache under the temporary
	// directory, where the session moves it, for the tools that turn the
	// cache on.
	if k := c.tmpdirMoved(); k != "" && c.nodeCacheToolFound() {
		seen[k] = true
	}
	for k, v := range c.env {
		// Decision 61: the proxy variables are named (proxyEnvName); and
		// pnpm 11 and 12 take built packages from a remote cache these name.
		if v != "" && (proxyEnvName(k) || pnpmRemoteCacheName(k) && c.checkedTools["pnpm"] != "" && !pnpmIs10(c)) {
			seen[k] = true
		}
		// virtualenv 20 (Poetry 2.5.3's, CHECKED) reads every option from a
		// VIRTUALENV_ name: --extra-search-dir seeds pip from a directory,
		// --python picks the interpreter.
		if v != "" && strings.HasPrefix(k, "VIRTUALENV_") && c.checkedTools["poetry"] != "" {
			seen[k] = true
		}
		// pnpm 11 bundles node-gyp-build, which loads a native addon from
		// the directory a <PACKAGE>_PREBUILD names (dist/pnpm.mjs:148761,
		// CHECKED); any pnpm found names them all.
		if v != "" && strings.HasSuffix(k, "_PREBUILD") && c.checkedTools["pnpm"] != "" {
			seen[k] = true
		}
		// RubyGems activates a gem's executable at the release a
		// GEM_REQUIREMENT_<NAME> allows (lib/rubygems.rb env_requirement,
		// CHECKED); GEM_REQUIREMENT_BUNDLER is a code switch.
		if v != "" && strings.HasPrefix(k, "GEM_REQUIREMENT_") && k != "GEM_REQUIREMENT_BUNDLER" && c.checkedTools["bundle"] != "" {
			seen[k] = true
		}
	}
	if len(seen) == 0 {
		return
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sort.Strings(names)
	c.report.add(StatusWEAK, EvidenceFunctional, "env config-redirect vars",
		fmt.Sprintf("%s can redirect or relax tool config in this session (values omitted)", envNameList(names)),
		rowMeta{skipTools: true})
}

// checkNonCanonicalEnvNames names the session's variables in a tool's name
// family (npm_config_, pnpm_config_, yarn_, pip_, in any ASCII case) that
// are not in canonical form, whatever their values (decision 54,
// envNonCanonical): Yarn collapses and strips separators, pip strips a
// leading --, npm and pnpm 10 expand ${VAR} in a name, and a non-ASCII
// letter may fold, so such a name can set one of the tool's settings by a
// spelling verify's own matching does not take. Names only: no value is
// printed, whatever the name looks like (rule 1.9).
func (c *runCtx) checkNonCanonicalEnvNames() {
	byNs := make([][]string, len(envNamespaces))
	for k := range c.env {
		if i := envNonCanonical(k); i >= 0 {
			byNs[i] = append(byNs[i], k)
			c.envNamed[k] = true
		}
	}
	var parts []string
	for i, names := range byNs {
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		parts = append(parts, fmt.Sprintf("%s (may change %s)", envNameList(names), envNamespaces[i].tools))
	}
	if len(parts) == 0 {
		return
	}
	c.report.add(StatusWEAK, EvidenceFunctional, "env non-canonical names",
		"caller environment sets variable(s) in a tool's name family whose names are not in canonical form (a doubled, leading or trailing separator, a dot, a space, --, ${ or a non-ASCII character); the tool may read one as one of its settings by a spelling verify does not judge (names only, values omitted; decision 54): "+strings.Join(parts, "; "),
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
	fh, err := dh.OpenFileAt(".npmrc")
	if err != nil {
		return
	}
	defer fh.Close()
	fi := fh.Info()
	if !fi.IsRegular() || !fi.SameFile(meta.Info) || fi.Size > maxConfigBytes {
		return
	}
	data, err := io.ReadAll(io.LimitReader(fh.File(), maxConfigBytes+1))
	if err != nil || int64(len(data)) > maxConfigBytes {
		return
	}
	if keys := npmrc.CredentialKeys(data); len(keys) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "npm user npmrc credentials",
			fmt.Sprintf("%s is world-readable (mode %04o) and holds credential key(s) (labels only): %s — run chmod 0600 ~/.npmrc",
				trust.Quote(filepath.Join(c.opts.Home, ".npmrc")), fi.Mode&0o777, strings.Join(keys, ", ")),
			rowMeta{skipTools: true})
	}
}

func (c *runCtx) checkRootToolOwnership(scanNodeModules bool) {
	var bad []string
	for _, rule := range c.opts.Allow.Rules {
		if !rule.Dir || !slices.Contains(rule.Ops, root.OpWrap) {
			continue
		}
		dh, err := c.openAllowedChildDir(rule.Path)
		if err != nil {
			if !isNotExist(err) {
				bad = append(bad, fmt.Sprintf("%s (%s)", trust.Quote(rule.Path), err.Error()))
			}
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
	truncated := false
	if scanNodeModules {
		nmBad, nmTrunc := c.scanRootTree("/usr/local/lib/node_modules", maxNodeModScan)
		bad = append(bad, nmBad...)
		truncated = nmTrunc
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		truncNote := ""
		if truncated {
			truncNote = fmt.Sprintf(" (scan capped at %d entries)", maxNodeModScan)
		}
		c.report.add(StatusWEAK, EvidencePresent, "root tool directory ownership",
			fmt.Sprintf("%d non-root, untrusted, or group/world-writable entry(ies) under root tool/helper trees%s: %s", len(bad), truncNote, summarizeList(bad, 5)),
			rowMeta{skipTools: true})
		return
	}
	if truncated {
		c.report.add(StatusWEAK, EvidencePresent, "root tool directory ownership",
			fmt.Sprintf("checked entries in root wrapper bin directories and first %d entries of /usr/local/lib/node_modules (scan truncated; inspect remaining entries manually)", maxNodeModScan),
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
// Non-ENOENT errors on rootPath itself are reported rather than silently treated
// as absent (P2B1-1).
func (c *runCtx) scanRootTree(rootPath string, limit int) ([]string, bool) {
	dh, err := root.OpenAllowedDirReadOnly(c.opts.Resolver, c.opts.Allow, rootPath)
	if err != nil {
		if isNotExist(err) {
			return nil, false
		}
		return []string{fmt.Sprintf("%s (%s)", trust.Quote(rootPath), err.Error())}, false
	}
	defer dh.Close()
	var bad []string
	visited := 0
	truncated := false
	var walk func(h *trust.Handle, dir string, depth int)
	walk = func(h *trust.Handle, dir string, depth int) {
		if depth > 4 {
			return
		}
		if visited >= limit {
			truncated = true
			return
		}
		want := limit - visited + 1
		names, err := h.File().Readdirnames(want)
		if err != nil && len(names) == 0 {
			return
		}
		if len(names) > limit-visited {
			truncated = true
			names = names[:limit-visited]
		}
		sort.Strings(names)
		for _, n := range names {
			if visited >= limit {
				truncated = true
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
			if meta.Kind == safefs.Directory {
				if depth < 4 {
					sub, serr := h.OpenDirAt(n)
					if serr == nil {
						walk(sub, full, depth+1)
						sub.Close()
					} else if !isNotExist(serr) {
						bad = append(bad, fmt.Sprintf("%s (untrusted subdirectory)", trust.Quote(full)))
					}
				} else {
					truncated = true
				}
			}
		}
	}
	walk(dh, rootPath, 0)
	return bad, truncated
}

// envLayerMark is a variable that each env layer of sch sets, whatever tools it
// was written for (NPM_CONFIG_IGNORE_SCRIPTS is not: decision 83).
var envLayerMark = envfile.Var{Name: "GOTOOLCHAIN", Value: "local"}

const sourceBuildsAllowed = "packages may be built from source; sch apply --block-source-builds refuses them"

func (c *runCtx) checkRootConfigFiles() {
	checkFile := func(dir, name, protection, label string, matchFn func([]byte) bool) {
		data, ok := c.readTrustedRootFile(dir, name)
		full := dir + "/" + name
		if !ok {
			c.report.add(StatusGAP, EvidencePresent, protection,
				fmt.Sprintf("%s is absent or untrusted; run %s", full, c.report.againSystem()),
				rowMeta{class: ClassConfig, skipTools: true})
			return
		}
		if matchFn(data) {
			c.report.add(StatusWEAK, EvidencePresent, protection,
				fmt.Sprintf("%s actively sets %s (file presence only; run sch verify as a normal user for tool readback)", full, label),
				rowMeta{skipTools: true})
			return
		}
		c.report.add(StatusGAP, EvidencePresent, protection,
			fmt.Sprintf("%s exists but is missing expected active hardening (%s)", full, label),
			rowMeta{class: ClassConfig, skipTools: true})
	}
	checkFile("/etc", "npmrc", "npm system config", "ignore-scripts=true", func(b []byte) bool {
		v, ok := npmrc.EffectiveIgnoreScripts(b)
		return ok && v
	})
	if c.wantNoSource {
		checkFile(root.PipConfigDir, "pip.conf", "pip system config", "only-binary = :all:", pipFileBlocksSources)
		// File ownership cannot establish the scope of no-build.
		checkFile("/etc/uv", "uv.toml", "uv system config", "no-build = true", func(b []byte) bool {
			return readToolTOML(string(b))["no-build"] == "true"
		})
	} else {
		checkFile(root.PipConfigDir, "pip.conf", "pip system config", "uploaded-prior-to", pipFileWaits)
		checkFile("/etc/uv", "uv.toml", "uv system config", "exclude-newer", func(b []byte) bool {
			return readToolTOML(string(b)).text("exclude-newer") != ""
		})
	}
	if c.wantEnvLayer && zshenvLayer() {
		c.checkZshenvBlockRow()
	} else if c.wantEnvLayer {
		checkFile("/etc/profile.d", "supply-chain-hardening.sh", "env layer profile script", "export "+envLayerMark.Name+"="+envLayerMark.Value, func(b []byte) bool {
			return hasExportedEnvValue(string(b), envLayerMark.Name, envLayerMark.Value)
		})
	} else if left := c.earlierEnvLayer(); left != "" {
		// ZFU1-3: an earlier apply's env layer is still in force.
		c.report.add(StatusWEAK, EvidencePresent, "env layer propagation", left, rowMeta{skipTools: true})
	} else {
		c.report.add(StatusNA, EvidenceByDesign, "env layer propagation", "env_layer not enabled", rowMeta{skipTools: true})
	}
}

// checkZshenvBlockRow is the "env layer zshenv block" row: whether sch's
// block in /etc/zshenv sets envLayerMark, read as far as
// root takes the file (ZSH2-3). A file it cannot judge as sch's says why, as
// the propagation row does (decision 36), not that the value is missing
// (ZSH2-4: a host's later CR left the block, and its value, in force).
func (c *runCtx) checkZshenvBlockRow() {
	const protection = "env layer zshenv block"
	var vars []envfile.Var
	data, ok := c.readZshenv()
	if ok {
		blk, has, err := envfile.Zshenv.Block(data)
		if ok = has && err == nil; ok {
			vars, err = envfile.ZshenvVars(blk)
			ok = err == nil
		}
	}
	if !ok {
		// Decision 36: say why, and whether applying again helps.
		why, again := c.zshenvWhyNot()
		if again {
			why += "; run " + c.report.againSystem()
		}
		c.report.add(StatusGAP, EvidencePresent, protection, why, rowMeta{class: ClassConfig, skipTools: true})
		return
	}
	if slices.Contains(vars, envLayerMark) {
		c.report.add(StatusWEAK, EvidencePresent, protection,
			"/etc/zshenv actively sets "+envLayerMark.Name+"="+envLayerMark.Value+" in sch's block (file presence only; run sch verify as a normal user for tool readback)",
			rowMeta{skipTools: true})
		return
	}
	c.report.add(StatusGAP, EvidencePresent, protection,
		"/etc/zshenv exists but is missing expected active hardening ("+envLayerMark.Name+"="+envLayerMark.Value+" in sch's block)",
		rowMeta{class: ClassConfig, skipTools: true})
}

func hasExportedEnvValue(body, wantKey, wantVal string) bool {
	found := false
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "export ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(t, "export "))
		k, v, ok := strings.Cut(rest, "=")
		if !ok || strings.TrimSpace(k) != wantKey {
			continue
		}
		// Strip trailing inline comment outside quotes when unquoted.
		v = strings.TrimSpace(v)
		if len(v) > 0 && v[0] != '\'' && v[0] != '"' {
			if ci := strings.IndexByte(v, '#'); ci >= 0 {
				v = strings.TrimSpace(v[:ci])
			}
		}
		v = strings.Trim(v, `"'`)
		found = strings.EqualFold(v, wantVal)
	}
	return found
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
			rowMeta{class: ClassConfig, skipTools: true})
		return
	}
	if strings.Contains(string(pData), "reject") && strings.Contains(string(rData), "unqualified-search-registries") {
		c.report.add(StatusWEAK, EvidencePresent, "podman registry policy",
			"/etc/containers/policy.json and registries.conf present with expected hardening settings (file presence only)",
			rowMeta{skipTools: true})
		return
	}
	c.report.add(StatusWEAK, EvidencePresent, "podman registry policy",
		"/etc/containers/policy.json and registries.conf exist (custom or unverified content)",
		rowMeta{skipTools: true})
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
		// The copy the shell would run (decision 67: whoever else could
		// write it); one in a project directory is no tool verify graded.
		if tool == "python3" {
			tool = pythonCmd
		}
		_, bareVirt, _ := c.shellHit(tool, nil)
		if samePath(bareVirt, graded) {
			continue
		}
		if bareVirt == "" {
			c.report.add(StatusWEAK, EvidenceParsed, tool+" on this shell's PATH",
				fmt.Sprintf("the %s rows grade %s, but that directory is not on this shell's PATH (found via fixed search dirs)", tool, trust.Quote(graded)),
				rowMeta{skipTools: true})
		} else {
			c.report.add(StatusWEAK, EvidenceParsed, tool+" on this shell's PATH",
				fmt.Sprintf("bare %s resolves to %s, which differs from the graded binary %s", tool, trust.Quote(bareVirt), trust.Quote(graded)),
				rowMeta{skipTools: true})
		}
	}
}

// openAllowedChildDir delegates to root.OpenAllowedDirReadOnly so every
// intermediate and final component is pre-statted before opening (P1R2-3, P2B1-9).
func (c *runCtx) openAllowedChildDir(dir string) (*trust.Handle, error) {
	return root.OpenAllowedDirReadOnly(c.opts.Resolver, c.opts.Allow, dir)
}

func (c *runCtx) sysFileExists(dir, name string) bool {
	dh, err := c.openAllowedChildDir(dir)
	if err != nil {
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
	return c.readTrustedRootFileCap(dir, name, root.MaxZshenvBytes) // what root's half merges into
}

// readTrustedRootFileCap is readTrustedRootFileMode reading up to limit bytes.
func (c *runCtx) readTrustedRootFileCap(dir, name string, limit int64) ([]byte, uint32, bool) {
	dh, err := c.openAllowedChildDir(dir)
	if err != nil {
		return nil, 0, false
	}
	defer dh.Close()
	return readRootFileAt(dh, name, limit)
}

// readRootFileAt reads a regular root-owned file in an already checked directory.
func readRootFileAt(dh *trust.Handle, name string, limit int64) ([]byte, uint32, bool) {
	meta, err := safefs.Stat(dh, name)
	if err != nil || meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Mode&0o022 != 0 || meta.Info.Size > limit {
		return nil, 0, false
	}
	fh, err := dh.OpenFileAt(name)
	if err != nil {
		return nil, 0, false
	}
	defer fh.Close()
	fi := fh.Info()
	if !fi.IsRegular() || fi.UID != 0 || fi.Mode&0o022 != 0 || !fi.SameFile(meta.Info) || fi.Size > limit {
		return nil, 0, false
	}
	data, err := io.ReadAll(io.LimitReader(fh.File(), limit+1))
	if err != nil || int64(len(data)) > limit {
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

// rubyDays reads v as Ruby's Integer(v, 10) does a number of days (the
// whitespace Ruby skips around it, a + sign, digits with single underscores
// between them), and only a non-negative one; anything else is not ok (a
// value Ruby takes and this does not counts too, the safe side).
func rubyDays(v string) (int, bool) {
	s := strings.Trim(v, " \t\n\v\f\r")
	s = strings.TrimPrefix(s, "+")
	if s == "" || s[0] == '_' || s[len(s)-1] == '_' || strings.Contains(s, "__") {
		return 0, false
	}
	n := 0
	for _, r := range s {
		switch {
		case r == '_':
		case r >= '0' && r <= '9':
			if n > 1<<20 {
				return n, true
			}
			n = n*10 + int(r-'0')
		default:
			return 0, false
		}
	}
	return n, true
}

// proxyEnvName reports whether a tool takes name as a proxy (decision 61:
// named, not GAP): urllib and Bundler take any <scheme>_proxy in any case,
// npm, pnpm and yarn the http, https and plain proxy names; no_proxy only
// sends a host around the proxy.
func proxyEnvName(name string) bool {
	l := asciiLower(name)
	return l == "proxy" || strings.HasSuffix(l, "_proxy") && l != "no_proxy"
}

// pnpmRemoteCacheName reports whether name is one of pnpm 11's and 12's
// remote side-effects cache settings (CHECKED, envinventory.go): where
// built packages come from, and the keys they are trusted by.
func pnpmRemoteCacheName(name string) bool {
	for _, p := range []string{"PNPM_SIDE_EFFECTS_CACHE_REMOTE_", "PNPM_REMOTE_SIDE_EFFECTS_CACHE_", "PNPM_REMOTE_CACHE_"} {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			return true
		}
	}
	return false
}

// tmpdirMoved returns the variable that makes node's temporary directory
// one other than the system's own, or "". node 24.22.3 takes the first of
// TMPDIR, TMP and TEMP that is not empty, else /tmp (MEASURED, round
// 2E-zshenv-followup2-8). macOS sets TMPDIR for every login to a
// /var/folders/<x>/<y>/T/ of its own (ZFU2g-2: compare, do not count
// presence). Decision 63.1: a directory only the user and root can write,
// made by a root-side setup (pam_tmpdir's /tmp/user/<uid>), is no move
// either: node's compile cache there holds only what the user's own runs
// put there (safeTempDir).
func (c *runCtx) tmpdirMoved() string {
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		v := c.env[k]
		if v == "" {
			continue
		}
		if !goosWindows && sameLocDir(v, "/tmp") || c.safeTempDir(v) {
			return ""
		}
		return k
	}
	return ""
}

// launchdTemp reports whether v is the shape of the temporary directory
// macOS gives a login: /var/folders/<x>/<y>/T, or the same under /private.
func launchdTemp(v string) bool {
	if !absPath(v) {
		return false
	}
	p := strings.Split(strings.TrimPrefix(filepath.Clean(v), "/private"), "/")
	return len(p) == 6 && p[0] == "" && p[1] == "var" && p[2] == "folders" && p[3] != "" && p[4] != "" && p[5] == "T"
}

// nodeCacheToolFound reports whether verify found a tool that turns node's
// compile cache on (CHECKED, envinventory.go): npm 10 and 11, yarn 4 and
// Yarn Classic, a Corepack shim, and pnpm 10 and 11 (pnpm 12 is a native
// program).
func (c *runCtx) nodeCacheToolFound() bool {
	if c.checkedTools["npm"] != "" || c.checkedTools["yarn"] != "" {
		return true
	}
	return c.checkedTools["pnpm"] != "" && c.pnpmOnNode()
}

// pnpmOnNode reports whether node runs the pnpm found: 12 is a native
// program, unless Corepack starts it.
func (c *runCtx) pnpmOnNode() bool {
	return c.pnpmVer == nil || c.pnpmVer.Less(policy.MustVersion("12.0.0")) || corepackFound(c, "pnpm age gate")
}
