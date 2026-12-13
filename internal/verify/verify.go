//go:build linux || darwin

package verify

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
	"golang.org/x/sys/unix"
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
	Now             time.Time
	Surface         string // "role" (default) or "ci"
	ApplyRun        bool
	ReleaseAgeHours int // >0 overrides recorded intent window

	// RootHomeOnly is root's own opt-in, sch verify --home-only as root
	// (decision 38): with EUID 0, HOME is checked as for an ordinary user
	// and tools are run, each only when it passes probe.RootToolExec under
	// trust.RootTool (root's alone, decision 56), only when HOME passes
	// probe.RootHomeCheck (the same HOME rule as apply and preflight), and
	// only while no mount sits below HOME (decision 46). Root's environment
	// gives no location for a tool's data (probe.RootEnv, decision 40).
	// Policy then judges the files read below HOME
	// (trust.RootCallerReadOnly).
	RootHomeOnly bool

	// Non-root test injection hooks. Both must be set to simulate non-root when
	// os.Geteuid() == 0; always ignored when EUID == 0.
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
	corepack     probe.Corepack    // the Corepack cache childEnv names, or why none
	rootTools    bool              // decision 38: root's --home-only; tools judged by probe.RootToolExec
	toolPol      trust.Policy      // rootTools: what tools, their interpreters and PATH are judged by
	refused      map[string]reason // rootTools: tool name -> why root does not run the one found
	homeRefused  reason            // rootTools: why no tool is run at all, or none
	rawCaller    []string          // rootTools: the caller's PATH, every clean absolute entry
	rootSearch   []string          // rootTools: where tools are looked for, before the rule
	xdg          string
	wantHours    int
	sysRec       root.Record
	hasSysRec    bool
	sysRecErr    error
	sysPrivErr   error // root's private record (XR1-2), read only as root
	userRec      root.Record
	hasUserRec   bool
	userRecErr   error
	intent       *root.Intent
	homeOnly     bool
	wantPodman   bool
	wantWrappers bool
	wantEnvLayer bool
	wantPnpmRC   bool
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
	// or execs external binaries. Tests may simulate non-root only with
	// EUID != 0 and BOTH explicit Env and RunToolFn (P2B1-16).
	// Decision 38: root's own --home-only checks HOME as an ordinary user
	// would, and runs only tools that pass the root tool rule.
	rootTools := opts.EUID == 0 && opts.RootHomeOnly
	isRoot := opts.EUID == 0 && !rootTools
	if !isRoot && !rootTools && os.Geteuid() == 0 && (opts.Env == nil || opts.RunToolFn == nil) {
		isRoot = true
	}

	c := &runCtx{
		opts:         opts,
		isRoot:       isRoot,
		rootTools:    rootTools,
		refused:      map[string]reason{},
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
		switch {
		case opts.Env != nil:
			c.env = opts.Env
		case rootTools:
			c.env = probe.RootHomeOnlyEnv()
		default:
			c.env = probe.UserEnv()
		}
		if c.env == nil {
			c.env = map[string]string{}
		}
		if rootTools {
			// Decision 40: whatever gave it, no location for a tool's data
			// comes from root's environment.
			c.env = probe.RootEnv(c.env)
		}
		switch {
		case opts.RunToolFn != nil:
			c.runTool = opts.RunToolFn
		case rootTools:
			c.runTool = probe.RunRootTool
		default:
			c.runTool = probe.RunTool
		}
		// Root's --home-only: the tools are found along, and given, only
		// the directories of root's own PATH and the default ones that pass
		// the root tool rule (decision 38); HOME's files are judged by
		// opts.Policy. Where root was started from is not read (I-b).
		toolPol := opts.Policy
		if rootTools {
			toolPol = probe.RootToolPolicy(opts.Policy)
			c.toolPol = toolPol
			c.skipWorkdir = true
			// One HOME rule for the tools on every command (decision 56):
			// HOME root's and not writable by group or others; then no
			// mount below it (decision 46).
			if err := probe.RootHomeCheck(opts.Resolver, opts.Home); err != nil {
				c.homeRefused = reason{err.Error(), docHome}
			} else if err := probe.RootHomeMounts(opts.Resolver, opts.Home); err != nil {
				c.homeRefused = reason{err.Error(), docMount}
			}
		}
		c.xdg = c.resolveXDG()
		rawCaller := probe.SafePathDirs(c.env["PATH"])
		c.callerPath, _ = probe.FilterTrustedDirs(opts.Resolver, toolPol, rawCaller)
		merged := probe.MergeUniqueDirs(rawCaller, probe.DefaultSearchDirs(opts.Home))
		c.searchPath, c.hostPath = probe.FilterTrustedDirs(opts.Resolver, toolPol, merged)
		if rootTools {
			// A tool in a directory the rule refuses is still found, and
			// reported as not run; the child's PATH holds only those it
			// passes.
			c.rawCaller, c.rootSearch = rawCaller, merged
		}
		childHome := ""
		if opts.Home != "" {
			childHome = hostJoin(c.rootHost, opts.Home)
		}
		var extraEnv []string
		if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" && x == c.xdg {
			extraEnv = append(extraEnv, "XDG_CONFIG_HOME="+hostJoin(c.rootHost, x))
		}
		if rootTools {
			c.corepack = probe.RootCorepack(opts.Resolver, c.rootHost, opts.Home)
		} else {
			c.corepack = probe.CorepackFor(opts.Resolver, toolPol, c.rootHost, c.env, opts.Home)
		}
		extraEnv = append(extraEnv, c.corepack.Env)
		if rootTools {
			extraEnv = append(extraEnv, probe.RootChildEnv...)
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
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" && (!c.rootTools || underDir(c.opts.Home, x)) {
		// Root's --home-only takes only one below HOME, as apply does.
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
		up := UserRecordPath(c.xdg)
		raw, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, up, 1<<20)
		if err == nil {
			if rec, perr := root.ParseRecord(raw); perr == nil {
				c.userRec = rec
				c.hasUserRec = true
			} else {
				c.userRecErr = perr
			}
		} else if !isNotExist(err) {
			c.userRecErr = err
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
	} else {
		// No recorded intent yet: check the env layer if sch's file (the
		// profile.d script, or its block in /etc/zshenv) is there.
		_, c.wantEnvLayer = c.envLayerVars()
	}

	if c.opts.ReleaseAgeHours > 0 && policy.CheckHours(c.opts.ReleaseAgeHours) == nil {
		c.wantHours = c.opts.ReleaseAgeHours
		h := c.opts.ReleaseAgeHours
		c.report.MinAgeHours = &h
	}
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

// checkOutsideIDMapNote is decision 17's row for root's --home-only: a
// directory of HOME's path whose group may write it, and whose group reads
// as the overflow id, was accepted for root's own files. sch verify, read-
// only, does not ask the kernel which group that is (decision 21): one
// outside this user namespace's id map, which no process here holds, or the
// namespace's own group of that number. So it can't confirm that only root
// can change what is there: WEAK, with the section that explains it. sch
// apply asks before it writes, and refuses the second.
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
	c.report.addExplained(StatusWEAK, EvidencePresent, "outside-idmap home group",
		fmt.Sprintf("%s: writable by a group that reads as the overflow id, as a group outside this user namespace's id map does; sch verify does not ask the kernel which group it is (decision 21), so it can't confirm that no account here can change the files there; sch apply asks before it writes (decision 17)", strings.Join(quoted, ", ")),
		docHomeGroup, rowMeta{skipTools: true})
}

// runRootChecks performs strictly read-only, zero-exec verification restricted
// to V3_ROOT_WRITE_FILES and V3_WRAPPER_DIRS so root obeys decision 1 and v3-deny.
func (c *runCtx) runRootChecks() {
	c.report.addExplained(StatusWEAK, EvidencePresent, "root zero-exec mode",
		"running as root (decision 1): checked allowlisted system configs and tool-dir ownership only; run sch verify as a normal user for live tool readback, shell env propagation, repo overrides, and /usr/local/lib/node_modules scan",
		docRootNoTools, rowMeta{skipTools: true})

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
	c.checkPodmanConfigs()
	c.checkWrapperRows()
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
	if c.userRecErr != nil {
		c.report.add(StatusWEAK, EvidencePresent, "hardening user record",
			fmt.Sprintf("user record at %s could not be read: %s", trust.Quote(UserRecordPath(c.xdg)), c.userRecErr.Error()),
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
// then only its presence is compared).
type envVar struct {
	name, value string
	known       bool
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
		return parseExportedEnv(string(data)), true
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
		vars = append(vars, envVar{v.Name, v.Value, true})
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

// zshShells is zshNote, naming $SHELL when it is not zsh.
func (c *runCtx) zshShells() string {
	if !zshenvLayer() {
		return ""
	}
	note := zshNote
	if sh := c.env["SHELL"]; sh != "" && filepath.Base(sh) != "zsh" {
		note += ", and this session's $SHELL is " + sanitizeText(sh)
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
	intact := z.readErr == nil && z.ent.Kind == safefs.Regular && envfile.Zshenv.Intact(z.data)
	switch {
	case intact && (z.zwcErr != nil || z.zwc != safefs.Missing):
		return "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file and not /etc/zshenv.zwc" + keep
	case intact:
		return "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file" + keep
	}
	return "an earlier apply wrote sch's block in it (root's record names the file): what of that block the change kept is still in force, with that apply's values" + keep
}

// whyNot is why without what an earlier block leaves in force.
func (z zshenvSeen) whyNot() (string, bool) {
	switch err := z.readErr; {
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
			detail := name + " is missing despite env_layer=true in declared intent; re-run sch apply"
			if zshenvLayer() {
				// Decision 36 and ZSH1-4: why, and whether applying again helps.
				detail = why
				if again {
					detail += "; re-run sch apply"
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
	present, protective := 0, 0
	var missing, differ, stricter, prefOwn, prefUnset []string
	for _, v := range vars {
		got, set := c.env[v.name]
		switch pref := envPreference(v.name); {
		case pref && !set:
			prefUnset = append(prefUnset, v.name)
		case pref:
			if v.known && got != v.value {
				prefOwn = append(prefOwn, v.name)
			}
		case !set:
			protective++
			missing = append(missing, v.name)
		default:
			protective++
			present++
			switch {
			case !v.known || got == v.value:
			case envAtLeastAsStrict(v.name, v.value, got):
				stricter = append(stricter, v.name)
			default:
				differ = append(differ, v.name)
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
		other = fmt.Sprintf("%d set to a value other than the env layer's (%s), weaker than it or not one sch can compare (decision 45): this session's own, a startup file read after the env layer, or a session from before the last apply", len(differ), summarizeList(differ, 5))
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
				present, protective, what, summarizeList(missing, 5), stale, other, note, shells),
			rowMeta{skipTools: true})
	default:
		c.report.add(StatusGAP, EvidenceFunctional, "env layer propagation",
			fmt.Sprintf("0 of %d %s from %s are set in this shell — %s; config files still apply, repo-local overrides are not blocked by env vars%s", protective, what, name, none, shells),
			rowMeta{class: ClassConfig, skipTools: true})
	}
}

// stricterNote is the propagation row's note on the protective variables
// this session sets to a value at least as strict as the env layer's, by
// name only (decision 45): they do not count against the host.
func stricterNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("; note: %d protective variable(s) set to a value at least as strict as the env layer's (%s): that does not count against the host (decision 45)", len(names), summarizeList(names, 7))
}

// preferenceNote is the propagation row's note on the env layer's
// preferences that this session sets otherwise (own) or lacks (unset), by
// name only (decision 43): they do not count against the host.
func preferenceNote(own, unset []string) string {
	var parts []string
	if len(own) > 0 {
		sort.Strings(own)
		parts = append(parts, fmt.Sprintf("%d with this session's own value (%s)", len(own), summarizeList(own, 7)))
	}
	if len(unset) > 0 {
		sort.Strings(unset)
		parts = append(parts, fmt.Sprintf("%d not set (%s)", len(unset), summarizeList(unset, 7)))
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
		v, known := render.ShellUnquote(raw)
		vars = append(vars, envVar{k, v, known})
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

// redirectEnvVars lists exact-case variables that redirect tool configs or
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
	"PYTHONSTARTUP",
	"CARGO_HOME",
	"RUSTC_WRAPPER",
	"COMPOSER_HOME",
	"COMPOSER_ALLOW_SUPERUSER",
}

// envMatchesFold returns sorted caller env keys matching target (ASCII
// case-insensitive), matching @npmcli/config and pnpm's env parsing (P2B1-6).
func envMatchesFold(env map[string]string, target string) []string {
	var keys []string
	for k := range env {
		if strings.EqualFold(k, target) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (c *runCtx) checkRedirectEnvVars() {
	seen := map[string]bool{}
	add := func(name string) {
		seen[name] = true
	}
	for _, name := range redirectEnvVars {
		if v, ok := c.env[name]; ok && v != "" {
			add(name)
		}
	}
	wantNpmDays := float64(policy.NpmMinReleaseAgeDays(c.wantHours))
	wantPnpmMin := policy.PnpmMinReleaseAgeMinutes(c.wantHours)
	for k, v := range c.env {
		lk := strings.ToLower(k)
		switch lk {
		case "npm_config_userconfig", "npm_config_globalconfig":
			if v != "" {
				add(k)
			}
		case "npm_config_before":
			add(k)
		case "npm_config_ignore_scripts", "pnpm_config_ignore_scripts":
			if !strings.EqualFold(strings.TrimSpace(v), "true") {
				add(k)
			}
		case "npm_config_min_release_age":
			if days, err := parsePosFloat(v); err != nil || days < wantNpmDays {
				add(k)
			}
		case "npm_config_min_release_age_exclude":
			if tv := strings.TrimSpace(v); tv != "" && tv != "[]" {
				add(k)
			}
		case "npm_config_allow_git":
			if tv := strings.TrimSpace(v); tv != "" && !strings.EqualFold(tv, "none") {
				add(k)
			}
		case "pnpm_config_minimum_release_age", "npm_config_minimum_release_age":
			if mins, err := parsePosFloat(v); err != nil || mins < float64(wantPnpmMin) {
				add(k)
			}
		case "pnpm_config_minimum_release_age_exclude", "npm_config_minimum_release_age_exclude":
			if tv := strings.TrimSpace(v); tv != "" && tv != "[]" {
				add(k)
			}
		case "pnpm_config_block_exotic_subdeps", "npm_config_block_exotic_subdeps":
			if isComposerFalsy(v) {
				add(k)
			}
		}
	}
	if v, ok := c.env["GOSUMDB"]; ok && strings.TrimSpace(v) != "sum.golang.org" {
		add("GOSUMDB")
	}
	if v, ok := c.env["GOTOOLCHAIN"]; ok && strings.TrimSpace(v) != "local" {
		add("GOTOOLCHAIN")
	}
	for _, k := range []string{"GONOSUMDB", "GOPRIVATE"} {
		if v, ok := c.env[k]; ok && strings.TrimSpace(v) != "" {
			add(k)
		}
	}
	for _, k := range []string{"COMPOSER_POLICY", "COMPOSER_POLICY_ADVISORIES_BLOCK", "COMPOSER_POLICY_ABANDONED_BLOCK", "COMPOSER_POLICY_MALWARE_BLOCK", "COMPOSER_POLICY_COOLDOWN_BLOCK", "COMPOSER_SECURITY_BLOCKING_ABANDONED"} {
		if v, ok := c.env[k]; ok && v != "" && isComposerFalsy(v) {
			add(k)
		}
	}
	if v, ok := c.env["COMPOSER_AUDIT_ABANDONED"]; ok && strings.TrimSpace(v) != "" && !strings.EqualFold(strings.TrimSpace(v), "fail") {
		add("COMPOSER_AUDIT_ABANDONED")
	}
	for _, k := range []string{"COMPOSER_NO_SECURITY_BLOCKING", "COMPOSER_NO_BLOCKING", "COMPOSER_NO_AUDIT"} {
		if v, ok := c.env[k]; ok && isTruthyEnv(v) {
			add(k)
		}
	}
	if v, ok := c.env["COMPOSER_POLICY_COOLDOWN_PERIOD"]; ok && strings.TrimSpace(v) != "" {
		if sec, sok := parseComposerPeriodSeconds(v); !sok || sec < policy.ComposerCooldownSeconds(c.wantHours) {
			add("COMPOSER_POLICY_COOLDOWN_PERIOD")
		}
	}
	if v, ok := c.env["DOTNET_NUGET_SIGNATURE_VERIFICATION"]; ok && strings.TrimSpace(v) != "" && isComposerFalsy(v) {
		add("DOTNET_NUGET_SIGNATURE_VERIFICATION")
	}
	if v, ok := c.env["POETRY_SOLVER_MIN_RELEASE_AGE"]; ok && strings.TrimSpace(v) != "" {
		if d, err := parsePosFloat(v); err != nil || d < float64(policy.PoetryMinReleaseAgeDays(c.wantHours)) {
			add("POETRY_SOLVER_MIN_RELEASE_AGE")
		}
	}
	if v, ok := c.env["BUNDLE_COOLDOWN"]; ok && strings.TrimSpace(v) != "" {
		if d, err := parsePosFloat(v); err != nil || d < float64(policy.BundlerCooldownDays(c.wantHours)) {
			add("BUNDLE_COOLDOWN")
		}
	}
	if v, ok := c.env["BUNDLE_FROZEN"]; ok && strings.TrimSpace(v) != "" && isComposerFalsy(v) {
		add("BUNDLE_FROZEN")
	}
	if v, ok := c.env["YARN_ENABLE_SCRIPTS"]; ok && !strings.EqualFold(strings.TrimSpace(v), "false") && strings.TrimSpace(v) != "0" {
		add("YARN_ENABLE_SCRIPTS")
	}
	if v, ok := c.env["YARN_NPM_MINIMAL_AGE_GATE"]; ok && strings.TrimSpace(v) != "" && !yarnAgeCoversHours(policy.MustVersion("4.11.0"), strings.TrimSpace(v), c.wantHours) {
		add("YARN_NPM_MINIMAL_AGE_GATE")
	}
	if v, ok := c.env["UV_NO_BUILD"]; ok && isComposerFalsy(v) {
		add("UV_NO_BUILD")
	}
	if v, ok := c.env["UV_EXCLUDE_NEWER"]; ok && strings.TrimSpace(v) != "" && !cutoffCoversWindow(v, c.opts.Now, c.wantHours, true, false) {
		add("UV_EXCLUDE_NEWER")
	}
	if v, ok := c.env["PIP_ONLY_BINARY"]; ok && strings.TrimSpace(v) != ":all:" {
		add("PIP_ONLY_BINARY")
	}
	if v, ok := c.env["PIP_NO_BINARY"]; ok && strings.TrimSpace(v) != "" {
		add("PIP_NO_BINARY")
	}
	if v, ok := c.env["PIP_UPLOADED_PRIOR_TO"]; ok && strings.TrimSpace(v) != "" && !cutoffCoversWindow(v, c.opts.Now, c.wantHours, false, true) {
		add("PIP_UPLOADED_PRIOR_TO")
	}
	if len(seen) == 0 {
		return
	}
	set := make([]string, 0, len(seen))
	for k := range seen {
		set = append(set, k)
	}
	sort.Strings(set)
	c.report.add(StatusWEAK, EvidenceFunctional, "env config-redirect vars",
		fmt.Sprintf("caller environment sets variable(s) that can redirect or relax tool config (names only, values omitted): %s", strings.Join(set, ", ")),
		rowMeta{skipTools: true})
}

func isTruthyEnv(v string) bool {
	s := strings.TrimSpace(v)
	return s != "" && !isComposerFalsy(s)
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

func (c *runCtx) checkRootConfigFiles() {
	checkFile := func(dir, name, protection string, kind selfcheck.Kind, label string, matchFn func([]byte) bool) {
		data, ok := c.readTrustedRootFile(dir, name)
		full := dir + "/" + name
		if !ok {
			c.report.add(StatusGAP, EvidencePresent, protection,
				fmt.Sprintf("%s is absent or untrusted; run sch apply", full),
				rowMeta{class: ClassConfig, skipTools: true})
			return
		}
		if kind != "" {
			if st := selfcheck.Classify(kind, data); st == selfcheck.Ours {
				c.report.add(StatusWEAK, EvidencePresent, protection,
					fmt.Sprintf("%s carries a valid sch self-check signature (file presence only; run sch verify as a normal user for tool readback)", full),
					rowMeta{skipTools: true})
				return
			}
		}
		if matchFn != nil && matchFn(data) {
			c.report.add(StatusWEAK, EvidencePresent, protection,
				fmt.Sprintf("%s actively sets %s (file presence only; run sch verify as a normal user for tool readback)", full, label),
				rowMeta{skipTools: true})
			return
		}
		c.report.add(StatusGAP, EvidencePresent, protection,
			fmt.Sprintf("%s exists but is missing expected active hardening (%s)", full, label),
			rowMeta{class: ClassConfig, skipTools: true})
	}
	checkFile("/etc", "npmrc", "npm system config", "", "ignore-scripts=true", func(b []byte) bool {
		v, ok := npmrc.EffectiveIgnoreScripts(b)
		return ok && v
	})
	checkFile("/etc", "pip.conf", "pip system config", selfcheck.Pip, "only-binary = :all:", func(b []byte) bool {
		s := string(b)
		return parseIniSectionVal(s, "global", "only-binary") == ":all:" || parseIniSectionVal(s, "install", "only-binary") == ":all:"
	})
	checkFile("/etc/uv", "uv.toml", "uv system config", selfcheck.UV, "no-build = true", func(b []byte) bool {
		return uvNoBuildRe.Match(b)
	})
	if c.wantEnvLayer && zshenvLayer() {
		c.checkZshenvBlockRow()
	} else if c.wantEnvLayer {
		checkFile("/etc/profile.d", "supply-chain-hardening.sh", "env layer profile script", "", "export NPM_CONFIG_IGNORE_SCRIPTS=true", func(b []byte) bool {
			return hasExportedEnvValue(string(b), "NPM_CONFIG_IGNORE_SCRIPTS", "true")
		})
	} else {
		c.report.add(StatusNA, EvidenceByDesign, "env layer propagation", "env_layer not enabled", rowMeta{skipTools: true})
	}
}

// checkZshenvBlockRow is the "env layer zshenv block" row: whether sch's
// block in /etc/zshenv sets NPM_CONFIG_IGNORE_SCRIPTS=true, read as far as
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
			why += "; run sch apply"
		}
		c.report.add(StatusGAP, EvidencePresent, protection, why, rowMeta{class: ClassConfig, skipTools: true})
		return
	}
	if slices.Contains(vars, envfile.Var{Name: "NPM_CONFIG_IGNORE_SCRIPTS", Value: "true"}) {
		c.report.add(StatusWEAK, EvidencePresent, protection,
			"/etc/zshenv actively sets NPM_CONFIG_IGNORE_SCRIPTS=true in sch's block (file presence only; run sch verify as a normal user for tool readback)",
			rowMeta{skipTools: true})
		return
	}
	c.report.add(StatusGAP, EvidencePresent, protection,
		"/etc/zshenv exists but is missing expected active hardening (NPM_CONFIG_IGNORE_SCRIPTS=true in sch's block)",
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
		if c.rootTools {
			bareVirt, _, _ = probe.LookRootTool(c.opts.Resolver, c.toolPol, c.rootHost, tool, c.rawCaller, c.searchPath)
		}
		if bareVirt == graded {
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
	return c.readTrustedRootFileCap(dir, name, maxConfigBytes)
}

// readTrustedRootFileCap is readTrustedRootFileMode reading up to limit bytes.
func (c *runCtx) readTrustedRootFileCap(dir, name string, limit int64) ([]byte, uint32, bool) {
	dh, err := c.openAllowedChildDir(dir)
	if err != nil {
		return nil, 0, false
	}
	defer dh.Close()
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

// underDir: p is dir or below it (both clean absolute paths).
func underDir(dir, p string) bool {
	return dir != "" && (p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/"))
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
