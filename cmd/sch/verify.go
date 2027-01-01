//go:build linux || darwin || windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	filepath "path"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/projectscan"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		project, extended bool
		strict            bool
		verbose           bool
		asJSON            bool
		quiet             bool
		applyRun          bool
		homeOnly          bool
		failOn            string
		ageHours          int
	)
	fs.BoolVar(&project, "project", false, "also scan the current project")
	fs.BoolVar(&extended, "extended", false, "include extended rules with --project")
	var acceptUnread unreadFiles
	fs.Var(&acceptUnread, "accept-unread", "with --project, accept that this `file` of the project stays unread (repeatable)")
	fs.BoolVar(&strict, "strict", false, "also exit 1 on any WEAK row or project review item")
	fs.BoolVar(&verbose, "verbose", false, "print full rationale for every row")
	fs.BoolVar(&verbose, "v", false, "shorthand for --verbose")
	fs.BoolVar(&asJSON, "json", false, "print machine-readable JSON on stdout")
	fs.BoolVar(&quiet, "quiet", false, "suppress table output")
	fs.BoolVar(&homeOnly, "home-only", false, "as root, compare home files with the personal record without running tools")
	fs.BoolVar(&applyRun, "apply-run", false, "omit shell PATH and env-layer caveats")
	fs.StringVar(&failOn, "fail-on", "any", "which GAP rows fail: any, config, or never")
	fs.IntVar(&ageHours, "release-age-hours", 0, "override recorded release window in hours")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sch verify: unexpected argument(s)")
		return 2
	}
	if extended && !project {
		fmt.Fprintln(stderr, "sch verify: --extended requires --project")
		return 2
	}
	if len(acceptUnread) > 0 && !project {
		fmt.Fprintln(stderr, "sch verify: --accept-unread requires --project")
		return 2
	}
	if project && (!projectscan.UserAllowed() || homeOnly) {
		fmt.Fprintln(stderr, "sch verify --project: run as an ordinary account without --home-only")
		return 2
	}
	switch failOn {
	case "any", "config", "never":
	default:
		fmt.Fprintf(stderr, "sch verify: invalid --fail-on %s (want any, config, or never)\n", trust.Quote(failOn))
		return 2
	}
	ageSet := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "release-age-hours" {
			ageSet = true
		}
	})
	if ageSet {
		if err := policy.CheckHours(ageHours); err != nil {
			fmt.Fprintf(stderr, "sch verify: --release-age-hours: %v\n", err)
			return 2
		}
	}

	r, err := newResolver()
	if err != nil {
		fmt.Fprintln(stderr, "sch verify: "+err.Error())
		return 2
	}
	defer r.Close()

	euid := unix.Geteuid()
	opts := verify.Options{
		Resolver:        r,
		Allow:           root.DefaultAllowlist(),
		Policy:          trust.Root(),
		EUID:            euid,
		Now:             nowUTC(),
		Surface:         "role",
		ApplyRun:        applyRun,
		ReleaseAgeHours: ageHours,
	}
	// Ordinary root verification never looks at HOME. The explicit home
	// check uses the same built-in destinations as root's read-only preview.
	var rep verify.Report
	if homeOnly {
		if euid != 0 {
			fmt.Fprintln(stderr, "sch verify: --home-only is for root. Run sch verify as your user to check effective settings, including after a home-only install.")
			return 2
		}
		if ageSet || applyRun {
			fmt.Fprintln(stderr, "sch verify: --home-only checks recorded files only. Omit --release-age-hours and --apply-run.")
			return 2
		}
		f, ok := parseFlags("preflight", []string{"--home-only"}, stderr, false)
		if !ok {
			return 2
		}
		f.dryRun = true
		p, ex, _, _, err := userHalf(r, f, nil)
		if err == nil {
			rep, err = verify.RunRootHome(r, ex.Home, p, opts.Now, rootShell())
		}
		if err != nil {
			fmt.Fprintf(stderr, "sch verify: %v\n", err)
			return 2
		}
	} else {
		if euid != 0 {
			egid := unix.Getegid()
			opts.Policy, _ = trust.PrivateGroup(r, euid, egid)
			hs, herr := homeOf(euid)
			if herr != nil {
				fmt.Fprintf(stderr, "sch verify: %v\n", herr)
				return 2
			}
			opts.Home = hs.dir
			opts.JVMHome = hs.jvm
			opts.WorkDir = probe.UserWorkDir()
			opts.Variables = variableStore()
			opts.Self, _ = selfPath()
			if host, herr := os.Hostname(); herr == nil {
				opts.Hostname = host
			}
		} else {
			opts.RootShell = rootShell()
		}

		rep = verify.Run(opts)
		if project {
			scan := projectscan.Inspect(".", projectscan.Options{Extended: extended, AcceptUnread: acceptUnread})
			rep.ProjectScan = &scan
		}
	}
	if asJSON {
		if err := verify.FormatJSON(stdout, rep); err != nil {
			fmt.Fprintln(stderr, "sch verify: "+err.Error())
			return 2
		}
	} else if !quiet {
		verify.FormatTable(stdout, rep, verify.FormatOptions{Verbose: verbose, Strict: strict, FailOn: failOn})
		if name := wslFolder(opts.WorkDir); name != "" {
			fmt.Fprintf(stdout, "\nThis folder is in the WSL distribution %s. The rows are about the tools of Windows.\nFor the tools of %s, run the sch of Linux in it.\n", name, name)
		}
		if euid == 0 && len(r.WindowsDrives()) > 0 {
			fmt.Fprintf(stdout, "\nnote: %s.\n", rootInWSLNote)
		}
	}
	return rep.ExitCode(strict, failOn)
}

// rootAllowPath maps dest under a symlink/alias home (that resolved to
// root.RootHome per rootHalfHandlesRootHome) onto root.RootHome's lexical
// prefix so Allowlist.Match recognizes overlapping root-home files (P2C2-5).
func rootAllowPath(dest, home string) string {
	if home != "" && home != root.RootHome && strings.HasPrefix(dest, home+"/") {
		return root.RootHome + dest[len(home):]
	}
	return dest
}

// rootHalfHandlesRootHome reports whether root.Gather will set HasRootHome=true
// and home resolves to that exact same directory (P2C1-4).
func rootHalfHandlesRootHome(r *trust.Resolver, allow root.Allowlist, home string) bool {
	rh, err := r.OpenDir(root.RootHome, trust.Root())
	if err != nil {
		return false
	}
	rhPath, rhInfo := rh.Path(), rh.Info()
	rh.Close()
	if !allow.Resolves(root.RootHome, rhPath) {
		return false
	}
	if home == root.RootHome {
		return true
	}
	hh, err := r.OpenDir(home, trust.Root())
	if err != nil {
		return false
	}
	// A bind mount can give the same home two different names.
	defer hh.Close()
	return hh.Info().SameFile(rhInfo)
}

const userRecordLimit = 1 << 20

func encodeUserRecord(rec root.Record) ([]byte, error) {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data)+1 > userRecordLimit {
		return nil, errors.New("user record exceeds its read limit")
	}
	return append(data, '\n'), nil
}

// readUserRecord distinguishes an absent file from one we cannot use.
// Apply can narrow an older record's permissions. A second installation
// must already have a private record before it can influence our writes.
func readUserRecord(h *trust.Handle, uid int, peer bool) (root.Record, safefs.Entry, error) {
	var empty root.Record
	meta, err := safefs.Stat(h, root.RecordName)
	if err != nil || meta.Kind == safefs.Missing {
		return empty, meta, err
	}
	if meta.Kind != safefs.Regular || meta.Info.Size > userRecordLimit || meta.Info.Nlink != 1 ||
		uint64(meta.Info.UID) != uint64(uid) || (peer && meta.Info.Perm() != userRecordMode) {
		return empty, meta, errors.New("expected a private user record")
	}
	f, err := h.OpenFileAt(root.RecordName)
	if err != nil {
		return empty, meta, err
	}
	defer f.Close()
	if !f.Info().SameFile(meta.Info) {
		return empty, meta, errors.New("record changed during read")
	}
	raw, err := io.ReadAll(io.LimitReader(f.File(), userRecordLimit+1))
	if err != nil || len(raw) > userRecordLimit {
		return empty, meta, errors.New("record cannot be read")
	}
	meta.SHA256 = sha256.Sum256(raw)
	rec, err := root.ParseRecord(raw)
	if err == nil {
		// A compact external record may already be too large to save.
		_, err = encodeUserRecord(rec)
	}
	return rec, meta, err
}

// Check the existing record or the directory where the first missing
// component will be created. A blocked destination is not a fresh install.
func userHistory(r *trust.Resolver, ex *plan.Executor, dir string) (root.Record, safefs.Entry, error) {
	var empty root.Record
	var missing safefs.Entry
	missing.Kind = safefs.Missing
	// Diagnose an unusable home before looking for a record beneath it.
	var homePath string
	if ex.Home != "" {
		home, err := r.OpenDir(ex.Home, ex.Policy)
		if err != nil {
			return empty, missing, fmt.Errorf("home %w", err)
		}
		homePath = home.Path()
		home.Close()
	}
	// The configuration base may be a trusted link. The record directory
	// itself is created by EnsureDir, which requires a real directory.
	base := filepath.Dir(dir)
	for parent := base; ; parent = filepath.Dir(parent) {
		h, err := r.OpenDir(parent, ex.Policy)
		if errors.Is(err, unix.ENOENT) && parent != "/" {
			continue
		}
		if err != nil {
			return empty, missing, err
		}
		defer h.Close()
		if homePath != "" && !underHome(homePath, h.Path()) {
			return empty, missing, errors.New("record directory resolves outside home")
		}
		// A dangling link also reports ENOENT when opened. Inspect the
		// first missing component without following its final name.
		next := strings.SplitN(strings.TrimPrefix(dir, strings.TrimSuffix(parent, "/")+"/"), "/", 2)[0]
		meta, err := safefs.Stat(h, next)
		if err != nil {
			return empty, missing, err
		}
		if meta.Kind != safefs.Missing {
			if parent != base || meta.Kind != safefs.Directory {
				return empty, missing, errors.New("expected a real directory for the user record")
			}
			h, err = h.OpenDirAt(next)
			if err != nil {
				return empty, missing, err
			}
			defer h.Close()
			if !meta.Info.SameFile(h.Info()) {
				return empty, missing, errors.New("record directory changed during inspection")
			}
		}
		if err := unix.Faccessat(h.Fd(), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS); err != nil {
			return empty, missing, fmt.Errorf("cannot write the record directory: %w", err)
		}
		if meta.Kind == safefs.Missing {
			return empty, missing, nil
		}
		return readUserRecord(h, ex.UID, false)
	}
}

// userRecordCheck (macOS; MAC2-2, Eric's option (a)) judges, in the dry run
// before anything is written, the 0600 per-user record this run would write,
// as its write will judge it (decision 31): by the ACL entries it would
// inherit, through the directories the run would make for it. A record that
// would be refused is a refused step of the user half, so a run without
// --skip-refused writes nothing; one with it writes the other files with no
// record, which sch remove cannot take back. rs are the dry run's results of
// p. nil: the record would not be written, or would not be refused for its
// ACL (the write itself meets any other refusal). Linux: always nil.
func userRecordCheck(r *trust.Resolver, ex *plan.Executor, euid int, f flags, p *plan.Plan, rs []report.Result) *report.Result {
	if !safefs.NewFilesInherit() || f.scopes == nil {
		return nil
	}
	recDir := f.scopes.recordDir
	var err error
	// Would the record be written? Not with no file step through (as in
	// saveUserRecord), nor where one is there already and no step would
	// change anything.
	succeeded, changes := recordedSteps(ex, p, rs, rootOwnedFileFunc(r, root.DefaultAllowlist(), euid, f, f.scopes.home))
	if succeeded == 0 {
		return nil
	}
	// The nearest directory that is there, and how many the run would make
	// below it on the way to the record.
	dir, levels := recDir, 0
	var h *trust.Handle
	for {
		h, err = r.OpenDir(dir, ex.Policy)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.ENOENT) || dir == f.scopes.home || dir == "/" {
			return nil
		}
		dir, levels = filepath.Dir(dir), levels+1
	}
	defer h.Close()
	if levels == 0 && !changes {
		if meta, serr := safefs.Stat(h, root.RecordName); serr == nil && meta.Kind == safefs.Regular {
			return nil
		}
	}
	err = safefs.CheckNewBelow(h, levels, userRecordMode)
	if err == nil || !errors.Is(err, safefs.ErrInheritedACL) {
		return nil
	}
	return &report.Result{
		Op:      "record",
		Dest:    filepath.Join(recDir, root.RecordName),
		Outcome: report.Refused,
		Detail:  err.Error() + "; it is sch's record of what this run changes, and without it sch remove cannot take those changes back",
		Reason:  "per-user record",
	}
}

// rootOwnedFileFunc: on a bare-root full apply, the root-allowlisted /root
// paths are root's record's, and only when rootHalf actually handles
// root.RootHome (P2C1-4).
func rootOwnedFileFunc(r *trust.Resolver, allow root.Allowlist, euid int, f flags, home string) func(string) bool {
	rootManagesHome := euid == 0 && !f.homeOnly && f.opts.Configs && rootHalfHandlesRootHome(r, allow, home)
	return func(dest string) bool {
		if !rootManagesHome {
			return false
		}
		mapped := rootAllowPath(dest, home)
		_, okW := allow.Match(root.OpWriteFile, mapped)
		_, okM := allow.Match(root.OpMergeNpmrc, mapped)
		return okW || okM
	}
}

// recordedSteps counts the file steps of p whose results rs the per-user
// record would hold (not refused, skipped or kept, not a CreateOnly file
// left as it was, not root's), and reports whether any of them changes a
// file.
func recordedSteps(ex *plan.Executor, p *plan.Plan, rs []report.Result, rootOwnedFile func(string) bool) (succeeded int, changes bool) {
	for i, s := range p.Steps {
		if s.Op != plan.WriteFile && s.Op != plan.MergeNpmrc {
			continue
		}
		if rootOwnedFile(s.Dest) || i >= len(rs) {
			continue
		}
		out := rs[i].Outcome
		if out == report.Refused || out == report.Skipped || out == report.Kept {
			continue
		}
		if sr, ok := ex.Records[s.Dest]; ok && sr.KeptCreate {
			continue
		}
		succeeded++
		changes = changes || report.Changes(out)
	}
	return succeeded, changes
}

// saveUserRecord records the per-user declared policy intent, created
// directories, and original pre-sch file metadata under
// <xdg>/supply-chain-hardening/record.json (zero secrets). Refused, skipped,
// kept, and untouched CreateOnly files are never claimed. Unchanged repeat
// applies skip writing so `sch apply` stays idempotent. It returns a note, or
// a refused record step when the write is refused for the ACL entries the
// record would inherit (macOS; MAC2-2: userRecordCheck judges that before any
// write, and this is the same judgement at the write itself).
func saveUserRecord(r *trust.Resolver, ex *plan.Executor, euid int, f flags, p *plan.Plan, userRs []report.Result) (string, *report.Result) {
	if f.scopes == nil {
		return "", nil
	}
	recDir := f.scopes.recordDir
	xdg := filepath.Dir(recDir)
	notWritten := func(err error, tail string) (string, *report.Result) {
		return "", &report.Result{Op: "record", Dest: filepath.Join(recDir, root.RecordName), Outcome: report.Refused, Reason: "per-user record",
			Detail: err.Error() + tail + "; the user record was not saved. Review changed files and any copies before retrying. Removal may be incomplete"}
	}

	allow := root.DefaultAllowlist()
	rootOwnedFile := rootOwnedFileFunc(r, allow, euid, f, f.scopes.home)
	// Check whether at least one non-refused, non-CreateOnly-kept file step
	// succeeded before creating supply-chain-hardening/record.json.
	succeeded, changes := recordedSteps(ex, p, userRs, rootOwnedFile)
	if succeeded == 0 && len(f.scopes.variables) == 0 {
		return "", nil
	}

	xdgH, err := r.OpenDir(xdg, ex.Policy)
	madeXDG := false
	if errors.Is(err, unix.ENOENT) {
		// A stop signal can end the run after a file step and before the
		// plan's step that makes this directory (POL1-3): the steps done
		// need their record all the same.
		xdgH, err = makeConfigDir(r, ex.Policy, xdg)
		madeXDG = err == nil
	}
	if err != nil {
		// Files were changed (succeeded above): say that no record names
		// them, rather than nothing.
		return notWritten(err, "")
	}
	defer xdgH.Close()
	if !ex.WithinHome(xdgH) {
		return notWritten(errors.New("configuration directory resolves outside home"), "")
	}
	if safefs.NewFilesInherit() {
		// macOS (decision 31): a 0600 record in a directory made here would
		// inherit the entries that pass through it; judged before the
		// directory is made, so none is left behind for nothing (MAC1-5).
		if meta, serr := safefs.Stat(xdgH, verify.UserRecordSubdir); serr == nil && meta.Kind == safefs.Missing {
			if err := safefs.CheckNewBelow(xdgH, 1, userRecordMode); err != nil {
				return notWritten(err, "")
			}
		}
	}
	madeDir, err := safefs.EnsureDir(xdgH, verify.UserRecordSubdir, safefs.Options{UID: -1, GID: -1, Mode: userRecordDirMode})
	if err != nil {
		return notWritten(err, "")
	}
	dirH, err := r.OpenDir(recDir, ex.Policy)
	if err != nil {
		return notWritten(err, "")
	}
	defer dirH.Close()
	if !ex.WithinHome(dirH) {
		return notWritten(errors.New("record directory resolves outside home"), "")
	}
	if err := narrowUserRecordDir(dirH, euid); err != nil {
		return notWritten(err, "")
	}

	rec := root.Record{Schema: root.UserRecordSchema, Files: map[string]root.RecordEntry{}}
	var prevSum *[32]byte
	prevRec, meta, err := readUserRecord(dirH, euid, false)
	if err != nil {
		return notWritten(err, "")
	}
	hasPrev := meta.Kind == safefs.Regular
	if !f.scopes.sameRecord(meta) {
		return notWritten(errors.New("user record changed during apply"), "")
	}
	if hasPrev {
		prevSum = &meta.SHA256
		for k, v := range prevRec.Files {
			rec.Files[k] = v
		}
		rec.Order = append(rec.Order, prevRec.Order...)
		rec.CreatedDirs = append(rec.CreatedDirs, prevRec.CreatedDirs...)
		rec.Variables = prevRec.Variables
	}
	if f.scopes.variables != nil {
		rec.Variables = f.scopes.variables
	}

	for i, s := range p.Steps {
		if s.Op != plan.WriteFile && s.Op != plan.MergeNpmrc {
			continue
		}
		if rootOwnedFile(s.Dest) || i >= len(userRs) {
			continue
		}
		out := userRs[i].Outcome
		if out == report.Refused || out == report.Skipped || out == report.Kept {
			continue
		}
		sr, hasSR := ex.Records[s.Dest]
		if hasSR && sr.KeptCreate {
			continue
		}
		sumHex := sr.SHA256
		if sumHex == "" {
			if fh, ferr := r.OpenFile(s.Dest, ex.Policy); ferr == nil {
				fi := fh.Info()
				if fi.IsRegular() && fi.Size <= 4<<20 {
					if raw, rerr := io.ReadAll(io.LimitReader(fh.File(), (4<<20)+1)); rerr == nil && len(raw) <= 4<<20 {
						sum := sha256.Sum256(raw)
						sumHex = hex.EncodeToString(sum[:])
					}
				}
				fh.Close()
			}
		}
		if sumHex == "" {
			continue
		}
		entry := root.RecordEntry{
			SHA256:         sumHex,
			Prior:          sr.Prior,
			Backup:         sr.Backup,
			BackupSHA256:   sr.BackupSHA256,
			BackupHasBlock: sr.BackupHasBlock && sr.Prior == root.PriorBackup,
			PriorMode:      sr.PriorMode,
			PriorUID:       sr.PriorUID,
			PriorGID:       sr.PriorGID,
			NpmLines:       sr.NpmLines,
			PriorUnknown:   sr.PriorUnknown,
		}
		s.Dest = f.scopes.recordName(s.Dest)
		if f.scopes.save(&rec, s.Dest, entry, sr) {
			continue
		}
		if s.Op == plan.WriteFile {
			rec.SetRewritten(s.Dest, entry, sr.ExistingSHA256)
			continue
		}
		rec.SetEntryWithPrev(s.Dest, entry, sr.ExistingSHA256)
	}
	if madeXDG {
		// Recorded as the plan's step would have it, before the
		// directories below it, so remove takes it away once empty.
		rec.AddCreatedDir(xdg)
	}
	for _, d := range ex.CreatedDirs {
		rec.AddCreatedDir(d)
	}

	// An automatic agent install can find no eligible tools. Only record
	// wrapper intent when planned or when retaining a previous policy.
	planned := slices.ContainsFunc(p.Steps, func(s plan.Step) bool { return s.WrapperFile })
	policyPath := filepath.Join(wrapper.Dir(f.scopes.home), wrapper.PolicyFile)
	wantIntent := root.Intent{
		AppliedAt:              nowUTC().UTC().Format(time.RFC3339Nano),
		ReleaseAgeHours:        f.opts.ReleaseAgeHours,
		Configs:                f.opts.Configs,
		EnvLayer:               f.opts.EnvLayer && !f.homeOnly,
		Podman:                 f.opts.Podman && !f.homeOnly,
		AgentHost:              f.opts.AgentHost,
		PythonSafePath:         f.opts.PythonSafePath,
		UVExcludeNewerEnv:      f.opts.UVExcludeNewerEnv,
		Wrappers:               planned || rec.Files[policyPath].SHA256 != "",
		WrappersDeclined:       f.noWrappers || f.homeOnly && !f.wrappers && hasPrev && prevRec.Intent != nil && prevRec.Intent.WrappersDeclined,
		HomeOnly:               f.homeOnly,
		PnpmBlockExoticSubdeps: f.pnpmRCBlockExoticSubdeps,
		BlockSourceBuilds:      f.opts.BlockSourceBuilds,
		FixedCutoff:            f.fixedCutoff,
	}
	// Alternating scopes can put the same bytes back while a different
	// record describes the intervening apply. A write must advance the
	// request time even when this record already has the correct hashes.
	if !changes && hasPrev && prevRec.Intent.SamePolicy(&wantIntent) &&
		recordFilesEqual(prevRec.Files, rec.Files) &&
		maps.EqualFunc(prevRec.Variables, rec.Variables, root.VariableEntry.Equal) &&
		slices.Equal(prevRec.Order, rec.Order) &&
		slices.Equal(prevRec.CreatedDirs, rec.CreatedDirs) && meta.Info.Perm() == userRecordMode {
		return "", nil
	}
	rec.Intent = &wantIntent
	data, err := encodeUserRecord(rec)
	if err != nil {
		return notWritten(err, "")
	}
	if _, err := safefs.CreateOrReplace(dirH, root.RecordName, data, safefs.Options{UID: -1, GID: -1, Mode: userRecordMode, Prev: prevSum}); err != nil {
		if madeDir == safefs.Created && errors.Is(err, safefs.ErrInheritedACL) {
			// MAC1-5: the directory was made for this record alone.
			if out, rerr := safefs.RemoveEmptyDir(xdgH, verify.UserRecordSubdir, safefs.Options{UID: euid}); rerr == nil && out == safefs.Removed {
				return notWritten(err, " (the directory made for it was removed again)")
			}
		}
		return notWritten(err, "")
	}
	if err := unix.Fsync(dirH.Fd()); err != nil {
		return notWritten(err, "")
	}
	if err := updateLocation(r, ex.Policy, euid, f.scopes.home, xdg, false); err != nil {
		return "", &report.Result{Op: "record", Dest: locationFile, Outcome: report.Refused, Detail: "record saved, location could not be saved: " + err.Error()}
	}
	if err := f.scopes.cleanup(ex, rec); err != nil {
		return "obsolete scope copy retained: " + err.Error(), nil
	}
	var lost []string
	if hasPrev && prevRec.Intent != nil {
		if prevRec.Intent.BlockSourceBuilds && !wantIntent.BlockSourceBuilds && (prevRec.Intent.HomeOnly || !f.homeOnly) {
			lost = append(lost, "pip and uv may build packages from source again: the apply before this one had --block-source-builds, this one does not")
		}
		if prevRec.Intent.FixedCutoff && !wantIntent.FixedCutoff {
			lost = append(lost, "the apply before this one had --fixed-cutoff, this one does not. If uv or pip now stops with an error about the wait, run sch apply --fixed-cutoff")
		}
	}
	return strings.Join(lost, ". And "), nil
}

// The per-user record is the caller's own 0600 file in a 0700 directory
// (XR1-1): it holds the sha256 of files that may hold a secret (~/.npmrc and
// its 0600 copies), which no other account may test guesses against.
const (
	userRecordMode    = 0o600
	userRecordDirMode = 0o700
)

// makeConfigDir makes xdg, which holds the per-user record, as the plan's
// step for it would (0700, XR1-1), when its parent is there and trusted; it
// does not make more than that one directory. On macOS, what the record
// would inherit through it is judged first, as for the record's own
// directory (MAC1-5).
func makeConfigDir(r *trust.Resolver, pol trust.Policy, xdg string) (*trust.Handle, error) {
	parent, err := r.OpenDir(filepath.Dir(xdg), pol)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if safefs.NewFilesInherit() {
		if err := safefs.CheckNewBelow(parent, 2, userRecordMode); err != nil {
			return nil, err
		}
	}
	if _, err := safefs.EnsureDir(parent, filepath.Base(xdg), safefs.Options{UID: -1, GID: -1, Mode: userRecordDirMode}); err != nil {
		return nil, err
	}
	return r.OpenDir(xdg, pol)
}

// narrowUserRecordDir takes group and other access away from the record
// directory h, which an earlier sch made 0755, when it is this account's own
// (XR1-1). safefs.EnsureDir leaves an existing directory as it is; this one
// is sch's.
func narrowUserRecordDir(h *trust.Handle, euid int) error {
	info := h.Info()
	if !info.IsDir() || uint64(info.UID) != uint64(euid) || info.Perm()&0o077 == 0 {
		return nil
	}
	if err := unix.Fchmod(h.Fd(), info.Perm()&uint32(userRecordDirMode)); err != nil {
		return fmt.Errorf("%s: its mode cannot be narrowed to %04o: %v", trust.Quote(h.Path()), info.Perm()&uint32(userRecordDirMode), err)
	}
	return nil
}

func recordFilesEqual(a, b map[string]root.RecordEntry) bool {
	return root.RecordFilesEqual(a, b)
}

// wslFolder is the WSL distribution that dir, a folder as Windows names it, is
// in, or "".
func wslFolder(dir string) string {
	for _, share := range []string{`\\wsl.localhost\`, `\\wsl$\`} {
		if len(dir) > len(share) && strings.EqualFold(dir[:len(share)], share) {
			name, _, _ := strings.Cut(dir[len(share):], `\`)
			return trust.Quote(name)
		}
	}
	return ""
}
