//go:build linux || darwin

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
	"golang.org/x/sys/unix"
)

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		strict   bool
		verbose  bool
		asJSON   bool
		quiet    bool
		applyRun bool
		homeOnly bool
		failOn   string
		ageHours int
	)
	fs.BoolVar(&strict, "strict", false, "also exit 1 on any WEAK row")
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

	euid := os.Geteuid()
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
			rep, err = verify.RunRootHome(r, ex.Home, p, opts.Now)
		}
		if err != nil {
			fmt.Fprintf(stderr, "sch verify: %v\n", err)
			return 2
		}
	} else {
		if euid != 0 {
			egid := os.Getegid()
			opts.Policy, _ = trust.PrivateGroup(r, euid, egid)
			hs, herr := homeOf(euid)
			if herr != nil {
				fmt.Fprintf(stderr, "sch verify: %v\n", herr)
				return 2
			}
			opts.Home = hs.dir
			opts.JVMHome = hs.jvm
			if wd, werr := os.Getwd(); werr == nil {
				opts.WorkDir = wd
			}
			if host, herr := os.Hostname(); herr == nil {
				opts.Hostname = host
			}
		}

		rep = verify.Run(opts)
	}
	if asJSON {
		if err := verify.FormatJSON(stdout, rep); err != nil {
			fmt.Fprintln(stderr, "sch verify: "+err.Error())
			return 2
		}
	} else if !quiet {
		verify.FormatTable(stdout, rep, verify.FormatOptions{Verbose: verbose})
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
	rhPath := rh.Path()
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
	hhPath := hh.Path()
	hh.Close()
	return hhPath == rhPath
}

// loadUserKnownSHA reads the existing per-user record.json (when present and
// valid) and returns a map of tracked destination paths to their recorded
// sha256 digests (empty string for PriorPreexisting entries so a later policy
// window update still makes a 0600 backup before replacing them).
func loadUserKnownSHA(r *trust.Resolver, ex *plan.Executor, euid int, pr probe.Result, f flags) map[string]string {
	hs, err := homeOf(euid)
	if err != nil || hs.dir == "" {
		return nil
	}
	xdg := filepath.Join(hs.dir, ".config")
	if pr.XDGConfigHome != "" && (!f.homeOnly || underHome(hs.dir, pr.XDGConfigHome)) {
		xdg = pr.XDGConfigHome
	}
	recDir := filepath.Join(xdg, verify.UserRecordSubdir)
	if ex.Home != "" && !underHome(ex.Home, recDir) {
		return nil
	}
	dirH, err := r.OpenDir(recDir, ex.Policy)
	if err != nil {
		return nil
	}
	defer dirH.Close()
	meta, err := safefs.Stat(dirH, root.RecordName)
	if err != nil || meta.Kind != safefs.Regular || meta.Info.Size > 1<<20 {
		return nil
	}
	fh, err := dirH.OpenFileAt(root.RecordName)
	if err != nil {
		return nil
	}
	raw, rerr := io.ReadAll(io.LimitReader(fh.File(), (1<<20)+1))
	same := fh.Info().IsRegular() && fh.Info().SameFile(meta.Info)
	fh.Close()
	if rerr != nil || !same || len(raw) > 1<<20 {
		return nil
	}
	parsed, err := root.ParseRecord(raw)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(parsed.Files))
	for p, ent := range parsed.Files {
		if ent.Prior == root.PriorPreexisting {
			out[p] = ""
		} else {
			out[p] = ent.SHA256
		}
	}
	return out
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
func userRecordCheck(r *trust.Resolver, ex *plan.Executor, euid int, pr probe.Result, f flags, p *plan.Plan, rs []report.Result) *report.Result {
	if !safefs.NewFilesInherit() {
		return nil
	}
	hs, err := homeOf(euid)
	if err != nil || hs.dir == "" {
		return nil
	}
	xdg := filepath.Join(hs.dir, ".config")
	if pr.XDGConfigHome != "" && (!f.homeOnly || underHome(hs.dir, pr.XDGConfigHome)) {
		xdg = pr.XDGConfigHome
	}
	recDir := filepath.Join(xdg, verify.UserRecordSubdir)
	if ex.Home != "" && !underHome(ex.Home, recDir) {
		return nil
	}
	// Would the record be written? Not with no file step through (as in
	// saveUserRecord), nor where one is there already and no step would
	// change anything.
	succeeded, changes := recordedSteps(ex, p, rs, rootOwnedFileFunc(r, root.DefaultAllowlist(), euid, f, hs.dir))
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
		if !errors.Is(err, unix.ENOENT) || dir == hs.dir || dir == "/" {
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
func saveUserRecord(r *trust.Resolver, ex *plan.Executor, euid int, pr probe.Result, f flags, p *plan.Plan, userRs []report.Result) (string, *report.Result) {
	hs, err := homeOf(euid)
	if err != nil || hs.dir == "" {
		return "", nil
	}
	xdg := filepath.Join(hs.dir, ".config")
	if pr.XDGConfigHome != "" && (!f.homeOnly || underHome(hs.dir, pr.XDGConfigHome)) {
		xdg = pr.XDGConfigHome
	}
	recDir := filepath.Join(xdg, verify.UserRecordSubdir)
	if ex.Home != "" && !underHome(ex.Home, recDir) {
		return "", nil
	}
	notWritten := func(err error, tail string) (string, *report.Result) {
		if errors.Is(err, safefs.ErrInheritedACL) {
			return "", &report.Result{Op: "record", Dest: filepath.Join(recDir, root.RecordName), Outcome: report.Refused, Reason: "per-user record",
				Detail: err.Error() + tail + "; it is sch's record of what this run changes, and without it sch remove cannot take those changes back"}
		}
		return fmt.Sprintf("user intent record not written: %v%s", err, tail), nil
	}

	allow := root.DefaultAllowlist()
	rootOwnedFile := rootOwnedFileFunc(r, allow, euid, f, hs.dir)
	// Check whether at least one non-refused, non-CreateOnly-kept file step
	// succeeded before creating supply-chain-hardening/record.json.
	succeeded, changes := recordedSteps(ex, p, userRs, rootOwnedFile)
	if succeeded == 0 {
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
	if err := narrowUserRecordDir(dirH, euid); err != nil {
		return notWritten(err, "")
	}

	rec := root.Record{Schema: root.UserRecordSchema, Files: map[string]root.RecordEntry{}}
	var prevSum *[32]byte
	var prevRec root.Record
	hasPrev := false
	prevPerm := uint32(0)
	if meta, serr := safefs.Stat(dirH, root.RecordName); serr == nil && meta.Kind == safefs.Regular && meta.Info.Size <= 1<<20 {
		prevPerm = meta.Info.Perm()
		if fh, ferr := dirH.OpenFileAt(root.RecordName); ferr == nil {
			raw, rerr := io.ReadAll(io.LimitReader(fh.File(), (1<<20)+1))
			fh.Close()
			if rerr == nil && len(raw) <= 1<<20 {
				s := sha256.Sum256(raw)
				prevSum = &s
				if parsed, perr := root.ParseRecord(raw); perr == nil {
					prevRec = parsed
					hasPrev = true
					// Clone previous tracked files/order/dirs so SetEntry preserves
					// original pre-sch Prior/Backup metadata across repeat applies.
					for k, v := range parsed.Files {
						rec.Files[k] = v
					}
					rec.Order = append(rec.Order, parsed.Order...)
					rec.CreatedDirs = append(rec.CreatedDirs, parsed.CreatedDirs...)
				}
			}
		}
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
		}
		// Only a Go merge that copied an edit and rewrote the file can
		// advance the recorded digest here. Keep the original state for
		// removal, including an original backup. A deduplicated copy of
		// that original is not another edit.
		if prev := rec.Files[s.Dest]; s.Merge == plan.MergeGoEnv && entry.Prior == root.PriorBackup &&
			(prev.Prior == root.PriorAbsent || prev.Prior == root.PriorBackup) {
			if entry.Backup != prev.Backup && !slices.Contains(prev.EditedBackups, entry.Backup) {
				prev.EditedBackups = append(slices.Clone(prev.EditedBackups), entry.Backup)
			}
			prev.SHA256 = entry.SHA256
			rec.Files[s.Dest] = prev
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

	wantIntent := root.Intent{
		AppliedAt:              nowUTC().UTC().Format(time.RFC3339Nano),
		ReleaseAgeHours:        f.opts.ReleaseAgeHours,
		Configs:                f.opts.Configs,
		EnvLayer:               f.opts.EnvLayer && !f.homeOnly,
		Podman:                 f.opts.Podman && !f.homeOnly,
		AgentHost:              f.opts.AgentHost,
		PythonSafePath:         f.opts.PythonSafePath,
		UVExcludeNewerEnv:      f.opts.UVExcludeNewerEnv,
		Wrappers:               f.opts.Wrappers && !f.homeOnly,
		HomeOnly:               f.homeOnly,
		PnpmBlockExoticSubdeps: f.pnpmRCBlockExoticSubdeps,
	}
	// Alternating scopes can put the same bytes back while a different
	// record describes the intervening apply. A write must advance the
	// request time even when this record already has the correct hashes.
	if !changes && hasPrev && prevRec.Intent.SamePolicy(&wantIntent) &&
		recordFilesEqual(prevRec.Files, rec.Files) &&
		slices.Equal(prevRec.Order, rec.Order) &&
		slices.Equal(prevRec.CreatedDirs, rec.CreatedDirs) && prevPerm == uint32(userRecordMode) {
		return "", nil
	}
	rec.Intent = &wantIntent
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Sprintf("user intent record not written: %v", err), nil
	}
	data = append(data, '\n')
	if _, err := safefs.CreateOrReplace(dirH, root.RecordName, data, safefs.Options{UID: -1, GID: -1, Mode: userRecordMode, Prev: prevSum}); err != nil {
		if madeDir == safefs.Created && errors.Is(err, safefs.ErrInheritedACL) {
			// MAC1-5: the directory was made for this record alone.
			if out, rerr := safefs.RemoveEmptyDir(xdgH, verify.UserRecordSubdir, safefs.Options{UID: euid}); rerr == nil && out == safefs.Removed {
				return notWritten(err, " (the directory made for it was removed again)")
			}
		}
		return notWritten(err, "")
	}
	return "", nil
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
