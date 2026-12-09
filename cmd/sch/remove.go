//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
	"golang.org/x/sys/unix"
)

// runRootRemoveHelper is sudoRootRemove in production; tests replace it.
var runRootRemoveHelper = sudoRootRemove

func rootContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

func rootRemoveHalf(r *trust.Resolver, dryRun bool) []report.Result {
	ctx, stop := rootContext()
	defer stop()
	ex := &root.Executor{Resolver: r, Allow: root.DefaultAllowlist(), DryRun: dryRun}
	return ex.Remove(ctx)
}

func cmdRemove(args []string, stdout, stderr io.Writer) int {
	// Decision 1: never run `sudo sch remove` as a user.
	if os.Geteuid() == 0 && (os.Getenv("SUDO_UID") != "" || os.Getenv("DOAS_USER") != "" || os.Getenv("PKEXEC_UID") != "") {
		fmt.Fprintln(stderr, "sch remove: run as yourself; sch asks sudo for the root part")
		return 2
	}
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		dryRun   bool
		homeOnly bool
	)
	fs.BoolVar(&dryRun, "dry-run", false, "change nothing; report what would be removed or restored")
	fs.BoolVar(&homeOnly, "home-only", false, "remove only your own recorded files (no sudo)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sch remove: unexpected argument(s)")
		return 2
	}

	euid := os.Geteuid()
	if euid == 0 {
		if err := os.Chdir("/"); err != nil {
			fmt.Fprintln(stderr, "sch remove: cannot change to /: "+err.Error())
			return 1
		}
		if !homeOnly {
			h, err := selfExe()
			if err != nil {
				fmt.Fprintln(stderr, "sch remove: the root half: refused: "+err.Error()+"; "+installHint)
				return 1
			}
			h.Close()
		}
	}

	r, err := newResolver()
	if err != nil {
		fmt.Fprintln(stderr, "sch remove: "+err.Error())
		return 1
	}
	defer r.Close()

	hs, err := homeOf(euid)
	if err != nil {
		fmt.Fprintln(stderr, "sch remove: "+err.Error())
		return 2
	}
	userPol := removeUserPolicy(r, euid, os.Getegid(), dryRun)

	// Run root remove before user empty-dir cleanup so on bare-root apply
	// overlapping directories (/root/.config, /root/.cargo) are empty when
	// user CreatedDirs are removed.
	var rootRs []report.Result
	var rootOut bytes.Buffer
	rootLabel, rootErr, rootRefused := "", error(nil), false
	rootFound := false
	switch {
	case homeOnly:
		rootLabel = "== root's files: skipped (--home-only)"
	case euid == 0:
		rootLabel = "== root's files"
		rootRs = rootRemoveHalf(r, dryRun)
		rootFound = len(rootRs) > 0
		rootRefused = report.AnyRefused(rootRs)
	default:
		_, hasRec, readErr := root.ReadRecord(r, root.DefaultAllowlist())
		if readErr == nil && !hasRec {
			rootLabel = "== root's files: nothing recorded to remove"
		} else {
			rootFound = true
			rootLabel = "== root's files (sudo sch root-remove)"
			var sch string
			if sch, rootErr = rootSch(r); rootErr == nil {
				rootErr = runRootRemoveHelper(sch, dryRun, &rootOut, stderr)
			}
			_, _, n := parseReportSummary(rootOut.String())
			rootRefused = rootErr != nil || n > 0
		}
	}

	userRs, userFound := removeUserHalf(r, euid, userPol, hs.dir, homeOnly, dryRun)
	userRefused := report.AnyRefused(userRs)

	fmt.Fprintln(stdout, "== your files (as uid "+strconv.Itoa(euid)+")")
	if len(userRs) == 0 && !userFound {
		fmt.Fprintln(stdout, "unchanged     record          nothing recorded to remove")
	} else {
		report.Print(stdout, userRs)
	}
	userChecked, userChanged, _ := report.Summary(userRs)
	userRefusedN := countAllRefused(userRs)

	fmt.Fprintln(stdout, rootLabel)
	var rootChecked, rootChanged, rootRefusedN int
	if rootRs != nil {
		report.Print(stdout, rootRs)
		rootChecked, rootChanged, _ = report.Summary(rootRs)
		rootRefusedN = countAllRefused(rootRs)
	} else if rootOut.Len() > 0 {
		rootChecked, rootChanged, rootRefusedN = parseReportSummary(rootOut.String())
		io.Copy(stdout, &rootOut)
	} else if euid == 0 && !homeOnly && !rootFound {
		fmt.Fprintln(stdout, "unchanged     record          nothing recorded to remove")
	}
	if rootErr != nil {
		fmt.Fprintln(stderr, "sch remove: the root half: "+rootErr.Error())
	}

	printNotes(stdout, outsideGroupNotes(r))
	failed := userRefused || rootRefused
	totalChecked := userChecked + rootChecked
	totalChanged := userChanged + rootChanged
	totalRefused := userRefusedN + rootRefusedN
	rootFailSuffix := ""
	if rootErr != nil {
		rootFailSuffix = "; root half failed"
	}
	switch {
	case !userFound && !rootFound && !failed:
		fmt.Fprintln(stdout, "sch: nothing recorded to remove")
	case dryRun:
		fmt.Fprintf(stdout, "sch: remove dry run complete (%d files checked, %d would change, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	case failed:
		fmt.Fprintf(stdout, "sch: remove finished with refusals (%d files checked, %d changed, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	default:
		fmt.Fprintf(stdout, "sch: remove complete (%d files checked, %d changed, 0 refused)\n", totalChecked, totalChanged)
	}
	return exit(failed)
}

func cmdRootRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root-remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "change nothing")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "usage: sch root-remove [--dry-run]")
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: sch root-remove [--dry-run]")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "sch root-remove: the root half runs as root (sch remove starts it through sudo)")
		return 2
	}
	if err := os.Chdir("/"); err != nil {
		fmt.Fprintln(stderr, "sch root-remove: cannot change to /: "+err.Error())
		return 1
	}
	if h, err := selfExe(); err != nil {
		fmt.Fprintln(stderr, "sch root-remove: refused: "+err.Error()+"; "+installHint)
		return 2
	} else {
		h.Close()
	}
	r, err := newResolver()
	if err != nil {
		fmt.Fprintln(stderr, "sch root-remove: "+err.Error())
		return 1
	}
	defer r.Close()
	rs := rootRemoveHalf(r, *dryRun)
	report.Print(stdout, rs)
	return exit(report.AnyRefused(rs))
}

func sudoRootRemove(sch string, dryRun bool, stdout, stderr io.Writer) error {
	r, err := newResolver()
	if err != nil {
		return err
	}
	defer r.Close()
	sudoHost, err := r.ResolveExec(sudoPath, trust.Root())
	if err != nil {
		return err
	}
	args := []string{"--", sch, "root-remove"}
	if dryRun {
		args = append(args, "--dry-run")
	}
	cmd := exec.Command(sudoHost, args...)
	cmd.Env = sudoEnv
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(nil)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

func removeUserHalf(r *trust.Resolver, euid int, pol trust.Policy, home string, homeOnly, dryRun bool) ([]report.Result, bool) {
	if home == "" {
		return nil, false
	}
	homeH, err := r.OpenDir(home, pol)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, fs.ErrNotExist) {
			return nil, false
		}
		return []report.Result{{Index: 1, Op: "record", Dest: home, Outcome: report.Refused, Detail: "home " + err.Error()}}, true
	}
	homePath := homeH.Path()
	homeH.Close()

	confineHome := euid == 0 || homeOnly
	xdg := filepath.Join(home, ".config")
	extXDG := ""
	if euid != 0 {
		if env := probe.UserEnv(); env != nil {
			if x := probe.CleanAbsEnv(env["XDG_CONFIG_HOME"]); x != "" {
				if !confineHome || underHome(home, x) {
					xdg = x
				} else {
					extXDG = x
				}
			}
		}
	}
	recDir := filepath.Join(xdg, verify.UserRecordSubdir)
	recPath := filepath.Join(recDir, root.RecordName)
	if confineHome && !underHome(home, recDir) {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: "record directory is outside home"}}, true
	}
	recDirH, err := r.OpenDir(recDir, pol)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, fs.ErrNotExist) {
			return checkExtXDGRecord(r, pol, extXDG)
		}
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: err.Error()}}, true
	}
	recDirClosed := false
	closeRecDir := func() {
		if !recDirClosed {
			recDirClosed = true
			recDirH.Close()
		}
	}
	defer closeRecDir()
	if confineHome && !underHome(homePath, recDirH.Path()) {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: "record directory resolves outside home"}}, true
	}
	meta, err := safefs.Stat(recDirH, root.RecordName)
	if err != nil {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: err.Error()}}, true
	}
	if meta.Kind == safefs.Missing {
		return checkExtXDGRecord(r, pol, extXDG)
	}
	if meta.Kind != safefs.Regular || meta.Info.Size > 1<<20 {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: "record is not a trusted regular file"}}, true
	}
	fh, err := recDirH.OpenFileAt(root.RecordName)
	if err != nil {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: err.Error()}}, true
	}
	raw, rerr := io.ReadAll(io.LimitReader(fh.File(), (1<<20)+1))
	same := fh.Info().IsRegular() && fh.Info().SameFile(meta.Info)
	fh.Close()
	if rerr != nil || !same || len(raw) > 1<<20 {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: "record cannot be read"}}, true
	}
	prev := sha256.Sum256(raw)
	rec, err := root.ParseRecord(raw)
	if err != nil {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: err.Error()}}, true
	}

	outLabel := func(o safefs.Outcome) string {
		if !dryRun || o == safefs.Unchanged {
			return string(o)
		}
		return "would " + string(o)
	}
	inPlace := euid != 0
	remaining := root.Record{
		Schema:      root.UserRecordSchema,
		Files:       make(map[string]root.RecordEntry, len(rec.Files)),
		CreatedDirs: append([]string(nil), rec.CreatedDirs...),
	}
	for k, v := range rec.Files {
		remaining.Files[k] = v
	}

	paths := root.ReverseRecordOrder(rec)
	results := make([]report.Result, 0, len(paths)+len(rec.CreatedDirs)+1)
	nextIdx := func() int { return len(results) + 1 }

	for _, dest := range paths {
		if dest == recPath {
			results = append(results, report.Result{
				Index: nextIdx(), Op: "remove_file", Dest: dest, Outcome: report.Refused,
				Detail: "record.json cannot be listed as a regular file entry",
			})
			continue
		}
		if confineHome && !underHome(home, dest) {
			results = append(results, report.Result{
				Index: nextIdx(), Op: "remove_file", Dest: dest, Outcome: report.Refused,
				Detail: "outside home directory; left alone",
			})
			continue
		}
		dir, base := filepath.Dir(dest), filepath.Base(dest)
		h, err := r.OpenDir(dir, pol)
		if err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, fs.ErrNotExist) {
				delete(remaining.Files, dest)
				results = append(results, report.Result{
					Index: nextIdx(), Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged),
					Detail: "already absent",
				})
				continue
			}
			results = append(results, report.Result{
				Index: nextIdx(), Op: "remove_file", Dest: dest, Outcome: report.Refused,
				Detail: "untrusted directory: " + err.Error(),
			})
			continue
		}
		if confineHome && h.Path() != homePath && !underHome(homePath, h.Path()) {
			h.Close()
			results = append(results, report.Result{
				Index: nextIdx(), Op: "remove_file", Dest: dest, Outcome: report.Refused,
				Detail: "resolves outside home directory; left alone",
			})
			continue
		}
		res, done := removeUserFile(h, base, dest, rec.Files[dest], euid, inPlace, dryRun, outLabel)
		h.Close()
		res.Index = nextIdx()
		if done {
			delete(remaining.Files, dest)
		}
		results = append(results, res)
	}

	// Remove/update user record BEFORE removing empty CreatedDirs so <xdg> can
	// be removed cleanly if sch created it and nothing else remains inside.
	var keptDirs []string
	if len(remaining.Files) > 0 {
		// Remove any empty child dirs (except recDir and its ancestors).
		for i := len(rec.CreatedDirs) - 1; i >= 0; i-- {
			d := rec.CreatedDirs[i]
			if d == recDir || d == xdg || d == home || (confineHome && !underHome(home, d)) {
				keptDirs = append(keptDirs, d)
				continue
			}
			kept, rres := tryRemoveUserDir(r, pol, homePath, confineHome, d, euid, dryRun, outLabel)
			if kept {
				keptDirs = append(keptDirs, d)
			}
			if rres != nil {
				rres.Index = nextIdx()
				results = append(results, *rres)
			}
		}
		reverseStrings(keptDirs)
		remaining.CreatedDirs = keptDirs
		for _, p := range rec.Order {
			if _, ok := remaining.Files[p]; ok {
				remaining.Order = append(remaining.Order, p)
			}
		}
		rr := report.Result{Index: nextIdx(), Op: "record", Dest: recPath, Reason: "kept remaining unremoved entries in user record"}
		// P2C1-12: skip rewriting record.json when unchanged and Intent is already nil.
		// XR1-1: a record still at an earlier, wider mode is rewritten 0600.
		if rec.Intent == nil && root.RecordFilesEqual(rec.Files, remaining.Files) &&
			slices.Equal(rec.Order, remaining.Order) &&
			slices.Equal(rec.CreatedDirs, remaining.CreatedDirs) && meta.Info.Perm() == uint32(userRecordMode) {
			rr.Outcome = string(safefs.Unchanged)
			return append(results, rr), true
		}
		if dryRun {
			rr.Outcome = "would update"
		} else {
			data, merr := json.MarshalIndent(remaining, "", "  ")
			if merr != nil {
				rr.Outcome, rr.Detail = report.Refused, merr.Error()
			} else {
				data = append(data, '\n')
				if _, werr := safefs.CreateOrReplace(recDirH, root.RecordName, data, safefs.Options{UID: -1, GID: -1, Mode: userRecordMode, Prev: &prev, InPlace: inPlace}); werr != nil {
					rr.Outcome, rr.Detail = report.Refused, werr.Error()
				} else {
					rr.Outcome = "updated"
				}
			}
		}
		return append(results, rr), true
	}

	out, rerr := safefs.RemoveFile(recDirH, root.RecordName, safefs.Options{UID: euid, DryRun: dryRun, Prev: &prev})
	if rerr != nil {
		return append(results, report.Result{Index: nextIdx(), Op: "record", Dest: recPath, Outcome: report.Refused, Detail: rerr.Error()}), true
	}
	results = append(results, report.Result{Index: nextIdx(), Op: "record", Dest: recPath, Outcome: outLabel(out), Reason: "user's record of what sch wrote"})

	if !dryRun {
		closeRecDir()
		if xdgH, xerr := r.OpenDir(xdg, pol); xerr == nil {
			if !confineHome || xdgH.Path() == homePath || underHome(homePath, xdgH.Path()) {
				_, _ = safefs.RemoveEmptyDir(xdgH, verify.UserRecordSubdir, safefs.Options{UID: euid})
			}
			xdgH.Close()
		}
	}
	for i := len(rec.CreatedDirs) - 1; i >= 0; i-- {
		d := rec.CreatedDirs[i]
		if d == home || (confineHome && !underHome(home, d)) {
			continue
		}
		_, rres := tryRemoveUserDir(r, pol, homePath, confineHome, d, euid, dryRun, outLabel)
		if rres != nil {
			rres.Index = nextIdx()
			results = append(results, *rres)
		}
	}
	return results, true
}

func removeUserFile(h *trust.Handle, base, dest string, entry root.RecordEntry, euid int, inPlace, dryRun bool, outLabel func(safefs.Outcome) string) (report.Result, bool) {
	curSHA, hasSHA := root.ParseSHA256(entry.SHA256)
	if !hasSHA {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "no recorded sha256; left alone"}, false
	}
	switch entry.Prior {
	case root.PriorPreexisting:
		// P2C1-8: file existed identically before sch first ran; it stays.
		// XR1-3: where apply changed its group or mode, they go back as far
		// as is safe.
		return removeUserPreexisting(h, base, dest, entry, curSHA, euid, inPlace, dryRun, outLabel)

	case root.PriorBackup:
		editedNote := ""
		if len(entry.EditedBackups) > 0 {
			// XR1-4: neither the copy from before sch nor the edited one is
			// restored, and both are named, until the person has chosen
			// (XF1-1, root.ResolveEdited, the same rule as root's half).
			act, detail := resolveUserEdited(h, base, entry, euid)
			switch act {
			case root.EditedDrop:
				return report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: detail}, true
			case root.EditedRefuse:
				return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: detail}, false
			}
			editedNote = detail
		}
		bakSHA, ok := root.ParseSHA256(entry.BackupSHA256)
		if !ok {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "recorded backup sha256 is invalid; left alone"}, false
		}
		meta, serr := safefs.Stat(h, base)
		if serr != nil {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: serr.Error()}, false
		}
		if meta.Kind == safefs.Missing {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "is missing, so backup " + entry.Backup + " was left in place"}, false
		}
		if meta.Kind != safefs.Regular || uint64(meta.Info.UID) != uint64(euid) {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "unexpected type or owner; left alone"}, false
		}
		ent, _, rerr := safefs.ReadFile(h, base, plan.MaxPlanBytes)
		if rerr != nil {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: rerr.Error()}, false
		}
		if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) || ent.SHA256 != curSHA {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "changed since sch wrote it; left alone"}, false
		}
		// P2C1-2, P2C1-3, P2C1-6: enforce KeptModeAndGroup using PriorGID (when
		// recorded) and live permissions so ACLs/default ACLs are refused,
		// supplementary groups are preserved without leaking to a shared primary
		// group, tightened modes are never widened, and .npmrc stays <= 0600.
		wantMode := fs.FileMode(0o600)
		if entry.PriorMode != 0 {
			wantMode = fs.FileMode(entry.PriorMode) & 0o644
		}
		if base == ".npmrc" {
			wantMode &= 0o600
		}
		modeEnt := ent
		if entry.PriorGID != nil {
			modeEnt.Info.GID = *entry.PriorGID
		}
		mode, gid, kerr := plan.KeptModeAndGroup(wantMode, -1, euid, modeEnt)
		if kerr != nil {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: kerr.Error()}, false
		}
		detail := "restored from " + entry.Backup
		var transform func([]byte) ([]byte, error)
		if entry.BackupHasBlock {
			// P2C3-1: the copy is of the file as an earlier apply left it,
			// edited; it goes back without sch's block.
			transform = root.StripBackupBlock
			detail += " without the sch block an earlier apply had put in it"
		}
		if entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
			detail += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
		}
		detail += editedNote
		uidOpt := -1
		if euid == 0 {
			uidOpt = 0
		}
		out, err := safefs.RestoreBackupFunc(h, base, entry.Backup, bakSHA, plan.MaxPlanBytes, safefs.Options{
			UID: uidOpt, GID: gid, Mode: mode, DryRun: dryRun, Prev: &curSHA, InPlace: inPlace,
		}, transform)
		if err != nil {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, out == safefs.Restored
		}
		return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out), Detail: detail}, true

	case root.PriorMergedNpmrc:
		return removeUserMergedNpmrc(h, base, dest, entry, curSHA, euid, inPlace, dryRun, false, outLabel)

	case root.PriorAbsent:
		// P2C1-1: for merged npmrc files created by sch, ALWAYS strip our intact
		// managed block first and unlink only when empty so post-apply `npm login`
		// tokens absorbed by a repeat `sch apply` are never silently deleted.
		if base == ".npmrc" || base == "npmrc" {
			return removeUserMergedNpmrc(h, base, dest, entry, curSHA, euid, inPlace, dryRun, true, outLabel)
		}
		out, err := safefs.RemoveFile(h, base, safefs.Options{UID: euid, DryRun: dryRun, Prev: &curSHA})
		if err != nil {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
		}
		detail := ""
		if out == safefs.Unchanged {
			detail = "already absent"
		}
		return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out), Detail: detail}, true

	default:
		// XF1-6: sch records what was there before for every file it first
		// writes, so an entry without it is not one sch wrote. As in root's
		// half (XR1-3), the file is left alone.
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "the record does not say what was here before sch; left alone"}, false
	}
}

// resolveUserEdited looks at the caller's file and its copies in h for
// root.ResolveEdited (XF1-1). It reads the file only when it is the caller's
// regular file.
func resolveUserEdited(h *trust.Handle, base string, entry root.RecordEntry, euid int) (root.EditedAction, string) {
	present := func(name string) bool {
		if safefs.IsBackupName(base, name) {
			if m, err := safefs.Stat(h, name); err == nil && m.Kind == safefs.Missing {
				return false
			}
		}
		return true
	}
	meta, err := safefs.Stat(h, base)
	if err != nil {
		return root.EditedRefuse, err.Error()
	}
	if meta.Kind == safefs.Missing {
		return root.ResolveEdited(entry, true, nil, present)
	}
	var live *[32]byte
	if meta.Kind == safefs.Regular && uint64(meta.Info.UID) == uint64(euid) {
		ent, _, rerr := safefs.ReadFile(h, base, plan.MaxPlanBytes)
		if rerr != nil {
			return root.EditedRefuse, rerr.Error()
		}
		if ent.Kind == safefs.Regular && ent.Info.SameFile(meta.Info) {
			live = &ent.SHA256
		}
	}
	return root.ResolveEdited(entry, false, live, present)
}

// removeUserPreexisting handles a file that held sch's content before sch
// first wrote it (XR1-3): it is never removed. Where apply changed its group or
// mode, and it still holds what sch wrote, they go back under the restore
// rules (PriorMode & 0644, never wider than now, the group only where this
// process may keep it); an owner other than this account cannot be given back.
func removeUserPreexisting(h *trust.Handle, base, dest string, entry root.RecordEntry, curSHA [32]byte, euid int, inPlace, dryRun bool, outLabel func(safefs.Outcome) string) (report.Result, bool) {
	left := report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: "existed before sch; left in place"}
	if !entry.HasPriorMeta() {
		return left, true
	}
	ent, content, err := safefs.ReadFile(h, base, plan.MaxPlanBytes)
	if err != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	switch {
	case ent.Kind == safefs.Missing:
		left.Detail = "already absent"
		return left, true
	case ent.Kind != safefs.Regular || uint64(ent.Info.UID) != uint64(euid) || ent.SHA256 != curSHA:
		left.Detail += "; it changed since sch wrote it, so its group and mode were not put back"
		return left, true
	}
	wantMode := fs.FileMode(0o600)
	if entry.PriorMode != 0 {
		wantMode = fs.FileMode(entry.PriorMode) & 0o644
	}
	if base == ".npmrc" {
		wantMode &= 0o600
	}
	modeEnt := ent
	if entry.PriorGID != nil {
		modeEnt.Info.GID = *entry.PriorGID
	}
	mode, gid, kerr := plan.KeptModeAndGroup(wantMode, -1, euid, modeEnt)
	if kerr != nil {
		left.Detail += "; its group and mode were not put back: " + kerr.Error()
		return left, true
	}
	note := ""
	if entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
		note += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
	}
	if entry.PriorUID != nil && uint64(*entry.PriorUID) != uint64(euid) {
		note += fmt.Sprintf(" (original owner uid %d not restored)", *entry.PriorUID)
	}
	if uint32(mode) == ent.Info.Perm() && (gid < 0 || uint64(gid) == uint64(ent.Info.GID)) {
		left.Detail += note
		return left, true
	}
	uidOpt := -1
	if euid == 0 {
		uidOpt = 0
	}
	out, err := safefs.CreateOrReplace(h, base, content, safefs.Options{UID: uidOpt, GID: gid, Mode: mode, DryRun: dryRun, Prev: &curSHA, InPlace: inPlace})
	if err != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out),
		Detail: fmt.Sprintf("existed before sch; left in place, with mode %04o put back%s", mode, note)}, true
}

func removeUserMergedNpmrc(h *trust.Handle, base, dest string, entry root.RecordEntry, curSHA [32]byte, euid int, inPlace, dryRun, unlinkIfEmpty bool, outLabel func(safefs.Outcome) string) (report.Result, bool) {
	meta, err := safefs.Stat(h, base)
	if err != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	if meta.Kind == safefs.Missing {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: "already absent"}, true
	}
	if meta.Kind != safefs.Regular || uint64(meta.Info.UID) != uint64(euid) {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "unexpected type or owner; left alone"}, false
	}
	ent, existing, err := safefs.ReadFile(h, base, plan.MaxPlanBytes)
	if err != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) || ent.SHA256 != curSHA {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "changed since sch wrote it; left alone"}, false
	}
	stripped, ok, err := npmrc.StripBlock(existing)
	if err != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	if !ok {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: "managed block not intact; left alone"}, false
	}
	if unlinkIfEmpty && len(stripped) == 0 {
		out, uerr := safefs.RemoveFile(h, base, safefs.Options{UID: euid, DryRun: dryRun, Prev: &curSHA})
		if uerr != nil {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: uerr.Error()}, false
		}
		return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out)}, true
	}
	// P2C1-2, P2C1-3, P2C1-6: reuse plan.KeptModeAndGroup so ACLs, default ACLs,
	// supplementary groups (never leaking to a shared primary group via GID:-1),
	// overflowgid, and S3C2R2-4 narrowing are enforced identically to apply.
	wantMode := fs.FileMode(ent.Info.Perm()) & 0o644
	if entry.PriorMode != 0 {
		wantMode = fs.FileMode(entry.PriorMode) & 0o644
	}
	if base == ".npmrc" {
		wantMode &= 0o600
	}
	mode, gid, kerr := plan.KeptModeAndGroup(wantMode, -1, euid, ent)
	if kerr != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: kerr.Error()}, false
	}
	if _, err := safefs.CreateOrReplace(h, base, stripped, safefs.Options{
		UID: -1, GID: gid, Mode: mode, DryRun: dryRun, Prev: &curSHA, InPlace: inPlace,
	}); err != nil {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	detail := "removed managed block"
	if entry.Prior == root.PriorAbsent {
		detail = "removed managed block; kept post-apply lines"
	}
	if entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
		detail += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
	}
	return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(safefs.Restored), Detail: detail}, true
}

func tryRemoveUserDir(r *trust.Resolver, pol trust.Policy, homePath string, confineHome bool, d string, euid int, dryRun bool, outLabel func(safefs.Outcome) string) (bool, *report.Result) {
	parent, base := filepath.Dir(d), filepath.Base(d)
	pd, err := r.OpenDir(parent, pol)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return true, &report.Result{Op: "remove_dir", Dest: d, Outcome: report.Refused, Detail: "untrusted parent directory: " + err.Error()}
	}
	defer pd.Close()
	if confineHome && pd.Path() != homePath && !underHome(homePath, pd.Path()) {
		return true, &report.Result{Op: "remove_dir", Dest: d, Outcome: report.Refused, Detail: "parent resolves outside home directory; left alone"}
	}
	metaBefore, _ := safefs.Stat(pd, base)
	out, rerr := safefs.RemoveEmptyDir(pd, base, safefs.Options{UID: euid, DryRun: dryRun})
	if rerr != nil {
		return true, &report.Result{Op: "remove_dir", Dest: d, Outcome: report.Refused, Detail: rerr.Error()}
	}
	if out == safefs.Removed {
		return false, &report.Result{Op: "remove_dir", Dest: d, Outcome: outLabel(out), Reason: "empty directory created by sch"}
	}
	if metaBefore.Kind == safefs.Directory {
		return true, &report.Result{Op: "remove_dir", Dest: d, Outcome: string(safefs.Unchanged), Detail: "directory not empty; left in place"}
	}
	return false, nil
}

func removeUserPolicy(r *trust.Resolver, euid, egid int, dryRun bool) trust.Policy {
	if euid == 0 {
		// P2C1-9 (Decision 21): skip fchownat on read-only dry runs.
		if dryRun {
			return trust.RootCallerReadOnly()
		}
		return trust.RootCaller()
	}
	pol, _ := trust.PrivateGroup(r, euid, egid)
	return pol
}

// checkExtXDGRecord fails closed under --home-only when an outside-$HOME
// XDG_CONFIG_HOME already holds a record.json (P2C1-7 / P2C2-3).
func checkExtXDGRecord(r *trust.Resolver, pol trust.Policy, extXDG string) ([]report.Result, bool) {
	if extXDG == "" {
		return nil, false
	}
	extDir := filepath.Join(extXDG, verify.UserRecordSubdir)
	eh, err := r.OpenDir(extDir, pol)
	if err != nil {
		return nil, false
	}
	em, serr := safefs.Stat(eh, root.RecordName)
	eh.Close()
	if serr == nil && em.Kind != safefs.Missing {
		return []report.Result{{
			Index:   1,
			Op:      "record",
			Dest:    filepath.Join(extDir, root.RecordName),
			Outcome: report.Refused,
			Detail:  "user record lives under XDG_CONFIG_HOME outside home; re-run without --home-only to remove it",
		}}, true
	}
	return nil, false
}

func reverseStrings(s []string) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}
