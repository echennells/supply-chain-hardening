//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

// runRootRemoveHelper is sudoRootRemove in production; tests replace it.
var runRootRemoveHelper = sudoRootRemove

// rootRemoveHalf is root's remove, stopped between steps by a stop signal
// (signals.go).
func rootRemoveHalf(r *trust.Resolver, dryRun bool, forget []string) []report.Result {
	ex := &root.Executor{Resolver: r, Allow: root.DefaultAllowlist(), DryRun: dryRun, Forget: forget}
	return ex.Remove(stopCtx())
}

// reportLines parses the report sudo sch root-remove printed (report.Print)
// into each line's outcome, op and dest; a line of no step is skipped.
func reportLines(out string) []report.Result {
	var rs []report.Result
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		outcome := ""
		if len(f) > 0 && f[0] == "would" {
			outcome, f = "would ", f[1:]
		}
		if len(f) < 3 {
			continue
		}
		rs = append(rs, report.Result{Outcome: outcome + f[0], Op: f[1], Dest: strings.TrimSuffix(f[2], ":")})
	}
	return rs
}

// recordRead reports whether the results of a remove half that has a record
// show it read that record: it reported on an entry or a directory, or on the
// record itself without refusing it. No result (sudo failed) is not.
func recordRead(rs []report.Result) bool {
	for _, r := range rs {
		if r.Op != "record" || r.Outcome != report.Refused {
			return true
		}
	}
	return false
}

// forgetUnknown is the refusal of a --forget path neither half reported on:
// what it says of each record depends on whether that half read it (P2D2-3).
func forgetUnknown(homeOnly, rootRead, userRead bool) string {
	rootWhy := "root's half did not read root's record (see root's files)"
	if homeOnly {
		rootWhy = "root's record was not read (--home-only)"
	}
	switch {
	case rootRead && userRead:
		return "is in neither root's record nor yours, so there is nothing to forget"
	case userRead:
		return "is not in your record, and " + rootWhy + ", so nothing was forgotten"
	case rootRead:
		return "is not in root's record, and your record could not be read (see your files), so nothing was forgotten"
	}
	return "was not looked for: your record could not be read (see your files), and " + rootWhy + "; nothing was forgotten"
}

// forgetPaths checks each --forget value: an absolute, clean path, as every
// path in a record is.
func forgetPaths(forget []string) error {
	for _, p := range forget {
		if !strings.HasPrefix(p, "/") || filepath.Clean(p) != p || strings.IndexByte(p, 0) >= 0 {
			return fmt.Errorf("--forget=%s: not an absolute path as sch records it", trust.Quote(p))
		}
	}
	return nil
}

func cmdRemove(args []string, stdout, stderr io.Writer) int {
	// Decision 1: never run `sudo sch remove` as a user.
	if unix.Geteuid() == 0 && (os.Getenv("SUDO_UID") != "" || os.Getenv("DOAS_USER") != "" || os.Getenv("PKEXEC_UID") != "") {
		fmt.Fprintln(stderr, "sch remove: run as yourself; sch asks sudo for the root part")
		return 2
	}
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		dryRun   bool
		homeOnly bool
		forget   multi
	)
	fs.BoolVar(&dryRun, "dry-run", false, "change nothing; report what would be removed or restored")
	fs.BoolVar(&homeOnly, "home-only", false, "remove only your own recorded files (no sudo)")
	fs.Var(&forget, "forget", "drop `path` from sch's record without touching it or its copies, once you have made it what you want (repeatable): the way out of a refusal")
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
	for i, p := range forget {
		forget[i] = unix.FromNative(p)
	}
	if err := forgetPaths(forget); err != nil {
		fmt.Fprintln(stderr, "sch remove: "+err.Error())
		return 2
	}

	euid := unix.Geteuid()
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
	if onWSL1() {
		// MEASURED in a distribution that was changed to WSL 1 after the
		// apply: root's files were taken back, and the person's then refused.
		fmt.Fprintln(stderr, "sch remove: this kernel cannot rename a file without replacing another one, so sch could take back only a part of its files. This is so in WSL 1. Nothing was changed. If this distribution was in WSL 2 when you ran sch apply, change it back in PowerShell: wsl --export NAME copy.tar keeps a copy, and wsl --set-version NAME 2 makes the change. Then run sch remove.")
		return 1
	}

	hs, err := homeOf(euid)
	if err != nil {
		fmt.Fprintln(stderr, "sch remove: "+err.Error())
		return 2
	}
	userPol := removeUserPolicy(r, euid, unix.Getegid(), dryRun)
	var requested string
	if euid != 0 {
		requested = probe.CleanAbsEnv(probe.UserEnv()["XDG_CONFIG_HOME"])
	}
	if hs.dir != "" {
		if err := checkHistoryLocation(r, userPol, hs.dir, requested, euid, homeOnly, nil); err != nil {
			fmt.Fprintln(stderr, "sch remove: refused:", err)
			return 1
		}
	}

	// Run root remove before user empty-dir cleanup so on bare-root apply
	// overlapping directories (/root/.config, /root/.cargo) are empty when
	// user CreatedDirs are removed.
	var rootRs []report.Result
	var rootOut bytes.Buffer
	rootLabel, rootErr, rootRefused := "", error(nil), false
	rootFound := false
	// Every --forget path goes to both halves; each reports on the ones in
	// its own record (dropped, or the forget refused) and is silent about
	// the rest.
	switch {
	case homeOnly || onWindows:
		rootLabel = noRootHalf
	case euid == 0:
		rootLabel = "== root's files"
		rootRs = rootRemoveHalf(r, dryRun, forget)
		rootFound = len(rootRs) > 0
		rootRefused = report.AnyRefused(rootRs)
	default:
		_, hasRec, readErr := root.ReadRecord(r, root.DefaultAllowlist())
		if readErr == nil && !hasRec {
			rootLabel = "== root's files: nothing recorded to remove"
		} else {
			rootFound = true
			rootLabel = "== root's files (sudo sch root-remove)"
			if stopCtx().Err() != nil {
				// POL1-2, POL1-3: no half starts after a stop signal.
				rootLabel, rootRefused = notStartedLabel, true
			} else {
				var sch string
				if sch, rootErr = rootSch(r); rootErr == nil {
					rootErr = runRootRemoveHelper(sch, dryRun, forget, &rootOut, stderr)
				}
				_, _, n := parseReportSummary(rootOut.String())
				rootRefused = rootErr != nil || n > 0
			}
		}
	}

	userRs, userFound := removeUserHalf(stopCtx(), r, euid, userPol, hs.dir, homeOnly, dryRun, forget)
	// A --forget path neither half has is refused, so a mistyped path does
	// not pass for the way out. Each half reports on every path in its
	// record (forgotten, or the forget refused, P2D2-2), so a path neither
	// reports on is in neither record, or in a record that was not read
	// (P2D2-3: --home-only, or a root half that failed).
	rootLines := rootRs
	if rootLines == nil {
		rootLines = reportLines(rootOut.String())
	}
	listed := map[string]bool{}
	for _, rs := range [][]report.Result{rootLines, userRs} {
		for _, res := range rs {
			if res.Op == "remove_file" {
				listed[res.Dest] = true
			}
		}
	}
	rootRead := (!homeOnly || onWindows) && (!rootFound || recordRead(rootLines))
	userRead := !userFound || recordRead(userRs)
	for _, p := range forget {
		if listed[p] {
			continue
		}
		userRs = append(userRs, report.Result{Index: len(userRs) + 1, Op: "forget", Dest: p, Outcome: report.Refused,
			Detail: forgetUnknown(homeOnly, rootRead, userRead)})
		userFound = true
	}
	userRefused := report.AnyRefused(userRs)

	fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+")")
	if len(userRs) == 0 && !userFound {
		fmt.Fprintln(stdout, "unchanged     record          nothing recorded to remove")
	} else {
		printYours(stdout, userRs)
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

	rootFailSuffix, varsChanged := countVariables(userRs, dryRun)
	notes := outsideGroupNotes(r)
	if varsChanged > 0 {
		notes = append(notes, sessionAfter)
	}
	printNotes(stdout, notes)
	failed := userRefused || rootRefused
	totalChecked := userChecked + rootChecked
	totalChanged := userChanged + rootChanged
	totalRefused := userRefusedN + rootRefusedN
	if rootErr != nil {
		rootFailSuffix += "; root half failed"
	}
	switch {
	case !userFound && !rootFound && !failed:
		fmt.Fprintln(stdout, "sch: nothing recorded to remove")
	case dryRun:
		fmt.Fprintf(stdout, "sch: remove dry run complete (%d files checked, %d would change, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	case failed:
		fmt.Fprintf(stdout, "sch: remove finished with refusals (%d files checked, %d changed, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	case slices.ContainsFunc(userRs, func(r report.Result) bool {
		return strings.Contains(r.Detail, priorNotKnown) || strings.Contains(r.Detail, settingsLeft)
	}):
		fmt.Fprintf(stdout, "sch: remove finished (%d files checked, %d changed, 0 refused%s); one thing is left for you, see the npmrc line above\n", totalChecked, totalChanged, rootFailSuffix)
	default:
		fmt.Fprintf(stdout, "sch: remove complete (%d files checked, %d changed, 0 refused%s)\n", totalChecked, totalChanged, rootFailSuffix)
	}
	return exit(failed)
}

func cmdRootRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root-remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "change nothing")
	var forget multi
	fs.Var(&forget, "forget", "drop `path` from root's record without touching it or its copies (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "usage: sch root-remove [--dry-run] [--forget=<path>]...")
		return 2
	}
	if fs.NArg() != 0 || forgetPaths(forget) != nil {
		fmt.Fprintln(stderr, "usage: sch root-remove [--dry-run] [--forget=<path>]...")
		return 2
	}
	if unix.Geteuid() != 0 {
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
	rs := rootRemoveHalf(r, *dryRun, forget)
	report.Print(stdout, rs)
	return exit(report.AnyRefused(rs))
}

func sudoRootRemove(sch string, dryRun bool, forget []string, stdout, stderr io.Writer) error {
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
	for _, p := range forget {
		args = append(args, "--forget="+p)
	}
	cmd := exec.Command(sudoHost, args...)
	cmd.Env = sudoEnv
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(nil)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

func removeUserHalf(ctx context.Context, r *trust.Resolver, euid int, pol trust.Policy, home string, homeOnly, dryRun bool, forget []string) (rows []report.Result, found bool) {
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
	defer homeH.Close()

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
	rec, meta, err := readUserRecord(recDirH, euid, false)
	if err != nil {
		detail := err.Error()
		if errors.Is(err, root.ErrDamaged) {
			detail += root.DamagedWayOut
		}
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: detail}}, true
	}
	if meta.Kind == safefs.Missing {
		return checkExtXDGRecord(r, pol, extXDG)
	}
	// A restore can consume the only saved original. Check that we can
	// record its removal before touching it, including in preview.
	if err := unix.Faccessat(recDirH.Fd(), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS); err != nil {
		return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: "cannot write the record directory: " + err.Error()}}, true
	}
	prev := meta.SHA256
	letGo := func() {}
	defer func() { letGo() }()

	active := xdg
	if extXDG != "" {
		active = extXDG
	}
	// Two removals must not both defer restoration to the other
	// installation. Use the same home marker as apply. Recheck the
	// location and snapshot under the marker before reading the peer.
	restored, unsaved := false, false
	if !dryRun {
		refused := func(err error) ([]report.Result, bool) {
			return []report.Result{{Index: 1, Op: "record", Dest: recPath, Outcome: report.Refused, Detail: err.Error()}}, true
		}
		complete, err := safefs.BeginApply(homeH, euid)
		if err != nil {
			return refused(err)
		}
		defer func() {
			// Files went back and the record still lists them: the same as after
			// a crash here, so the marker stays, as writeUser leaves it.
			if last := len(rows) - 1; restored && unsaved {
				rows[last].Detail = root.WithNote(rows[last].Detail, "files above are already back, so "+safefs.ApplyPending+" stays in your home until you have looked at them")
				return
			}
			if err := complete(); err != nil {
				rows = append(rows, report.Result{Index: len(rows) + 1, Op: "record", Dest: filepath.Join(home, safefs.ApplyPending), Outcome: report.Refused, Detail: err.Error()})
				found = true
			}
		}()
		if err := checkHistoryLocation(r, pol, home, active, euid, homeOnly, homeH); err != nil {
			return refused(err)
		}
		current, err := r.OpenDir(recDir, pol)
		if err != nil {
			return refused(err)
		}
		same := current.Info().SameFile(recDirH.Info())
		current.Close()
		if !same {
			return refused(errors.New("record directory changed during removal. Review the installation before retrying"))
		}
		now, err := safefs.Inspect(recDirH, root.RecordName)
		if err != nil {
			return refused(err)
		}
		if now.Kind != safefs.Regular || !now.Info.SameFile(meta.Info) || now.SHA256 != prev {
			return refused(errors.New("record changed during removal. Review the installation before retrying"))
		}
		// The record goes last. If it could not, sch would not know its own files any more.
		if letGo, err = safefs.Hold(recDirH, root.RecordName); err != nil {
			letGo = func() {}
			return refused(err)
		}
		if onWindows {
			dirs := []string{home, recDir}
			for dest := range rec.Files {
				if !confineHome || underHome(home, dest) {
					dirs = append(dirs, filepath.Dir(dest))
				}
			}
			sweepLeftovers(r, pol, dirs)
		}
	}
	scopes := otherFiles(r, pol, euid, home, active, homeOnly, rec)
	labelFor := func(dry bool) func(safefs.Outcome) string {
		return func(o safefs.Outcome) string {
			if !dry {
				return string(o)
			}
			return root.DryRunOutcome(o)
		}
	}
	outLabel := labelFor(dryRun)
	inPlace := euid != 0
	remaining := root.Record{
		Schema:      root.UserRecordSchema,
		Files:       make(map[string]root.RecordEntry, len(rec.Files)),
		CreatedDirs: append([]string(nil), rec.CreatedDirs...),
		Variables:   rec.Variables,
	}
	for k, v := range rec.Files {
		remaining.Files[k] = v
	}

	// removeEntry is remove's judgement of one recorded file, and its action
	// unless dry: the result, and whether the entry leaves the record.
	removeEntry := func(dest string, entry root.RecordEntry, dry bool) (report.Result, bool) {
		about := root.RemovalContext{Entry: entry, HomeOnly: homeOnly, Peer: scopes.other.Files[dest]}
		refuse := func(what string) (report.Result, bool) {
			return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: about.Refusal(dest, what, nil)}, false
		}
		if dest == recPath {
			return refuse("is sch's own record, which cannot be an entry in it")
		}
		if confineHome && !underHome(home, dest) {
			return refuse("is outside your home directory")
		}
		dir, base := filepath.Dir(dest), filepath.Base(dest)
		// A missing original is not successful removal, including when
		// its entire directory has disappeared under a root personal record.
		originalComposer := euid == 0 && (entry.Prior == root.PriorBackup || entry.Prior == root.PriorPreexisting) &&
			(dest == filepath.Join(home, ".composer/config.json") || dest == filepath.Join(home, ".config/composer/config.json"))
		h, err := r.OpenDir(dir, pol)
		if err != nil {
			if drive := awayDrive(r, pol, dir); drive != "" {
				return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: about.AwayRefusal(dest, drive)}, false
			}
			if errors.Is(err, unix.ENOENT) || errors.Is(err, fs.ErrNotExist) {
				if needsRecovery(entry) || needsRecovery(scopes.other.Files[dest]) {
					return refuse("the recorded directory is missing. Put the directory and saved copies back before retrying")
				}
				return report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: "already absent"}, true
			}
			return refuse("is in a directory sch does not trust: " + err.Error())
		}
		defer h.Close()
		if confineHome && h.Path() != homePath && !underHome(homePath, h.Path()) {
			return refuse("is in a directory that resolves outside your home directory")
		}
		if originalComposer || entry.Prior == root.PriorPreexisting || entry.Prior == root.PriorMergedNpmrc {
			m, err := safefs.Stat(h, base)
			if err != nil || m.Kind != safefs.Regular {
				return refuse("the original file is missing or no longer regular. Put the recorded file back before retrying")
			}
			if originalComposer && trust.Root().Judge(dest, m.Info) != nil {
				return refuse("recorded Composer file is untrusted")
			}
		}
		return scopes.remove(h, base, dest, euid, inPlace, dry, labelFor(dry))
	}

	paths := root.ReverseRecordOrder(rec)
	results := make([]report.Result, 0, len(paths)+len(rec.CreatedDirs)+1)
	nextIdx := func() int { return len(results) + 1 }

	// The variables first: the record goes last, so it has their old state
	// for as long as one of them is not back.
	vars, left := removeVariables(ctx, rec.Variables, dryRun)
	results, remaining.Variables = append(results, vars...), left

	for _, dest := range paths {
		entry := rec.Files[dest]
		if ctx.Err() != nil {
			// A stop signal (POL1-3): the entry stays in the record, as root's
			// half keeps its own (CLN1-1), and the next remove finishes.
			results = append(results, report.Result{Index: nextIdx(), Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: report.Interrupted})
			continue
		}
		forgetting := slices.Contains(forget, dest)
		var before string
		if forgetting && !dryRun {
			before = userFileState(r, pol, dest)
		}
		res, done := removeEntry(dest, entry, dryRun)
		res.Index = nextIdx()
		if done && !dryRun && res.Outcome != report.Refused && res.Detail != stillShared && strings.HasSuffix(dest, "npmrc") && npmrcHolds(r, pol, dest, entry) {
			res.Detail = root.WithNote(res.Detail, settingsLeft)
		}
		if forgetting {
			// The way out of a refusal, and of nothing else (P2D2-2, CLN1-2,
			// as in root's half): remove handles the file as usual, and when
			// that is refused, by its dry run or only by the real step, the
			// entry is dropped; nothing was changed for the file. Unlike
			// root, this half may write a file in place (decision 5); a
			// refused step that changed the file (an in-place write that
			// failed part way) keeps the entry, so the next remove sees the
			// change and the forget then drops it (POL1-4).
			switch {
			case !done && res.Outcome == report.Refused && !dryRun && userFileState(r, pol, dest) != before:
				res.Detail = root.WithNote(res.Detail, root.ForgetChangedByStep)
			case !done && res.Outcome == report.Refused:
				out := root.Forgotten
				if dryRun {
					out = "would forget"
				}
				delete(remaining.Files, dest)
				want, ok := root.ParseSHA256(entry.SHA256)
				still := ok && userFileState(r, pol, dest) == "regular "+hex.EncodeToString(want[:])
				res = report.Result{Index: res.Index, Op: "remove_file", Dest: dest, Outcome: out, Detail: root.ForgottenFor(res.Detail, still)}
			case done && res.Outcome != report.Refused && dryRun:
				res.Detail = root.WithNote(res.Detail, root.ForgetIfRefused)
			case done && res.Outcome != report.Refused:
				res.Detail = root.WithNote(res.Detail, root.ForgetNotNeeded)
			}
		}
		if done {
			delete(remaining.Files, dest)
			restored = restored || res.Outcome != string(safefs.Unchanged)
		}
		results = append(results, res)
	}

	// Remove/update user record BEFORE removing empty CreatedDirs so <xdg> can
	// be removed cleanly if sch created it and nothing else remains inside.
	// A directory not tried because a stop signal came keeps the record,
	// though no file entry is left in it (as in root's half, CLN1-1).
	stopped := ctx.Err() != nil
	var keptDirs []string
	if len(remaining.Files) > 0 || len(remaining.Variables) > 0 || stopped {
		// Remove any empty child dirs (except recDir and its ancestors).
		for i := len(rec.CreatedDirs) - 1; i >= 0; i-- {
			d := rec.CreatedDirs[i]
			if stopped || d == recDir || d == xdg || d == home || (confineHome && !underHome(home, d)) {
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
			maps.EqualFunc(rec.Variables, remaining.Variables, root.VariableEntry.Equal) &&
			slices.Equal(rec.Order, remaining.Order) &&
			slices.Equal(rec.CreatedDirs, remaining.CreatedDirs) && meta.Info.Perm() == uint32(userRecordMode) {
			rr.Outcome = string(safefs.Unchanged)
			return append(results, rr), true
		}
		if dryRun {
			rr.Outcome = "would update"
		} else {
			data, merr := encodeUserRecord(remaining)
			unsaved = true
			if merr != nil {
				rr.Outcome, rr.Detail = report.Refused, merr.Error()
			} else {
				letGo()
				if _, werr := safefs.CreateOrReplace(recDirH, root.RecordName, data, safefs.Options{UID: -1, GID: -1, Mode: userRecordMode, Prev: &prev, InPlace: inPlace}); werr != nil {
					rr.Outcome, rr.Detail = report.Refused, werr.Error()
				} else {
					rr.Outcome, unsaved = "updated", false
				}
			}
		}
		return append(results, rr), true
	}

	letGo()
	out, rerr := safefs.RemoveFile(recDirH, root.RecordName, safefs.Options{UID: euid, DryRun: dryRun, Prev: &prev})
	if rerr != nil {
		unsaved = true
		return append(results, report.Result{Index: nextIdx(), Op: "record", Dest: recPath, Outcome: report.Refused, Detail: rerr.Error()}), true
	}
	results = append(results, report.Result{Index: nextIdx(), Op: "record", Dest: recPath, Outcome: outLabel(out), Reason: "user's record of what sch wrote"})

	if !dryRun {
		if err := updateLocation(r, pol, euid, home, xdg, true); err != nil {
			return append(results, report.Result{Index: nextIdx(), Op: "record", Dest: locationFile, Outcome: report.Refused, Detail: err.Error()}), true
		}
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

// userFileState is what dest is now, read as the caller: its kind and, for
// a regular file, its sha256 in hex ("regular <hex>"), or why it cannot be
// read. Comparing two tells whether a step changed the file (POL1-4).
func userFileState(r *trust.Resolver, pol trust.Policy, dest string) string {
	h, err := r.OpenDir(filepath.Dir(dest), pol)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	defer h.Close()
	ent, _, err := safefs.ReadFile(h, filepath.Base(dest), plan.MaxPlanBytes)
	switch {
	case err != nil:
		return "unreadable: " + err.Error()
	case ent.Kind == safefs.Regular:
		return "regular " + hex.EncodeToString(ent.SHA256[:])
	}
	return ent.Kind.String()
}

func removeUserFile(h *trust.Handle, base, dest string, entry root.RecordEntry, euid int, inPlace, dryRun bool, outLabel func(safefs.Outcome) string) (report.Result, bool) {
	return restoreUserEntry(h, base, dest, entry, root.RemovalContext{Entry: entry}, euid, inPlace, dryRun, outLabel)
}

func restoreUserEntry(h *trust.Handle, base, dest string, entry root.RecordEntry, recorded root.RemovalContext, euid int, inPlace, dryRun bool, outLabel func(safefs.Outcome) string) (report.Result, bool) {
	present := func(name string) bool {
		m, err := safefs.Stat(h, name)
		return err != nil || m.Kind != safefs.Missing
	}
	refuse := func(what string) (report.Result, bool) {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: recorded.Refusal(dest, what, present)}, false
	}
	curSHA, hasSHA := root.ParseSHA256(entry.SHA256)
	if !hasSHA {
		return refuse("the record holds no sha256 for it")
	}
	// A later apply copied an edit. Refuse and name every copy,
	// including when the file did not exist before the first apply.
	if len(entry.EditedBackups) > 0 {
		return refuse(root.WhatEdited)
	}
	switch entry.Prior {
	case root.PriorPreexisting:
		// P2C1-8: file existed identically before sch first ran; it stays.
		// XR1-3: where apply changed its group or mode, they go back as far
		// as is safe.
		return removeUserPreexisting(h, base, dest, entry, curSHA, euid, inPlace, dryRun, outLabel, refuse)

	case root.PriorBackup:
		bakSHA, ok := root.ParseSHA256(entry.BackupSHA256)
		if !ok {
			return refuse("the record holds no sha256 for its copy")
		}
		meta, serr := safefs.Stat(h, base)
		if serr != nil {
			return refuse(serr.Error())
		}
		if meta.Kind == safefs.Missing {
			return refuse("is missing")
		}
		if meta.Kind != safefs.Regular || uint64(meta.Info.UID) != uint64(euid) {
			return refuse(fmt.Sprintf("is %s owned by uid %d, not your regular file", meta.Kind, meta.Info.UID))
		}
		ent, _, rerr := safefs.ReadFile(h, base, plan.MaxPlanBytes)
		if rerr != nil {
			return refuse(rerr.Error())
		}
		if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) || ent.SHA256 != curSHA {
			return refuse(root.WhatChanged)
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
			return refuse(kerr.Error())
		}
		detail := "restored from " + entry.Backup
		var transform func([]byte) ([]byte, error)
		if entry.BackupHasBlock {
			// P2C3-1: the copy is of the file as an earlier apply left it,
			// edited; it goes back without sch's block, and only when that
			// block is intact (P2D1-2, P2D1-3).
			transform = root.StripBackupBlock
			detail += " without the sch block an earlier apply had put in it"
		}
		if entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
			detail += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
		}
		uidOpt := -1
		if euid == 0 {
			uidOpt = 0
		}
		out, err := safefs.RestoreBackupFunc(h, base, entry.Backup, bakSHA, plan.MaxPlanBytes, safefs.Options{
			UID: uidOpt, GID: gid, Mode: mode, DryRun: dryRun, Prev: &curSHA, InPlace: inPlace,
		}, transform)
		if err != nil {
			if out == safefs.Restored {
				// P2C1-15: restored; only the copy's unlink failed.
				return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: err.Error()}, true
			}
			return refuse(err.Error())
		}
		return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out), Detail: detail}, true

	case root.PriorMergedNpmrc:
		return removeUserMergedNpmrc(h, base, dest, entry, curSHA, euid, inPlace, dryRun, false, outLabel, refuse)

	case root.PriorAbsent:
		// P2C1-1: for merged npmrc files created by sch, ALWAYS strip our intact
		// managed block first and unlink only when empty so post-apply `npm login`
		// tokens absorbed by a repeat `sch apply` are never silently deleted.
		if base == ".npmrc" || base == "npmrc" {
			return removeUserMergedNpmrc(h, base, dest, entry, curSHA, euid, inPlace, dryRun, true, outLabel, refuse)
		}
		out, err := safefs.RemoveFile(h, base, safefs.Options{UID: euid, DryRun: dryRun, Prev: &curSHA})
		if err != nil {
			return refuse(err.Error())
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
		return refuse("the record does not say what was here before sch")
	}
}

// removeUserPreexisting handles a file that held sch's content before sch
// first wrote it (XR1-3): it is never removed. Where apply changed its group or
// mode, and it still holds what sch wrote, they go back under the restore
// rules (PriorMode & 0644, never wider than now, the group only where this
// process may keep it); an owner other than this account cannot be given back.
func removeUserPreexisting(h *trust.Handle, base, dest string, entry root.RecordEntry, curSHA [32]byte, euid int, inPlace, dryRun bool, outLabel func(safefs.Outcome) string, refuse func(string) (report.Result, bool)) (report.Result, bool) {
	left := report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: "existed before sch; left in place"}
	if !entry.HasPriorMeta() {
		return left, true
	}
	ent, content, err := safefs.ReadFile(h, base, plan.MaxPlanBytes)
	if err != nil {
		return refuse(err.Error())
	}
	switch {
	case ent.Kind == safefs.Missing:
		return refuse("the original file is missing")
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
		return refuse(err.Error())
	}
	return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out),
		Detail: fmt.Sprintf("existed before sch; left in place, with mode %04o put back%s", mode, note)}, true
}

func removeUserMergedNpmrc(h *trust.Handle, base, dest string, entry root.RecordEntry, curSHA [32]byte, euid int, inPlace, dryRun, unlinkIfEmpty bool, outLabel func(safefs.Outcome) string, refuse func(string) (report.Result, bool)) (report.Result, bool) {
	meta, err := safefs.Stat(h, base)
	if err != nil {
		return refuse(err.Error())
	}
	if meta.Kind == safefs.Missing {
		if !unlinkIfEmpty {
			return refuse("the original file is missing")
		}
		return report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: "already absent"}, true
	}
	if meta.Kind != safefs.Regular || uint64(meta.Info.UID) != uint64(euid) {
		return refuse(fmt.Sprintf("is %s owned by uid %d, not your regular file", meta.Kind, meta.Info.UID))
	}
	ent, existing, err := safefs.ReadFile(h, base, plan.MaxPlanBytes)
	if err != nil {
		return refuse(err.Error())
	}
	if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) || ent.SHA256 != curSHA {
		return refuse(root.WhatChanged)
	}
	stripped, ok, err := npmrc.StripBlock(existing)
	if err != nil {
		return refuse(err.Error())
	}
	if !ok {
		return refuse("does not hold sch's block intact")
	}
	unknown := ""
	if entry.PriorUnknown {
		unknown = "; " + priorNotKnown + npmKeys(entry.NpmLines)
	}
	if unlinkIfEmpty && len(stripped) == 0 {
		out, uerr := safefs.RemoveFile(h, base, safefs.Options{UID: euid, DryRun: dryRun, Prev: &curSHA})
		if uerr != nil {
			return refuse(uerr.Error())
		}
		return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(out), Detail: strings.TrimPrefix(unknown, "; ")}, true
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
		return refuse(kerr.Error())
	}
	if _, err := safefs.CreateOrReplace(h, base, stripped, safefs.Options{
		UID: -1, GID: gid, Mode: mode, DryRun: dryRun, Prev: &curSHA, InPlace: inPlace,
	}); err != nil {
		return refuse(err.Error())
	}
	detail := "removed managed block"
	if entry.Prior == root.PriorAbsent {
		detail = "removed managed block; kept post-apply lines"
	}
	if entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
		detail += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
	}
	return report.Result{Op: "remove_file", Dest: dest, Outcome: outLabel(safefs.Restored), Detail: detail + unknown}, true
}

// What remove says of an npmrc whose entry is marked PriorUnknown, and of one
// that held sch's settings before the record began (put there by v2, or left
// by an earlier --forget). The run does not end in "complete" with either.
const (
	priorNotKnown = "sch had no record of this file when it found its settings in it, so if one of these was your own before sch, set it again: "
	settingsLeft  = "it held sch's settings before this record began, and holds them still; to be without them, delete sch's lines from it"
)

// stillShared is the detail of a file that stays for the other installation.
const stillShared = "still in use by the other installation"

// npmrcHolds reports whether the npmrc remove has just handled still holds
// sch's settings, in its block or without the marks. All but one is enough to
// say so (the person may have changed one): this only words the report.
func npmrcHolds(r *trust.Resolver, pol trust.Policy, dest string, entry root.RecordEntry) bool {
	h, err := r.OpenDir(filepath.Dir(dest), pol)
	if err != nil {
		return false
	}
	defer h.Close()
	_, text, err := safefs.ReadFile(h, filepath.Base(dest), plan.MaxPlanBytes)
	if err != nil || len(text) == 0 {
		return false
	}
	if npmrc.Marked(text) {
		return true
	}
	_, missing, none := npmrc.Unmarked(text, []byte(strings.Join(entry.NpmLines, "\n")), nil)
	return len(missing) <= 1 && !none
}

func npmKeys(lines []string) string {
	keys := make([]string, 0, len(lines))
	for _, l := range lines {
		k, _, _ := strings.Cut(l, "=")
		keys = append(keys, k)
	}
	return strings.Join(keys, ", ")
}

// awayDrive is the drive of path on Windows if it is not there, or "". A network
// share is away without its network, and what sch wrote on it is not gone. A drive
// can also have a folder instead of a letter, or a link that leads to it.
func awayDrive(r *trust.Resolver, pol trust.Policy, path string) string {
	if !onWindows || len(path) < 2 {
		return ""
	}
	away := func(p string) bool {
		h, err := r.OpenDir(p, pol)
		if err == nil {
			h.Close()
		}
		return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENXIO)
	}
	if drive, _, _ := strings.Cut(path[1:], "/"); away("/" + drive) {
		return trust.Quote("/" + drive)
	}
	for p := path; filepath.Dir(p) != "/"; p = filepath.Dir(p) {
		h, err := r.OpenDir(filepath.Dir(p), pol)
		if err != nil {
			continue
		}
		defer h.Close()
		var st unix.Stat_t
		if unix.Fstatat(h.Fd(), filepath.Base(p), &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !trust.StatInfo(&st).IsLink() || !away(p) {
			return ""
		}
		return "what " + trust.Quote(p) + " leads to"
	}
	return ""
}

func tryRemoveUserDir(r *trust.Resolver, pol trust.Policy, homePath string, confineHome bool, d string, euid int, dryRun bool, outLabel func(safefs.Outcome) string) (bool, *report.Result) {
	parent, base := filepath.Dir(d), filepath.Base(d)
	pd, err := r.OpenDir(parent, pol)
	if err != nil {
		if drive := awayDrive(r, pol, parent); drive != "" {
			return true, &report.Result{Op: "remove_dir", Dest: d, Outcome: report.Refused, Detail: drive + " is not there now"}
		}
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
