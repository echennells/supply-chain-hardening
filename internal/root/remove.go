//go:build linux || darwin

package root

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

const (
	opRemoveFile = "remove_file"
	opRemoveDir  = "remove_dir"
	opRecord     = "record"
)

// Remove reverts root's files strictly from root's own trusted record.json
// (decision 2), walking recorded paths in reverse order. Modified files,
// missing/tampered backups, untrusted dirs, and paths outside e.Allow are
// refused and left untouched; remaining entries stay in record.json.
// When all tracked files are cleanly removed/restored, record.json, .lock,
// and empty RecordDir are removed last. Runs zero child processes and reads
// zero caller environment or cwd.
func (e *Executor) Remove(ctx context.Context) []report.Result {
	recPath := RecordDir + "/" + RecordName
	if e.Resolver == nil {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: "no resolver"}}
	}
	// Pre-check read-only so `sch remove` on a clean box creates neither
	// RecordDir nor .lock.
	_, found, rerr := ReadRecord(e.Resolver, e.Allow)
	if rerr != nil {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: rerr.Error(), Reason: "root's record of what it wrote"}}
	}
	if !found {
		return nil
	}
	if e.DryRun && e.lockHeld() {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: "another sch root operation is running; nothing was changed", Reason: "root's record of what it wrote"}}
	}

	var unlock func()
	unlocked := false
	release := func() {
		if unlock != nil && !unlocked {
			unlocked = true
			unlock()
		}
	}
	if !e.DryRun {
		var lerr error
		unlock, lerr = e.lock()
		if lerr != nil {
			return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: lerr.Error(), Reason: "root's record of what it wrote"}}
		}
		defer release()
	}

	rec, prev, recProblem := loadRecord(e)
	// XF1-4: when only the private record cannot be used (missing, damaged,
	// or written with another record.json), the entries that need a hash it
	// held are refused one by one, and the rest are removed as usual.
	var privProblem privateProblem
	if recProblem != nil && !errors.As(recProblem, &privProblem) {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: recProblem.Error(), Reason: "root's record of what it wrote"}}
	}
	if prev.record == nil {
		return nil
	}

	remaining := Record{
		Schema:      rootRecordSchema,
		Files:       make(map[string]RecordEntry, len(rec.Files)),
		CreatedDirs: append([]string(nil), rec.CreatedDirs...),
	}
	for k, v := range rec.Files {
		remaining.Files[k] = v
	}

	paths := ReverseRecordOrder(rec)
	results := make([]report.Result, 0, len(paths)+len(rec.CreatedDirs)+1)
	nextIdx := func() int { return len(results) + 1 }

	for _, dest := range paths {
		entry := rec.Files[dest]
		if ctx.Err() != nil {
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
				Detail: "interrupted before this step; nothing was changed for it",
			})
			continue
		}
		if dest == recPath || dest == RecordDir+"/"+PrivateName {
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
				Detail: filepath.Base(dest) + " cannot be listed as a regular file entry",
			})
			continue
		}
		if recProblem != nil && entryNeedsPrivate(entry) {
			detail := recProblem.Error() + "; left alone"
			if entry.Prior == PriorBackup {
				detail += " (backup kept at " + entry.Backup + ")"
			}
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: detail,
			})
			continue
		}
		_, dir, ok := e.Allow.MatchFileOp(dest)
		if !ok {
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
				Detail: "not on the root allowlist; left alone",
			})
			continue
		}
		h, err := OpenAllowedDirReadOnly(e.Resolver, e.Allow, dir)
		if err != nil {
			if errors.Is(err, errNotExist) {
				delete(remaining.Files, dest)
				results = append(results, report.Result{
					Index: nextIdx(), Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged),
					Detail: "already absent",
				})
				continue
			}
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
				Detail: "untrusted directory: " + err.Error(),
			})
			continue
		}
		res, done := e.removeOneFile(h, dest, entry)
		h.Close()
		res.Index = nextIdx()
		if done {
			delete(remaining.Files, dest)
		}
		results = append(results, res)
	}

	// Remove empty directories created by sch in reverse order (RecordDir goes last).
	var keptDirs []string
	for i := len(rec.CreatedDirs) - 1; i >= 0; i-- {
		dir := rec.CreatedDirs[i]
		if dir == RecordDir {
			continue
		}
		if ctx.Err() != nil {
			keptDirs = append(keptDirs, dir)
			continue
		}
		parent, ok := e.Allow.Match(OpEnsureDir, dir)
		if !ok {
			keptDirs = append(keptDirs, dir)
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveDir, Dest: dir, Outcome: report.Refused,
				Detail: "not on the root directory allowlist; left alone",
			})
			continue
		}
		pd, err := OpenAllowedDirReadOnly(e.Resolver, e.Allow, parent)
		if err != nil {
			if errors.Is(err, errNotExist) {
				continue
			}
			keptDirs = append(keptDirs, dir)
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveDir, Dest: dir, Outcome: report.Refused,
				Detail: "untrusted parent directory: " + err.Error(),
			})
			continue
		}
		base := filepath.Base(dir)
		metaBefore, _ := safefs.Stat(pd, base)
		out, rerr := safefs.RemoveEmptyDir(pd, base, safefs.Options{UID: rootUID, DryRun: e.DryRun})
		pd.Close()
		if rerr != nil {
			keptDirs = append(keptDirs, dir)
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveDir, Dest: dir, Outcome: report.Refused,
				Detail: rerr.Error(),
			})
			continue
		}
		if out == safefs.Removed {
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveDir, Dest: dir, Outcome: e.outcome(out),
				Reason: "empty directory created by sch",
			})
		} else if metaBefore.Kind == safefs.Directory {
			keptDirs = append(keptDirs, dir)
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveDir, Dest: dir, Outcome: string(safefs.Unchanged),
				Detail: "directory not empty; left in place",
			})
		}
	}
	// Restore original forward order for remaining CreatedDirs.
	for i, j := 0, len(keptDirs)-1; i < j; i, j = i+1, j-1 {
		keptDirs[i], keptDirs[j] = keptDirs[j], keptDirs[i]
	}
	remaining.CreatedDirs = keptDirs

	// Finalize record.json (and remove .lock + empty RecordDir when clean).
	if len(remaining.Files) > 0 {
		for _, p := range rec.Order {
			if _, ok := remaining.Files[p]; ok {
				remaining.Order = append(remaining.Order, p)
			}
		}
		rr := report.Result{
			Index: nextIdx(), Op: opRecord, Dest: recPath,
			Reason: "kept remaining unremoved entries in root's record",
		}
		// P2C1-12: avoid rewriting record.json when nothing changed and Intent is already nil.
		if rec.Intent == nil && RecordFilesEqual(rec.Files, remaining.Files) &&
			slices.Equal(rec.Order, remaining.Order) &&
			slices.Equal(rec.CreatedDirs, remaining.CreatedDirs) {
			rr.Outcome = string(safefs.Unchanged)
			return append(results, rr)
		}
		if e.DryRun {
			rr.Outcome = "would update"
		} else if err := saveRecord(e, remaining, prev); err != nil {
			rr.Outcome, rr.Detail = report.Refused, err.Error()
		} else {
			rr.Outcome = "updated"
		}
		return append(results, rr)
	}

	recDirH, err := OpenAllowedDirReadOnly(e.Resolver, e.Allow, RecordDir)
	if err != nil {
		if errors.Is(err, errNotExist) {
			return results
		}
		return append(results, report.Result{
			Index: nextIdx(), Op: opRecord, Dest: recPath, Outcome: report.Refused,
			Detail: err.Error(),
		})
	}
	out, rerr := safefs.RemoveFile(recDirH, RecordName, safefs.Options{UID: rootUID, DryRun: e.DryRun, Prev: prev.record})
	if rerr != nil {
		recDirH.Close()
		return append(results, report.Result{
			Index: nextIdx(), Op: opRecord, Dest: recPath, Outcome: report.Refused,
			Detail: rerr.Error(),
		})
	}
	// Its private half goes with it, after it: a crash in between leaves only
	// the private record, which the next apply replaces.
	if _, perr := safefs.RemoveFile(recDirH, PrivateName, safefs.Options{UID: rootUID, DryRun: e.DryRun, Prev: prev.private}); perr != nil {
		recDirH.Close()
		return append(results, report.Result{
			Index: nextIdx(), Op: opRecord, Dest: RecordDir + "/" + PrivateName, Outcome: report.Refused,
			Detail: perr.Error(),
		})
	}
	results = append(results, report.Result{
		Index: nextIdx(), Op: opRecord, Dest: recPath, Outcome: e.outcome(out),
		Reason: "root's record of what it wrote",
	})
	if !e.DryRun {
		// Remove root's 0600 .lock while still holding flock, close both, then
		// remove RecordDir if empty for exact pre-apply round-trip parity.
		if lmeta, serr := safefs.Stat(recDirH, LockName); serr == nil && lmeta.Kind == safefs.Regular && lmeta.Info.UID == rootUID {
			_ = unix.Unlinkat(recDirH.Fd(), LockName, 0)
		}
		recDirH.Close()
		release()
		if parent, ok := e.Allow.Match(OpEnsureDir, RecordDir); ok {
			if pd, perr := OpenAllowedDirReadOnly(e.Resolver, e.Allow, parent); perr == nil {
				_, _ = safefs.RemoveEmptyDir(pd, filepath.Base(RecordDir), safefs.Options{UID: rootUID})
				pd.Close()
			}
		}
	} else {
		recDirH.Close()
	}
	return results
}

func (e *Executor) removeOneFile(h *trust.Handle, dest string, entry RecordEntry) (report.Result, bool) {
	base := filepath.Base(dest)
	curSHA, hasSHA := ParseSHA256(entry.SHA256)
	if !hasSHA {
		return report.Result{
			Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
			Detail: "no recorded sha256; left alone",
		}, false
	}

	switch entry.Prior {
	case PriorPreexisting:
		// P2C1-8: file already existed identically before sch first ran; it
		// stays. XR1-3: where apply changed its owner, group or mode, what can
		// safely be put back is.
		return e.removePreexisting(h, base, dest, entry, curSHA)

	case PriorBackup:
		editedNote := ""
		if len(entry.EditedBackups) > 0 {
			// XR1-4: someone edited the file after sch applied, and a
			// re-apply replaced the edit after copying it. Restoring the
			// pre-sch copy would lose the edit; restoring the edit would lose
			// what was there before sch. Neither is done, and both are named,
			// until the person has chosen (XF1-1, ResolveEdited).
			act, detail := e.resolveEdited(h, base, entry)
			switch act {
			case EditedDrop:
				return report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged), Detail: detail}, true
			case EditedRefuse:
				return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: detail}, false
			}
			editedNote = detail
		}
		bakSHA, ok := ParseSHA256(entry.BackupSHA256)
		if !ok {
			return report.Result{
				Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
				Detail: "recorded backup sha256 is invalid or unknown; left alone (backup kept at " + entry.Backup + ")",
			}, false
		}
		meta, serr := safefs.Stat(h, base)
		if serr != nil {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: serr.Error()}, false
		}
		if meta.Kind == safefs.Missing {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "is missing, so backup " + entry.Backup + " was left in place"}, false
		}
		if meta.Kind != safefs.Regular || meta.Info.UID != rootUID {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "unexpected type or owner; left alone"}, false
		}
		ent, _, rerr := safefs.ReadFile(h, base, maxConfigFile)
		if rerr != nil {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: rerr.Error()}, false
		}
		if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "changed while it was being checked; left alone"}, false
		}
		// P2C1-2 (S3C2R3-2): refuse before RestoreBackup when access or default ACL is present.
		if ent.ACL {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "has an ACL, which a restore would not keep; left alone (backup kept at " + entry.Backup + ")"}, false
		}
		if ent.DirDefaultACL {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "parent directory has a default ACL, which a restore would inherit; left alone (backup kept at " + entry.Backup + ")"}, false
		}
		if ent.SHA256 != curSHA {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "changed since sch wrote it; left alone"}, false
		}

		mode, gid, note := priorModeAndGroup(entry, ent, "restored")
		detail := "restored from " + entry.Backup + note + editedNote
		var transform func([]byte) ([]byte, error)
		if entry.BackupHasBlock {
			// P2C3-1: the copy is of the file as an earlier apply left it,
			// edited; it goes back without sch's block.
			transform = StripBackupBlock
			detail = "restored from " + entry.Backup + " without the sch block an earlier apply had put in it" + note + editedNote
		}
		out, err := safefs.RestoreBackupFunc(h, base, entry.Backup, bakSHA, maxConfigFile, safefs.Options{
			UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun, Prev: &curSHA,
		}, transform)
		if err != nil {
			// P2C1-15: if file was restored on disk and only trailing backup
			// unlink failed, drop stale hardened sha256 from record.json while
			// still returning Refused (exit 1) so the operator cleans the backup.
			return report.Result{
				Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error(),
			}, out == safefs.Restored
		}
		return report.Result{
			Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out), Detail: detail,
		}, true

	case PriorMergedNpmrc:
		return e.removeMergedFile(h, base, dest, entry, curSHA, true, false)

	case PriorMergedEnv:
		return e.removeMergedFile(h, base, dest, entry, curSHA, false, false)

	case PriorAbsent:
		// P2C1-1: for merged files created by sch, ALWAYS strip the managed
		// block first and unlink only when nothing remains so post-apply user
		// tokens (/etc/npmrc) or variables (/etc/environment) picked up by a
		// repeat `sch apply` are never silently deleted.
		switch dest {
		case "/etc/environment":
			return e.removeMergedFile(h, base, dest, entry, curSHA, false, true)
		case "/etc/npmrc", "/usr/etc/npmrc", "/usr/local/etc/npmrc":
			return e.removeMergedFile(h, base, dest, entry, curSHA, true, true)
		}
		out, err := safefs.RemoveFile(h, base, safefs.Options{
			UID: rootUID, DryRun: e.DryRun, Prev: &curSHA,
		})
		if err != nil {
			return report.Result{
				Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error(),
			}, false
		}
		detail := ""
		if out == safefs.Unchanged {
			detail = "already absent"
		}
		return report.Result{
			Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out), Detail: detail,
		}, true

	default:
		// Apply records with every file it writes what was there before
		// (absent, a 0600 copy, merged lines, or the same content), and a
		// root record from before that is refused when it is read. An entry
		// without it does not say sch made the file, so the file stays
		// (review XR1-3).
		return report.Result{
			Op: opRemoveFile, Dest: dest, Outcome: report.Refused,
			Detail: "the record does not say what was here before sch; left alone",
		}, false
	}
}

// priorModeAndGroup is the mode and group remove gives a file back from what
// it had before sch (entry) and has now (ent). P2C1-6: clamp to <= 0644, never
// widen a tightened live mode, and apply S3C2R2-4 `both` narrowing whenever
// the original group cannot stay without violating v3-deny rename
// group-binding or overflowgid safety. note says what was not given back.
//
// verb says what happens to the file in the note: "restored", "put back", or
// "kept" where nothing is written (XF1-6).
func priorModeAndGroup(entry RecordEntry, ent safefs.Entry, verb string) (fs.FileMode, int, string) {
	mode := fs.FileMode(0o600)
	if entry.PriorMode != 0 {
		mode = fs.FileMode(entry.PriorMode) & 0o644
	}
	livePerm := fs.FileMode(ent.Info.Perm())
	mode &= livePerm
	note := ""
	gid := rootGID
	liveGID := ent.Info.GID
	origGID := liveGID
	if entry.PriorGID != nil {
		origGID = *entry.PriorGID
	}
	gidNarrowed := false
	switch {
	case origGID == 0 && liveGID == 0:
		gid = rootGID
	case origGID == liveGID && !trust.GroupMayBeOutsideIDMap(liveGID):
		gid = int(liveGID)
	default:
		both := (mode >> 3) & mode & 0o007
		mode = mode&^0o077 | both<<3 | both
		gid = rootGID
		gidNarrowed = true
		note += fmt.Sprintf(" (%s as root:root mode %04o; original group gid %d not restored to preserve privilege-separation invariants)", verb, mode, origGID)
	}
	if !gidNarrowed && entry.PriorMode&^uint32(0o644) != 0 {
		note += fmt.Sprintf(" (clamped mode from %04o to %04o to stay safe)", entry.PriorMode, mode)
	} else if !gidNarrowed && entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
		note += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
	}
	if entry.PriorUID != nil && *entry.PriorUID != rootUID {
		note += fmt.Sprintf(" (original owner uid %d not restored: root does not hand a file it wrote to another account)", *entry.PriorUID)
	}
	return mode, gid, note
}

// resolveEdited looks at the file and its copies in h for ResolveEdited
// (XF1-1). It reads the file only when it is root's regular file, as every
// other remove step does.
func (e *Executor) resolveEdited(h *trust.Handle, base string, entry RecordEntry) (EditedAction, string) {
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
		return EditedRefuse, err.Error()
	}
	if meta.Kind == safefs.Missing {
		return ResolveEdited(entry, true, nil, present)
	}
	var live *[32]byte
	if meta.Kind == safefs.Regular && meta.Info.UID == rootUID {
		ent, _, rerr := safefs.ReadFile(h, base, maxConfigFile)
		if rerr != nil {
			return EditedRefuse, rerr.Error()
		}
		if ent.Kind == safefs.Regular && ent.Info.SameFile(meta.Info) {
			live = &ent.SHA256
		}
	}
	return ResolveEdited(entry, false, live, present)
}

// entryNeedsPrivate: remove needs a hash only root's private record holds
// for this entry (decision 28): its own, or its copy's.
func entryNeedsPrivate(e RecordEntry) bool {
	return e.SHA256Private || e.Prior == PriorBackup
}

// removePreexisting handles a file that held sch's content before sch first
// wrote it (XR1-3). It is never removed. Where apply changed its owner,
// group or mode (recorded with the entry), and it still holds what sch wrote,
// the mode and group go back as far as priorModeAndGroup allows; anything
// else leaves it as it is.
func (e *Executor) removePreexisting(h *trust.Handle, base, dest string, entry RecordEntry, curSHA [32]byte) (report.Result, bool) {
	left := report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged), Detail: "existed before sch; left in place"}
	if !entry.HasPriorMeta() {
		return left, true
	}
	ent, content, err := safefs.ReadFile(h, base, maxConfigFile)
	if err != nil {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	switch {
	case ent.Kind == safefs.Missing:
		left.Detail = "already absent"
		return left, true
	case ent.Kind != safefs.Regular || ent.Info.UID != rootUID || ent.SHA256 != curSHA:
		left.Detail += "; it changed since sch wrote it, so its owner and mode were not put back"
		return left, true
	case ent.ACL:
		left.Detail += "; it has an ACL, which a rewrite would not keep, so its mode was not put back"
		return left, true
	case ent.DirDefaultACL:
		left.Detail += "; its directory has a default ACL, which a rewrite would inherit, so its mode was not put back"
		return left, true
	}
	mode, gid, note := priorModeAndGroup(entry, ent, "kept")
	if uint32(mode) == ent.Info.Perm() && uint64(gid) == uint64(ent.Info.GID) {
		left.Detail += note
		return left, true
	}
	_, _, note = priorModeAndGroup(entry, ent, "put back")
	out, err := safefs.CreateOrReplace(h, base, content, safefs.Options{UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun, Prev: &curSHA})
	if err != nil {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	return report.Result{
		Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out),
		Detail: fmt.Sprintf("existed before sch; left in place, with mode %04o and gid %d put back%s", mode, gid, note),
	}, true
}

func (e *Executor) removeMergedFile(h *trust.Handle, base, dest string, entry RecordEntry, curSHA [32]byte, isNpmrc, unlinkIfEmpty bool) (report.Result, bool) {
	meta, err := safefs.Stat(h, base)
	if err != nil {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	if meta.Kind == safefs.Missing {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged), Detail: "already absent"}, true
	}
	if meta.Kind != safefs.Regular {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "is " + meta.Kind.String() + ", not a regular file; left alone"}, false
	}
	if meta.Info.UID != rootUID {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: fmt.Sprintf("is owned by uid %d, not 0; left alone", meta.Info.UID)}, false
	}
	ent, existing, err := safefs.ReadFile(h, base, maxConfigFile)
	if err != nil {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "changed while it was being checked; left alone"}, false
	}
	if ent.SHA256 != curSHA {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "changed since sch wrote it; left alone"}, false
	}

	var stripped []byte
	var ok bool
	if isNpmrc {
		stripped, ok, err = npmrc.StripBlock(existing)
	} else {
		stripped, ok, err = envfile.Remove(existing, entry.PriorTrimNL)
	}
	if err != nil {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	if !ok {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: "managed block not intact; left alone"}, false
	}
	if unlinkIfEmpty && len(stripped) == 0 {
		out, uerr := safefs.RemoveFile(h, base, safefs.Options{UID: rootUID, DryRun: e.DryRun, Prev: &curSHA})
		if uerr != nil {
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: uerr.Error()}, false
		}
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out)}, true
	}

	wantMode := fs.FileMode(ent.Info.Perm()) & 0o644
	if entry.PriorMode != 0 {
		wantMode = fs.FileMode(entry.PriorMode) & 0o644
	}
	mode, gid, why := keptModeAndGroup(wantMode, ent)
	if why != "" {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: why}, false
	}
	if _, err := safefs.CreateOrReplace(h, base, stripped, safefs.Options{
		UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun, Prev: &curSHA,
	}); err != nil {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, false
	}
	detail := "removed managed block"
	if entry.Prior == PriorAbsent {
		detail = "removed managed block; kept post-apply lines"
	}
	if entry.PriorMode != 0 && uint32(mode) != entry.PriorMode {
		detail += fmt.Sprintf(" (kept narrower mode %04o; was %04o)", mode, entry.PriorMode)
	}
	return report.Result{
		Op: opRemoveFile, Dest: dest, Outcome: e.outcome(safefs.Restored), Detail: detail,
	}, true
}

// ReverseRecordOrder returns the keys of rec.Files ordered in reverse of
// rec.Order, followed by any unordered keys in reverse lexicographical order.
func ReverseRecordOrder(rec Record) []string {
	seen := make(map[string]bool, len(rec.Files))
	out := make([]string, 0, len(rec.Files))
	for i := len(rec.Order) - 1; i >= 0; i-- {
		p := rec.Order[i]
		if _, ok := rec.Files[p]; ok && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	var extra []string
	for p := range rec.Files {
		if !seen[p] {
			extra = append(extra, p)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(extra)))
	return append(out, extra...)
}
