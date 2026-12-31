//go:build linux || darwin || windows

package root

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	filepath "path"
	"slices"
	"sort"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const (
	opRemoveFile = "remove_file"
	opRemoveDir  = "remove_dir"
	opRecord     = "record"
)

// Remove reverts root's files strictly from root's own trusted record
// (decision 2), walking recorded paths in reverse order, under the policy in
// refusal.go: a file is restored or deleted only when it is exactly what sch
// last wrote and any copy it would put back verifies; anything else is
// refused, left untouched, and stays in the record, and the refusal names
// every copy and the way out (sch remove --forget, e.Forget: drop the entry
// of a file remove refuses, touch nothing). When no entry is left,
// record.json, the private record, .lock and the empty RecordDir are removed
// last. Runs zero child processes and reads zero caller environment or cwd.
func (e *Executor) Remove(ctx context.Context) []report.Result {
	recPath := RecordDir + "/" + RecordName
	if e.Resolver == nil {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: "no resolver"}}
	}
	// Pre-check read-only so `sch remove` on a clean box creates neither
	// RecordDir nor .lock.
	if e.lockHeld() {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: "another sch root operation is running; nothing was changed", Reason: "root's record of what it wrote"}}
	}
	_, found, rerr := ReadRecord(e.Resolver, e.Allow)
	// A damaged record.json is loadRecord's to judge: the private record may be whole.
	if rerr != nil && !errors.Is(rerr, ErrDamaged) {
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: rerr.Error(), Reason: "root's record of what it wrote"}}
	}
	if rerr == nil && !found {
		return nil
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
	// When only the private record cannot be used (missing or damaged), the
	// entries that need a hash only it held are refused one by one, and the
	// rest are removed as usual.
	var privProblem privateProblem
	if recProblem != nil && !errors.As(recProblem, &privProblem) {
		detail := recProblem.Error()
		if errors.Is(recProblem, ErrDamaged) {
			detail += DamagedWayOut
		}
		return []report.Result{{Index: 1, Op: opRecord, Dest: recPath, Outcome: report.Refused, Detail: detail, Reason: "root's record of what it wrote"}}
	}
	if prev.record == nil && prev.private == nil {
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
				Detail: report.Interrupted,
			})
			continue
		}
		res, done := e.removeEntry(dest, entry, recProblem)
		res.Index = nextIdx()
		if slices.Contains(e.Forget, dest) {
			// The way out of a refusal, and of nothing else (P2D2-2): the
			// person has made the file what they want. Remove handles it as
			// usual; when that is refused, here or only by the real step
			// (CLN1-2: EBUSY on a mount point, EPERM, EROFS), nothing was
			// changed for it, and the entry is dropped. An entry remove
			// handles is handled: dropping it would leave sch's content in
			// place unrecorded, and a later apply would record that as there
			// before sch. A refused file that is still exactly what sch wrote
			// is dropped too, and the line says so (POL1-4).
			switch {
			case !done && res.Outcome == report.Refused:
				out := Forgotten
				if e.DryRun {
					out = "would forget"
				}
				delete(remaining.Files, dest)
				res = report.Result{Index: res.Index, Op: opRemoveFile, Dest: dest, Outcome: out, Detail: ForgottenFor(res.Detail, e.writtenAsRecorded(dest, entry))}
			case done && res.Outcome != report.Refused && e.DryRun:
				res.Detail = WithNote(res.Detail, ForgetIfRefused)
			case done && res.Outcome != report.Refused:
				res.Detail = WithNote(res.Detail, ForgetNotNeeded)
			}
		}
		if done {
			delete(remaining.Files, dest)
		}
		results = append(results, res)
	}
	// Remove empty directories created by sch in reverse order (RecordDir goes last).
	// A directory not tried because the run was interrupted keeps the record,
	// though no file entry is left in it: the next remove takes it out
	// (review 2d-cleanup-1, CLN1-1: otherwise the record went and the
	// directory stayed, named nowhere).
	var keptDirs []string
	interrupted := false
	for i := len(rec.CreatedDirs) - 1; i >= 0; i-- {
		dir := rec.CreatedDirs[i]
		if dir == RecordDir {
			continue
		}
		if ctx.Err() != nil {
			keptDirs = append(keptDirs, dir)
			interrupted = true
			results = append(results, report.Result{
				Index: nextIdx(), Op: opRemoveDir, Dest: dir, Outcome: report.Refused,
				Detail: report.Interrupted,
			})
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
	if len(remaining.Files) > 0 || interrupted {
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
	// The private record goes after it. A crash in between leaves only the
	// private record, which root then goes by: the entries remove handled are
	// gone or refused with the way out (sch remove --forget).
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

// removeEntry is remove's judgement of one recorded file, and its action
// unless e is a dry run: the result, and whether the entry leaves the record.
// writtenAsRecorded reports whether dest is still exactly what the record
// says sch last wrote (POL1-4); false when that cannot be read. It reads only.
func (e *Executor) writtenAsRecorded(dest string, entry RecordEntry) bool {
	want, ok := ParseSHA256(entry.SHA256)
	if !ok {
		return false
	}
	_, dir, ok := e.Allow.MatchFileOp(dest)
	if !ok {
		return false
	}
	h, err := OpenAllowedDirReadOnly(e.Resolver, e.Allow, dir)
	if err != nil {
		return false
	}
	defer h.Close()
	ent, _, err := safefs.ReadFile(h, filepath.Base(dest), maxConfigFile)
	return err == nil && ent.Kind == safefs.Regular && ent.SHA256 == want
}

func (e *Executor) removeEntry(dest string, entry RecordEntry, recProblem error) (report.Result, bool) {
	refuse := func(what string) (report.Result, bool) {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: Refusal(dest, what, entry, nil)}, false
	}
	recPath := RecordDir + "/" + RecordName
	if dest == recPath || dest == RecordDir+"/"+PrivateName {
		return refuse("is sch's own record, which cannot be an entry in it")
	}
	if recProblem != nil && entryNeedsPrivate(entry) {
		return refuse(recProblem.Error())
	}
	_, dir, ok := e.Allow.MatchFileOp(dest)
	if !ok {
		return refuse("is not on the root allowlist")
	}
	h, err := OpenAllowedDirReadOnly(e.Resolver, e.Allow, dir)
	if err != nil {
		if errors.Is(err, errNotExist) {
			if needsWholeOriginal(dest, entry) {
				return refuse(whatMissing)
			}
			return report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged), Detail: "already absent"}, true
		}
		return refuse("is in a directory root does not trust: " + err.Error())
	}
	defer h.Close()
	r, done := e.removeOneFile(h, dest, entry)
	if dest == ZshenvPath {
		r = zshenvShadowNote(h, r)
	}
	return r, done
}

func (e *Executor) removeOneFile(h *trust.Handle, dest string, entry RecordEntry) (report.Result, bool) {
	base := filepath.Base(dest)
	present := func(name string) bool {
		m, err := safefs.Stat(h, name)
		return err != nil || m.Kind != safefs.Missing
	}
	refuse := func(what string) (report.Result, bool) {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: Refusal(dest, what, entry, present)}, false
	}
	curSHA, hasSHA := ParseSHA256(entry.SHA256)
	if !hasSHA {
		return refuse(whatNoSum)
	}
	if len(entry.EditedBackups) > 0 {
		// XR1-4: someone edited the file after sch applied, and a re-apply
		// replaced the edit after copying it, also in a file sch had made.
		// Restoring the pre-sch copy (or its absence) would lose the edit;
		// restoring the edit would keep sch's settings. Neither is done: the
		// refusal names every copy.
		return refuse(WhatEdited)
	}

	switch entry.Prior {
	case PriorPreexisting:
		if needsWholeOriginal(dest, entry) {
			meta, err := safefs.Stat(h, base)
			if err != nil {
				return refuse(err.Error())
			}
			if meta.Kind != safefs.Regular {
				return refuse(whatMissing)
			}
		}
		// P2C1-8: file already existed identically before sch first ran; it
		// stays. XR1-3: where apply changed its owner, group or mode, what can
		// safely be put back is.
		return e.removePreexisting(h, base, dest, entry, curSHA, refuse)

	case PriorBackup:
		bakSHA, ok := ParseSHA256(entry.BackupSHA256)
		if !ok {
			return refuse("the record holds no sha256 for its copy")
		}
		meta, serr := safefs.Stat(h, base)
		if serr != nil {
			return refuse(serr.Error())
		}
		if meta.Kind == safefs.Missing {
			return refuse(whatMissing)
		}
		if meta.Kind != safefs.Regular || meta.Info.UID != rootUID {
			return refuse(fmt.Sprintf("is %s owned by uid %d, not root's regular file", meta.Kind, meta.Info.UID))
		}
		if composerNeedsOriginal(dest, entry) {
			if err := trust.Root().Judge(dest, meta.Info); err != nil {
				return refuse(err.Error())
			}
		}
		ent, _, rerr := safefs.ReadFile(h, base, maxConfigFile)
		if rerr != nil {
			return refuse(rerr.Error())
		}
		if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) {
			return refuse("changed while it was being checked")
		}
		if ent.SHA256 != curSHA {
			return refuse(WhatChanged)
		}
		// P2C1-2 (S3C2R3-2): refuse before RestoreBackup when access or default ACL is present.
		if ent.ACLRefusal != "" {
			return refuse(ent.ACLRefusal)
		}
		if ent.ACL {
			return refuse("has an ACL, which a restore would not keep")
		}
		if ent.DirDefaultACL {
			return refuse("is in a directory with a default ACL, which a restore would inherit")
		}

		mode, gid, note := priorModeAndGroup(entry, ent, "restored")
		detail := "restored from " + entry.Backup + note
		var transform func([]byte) ([]byte, error)
		if entry.BackupHasBlock {
			// P2C3-1: the copy is of the file as an earlier apply left it,
			// edited; it goes back without sch's block, and only when that
			// block is intact (P2D1-2, P2D1-3).
			transform = StripBackupBlock
			detail = "restored from " + entry.Backup + " without the sch block an earlier apply had put in it" + note
		}
		out, err := safefs.RestoreBackupFunc(h, base, entry.Backup, bakSHA, maxConfigFile, safefs.Options{
			UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun, Prev: &curSHA,
		}, transform)
		if err != nil {
			if out == safefs.Restored {
				// P2C1-15: the file was restored and only the copy's unlink
				// failed; the entry goes, and the run fails so the copy
				// left is seen.
				return report.Result{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: err.Error()}, true
			}
			return refuse(err.Error())
		}
		return report.Result{
			Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out), Detail: detail,
		}, true

	case PriorMergedNpmrc:
		return e.removeMergedFile(h, base, dest, entry, curSHA, true, false, refuse)

	case PriorMergedEnv:
		return e.removeMergedFile(h, base, dest, entry, curSHA, false, false, refuse)

	case PriorAbsent:
		// P2C1-1: for merged files created by sch, ALWAYS strip the managed
		// block first and unlink only when nothing remains so post-apply user
		// tokens (/etc/npmrc) or variables (/etc/environment) picked up by a
		// repeat `sch apply` are never silently deleted.
		switch dest {
		case "/etc/environment", ZshenvPath:
			return e.removeMergedFile(h, base, dest, entry, curSHA, false, true, refuse)
		case "/etc/npmrc", "/usr/etc/npmrc", "/usr/local/etc/npmrc":
			return e.removeMergedFile(h, base, dest, entry, curSHA, true, true, refuse)
		}
		out, err := safefs.RemoveFile(h, base, safefs.Options{
			UID: rootUID, DryRun: e.DryRun, Prev: &curSHA,
		})
		if err != nil {
			return refuse(err.Error())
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
		return refuse(whatNoPrior)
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
func (e *Executor) removePreexisting(h *trust.Handle, base, dest string, entry RecordEntry, curSHA [32]byte, refuse func(string) (report.Result, bool)) (report.Result, bool) {
	left := report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged), Detail: "existed before sch; left in place"}
	if !entry.HasPriorMeta() {
		return left, true
	}
	ent, content, err := safefs.ReadFile(h, base, maxConfigFile)
	if err != nil {
		return refuse(err.Error())
	}
	switch {
	case ent.Kind == safefs.Missing:
		left.Detail = "already absent"
		return left, true
	case ent.Kind != safefs.Regular || ent.Info.UID != rootUID || ent.SHA256 != curSHA:
		left.Detail += "; it changed since sch wrote it, so its owner and mode were not put back"
		return left, true
	case ent.ACLRefusal != "":
		left.Detail += "; it " + ent.ACLRefusal + ", so its mode was not put back"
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
		return refuse(err.Error())
	}
	return report.Result{
		Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out),
		Detail: fmt.Sprintf("existed before sch; left in place, with mode %04o and gid %d put back%s", mode, gid, note),
	}, true
}

func (e *Executor) removeMergedFile(h *trust.Handle, base, dest string, entry RecordEntry, curSHA [32]byte, isNpmrc, unlinkIfEmpty bool, refuse func(string) (report.Result, bool)) (report.Result, bool) {
	meta, err := safefs.Stat(h, base)
	if err != nil {
		return refuse(err.Error())
	}
	if meta.Kind == safefs.Missing {
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: string(safefs.Unchanged), Detail: "already absent"}, true
	}
	if meta.Kind != safefs.Regular || meta.Info.UID != rootUID {
		return refuse(fmt.Sprintf("is %s owned by uid %d, not root's regular file", meta.Kind, meta.Info.UID))
	}
	ent, existing, err := safefs.ReadFile(h, base, maxConfigFile)
	if err != nil {
		return refuse(err.Error())
	}
	if ent.Kind != safefs.Regular || !ent.Info.SameFile(meta.Info) {
		return refuse("changed while it was being checked")
	}
	if ent.SHA256 != curSHA {
		return refuse(WhatChanged)
	}

	var stripped []byte
	var ok bool
	if isNpmrc {
		stripped, ok, err = npmrc.StripBlock(existing)
	} else {
		stripped, ok, err = envFormat(dest).Remove(existing, entry.PriorTrimNL)
	}
	if err != nil {
		return refuse(err.Error())
	}
	if !ok {
		return refuse("does not hold sch's block intact")
	}
	if unlinkIfEmpty && len(stripped) == 0 {
		out, uerr := safefs.RemoveFile(h, base, safefs.Options{UID: rootUID, DryRun: e.DryRun, Prev: &curSHA})
		if uerr != nil {
			return refuse(uerr.Error())
		}
		return report.Result{Op: opRemoveFile, Dest: dest, Outcome: e.outcome(out)}, true
	}

	wantMode := fs.FileMode(ent.Info.Perm()) & 0o644
	if entry.PriorMode != 0 {
		wantMode = fs.FileMode(entry.PriorMode) & 0o644
	}
	mode, gid, why := keptModeAndGroup(wantMode, ent)
	if why != "" {
		return refuse(why)
	}
	if _, err := safefs.CreateOrReplace(h, base, stripped, safefs.Options{
		UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun, Prev: &curSHA,
	}); err != nil {
		return refuse(err.Error())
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
