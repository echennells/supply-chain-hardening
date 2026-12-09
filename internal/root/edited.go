//go:build linux || darwin

package root

import (
	"bytes"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
)

// EditedAction is what remove does with an entry that names edited copies
// (XR1-4): someone edited the file after sch applied, and a later apply
// copied the edit and wrote sch's content again.
type EditedAction int

const (
	// EditedRefuse: the person has not chosen between the copies yet.
	// Nothing is changed, and the entry stays.
	EditedRefuse EditedAction = iota
	// EditedDrop: the person has chosen by hand. Nothing is changed (the file
	// and every copy stay as they are), and the entry leaves the record.
	EditedDrop
	// EditedRestore: every edited copy is gone, the copy from before sch is
	// still there, and the file still holds what sch first wrote. Remove goes
	// on as for any entry with a copy, and puts that copy back.
	EditedRestore
)

// ResolveEdited is how such an entry ends (XF1-1, decision 20: the way out
// needs nothing but what remove's own message says). It is the same for
// root's files and the caller's own.
//
//   - The file is gone, or holds one of the copies again (by the sha256
//     recorded for each): the person put back what they wanted, or removed
//     it. Drop.
//   - No copy is left at all: there is nothing to choose between or put back.
//     Drop.
//   - Every edited copy is gone, the copy from before sch is not, and the
//     file is untouched since sch first wrote it: restore that copy.
//   - Anything else: refuse, and say these ways out.
//
// None of these writes, restores or deletes anything the plain backup
// restore would not: Drop changes nothing on disk, and Restore is the
// content-bound restore remove makes of any copy. Only the file's owner (root
// for root's files) can delete the copies or change the file, so no other
// account can steer it.
//
// liveMissing says the file is gone; otherwise liveSHA is its sha256, or nil
// when remove may not judge it (not a regular file of the right owner).
// present says whether a copy of that name is still beside the file.
func ResolveEdited(entry RecordEntry, liveMissing bool, liveSHA *[32]byte, present func(name string) bool) (EditedAction, string) {
	var left []string
	editedLeft := false
	for _, n := range append([]string{entry.Backup}, entry.EditedBackups...) {
		if present(n) {
			left = append(left, n)
			if n != entry.Backup {
				editedLeft = true
			}
		}
	}
	dropped := "; left as it is, and dropped from the record (no copy is left)"
	if len(left) > 0 {
		dropped = "; left as it is, and dropped from the record (copies left in place: " + strings.Join(left, ", ") + ")"
	}
	switch {
	case liveMissing:
		return EditedDrop, "was edited after sch applied, and is now gone, so neither copy was put back" + dropped
	case len(left) == 0:
		return EditedDrop, "was edited after sch applied, and neither copy exists any more, so there was nothing to put back" + dropped
	case liveSHA == nil:
		return EditedRefuse, "is not a regular file this remove may judge; " + editedBackupsDetail(entry, false)
	}
	if b, ok := ParseSHA256(entry.BackupSHA256); ok && b == *liveSHA {
		return EditedDrop, "holds " + entry.Backup + " again (put back by hand)" + dropped
	}
	for _, n := range entry.EditedBackups {
		if h, ok := ParseSHA256(entry.EditedSHA256[n]); ok && h == *liveSHA {
			return EditedDrop, "holds the edited version " + n + " again (put back by hand)" + dropped
		}
	}
	cur, ok := ParseSHA256(entry.SHA256)
	untouched := ok && cur == *liveSHA
	if untouched && !editedLeft {
		return EditedRestore, " (the edited version " + strings.Join(entry.EditedBackups, ", ") + " was deleted)"
	}
	return EditedRefuse, editedBackupsDetail(entry, untouched)
}

// editedBackupsDetail names the copies a remove refused to choose between
// (XR1-4) and says how it ends (XF1-1). untouched: the file still holds what
// sch first wrote, so deleting the edited copies alone lets remove put back
// the one from before sch.
func editedBackupsDetail(entry RecordEntry, untouched bool) string {
	before := "the copy from before sch is " + entry.Backup
	if entry.BackupHasBlock {
		before = "the earlier copy (with sch's block from an earlier apply) is " + entry.Backup
	}
	d := "was edited after sch applied, and a later apply replaced the edit after copying it; neither copy was restored: " +
		before + ", the edited version is " + strings.Join(entry.EditedBackups, ", ") +
		". Put back the one you want by hand, or delete both copies: sch remove then leaves the file as it is and drops it from the record"
	if untouched {
		d += "; or delete only the edited version, and sch remove puts back " + entry.Backup
	}
	return d
}

// StripBackupBlock is the transform remove applies to a copy recorded with
// BackupHasBlock (P2C3-1): the copy without sch's block. A copy whose block is
// not intact, or that holds nothing else, is not put back.
func StripBackupBlock(data []byte) ([]byte, error) {
	if !bytes.Contains(data, []byte(npmrc.BeginPrefix)) {
		// The edit took the whole block out: the copy holds none of sch's
		// lines, and goes back as it is.
		return data, nil
	}
	out, ok, err := npmrc.StripBlock(data)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errBlockNotIntact
	}
	if len(out) == 0 {
		return nil, errNothingBesideBlock
	}
	return out, nil
}

type removeError string

func (e removeError) Error() string { return string(e) }

const (
	errBlockNotIntact     = removeError("the copy does not hold sch's block intact, so it cannot be put back without it")
	errNothingBesideBlock = removeError("the copy holds nothing but sch's block")
)
