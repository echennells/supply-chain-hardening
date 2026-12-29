//go:build darwin

package safefs

// macOS ACLs and the files safefs makes (2d-macos-acl, decision 31). A new
// file takes every entry of its directory's ACL marked file_inherit, and the
// mode bits do not mask them: a 0600 file made in a directory with "allow
// read,file_inherit" was readable by that entry's account, also after fchmod
// (MEASURED on macos-15 for the runner account and for root, run
// 48429699934). Decision 31: such a file is refused only where an inherited
// entry could expose it: an allow entry on a file whose mode does not let
// everyone read it (the 0600 ~/.npmrc, a record, a 0600 copy), or an allow
// entry with a right beyond reading, at any mode. A 0644 file under an entry
// that only reads is written. Deny entries only take rights away and are
// kept.

import (
	"fmt"
	"os"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// checkNewFile judges a file createTemp has just made for a file of mode
// perm, before a byte is written to it: every entry it carries came from its
// directory. A reason is returned when it is refused; it names the
// directory's entry and how to see and remove it (MAC1-4).
func checkNewFile(dir *trust.Handle, fd int, perm uint32) (string, error) {
	why, _, err := trust.FileACL(fd, perm)
	if err != nil {
		if dwhy, at, derr := trust.NewFileACL(dir.Fd(), perm); derr == nil && dwhy != trust.ACLFine {
			return newFileReason(dir.Path(), dwhy, at, perm, "nothing was written"), err
		}
		return "a new file here has an ACL that cannot be read; nothing was written; see this directory's ACL with: ls -led " + shq(dir.Path()), err
	}
	if why == trust.ACLFine {
		return "", nil
	}
	at := -1
	if dwhy, dat, derr := trust.NewFileACL(dir.Fd(), perm); derr == nil && dwhy == why {
		at = dat
	}
	return newFileReason(dir.Path(), why, at, perm, "nothing was written"), nil
}

// checkNewIn is checkNewFile for a dry run, which makes no file: it judges
// the entries a new file of mode perm would inherit from dir.
func checkNewIn(dir *trust.Handle, perm uint32) error {
	why, at, err := trust.NewFileACL(dir.Fd(), perm)
	if err != nil {
		return &Error{Path: dir.Path(), Reason: "this directory's ACL cannot be read, so a new file here cannot be checked", Err: err, inherited: true}
	}
	if why == trust.ACLFine {
		return nil
	}
	return &Error{Path: dir.Path(), Reason: newFileReason(dir.Path(), why, at, perm, "it would be refused"), inherited: true}
}

// NewFilesInherit reports whether a new file can take ACL entries that its
// mode does not mask: on macOS it can.
func NewFilesInherit() bool { return true }

// CheckNewBelow is the dry run's check for a new file of mode perm levels
// new directories below dir (a run that makes them first): what it would
// inherit through them, judged as checkNewFile judges a file (decision 31).
// The refusal names dir, where the entry is, and how to remove it there: the
// directories in between are new, and get it from dir. levels 0 is
// checkNewIn.
func CheckNewBelow(dir *trust.Handle, levels int, perm uint32) error {
	why, at, err := trust.NewFileACLBelow(dir.Fd(), perm, levels)
	if err != nil {
		return &Error{Path: dir.Path(), Reason: "this directory's ACL cannot be read, so a new file below it cannot be checked", Err: err, inherited: true}
	}
	if why == trust.ACLFine {
		return nil
	}
	r := newFileReason(dir.Path(), why, at, perm, RefusedBeforeWrite)
	switch {
	case levels == 1:
		r = strings.Replace(r, "a new file here would inherit", "a new file in a directory sch would make here would inherit, through that directory,", 1)
	case levels > 1:
		r = strings.Replace(r, "a new file here would inherit", fmt.Sprintf("a new file %d new directories below here would inherit, through them,", levels), 1)
	}
	return &Error{Path: dir.Path(), Reason: r, inherited: true}
}

// CheckNewDirBelow judges, before a directory is made levels new directories
// below dir (0: in dir), the entries it would take from dir: one that allows
// a right beyond reading would leave a directory the trust walk refuses
// (platformJudge), made for nothing. EnsureDir runs it, dry run or not; a
// dry run runs it for a directory below one it would make.
func CheckNewDirBelow(dir *trust.Handle, levels int) error {
	why, at, err := trust.NewDirACLBelow(dir.Fd(), levels)
	if err != nil {
		return &Error{Path: dir.Path(), Reason: "this directory's ACL cannot be read, so a new directory here cannot be checked", Err: err, inherited: true}
	}
	if why == trust.ACLFine {
		return nil
	}
	return &Error{Path: dir.Path(), Reason: newDirReason(dir.Path(), why, at, levels, "nothing was made"), inherited: true}
}

// checkMadeDir judges the directory EnsureDir has just made, under fd, before
// its owner and mode are set: every entry it carries came from dir. On a
// refusal EnsureDir removes it again.
func checkMadeDir(dir *trust.Handle, fd int) error {
	why, _, err := trust.FileACL(fd, 0o777)
	if err == nil && why == trust.ACLFine {
		return nil
	}
	if err != nil {
		why = trust.ACLUnparsed
	}
	at := -1
	if dwhy, dat, derr := trust.NewDirACLBelow(dir.Fd(), 0); derr == nil && dwhy == why {
		at = dat
	}
	return &Error{Path: dir.Path(), Reason: newDirReason(dir.Path(), why, at, 0, "it was removed again"), Err: err, inherited: true}
}

// newDirReason says why a new directory levels new directories below dir is
// refused: entry at of dir's ACL (-1: not known), and how to see and remove it.
func newDirReason(dir string, why trust.ACLWhy, at int, levels int, tail string) string {
	where := "a new directory here"
	switch {
	case levels == 1:
		where = "a new directory in a directory sch would make here"
	case levels > 1:
		where = fmt.Sprintf("a new directory %d new directories below here", levels)
	}
	s := "this directory's ACL cannot be parsed, so " + where + " cannot be checked"
	if why == trust.ACLWrites {
		entry := "an entry"
		if at >= 0 {
			entry = fmt.Sprintf("entry %d", at)
		}
		s = fmt.Sprintf("%s would inherit %s of this directory's ACL, which allows changing what is in it (a write or security right), so it could not be trusted", where, entry)
	}
	s += "; " + tail + "; see it with: ls -led " + shq(dir)
	if why == trust.ACLWrites && at >= 0 {
		s += fmt.Sprintf("; remove that entry with: %schmod -a# %d %s", sudo(), at, shq(dir))
	}
	return s
}

// sudo prefixes the commands a refusal gives when root makes the change: the
// directories and files root writes are root's, and only root may change
// their ACL.
func sudo() string {
	if os.Geteuid() == 0 {
		return "sudo "
	}
	return ""
}

// newFileReason says why a new file of mode perm in dir is refused: entry at
// of the directory's ACL (-1: not known), and how to see and remove it.
func newFileReason(dir string, why trust.ACLWhy, at int, perm uint32, tail string) string {
	entry := "an entry"
	if at >= 0 {
		entry = fmt.Sprintf("entry %d", at)
	}
	var s string
	switch why {
	case trust.ACLReads:
		s = fmt.Sprintf("a new file here would inherit %s of this directory's ACL, which allows reading, and the file's mode (%04o) does not let everyone read", entry, perm)
	case trust.ACLWrites:
		s = fmt.Sprintf("a new file here would inherit %s of this directory's ACL, which allows changing the file (a write or security right)", entry)
	default:
		s = "this directory's ACL cannot be parsed, so a new file here cannot be checked"
	}
	s += "; " + tail + "; see it with: ls -led " + shq(dir)
	if at >= 0 {
		s += fmt.Sprintf("; remove that entry with: %schmod -a# %d %s", sudo(), at, shq(dir))
	}
	return s
}

// aclFlags is ReadFile's look at the file's ACL. A rewrite or a restore makes
// a new file in the same directory, which carries what the directory passes
// on, and is judged when it is made (CreateOrReplace). So the file's own ACL
// stops it only when the rewrite would not keep that ACL (entries the
// directory does not pass on, MAC1-2: inherited deny entries it does pass on
// are kept and converge), or when an entry already reaches past the file's
// mode, so it may have been read or changed already (MAC1-4). dacl is always
// false: macOS has no default ACLs.
func aclFlags(dir *trust.Handle, name string, fd int, info trust.Info) (acl, dacl bool, why string, err error) {
	p := entryPath(dir, name)
	w, at, err := trust.FileACL(fd, info.Perm())
	if err != nil {
		return false, false, "", refusal(dir, name, "its ACL cannot be read", err)
	}
	if w != trust.ACLFine {
		return true, false, fileACLReason(p, w, at, info.Perm()), nil
	}
	kept, err := trust.ACLKept(fd, dir.Fd(), info.Perm())
	if err != nil {
		return false, false, "", refusal(dir, name, "its ACL, or its directory's, cannot be read", err)
	}
	if !kept {
		return true, false, "has ACL entries a rewrite would not keep (its own, or inherited ones its directory no longer passes on; a new file gets only what the directory passes on), so who may read it could change; see them with: ls -le " +
			shq(p) + "; if they are not needed, remove them with: " + sudo() + "chmod -N " + shq(p), nil
	}
	return false, false, "", nil
}

// fileACLReason says why an existing file's ACL entry at reaches past its
// mode perm, and how to see and remove it.
func fileACLReason(p string, why trust.ACLWhy, at int, perm uint32) string {
	switch why {
	case trust.ACLReads:
		return fmt.Sprintf("has entry %d in its ACL, which allows reading, and its mode (%04o) does not let everyone read, so it may already be readable beyond its mode; see it with: ls -le %s; remove that entry with: %schmod -a# %d %s",
			at, perm, shq(p), sudo(), at, shq(p))
	case trust.ACLWrites:
		return fmt.Sprintf("has entry %d in its ACL, which allows changing it (a write or security right) beyond its mode; see it with: ls -le %s; remove that entry with: %schmod -a# %d %s",
			at, shq(p), sudo(), at, shq(p))
	}
	return "has an ACL that cannot be parsed; see it with: ls -le " + shq(p)
}

// copyExposed reports whether the backup name, which inspect found as info,
// has an ACL entry that reaches past its 0600 mode, or one that cannot be
// read: CopyBesideDedup then makes a new copy instead of reusing it.
func copyExposed(dir *trust.Handle, name string, info trust.Info) bool {
	fd, err := unix.Openat(dir.Fd(), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return true
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !trust.StatInfo(&st).SameFile(info) {
		return true
	}
	why, _, err := trust.FileACL(fd, 0o600)
	return err != nil || why != trust.ACLFine
}

// shq quotes a path for the shell commands in a refusal, so it can be pasted
// as printed: one shell word in printable ASCII, whatever bytes the path
// holds (trust.ShellWord; MAC2-4).
func shq(p string) string { return trust.ShellWord(p) }

// PassesOn reports whether the directory dir passes an allow entry on to a
// 0600 file made in it later, or in a directory made in it, that decision 31
// would refuse for sch's own files (MAC2-1): a directory sch made under an
// inheritable entry carries it, and another tool's secret written there would
// take it. An ACL that cannot be read or parsed counts as yes.
func PassesOn(dir *trust.Handle) bool {
	for levels := 0; levels <= 1; levels++ {
		why, _, err := trust.NewFileACLBelow(dir.Fd(), 0o600, levels)
		if err != nil || why != trust.ACLFine {
			return true
		}
	}
	return false
}

// MadeDirsWayOut is what the first refusal for an inherited entry adds when
// the run made directories that pass such an entry on (PassesOn; MAC2-1):
// each directory with the command that removes its entries. Every entry of a
// directory sch has just made came from its parent, so chmod -N takes away
// only what it inherited.
func MadeDirsWayOut(dirs []string) string {
	if len(dirs) == 0 {
		return ""
	}
	cmds := make([]string, len(dirs))
	for i, d := range dirs {
		cmds[i] = sudo() + "chmod -N " + shq(d)
	}
	what := fmt.Sprintf("%d directories", len(dirs))
	if len(dirs) == 1 {
		what = "a directory"
	}
	return "this run made " + what + " that took inherited ACL entries and would pass them on to a 0600 file made in them later, by sch or by another tool " +
		"(removing the entry above does not change them); remove them from each with: " + strings.Join(cmds, "; ")
}

// keepRights: owner, group and mode are all that a file is given here.
func keepRights(dir *trust.Handle, name string, fd int, mode uint32) error { return nil }

// Hold: an open file can be replaced and deleted here.
func Hold(dir *trust.Handle, name string) (release func(), err error) { return func() {}, nil }

// asCreated: nothing here has to be so from the start.
func asCreated(dir *trust.Handle, like string) int { return 0 }

// modeOK reports whether an entry with the bits have is as one with want.
func modeOK(have, want uint32) bool { return have == want }

// copyTime is the time in the name of a copy.
const copyTime = "2006-01-02@15:04:05"
