//go:build linux

package safefs

import "github.com/echennells/supply-chain-hardening/internal/trust"

// checkNewFile: a new file on Linux takes its directory's default ACL with
// the create mode (0600) as its mask, so no named entry reaches past the
// owner until a mode with group bits is set; the merges refuse that case
// before writing (S3C2R3-2). Nothing to judge here.
func checkNewFile(dir *trust.Handle, fd int, perm uint32) (string, error) { return "", nil }

// checkNewIn: nothing for a dry run to judge either (checkNewFile).
func checkNewIn(dir *trust.Handle, perm uint32) error { return nil }

// NewFilesInherit reports whether a new file can take ACL entries that its
// mode does not mask (macOS); callers skip the checks below where it cannot.
func NewFilesInherit() bool { return false }

// CheckNewBelow: nothing to judge on Linux (checkNewFile).
func CheckNewBelow(dir *trust.Handle, levels int, perm uint32) error { return nil }

// CheckNewDirBelow: a new directory takes a default ACL as its own default
// and access ACL, masked by its mode; the trust walk judges it as before.
func CheckNewDirBelow(dir *trust.Handle, levels int) error { return nil }

// checkMadeDir: nothing to judge on Linux (CheckNewDirBelow).
func checkMadeDir(dir *trust.Handle, fd int) error { return nil }

// copyExposed: a 0600 backup's POSIX ACL is masked by its group bits (none),
// so no named entry reaches it; a backup is reused as before.
func copyExposed(dir *trust.Handle, name string, info trust.Info) bool { return false }

// aclFlags is ReadFile's look at the file's access ACL and its directory's
// default ACL, as before 2d-macos-acl2.
func aclFlags(dir *trust.Handle, name string, fd int, info trust.Info) (acl, dacl bool, why string, err error) {
	if acl, err = trust.HasACL(fd); err != nil {
		return false, false, "", refusal(dir, name, "its ACL cannot be read", err)
	}
	if dacl, err = trust.HasDefaultACL(dir.Fd()); err != nil {
		return false, false, "", refusal(dir, name, "its parent directory's default ACL cannot be read", err)
	}
	return acl, dacl, "", nil
}

// PassesOn: a directory passes no entry past a new file's mode on Linux
// (checkNewFile), so there is never a directory to list (MAC2-1).
func PassesOn(dir *trust.Handle) bool { return false }

// MadeDirsWayOut: nothing to say on Linux (PassesOn).
func MadeDirsWayOut(dirs []string) string { return "" }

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
