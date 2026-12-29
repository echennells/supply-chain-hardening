package safefs

import (
	"github.com/echennells/supply-chain-hardening/internal/trust"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// A new file gets the access list of its folder, or one for the account alone
// where that would let others do more than its mode (sys.newEntry). So there
// is nothing to refuse here, as on Linux.

func checkNewFile(dir *trust.Handle, fd int, perm uint32) (string, error) { return "", nil }

func checkNewIn(dir *trust.Handle, perm uint32) error { return nil }

func NewFilesInherit() bool { return false }

func CheckNewBelow(dir *trust.Handle, levels int, perm uint32) error { return nil }

func CheckNewDirBelow(dir *trust.Handle, levels int) error { return nil }

func checkMadeDir(dir *trust.Handle, fd int) error { return nil }

func copyExposed(dir *trust.Handle, name string, info trust.Info) bool { return false }

func aclFlags(dir *trust.Handle, name string, fd int, info trust.Info) (acl, dacl bool, why string, err error) {
	return false, false, "", nil
}

func PassesOn(dir *trust.Handle) bool { return false }

func MadeDirsWayOut(dirs []string) string { return "" }

// keepRights gives the new file fd the access list that a person gave name,
// which it is to replace.
func keepRights(dir *trust.Handle, name string, fd int) error {
	return unix.KeepRights(dir.Fd(), name, fd)
}

// modeOK: an access list that gives others less than the mode is fine.
func modeOK(have, want uint32) bool { return have&0o077&^want == 0 }

// copyTime is the time in the name of a copy. A name on Windows has no colon.
const copyTime = "2006-01-02@15-04-05"
