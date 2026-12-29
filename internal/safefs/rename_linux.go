//go:build linux

package safefs

import (
	"errors"
	"fmt"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// errNoExclusiveRename marks a filesystem or kernel that cannot rename
// without replacing.
var errNoExclusiveRename = errors.New("this filesystem or kernel cannot rename without replacing (renameat2 RENAME_NOREPLACE)")

// renameNoReplace renames without replacing an existing destination
// (renameat2 RENAME_NOREPLACE, Linux 3.15+). A filesystem that cannot do it is
// refused, never worked around with a replacing rename.
func renameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	err := unix.Renameat2(olddirfd, oldname, newdirfd, newname, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		return fmt.Errorf("%w: %w", errNoExclusiveRename, err)
	}
	return err
}

// CanRename is an error where the kernel has no renameat2 at all, as in WSL 1
// (MEASURED with WSL 3.0.5), so that sch says so before it does anything. The
// empty names are none that the kernel could rename.
func CanRename(dir *trust.Handle) error {
	if err := renameNoReplace(dir.Fd(), "", dir.Fd(), ""); errors.Is(err, unix.ENOSYS) {
		return err
	}
	return nil
}
