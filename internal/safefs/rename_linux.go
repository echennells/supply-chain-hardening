//go:build linux

package safefs

import (
	"errors"
	"fmt"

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
