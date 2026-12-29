//go:build darwin

package safefs

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// errNoExclusiveRename marks a filesystem that cannot rename without
// replacing.
var errNoExclusiveRename = errors.New("this filesystem cannot rename without replacing (renameatx_np RENAME_EXCL)")

// renameNoReplace renames without replacing an existing destination
// (renameatx_np RENAME_EXCL, macOS 10.12+; APFS and HFS+ support it). A
// filesystem that cannot do it is refused, never worked around with a
// replacing rename.
func renameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	err := unix.RenameatxNp(olddirfd, oldname, newdirfd, newname, unix.RENAME_EXCL)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP) {
		return fmt.Errorf("%w: %w", errNoExclusiveRename, err)
	}
	return err
}

// OnWSL1 is for Linux.
func OnWSL1() bool { return false }
