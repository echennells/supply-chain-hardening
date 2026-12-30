//go:build linux

package safefs

import (
	"errors"
	"fmt"
	"strings"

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

// OnWSL1 reports WSL 1, whose kernel has no renameat2 at all (MEASURED with WSL
// 3.0.5), so that sch says so before it does anything. The name of the kernel
// tells it: root makes no call that would change a file only to see it fail.
func OnWSL1() bool {
	var u unix.Utsname
	return unix.Uname(&u) == nil && wsl1(unix.ByteSliceToString(u.Release[:]))
}

// wsl1: 4.4.0-26100-Microsoft is WSL 1, 6.18.58.1-microsoft-standard-WSL2 is not.
func wsl1(release string) bool { return strings.HasSuffix(release, "-Microsoft") }
