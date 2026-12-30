package safefs

import (
	"errors"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// errNoExclusiveRename does not occur: every file system of Windows can
// rename without replacing.
var errNoExclusiveRename = errors.New("this filesystem cannot rename without replacing")

func renameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	return unix.RenameNoReplace(olddirfd, oldname, newdirfd, newname)
}

// OnWSL1 is for Linux.
func OnWSL1() bool { return false }
