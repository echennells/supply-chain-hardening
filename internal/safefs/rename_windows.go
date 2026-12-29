package safefs

import (
	"errors"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// errNoExclusiveRename does not occur: every file system of Windows can
// rename without replacing.
var errNoExclusiveRename = errors.New("this filesystem cannot rename without replacing")

func renameNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	return unix.RenameNoReplace(olddirfd, oldname, newdirfd, newname)
}

// CanRename is for WSL 1: every kernel here has the call.
func CanRename(dir *trust.Handle) error { return nil }
