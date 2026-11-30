//go:build darwin

package runas

import (
	"os"
	"syscall"
)

// selfExe is the binary to re-execute. macOS has no /proc/self/exe; the kernel
// reports the path this process was started from. The child runs with the
// user's privileges only, so a binary swapped there gains nothing over the
// user. A variable so tests can substitute.
var selfExe = os.Executable

func sysProcAttr(c Cred) *syscall.SysProcAttr {
	groups := append([]uint32{}, c.Groups...) // empty, not nil: setgroups(0) drops root's groups
	return &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: c.UID, Gid: c.GID, Groups: groups},
	}
}
