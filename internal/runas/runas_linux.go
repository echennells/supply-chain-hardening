//go:build linux

package runas

import "syscall"

// selfExe is the binary to re-execute. /proc/self/exe names the running
// binary's own inode, so a path someone replaced since start does not matter.
// A variable so tests can substitute.
var selfExe = func() (string, error) { return "/proc/self/exe", nil }

func sysProcAttr(c Cred) *syscall.SysProcAttr {
	groups := append([]uint32{}, c.Groups...) // empty, not nil: setgroups(0) drops root's groups
	return &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: c.UID, Gid: c.GID, Groups: groups},
		Pdeathsig:  syscall.SIGKILL, // the child does not outlive root's process
	}
}
