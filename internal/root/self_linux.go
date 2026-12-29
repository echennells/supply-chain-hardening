//go:build linux

package root

import (
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// runningExe is the inode of the binary this process runs.
func runningExe() (trust.Info, error) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/exe", &st); err != nil {
		return trust.Info{}, err
	}
	return trust.StatInfo(&st), nil
}
