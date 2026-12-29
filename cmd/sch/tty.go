//go:build linux || darwin || windows

package main

import (
	"io"
	"os"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// isDevice reports whether r is a character device: a terminal, or one such
// as /dev/null or /dev/zero (PL2-1). A command that reads all of its input
// from standard input before it starts (root-apply's options, apply --plan
// -) refuses one there: no one types that input, and while such a read
// waits, the stop signals the command catches only cancel a run that has no
// step in progress, so ^C, ^\ and ^Z would do nothing until ^D; no other
// device holds that input either. It asks fstat, not the terminal: the root
// product makes no ioctl (tests/privsep/check).
func isDevice(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFCHR
}
