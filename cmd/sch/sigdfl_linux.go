package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sigDefault puts sig back to SIG_DFL with rt_sigaction itself (PL2-8:
// os/signal.Reset does not undo signal.Ignore in Go 1.25.14, MEASURED). The
// kernel's struct sigaction is a handler, flags, a restorer and a mask on
// amd64 and arm64; all zero is SIG_DFL with no flags and nothing masked.
func sigDefault(sig syscall.Signal) error {
	var sa [4]uint64
	_, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&sa)), 0, 8, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
