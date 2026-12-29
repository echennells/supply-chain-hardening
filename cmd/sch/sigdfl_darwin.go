package main

import (
	"syscall"
	"unsafe"
)

// sigDefault puts sig back to SIG_DFL with the sigaction system call itself
// (PL2-8: os/signal.Reset does not undo signal.Ignore in Go 1.25.14,
// MEASURED on Linux), trapped by number as freadlink is (internal/trust).
// xnu's struct __sigaction is a handler, a trampoline, a mask and flags; all
// zero is SIG_DFL with no flags and nothing masked.
func sigDefault(sig syscall.Signal) error {
	var sa struct {
		handler, tramp uintptr
		mask           uint32
		flags          int32
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&sa)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}
