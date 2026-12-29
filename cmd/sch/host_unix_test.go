//go:build linux || darwin

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func printFD3() {
	fl, err := unix.FcntlInt(3, unix.F_GETFD, 0)
	fmt.Printf("FD3 cloexec=%v err=%v\n", fl&unix.FD_CLOEXEC != 0, err)
}
