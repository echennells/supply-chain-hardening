//go:build linux || darwin

package main

import (
	"os"
	"syscall"
)

// inherited are the signals that root ignores (startStops).
var inherited = []os.Signal{syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE}

func ttouToDefault() error { return sigDefault(syscall.SIGTTOU) }
