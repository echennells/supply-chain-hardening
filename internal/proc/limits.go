//go:build linux || darwin

package proc

import (
	"errors"
	"fmt"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// ResetLimits gives a root sch that may write the resource limits it
// depends on, whatever its caller set (review 2d-product-1, P2D1-1): sudo
// passes the caller's limits on, and a file size limit made root's writes
// fail half way through. It is called before anything is written, and only
// sets limits (no read: root's syscall set gains nothing but prlimit64 on
// itself).
//
//   - RLIMIT_CORE is 0: a process that reads root-only files never dumps
//     a core.
//   - RLIMIT_FSIZE is raised to no limit. Where it cannot be (a hard limit
//     the caller lowered; only root in the initial user namespace may raise
//     one), sch refuses: a write could fail part way.
//   - RLIMIT_CPU, RLIMIT_AS, RLIMIT_DATA and RLIMIT_NPROC are raised to no
//     limit where they can be. One that stays can only stop the process, as
//     a crash would, and the record is written so that a crash leaves remove
//     right or refusing with its way out.
//   - SIGXFSZ is ignored, so a write past a limit fails rather than kills (Go
//     already does not die of it; this makes it ours, not the runtime's).
//
// The rest of what a process inherits needs nothing here: descriptors are
// marked close-on-exec (SanitizeFDs) and 0-2 are opened by the Go runtime when
// closed; the working directory is changed to /; the environment is never
// read; every file is created 0600 or 0700 and then given its mode, so the
// umask does not matter; a blocked signal cannot stop the process, and Go
// installs its own handlers for the rest.
func ResetLimits() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("the core dump limit cannot be set to 0: %v", err)
	}
	unlimited := &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}
	if unix.Setrlimit(unix.RLIMIT_FSIZE, unlimited) != nil {
		return errors.New("a file size limit (ulimit -f) is set that root cannot raise, so a write could fail part way; run sch without that limit")
	}
	for _, res := range []int{unix.RLIMIT_CPU, unix.RLIMIT_AS, unix.RLIMIT_DATA, unix.RLIMIT_NPROC} {
		_ = unix.Setrlimit(res, unlimited)
	}
	signal.Ignore(syscall.SIGXFSZ)
	return nil
}
