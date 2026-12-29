//go:build darwin

package proc

import "golang.org/x/sys/unix"

// needs: the limits ResetLimits raises or refuses on macOS (limits.go).
// macOS has no RLIMIT_RTTIME; its stack limit tops out at 64 MiB and its open
// file limit at kern.maxfilesperproc, both above the floors.
var needs = []need{
	{unix.RLIMIT_FSIZE, unix.RLIM_INFINITY, "a file size limit (ulimit -f)", riskWrite},
	{unix.RLIMIT_NOFILE, openFloor, "an open file limit (ulimit -n)", riskOpen},
	{unix.RLIMIT_CPU, unix.RLIM_INFINITY, "a CPU time limit (ulimit -t)", riskKill},
	{unix.RLIMIT_AS, unix.RLIM_INFINITY, "an address space limit (ulimit -v)", riskMemory},
	{unix.RLIMIT_DATA, unix.RLIM_INFINITY, "a data size limit (ulimit -d)", riskMemory},
	{unix.RLIMIT_STACK, stackFloor, "a stack size limit (ulimit -s)", riskStack},
}

// getLimit reads a limit of this process (macOS has no prlimit).
func getLimit(res int, l *unix.Rlimit) error { return unix.Getrlimit(res, l) }
