//go:build linux

package proc

import "golang.org/x/sys/unix"

// needs: the limits ResetLimits raises or refuses on Linux (limits.go).
// RLIMIT_RTTIME kills a real-time scheduled process (a caller may run sudo
// under SCHED_FIFO) that runs that long without blocking.
var needs = []need{
	{unix.RLIMIT_FSIZE, unix.RLIM_INFINITY, "a file size limit (ulimit -f)", riskWrite},
	{unix.RLIMIT_NOFILE, openFloor, "an open file limit (ulimit -n)", riskOpen},
	{unix.RLIMIT_CPU, unix.RLIM_INFINITY, "a CPU time limit (ulimit -t)", riskKill},
	{unix.RLIMIT_RTTIME, unix.RLIM_INFINITY, "a real-time CPU time limit (ulimit -R)", riskKill},
	{unix.RLIMIT_AS, unix.RLIM_INFINITY, "an address space limit (ulimit -v)", riskMemory},
	{unix.RLIMIT_DATA, unix.RLIM_INFINITY, "a data size limit (ulimit -d)", riskMemory},
	{unix.RLIMIT_STACK, stackFloor, "a stack size limit (ulimit -s)", riskStack},
}

// getLimit reads a limit of this process as prlimit64 on itself, the call
// Setrlimit makes, so root's syscall set gains no getrlimit (the privsep
// harness's v3 root allowlist).
func getLimit(res int, l *unix.Rlimit) error { return unix.Prlimit(0, res, nil, l) }
