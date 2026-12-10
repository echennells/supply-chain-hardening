//go:build linux

package proc

import "golang.org/x/sys/unix"

// limitCases: every inherited limit that can stop a root sch part way on
// Linux (P2D1-1, P2D2-1). A low of 1<<62 is finite, so root without the right
// cannot raise it back to no limit, and far above anything this process uses.
var limitCases = []limitCase{
	{"file size", unix.RLIMIT_FSIZE, unix.RLIM_INFINITY, "a file size limit (ulimit -f)", 1 << 62},
	{"open files", unix.RLIMIT_NOFILE, 1024, "an open file limit (ulimit -n)", 512},
	{"cpu time", unix.RLIMIT_CPU, unix.RLIM_INFINITY, "a CPU time limit (ulimit -t)", 1 << 40},
	{"real-time cpu time", unix.RLIMIT_RTTIME, unix.RLIM_INFINITY, "a real-time CPU time limit (ulimit -R)", 1 << 62},
	{"address space", unix.RLIMIT_AS, unix.RLIM_INFINITY, "an address space limit (ulimit -v)", 1 << 62},
	{"data", unix.RLIMIT_DATA, unix.RLIM_INFINITY, "a data size limit (ulimit -d)", 1 << 62},
	{"stack", unix.RLIMIT_STACK, 8 << 20, "a stack size limit (ulimit -s)", 4 << 20},
}
