//go:build linux || darwin

package proc

import (
	"fmt"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// ResetLimits makes the resource limits (ulimit) a root sch that may write
// inherits from its caller unable to stop it part way, or refuses: sudo
// passes the caller's limits on, and a file size limit (review 2d-product-1,
// P2D1-1) or an open file limit (review 2d-product2-1, P2D2-1) made root
// replace files and then fail before it wrote its record. It is called
// before anything is written. On Linux its only syscall is prlimit64 on
// itself, to read a limit (getLimit) as to set one: unix.Getrlimit is the
// getrlimit syscall there, which the root syscall set does not have.
//
//   - RLIMIT_CORE is set to 0: a process that reads root-only files never
//     dumps a core.
//   - Each limit in needs (limits_linux.go, limits_darwin.go) is raised to at
//     least what root needs: no limit at all for the file size, CPU time,
//     real-time CPU time (Linux), address space and data limits, and a floor
//     for the open file and stack limits. Where it cannot be (a hard limit
//     the caller lowered, and sch is not root of the initial user namespace,
//     the only root that may raise one), sch refuses.
//   - RLIMIT_NPROC is raised to no limit where it can be, and is not
//     refused: the kernel does not hold root of the initial user namespace
//     to it (copy_process), and in a user namespace it counts every process
//     of root's uid outside the namespace too, so no floor could be checked.
//   - SIGXFSZ is ignored, so a write past a limit fails rather than kills (Go
//     already does not die of it; this makes it ours, not the runtime's).
//
// The other limits cannot stop it: RLIMIT_RSS, RLIMIT_LOCKS and (for the
// signals Go sends itself) RLIMIT_SIGPENDING are not enforced, and sch uses
// neither locked memory, message queues, nice values nor real-time priority.
// What is not a resource limit can still stop the process part way, as a
// crash or a power loss would: a control group the caller set up (memory.max,
// pids.max, cgroup.kill). A root run stopped between writing a file and
// writing its record leaves that file out of the record.
func ResetLimits() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("the core dump limit cannot be set to 0: %v", err)
	}
	for _, n := range needs {
		if err := n.raise(); err != nil {
			return err
		}
	}
	_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})
	signal.Ignore(syscall.SIGXFSZ)
	return nil
}

// need is one inherited limit that could stop a root sch part way, and what
// root needs of it.
type need struct {
	res   int
	floor uint64 // the least root needs; unix.RLIM_INFINITY: no limit at all
	what  string // the limit, as the refusal names it
	risk  string // what it could do part way
}

// raise sets both of n's limits to the hard limit or the floor, whichever is
// higher. Where the hard limit cannot be raised (or not that far, as macOS's
// open file limit, which takes no more than kern.maxfilesperproc), a soft
// limit at or above the floor is enough, raised to the floor if it is lower.
func (n need) raise() error {
	var cur unix.Rlimit
	if err := getLimit(n.res, &cur); err != nil {
		return fmt.Errorf("%s cannot be read: %v", n.what, err)
	}
	want := max(cur.Max, n.floor)
	if cur.Cur == want && cur.Max == want {
		return nil
	}
	if unix.Setrlimit(n.res, &unix.Rlimit{Cur: want, Max: want}) == nil {
		return nil
	}
	if cur.Max >= n.floor {
		if cur.Cur >= n.floor || unix.Setrlimit(n.res, &unix.Rlimit{Cur: n.floor, Max: cur.Max}) == nil {
			return nil
		}
	}
	to := ""
	if n.floor != unix.RLIM_INFINITY {
		to = fmt.Sprintf(" to %d", n.floor)
	}
	return fmt.Errorf("%s is set that root cannot raise%s, so %s; run sch without that limit", n.what, to, n.risk)
}

const (
	riskWrite  = "a write could fail part way"
	riskKill   = "the kernel could kill it part way"
	riskMemory = "memory it needs could be refused part way"
	riskOpen   = "opening a file could fail part way"
	riskStack  = "its stack could overflow part way"

	// openFloor is the open file limit root needs at least: the usual soft
	// default. A root run holds fewer than 20 descriptors at once (P2D2-1:
	// root-apply completed at a limit of 15, root-remove at 12).
	openFloor = 1024
	// stackFloor is the stack size limit root needs at least: the usual soft
	// default, far above the 64 KiB the Go runtime takes of the main
	// thread's stack.
	stackFloor = 8 << 20
)
