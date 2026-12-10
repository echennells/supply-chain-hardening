//go:build linux || darwin

package proc

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// limitCase is one inherited resource limit as a caller could set it before
// sudo, and what root needs of it. The table is the test's own (limitCases,
// per OS), not the product's needs list, so a limit dropped from that list
// fails here.
type limitCase struct {
	name  string
	res   int
	floor uint64 // unix.RLIM_INFINITY: no limit at all
	what  string // the refusal names it so
	// low is a hard limit below the floor that leaves this test process
	// itself working.
	low uint64
}

// lim parses a limit argument: "inf", "max" (the current hard limit), or a
// number.
func lim(s string, curMax uint64) uint64 {
	switch s {
	case "inf":
		return unix.RLIM_INFINITY
	case "max":
		return curMax
	}
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

type limitsReport struct {
	SetErr   string
	Err      string
	Cur, Max uint64
}

// TestHelperLimits is the child: it sets resource args[0] to args[1]:args[2],
// as a caller could before sudo, runs ResetLimits, and reports its error and
// the limit afterwards.
func TestHelperLimits(t *testing.T) {
	a := helperArgs("limits")
	if a == nil {
		t.Skip("helper")
	}
	res, _ := strconv.Atoi(a[0])
	var r limitsReport
	var cur unix.Rlimit
	unix.Getrlimit(res, &cur)
	if err := unix.Setrlimit(res, &unix.Rlimit{Cur: lim(a[1], cur.Max), Max: lim(a[2], cur.Max)}); err != nil {
		r.SetErr = err.Error()
	} else {
		if err := ResetLimits(); err != nil {
			r.Err = err.Error()
		}
		unix.Getrlimit(res, &cur)
		r.Cur, r.Max = cur.Cur, cur.Max
	}
	b, _ := json.Marshal(r)
	fmt.Println("LIMITS " + string(b))
}

func runLimitsChild(t *testing.T, res int, soft, hard string) limitsReport {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(exe, "-test.run=^TestHelperLimits$", "-test.count=1", "--", "limits", strconv.Itoa(res), soft, hard).CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if j, ok := strings.CutPrefix(l, "LIMITS "); ok {
			var r limitsReport
			if err := json.Unmarshal([]byte(j), &r); err != nil {
				t.Fatalf("child report %q: %v", j, err)
			}
			if r.SetErr != "" {
				t.Fatalf("child could not set the limit %s:%s: %s", soft, hard, r.SetErr)
			}
			return r
		}
	}
	t.Fatalf("child printed no report:\n%s", out)
	return limitsReport{}
}

// P2D2-1: a caller (before sudo) lowers the hard limit of a resource that can
// stop root part way. Root either raises it to what it needs (root of the
// initial user namespace may) or refuses before it writes anything, naming
// the limit. The child cannot raise a lowered hard limit when it is not root
// or is root of another user namespace (a rootless container), so there this
// tests the refusal; as real root it tests the raise. On 2aae22e the open
// file, CPU time, real-time CPU time, address space, data and stack limits
// were neither refused nor (as anyone but real root) raised.
func TestResetLimitsRefusesALoweredHardLimitItCannotRaise(t *testing.T) {
	for _, c := range limitCases {
		t.Run(c.name, func(t *testing.T) {
			low := strconv.FormatUint(c.low, 10)
			r := runLimitsChild(t, c.res, low, low)
			switch {
			case r.Err == "" && r.Cur >= c.floor && r.Max >= c.floor:
				t.Logf("raised to %d:%d (this root may raise a hard limit)", r.Cur, r.Max)
			case strings.HasPrefix(r.Err, c.what+" is set that root cannot raise") && strings.Contains(r.Err, "run sch without that limit"):
			default:
				t.Fatalf("hard limit %s lowered to %d: ResetLimits returned %q and left %d:%d; want it raised to at least %d or refused naming %q",
					c.name, c.low, r.Err, r.Cur, r.Max, c.floor, c.what)
			}
		})
	}
}

// P2D2-1: a soft limit lowered under a hard limit that is high enough is
// raised: nothing is refused, and the soft limit ends at least at the floor.
// (On 2aae22e the open file and stack limits stayed lowered.)
func TestResetLimitsRaisesALoweredSoftLimit(t *testing.T) {
	for _, c := range limitCases {
		t.Run(c.name, func(t *testing.T) {
			var cur unix.Rlimit
			if err := unix.Getrlimit(c.res, &cur); err != nil {
				t.Fatal(err)
			}
			if cur.Max < c.floor {
				t.Skipf("this process's hard limit %d is below the floor %d", cur.Max, c.floor)
			}
			soft := strconv.FormatUint(min(c.low, cur.Max), 10)
			r := runLimitsChild(t, c.res, soft, "max")
			if r.Err != "" || r.Cur < c.floor {
				t.Fatalf("soft limit %s lowered to %s under hard %d: ResetLimits returned %q and left %d:%d; want no error and at least %d",
					c.name, soft, cur.Max, r.Err, r.Cur, r.Max, c.floor)
			}
		})
	}
}

// The process limit is never refused: root of the initial user namespace is
// not held to it, and in a rootless container its hard limit is finite and
// shared with every process of root's uid outside, so refusing it would
// refuse every such container. A finite hard limit passes.
func TestResetLimitsDoesNotRefuseAFiniteProcessLimit(t *testing.T) {
	var cur unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &cur); err != nil {
		t.Fatal(err)
	}
	n := strconv.FormatUint(min(cur.Max, 1<<20), 10)
	if r := runLimitsChild(t, unix.RLIMIT_NPROC, n, n); r.Err != "" {
		t.Fatalf("a finite process limit %s: ResetLimits refused: %s", n, r.Err)
	}
}
