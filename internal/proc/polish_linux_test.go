//go:build linux

package proc

// Control for review 2d-cleanup-1, CLN1-3 (a user namespace is Linux's).

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

// TestHelperCLN1_3 runs in a new user namespace, as its root, which cannot
// raise a hard limit (it has no capability in the initial namespace): it
// sets its process limit to SCH_CLN13_N, soft and hard, and calls
// ResetLimits.
func TestHelperCLN1_3(t *testing.T) {
	n, err := strconv.ParseUint(os.Getenv("SCH_CLN13_N"), 10, 64)
	if err != nil {
		t.Skip("helper: runs only in RunInUserNamespace's child")
	}
	if err := unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: n, Max: n}); err != nil {
		fmt.Println("CANNOT SET:", err)
		return
	}
	// CONTROL: this root cannot raise its hard limit back.
	if unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: n + 1, Max: n + 1}) == nil {
		fmt.Println("CONTROL FAILED: the hard limit could be raised")
		return
	}
	var r limitsReport
	if err := ResetLimits(); err != nil {
		r.Err = err.Error()
	}
	var cur unix.Rlimit
	unix.Getrlimit(unix.RLIMIT_NPROC, &cur)
	r.Cur, r.Max = cur.Cur, cur.Max
	b, _ := json.Marshal(r)
	fmt.Println("LIMITS " + string(b))
}

// CLN1-3: root of a user namespace (a rootless container, or an unprivileged
// LXC whose root is a subordinate uid) is held to its process limit, and on
// 50e5a8c ResetLimits ignored the failed raise and kept any limit: under one
// of about 6 to 19, root died of "fatal error: newosproc" with a goroutine
// dump (review e2e/nproc2-4.out). A hard limit under the floor is now
// refused, naming it; one at or above it is kept, with the soft limit raised
// to it.
func TestCLN1_3ProcessLimitInAUserNamespaceRaisedOrRefused(t *testing.T) {
	testfs.RequireRoot(t)
	for _, n := range []uint64{24, 48, procFloor - 1, procFloor, 256} {
		t.Run(strconv.FormatUint(n, 10), func(t *testing.T) {
			out, err := testfs.RunInUserNamespace(t, "TestHelperCLN1_3", "SCH_CLN13_N="+strconv.FormatUint(n, 10))
			_, j, ok := strings.Cut(out, "LIMITS ")
			j, _, _ = strings.Cut(j, "\n")
			var r limitsReport
			if err != nil || !ok || json.Unmarshal([]byte(j), &r) != nil {
				t.Fatalf("child: %v\n%s", err, out)
			}
			want := "a process limit (ulimit -u) is set that root cannot raise to 64"
			switch {
			case n < procFloor && !strings.Contains(r.Err, want):
				t.Fatalf("a process limit of %d in a user namespace: ResetLimits returned %q and left %d:%d; want %q", n, r.Err, r.Cur, r.Max, want)
			case n >= procFloor && (r.Err != "" || r.Cur != n || r.Max != n):
				t.Fatalf("a process limit of %d in a user namespace: ResetLimits returned %q and left %d:%d; want no error and %d:%d", n, r.Err, r.Cur, r.Max, n, n)
			}
		})
	}
}
