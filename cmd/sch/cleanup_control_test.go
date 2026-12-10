//go:build linux

package main

// Controls for review 2d-product2-1 (P2D2-1, P2D2-2, P2D2-3, P2D2-6), through
// the command. Each fails on 2aae22e and passes after the fix.

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// TestHelperCleanupLimit runs sch args[4] (root-apply with options args[1] on
// stdin, or root-remove) in this process as root on the tree args[0], after
// setting its own resource limit args[2] to args[3] for both soft and hard,
// as a caller could before sudo.
func TestHelperCleanupLimit(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, opts, cmd := args[0], args[1], args[4]
	res, _ := strconv.Atoi(args[2])
	n, _ := strconv.ParseUint(args[3], 10, 64)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(treeRoot) }
	selfExe = func() (*trust.Handle, error) {
		r, err := trust.Open(treeRoot)
		if err != nil {
			return nil, err
		}
		return r.OpenExec("/usr/local/bin/sch", trust.Root())
	}
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	homeOf = func(int) (homes, error) { return homes{dir: "/root", jvm: "/root"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	if err := unix.Setrlimit(res, &unix.Rlimit{Cur: n, Max: n}); err != nil {
		fmt.Println("CANNOT SET:", err)
		return
	}
	code, out, errs := runSch(opts, "sch", cmd)
	var l unix.Rlimit
	unix.Getrlimit(res, &l)
	fmt.Printf("EXIT %d\n%s%sLIMIT %d %d\n", code, out, errs, l.Cur, l.Max)
}

// cleanupRaised: the child's run ended with its limit at least floor, soft
// and hard, so a run that completed did so because root raised it.
func cleanupRaised(out string, floor uint64) bool {
	_, rest, ok := strings.Cut(out, "\nLIMIT ")
	var soft, hard uint64
	if n, _ := fmt.Sscanf(rest, "%d %d", &soft, &hard); !ok || n != 2 {
		return false
	}
	return soft >= floor && hard >= floor
}

func cleanupLimitChild(t *testing.T, tr *testfs.Tree, cmd, opts string, res, n int) string {
	t.Helper()
	out, _ := testfs.RunAs(t, 0, 0, "TestHelperCleanupLimit", tr.Path("/"), opts, strconv.Itoa(res), strconv.Itoa(n), cmd)
	return out
}

// P2D2-1: a low hard open file limit, which sudo passes on, made root-apply
// replace /etc/pip.conf (after its 0600 copy) and then fail before it wrote
// its record; remove then had nothing to restore it from. On 2aae22e, a limit
// of 12, 13 or 14 here changes files and leaves no record, or a record of
// only some of the steps. Now root raises the limit (root of the initial user
// namespace may) and the run completes, or it refuses before anything is
// written. A run that completes counts only if it ended with the limit
// raised. The sweep covers every limit at which 2aae22e started root-apply in
// this fixture (below 11 the test child itself cannot run it).
func TestP2D2_1OpenFileLimitRefusedBeforeAnyWrite(t *testing.T) {
	testfs.RequireRoot(t)
	for n := 11; n <= 24; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			tr := fakeHost(t)
			tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
			snap := tr.Snapshot()
			out := cleanupLimitChild(t, tr, "root-apply", p2d2Opts(48), unix.RLIMIT_NOFILE, n)
			pip, _ := tr.Read("/etc/pip.conf")
			switch {
			case strings.Contains(out, "\nEXIT 0\n") || strings.HasPrefix(out, "EXIT 0\n"):
				if pip == p2d2Orig || !tr.Exists(p2d2RecPath) || !tr.Exists(p2d2Priv) || !cleanupRaised(out, 1024) {
					t.Fatalf("root-apply under an open file limit of %d says it completed, but pip.conf replaced=%v record=%v limit raised to 1024=%v:\n%s",
						n, pip != p2d2Orig, tr.Exists(p2d2RecPath), cleanupRaised(out, 1024), out)
				}
				t.Logf("%d: this root raised the hard limit (CAP_SYS_RESOURCE) and completed", n)
			case strings.Contains(out, "EXIT 1") && strings.Contains(out, "an open file limit (ulimit -n) is set that root cannot raise to 1024") &&
				strings.Contains(out, "nothing was changed"):
				tr.SameSnapshot(snap)
			default:
				t.Fatalf("root-apply under a hard open file limit of %d: neither completed nor refused before writing:\n%s", n, out)
			}
		})
	}
}

// P2D2-1: root-remove under the same limit refuses before anything too (or
// completes, where root raises it). On 2aae22e it failed at the record at 11
// and was safe only by the order of its steps.
func TestP2D2_1OpenFileLimitRootRemove(t *testing.T) {
	testfs.RequireRoot(t)
	for n := 11; n <= 16; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			tr := fakeHost(t)
			tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
			p2d2RootApply(t, tr, p2d2Opts(48))
			snap := tr.Snapshot()
			out := cleanupLimitChild(t, tr, "root-remove", "", unix.RLIMIT_NOFILE, n)
			switch {
			case strings.HasPrefix(out, "EXIT 0\n") || strings.Contains(out, "\nEXIT 0\n"):
				if pip, _ := tr.Read("/etc/pip.conf"); pip != p2d2Orig || tr.Exists(p2d2RecPath) || !cleanupRaised(out, 1024) {
					t.Fatalf("root-remove under an open file limit of %d says it completed (limit raised to 1024=%v):\n%s", n, cleanupRaised(out, 1024), out)
				}
			case strings.Contains(out, "EXIT 1") && strings.Contains(out, "an open file limit (ulimit -n) is set that root cannot raise to 1024"):
				tr.SameSnapshot(snap)
			default:
				t.Fatalf("root-remove under a hard open file limit of %d:\n%s", n, out)
			}
		})
	}
}

// P2D2-2: sch root-remove --forget dropped any entry, a healthy one too. The
// file kept sch's content unrecorded, the admin's next apply recorded it as
// there before sch, and the next remove left it, with the original orphaned
// in its 0600 copy. --forget drops only an entry remove refuses; a healthy
// one is handled as usual, as a remove without --forget would (CLN1-2: since
// a refusal only the real step meets must be forgettable, the real step runs;
// on 50e5a8c it was refused, "--forget is the way out of a refusal only"). A
// dry run says it would restore the file, and what --forget would do if the
// step were refused when it runs. On 2aae22e the forget said "forgotten",
// and the last remove left sch's content.
func TestP2D2_2ForgetOfAHealthyRootEntryIsHandledAsUsual(t *testing.T) {
	testfs.RequireRoot(t)
	const pip = "/etc/pip.conf"
	tr := fakeHost(t)
	tr.File(pip, p2d2Orig, 0, 0, 0o640)
	p2d2RootApply(t, tr, p2d2Opts(48))
	written, _ := tr.Read(pip)
	copies := p2d2Copies(tr, pip)
	if written == p2d2Orig || len(copies) != 1 {
		t.Fatalf("setup: apply did not replace %s after one copy: %v", pip, copies)
	}

	snap := tr.Snapshot()
	code, out := p2d2RootRemove(t, "--dry-run", "--forget="+pip)
	if line := p2d2Line(out, pip); code != 0 || !strings.HasPrefix(line, "would restore") || !strings.HasSuffix(line, "; "+root.ForgetIfRefused) {
		t.Fatalf("P2D2-2: root-remove --dry-run --forget of a healthy entry: code %d, %q\n%s", code, line, out)
	}
	tr.SameSnapshot(snap)

	code, out = p2d2RootRemove(t, "--forget="+pip)
	line := p2d2Line(out, pip)
	if code != 0 || !strings.HasPrefix(line, "restored") || !strings.HasSuffix(line, "; "+root.ForgetNotNeeded) {
		t.Fatalf("P2D2-2: root-remove --forget of a healthy entry: code %d, %q\n%s", code, line, out)
	}
	if got, _ := tr.Read(pip); got != p2d2Orig {
		t.Fatalf("P2D2-2: after remove --forget, %s is %q, not the original", pip, got)
	}
	if got := p2d2Copies(tr, pip); len(got) != 0 {
		t.Fatalf("P2D2-2: the copy is still there: %v", got)
	}
	if rec, ok := tr.Read(p2d2RecPath); ok && strings.Contains(rec, `"`+pip+`"`) {
		t.Fatalf("P2D2-2: %s is still in root's record:\n%s", pip, rec)
	}

	// The admin's next apply and remove (review P2D2-2, F5).
	p2d2RootApply(t, tr, p2d2Opts(48))
	if code, out = p2d2RootRemove(t); code != 0 {
		t.Fatalf("remove after the forget and an apply: code %d\n%s", code, out)
	}
	if got, _ := tr.Read(pip); got != p2d2Orig {
		t.Fatalf("P2D2-2: after the forget, an apply and a remove, %s is %q, not the original", pip, got)
	}
}

// P2D2-2, the caller's half: the same rule for the caller's own record.
func TestP2D2_2ForgetOfAHealthyUserEntryIsHandledAsUsual(t *testing.T) {
	const pip = "/home/u/.config/pip/pip.conf"
	tr := xr1UserHost(t)
	p2d2UserApply(t, tr)
	if !tr.Exists(pip) {
		t.Fatalf("setup: apply wrote no %s", pip)
	}
	snap := tr.Snapshot()
	out := xr1RunUser(t, tr, "remove", "--home-only", "--dry-run", "--forget="+pip)
	if line := p2d2Line(out, pip); !strings.Contains(out, "EXIT 0") || !strings.HasPrefix(line, "would remove") ||
		!strings.HasSuffix(line, root.ForgetIfRefused) {
		t.Fatalf("P2D2-2: remove --dry-run --forget of a healthy entry of yours: %q\n%s", line, out)
	}
	tr.SameSnapshot(snap)
	out = xr1RunUser(t, tr, "remove", "--home-only", "--forget="+pip)
	if line := p2d2Line(out, pip); !strings.Contains(out, "EXIT 0") || !strings.HasPrefix(line, "removed") ||
		!strings.HasSuffix(line, root.ForgetNotNeeded) {
		t.Fatalf("P2D2-2: remove --forget of a healthy entry of yours: %q\n%s", line, out)
	}
	if tr.Exists(pip) {
		t.Fatalf("P2D2-2: remove --forget left %s, which sch made", pip)
	}
	if rec, ok := tr.Read(xr1UserRec); ok && strings.Contains(rec, `"`+pip+`"`) {
		t.Fatalf("P2D2-2: %s is still in your record", pip)
	}
}

// P2D2-3: a --forget path in root's record was refused as "in neither root's
// record nor yours" when root's half was not asked (--home-only) or did not
// read its record. It now says which record was not read. The words stay
// where they are true.
func TestP2D2_3ForgetMessageSaysWhichRecordWasRead(t *testing.T) {
	const pip = "/etc/pip.conf"
	tr := xr1UserHost(t)
	tr.File(pip, p2d2Orig, 0, 0, 0o640)
	p2d2RootApply(t, tr, p2d2Opts(48))
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"remove", "--home-only", "--forget=" + pip}, "is not in your record, and root's record was not read (--home-only), so nothing was forgotten"},
		// The test's root helper runs nothing and prints nothing.
		{[]string{"remove", "--forget=" + pip}, "is not in your record, and root's half did not read root's record (see root's files), so nothing was forgotten"},
	} {
		out := xr1RunUser(t, tr, c.args...)
		line := p2d2Line(out, pip)
		if !strings.Contains(out, "EXIT 1") || !strings.HasPrefix(line, "refused") || !strings.Contains(line, c.want) || strings.Contains(line, "neither") {
			t.Errorf("P2D2-3: sch %v: %q; want it to say %q\n%s", c.args, line, c.want, out)
		}
	}
	// CONTROL: with no root record, root's half read its absence.
	for _, p := range []string{p2d2RecPath, p2d2Priv} {
		if err := unix.Unlink(tr.Path(p)); err != nil {
			t.Fatal(err)
		}
	}
	out := xr1RunUser(t, tr, "remove", "--forget=/home/u/.not-recorded")
	if line := p2d2Line(out, "/home/u/.not-recorded"); !strings.Contains(line, "is in neither root's record nor yours") {
		t.Errorf("CONTROL: a path in no record, no root record: %q\n%s", line, out)
	}
}
