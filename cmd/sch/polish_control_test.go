//go:build linux

package main

// Controls for review 2d-cleanup-1, CLN1-1, through the command: every signal
// a root sch's caller can send it, through sudo or its terminal, arrives in
// the middle of root's write phase (at the moment /etc/pip.conf is replaced,
// or put back), and afterwards the files and root's record still agree. On
// 50e5a8c SIGQUIT ended root-apply with a goroutine dump before it wrote its
// record, and SIGTSTP, SIGTTIN and SIGTTOU stopped it there.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// callerSignals: what a root sch's caller can send it while it writes. sudo
// relays SIGINT, SIGQUIT, SIGTSTP, SIGTERM, SIGHUP, SIGPIPE, SIGUSR1, SIGUSR2
// and SIGCONT, and answers SIGALRM with SIGHUP and SIGTERM; the terminal
// sends SIGINT, SIGQUIT, SIGTSTP, SIGHUP, SIGTTIN, SIGTTOU and SIGWINCH.
// SIGALRM is in the list as sent straight to sch. The table is the test's
// own, so a signal dropped from the product's lists fails here.
var callerSignals = []struct {
	sig  syscall.Signal
	stop bool // the run ends after the step in progress; otherwise it goes on to the end
}{
	{syscall.SIGINT, true}, {syscall.SIGQUIT, true}, {syscall.SIGTERM, true}, {syscall.SIGHUP, true},
	{syscall.SIGTSTP, false}, {syscall.SIGTTIN, false}, {syscall.SIGTTOU, false}, {syscall.SIGPIPE, false},
	{syscall.SIGUSR1, false}, {syscall.SIGUSR2, false}, {syscall.SIGALRM, false}, {syscall.SIGCONT, false},
	{syscall.SIGWINCH, false},
}

// TestHelperPolishSignal runs sch args[3] (root-apply with options args[1] on
// stdin, or root-remove) in this process as root on the tree args[0], and
// sends this process signal args[2] the moment the file args[4] is replaced.
func TestHelperPolishSignal(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, opts, cmd, watch := args[0], args[1], args[3], args[4]
	sig, _ := strconv.Atoi(args[2])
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
	ino := func() uint64 {
		var st syscall.Stat_t
		if syscall.Stat(watch, &st) != nil {
			return 0
		}
		return st.Ino
	}
	ino0 := ino()
	var sentFlag atomic.Bool
	if pol2Sync != nil {
		pol2Sync(syscall.Signal(sig), &sentFlag, func() bool { return ino() != ino0 })
	}
	quit, sent := make(chan struct{}), make(chan bool, 1)
	go func() {
		for {
			select {
			case <-quit:
				sent <- false
				return
			default:
			}
			if ino() != ino0 {
				syscall.Kill(os.Getpid(), syscall.Signal(sig))
				sentFlag.Store(true)
				sent <- true
				return
			}
			runtime.Gosched() // a sleep of a few microseconds lasts far longer, and missed a fast run
		}
	}()
	code, out, errs := runSch(opts, "sch", cmd)
	close(quit)
	fmt.Printf("SENT %v\nEXIT %d\n%s%s", <-sent, code, out, errs)
}

// polishChild runs TestHelperPolishSignal as root. A child that stops is
// killed after 20 seconds, which fails the test.
func polishChild(t *testing.T, tr *testfs.Tree, cmd, opts string, sig syscall.Signal) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestHelperPolishSignal$", "-test.count=1", "--",
		tr.Path("/"), opts, strconv.Itoa(int(sig)), cmd, tr.Path("/etc/pip.conf"))
	c.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	c.Dir = "/"
	// A process group of its own in this session, as sudo's command has:
	// the kernel discards SIGTSTP, SIGTTIN and SIGTTOU sent to an orphaned
	// group (one with no parent in the session outside it), as a container's
	// first group is, instead of stopping it.
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := c.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		t.Fatalf("%s under %s did not finish in 20 seconds (stopped?):\n%s", cmd, unix.SignalName(sig), out)
	case errors.As(err, &ee) && !ee.Exited():
		t.Fatalf("%s under %s: ended by a signal (%v), so its record may not name what it wrote:\n%s", cmd, unix.SignalName(sig), err, out)
	case err != nil && !errors.As(err, &ee):
		t.Fatal(err)
	case strings.Contains(string(out), "goroutine "):
		t.Fatalf("%s under %s: a goroutine dump:\n%s", cmd, unix.SignalName(sig), out)
	}
	return string(out)
}

// untilSent runs attempt, which sets up a fresh tree and runs a signal
// child on it, until the child sent its signal ("SENT true"), five times at
// most. The child's watcher polls for the change of a file, and under load a
// run can be over before it sees one (PL2-6: 2 of 60 loops, "SENT false");
// such a run tested nothing, so it is run again on a fresh tree. If none of
// five sent it, the file never changed: the test fails (the CONTROL).
func untilSent(t *testing.T, attempt func() string) string {
	t.Helper()
	out := ""
	for i := 1; i <= 5; i++ {
		if out = attempt(); strings.Contains(out, "SENT true\n") {
			return out
		}
		t.Logf("attempt %d: the signal was not sent (the watcher saw no change); again, on a fresh tree", i)
	}
	t.Fatalf("CONTROL: the signal was never sent, in five runs:\n%s", out)
	return out
}

// polishNote: a signal root holds lets the run go to the end, with no note;
// a run a stop signal cut short (a step reported interrupted) says so.
func polishNote(t *testing.T, out string, sig syscall.Signal, stop bool) {
	t.Helper()
	note := "stopped by " + unix.SignalName(sig)
	switch {
	case !stop && (strings.Contains(out, note) || strings.Contains(out, "interrupted") || !strings.Contains(out, "EXIT 0\n")):
		t.Errorf("under %s, which root holds, the run did not go to the end:\n%s", unix.SignalName(sig), out)
	case stop && strings.Contains(out, "interrupted") && !strings.Contains(out, note):
		t.Errorf("a run %s cut short does not say so (%q):\n%s", unix.SignalName(sig), note, out)
	}
}

// contentSnap is every path under the tree with its type, mode, owner and
// content (or link target); unlike Tree.Snapshot it leaves out the inode, so
// a file put back from its copy compares equal to the one it replaced.
func contentSnap(t *testing.T, tr *testfs.Tree) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(tr.Root, func(hp string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		rel, _ := filepath.Rel(tr.Root, hp)
		v := fmt.Sprintf("%s %d:%d", fi.Mode(), st.Uid, st.Gid)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			tgt, _ := os.Readlink(hp)
			v += " -> " + tgt
		case fi.Mode().IsRegular():
			b, _ := os.ReadFile(hp)
			v += fmt.Sprintf(" = %x", sha256.Sum256(b))
		}
		out["/"+rel] = v
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameContent(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s: changed: %s\n  before: %s\n  after:  %s", what, k, v, after[k])
		}
	}
	for k, v := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("%s: appeared: %s (%s)", what, k, v)
		}
	}
}

// CLN1-1: root-apply replaces the credential-bearing /etc/pip.conf (after
// its 0600 copy), and the caller's signal arrives right then. Root must
// neither die nor stop there: it ends after the step in progress (or, for a
// signal it holds, goes on to the end) and writes its record, so a plain
// remove afterwards puts every file back as it was, the original pip.conf
// included. On 50e5a8c SIGQUIT left pip.conf replaced and unrecorded (remove
// said nothing was recorded), and SIGTSTP, SIGTTIN and SIGTTOU stopped root.
func TestCLN1_1RootApplySurvivesCallerSignals(t *testing.T) {
	testfs.RequireRoot(t)
	for _, c := range callerSignals {
		t.Run(unix.SignalName(c.sig), func(t *testing.T) {
			var before map[string]string
			var tr *testfs.Tree
			out := untilSent(t, func() string {
				tr = fakeHost(t)
				tr.File("/etc/pip.conf", "[global]\nindex-url = https://u:CLN11SECRET@pypi.corp.invalid/simple\n", 0, 0, 0o640)
				before = contentSnap(t, tr)
				return polishChild(t, tr, "root-apply", p2d2Opts(48), c.sig)
			})
			polishNote(t, out, c.sig, c.stop)
			code, rout := p2d2RootRemove(t)
			if code != 0 {
				t.Fatalf("remove after root-apply under %s: exit %d:\n%s\n(root-apply:\n%s)", unix.SignalName(c.sig), code, rout, out)
			}
			sameContent(t, "apply under "+unix.SignalName(c.sig)+", then remove", before, contentSnap(t, tr))
		})
	}
}

// CLN1-1, remove: root-remove puts pip.conf back from its copy and deletes
// the copy, and the signal arrives right then. Its record must still say
// what is left, so the next remove finishes the job with nothing refused.
func TestCLN1_1RootRemoveSurvivesCallerSignals(t *testing.T) {
	testfs.RequireRoot(t)
	for _, c := range callerSignals {
		t.Run(unix.SignalName(c.sig), func(t *testing.T) {
			var before map[string]string
			var tr *testfs.Tree
			out := untilSent(t, func() string {
				tr = fakeHost(t)
				tr.File("/etc/pip.conf", "[global]\nindex-url = https://u:CLN11SECRET@pypi.corp.invalid/simple\n", 0, 0, 0o640)
				before = contentSnap(t, tr)
				p2d2RootApply(t, tr, p2d2Opts(48))
				return polishChild(t, tr, "root-remove", "", c.sig)
			})
			polishNote(t, out, c.sig, c.stop)
			if code, rout := p2d2RootRemove(t); code != 0 {
				t.Fatalf("the remove after root-remove under %s: exit %d:\n%s\n(root-remove:\n%s)", unix.SignalName(c.sig), code, rout, out)
			}
			sameContent(t, "remove under "+unix.SignalName(c.sig)+", then remove", before, contentSnap(t, tr))
		})
	}
}

// TestHelperPolishUserLimit runs sch args[2:] as the account it is started
// as, like TestHelperXR1User, after setting its own file size limit to
// args[1] bytes (the caller's half keeps its limits).
func TestHelperPolishUserLimit(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (homes, error) { return homes{dir: "/home/u", jvm: "/home/u"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	runRootRemoveHelper = func(string, bool, []string, io.Writer, io.Writer) error { return nil }
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	nowUTC = func() time.Time { return xr1Now }
	n, _ := strconv.ParseUint(args[1], 10, 64)
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: n, Max: n}); err != nil {
		fmt.Println("CANNOT SET:", err)
		return
	}
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// CLN1-2, the caller's half: a refusal only the real step meets (here a file
// size limit that writing the copy back exceeds) is refused by every remove;
// on 50e5a8c --forget was refused too, from its dry run, and the two looped.
// Now --forget drops the entry, and the file and its copy stay as they are.
func TestCLN1_2UserForgetAfterARefusalOnlyTheRealStepMeets(t *testing.T) {
	const cd = "/home/u/.cargo/cooldown.toml"
	const limit = 16 << 10
	tr := xr1UserHost(t)
	tr.Dir("/home/u/.cargo", testfs.UID, testfs.UserGID, 0o755)
	orig := cargoCooldownMarker + "\n[[allow.exact]]\nname = \"orig\"\n" +
		strings.Repeat("# a comment line that makes the original larger than the child's file size limit\n", 1024)
	tr.File(cd, orig, testfs.UID, testfs.UserGID, 0o644)
	p2d2UserApply(t, tr)
	written, _ := tr.Read(cd)
	copies := p2d2Copies(tr, cd)
	if written == orig || len(copies) != 1 {
		t.Fatalf("setup: apply did not replace %s after one copy: %v", cd, copies)
	}
	limited := func(args ...string) string {
		out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperPolishUserLimit", append([]string{tr.Root, strconv.Itoa(limit)}, args...)...)
		return out
	}
	// CONTROL: the dry run foresees no refusal; the real step is refused.
	if line := p2d2Line(xr1RunUser(t, tr, "remove", "--home-only", "--dry-run"), cd); !strings.HasPrefix(line, "would restore") {
		t.Fatalf("CONTROL: the dry run says %q", line)
	}
	out := limited("remove", "--home-only")
	if line := p2d2Line(out, cd); !strings.HasPrefix(line, "refused") || !strings.Contains(line, "file too large") {
		t.Fatalf("CONTROL: remove under the limit: %q\n%s", line, out)
	}
	before := p2d2Without(tr.Snapshot(), xr1UserRecDir)
	out = limited("remove", "--home-only", "--forget="+cd)
	line := p2d2Line(out, cd)
	if !strings.Contains(out, "EXIT 0") || !strings.HasPrefix(line, root.Forgotten) || !strings.Contains(line, "remove refused it: ") ||
		!strings.Contains(line, "file too large") || strings.Contains(line, "Way out") {
		t.Fatalf("CLN1-2: remove --forget=%s after a refusal only the real step meets: %q\n%s", cd, line, out)
	}
	p2d2Same(t, before, p2d2Without(tr.Snapshot(), xr1UserRecDir))
	// POL1-4: the line names the copy, and says the file still holds what
	// sch wrote, which no record names now.
	if !strings.Contains(line, "sch's copies of it: "+copies[0]) || !strings.Contains(line, "it is still exactly what sch last wrote") {
		t.Errorf("POL1-4: the forgotten line does not name the copy %s, or does not say the file is still sch's: %q", copies[0], line)
	}
	if got, _ := tr.Read(copies[0]); got != orig {
		t.Errorf("the copy %s changed", copies[0])
	}
	if rec, ok := tr.Read(xr1UserRec); ok && strings.Contains(rec, `"`+cd+`"`) {
		t.Errorf("%s is still in your record", cd)
	}
}
