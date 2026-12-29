//go:build linux

package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

// docs/v3/inherited-state.md: what a root sch takes from sudo or its parent,
// and what it does with it. These are the rows a test can show; each runs
// sch through run(), main's entry point.

// TestHelperInheritedShim sets up, in this process, the inherited state
// args[0] names, then execs the test binary with args[1:]: "plain" (the
// terminal's stop signals and SIGPIPE at their defaults), "nohup" (SIGHUP
// ignored too, as nohup and a non-interactive shell's background job leave
// it), "blocked" (the stop signals and SIGPIPE blocked, on the thread that
// execs, so in the new program's mask) and "closed" (fds 1 and 2 closed).
func TestHelperInheritedShim(t *testing.T) {
	args := testfs.ChildArgs(t)
	mode, rest := args[0], args[1:]
	signal.Notify(make(chan os.Signal, 1), syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE)
	runtime.LockOSThread()
	switch mode {
	case "nohup":
		signal.Ignore(syscall.SIGHUP)
	case "blocked":
		var set unix.Sigset_t
		for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE} {
			set.Val[(s-1)/64] |= 1 << (uint(s-1) % 64)
		}
		if err := unix.PthreadSigmask(unix.SIG_BLOCK, &set, nil); err != nil {
			fmt.Println("SETUP:", err)
			return
		}
	case "closed":
		syscall.Close(1)
		syscall.Close(2)
	}
	err := syscall.Exec("/proc/self/exe", append([]string{"/proc/self/exe"}, rest...), os.Environ())
	fmt.Fprintln(os.Stdout, "EXEC:", err)
}

// TestHelperInheritedRun records its signal masks and where fds 0 to 2 lead
// as it starts, runs sch root-apply on the tree args[0] with the options in
// the file args[2] on stdin, and records its masks and exit code after, all
// in the file args[1] (its stdout may be closed).
func TestHelperInheritedRun(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, ctl, opts := args[0], args[1], args[2]
	var log strings.Builder
	note := func() {
		m := sigMasks()
		fmt.Fprintf(&log, "SigBlk %x SigIgn %x SigCgt %x\n", m["SigBlk"], m["SigIgn"], m["SigCgt"])
	}
	note()
	for fd := 0; fd < 3; fd++ {
		l, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		fmt.Fprintf(&log, "FD%d %s\n", fd, l)
	}
	pol2Hooks(treeRoot)
	f, err := os.Open(opts)
	if err != nil {
		fmt.Fprintf(&log, "OPEN %v\n", err)
	}
	code := run([]string{"sch", "root-apply"}, f, os.Stdout, os.Stderr)
	note()
	fmt.Fprintf(&log, "EXIT %d\n", code)
	os.WriteFile(ctl, []byte(log.String()), 0o600)
}

type inheritedRun struct {
	before, after map[string]uint64
	fds           [3]string
	code          string
}

func inheritedChild(t *testing.T, tr *testfs.Tree, mode string) inheritedRun {
	t.Helper()
	dir := t.TempDir()
	ctl, opts := filepath.Join(dir, "ctl"), filepath.Join(dir, "opts.json")
	os.WriteFile(opts, []byte(p2d2Opts(48)), 0o600)
	argv := []string{"/proc/self/exe", "-test.run=^TestHelperInheritedShim$", "-test.count=1", "--", mode,
		"-test.run=^TestHelperInheritedRun$", "-test.count=1", "--", tr.Root, ctl, opts}
	devnull, _ := os.Open(os.DevNull)
	defer devnull.Close()
	pid, err := syscall.ForkExec(argv[0], argv, &syscall.ProcAttr{Dir: "/", Env: []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"},
		Files: []uintptr{devnull.Fd(), devnull.Fd(), devnull.Fd()}, Sys: &syscall.SysProcAttr{Setpgid: true}})
	if err != nil {
		t.Fatal(err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("%s: child: %v %v", mode, err, ws)
	}
	b, _ := os.ReadFile(ctl)
	var r inheritedRun
	r.before, r.after = map[string]uint64{}, map[string]uint64{}
	m := r.before
	for _, l := range strings.Split(string(b), "\n") {
		var blk, ign, cgt uint64
		switch {
		case strings.HasPrefix(l, "SigBlk"):
			fmt.Sscanf(l, "SigBlk %x SigIgn %x SigCgt %x", &blk, &ign, &cgt)
			m["SigBlk"], m["SigIgn"], m["SigCgt"] = blk, ign, cgt
			m = r.after
		case strings.HasPrefix(l, "FD"):
			var fd int
			var p string
			fmt.Sscanf(l, "FD%d %s", &fd, &p)
			if fd >= 0 && fd < 3 {
				r.fds[fd] = p
			}
		case strings.HasPrefix(l, "EXIT "):
			r.code = strings.TrimPrefix(l, "EXIT ")
		}
	}
	if r.code == "" {
		t.Fatalf("%s: the child recorded nothing:\n%s", mode, b)
	}
	return r
}

// Signals (POL1-1, CLN1-1, POL1-2, POL1-3, PL2-2): after a root run, SIGTSTP,
// SIGTTIN and SIGPIPE are ignored, not caught (POL1-1: caught, SIGTTOU made a
// background write to a TOSTOP terminal loop); SIGTTOU, ignored while the
// command ran, is back to SIG_DFL (neither ignored nor caught: PL2-2, so a
// report written in the background of a TOSTOP terminal stops root once its
// work is done; ignored on 0460de3), and SIGINT,
// SIGTERM, SIGHUP and SIGQUIT are caught and not blocked, whatever mask the
// process was started with (Go unblocks them on every thread). A SIGHUP
// the process was started with ignored (nohup) stays ignored. On 70f7874 the
// first four were caught, and nohup's SIGHUP was caught again.
func TestInheritedSignalState(t *testing.T) {
	testfs.RequireRoot(t)
	stopping := []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
	held := []syscall.Signal{syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE}
	ignored := held[:2:2]
	ignored = append(ignored, syscall.SIGPIPE)
	for _, mode := range []string{"plain", "nohup", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			tr := fakeHost(t)
			r := inheritedChild(t, tr, mode)
			if r.code != "0" {
				t.Fatalf("root-apply: exit %s", r.code)
			}
			// CONTROLS: the state the child was started with.
			for _, s := range held {
				if inMask(r.before["SigIgn"], s) {
					t.Fatalf("CONTROL: %s was ignored at the start", unix.SignalName(s))
				}
				if mode == "blocked" && !inMask(r.before["SigBlk"], s) {
					t.Fatalf("CONTROL: %s was not blocked at the start", unix.SignalName(s))
				}
			}
			if mode == "nohup" && !inMask(r.before["SigIgn"], syscall.SIGHUP) {
				t.Fatal("CONTROL: SIGHUP was not ignored at the start")
			}
			for _, s := range ignored {
				if !inMask(r.after["SigIgn"], s) || inMask(r.after["SigCgt"], s) {
					t.Errorf("POL1-1: after a root run, %s is not ignored (or is caught): SigIgn %x SigCgt %x", unix.SignalName(s), r.after["SigIgn"], r.after["SigCgt"])
				}
			}
			if inMask(r.after["SigIgn"], syscall.SIGTTOU) || inMask(r.after["SigCgt"], syscall.SIGTTOU) {
				t.Errorf("PL2-2: after a root run, SIGTTOU is not back to SIG_DFL: SigIgn %x SigCgt %x", r.after["SigIgn"], r.after["SigCgt"])
			}
			for _, s := range stopping {
				switch {
				case mode == "nohup" && s == syscall.SIGHUP:
					if !inMask(r.after["SigIgn"], s) || inMask(r.after["SigCgt"], s) {
						t.Errorf("a SIGHUP the run was started with ignored (nohup) is caught again")
					}
				case !inMask(r.after["SigCgt"], s) || inMask(r.after["SigBlk"], s):
					t.Errorf("after a root run, %s is not caught, or is blocked: SigBlk %x SigCgt %x", unix.SignalName(s), r.after["SigBlk"], r.after["SigCgt"])
				}
			}
		})
	}
}

// File descriptors: started with fds 1 and 2 closed, a root sch finds them
// open on /dev/null (Go's runtime opens them before main), so no file it
// opens takes the number its report goes to. sudo also opens them; root as
// the caller can close them itself.
func TestInheritedClosedStandardFDs(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	r := inheritedChild(t, tr, "closed")
	if r.code != "0" {
		t.Fatalf("root-apply: exit %s", r.code)
	}
	if r.fds[1] != os.DevNull || r.fds[2] != os.DevNull {
		t.Errorf("fds 1 and 2 of a root sch started with them closed: %q", r.fds)
	}
	files := 0
	for p, v := range contentSnap(t, tr) {
		if !strings.HasPrefix(v, "-") {
			continue
		}
		files++
		if b, ok := tr.Read("/" + p); ok && strings.Contains(b, "created       ") {
			t.Errorf("/%s holds root's report", p)
		}
	}
	if files < 5 {
		t.Fatalf("CONTROL: root-apply wrote %d files", files)
	}
}

// umask: root creates each file and directory private and then sets its
// mode, so the caller's umask changes no mode (sudo passes it on, widened
// to sudo's own umask at most).
func TestInheritedUmask(t *testing.T) {
	testfs.RequireRoot(t)
	modes := func(umask int) map[string]string {
		tr := fakeHost(t)
		tr.File("/etc/pip.conf", "[global]\n", 0, 0, 0o640)
		old := syscall.Umask(umask)
		r := rootApplyOn(t, tr, p2d2Opts(48))
		syscall.Umask(old)
		if r.code != "0" {
			t.Fatalf("umask %04o: root-apply: %+v", umask, r)
		}
		out := map[string]string{}
		for p, v := range contentSnap(t, tr) {
			v, _, _ = strings.Cut(v, " = ") // content: copies and records hold times
			out[backupless(p)] = v
		}
		return out
	}
	want := modes(0o022)
	for _, umask := range []int{0, 0o077, 0o777} {
		got := modes(umask)
		for p, v := range want {
			if got[p] != v {
				t.Errorf("umask %04o: %s is %q; under 022 it is %q", umask, p, got[p], v)
			}
		}
		for p := range got {
			if _, ok := want[p]; !ok {
				t.Errorf("umask %04o: %s is new", umask, p)
			}
		}
	}
}

// backupless names a copy by its file, not its process and time.
func backupless(p string) string { return copyName.ReplaceAllString(p, ".COPY~") }

var copyName = regexp.MustCompile(`\.[0-9]+\.[0-9]{4}-[0-9]{2}-[0-9]{2}@[0-9]{2}:[0-9]{2}:[0-9]{2}~$`)
