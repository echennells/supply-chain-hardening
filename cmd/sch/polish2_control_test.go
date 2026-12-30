//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// Review 2d-polish-1: POL1-1 (root in the background of a terminal with
// TOSTOP set), POL1-2 (root as the caller), POL1-3 (the caller's own half)
// and POL1-11. Every test here runs sch through run(), the entry point
// main uses, so each control also runs on the tree before the fix (70f7874).

// stopSigs are the signals that stop a run between steps (signals.go). The
// table is the test's own.
var stopSigs = []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP}

// TestHelperPOL2Fresh execs the test binary again with args, the terminal's
// stop signals and SIGPIPE at their defaults whatever this process
// inherited: an in-process root run of an earlier test left them ignored in
// the test binary, and an ignored signal stays ignored across exec, which
// would make a child's own handling of them untested. Notify puts Go's
// handler in place of SIG_IGN, and exec resets a handled signal to SIG_DFL.
func TestHelperPOL2Fresh(t *testing.T) {
	args := testfs.ChildArgs(t)
	signal.Notify(make(chan os.Signal, 1), syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE)
	err := syscall.Exec("/proc/self/exe", append([]string{"/proc/self/exe"}, args...), os.Environ())
	fmt.Println("EXEC:", err)
}

// sigMasks reads this process's SigBlk, SigIgn and SigCgt.
func sigMasks() map[string]uint64 {
	out := map[string]uint64{}
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && (k == "SigBlk" || k == "SigIgn" || k == "SigCgt" || k == "SigPnd" || k == "ShdPnd") {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			out[k] = n
		}
	}
	return out
}

func inMask(m uint64, s syscall.Signal) bool { return m&(1<<(uint(s)-1)) != 0 }

// pol2Hooks points sch at the fake tree treeRoot, for the account the
// process runs as.
func pol2Hooks(treeRoot string) {
	newResolver = func() (*trust.Resolver, error) { return trust.Open(treeRoot) }
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	selfExe = func() (*trust.Handle, error) {
		if os.Geteuid() != 0 {
			return nil, fmt.Errorf("none")
		}
		r, err := trust.Open(treeRoot)
		if err != nil {
			return nil, err
		}
		return r.OpenExec("/usr/local/bin/sch", trust.Root())
	}
	homeOf = func(uid int) (homes, error) {
		if uid == 0 {
			return homes{dir: "/root", jvm: "/root"}, nil
		}
		return homes{dir: "/home/u", jvm: "/home/u"}, nil
	}
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	runRootRemoveHelper = func(string, bool, []string, io.Writer, io.Writer) error { return nil }
}

// ---- POL1-1 ----

// TestHelperPOL1_1Leader leads a session whose controlling terminal (TOSTOP
// set) is its stdin, stdout and stderr. For each mode in args[3:] it starts
// TestHelperPOL1_1Subject in a process group of its own, so in the
// background of the terminal, and reports how the subject ended: exited,
// stopped (a stop signal), or still running after 10 seconds (its state and
// CPU time), when it is killed.
func TestHelperPOL1_1Leader(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, opts, ctl := args[0], args[1], args[2]
	// The subject starts with SIGTTIN, SIGTTOU, SIGTSTP and SIGPIPE at their
	// defaults (TestHelperPOL2Fresh says why): a fork resets a handled
	// signal to SIG_DFL.
	held := []os.Signal{syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE}
	signal.Notify(make(chan os.Signal, 1), held...)
	// takeBack makes this process's group the terminal's foreground again
	// once a subject had it: from the background that sends SIGTTOU unless
	// it is ignored, so it is ignored for the call and caught again after.
	takeBack := func() {
		signal.Ignore(syscall.SIGTTOU)
		if err := unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, syscall.Getpgrp()); err != nil {
			fmt.Println("LEADER TIOCSPGRP back:", err)
		}
		signal.Notify(make(chan os.Signal, 1), held...)
	}
	for _, mode := range args[3:] {
		stdin := os.Stdin // the terminal
		if mode == "ttou" {
			f, err := os.Open(opts)
			if err != nil {
				fmt.Println("LEADER", mode, "OPEN:", err)
				return
			}
			defer f.Close()
			stdin = f
		}
		sub := exec.Command("/proc/self/exe", "-test.run=^TestHelperPOL1_1Subject$", "-test.count=1", "--", treeRoot, ctl, mode)
		sub.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
		sub.Dir = "/"
		sub.Stdin, sub.Stdout, sub.Stderr = stdin, os.Stdout, os.Stdout
		sub.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		fg := mode == "fg-ttin" // started in the foreground of the terminal
		if fg {
			sub.SysProcAttr.Foreground, sub.SysProcAttr.Ctty = true, 0
		}
		if err := sub.Start(); err != nil {
			fmt.Println("LEADER", mode, "START:", err)
			return
		}
		pid := sub.Process.Pid
		probe := strings.HasPrefix(mode, "probe-")
		continued := false
		res := "" // how it ended: printed once the terminal is this group's again
		deadline := time.Now().Add(10 * time.Second)
		for {
			var ws syscall.WaitStatus
			wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG|syscall.WUNTRACED, nil)
			if err != nil {
				fmt.Println("LEADER", mode, "WAIT:", err)
				return
			}
			if wpid == pid && ws.Stopped() {
				fmt.Printf("LEADER %s STOPPED %s\n", mode, unix.SignalName(ws.StopSignal()))
				if !probe && !continued {
					// PL2-2: what root did is done before it stops: its
					// record is there. Then the job is brought to the
					// foreground (fg) and runs to its end.
					_, err := os.Lstat(filepath.Join(treeRoot, p2d2RecPath))
					fmt.Printf("LEADER %s RECORD %v\n", mode, err == nil)
					if err := unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, pid); err != nil {
						fmt.Println("LEADER", mode, "TIOCSPGRP:", err)
					}
					syscall.Kill(-pid, syscall.SIGCONT)
					continued, fg = true, true
					continue
				}
				syscall.Kill(pid, syscall.SIGKILL)
				syscall.Wait4(pid, &ws, 0, nil)
				break
			}
			if wpid == pid {
				switch {
				case ws.Exited():
					res = fmt.Sprintf("LEADER %s EXITED %d\n", mode, ws.ExitStatus())
				case ws.Signaled():
					res = fmt.Sprintf("LEADER %s KILLED %s\n", mode, unix.SignalName(ws.Signal()))
				}
				break
			}
			if time.Now().After(deadline) {
				stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
				_, rest, _ := strings.Cut(string(stat), ") ")
				fs := strings.Fields(rest)
				state, cpu := "?", "?"
				if len(fs) > 12 {
					u, _ := strconv.Atoi(fs[11])
					s, _ := strconv.Atoi(fs[12])
					state, cpu = fs[0], fmt.Sprintf("%.2fs", float64(u+s)/100)
				}
				res = fmt.Sprintf("LEADER %s RUNNING after 10s: state %s, cpu %s\n", mode, state, cpu)
				syscall.Kill(pid, syscall.SIGKILL)
				syscall.Wait4(pid, &ws, 0, nil)
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if fg {
			takeBack()
		}
		fmt.Print(res)
	}
}

// TestHelperPOL1_1Subject runs in the background of the terminal (its own
// exit status, the leader's EXITED, is the test binary's; sch's is SUBJECT's). Modes
// "probe-out" and "probe-in" write to and read from it (the controls: the
// kernel must stop them); "ttou" runs sch root-apply on the tree args[0] with
// the options on stdin and its report going to the terminal; "ttin" runs it
// with the terminal as stdin; "fg-ttin" does too, in the foreground. Nothing
// is written to the terminal before sch runs: the subject's signal masks as
// it started go to the file args[1].
func TestHelperPOL1_1Subject(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, ctl, mode := args[0], args[1], args[2]
	m := sigMasks()
	os.WriteFile(ctl+"."+mode, []byte(fmt.Sprintf("SigIgn %x SigBlk %x\n", m["SigIgn"], m["SigBlk"])), 0o600)
	switch mode {
	case "probe-out":
		fmt.Println("PROBE WROTE")
		return
	case "probe-in":
		b := make([]byte, 1)
		_, err := os.Stdin.Read(b)
		os.WriteFile(ctl+".probe-in-read", []byte(fmt.Sprint(err)), 0o600)
		return
	}
	pol2Hooks(treeRoot)
	code := run([]string{"sch", "root-apply"}, os.Stdin, os.Stdout, os.Stderr)
	fmt.Printf("SUBJECT %s EXIT %d\n", mode, code)
}

// pol2Pty opens a terminal pair with TOSTOP set on it.
func pol2Pty(t *testing.T) (master, slave *os.File) {
	t.Helper()
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("no terminal to test with: %v", err)
	}
	master = os.NewFile(uintptr(mfd), "ptmx")
	t.Cleanup(func() { master.Close() })
	if err := unix.IoctlSetPointerInt(mfd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(mfd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	sfd, err := unix.Open("/dev/pts/"+strconv.Itoa(n), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	slave = os.NewFile(uintptr(sfd), "pts")
	tio, err := unix.IoctlGetTermios(sfd, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	tio.Lflag |= unix.TOSTOP
	if err := unix.IoctlSetTermios(sfd, unix.TCSETS, tio); err != nil {
		t.Fatal(err)
	}
	return master, slave
}

// pol1_1Run runs the leader on a fresh terminal with these modes and
// returns everything written to the terminal.
func pol1_1Run(t *testing.T, tr *testfs.Tree, opts, ctl string, modes ...string) string {
	t.Helper()
	master, slave := pol2Pty(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/proc/self/exe", append([]string{"-test.run=^TestHelperPOL1_1Leader$", "-test.count=1", "--", tr.Root, opts, ctl}, modes...)...)
	c.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	c.Dir = "/"
	c.Stdin, c.Stdout, c.Stderr = slave, slave, slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() { io.Copy(&buf, master); close(done) }()
	err := c.Wait()
	select {
	case <-done: // EIO once every copy of the terminal's other end is closed
	case <-time.After(5 * time.Second):
	}
	if err != nil {
		t.Fatalf("leader: %v\n%s", err, buf.String())
	}
	return strings.ReplaceAll(buf.String(), "\r\n", "\n")
}

// POL1-1, PL2-1, PL2-2: with TOSTOP set (stty tostop), a root sch in the
// background of its terminal spun at 100% CPU on 70f7874 when it wrote its
// report: it caught SIGTTOU, so the kernel signalled its group and restarted
// the write, again and again. On 0460de3 root ignored SIGTTOU: its own report
// went ahead, but sudo, between it and the terminal, spun the same way (or,
// with !use_pty, said "Broken pipe" after root had written everything). Now
// root does its work with SIGTTOU ignored and puts it back to SIG_DFL before
// it writes any output (PL2-2): written in the background, the report stops
// it, with its record already there, and brought to the foreground it prints
// the report and exits 0. And root-apply refuses a terminal on its standard
// input before reading it (PL2-1: no one types the options, and while such a
// read waits ^C, ^\ and ^Z cannot end it): in the foreground it exits 2 at
// once; in the background the refusal it writes stops it, and brought to the
// foreground it exits 2; nothing is written either way. On 0460de3 the
// background read failed with EIO ("options: cannot be read") and the
// foreground one waited for input. The controls: a process in the same place
// with the defaults is stopped by the kernel for each.
func TestPOL1_1RootInTheBackgroundOfATerminal(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	dir := t.TempDir()
	opts, ctl := filepath.Join(dir, "opts.json"), filepath.Join(dir, "ctl")
	if err := os.WriteFile(opts, []byte(p2d2Opts(48)), 0o600); err != nil {
		t.Fatal(err)
	}
	before := tr.Snapshot()
	out := pol1_1Run(t, tr, opts, ctl, "probe-out", "probe-in", "ttin", "fg-ttin")
	t.Logf("terminal:\n%s", out)
	for mode, sig := range map[string]syscall.Signal{"probe-out": syscall.SIGTTOU, "probe-in": syscall.SIGTTIN} {
		if !strings.Contains(out, "LEADER "+mode+" STOPPED "+unix.SignalName(sig)+"\n") {
			t.Fatalf("CONTROL: in the background of a terminal with TOSTOP, a process with the defaults was not stopped by %s (%s)", unix.SignalName(sig), mode)
		}
	}
	for _, mode := range []string{"probe-out", "probe-in", "ttin", "fg-ttin"} {
		b, _ := os.ReadFile(ctl + "." + mode)
		var ign, blk uint64
		fmt.Sscanf(string(b), "SigIgn %x SigBlk %x", &ign, &blk)
		for _, s := range []syscall.Signal{syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGTSTP} {
			if string(b) == "" || inMask(ign, s) || inMask(blk, s) {
				t.Fatalf("CONTROL: the %s subject started with %s ignored or blocked (%q)", mode, unix.SignalName(s), b)
			}
		}
	}
	const refusal = "sch root-apply: refused: standard input is a terminal"
	// ttin: the terminal is stdin, in the background.
	if want := "LEADER ttin STOPPED SIGTTOU\nLEADER ttin RECORD false\n" + refusal; !strings.Contains(out, want) ||
		!strings.Contains(out, "SUBJECT ttin EXIT 2\n") || !strings.Contains(out, "LEADER ttin EXITED 0\n") || strings.Contains(out, "cannot be read") {
		t.Errorf("PL2-1: root-apply with the terminal as stdin, in the background: want it stopped as it writes its refusal, then exit 2 in the foreground:\n%s", out)
	}
	// fg-ttin: the terminal is stdin, in the foreground: refused at once.
	if strings.Contains(out, "LEADER fg-ttin STOPPED") || strings.Contains(out, "LEADER fg-ttin RUNNING") ||
		!strings.Contains(out, refusal) || !strings.Contains(out, "SUBJECT fg-ttin EXIT 2\n") || !strings.Contains(out, "LEADER fg-ttin EXITED 0\n") {
		t.Errorf("PL2-1: root-apply with the terminal as stdin, in the foreground: want exit 2 at once:\n%s", out)
	}
	tr.SameSnapshot(before)

	// ttou: the report is written to the terminal, in the background.
	out = pol1_1Run(t, tr, opts, ctl, "ttou")
	t.Logf("terminal:\n%s", out)
	switch {
	case strings.Contains(out, "LEADER ttou RUNNING"):
		t.Errorf("POL1-1: root-apply writing its report in the background of a terminal with TOSTOP did not end:\n%s", out)
	case !strings.Contains(out, "LEADER ttou STOPPED SIGTTOU\nLEADER ttou RECORD true\n"):
		t.Errorf("PL2-2: root-apply writing its report in the background of a terminal with TOSTOP was not stopped, with its record written, as it wrote:\n%s", out)
	case !strings.Contains(out, "created") || !strings.Contains(out, "SUBJECT ttou EXIT 0\n") || !strings.Contains(out, "LEADER ttou EXITED 0\n"):
		t.Errorf("PL2-2: root-apply brought to the foreground did not print its report and exit 0:\n%s", out)
	}
	if !tr.Exists(p2d2RecPath) {
		t.Errorf("POL1-1: no record after root-apply in the background")
	}
	if code, rout := p2d2RootRemove(t); code != 0 {
		t.Errorf("remove afterwards: %d\n%s", code, rout)
	}
}

// ---- POL1-2, POL1-3 ----

// TestHelperPOL2Signal runs sch args[3:] in this process, as the account it
// is started as, on the tree args[0], and sends itself signal args[1] the
// moment the file args[2] (a host path) changes: comes into being, goes, or
// is replaced or written.
func TestHelperPOL2Signal(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, watch := args[0], args[2]
	sig, _ := strconv.Atoi(args[1])
	pol2Hooks(treeRoot)
	state := func() string {
		var st syscall.Stat_t
		if syscall.Stat(watch, &st) != nil {
			return "-"
		}
		return fmt.Sprint(st.Ino, st.Size, st.Mtim, st.Ctim)
	}
	s0 := state()
	var sentFlag atomic.Bool
	if pol2Sync != nil {
		pol2Sync(syscall.Signal(sig), &sentFlag, func() bool { return state() != s0 })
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
			if state() != s0 {
				syscall.Kill(os.Getpid(), syscall.Signal(sig))
				sentFlag.Store(true)
				sent <- true
				return
			}
			runtime.Gosched() // a sleep of a few microseconds lasts far longer, and missed a fast run
		}
	}()
	code, out, errs := runSch("", append([]string{"sch"}, args[3:]...)...)
	close(quit)
	fmt.Printf("SENT %v\nEXIT %d\n%s%s", <-sent, code, out, errs)
}

// pol2Sync, when set (polish2_stop_test.go, which needs the stopCtx seam
// 70f7874 does not have), makes the run's next check for a stop signal wait,
// once the watcher has sent sig or the watched file has changed (changed),
// until the watcher has sent it and, for a signal that stops the run, until
// it has reached the run. Without it, a run under load can finish its last
// steps before Go delivers the signal (once in a root gate run, MEASURED),
// and then looks like one that dropped it. Waiting only once the watcher had
// sent was not enough: a watcher the scheduler held back saw the change
// after the run's last check (POL1-3: 2 of 200 runs of go test -count=50
// ./cmd/sch, review 2e-zshenv-followup2-2 ZFU2b-6), or sent SIGTTOU after
// root had put it back to its default to print, which stopped root (CLN1-1,
// TestHelperPolishSignal: once in 50 runs on a loaded host; both MEASURED in
// round 2e-zshenv-followup2-3).
var pol2Sync func(sig syscall.Signal, sent *atomic.Bool, changed func() bool)

// pol2Child runs TestHelperPOL2Signal (through TestHelperPOL2Fresh) as uid
// in a process group of its own, and fails the test if a signal ended it.
func pol2Child(t *testing.T, uid int, tr *testfs.Tree, sig syscall.Signal, watch string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/proc/self/exe", append([]string{"-test.run=^TestHelperPOL2Fresh$", "-test.count=1", "--",
		"-test.run=^TestHelperPOL2Signal$", "-test.count=1", "--", tr.Root, strconv.Itoa(int(sig)), tr.Path(watch)}, args...)...)
	c.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if uid != 0 {
		c.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(testfs.UserGID), Groups: []uint32{}}
	}
	out, err := c.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ProcessState.Sys().(syscall.WaitStatus).Signaled() {
		t.Fatalf("sch %v under %s was ended by the signal, between a change and its record:\n%s", args, unix.SignalName(sig), out)
	}
	return string(out) // untilSent judges "SENT"
}

const pol2RootRec = "/var/roothome/.config/supply-chain-hardening/record.json"

// POL1-2: root as the caller runs both halves in one process. On 70f7874 a
// signal while its own half wrote /root/.npmrc landed in a channel the dry
// run's context had left behind: it was dropped, the run went on and root's
// half then wrote /etc, exit 0. Now the run ends after the step in progress,
// root's half does not start, the record names what was changed, and a
// remove puts every file back.
func TestPOL1_2RootCallerApplyStops(t *testing.T) {
	testfs.RequireRoot(t)
	const pip = "[global]\nindex-url = https://u:POL12SECRET@pypi.corp.invalid/simple\n"
	for _, sig := range stopSigs {
		t.Run(unix.SignalName(sig), func(t *testing.T) {
			clearPrivEnv(t)
			var before map[string]string
			var tr *testfs.Tree
			out := untilSent(t, func() string {
				tr = fakeHost(t)
				tr.File("/etc/pip.conf", pip, 0, 0, 0o640)
				before = contentSnap(t, tr)
				return pol2Child(t, 0, tr, sig, "/var/roothome/.npmrc", "apply", "--accept-overwrite=/etc/pip.conf")
			})
			if !strings.Contains(out, "EXIT 1\n") || !strings.Contains(out, "stopped by "+unix.SignalName(sig)) || !strings.Contains(out, "== root's files: not started") {
				t.Errorf("POL1-2: root's apply under %s did not stop with the half in progress, and say so:\n%s", unix.SignalName(sig), out)
			}
			if got, _ := tr.Read("/etc/pip.conf"); got != pip || tr.Exists(p2d2RecPath) {
				t.Errorf("POL1-2: root's half ran after %s:\n%s", unix.SignalName(sig), out)
			}
			if rec, _ := tr.Read(pol2RootRec); !strings.Contains(rec, `"/root/.npmrc"`) {
				t.Errorf("the record does not name /root/.npmrc:\n%s", out)
			}
			code, rout, rerrs := runSch("", "sch", "remove")
			if code != 0 {
				t.Fatalf("remove afterwards: %d\n%s%s", code, rout, rerrs)
			}
			sameContent(t, "apply under "+unix.SignalName(sig)+", then remove", before, contentSnap(t, tr))
		})
	}
}

// POL1-2: root's remove, a stop signal during root's half and during its
// own. On 70f7874 the first stopped root's half and then ran the caller's in
// full; the second was dropped ("remove complete", exit 0). Now each stops
// the whole run after the step in progress, the record keeps what was not
// done, and a second remove finishes. Each file watched is one with steps
// after it: a signal after the last step stops nothing (once in 120 runs,
// with ~/.npmrc, the last file of root's own half, MEASURED).
func TestPOL1_2RootCallerRemoveStops(t *testing.T) {
	testfs.RequireRoot(t)
	for _, at := range []string{"/etc/pip.conf", "/var/roothome/.config/go/env"} {
		for _, sig := range stopSigs {
			t.Run(filepath.Base(at)+"/"+unix.SignalName(sig), func(t *testing.T) {
				clearPrivEnv(t)
				var before map[string]string
				var tr *testfs.Tree
				out := untilSent(t, func() string {
					tr = fakeHost(t)
					tr.File("/etc/pip.conf", "[global]\nindex-url = https://u:POL12SECRET@pypi.corp.invalid/simple\n", 0, 0, 0o640)
					before = contentSnap(t, tr)
					if code, out, errs := runSch("", "sch", "apply", "--accept-overwrite=/etc/pip.conf"); code != 0 {
						t.Fatalf("setup: apply: %d\n%s%s", code, out, errs)
					}
					return pol2Child(t, 0, tr, sig, at, "remove")
				})
				if !strings.Contains(out, "stopped by "+unix.SignalName(sig)) {
					t.Errorf("POL1-2: root's remove under %s does not say it stopped:\n%s", unix.SignalName(sig), out)
				}
				if at == "/etc/pip.conf" && (!tr.Exists(pol2RootRec) || !strings.Contains(out, "EXIT 1\n")) {
					t.Errorf("POL1-2: root's own half ran after %s stopped root's half:\n%s", unix.SignalName(sig), out)
				}
				code, rout, rerrs := runSch("", "sch", "remove")
				if code != 0 {
					t.Fatalf("the second remove: %d\n%s%s\n(first:\n%s)", code, rout, rerrs, out)
				}
				sameContent(t, "remove under "+unix.SignalName(sig)+", then remove", before, contentSnap(t, tr))
			})
		}
	}
}

// POL1-3: the caller's own half caught no signal. On 70f7874 a ^C while it
// wrote ~/.npmrc ended sch before it wrote its record: ~/.npmrc stayed
// merged, its 0600 copy named nowhere, and remove later left the merge in
// place. Now the half ends after the step in progress and records it, and
// remove puts ~/.npmrc back.
func TestPOL1_3UserApplyRecordsWhatItChanged(t *testing.T) {
	for _, sig := range stopSigs {
		t.Run(unix.SignalName(sig), func(t *testing.T) {
			var before map[string]string
			var tr *testfs.Tree
			out := untilSent(t, func() string {
				tr = xr1UserHost(t)
				tr.File("/home/u/.npmrc", xr1UserNpmrc("hunter2"), testfs.UID, testfs.UserGID, 0o600)
				before = contentSnap(t, tr)
				return pol2Child(t, testfs.UID, tr, sig, "/home/u/.npmrc", "apply", "--home-only")
			})
			if !strings.Contains(out, "stopped by "+unix.SignalName(sig)) {
				t.Errorf("POL1-3: apply under %s does not say it stopped:\n%s", unix.SignalName(sig), out)
			}
			if rec, _ := tr.Read(xr1UserRec); !strings.Contains(rec, `"/home/u/.npmrc"`) {
				t.Errorf("POL1-3: the record does not name ~/.npmrc after %s:\n%s", unix.SignalName(sig), out)
			}
			if rout := xr1RunUser(t, tr, "remove", "--home-only"); !strings.Contains(rout, "EXIT 0\n") {
				t.Fatalf("remove afterwards:\n%s\n(apply:\n%s)", rout, out)
			}
			sameContent(t, "apply under "+unix.SignalName(sig)+", then remove", before, contentSnap(t, tr))
		})
	}
}

// POL1-3: the caller's remove ends after the step in progress too, keeps in
// its record what it did not do, and a second remove finishes. It watches
// the first file remove takes back (in reverse order), not ~/.npmrc, the
// last, after which a signal stops nothing.
func TestPOL1_3UserRemoveStops(t *testing.T) {
	for _, sig := range stopSigs {
		t.Run(unix.SignalName(sig), func(t *testing.T) {
			var before map[string]string
			var tr *testfs.Tree
			out := untilSent(t, func() string {
				tr = xr1UserHost(t)
				tr.File("/home/u/.npmrc", xr1UserNpmrc("hunter2"), testfs.UID, testfs.UserGID, 0o600)
				before = contentSnap(t, tr)
				p2d2UserApply(t, tr)
				return pol2Child(t, testfs.UID, tr, sig, "/home/u/.config/go/env", "remove", "--home-only")
			})
			if !strings.Contains(out, "stopped by "+unix.SignalName(sig)) {
				t.Errorf("POL1-3: remove under %s does not say it stopped:\n%s", unix.SignalName(sig), out)
			}
			if rout := xr1RunUser(t, tr, "remove", "--home-only"); !strings.Contains(rout, "EXIT 0\n") {
				t.Fatalf("the second remove:\n%s\n(first:\n%s)", rout, out)
			}
			sameContent(t, "remove under "+unix.SignalName(sig)+", then remove", before, contentSnap(t, tr))
		})
	}
}

// ---- PL2-5 ----

// PL2-5: a step that copies a user's ~/.npmrc (its token included) before
// writing it, and whose write is then refused (here a file size limit the
// copy is under and the merged file is not), dropped its record entry and
// named the copy nowhere. Now the refusal names it. The CONTROL: the write
// was refused after the copy was made, and the copy holds the file as it was.
func TestPL2_5RefusedWriteNamesTheCopy(t *testing.T) {
	const np = "/home/u/.npmrc"
	tr := xr1UserHost(t)
	orig := xr1UserNpmrc("hunter2")
	tr.File(np, orig, testfs.UID, testfs.UserGID, 0o600)
	out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperPolishUserLimit", tr.Root, strconv.Itoa(len(orig)+8), "apply", "--home-only")
	line := p2d2Line(out, np)
	copies := p2d2Copies(tr, np)
	if !strings.HasPrefix(line, "refused") || !strings.Contains(line, "file too large") || len(copies) != 1 {
		t.Fatalf("CONTROL: the write of %s was not refused after one copy (%v): %q\n%s", np, copies, line, out)
	}
	if got, _ := tr.Read(copies[0]); got != orig {
		t.Fatalf("CONTROL: the copy %s does not hold the file as it was", copies[0])
	}
	if !strings.Contains(line, "the file as it was is in the 0600 copy "+copies[0]+", which no record names") {
		t.Errorf("PL2-5: the refusal does not name the copy %s: %q", copies[0], line)
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, base64.StdEncoding.EncodeToString([]byte("hunter2"))) {
		t.Errorf("the token is in the output:\n%s", out)
	}
}

// ---- POL1-11 ----

// TestHelperPOL1_11 runs a non-root sch apply whose root half prints a
// refused line and fails.
func TestHelperPOL1_11(t *testing.T) {
	args := testfs.ChildArgs(t)
	pol2Hooks(args[0])
	runRootHelper = func(_ string, _ root.Options, _ bool, stdout, _ io.Writer) error {
		fmt.Fprintln(stdout, "refused       write_file      /etc/pip.conf: POL1-11 test refusal")
		return errors.New("exit status 1")
	}
	code, out, errs := runSch("", "sch", "apply")
	fmt.Printf("EXIT %d\nSTDOUT\n%sSTDERR\n%s", code, out, errs)
}

// POL1-11: when root's half printed its refusals and then failed, sch said
// root "failed without reporting results": it tested the buffer after
// copying it out. It now says a step was refused, under root's lines.
func TestPOL1_11RootOutputThenFailureIsNotSilent(t *testing.T) {
	tr := xr1UserHost(t)
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperPOL1_11", tr.Root)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "EXIT 1\n") || !strings.Contains(out, "POL1-11 test refusal") {
		t.Fatalf("CONTROL: root's refused line is not in the output:\n%s", out)
	}
	if strings.Contains(out, "without reporting results") {
		t.Errorf("POL1-11: sch says root reported nothing, under the lines it reported:\n%s", out)
	}
}

// ---- POL1-4 ----

// TestHelperPOL1_4InPlace runs, as root, in a mount namespace of its own (its
// parent starts it with CLONE_NEWNS, so nothing here outlives it). It puts a
// file holding what args[1] (a path in the tree args[0]) holds now, on a
// tmpfs of one page at args[2], over args[1] with a bind mount: a rename onto
// it fails with EBUSY, so the caller's half writes it in place, and that
// write runs out of space part way. Then it becomes uid 1000 and runs sch
// args[3:] in this process.
func TestHelperPOL1_4InPlace(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, dest, mnt := args[0], args[1], args[2]
	host := filepath.Join(treeRoot, dest)
	step := func(what string, err error) bool {
		if err != nil {
			fmt.Printf("SETUP %s: %v\n", what, err)
		}
		return err == nil
	}
	var st syscall.Stat_t
	content, err := os.ReadFile(host)
	if !step("read", err) || !step("stat", syscall.Stat(host, &st)) ||
		!step("private mounts", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")) ||
		!step("tmpfs", unix.Mount("tmpfs", mnt, "tmpfs", 0, fmt.Sprintf("size=%d,mode=0755", max(1, (len(content)+4095)/4096)*4096))) ||
		!step("file", os.WriteFile(mnt+"/f", content, 0o600)) ||
		!step("chown", os.Chown(mnt+"/f", int(st.Uid), int(st.Gid))) ||
		!step("chmod", os.Chmod(mnt+"/f", os.FileMode(st.Mode&0o777))) ||
		!step("bind", unix.Mount(mnt+"/f", host, "", unix.MS_BIND, "")) ||
		!step("groups", syscall.Setgroups([]int{})) || !step("gid", syscall.Setgid(testfs.UserGID)) || !step("uid", syscall.Setuid(testfs.UID)) {
		return
	}
	pol2Hooks(treeRoot)
	nowUTC = func() time.Time { return xr1Now }
	if xdg, ok := strings.CutPrefix(args[3], "XDG_CONFIG_HOME="); ok {
		os.Setenv("XDG_CONFIG_HOME", xdg)
		args = append(args[:3:3], args[4:]...)
	}
	code, out, errs := runSch("", append([]string{"sch"}, args[3:]...)...)
	after, _ := os.ReadFile(mnt + "/f")
	fmt.Printf("MOUNTED FILE %d bytes before, %d after\n", len(content), len(after))
	for _, n := range dirNames(filepath.Dir(host)) {
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(host), n)); err == nil && strings.HasPrefix(n, filepath.Base(host)+".") {
			fmt.Printf("COPY %s %d bytes\n", n, len(b))
		}
	}
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// POL1-4, the related case (the review's REASONED one, here MEASURED), and
// 2dpol2-1: the caller's half writes its own file in place when it cannot
// rename onto it (decision 5: EBUSY, a bind-mounted file). On 70f7874 a
// write that failed part way (here the tmpfs under the mount is full) was
// taken for success: the file was left empty, the copy of it as it was and
// the copy from before sch were both deleted, and remove said "restored".
// Now the step is refused ("may be incomplete") and the copy is kept; and
// --forget, which drops only an entry whose file no step changed, keeps the
// entry, saying why, so the next remove sees what the step did.
func TestPOL1_4UserForgetKeepsAFileTheRefusedStepChanged(t *testing.T) {
	const cd = "/home/u/.cargo/cooldown.toml"
	tr := xr1UserHost(t)
	tr.Dir("/home/u/.cargo", testfs.UID, testfs.UserGID, 0o755)
	orig := cargoCooldownMarker + "\n[[allow.exact]]\nname = \"orig\"\n" +
		strings.Repeat("# a comment line that makes the original larger than one page of tmpfs\n", 256)
	tr.File(cd, orig, testfs.UID, testfs.UserGID, 0o644)
	p2d2UserApply(t, tr)
	written, _ := tr.Read(cd)
	if written == orig || len(written) >= 4096 {
		t.Fatalf("setup: apply did not replace %s with a file of less than a page", cd)
	}
	out := fullMountRun(t, tr, cd, "remove", "--home-only", "--forget="+cd)
	if strings.Contains(out, fmt.Sprintf("MOUNTED FILE %d bytes before, %d after\n", len(written), len(orig))) {
		t.Fatalf("CONTROL: the in-place write did not fail part way:\n%s", out)
	}
	line := p2d2Line(out, cd)
	if !strings.HasPrefix(line, "refused") || !strings.Contains(line, "may be incomplete") {
		t.Errorf("2dpol2-1: an in-place write that failed part way is not refused as incomplete: %q", line)
	}
	if !strings.Contains(out, fmt.Sprintf(" %d bytes\n", len(written))) { // a COPY line
		t.Errorf("2dpol2-1: no copy of the file as it was before the failed write is left:\n%s", out)
	}
	if !strings.Contains(line, "--forget did not drop it") || !strings.Contains(out, "EXIT 1\n") {
		t.Errorf("POL1-4: --forget dropped an entry whose file the refused step had changed: %q", line)
	}
	if rec, _ := tr.Read(xr1UserRec); !strings.Contains(rec, `"`+cd+`"`) {
		t.Errorf("POL1-4: %s is no longer in your record", cd)
	}
	kept := false
	for _, cp := range p2d2Copies(tr, cd) {
		if b, _ := tr.Read(cp); b == orig {
			kept = true
		}
	}
	if !kept {
		t.Errorf("2dpol2-1: the copy from before sch is gone")
	}
	// The mount went with the child: the file in the tree is sch's, and a
	// plain remove puts the original back.
	if rout := xr1RunUser(t, tr, "remove", "--home-only"); !strings.Contains(rout, "EXIT 0\n") {
		t.Fatalf("remove afterwards:\n%s", rout)
	}
	if got, _ := tr.Read(cd); got != orig {
		t.Errorf("%s is not the original after remove", cd)
	}
}

func dirNames(dir string) []string {
	es, _ := os.ReadDir(dir)
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func fullMountRun(t *testing.T, tr *testfs.Tree, dest string, cli ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-test.run=^TestHelperPOL1_4InPlace$", "-test.count=1", "--", tr.Root, dest, t.TempDir()}
	c := exec.CommandContext(ctx, "/proc/self/exe", append(args, cli...)...)
	c.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	b, err := c.CombinedOutput()
	out := string(b)
	if err != nil && strings.Contains(err.Error(), "operation not permitted") {
		// PL2-6: under SCH_REQUIRE_ROOT_TESTS (CI's root run) a missing
		// mount namespace fails, as internal/plan's userns test does.
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatalf("no mount namespace here, and SCH_REQUIRE_ROOT_TESTS is set: %v", err)
		}
		t.Skipf("no mount namespace here: %v", err)
	}
	t.Logf("child:\n%s", out)
	if err != nil || strings.Contains(out, "SETUP ") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	return out
}

// remove puts the files back and then cannot save that in the record (here a
// mount point, which cannot be unlinked). The marker stays, as after a crash.
// A removal that is refused before it changed a file leaves none.
func TestRemoveThatCannotSaveItsRecord(t *testing.T) {
	const npmrc, own = "/home/u/.npmrc", "fund=true\n"
	tr := xr1UserHost(t)
	tr.File(npmrc, own, testfs.UID, testfs.UserGID, 0o600)
	p2d2UserApply(t, tr)
	out := fullMountRun(t, tr, xr1UserRec, "remove", "--home-only")
	if got, _ := tr.Read(npmrc); got != own || !strings.Contains(out, "EXIT 1\n") || !tr.Exists(xr1UserRec) {
		t.Fatalf("CONTROL: %q\n%s", got, out)
	}
	if !tr.Exists("/home/u/"+safefs.ApplyPending) || !strings.Contains(out, "stays in your home") {
		t.Error("the marker is gone, though the record still lists the files")
	}
	if again := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(again, "unfinished apply") {
		t.Errorf("the next apply:\n%s", again)
	}

	tr = xr1UserHost(t)
	p2d2UserApply(t, tr)
	rec, _ := tr.Read(xr1UserRec)
	tr.File(xr1UserRec, strings.Replace(rec, "{", "{ ", 1)+"x", testfs.UID, testfs.UserGID, 0o600)
	if out := xr1RunUser(t, tr, "remove", "--home-only"); !strings.Contains(out, "EXIT 1") || tr.Exists("/home/u/"+safefs.ApplyPending) {
		t.Errorf("refused before any change, and a marker is left:\n%s", out)
	}

	// The record is gone, and only the note of its folder cannot be updated.
	tr = xr1UserHost(t)
	if out := configRun(t, tr, "/home/u/cfg", "apply", "--home-only"); !strings.Contains(out, "EXIT 0") || !tr.Exists("/home/u/"+locationFile) {
		t.Fatalf("setup:\n%s", out)
	}
	out = fullMountRun(t, tr, "/home/u/"+locationFile, "XDG_CONFIG_HOME=/home/u/cfg", "remove", "--home-only")
	if !strings.Contains(out, "EXIT 1") || !strings.Contains(p2d2Line(out, locationFile), "refused") || tr.Exists("/home/u/cfg/supply-chain-hardening/record.json") {
		t.Fatalf("CONTROL:\n%s", out)
	}
	if tr.Exists("/home/u/"+safefs.ApplyPending) || strings.Contains(out, "stays in your home") {
		t.Errorf("a marker is left though the record is gone:\n%s", out)
	}
}

func TestIncompleteInPlaceApply(t *testing.T) {
	tr := xr1UserHost(t)
	const dest = "/home/u/.npmrc"
	original := "#" + strings.Repeat("x", unix.Getpagesize()-2) + "\n"
	tr.File(dest, original, testfs.UID, testfs.UserGID, 0600)
	out := fullMountRun(t, tr, dest, "apply", "--home-only")
	if !strings.Contains(out, "may be incomplete") || !strings.Contains(out, "EXIT 1") || !tr.Exists("/home/u/"+safefs.ApplyPending) {
		t.Fatalf("lost pending state after partial write: %s", out)
	}
	if retry := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(retry, "unfinished apply") || !strings.Contains(retry, "EXIT 1") {
		t.Fatal(retry)
	}
	for _, cp := range p2d2Copies(tr, dest) {
		if b, _ := tr.Read(cp); b == original {
			return
		}
	}
	t.Fatal("no original preserved")
}
