//go:build linux || darwin

package proc

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// helperArgs returns the args after "--" when this test binary runs as the
// child of a test here (RunTrusted passes no environment, so the mode comes
// from the arguments), or nil.
func helperArgs(mode string) []string {
	a := flag.Args()
	if len(a) > 0 && a[0] == mode {
		return a[1:]
	}
	return nil
}

type report struct {
	Pid, Sid, Pgid, UID int
	FDs                 [][2]uint64 // dev, ino of every open fd
	TTY                 string
	StdinRdev           uint64
	Env                 []string
	Cwd                 string
}

// TestHelperChild is the probe: it reports what it inherited, or sleeps.
func TestHelperChild(t *testing.T) {
	if a := helperArgs("proc-hang"); a != nil {
		// Start a grandchild that holds our stdout, then hang.
		exe, _ := os.Executable()
		gc := exec.Command(exe, "-test.run=^TestHelperChild$", "--", "proc-sleep", a[0])
		gc.Stdout = os.Stdout
		gc.Start()
		time.Sleep(60 * time.Second)
		return
	}
	if a := helperArgs("proc-sleep"); a != nil {
		os.WriteFile(a[0], []byte(strconv.Itoa(os.Getpid())), 0o644)
		time.Sleep(60 * time.Second)
		return
	}
	if helperArgs("proc-report") == nil {
		t.Skip("helper")
	}
	r := report{Pid: os.Getpid(), Pgid: unix.Getpgrp(), UID: os.Getuid(), Env: os.Environ()}
	r.Sid, _ = unix.Getsid(0)
	r.Cwd, _ = os.Getwd()
	for fd := 0; fd < 1024; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil {
			r.FDs = append(r.FDs, [2]uint64{uint64(st.Dev), uint64(st.Ino)})
		}
	}
	if fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY, 0); err == nil {
		r.TTY = "opened"
		unix.Close(fd)
	} else {
		r.TTY = err.Error()
	}
	var st unix.Stat_t
	if unix.Fstat(0, &st) == nil {
		r.StdinRdev = uint64(st.Rdev)
	}
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
}

// probeTree copies this test binary into a fake root as a root-owned
// executable, the way a trusted tool sits on a host.
func probeTree(t *testing.T) (*testfs.Tree, *trust.Resolver, *trust.Handle) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.Path("/usr/bin/probe"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	h, err := r.OpenExec("/usr/bin/probe", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return tr, r, h
}

// M2: a child root starts holds none of root's inherited descriptors, runs in
// its own session with no controlling terminal, reads /dev/null, and has
// exactly the fixed environment.
func TestChildInheritsNothing(t *testing.T) {
	_, _, probe := probeTree(t)
	secret := filepath.Join(t.TempDir(), "root-only")
	os.WriteFile(secret, []byte("ROOT-ONLY"), 0o600)
	fd, err := syscall.Open(secret, syscall.O_RDONLY, 0) // inherited, not close-on-exec
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var sst unix.Stat_t
	unix.Fstat(fd, &sst)
	if err := SanitizeFDs(); err != nil {
		t.Fatal(err)
	}
	out, err := RunTrusted(context.Background(), probe, "-test.run=^TestHelperChild$", "--", "proc-report")
	if err != nil {
		t.Fatal(err)
	}
	var r report
	line := out[strings.IndexByte(string(out), '{'):]
	if err := json.Unmarshal([]byte(strings.SplitN(string(line), "\n", 2)[0]), &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if slices.Contains(r.FDs, [2]uint64{uint64(sst.Dev), uint64(sst.Ino)}) {
		t.Fatal("the child holds root's inherited descriptor")
	}
	if r.Sid != r.Pid || r.Pgid != r.Pid {
		t.Fatalf("child pid %d sid %d pgid %d; want its own session and group", r.Pid, r.Sid, r.Pgid)
	}
	if psid, _ := unix.Getsid(0); psid == r.Sid {
		t.Fatal("child shares the parent's session")
	}
	if r.TTY == "opened" {
		t.Fatal("the child opened a controlling terminal")
	}
	var null unix.Stat_t
	unix.Stat("/dev/null", &null)
	if r.StdinRdev != uint64(null.Rdev) {
		t.Fatal("stdin is not /dev/null")
	}
	if !slices.Equal(r.Env, Env) || r.Cwd != "/" {
		t.Fatalf("env %q cwd %q", r.Env, r.Cwd)
	}
}

func TestSanitizeFDs(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := unix.Dup(int(f.Fd())) // dup clears close-on-exec
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if fl, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); fl&unix.FD_CLOEXEC != 0 {
		t.Fatal("CONTROL: dup should have cleared FD_CLOEXEC")
	}
	if err := SanitizeFDs(); err != nil {
		t.Fatal(err)
	}
	if fl, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); fl&unix.FD_CLOEXEC == 0 {
		t.Fatal("fd still inheritable")
	}
	for _, std := range []int{0, 1, 2} { // stdio untouched
		if fl, err := unix.FcntlInt(uintptr(std), unix.F_GETFD, 0); err == nil && fl&unix.FD_CLOEXEC != 0 {
			t.Fatalf("fd %d marked close-on-exec", std)
		}
	}
}

// R1: the child dies with the process that started it (Linux).
func TestChildDiesWithItsParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("macOS has no parent-death signal")
	}
	tr, _, _ := probeTree(t)
	pidFile := filepath.Join(tr.Root, "child.pid")
	parent := exec.Command("/proc/self/exe", "-test.run=^TestHelperParent$", "--", "proc-parent", tr.Root, pidFile)
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	var child int
	for i := 0; i < 200 && child == 0; i++ {
		time.Sleep(25 * time.Millisecond)
		b, _ := os.ReadFile(pidFile)
		child, _ = strconv.Atoi(string(b))
	}
	if child == 0 {
		parent.Process.Kill()
		t.Fatal("the child never started")
	}
	parent.Process.Kill()
	parent.Wait()
	for i := 0; i < 200; i++ {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child))
		if err != nil || strings.Contains(string(b), ") Z ") {
			return // gone, or a zombie waiting to be reaped
		}
		time.Sleep(25 * time.Millisecond)
	}
	syscall.Kill(child, syscall.SIGKILL)
	t.Fatal("the child outlived its parent")
}

// TestHelperParent starts a sleeping probe through RunTrusted and waits.
func TestHelperParent(t *testing.T) {
	a := helperArgs("proc-parent")
	if a == nil {
		t.Skip("helper")
	}
	r, err := trust.Open(a[0])
	if err != nil {
		t.Fatal(err)
	}
	h, err := r.OpenExec("/usr/bin/probe", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	RunTrusted(context.Background(), h, "-test.run=^TestHelperChild$", "--", "proc-sleep", a[1])
}

func TestRunTrustedRefuses(t *testing.T) {
	tr, r, _ := probeTree(t)
	tr.File("/usr/bin/script", "#!/bin/sh\necho hi\n", 0, 0, 0o755)
	tr.File("/usr/bin/data", "\x00\x01\x02\x03\x04", 0, 0, 0o755)
	tr.File("/usr/bin/tiny", "x", 0, 0, 0o755)
	for _, c := range [][2]string{{"/usr/bin/script", "a script"}, {"/usr/bin/data", "not a native executable"}, {"/usr/bin/tiny", "too short"}} {
		h, err := r.OpenExec(c[0], trust.Root())
		if err != nil {
			t.Fatal(err)
		}
		_, err = RunTrusted(context.Background(), h)
		h.Close()
		if err == nil || !strings.Contains(err.Error(), c[1]) {
			t.Fatalf("%s: %v", c[0], err)
		}
	}
	// A non-zero exit is an error (CONTROL: the probe binary itself runs).
	h, _ := r.OpenExec("/usr/bin/probe", trust.Root())
	defer h.Close()
	if _, err := RunTrusted(context.Background(), h, "-test.run=^TestNoSuchTest$"); err != nil {
		t.Fatalf("CONTROL: %v", err)
	}
	if _, err := RunTrusted(context.Background(), h, "-test.bogusflag"); err == nil {
		t.Fatal("a failing child was not an error")
	}
}

// F3: a child that hangs, with a grandchild still holding its output, is
// killed at the timeout and the run returns within the timeout plus WaitDelay.
func TestHungChildIsKilled(t *testing.T) {
	tr, _, probe := probeTree(t)
	savedT, savedW := Timeout, WaitDelay
	Timeout, WaitDelay = time.Second, time.Second
	defer func() { Timeout, WaitDelay = savedT, savedW }()
	pidFile := filepath.Join(tr.Root, "grandchild.pid")
	start := time.Now()
	_, err := RunTrusted(context.Background(), probe, "-test.run=^TestHelperChild$", "--", "proc-hang", pidFile)
	took := time.Since(start)
	if b, _ := os.ReadFile(pidFile); len(b) > 0 {
		if pid, _ := strconv.Atoi(string(b)); pid > 0 {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("hung child: %v", err)
	}
	if took > 8*time.Second {
		t.Fatalf("RunTrusted took %v: Wait blocked on the grandchild's pipe", took)
	}
}

// M32: RunTrusted re-checks what it runs (exec bit, nosuid mount), whatever
// handle it is given: OpenFile does not check either.
func TestRunTrustedRechecksExec(t *testing.T) {
	tr, r, _ := probeTree(t)
	exe, _ := os.Executable()
	b, _ := os.ReadFile(exe)
	os.WriteFile(tr.Path("/usr/bin/noexec"), b, 0o644)
	os.Chmod(tr.Path("/usr/bin/noexec"), 0o644)
	h, err := r.OpenFile("/usr/bin/noexec", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	_, err = RunTrusted(context.Background(), h, "-test.run=^$")
	h.Close()
	if err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("a non-executable file ran: %v", err)
	}
	// On a nosuid mount (Linux /dev/shm), through an OpenFile handle.
	var st syscall.Statfs_t
	if runtime.GOOS != "linux" || syscall.Statfs("/dev/shm", &st) != nil || st.Flags&0x2 == 0 {
		t.Log("no nosuid mount here; the exec-bit half ran")
		return
	}
	dir, err := os.MkdirTemp("/dev/shm", "sch-test-")
	if err != nil {
		t.Log(err)
		return
	}
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "probe"), b, 0o755)
	rr, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	h, err = rr.OpenFile("/probe", trust.Root())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := RunTrusted(context.Background(), h, "-test.run=^$"); err == nil || !strings.Contains(err.Error(), "nosuid") {
		t.Fatalf("a binary on a nosuid mount ran: %v", err)
	}
}

// I-e / N07: when RLIMIT_NOFILE exceeds maxWalk, markUpToLimit refuses rather
// than silently walking only part of the descriptor table.
func TestMarkUpToLimitRefusesLargeLimit(t *testing.T) {
	saved := maxWalk
	maxWalk = 1
	defer func() { maxWalk = saved }()
	if err := markUpToLimit(); err == nil || !strings.Contains(err.Error(), "too large to walk") {
		t.Fatalf("markUpToLimit with maxWalk=1: %v", err)
	}
}
