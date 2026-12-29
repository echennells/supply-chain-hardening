//go:build linux || darwin

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// TestHelperSigDefault sets up the stop signals as a root run does (SIGTTOU
// ignored), puts SIGTTOU back with sigDefault when args[0] is "default",
// then sends itself SIGTTOU.
func TestHelperSigDefault(t *testing.T) {
	args := testfs.ChildArgs(t)
	st := startStops(true)
	if args[0] == "default" {
		if err := st.ttouDefault(); err != nil {
			fmt.Println("SIGDEFAULT:", err)
			return
		}
	}
	syscall.Kill(os.Getpid(), syscall.SIGTTOU)
	time.Sleep(200 * time.Millisecond)
	fmt.Println("NOT STOPPED")
}

// PL2-2, PL2-8: after sigDefault (rt_sigaction on Linux, sigaction on macOS,
// with SIG_DFL), a SIGTTOU stops the process; with it still ignored (the
// CONTROL, and what os/signal.Reset leaves) it does not. The child is in its
// own process group, whose parent (this test) is in another group of the same
// session: not orphaned, so the kernel does not discard the stop.
func TestSigDefaultMakesSIGTTOUStopAgain(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"default", "ignored"} {
		// The child writes to a file, not through a copying goroutine: it is
		// reaped with Wait4, never with Wait.
		out, err := os.CreateTemp(t.TempDir(), "out")
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command(self, "-test.run=^TestHelperSigDefault$", "-test.count=1", "--", mode)
		c.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
		c.Stdout, c.Stderr = out, out
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		pid, got := c.Process.Pid, "running"
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var ws syscall.WaitStatus
			wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG|syscall.WUNTRACED, nil)
			if err != nil {
				t.Fatal(err)
			}
			if wpid != pid {
				continue
			}
			switch {
			case ws.Stopped():
				got = "stopped by " + ws.StopSignal().String()
				syscall.Kill(pid, syscall.SIGKILL)
				syscall.Wait4(pid, &ws, 0, nil)
			case ws.Exited():
				got = fmt.Sprintf("exited %d", ws.ExitStatus())
			default:
				got = ws.Signal().String()
			}
			break
		}
		if got == "running" {
			syscall.Kill(pid, syscall.SIGKILL)
		}
		c.Process.Release()
		b, err := os.ReadFile(out.Name())
		out.Close()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case mode == "default" && got != "stopped by "+syscall.SIGTTOU.String():
			t.Errorf("PL2-2: after sigDefault, SIGTTOU did not stop the process: %s\n%s", got, b)
		case mode == "ignored" && (got != "exited 0" || !strings.Contains(string(b), "NOT STOPPED")):
			t.Errorf("CONTROL: with SIGTTOU ignored, the process did not run on: %s\n%s", got, b)
		}
	}
}

// PL2-2: a root run's output is held, in the order it was written across
// standard output and error, until flush; a failed write is passed over.
func TestHeldOutputKeepsOrder(t *testing.T) {
	var both bytes.Buffer
	h := &heldOutput{}
	o, e := h.writer(&both), h.writer(failWriter{&both})
	fmt.Fprint(o, "1 out\n")
	fmt.Fprint(e, "2 err\n")
	fmt.Fprint(o, "3 out\n")
	if both.Len() != 0 {
		t.Fatalf("written before flush: %q", both.String())
	}
	h.flush()
	if both.String() != "1 out\n2 err!\n3 out\n" {
		t.Fatalf("flushed %q", both.String())
	}
	h.flush()
	if both.String() != "1 out\n2 err!\n3 out\n" {
		t.Fatalf("a second flush wrote again: %q", both.String())
	}
}

// failWriter writes a marked copy, then fails, as a closed pipe would.
type failWriter struct{ b *bytes.Buffer }

func (f failWriter) Write(p []byte) (int, error) {
	f.b.WriteString(strings.TrimSuffix(string(p), "\n") + "!\n")
	return 0, syscall.EPIPE
}

// PL2-3: a root run refuses with GODEBUG or GOTRACEBACK set (not empty);
// not as root, and with neither set, it goes ahead.
func TestRuntimeEnvRefusal(t *testing.T) {
	for _, k := range []string{"GODEBUG", "GOTRACEBACK"} {
		t.Setenv("GODEBUG", "")
		t.Setenv("GOTRACEBACK", "")
		if err := runtimeEnvRefusal(true); err != nil {
			t.Fatalf("CONTROL: refused with both empty: %v", err)
		}
		t.Setenv(k, "secret-value")
		err := runtimeEnvRefusal(true)
		if err == nil || !strings.HasPrefix(err.Error(), k+" is set") || strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("%s set: %v", k, err)
		}
		if err := runtimeEnvRefusal(false); err != nil {
			t.Fatalf("not as root, %s set: %v", k, err)
		}
	}
}

// PL2-1: root-apply's options and apply --plan - are refused from a terminal
// or another character device; a pipe, a file or a reader goes ahead.
func TestIsDevice(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	f, err := os.CreateTemp(t.TempDir(), "opts")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, c := range []struct {
		name string
		r    io.Reader
		want bool
	}{{"/dev/null", null, true}, {"a pipe", pr, false}, {"a file", f, false}, {"a reader", strings.NewReader("{}"), false}} {
		if got := isDevice(c.r); got != c.want {
			t.Errorf("%s: isDevice %v, want %v", c.name, got, c.want)
		}
	}
}
