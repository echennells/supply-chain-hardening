//go:build linux || darwin

// Package proc is how a privileged sch starts anything (engineering rules 1.4,
// 1.6, M2 in the step 2 review): only a binary the trust package has just
// judged (OpenExec), executed through that descriptor where the platform can,
// with a fixed environment, "/" as its directory, /dev/null as stdin, a new
// session (so no controlling terminal), a parent-death signal (Linux), a
// timeout, and bounded output. Scripts are refused: their interpreter would
// run unjudged.
//
// SanitizeFDs, called first in main, marks every inherited descriptor from 3
// up close-on-exec, so nothing the caller left open reaches any child.
package proc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Env is a child's whole environment.
var Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent"}

// Timeout bounds one child, and WaitDelay how long after that a grandchild
// still holding its output may keep the run waiting (os/exec: without it,
// Wait blocks until every holder of the pipe exits). MaxOutput caps what is
// kept of its stdout. Variables so a test can shorten them.
var (
	Timeout   = 10 * time.Second
	WaitDelay = 2 * time.Second
)

const MaxOutput = 64 << 10

// SanitizeFDs marks every descriptor from 3 up close-on-exec.
func SanitizeFDs() error { return sanitizeFDs() }

// RunTrusted runs exe (from trust's OpenExec) with args and returns its
// stdout. A non-zero exit, a timeout or too much output is an error.
func RunTrusted(ctx context.Context, exe *trust.Handle, args ...string) ([]byte, error) {
	if err := exe.CheckExec(); err != nil {
		return nil, err
	}
	if err := checkBinary(exe); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cmd := command(ctx, exe)
	cmd.Args = append([]string{filepath.Base(exe.Path())}, args...)
	cmd.Env = Env
	cmd.Dir = "/"
	cmd.Stdin = nil // /dev/null
	out := &capped{max: MaxOutput}
	cmd.Stdout, cmd.Stderr = out, io.Discard
	cmd.WaitDelay = WaitDelay
	// Linux's Pdeathsig follows the thread that started the child: keep that
	// thread until the child is gone.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
			return nil, fmt.Errorf("%s: did not finish within %v; killed", trust.Quote(exe.Path()), Timeout)
		}
		return nil, fmt.Errorf("%s: %v", trust.Quote(exe.Path()), err)
	}
	if out.over {
		return nil, fmt.Errorf("%s: more than %d bytes of output", trust.Quote(exe.Path()), MaxOutput)
	}
	return out.Bytes(), nil
}

// checkBinary refuses anything but a native executable: a "#!" script would
// make the kernel start an interpreter nobody judged.
func checkBinary(exe *trust.Handle) error {
	var head [4]byte
	if n, err := exe.File().ReadAt(head[:], 0); n < 4 || (err != nil && !errors.Is(err, io.EOF)) {
		return fmt.Errorf("%s: too short to be an executable", trust.Quote(exe.Path()))
	}
	if bytes.HasPrefix(head[:], []byte("#!")) {
		return fmt.Errorf("%s: a script; its interpreter is not judged, so it is not run", trust.Quote(exe.Path()))
	}
	if !nativeMagic(head) {
		return fmt.Errorf("%s: not a native executable", trust.Quote(exe.Path()))
	}
	return nil
}

// capped keeps the first max bytes written to it and notes any excess.
type capped struct {
	bytes.Buffer
	max  int
	over bool
}

func (w *capped) Write(p []byte) (int, error) {
	if room := w.max - w.Len(); room < len(p) {
		w.over = true
		if room > 0 {
			w.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return w.Buffer.Write(p)
}
