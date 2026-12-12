//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// The signals of a run that may write: sch apply, sch remove, sch root-apply
// and sch root-remove, as root or not (reviews 2d-cleanup-1, CLN1-1, and
// 2d-polish-1, POL1-1 to POL1-3). run sets them up first, before anything is
// read or written, and they hold until the command returns.
//
// What can reach the process: a root sch's caller signals it through sudo,
// which relays SIGINT, SIGQUIT, SIGTSTP, SIGTERM, SIGHUP, SIGPIPE, SIGUSR1,
// SIGUSR2 and SIGCONT to the command and answers SIGALRM with SIGHUP and
// SIGTERM (then SIGKILL two seconds later); the terminal sends SIGINT, SIGQUIT
// and SIGTSTP from the keyboard, SIGHUP on a hangup, SIGTTIN and SIGTTOU to a
// background reader or writer, and SIGWINCH; a caller who is not root signals
// its own sch as it likes. Go's defaults end a program on SIGINT, SIGTERM and
// SIGHUP, end it with a goroutine dump on SIGQUIT, and stop it on SIGTSTP,
// SIGTTIN and SIGTTOU; the others it ignores (SIGPIPE from kill included;
// only a write to a closed standard output or error ends it). A run ended
// between changing a file and writing its record leaves that file out of the
// record, with its copy named nowhere (CLN1-1 for root; POL1-3: a ^C in the
// caller's own half did the same to ~/.npmrc).
//
// So, for the whole process:
//   - SIGINT, SIGTERM, SIGHUP and SIGQUIT are caught. The first one cancels
//     stopCtx: every half checks it between steps, finishes the step in
//     progress, reports each step not started as interrupted, writes its
//     record for the steps done, and no half starts after it (POL1-2: root
//     as the caller runs both halves in one process). A signal of these four
//     that the process was started with ignored (nohup, a non-interactive
//     shell's background job) stays ignored: Go keeps an inherited SIG_IGN
//     for SIGHUP and SIGINT (signal.Ignored), and the run then goes to the
//     end, as the caller asked. Go replaces an inherited SIG_IGN for SIGQUIT
//     and SIGTERM with its own handler before main, so those always stop it.
//   - As root, SIGTSTP, SIGTTIN, SIGTTOU and SIGPIPE are ignored (SIG_IGN), so
//     root is never stopped part way, and a write to a closed output fails
//     rather than ends it. They are ignored, not caught: with TOSTOP set, a
//     background process's write to its terminal with SIGTTOU caught makes
//     the kernel signal its group and restart the write, again and again
//     (POL1-1: root spun at 100% CPU); ignored, the write goes ahead. A
//     background read with SIGTTIN ignored fails with EIO at once, instead
//     of the same loop (caught) or a stop (Go's default). Setting SIG_IGN also
//     discards any of the four that was pending, and a blocked SIGTTOU or
//     SIGTTIN counts as ignored for the terminal.
//   - Not as root, those four keep their defaults: the person may stop their
//     own sch with ^Z and resume it (a stopped process changes nothing), and
//     sch writes its own output only after its records.
//   - As root, nothing is written to standard output or error until the
//     command has returned (heldOutput): its records are written and its
//     lock released. Then SIGTTOU goes back to SIG_DFL (PL2-2), and the
//     output is written. In the background of a terminal with TOSTOP set,
//     root is then stopped, holding nothing, until it is brought to the
//     foreground, as v2 is; with SIGTTOU ignored, sudo spun on the write
//     instead, and without use_pty then printed a false "unable to execute"
//     (review 2d-polish2-1). SIGTTOU is put back with the system call itself
//     (sigDefault): os/signal.Reset does not undo signal.Ignore (PL2-8).
//
// SIGKILL cannot be caught: a run killed with it (or by a crash or a power
// loss) can still leave a file out of the record (docs/v3/README.md,
// docs/v3/inherited-state.md).
type stops struct {
	ctx     context.Context
	c       chan os.Signal
	got     os.Signal // set before ctx is cancelled
	ignored bool      // root: SIGTSTP, SIGTTIN, SIGTTOU and SIGPIPE are ignored
}

// stopNames are the signals that stop a run, by name.
var stopNames = map[os.Signal]string{syscall.SIGINT: "SIGINT", syscall.SIGTERM: "SIGTERM", syscall.SIGHUP: "SIGHUP", syscall.SIGQUIT: "SIGQUIT"}

// curStops is the running command's (run sets it); nil when the command
// writes nothing, or when a test calls a command without run.
var curStops *stops

// stopCtx is cancelled at the first stop signal; never, without curStops.
// A variable, as newResolver and homeOf are, so a test can stop a run at an
// exact step.
var stopCtx = func() context.Context {
	if curStops == nil {
		return context.Background()
	}
	return curStops.ctx
}

// startStops sets the process's signals up as above.
func startStops(asRoot bool) *stops {
	if asRoot {
		signal.Ignore(syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &stops{ctx: ctx, c: make(chan os.Signal, 1), ignored: asRoot}
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		if !signal.Ignored(sig) {
			signal.Notify(s.c, sig)
		}
	}
	go func() {
		s.got = <-s.c
		cancel()
	}()
	return s
}

// end returns the name of the stop signal that came while the command ran
// ("" if none did). It runs when the command has returned: its records are
// written and its report printed. The four stay caught, and what root
// ignores stays ignored, until the process exits: a stop signal after this
// point changes nothing, and does not end the process either (with Go's
// default back, a late SIGINT would end it before it printed this note, and
// with the exit status of a signal). It wakes no goroutine: one woken here,
// as the process exits, made the runtime start a thread whose clone the
// exit cut short, and the privilege-separation harness rightly refuses a
// trace with a process it cannot place (CI, privsep v3-05 on ca0e40b).
func (s *stops) end() string {
	if s.ctx.Err() != nil {
		return stopNames[s.got]
	}
	select {
	case sig := <-s.c: // came as the command returned
		return stopNames[sig]
	default:
		return ""
	}
}

// ttouDefault puts SIGTTOU back to SIG_DFL where root ignored it. It runs
// once the command has returned, before root writes any output (PL2-2).
func (s *stops) ttouDefault() error {
	if !s.ignored {
		return nil
	}
	return sigDefault(syscall.SIGTTOU)
}

// heldOutput keeps what a root command writes to standard output and error,
// in order, until flush writes it to the real ones (PL2-2).
type heldOutput struct {
	mu     sync.Mutex
	chunks []heldChunk
}

type heldChunk struct {
	w io.Writer
	b []byte
}

type heldWriter struct {
	h *heldOutput
	w io.Writer
}

func (hw heldWriter) Write(b []byte) (int, error) {
	hw.h.mu.Lock()
	defer hw.h.mu.Unlock()
	hw.h.chunks = append(hw.h.chunks, heldChunk{hw.w, bytes.Clone(b)})
	return len(b), nil
}

// writer is a writer whose bytes go to w at flush.
func (h *heldOutput) writer(w io.Writer) io.Writer { return heldWriter{h, w} }

// flush writes everything held, in the order it was written. A write that
// fails (a closed pipe: root ignores SIGPIPE) is passed over.
func (h *heldOutput) flush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.chunks {
		c.w.Write(c.b)
	}
	h.chunks = nil
}

// runtimeEnvRefusal refuses a root run that has GODEBUG or GOTRACEBACK set
// (PL2-3). The Go runtime reads both from the environment before main, and
// they change how it runs: debug settings (GODEBUG: traces it prints, how it
// manages memory, which defaults older Go versions had) and what a crash
// prints or dumps (GOTRACEBACK=crash makes a core). Refusing before anything
// is read or written keeps every file root reads (some hold tokens) and
// every write it makes out of a runtime they changed. It cannot undo what
// the runtime did with them before main: it has parsed them and started what
// they ask for at start-up (a trace on standard error, a memory setting, a
// core if it crashes there), all before sch has read anything but its own
// binary and environment. Only a sudoers rule with SETENV (which ALL
// implies) or env_keep, or root's own shell, passes them to a root sch; sch
// apply gives sudo PATH and LC_ALL only.
func runtimeEnvRefusal(asRoot bool) error {
	if !asRoot {
		return nil
	}
	k := ""
	switch {
	case os.Getenv("GODEBUG") != "":
		k = "GODEBUG"
	case os.Getenv("GOTRACEBACK") != "":
		k = "GOTRACEBACK"
	default:
		return nil
	}
	return errors.New(k + " is set in its environment, and it changes how the Go runtime runs a root sch; run it without " + k)
}

// stoppedNote is the line a run a stop signal cut short ends with.
func stoppedNote(cmd, name string) string {
	half := ""
	switch cmd {
	case "root-apply":
		half = "root's half "
	case "root-remove":
		half = "root's remove half "
	}
	return "sch: " + half + "stopped by " + name + " after the step in progress; the steps not started are reported as interrupted"
}
