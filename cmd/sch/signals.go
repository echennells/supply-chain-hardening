//go:build linux || darwin

package main

import (
	"context"
	"os"
	"os/signal"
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
//
// SIGKILL cannot be caught: a run killed with it (or by a crash or a power
// loss) can still leave a file out of the record (docs/v3/README.md,
// docs/v3/inherited-state.md).
type stops struct {
	ctx context.Context
	c   chan os.Signal
	got os.Signal // set before ctx is cancelled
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
	s := &stops{ctx: ctx, c: make(chan os.Signal, 1)}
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
