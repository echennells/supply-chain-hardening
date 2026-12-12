//go:build linux

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

// What needs the stopCtx seam, which 70f7874 does not have: pol2Sync for
// the signal tests in polish2_control_test.go, and a control for round 1
// of 2d-polish2 itself, which fails on c4eae51, the round's first commit,
// and passes after it.

func init() {
	pol2Sync = func(sig syscall.Signal, sent *atomic.Bool, changed func() bool) {
		orig := stopCtx
		_, stops := stopNames[sig]
		stopCtx = func() context.Context { return pol2Delivered{orig(), sent, changed, stops} }
	}
}

// pol2Delivered is the run's own stop context, whose Err waits, once the
// watcher has sent its signal or the file it watches has changed (it then
// sends one), until the watcher has sent it and, for a stop signal, until
// the signal has cancelled the context (5 s at most): the run then meets the
// signal at its next check after the change, as it would on an idle host.
type pol2Delivered struct {
	context.Context
	sent    *atomic.Bool
	changed func() bool
	stops   bool // the signal cancels the context; the run holds or ignores any other
}

func (d pol2Delivered) Err() error {
	if d.sent.Load() || d.changed() {
		for i := 0; i < 500 && (!d.sent.Load() || d.stops && d.Context.Err() == nil); i++ {
			time.Sleep(10 * time.Millisecond)
		}
	}
	return d.Context.Err()
}

// pol2StopWhenReplaced is a stop that comes as soon as path is no longer the
// file it was (a step replaced it), checked where the run checks for a stop
// signal: between steps.
type pol2StopWhenReplaced struct {
	context.Context
	path string
	ino  uint64
}

func (s pol2StopWhenReplaced) Err() error {
	var st unix.Stat_t
	if err := unix.Lstat(s.path, &st); err == nil && st.Ino != s.ino {
		return context.Canceled
	}
	return nil
}

// TestHelperPOL2StopAfterNpmrc is TestHelperXR1User with a stop that comes
// right after the step that replaces ~/.npmrc, the plan's first.
func TestHelperPOL2StopAfterNpmrc(t *testing.T) {
	args := testfs.ChildArgs(t)
	p := filepath.Join(args[0], "home/u/.npmrc")
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		fmt.Printf("SETUP %v\n", err)
		return
	}
	stopCtx = func() context.Context { return pol2StopWhenReplaced{context.Background(), p, st.Ino} }
	TestHelperXR1User(t)
}

// POL1-3, at the one place the signal tests in polish2_control_test.go
// meet only now and then (4 runs in 120, MEASURED in round 1): a stop right
// after ~/.npmrc was merged, before the step that makes ~/.config, where the
// record goes. The record was then not written, and nothing said so:
// ~/.npmrc merged, its copy named nowhere, as in POL1-3 itself. The record
// is written now (sch makes ~/.config 0700, as that step would have, and
// records that it made it), and remove puts everything back.
func TestPOL1_3StopBeforeTheRecordDirectoryIsMade(t *testing.T) {
	tr := xr1UserHost(t)
	tr.File("/home/u/.npmrc", xr1UserNpmrc("hunter2"), testfs.UID, testfs.UserGID, 0o600)
	before := contentSnap(t, tr)
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperPOL2StopAfterNpmrc", tr.Root, "apply", "--home-only")
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if !strings.Contains(out, "EXIT 1\n") || !regexp.MustCompile(`(?m)^replaced +merge_npmrc +/home/u/\.npmrc`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^refused +ensure_dir +/home/u/\.config: interrupted before this step`).MatchString(out) {
		t.Fatalf("CONTROL: the stop did not come between the ~/.npmrc step and the ~/.config step:\n%s", out)
	}
	if rec, _ := tr.Read(xr1UserRec); !strings.Contains(rec, `"/home/u/.npmrc"`) {
		t.Fatalf("POL1-3: ~/.npmrc was merged and the record was not written:\n%s", out)
	}
	if st, ok := tr.Stat("/home/u/.config"); !ok {
		t.Errorf("~/.config is missing")
	} else if st.Mode&0o7777 != 0o700 {
		t.Errorf("~/.config: mode %04o; want 0700 (XR1-1)", st.Mode&0o7777)
	}
	if rout := xr1RunUser(t, tr, "remove", "--home-only"); !strings.Contains(rout, "EXIT 0\n") {
		t.Fatalf("remove afterwards:\n%s\n(apply:\n%s)", rout, out)
	}
	sameContent(t, "apply stopped after ~/.npmrc, then remove", before, contentSnap(t, tr))
}
