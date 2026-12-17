//go:build linux

package trust_test

// The descriptor-based checks under a racing swap (adopted from the step 2
// review, review-go-core.md; TestRaceLinkSwap failed on 2356c75: L1). Root does the
// swapping here (in production only root can change entries in a trusted
// directory), so this tests the mechanism, not an attack.

import (
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func swapLoop(t *testing.T, tr *testfs.Tree, a, b string, stop *atomic.Bool) {
	for !stop.Load() {
		if err := unix.Renameat2(unix.AT_FDCWD, tr.Path(a), unix.AT_FDCWD, tr.Path(b), unix.RENAME_EXCHANGE); err != nil {
			t.Error(err)
			return
		}
	}
}

// swapping runs swapLoop until the test ends, and waits for it then, so it
// never reports after the test, or its tree, is gone.
func swapping(t *testing.T, tr *testfs.Tree, a, b string) {
	var stop atomic.Bool
	done := make(chan struct{})
	go func() { defer close(done); swapLoop(t, tr, a, b, &stop) }()
	t.Cleanup(func() { stop.Store(true); <-done })
}

func ino(tr *testfs.Tree, p string) uint64 { st, _ := tr.Stat(p); return uint64(st.Ino) }

func TestRaceDirSwap(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/d/x")
	tr.File("/d/x/f", "good", 0, 0, 0o644)
	tr.Dir("/d/y", u, u, 0o755)           // a user's directory...
	tr.File("/d/y/f", "bad", 0, 0, 0o644) // ...holding a root file it can swap at will
	good, bad := ino(tr, "/d/x/f"), ino(tr, "/d/y/f")
	r := resolver(t, tr)
	swapping(t, tr, "/d/x", "/d/y")
	n, okN := 0, 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); n++ {
		h, err := r.OpenFile("/d/x/f", trust.Root())
		if err != nil {
			continue
		}
		okN++
		got := h.Info().Ino
		h.Close()
		if got == bad {
			t.Fatalf("after %d lookups: a file inside the user's directory was accepted", n)
		}
		if got != good {
			t.Fatalf("unexpected inode")
		}
	}
	t.Logf("%d lookups, %d accepted, none from the user's directory", n, okN)
}

func TestRaceLinkSwap(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/d/x", "/d/z")
	tr.File("/d/x/f", "good", 0, 0, 0o644)
	tr.File("/d/z/f", "trusted but not chosen by root", 0, 0, 0o644)
	tr.Link("/d/l", "x", 0, 0)
	tr.Link("/d/ul", "z", u, u) // a user's link to another trusted place
	bad := ino(tr, "/d/z/f")
	r := resolver(t, tr)
	swapping(t, tr, "/d/l", "/d/ul")
	n := 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); n++ {
		h, err := r.OpenFile("/d/l/f", trust.Root())
		if err != nil {
			continue
		}
		got := h.Info().Ino
		h.Close()
		if got == bad {
			t.Fatalf("after %d lookups: a user-owned link steered the walk", n)
		}
	}
	t.Logf("%d lookups, never steered", n)
}

func TestRaceFileKindSwap(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/d/dd")
	tr.File("/d/f", "file", 0, 0, 0o644)
	r := resolver(t, tr)
	swapping(t, tr, "/d/f", "/d/dd")
	n := 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); n++ {
		h, err := r.OpenFile("/d/f", trust.Root())
		if err != nil {
			continue
		}
		isDir := h.IsDir()
		h.Close()
		if isDir {
			t.Fatalf("after %d lookups: OpenFile returned a directory", n)
		}
	}
	t.Logf("%d lookups, never a directory", n)
}
