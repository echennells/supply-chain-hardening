//go:build linux || darwin

package safefs

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// TestHelperInPlaceWriteFails writes a user's ~/.npmrc in place (the rename
// fails with EBUSY, as onto a bind-mounted file), with a file size limit set
// just before, so the write fails part way. It prints the error, and the
// file and each copy beside it with their sizes.
func TestHelperInPlaceWriteFails(t *testing.T) {
	if os.Getenv("SCH_TEST_CHILD") != "1" {
		t.Skip("helper: runs only as a child")
	}
	tr, r := setup(t)
	withHooks(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "old\n", u, u, 0o600)
	h := openDir(t, r, "/home/u", trust.User(u))
	testHookRename = func(bool) error {
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 1024, Max: 1024}); err != nil {
			fmt.Println("CANNOT SET:", err)
		}
		return unix.EBUSY
	}
	_, err := CreateOrReplace(h, ".npmrc", []byte(strings.Repeat("n", 8192)), Options{UID: -1, GID: -1, Mode: 0o600, Prev: sum("old\n"), InPlace: true})
	if !errors.Is(err, ErrIncompleteWrite) {
		t.Fatalf("lost partial-write signal: %v", err)
	}
	fmt.Printf("ERR %v\n", err)
	for _, n := range tr.Entries("/home/u") {
		b, _ := tr.Read("/home/u/" + n)
		fmt.Printf("FILE %s %q\n", n, b[:min(len(b), 8)])
	}
}

// 2dpol2-1: an in-place write (a user's own file that cannot be renamed
// onto) that failed part way was taken for success, because the error went
// to a variable scoped to an if statement: the file was left truncated or
// partial, and the copy of it as it was, the only one, was deleted. Now the
// write is refused as incomplete and the copy is kept. The control: the
// write did fail part way.
func TestInPlaceWriteThatFailsKeepsTheCopy(t *testing.T) {
	testfs.RequireRoot(t)
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestHelperInPlaceWriteFails$", "-test.count=1")
	if exe, err := os.Executable(); err == nil {
		cmd.Path = exe
	}
	cmd.Env = append(os.Environ(), "SCH_TEST_CHILD=1")
	b, err := cmd.CombinedOutput()
	out := string(b)
	if err != nil || strings.Contains(out, "CANNOT SET") || strings.Contains(out, "SKIP") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	t.Logf("child:\n%s", out)
	if !strings.Contains(out, `FILE .npmrc "nnnnnnnn"`) && !strings.Contains(out, `FILE .npmrc ""`) {
		t.Fatalf("CONTROL: the in-place write did not happen, or did not fail part way:\n%s", out)
	}
	if !strings.Contains(out, "may be incomplete") {
		t.Errorf("2dpol2-1: an in-place write that failed part way was not refused:\n%s", out)
	}
	if !strings.Contains(out, `"old\n"`) {
		t.Errorf("2dpol2-1: no copy of the file as it was is left:\n%s", out)
	}
}
