//go:build linux || darwin

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// S3C2-2 (decision 23, v2 parity): sch apply checks both halves before it
// writes anything, and one refusal in either means nothing is written, the
// other half included. Root as the invoker (both halves in this process).
// On 4ac513c the user half and every other root file were written around the
// refusal. CONTROL: with the foreign file gone, the same apply writes both.
func TestApplyRefusalInEitherHalfWritesNothing(t *testing.T) {
	for _, c := range []struct{ name, path, content string }{
		{"root half", "/etc/pip.conf", "[global]\nindex-url = https://corp.example/simple\n"},
		{"user half", "/var/roothome/.yarnrc.yml", "npmAuthToken: SECRET-1\n"},
	} {
		tr := fakeHost(t)
		t.Setenv("SUDO_UID", "")
		tr.Dirs("/etc")
		tr.File(c.path, c.content, 0, 0, 0o644)
		before := tr.Snapshot()
		code, out, errs := runSch("", "sch", "apply", "--env-layer")
		tr.SameSnapshot(before)
		if code != 1 || !strings.Contains(out, "checked only, nothing was changed") || !strings.Contains(errs, "nothing was changed") ||
			strings.Contains(out+errs, "SECRET") {
			t.Fatalf("%s: %d\n%s%s", c.name, code, out, errs)
		}
		if !strings.Contains(out, "refused") || !strings.Contains(out, filepath.Base(c.path)) {
			t.Fatalf("%s: the refusal is not shown:\n%s", c.name, out)
		}
		// CONTROL: nothing to refuse, both halves written.
		os.Remove(tr.Path(c.path))
		code, out, errs = runSch("", "sch", "apply", "--env-layer")
		if code != 0 || !tr.Exists("/var/roothome/.npmrc") || !tr.Exists("/etc/npmrc") || !tr.Exists("/etc/pip.conf") {
			t.Fatalf("%s: CONTROL: %d\n%s%s", c.name, code, out, errs)
		}
	}
}

// TestHelperRunAsUserRootRefuses is TestHelperRunAsUser with a root half that
// refuses a step when it checks (sudo sch root-apply --dry-run) and says so
// if it is ever asked to apply.
func TestHelperRunAsUserRootRefuses(t *testing.T) {
	args := testfs.ChildArgs(t)
	newResolver = func() (*trust.Resolver, error) { return trust.Open(args[0]) }
	homeOf = func(int) (string, error) { return "/home/u", nil }
	runRootHelper = func(sch string, o root.Options, dry bool, stdout, _ io.Writer) error {
		if dry {
			fmt.Fprintln(stdout, "refused       write_file      /etc/pip.conf: exists and is not in root's record")
			return fmt.Errorf("exit status 1")
		}
		fmt.Fprintln(stdout, "ROOT-HELPER-APPLIED")
		return nil
	}
	selfExe = func() (*trust.Handle, error) { return nil, fmt.Errorf("none") }
	selfPath = func() (string, error) { return args[1], nil }
	code, out, errs := runSch("", append([]string{"sch"}, args[2:]...)...)
	fmt.Printf("EXIT %d\n%s%s", code, out, errs)
}

// S3C2-2 through sudo: the root half's check (sudo sch root-apply --dry-run)
// refuses, so the user half writes nothing and root is never asked to apply.
// CONTROL: TestApplyAsTheUser, the same apply with a root half that accepts,
// writes the user's files and asks root to apply.
func TestApplySudoRootRefusalWritesNothing(t *testing.T) {
	tr := fakeHost(t)
	tr.Dirs("/etc")
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	before := tr.Snapshot()
	out, _ := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUserRootRefuses", tr.Root, "/usr/local/bin/sch", "apply")
	tr.SameSnapshot(before)
	if !strings.Contains(out, "EXIT 1") || strings.Contains(out, "ROOT-HELPER-APPLIED") ||
		!strings.Contains(out, "refused       write_file      /etc/pip.conf") || !strings.Contains(out, "checked only, nothing was changed") {
		t.Fatalf("%s", out)
	}
	// CONTROL: the same helper is reached when its check passes.
	out, _ = testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperRunAsUser", tr.Root, "/usr/local/bin/sch", "apply")
	if !strings.Contains(out, "EXIT 0") || !strings.Contains(out, "ROOT-HELPER sch=/usr/local/bin/sch dry=false") || !tr.Exists("/home/u/.npmrc") {
		t.Fatalf("CONTROL:\n%s", out)
	}
}
