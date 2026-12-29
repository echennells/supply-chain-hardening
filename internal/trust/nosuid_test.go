//go:build linux || darwin

package trust_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// L3: a file root would run or copy into place must not sit on a nosuid
// mount (every user mount is); configuration paths there are still fine.
func TestExecRefusesNosuidMounts(t *testing.T) {
	testfs.RequireRoot(t)
	if runtime.GOOS != "linux" {
		t.Skip("needs a nosuid mount the test can write; Linux's /dev/shm is one")
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/dev/shm", &st); err != nil || st.Flags&0x2 == 0 { // ST_NOSUID
		t.Skip("/dev/shm is missing or not mounted nosuid here")
	}
	base, err := os.MkdirTemp("/dev/shm", "sch-test-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0o755)
	root := filepath.Join(base, "root")
	os.Mkdir(root, 0o755)
	os.Chmod(root, 0o755)
	os.WriteFile(filepath.Join(root, "tool"), []byte("x"), 0o755)
	os.Chmod(filepath.Join(root, "tool"), 0o755)
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, err := r.OpenExec("/tool", trust.Root())
	if err == nil || !strings.Contains(err.Error(), "mounted nosuid") {
		if h != nil {
			h.Close()
		}
		t.Fatalf("nosuid exec: %v", err)
	}
	h, err = r.OpenFile("/tool", trust.Root()) // CONTROL: as a file it is trusted
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	// CONTROL: the same file on the test tree's own filesystem passes.
	tr := testfs.New(t)
	tr.File("/tool", "x", 0, 0, 0o755)
	tr.File("/data", "x", 0, 0, 0o644)
	rr := resolver(t, tr)
	if h, err := rr.OpenExec("/tool", trust.Root()); err != nil {
		if strings.Contains(err.Error(), "nosuid") {
			t.Skip("the test tree itself is on a nosuid mount here")
		}
		t.Fatal(err)
	} else {
		h.Close()
	}
	h, err = rr.OpenExec("/data", trust.Root())
	refused(t, h, err, "/data", "not executable", 0, 0o644)
}

// N01b: ResolveExec refuses an execute-only binary on a nosuid mount (as uid 1000).
func TestResolveExecNosuid(t *testing.T) {
	testfs.RequireRoot(t)
	var st syscall.Statfs_t
	if runtime.GOOS != "linux" || syscall.Statfs("/dev/shm", &st) != nil || st.Flags&0x2 == 0 {
		t.Skip("no nosuid mount at /dev/shm here")
	}
	dir, err := os.MkdirTemp("/dev/shm", "sch-nosuid-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	// I4-d: a setup step that fails must fail the test, not leave a file that
	// is refused for another reason.
	for _, err := range []error{
		os.Chmod(dir, 0o755),
		os.WriteFile(filepath.Join(dir, "sudo"), []byte("SUDO"), 0o111),
		os.Chmod(filepath.Join(dir, "sudo"), 0o111),
		os.WriteFile(filepath.Join(dir, "sch"), []byte("SCH"), 0o755),
		os.Chmod(filepath.Join(dir, "sch"), 0o755),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := testfs.RunAs(t, u, u, "TestHelperResolveExecAsUser", dir, "/sudo", "/sch")
	if err != nil {
		t.Fatalf("RunAs: %v\n%s", err, out)
	}
	for _, p := range []string{"/sudo", "/sch"} { // execute-only, and readable
		if l := resolveLine(out, p); !strings.Contains(l, "REFUSED "+p+" ") || !strings.Contains(l, "nosuid") {
			t.Fatalf("ResolveExec accepted %s on a nosuid mount:\n%s", p, out)
		}
	}
}
