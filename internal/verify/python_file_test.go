//go:build linux || darwin || windows

package verify

import (
	"os"
	"os/exec"
	filepath "path"
	"runtime"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestPythonSiteFileTrust(t *testing.T) {
	testfs.NotOnWindows(t, "the bits of a mode change no access list there (TestProgramsOnWindows in internal/trust)")
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "env"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("env", filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c := runCtx{opts: Options{Resolver: r, Policy: trust.User(os.Geteuid())}}
	for _, name := range []string{"pyvenv.cfg", "ordinary.pth"} {
		p := filepath.Join(base, "env", name)
		if err := os.WriteFile(p, []byte("# inert\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		check := func(want bool) {
			t.Helper()
			for _, dir := range []string{"/env", "/current"} {
				b, missing := c.pythonSiteFile(filepath.Join(dir, name), 4096)
				if missing || (b != nil) != want {
					t.Fatalf("%s/%s missing=%v readable=%v want readable=%v", dir, name, missing, b != nil, want)
				}
			}
		}
		check(true)
		if err := os.Chmod(p, 0o666); err != nil {
			t.Fatal(err)
		}
		check(false)
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		check(true)
		if runtime.GOOS == "darwin" {
			// The mode alone does not reveal an APFS write grant.
			if out, err := exec.Command("/bin/chmod", "+a", "user:daemon allow write", p).CombinedOutput(); err != nil {
				t.Fatalf("add test ACL: %v %s", err, out)
			}
			check(false)
		}
	}
}
