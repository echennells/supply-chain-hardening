//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The folders of these tests belong to one account. With the umask of a login
// shell on Debian or Ubuntu (0002) its group could write in them.
func TestMain(m *testing.M) {
	syscall.Umask(0o022)
	os.Exit(m.Run())
}

// Shells and execvp give such a file to /bin/sh, so the version is known.
func TestToolWithoutInterpreterLine(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "pnpm")
	if err := os.WriteFile(bin, []byte("echo \"$1 12.30.1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, ok := runTool(bin, []string{"PATH=/usr/bin:/bin"}, "--version"); !ok || out != "--version 12.30.1\n" {
		t.Errorf("%v %q", ok, out)
	}
	for _, no := range []string{"", "\x7fNO\x00\necho 12.30.1\n"} { // the second is a program for another machine
		if err := os.WriteFile(bin, []byte(no), 0o755); err != nil {
			t.Fatal(err)
		}
		if out, ok := runTool(bin, []string{"PATH=/usr/bin:/bin"}, "--version"); ok {
			t.Errorf("%q was given to a shell: %q", no, out)
		}
	}
}
