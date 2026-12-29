//go:build linux || darwin

package verify

import (
	"os"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// The folders of these tests belong to one account. With the umask of a login
// shell on Debian or Ubuntu (0002) its group could write in them.
func TestMain(m *testing.M) {
	syscall.Umask(0o022)
	if testfs.Scratch != "/tmp" {
		os.Setenv("TMPDIR", testfs.Scratch)
	}
	os.Exit(m.Run())
}
