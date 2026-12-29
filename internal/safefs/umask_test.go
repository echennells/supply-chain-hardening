//go:build linux || darwin

package safefs

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// TestHelperEnsureDirUmask makes args[1] in the user's directory args[0]
// (a tree path) with the umask args[2], as the account it runs as.
func TestHelperEnsureDirUmask(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		fmt.Println("SETUP:", err)
		return
	}
	h, err := r.OpenDir("/home/u", trust.User(u))
	if err != nil {
		fmt.Println("SETUP:", err)
		return
	}
	var mask int
	fmt.Sscanf(args[2], "%o", &mask)
	unix.Umask(mask)
	out, err := EnsureDir(h, args[1], Options{UID: -1, GID: -1, Mode: 0o755})
	fmt.Printf("OUT %q\nERR %v\n", out, err)
}

// PL2-7: with umask 0777 a user's sch apply made each directory mode 0000,
// could not open it, and left it there, named in no record, with the
// message "changed right after it was made". Now it is taken away again and
// the refusal says why. The CONTROL: with umask 022 it is made, 0755.
func TestEnsureDirUnderAUmaskThatHidesIt(t *testing.T) {
	testfs.RequireRoot(t)
	tr, _ := setup(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	for _, c := range []struct{ mask, name string }{{"0777", ".config"}, {"0022", ".cargo"}} {
		out, err := testfs.RunAs(t, u, u, "TestHelperEnsureDirUmask", tr.Root, c.name, c.mask)
		if err != nil || strings.Contains(out, "SETUP") {
			t.Fatalf("umask %s: %v\n%s", c.mask, err, out)
		}
		st, statErr := os.Lstat(tr.Path("/home/u/" + c.name))
		if c.mask == "0022" {
			if !strings.Contains(out, `OUT "created"`) || statErr != nil || st.Mode().Perm() != 0o755 {
				t.Fatalf("CONTROL: umask 022: %v %v\n%s", st, statErr, out)
			}
			continue
		}
		if statErr == nil {
			t.Errorf("PL2-7: under umask 0777 the refused directory was left behind, mode %04o:\n%s", st.Mode().Perm(), out)
		}
		if !strings.Contains(out, "without read permission for its owner") || !strings.Contains(out, "taken away again") {
			t.Errorf("PL2-7: the refusal under umask 0777 does not say why:\n%s", out)
		}
	}
}
