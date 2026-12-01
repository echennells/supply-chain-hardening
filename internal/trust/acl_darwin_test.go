//go:build darwin

package trust_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// L4 on a real Mac: an ACL that lets another account add files to a
// root-owned 0755 directory is refused, though the mode bits show nothing; a
// deny entry is not. Uses /bin/chmod +a, as an MDM or installer would.
func TestDarwinACL(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/open", "/denied", "/plain")
	tr.File("/open/f", "", 0, 0, 0o644)
	tr.File("/denied/f", "", 0, 0, 0o644)
	tr.File("/plain/f", "", 0, 0, 0o644)
	for _, c := range [][2]string{{"user:nobody allow add_file,delete_child", "/open"}, {"everyone deny delete", "/denied"}} {
		if out, err := exec.Command("/bin/chmod", "+a", c[0], tr.Path(c[1])).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a %q: %v %s", c[0], err, out)
		}
	}
	r := resolver(t, tr)
	h, err := r.OpenFile("/open/f", trust.Root())
	if err == nil || !strings.Contains(err.Error(), "ACL that lets others write") {
		if h != nil {
			h.Close()
		}
		t.Fatalf("allow ACL: %v", err)
	}
	for _, p := range []string{"/denied/f", "/plain/f"} { // CONTROLS
		h, err := r.OpenFile(p, trust.Root())
		accepted(t, h, err, p)
	}
}
