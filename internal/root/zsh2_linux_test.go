//go:build linux

package root

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

// ZSH2-6: a real write error under the default macOS apply. /etc/zshenv was
// there before sch; a later apply (another window) is to replace it, and the
// rename fails, the file being a mount point (EBUSY), as in TestZSH1_3. That
// is not the host's file refusing, so decision 36 does not keep it: the run
// is refused there, naming the way out and the 0600 copy (the check before
// the write cannot see a rename fail, so the steps before it stay written,
// as the review measured with uchg on macOS). CONTROL: the review's mutant
// (keep on every error under the default) turns this into kept.
func TestZSH2_6DefaultApplyRefusesAWriteError(t *testing.T) {
	testfs.RequireRoot(t)
	if !rootCanBindMount() {
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatal("root may not bind-mount here (no CAP_SYS_ADMIN), and SCH_REQUIRE_ROOT_TESTS is set")
		}
		t.Skip("root may not bind-mount here (no CAP_SYS_ADMIN)")
	}
	o48 := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	o72 := o48
	o72.ReleaseAgeHours = 72
	tr, ex := zshenvHost(t)
	o := preexistingEnv(o48, o72, ZshenvPath, "export HOSTVAR=1\n")(t, tr, ex)
	before, _ := tr.Read(ZshenvPath)
	p := tr.Path(ZshenvPath)
	if err := unix.Mount(p, p, "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount: %v", err)
	}
	defer unix.Unmount(p, unix.MNT_DETACH)
	rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
	z := zshenvResult(t, rs)
	if z.Outcome != report.Refused || !strings.Contains(z.Detail, "mount point") || !strings.HasSuffix(z.Detail, "; "+EnvLayerWayOut) ||
		strings.Contains(z.Detail, ZshenvNotTaken) || !strings.Contains(z.Detail, "the file as it was is in the 0600 copy") {
		t.Fatalf("the default apply's write error: %s %q (all %q)", z.Outcome, z.Detail, outcomes(rs))
	}
	if after, _ := tr.Read(ZshenvPath); after != before {
		t.Fatal("the mounted file changed")
	}
}
