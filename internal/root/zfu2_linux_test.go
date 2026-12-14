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

// ZFU1-3, a real write error: an apply wrote the block (72 h), the file is
// then made a mount point (EBUSY on rename, as the review's uchg on macOS),
// and an apply at 48 h is refused. The refusal says the 72 h block stays in
// force and that --env-layer=false does not take it out; an apply with
// --env-layer=false then goes through, and root's record still names the
// file, which sch verify reads (internal/verify, TestZFU1_3*). CONTROL: on
// 92a98a7 the refusal named --env-layer=false and nothing of the block.
func TestZFU1_3AWriteErrorAfterAnApply(t *testing.T) {
	testfs.RequireRoot(t)
	if !rootCanBindMount() {
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatal("root may not bind-mount here (no CAP_SYS_ADMIN), and SCH_REQUIRE_ROOT_TESTS is set")
		}
		t.Skip("root may not bind-mount here (no CAP_SYS_ADMIN)")
	}
	o72 := Options{ReleaseAgeHours: 72, Configs: true, EnvLayer: true, EnvLayerDefault: true}
	o48 := o72
	o48.ReleaseAgeHours = 48
	tr, ex := zshenvHost(t)
	tr.File(ZshenvPath, "export HOSTVAR=1\n", 0, 0, 0o644)
	if rs := ex.Apply(context.Background(), o72, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("the 72 h apply: %q", outcomes(rs))
	}
	before, _ := tr.Read(ZshenvPath)
	p := tr.Path(ZshenvPath)
	if err := unix.Mount(p, p, "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount: %v", err)
	}
	defer unix.Unmount(p, unix.MNT_DETACH)
	z := zshenvResult(t, ex.Apply(context.Background(), o48, Facts{Now: fixedTestNow}))
	if z.Outcome != report.Refused || !strings.Contains(z.Detail, "mount point") ||
		!strings.Contains(z.Detail, "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file; this apply did not update it, and --env-layer=false does not take it out") ||
		!strings.HasSuffix(z.Detail, "; "+EnvLayerWayOut) || strings.Contains(z.Detail, ZshenvNotTaken) {
		t.Fatalf("the 48 h apply: %s %q", z.Outcome, z.Detail)
	}
	off := o48
	off.EnvLayer, off.EnvLayerDefault = false, false
	if rs := ex.Apply(context.Background(), off, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
		t.Fatalf("--env-layer=false: %q", outcomes(rs))
	}
	if after, _ := tr.Read(ZshenvPath); after != before || !strings.Contains(after, "export pnpm_config_minimum_release_age='4320'") {
		t.Fatalf("the 72 h block is not what stays:\n%s", after)
	}
	if _, ok := readRecord(t, tr).Files[ZshenvPath]; !ok {
		t.Fatal("root's record no longer names /etc/zshenv")
	}
}
