//go:build linux

package root

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// An administrator edits a system file, and a later apply replaces the edit
// after a copy (--accept-overwrite). As in the caller's half, the state from
// before sch stays recorded, the applies after it go through, and remove
// refuses the file and names the copy of the edit.
func TestAcceptedEditOfASystemFile(t *testing.T) {
	const uv, before = "/etc/uv/uv.toml", "preview = true\n"
	for _, prior := range []string{PriorAbsent, PriorBackup} {
		t.Run(prior, func(t *testing.T) {
			tr, ex := hostTree(t)
			apply := func(hours int) {
				t.Helper()
				o := Options{ReleaseAgeHours: hours, Configs: true, AcceptOverwrite: []string{uv}}
				if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); report.AnyRefused(rs) {
					t.Fatalf("apply %d:\n%s", hours, xr1Outcomes(rs))
				}
			}
			if prior == PriorBackup {
				tr.Dirs("/etc/uv")
				tr.File(uv, before, 0, 0, 0o644)
			}
			apply(48)
			live, _ := tr.Read(uv)
			edited := live + "# ours\n"
			tr.File(uv, edited, 0, 0, 0o644)
			apply(72)
			apply(72)
			apply(96)
			name := xf1Copies(tr, "/etc/uv", "uv.toml.")[edited]
			live, _ = tr.Read(uv)
			rs := ex.Remove(context.Background())
			got := xf1Result(rs, uv)
			if name == "" || got.Outcome != report.Refused || !strings.Contains(got.Detail, name) {
				t.Errorf("remove: %q %q; copy of the edit %q", got.Outcome, got.Detail, name)
			}
			if now, _ := tr.Read(uv); now != live {
				t.Error("remove changed the file")
			}
			ex.Forget = []string{uv}
			if rs := ex.Remove(context.Background()); report.AnyRefused(rs) || tr.Exists(privAbs) {
				t.Errorf("the way out:\n%s", xr1Outcomes(rs))
			}
		})
	}
}

// Refusals of root's half that have to do with a link, with a changed file or
// with a damaged record say what to do; what they say works.
func TestSystemRefusalsNameAWayOut(t *testing.T) {
	const pip = PipConfigDir + "/pip.conf"
	setup := func(t *testing.T) (*testfs.Tree, *Executor, func(int) []report.Result) {
		tr, ex := hostTree(t)
		return tr, ex, func(hours int) []report.Result {
			return ex.Apply(context.Background(), Options{ReleaseAgeHours: hours, Configs: true}, Facts{Now: fixedTestNow})
		}
	}
	refused := func(t *testing.T, rs []report.Result, dest string, want ...string) {
		t.Helper()
		got := xf1Result(rs, dest)
		for _, w := range want {
			if got.Outcome != report.Refused || !strings.Contains(got.Detail, w) {
				t.Errorf("%s: %q %q; want %q", dest, got.Outcome, got.Detail, w)
			}
		}
	}
	ok := func(t *testing.T, rs []report.Result) {
		t.Helper()
		if report.AnyRefused(rs) {
			t.Fatalf("the way out:\n%s", xr1Outcomes(rs))
		}
	}
	for _, dest := range []string{pip, "/etc/uv/uv.toml"} {
		t.Run("a link "+dest, func(t *testing.T) {
			tr, _, apply := setup(t)
			tr.Dirs("/etc/uv", "/srv")
			tr.File("/srv/settings", "", 0, 0, 0o644)
			tr.Link(dest, "/srv/settings", 0, 0)
			refused(t, apply(48), dest, "is a symbolic link", "Replace the link by a copy", "--skip-refused")
		})
	}
	t.Run("changed", func(t *testing.T) {
		tr, ex, apply := setup(t)
		ok(t, apply(72))
		other, _ := tr.Read(pip)
		ok(t, ex.Remove(context.Background()))
		ok(t, apply(48))
		tr.File(pip, other, 0, 0, 0o644)
		refused(t, apply(72), pip, "sch remove --forget="+pip+" (")
		if err := os.Remove(tr.Path(pip)); err != nil {
			t.Fatal(err)
		}
		ex.Forget = []string{pip}
		ok(t, ex.Remove(context.Background()))
		ex.Forget = nil
		ok(t, apply(72))
	})
	t.Run("damaged record", func(t *testing.T) {
		tr, ex, apply := setup(t)
		tr.Dir(RecordDir, 0, 0, 0o755)
		tr.File(recordAbs, "{", 0, 0, 0o644)
		rs := apply(48)
		if !report.AnyRefused(rs) || !strings.Contains(rs[0].Detail, "move the record away") || !strings.Contains(rs[0].Detail, recordAbs) {
			t.Errorf("apply: %+v", rs[0])
		}
		refused(t, ex.Remove(context.Background()), recordAbs, "move the record away")
		if err := os.Remove(tr.Path(recordAbs)); err != nil {
			t.Fatal(err)
		}
		ok(t, apply(48))
	})
}
