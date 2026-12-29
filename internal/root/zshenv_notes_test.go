//go:build linux || darwin

package root

// ZSH1-6 and ZSH1-7: what remove and apply say of a .zwc beside
// /etc/zshenv and of host lines above sch's block. They run the macOS plan on
// both platforms (zshenvLayer).

import (
	"context"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
)

// ZSH1-6: remove says when a compiled /etc/zshenv.zwc is beside the file:
// zsh reads it in place of /etc/zshenv, so one compiled after the apply keeps
// the block in force. Root does not delete it. CONTROL: on d3dd6ec remove
// said nothing.
func TestZSH1_6RemoveNotesAZwc(t *testing.T) {
	tr, ex := zshenvHost(t)
	o, f := Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{Now: fixedTestNow}
	want(t, ex.Apply(context.Background(), o, f), "created", "updated")
	tr.File("/etc/zshenv.zwc", "ZWC compiled after the apply", 0, 0, 0o644)
	rs := ex.Remove(context.Background())
	z := zshenvResult(t, rs)
	if report.AnyRefused(rs) || !strings.Contains(z.Detail, "/etc/zshenv.zwc is there") || !strings.Contains(z.Detail, "until /etc/zshenv.zwc is taken away") {
		t.Fatalf("remove: %s %q", z.Outcome, z.Detail)
	}
	if tr.Exists(ZshenvPath) || !tr.Exists("/etc/zshenv.zwc") {
		t.Fatalf("remove: /etc/zshenv there %v, the .zwc there %v", tr.Exists(ZshenvPath), tr.Exists("/etc/zshenv.zwc"))
	}
	// CONTROL: without a .zwc, no such note.
	tr, ex = zshenvHost(t)
	want(t, ex.Apply(context.Background(), o, f), "created", "updated")
	if z := zshenvResult(t, ex.Remove(context.Background())); strings.Contains(z.Detail, "zwc") {
		t.Fatalf("a note with no .zwc: %q", z.Detail)
	}
}

// ZSH1-7: lines the host puts above sch's block after an apply run before it
// (a return there keeps zsh from it). A later apply leaves the block where it
// is, and says so instead of a bare "unchanged". CONTROL: on d3dd6ec it said
// "unchanged" with nothing more.
func TestZSH1_7HostLinesAboveTheBlock(t *testing.T) {
	tr, ex := zshenvHost(t)
	o, f := Options{ReleaseAgeHours: 48, EnvLayer: true}, Facts{Now: fixedTestNow}
	want(t, ex.Apply(context.Background(), o, f), "created", "updated")
	made, _ := tr.Read(ZshenvPath)
	if z := zshenvResult(t, ex.Apply(context.Background(), o, f)); z.Detail != "" {
		t.Fatalf("CONTROL: a block first: %q", z.Detail)
	}
	tr.File(ZshenvPath, "# the host's\n[[ -o interactive ]] || return\n"+made, 0, 0, 0o644)
	z := zshenvResult(t, ex.Apply(context.Background(), o, f))
	if z.Outcome != "unchanged" || !strings.Contains(z.Detail, "1 line(s) of the host's stand above sch's block and run before it") {
		t.Fatalf("lines above: %s %q", z.Outcome, z.Detail)
	}
	if got, _ := tr.Read(ZshenvPath); got != "# the host's\n[[ -o interactive ]] || return\n"+made {
		t.Fatal("the block moved")
	}
}

// zshenvResult is root's result for /etc/zshenv.
func zshenvResult(t *testing.T, rs []report.Result) report.Result {
	t.Helper()
	for _, r := range rs {
		if r.Dest == ZshenvPath {
			return r
		}
	}
	t.Fatalf("no result for /etc/zshenv: %q", outcomes(rs))
	return report.Result{}
}
