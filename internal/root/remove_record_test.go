//go:build linux

package root

import (
	"context"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
)

// The private record is whole, so a damaged public one does not stop remove.
func TestRemoveWithDamagedPublicRecord(t *testing.T) {
	for name, damage := range map[string]string{"cut off": "{\"schema\":", "empty": "", "other bytes": "\x00\x00\x00\x00"} {
		tr, ex := hostTree(t)
		tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
		p2d2Apply(t, ex, p2d2Opts(48), "apply")
		tr.File(recordAbs, damage, 0, 0, 0o644)
		if rs := ex.Remove(context.Background()); report.AnyRefused(rs) {
			t.Errorf("%s: %+v", name, rs)
		}
		if got, _ := tr.Read("/etc/pip.conf"); got != p2d2Orig {
			t.Errorf("%s: pip.conf is not back: %q", name, got)
		}
	}
}

// While another run holds the lock, its marker is no sign of a run that was cut off.
func TestSecondRunIsToldOfTheFirst(t *testing.T) {
	for _, op := range []string{"apply dry", "apply", "remove dry", "remove"} {
		_, ex := hostTree(t)
		p2d2Apply(t, ex, Options{ReleaseAgeHours: 48, Configs: true}, "apply")
		unlock, err := ex.lock()
		if err != nil {
			t.Fatal(err)
		}
		d, err := ex.openAllowedDir(OpWriteFile, RecordDir+"/"+safefs.ApplyPending)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := safefs.BeginApply(d, rootUID); err != nil {
			t.Fatal(err)
		}
		second := &Executor{Resolver: ex.Resolver, Allow: ex.Allow, DryRun: strings.HasSuffix(op, "dry")}
		var rs []report.Result
		if strings.HasPrefix(op, "apply") {
			rs = second.Apply(context.Background(), Options{ReleaseAgeHours: 72, Configs: true}, Facts{Now: fixedTestNow})
		} else {
			rs = second.Remove(context.Background())
		}
		if len(rs) == 0 || !report.AnyRefused(rs) || strings.Contains(rs[0].Detail, "unfinished apply") || !strings.Contains(rs[0].Detail, "is running") {
			t.Errorf("%s: %+v", op, rs)
		}
		d.Close()
		unlock()
	}
}
