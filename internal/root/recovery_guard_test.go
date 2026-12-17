//go:build linux

package root

import (
	"context"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
)

func TestUnusableRootHistory(t *testing.T) {
	for _, kind := range []string{"invalid", "incompatible", "interrupted"} {
		t.Run(kind, func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0640)
			o := p2d2Opts(48)
			if kind == "interrupted" {
				tr.Dirs(RecordDir)
				tr.File(RecordDir+"/"+safefs.ApplyPending, "pending", 0, 0, 0600)
			} else {
				p2d2Apply(t, ex, o, "initial apply")
				for _, path := range []string{recordAbs, privAbs} {
					raw, _ := tr.Read(path)
					if kind == "invalid" {
						raw = "{"
					} else {
						raw = strings.Replace(raw, "{", `{"unexpected":true,`, 1)
					}
					tr.File(path, raw, 0, 0, 0600)
				}
			}
			before := tr.Snapshot()
			o.SkipRefused = true
			for _, dry := range []bool{true, false} {
				ex.DryRun = dry
				if rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow}); !report.AnyRefused(rs) {
					t.Fatal("accepted ambiguous history")
				}
				if rs := ex.Remove(context.Background()); !report.AnyRefused(rs) {
					t.Fatal("removed with ambiguous history")
				}
				tr.SameSnapshot(before)
			}
		})
	}
}

func TestRootEditedWholeFiles(t *testing.T) {
	tr, ex := hostTree(t)
	tr.Dirs(RootHome)
	f := Facts{Now: fixedTestNow, HasRootHome: true}
	o := Options{Configs: true, ReleaseAgeHours: 48}
	if rs := ex.Apply(context.Background(), o, f); report.AnyRefused(rs) {
		t.Fatal(xr1Outcomes(rs))
	}
	path := RootHome + "/.config/composer/config.json"
	data, ok := tr.Read(path)
	if !ok || !strings.Contains(data, "172800") {
		t.Fatal("missing control")
	}
	tr.File(path, strings.Replace(data, "172800", "2592000", 1), 0, 0, 0644)
	tr.File(RootHome+"/.yarnrc.yml", "", 0, 0, 0644)
	before := tr.Snapshot()
	for _, hours := range []int{48, 720} {
		o.ReleaseAgeHours = hours
		rs := ex.Apply(context.Background(), o, f)
		for _, p := range []string{path, RootHome + "/.yarnrc.yml"} {
			if xf1Result(rs, p).Outcome != report.Refused {
				t.Fatalf("did not preserve %s: %s", p, xr1Outcomes(rs))
			}
		}
		tr.SameSnapshot(before)
	}
}
