//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"strings"
	"testing"
)

func TestGateReasons(t *testing.T) {
	const base = "original assessment. Initial evidence"
	const caveat = "a session setting needs review; check scope"
	const gap = "project disables protection"
	for _, name := range []string{"npm age gate", "pnpm age gate", "yarn lifecycle scripts blocked", "pip native age gate"} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct{ initial, class, extra, want, prefix, wantClass string }{
				{StatusOK, "", StatusWEAK, StatusWEAK, caveat, ""},
				{StatusWEAK, "", StatusWEAK, StatusWEAK, caveat, ""},
				{StatusGAP, ClassToolchain, StatusWEAK, StatusGAP, base, ClassToolchain},
				{StatusGAP, ClassConfig, StatusWEAK, StatusGAP, base, ClassConfig},
				{StatusGAP, ClassToolchain, StatusGAP, StatusGAP, base, ClassToolchain},
				{StatusGAP, ClassConfig, StatusGAP, StatusGAP, base, ClassConfig},
				{StatusWEAK, "", StatusGAP, StatusGAP, gap, ClassConfig},
				{StatusNA, "", StatusWEAK, StatusNA, base, ""},
			} {
				c := runCtx{report: &Report{}}
				c.report.add(tc.initial, EvidenceParsed, name, base, rowMeta{class: tc.class})
				why := caveat
				if tc.extra == StatusGAP {
					why = gap
				}
				c.limitGate(name, tc.extra, why)
				c.limitGate(name, tc.extra, why)
				row := c.report.Rows[0]
				if row.Status != tc.want || row.Evidence != EvidenceParsed || c.report.meta[0].class != tc.wantClass ||
					!strings.HasPrefix(condenseDetail(row.Detail), strings.Split(tc.prefix, ". ")[0]) || strings.Count(row.Detail, base) != 1 {
					t.Errorf("%s plus %s gave %+v", tc.initial, tc.extra, row)
				}
				var out bytes.Buffer
				if err := FormatJSON(&out, *c.report); err != nil {
					t.Fatal(err)
				}
				wantCount := 1
				if tc.initial == StatusNA {
					wantCount = 0
				}
				if strings.Count(out.String(), why) != wantCount {
					t.Errorf("%s plus %s lost or duplicated a reason in JSON: %s", tc.initial, tc.extra, row.Detail)
				}
			}
		})
	}
}

func TestGateMultipleLimits(t *testing.T) {
	const name = "npm age gate"
	c := runCtx{report: &Report{}}
	c.report.add(StatusOK, EvidenceParsed, name, "readback", rowMeta{})
	c.limitGate(name, StatusWEAK, "first; second")
	c.limitGate(name, StatusGAP, "disabled")
	c.limitGate(name, StatusWEAK, "second")
	c.limitGate(name, StatusWEAK, "first; second")
	row := c.report.Rows[0]
	if row.Detail != "disabled; first; second; readback; second" || c.report.ExitCode(false, "config") != 1 {
		t.Fatalf("lost or repeated a reason: %+v", row)
	}
}

func TestPipMultipleCommandReasons(t *testing.T) {
	s := projectSession(t)
	s.tools["python3"]["-m pip config list --log /dev/null"] += "install.uploaded-prior-to='P1D'\ndownload.uploaded-prior-to='private-value'\nwheel.uploaded-prior-to='invalid'\nlock.uploaded-prior-to='P0D'\n"
	r, _ := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(condenseDetail(row.Detail), "install cutoff") || strings.Contains(row.Detail, "private-value") {
		t.Fatalf("unexpected grade, leading reason or exposed value: %+v", row)
	}
	for _, cmd := range []string{"install", "download", "wheel", "lock"} {
		if strings.Count(row.Detail, "pip "+cmd+" cutoff") != 1 {
			t.Errorf("missing or repeated %s in %s", cmd, row.Detail)
		}
	}
}

func TestPipLiteralShortCutoffWins(t *testing.T) {
	s := projectSession(t)
	s.tools["python3"]["-m pip config list --log /dev/null"] = "global.uploaded-prior-to='P2D'\n:env:.uploaded-prior-to='P1D'\ninstall.uploaded-prior-to='P7D'\n"
	r, _ := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "pip :env: cutoff") || strings.Contains(row.Detail, "7 days meets") {
		t.Fatalf("credited a shadowed command setting: %+v", row)
	}
}
