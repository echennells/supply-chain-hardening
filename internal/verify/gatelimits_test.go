//go:build linux || darwin

package verify

import (
	"bytes"
	"maps"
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

func TestYarnSimultaneousProjectLimits(t *testing.T) {
	s := d631All(t)
	s.files["/work/ws/package.json"] = `{"packageManager":"yarn@4.9.4","workspaces":["pkg/*"],"scripts":{"install":"SecretMarker"},"dependenciesMeta":{"SecretMarker":{"built":true}}}`
	r, _ := d631Run(t, s)
	assertCountInvariant(t, r)
	row := findRow(t, r, "yarn lifecycle scripts blocked")
	if row.Status != StatusGAP || gapClass(t, r, row.Protection) != ClassConfig || strings.Contains(row.Detail, "SecretMarker") {
		t.Fatalf("unexpected grade or leaked a value: %+v", row)
	}
	for _, reason := range []string{"different Yarn version", "project lifecycle scripts", "explicitly permits dependency builds", "workspace manifests"} {
		if strings.Count(row.Detail, reason) != 1 {
			t.Errorf("want one %q in %q", reason, row.Detail)
		}
	}
}

func TestYarnProjectToolchainGap(t *testing.T) {
	s := d631All(t)
	s.tools["yarn"] = maps.Clone(s.tools["yarn"])
	s.tools["yarn"]["--version"] = "4.8.0\n"
	s.links = map[string]string{"/usr/bin/yarn": "/opt/corepack/shims/yarn"}
	s.files["/opt/corepack/shims/yarn"] = "#!/usr/bin/env node\n"
	s.files["/work/ws/package.json"] = `{"packageManager":"yarn@4.9.4"}`
	r, _ := d631Run(t, s)
	row := findRow(t, r, "yarn age gate")
	class := gapClass(t, r, row.Protection)
	var isolated Report
	isolated.add(row.Status, row.Evidence, row.Protection, row.Detail, rowMeta{class: class})
	if isolated.ExitCode(false, "any") != 1 || isolated.ExitCode(false, "config") != 0 ||
		!strings.Contains(condenseDetail(row.Detail), "4.8.0") || !strings.Contains(row.Detail, "Corepack selects") {
		t.Fatalf("unexpected %s result: %+v", class, row)
	}
}

func TestPipMultipleCommandReasons(t *testing.T) {
	s := d631All(t)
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
	s := d631All(t)
	s.tools["python3"]["-m pip config list --log /dev/null"] = "global.uploaded-prior-to='P2D'\n:env:.uploaded-prior-to='P1D'\ninstall.uploaded-prior-to='P7D'\n"
	r, _ := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "pip :env: cutoff") || strings.Contains(row.Detail, "7 days meets") {
		t.Fatalf("credited a shadowed command setting: %+v", row)
	}
}
