//go:build linux || darwin

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
)

func TestPipCommandPolicy(t *testing.T) {
	for _, tc := range []struct{ line, gate, want string }{
		{"install.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"download.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"wheel.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"index.uploaded-prior-to='P1D'", "pip native age gate", StatusGAP},
		{"install.uploaded-prior-to='P2D'", "pip native age gate", StatusOK},
		{"install.uploaded-prior-to='P14D'", "pip native age gate", StatusOK},
		{"global.uploaded-prior-to='P1D'", "pip native age gate", StatusWEAK},
		{"install.only-binary=':none:'", "pip source-build blocking", StatusGAP},
		{"install.no-binary='private-marker-928'", "pip source-build blocking", StatusGAP},
		{"install.no-binary=':none:'", "pip source-build blocking", StatusWEAK},
		{"install.only-binary=':all:'", "pip source-build blocking", StatusWEAK},
	} {
		t.Run(tc.line, func(t *testing.T) {
			s := d631All(t)
			s.tools["python3"]["-m pip config list"] += tc.line + "\n"
			rep, _ := d631Run(t, s)
			assertCountInvariant(t, rep)
			if row := findRow(t, rep, tc.gate); row.Status != tc.want || strings.Contains(row.Detail, "private-marker-928") {
				t.Fatalf("%+v", row)
			}
		})
	}
}

func TestPipBeforeFirstQuery(t *testing.T) {
	const setting = "[global]\npython = /private-marker-928\n"
	const current = "/home/u/.config/pip/pip.conf"
	const legacy = "/home/u/.pip/pip.conf"
	for _, tc := range []struct {
		name    string
		files   map[string]string
		blocked bool
	}{
		{"system", map[string]string{root.PipConfigDir + "/pip.conf": setting}, true},
		{"legacy", map[string]string{legacy: setting}, true},
		{"current", map[string]string{current: setting}, true},
		{"prefix", map[string]string{"/usr/pip.conf": setting}, true},
		{"later empty", map[string]string{legacy: setting, current: "[global]\npython=\n"}, true},
		{"site empty", map[string]string{current: setting, "/usr/pip.conf": "[global]\npython=\n"}, true},
		{"system then empty", map[string]string{root.PipConfigDir + "/pip.conf": setting, current: "[global]\npython=\n"}, true},
		{"all empty", map[string]string{legacy: "[global]\npython=\n", current: "[global]\npython=\n"}, false},
		{"unrelated", map[string]string{current: "[install]\npython=other\n"}, false},
		{"unreadable", map[string]string{current: strings.Repeat("x", maxConfigBytes+1)}, true},
		{"inline", map[string]string{current: "[global]\n--PYTHON: other\n"}, true},
		{"continuation", map[string]string{current: "[global]\npython=\n  other\n"}, true},
		{"defaults", map[string]string{current: "[DEFAULT]\npython=other\n[global]\nretries=1\n"}, true},
		{"section case", map[string]string{current: "[Global]\npython=other\n"}, false},
		{"duplicate", map[string]string{current: "[global]\npython=x\npython=\n"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631All(t)
			for p, b := range tc.files {
				s.files[p] = b
			}
			r, env := d631Run(t, s)
			assertCountInvariant(t, r)
			if _, ok := env["python3"]; ok == tc.blocked {
				t.Fatalf("launched python3 = %t", ok)
			}
			if _, ok := env["poetry"]; !ok {
				t.Fatal("lost independent Poetry check")
			}
			if !tc.blocked && !slices.Contains(env["python3"], "_PIP_RUNNING_IN_SUBPROCESS=1") {
				t.Fatal("missing dispatch guard")
			}
			for _, gate := range []string{"pip native age gate", "pip source-build blocking"} {
				row := findRow(t, r, gate)
				if strings.Contains(row.Detail, "private-marker-928") || tc.blocked && (row.Status != StatusGAP || !strings.Contains(row.Detail, "interpreter")) {
					t.Errorf("%+v", row)
				}
			}
		})
	}
}

func TestPipOutputLimit(t *testing.T) {
	const key = "-m pip config list"
	for _, tc := range []struct {
		name, line, age, source string
		size                    int
	}{
		{"complete", "", StatusOK, StatusWEAK, probe.ToolOutputLimit - 1},
		{"at limit", "", StatusWEAK, StatusGAP, probe.ToolOutputLimit},
		{"known short wait", "install.uploaded-prior-to='P1D'\n", StatusGAP, StatusGAP, probe.ToolOutputLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631All(t)
			head := s.tools["python3"][key] + tc.line + "global.z-other='private-marker-928"
			s.tools["python3"][key] = head + strings.Repeat("x", tc.size-len(head)-2) + "'\n"
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for k, want := range map[string]string{"pip native age gate": tc.age, "pip source-build blocking": tc.source} {
				if row := findRow(t, r, k); row.Status != want || strings.Contains(row.Detail, "private-marker-928") {
					t.Errorf("%+v want %s", row, want)
				}
			}
		})
	}
}

func TestPipCutoffBeyondLimit(t *testing.T) {
	s := d631All(t)
	s.tools["python3"]["-m pip config list"] = strings.Repeat(" ", probe.ToolOutputLimit)
	r, _ := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "output limit") || strings.Contains(row.Detail, "sch apply") {
		t.Errorf("incomplete readback described as absent: %+v", row)
	}
}
