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
		{"install.only-binary=':none:'\n:env:.only-binary=':all:'", "pip source-build blocking", StatusGAP},
	} {
		t.Run(tc.line, func(t *testing.T) {
			s := d631All(t)
			s.tools["python3"]["-m pip config list --log /dev/null"] += tc.line + "\n"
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
	const key = "-m pip config list --log /dev/null"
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
	s.tools["python3"]["-m pip config list --log /dev/null"] = strings.Repeat(" ", probe.ToolOutputLimit)
	r, _ := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "output limit") || strings.Contains(row.Detail, "sch apply") {
		t.Errorf("incomplete readback described as absent: %+v", row)
	}
}

// A static date still goes stale. Report where it came from even when a
// fresh setting earns the same conservative grade as the file fallback.
func TestPipAbsoluteCutoffEvidence(t *testing.T) {
	tools := zfu3Pip(t)
	const gate = "pip native age gate"
	live := findRow(t, zfu3Run(t, tools, nil), gate)
	if live.Status != StatusWEAK || live.Evidence != EvidenceParsed || strings.Contains(live.Detail, "file presence") {
		t.Errorf("query result: %+v", live)
	}
	delete(tools["python3"], "-m pip config list --log /dev/null")
	file := d54RunFiles(t, tools, nil, map[string]string{"/home/u/.config/pip/pip.conf": "[global]\nuploaded-prior-to = " + fixedNow.Add(-55*3600e9).UTC().Format("2006-01-02T15:04:05Z") + "\n"})
	fallback := findRow(t, file, gate)
	if fallback.Status != StatusWEAK || fallback.Evidence != EvidencePresent || !strings.Contains(fallback.Detail, "file presence") {
		t.Errorf("file fallback: %+v", fallback)
	}
}

func TestPipSessionEvidence(t *testing.T) {
	for _, tc := range []struct{ mode, want, evidence string }{
		{"complete", StatusOK, EvidenceStatic},
		{"failed", StatusWEAK, EvidencePresent},
		{"capped", StatusWEAK, EvidencePresent},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			tools := zfu3Pip(t)
			const key = "-m pip config list --log /dev/null"
			switch tc.mode {
			case "failed":
				delete(tools["python3"], key)
			case "capped":
				tools["python3"][key] = strings.Repeat(" ", probe.ToolOutputLimit)
			}
			row := findRow(t, zfu3Run(t, tools, map[string]string{"PIP_UPLOADED_PRIOR_TO": "P77D"}), "pip native age gate")
			if row.Status != tc.want || row.Evidence != tc.evidence || strings.Contains(row.Detail, "77") || strings.Contains(row.Detail, "reports") || !strings.Contains(row.Detail, "PIP_UPLOADED_PRIOR_TO") {
				t.Errorf("session readback: %+v", row)
			}
		})
	}
}

func TestPipSourceEvidence(t *testing.T) {
	for _, tc := range []struct {
		key, value       string
		failed           bool
		status, evidence string
	}{
		{"", "", false, StatusWEAK, EvidenceParsed},
		{"", "", true, StatusGAP, EvidencePresent},
		{"PIP_ONLY_BINARY", "", false, StatusWEAK, EvidenceParsed},
		{"PIP_NO_BINARY", ":none:", true, StatusGAP, EvidencePresent},
		{"PIP_ONLY_BINARY", ":none:", false, StatusGAP, EvidenceStatic},
		{"PIP_NO_BINARY", "private-marker-928", false, StatusGAP, EvidenceStatic},
		{"PIP_NO_BINARY", "private-marker-928", true, StatusGAP, EvidenceStatic},
	} {
		tools := zfu3Pip(t)
		if tc.failed {
			delete(tools["python3"], "-m pip config list --log /dev/null")
		}
		env := map[string]string{}
		if tc.key != "" {
			env[tc.key] = tc.value
		}
		r := findRow(t, zfu3Run(t, tools, env), "pip source-build blocking")
		if r.Status != tc.status || r.Evidence != tc.evidence || strings.Contains(r.Detail, "private-marker-928") {
			t.Errorf("%s failed=%v: %+v", tc.key, tc.failed, r)
		}
	}
}

func TestPipNoBinaryReset(t *testing.T) {
	for _, tc := range []struct {
		name, key, value, extra, status, evidence string
		redirect                                  bool
	}{
		{"reset", "PIP_NO_BINARY", ":none:", "", StatusWEAK, EvidenceParsed, false},
		{"alias", "PIP_No_Binary", ":none:", "", StatusWEAK, EvidenceParsed, false},
		{"file allows source", "PIP_NO_BINARY", ":none:", "install.only-binary=':none:'", StatusGAP, EvidenceParsed, false},
		{"force source", "PIP_NO_BINARY", ":all:", "", StatusGAP, EvidenceStatic, true},
		{"package", "PIP_NO_BINARY", "private-marker-928", "", StatusGAP, EvidenceStatic, true},
		{"other reset", "PIP_ONLY_BINARY", ":none:", "", StatusGAP, EvidenceStatic, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := zfu3Pip(t)
			tools["python3"]["-m pip config list --log /dev/null"] += tc.extra + "\n"
			rep := zfu3Run(t, tools, map[string]string{tc.key: tc.value})
			row := findRow(t, rep, "pip source-build blocking")
			red := zfu3Row(rep, "env config-redirect vars")
			if row.Status != tc.status || row.Evidence != tc.evidence || strings.Contains(red.Detail, tc.key) != tc.redirect || strings.Contains(d54Text(t, rep), "private-marker-928") {
				t.Errorf("source %+v redirect %+v", row, red)
			}
		})
	}
}

func TestPipReportedEnvSection(t *testing.T) {
	for _, tc := range []struct {
		line, age, source string
	}{
		{"", StatusOK, StatusWEAK},
		{":env:.only-binary=':none:'", StatusOK, StatusGAP},
		{":env:.only-binary='sch-example'", StatusOK, StatusWEAK},
		{":env:.only-binary=':all:,sch-example'", StatusOK, StatusWEAK},
		{":env:.only-binary=':none:,sch-example'", StatusOK, StatusGAP},
		{":env:.only-binary='sch-example,:none:'", StatusOK, StatusGAP},
		{":env:.only-binary='sch-example'\n:env:.only-binary=':none:'", StatusOK, StatusGAP},
		{":env:.no-binary=':all:'", StatusOK, StatusGAP},
		{":env:.no-binary=':none:'", StatusOK, StatusWEAK},
		{":env:.uploaded-prior-to='P1D'", StatusGAP, StatusWEAK},
		{":env:.uploaded-prior-to='P7D'", StatusOK, StatusWEAK},
	} {
		t.Run(tc.line, func(t *testing.T) {
			for _, env := range []map[string]string{nil, {"PIP_NO_BINARY": ":none:"}} {
				s := d631All(t)
				s.tools["python3"]["-m pip config list --log /dev/null"] += tc.line + "\n"
				rep, _ := d631Run(t, d631With(s, env))
				age := findRow(t, rep, "pip native age gate")
				source := findRow(t, rep, "pip source-build blocking")
				if age.Status != tc.age || source.Status != tc.source {
					t.Errorf("age %+v source %+v", age, source)
				}
			}
		})
	}
}

func TestPipListingScope(t *testing.T) {
	s := d631All(t)
	const list = "-m pip config list --log /dev/null"
	s.answer = func(tool string, env []string, args string) (string, bool, bool) {
		combined := tool == "python3" && args == list
		for _, key := range []string{"PIP_USER", "PIP_SITE", "PIP_GLOBAL", "PIP_ISOLATED"} {
			var found []string
			for _, entry := range env {
				if strings.HasPrefix(entry, key+"=") {
					found = append(found, entry)
				}
			}
			if combined {
				if !slices.Equal(found, []string{key + "=0"}) {
					t.Errorf("missing or conflicting %s control on pip listing", key)
					return s.tools["python3"][list], true, true
				}
			} else if len(found) != 0 {
				t.Errorf("%s escaped to another query (%s)", key, tool)
			}
		}
		if combined {
			return s.tools["python3"][list] + "install.only-binary=':none:'\ninstall.uploaded-prior-to='P1D'\n", true, true
		}
		return "", false, false
	}
	rep, _ := d631Run(t, d631With(s, map[string]string{"PIP_USER": "1", "PIP_GLOBAL": "1", "PIP_SITE": "1", "PIP_ISOLATED": "1"}))
	for _, gate := range []string{"pip source-build blocking", "pip native age gate"} {
		if row := findRow(t, rep, gate); row.Status != StatusGAP || row.Evidence != EvidenceParsed {
			t.Errorf("expected conflicting installation policy, got %+v", row)
		}
	}
}
