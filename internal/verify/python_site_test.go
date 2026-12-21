//go:build linux || darwin

package verify

import (
	"strings"
	"testing"
)

func TestPythonUserSiteSelection(t *testing.T) {
	// An installed pip in user site shadows the older distribution pip.
	// A generic session warning must not hide the older pip's missing gate.
	for _, tc := range []struct {
		name, flag string
		disabled   bool
	}{
		{"unset", "", false}, {"empty", "", false}, {"zero", "0", false},
		{"one", "1", true}, {"text", "PRIVATE_TEST", true},
		{"signed zero", " +00", false}, {"trailing space", "0 ", true},
		{"negative", "-1", true}, {"space", " ", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: map[string]map[string]string{
				"python3": {
					"-m pip --version":                   "pip 26.3.1\n",
					"-m pip config list --log /dev/null": "global.only-binary=':all:'\nglobal.uploaded-prior-to='P3D'\n",
				},
				"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"},
			}}
			if tc.name != "unset" {
				s.env = map[string]string{"PYTHONNOUSERSITE": tc.flag}
			}
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				suppressed := false
				for _, e := range env {
					if strings.HasPrefix(e, "PYTHONNOUSERSITE=") {
						if suppressed || e != "PYTHONNOUSERSITE=1" {
							t.Errorf("unexpected user-site flag for %s", tool)
						}
						suppressed = true
					}
				}
				if suppressed != tc.disabled {
					t.Errorf("%s %s user site disabled = %v", tool, args, suppressed)
				}
				if suppressed && tool == "python3" && args == "-m pip --version" {
					return "pip 24.0\n", true, true
				}
				return "", false, false
			}
			report, seen := d631Run(t, s)
			if seen["python3"] == nil || seen["poetry"] == nil {
				t.Fatal("missing control query")
			}
			row := zfu3Row(report, "pip native age gate")
			if (row.Status == StatusGAP) != tc.disabled || row.Status == StatusNA {
				t.Errorf("pip age result %+v", row)
			}
			if strings.Contains(d54Text(t, report), "PRIVATE_TEST") {
				t.Error("value reached output")
			}
		})
	}
}
