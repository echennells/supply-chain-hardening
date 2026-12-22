//go:build linux || darwin

package verify

import (
	"strings"
	"testing"
)

// The clean control answers the same version and config queries as a
// normal installation. The layout probe runs with automatic site disabled.
const cleanPythonLayout = `{"exe":"/usr/bin/python3","stdlib":["/usr/lib/python3.12"],"sites":["/usr/lib/python3/dist-packages"],"user":"/home/u/site","shared":["/usr/lib/python3/dist-packages","/usr/lib/shared-site"],"venv":["/usr/lib/python3.12/site-packages"]}`

func TestPipStartupSafety(t *testing.T) {
	const hook = "import private_marker\n"
	const cfg = "/usr/pyvenv.cfg"
	const vdir = "/usr/lib/python3.12/site-packages/"
	for _, tc := range []struct {
		name            string
		files           map[string]string
		skipUser, block bool
	}{
		{"clean", nil, false, false},
		{"user", map[string]string{"/home/u/site/example.pth": hook}, false, true},
		{"disabled", map[string]string{"/home/u/site/example.pth": hook}, true, false},
		{"system", map[string]string{"/usr/lib/python3/dist-packages/extra.pth": "\xef\xbb\xbfimport\tprivate_marker"}, true, true},
		{"system-customize", map[string]string{"/usr/lib/python3.12/sitecustomize.py": hook}, true, true},
		{"package", map[string]string{"/home/u/site/usercustomize/__init__.py": hook}, false, true},
		{"path-only", map[string]string{"/home/u/site/extra.pth": "# inert\nextra\n", "/home/u/site/extra/module.py": hook}, false, false},
		{"path-customize", map[string]string{"/home/u/site/extra.pth": "extra\n", "/home/u/site/extra/sitecustomize.py": hook}, false, true},
		{"path-whitespace", map[string]string{"/home/u/site/extra.pth": "extra\u00a0\n", "/home/u/site/extra/sitecustomize.py": hook}, false, true},
		{"path-depth", map[string]string{"/home/u/site/extra.pth": strings.Repeat("a/", 80) + "b\n"}, false, true},
		{"path-budget", map[string]string{"/home/u/site/extra.pth": strings.Repeat("missing\n", 256)}, false, true},
		{"helper-pth", map[string]string{"/home/u/site/_distutils_hack.pth": hook}, false, true},
		{"line-separators", map[string]string{"/home/u/site/extra.pth": "# comment\u2028import private_marker\n"}, false, true},
		{"carriage-return", map[string]string{cfg: "include-system-site-packages = true\rinclude-system-site-packages = false\n"}, false, true},
		{"unrelated-helper", map[string]string{"/home/u/site/_distutils_hack/__init__.py": hook}, false, false},
		{"separator", map[string]string{cfg: "include-system-site-packages = false\ninclude-system-site-packages\x1f= true\n", "/home/u/site/hook.pth": hook}, false, true},
		{"lookalike", map[string]string{cfg: "include-\u017fystem-site-packages = false\n", "/home/u/site/hook.pth": hook}, false, true},
		{"ordinary-crlf", map[string]string{cfg: "home = /テスト\r\ninclude-system-site-packages = False\r\n", "/home/u/site/hook.pth": hook}, false, false},
		{"ambiguous-config", map[string]string{cfg: "include-system-site-packages = false\ninclude-system-site-packages = true\n"}, false, true},
		{"venv", map[string]string{cfg: "include-system-site-packages = false\n", vdir + "test.pth": hook}, true, true},
		{"unrelated", map[string]string{cfg: "include-system-site-packages = false\n", "/home/u/site/extra.pth": hook}, false, false},
		{"shared-base", map[string]string{cfg: "include-system-site-packages = true\n", "/usr/lib/shared-site/hook.pth": hook}, true, true},
		{"private-base", map[string]string{cfg: "include-system-site-packages = false\n", "/usr/lib/shared-site/hook.pth": hook}, true, false},
		{"ordinary-base", map[string]string{"/usr/lib/shared-site/hook.pth": hook}, false, false},
		{"shared", map[string]string{cfg: "include-system-site-packages = true\n", "/home/u/site/extra.pth": hook}, false, true},
		{"bad layout", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			normal, discovery := 0, 0
			s := d631Setup{tools: map[string]map[string]string{"python3": {"-m pip --version": "pip 26.3.1\n", "-m pip config list --log /dev/null": "global.uploaded-prior-to='P3D'\nglobal.only-binary=':all:'\n"}}, files: tc.files}
			if tc.skipUser {
				s.env = map[string]string{"PYTHONNOUSERSITE": "1"}
			}
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				if tool == "python3" {
					if strings.HasPrefix(args, "-I -S -B -c ") {
						discovery++
						if tc.name == "bad layout" {
							return "private_marker", true, true
						}
						return cleanPythonLayout, true, true
					}
					normal++
				}
				return "", false, false
			}
			r, _ := d631Run(t, s)
			if discovery != 1 || (tc.block && normal != 0) || (!tc.block && normal != 2) {
				t.Errorf("layout %d, normal %d", discovery, normal)
			}
			for _, name := range []string{"pip source-build blocking", "pip native age gate"} {
				row := findRow(t, r, name)
				if tc.block && (row.Status != StatusGAP || row.Evidence != EvidencePresent || !strings.Contains(row.Detail, "startup")) {
					t.Errorf("%+v", row)
				}
				if !tc.block && row.Evidence != EvidenceParsed {
					t.Errorf("%+v", row)
				}
			}
			if strings.Contains(d54Text(t, r), "private_marker") {
				t.Fatal("private value printed")
			}
		})
	}
}
