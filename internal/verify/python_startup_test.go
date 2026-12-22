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
		{"missing-addition", map[string]string{"/home/u/site/extra.pth": "/home/u/missing\n"}, false, true},
		{"linked-addition", map[string]string{"/home/u/site/extra.pth": "/home/u/extra\n", "/home/u/other/module.py": hook}, false, true},
		{"linked-record", map[string]string{"/home/u/other.pth": "# inert\n"}, false, true},
		{"adjacent", map[string]string{"/usr/bin/python3._pth": "import site\n"}, false, true},
		{"adjacent-link", nil, false, true},
		{"resolved-cfg-link", map[string]string{"/opt/env/bin/python3": "#!/bin/sh\n"}, false, true},
		{"normal-exe-link", map[string]string{"/usr/bin/python3.12": "#!/bin/sh\n"}, false, false},
		{"process-exe-link", map[string]string{"/opt/python3": "#!/bin/sh\n"}, false, true},
		{"static-env", map[string]string{"/opt/env/pyvenv.cfg": "include-system-site-packages = false\n", "/opt/env/bin/python3": "#!/bin/sh\n"}, false, false},
		{"resolved-override", map[string]string{"/usr/bin/python3.12": "#!/bin/sh\n", "/usr/bin/python3.12._pth": "import site\n"}, false, true},
		{"cfg-link", nil, false, true},
		{"bin-cfg-link", nil, false, true},
		{"cfg-redirect", map[string]string{"/home/u/alternate": "include-system-site-packages = false\n"}, false, true},
		{"proc-site", nil, false, true},
		{"static-site", map[string]string{"/home/u/real/inert.pth": "# ordinary\n"}, false, false},
		{"static-site-hook", map[string]string{"/home/u/real/hook.pth": hook}, false, true},
		{"path-depth", map[string]string{"/home/u/site/extra.pth": strings.Repeat("a/", 60) + "b\n", "/home/u/site/" + strings.Repeat("a/", 60) + "b/m.py": "# inert"}, false, true},
		{"path-shallow", map[string]string{"/home/u/site/extra.pth": strings.Repeat("a/", 10) + "b\n", "/home/u/site/" + strings.Repeat("a/", 10) + "b/m.py": "# inert"}, false, false},
		{"path-budget", map[string]string{"/home/u/site/extra.pth": strings.Repeat("extra\n", 130), "/home/u/site/extra/m.py": "# inert"}, false, true},
		{"path-within-budget", map[string]string{"/home/u/site/extra.pth": strings.Repeat("extra\n", 8), "/home/u/site/extra/m.py": "# inert"}, false, false},
		{"helper-pth", map[string]string{"/home/u/site/_distutils_hack.pth": hook}, false, true},
		{"line-separators", map[string]string{"/home/u/site/extra.pth": "# comment\u2028import private_marker\n"}, false, true},
		{"carriage-return", map[string]string{cfg: "include-system-site-packages = true\rinclude-system-site-packages = false\n"}, false, true},
		{"unrelated-helper", map[string]string{"/home/u/site/_distutils_hack/__init__.py": hook}, false, false},
		{"separator", map[string]string{cfg: "include-system-site-packages = false\ninclude-system-site-packages\x1f= true\n", "/home/u/site/hook.pth": hook}, false, true},
		{"lookalike", map[string]string{cfg: "include-\u017fystem-site-packages = false\n", "/home/u/site/hook.pth": hook}, false, true},
		{"virtualenv", map[string]string{cfg: "version_info = 3.12.3.final.0\nversion = 3.12.3\ninclude-system-site-packages = false\n"}, false, false},
		{"version-independent", map[string]string{cfg: "version_info = 3.11.1.final.0\nversion = 3.12.3\ninclude-system-site-packages = true\n"}, false, false},
		{"version-independent-hook", map[string]string{cfg: "version_info = 3.11.1.final.0\nversion = 3.12.3\ninclude-system-site-packages = true\n", "/home/u/site/hook.pth": hook}, false, true},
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
			switch tc.name {
			case "adjacent-link":
				s.links = map[string]string{"/usr/bin/python3._pth": "/missing"}
			case "resolved-cfg-link":
				s.links = map[string]string{"/usr/bin/python3": "/opt/env/bin/python3", "/opt/env/pyvenv.cfg": "/missing"}
			case "process-exe-link":
				s.links = map[string]string{"/usr/bin/python3": "alias", "/usr/bin/alias": "/proc/self/cwd/python3", "/proc/self/cwd": "/opt"}
			case "static-env":
				s.links = map[string]string{"/opt/current": "env"}
			case "resolved-override", "normal-exe-link":
				s.links = map[string]string{"/usr/bin/python3": "python3.12"}
			case "cfg-link":
				s.links = map[string]string{cfg: "/missing"}
			case "bin-cfg-link":
				s.links = map[string]string{"/usr/bin/pyvenv.cfg": "/missing"}
			case "cfg-redirect":
				s.links = map[string]string{cfg: "/home/u/alternate"}
			case "proc-site":
				s.links = map[string]string{"/home/u/site": "/proc/self/cwd/site"}
			case "static-site", "static-site-hook":
				s.links = map[string]string{"/home/u/site": "real"}
			case "linked-addition":
				s.links = map[string]string{"/home/u/extra": "/home/u/other"}
			case "linked-record":
				s.links = map[string]string{"/home/u/site/link.pth": "/home/u/other.pth"}
			}
			if tc.skipUser {
				s.env = map[string]string{"PYTHONNOUSERSITE": "1"}
			}
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				if tool == "python3" || tool == "python3.12" {
					if strings.HasPrefix(args, "-I -S -B -c ") {
						discovery++
						if tc.name == "static-env" {
							return strings.Replace(cleanPythonLayout, "/usr/bin/python3", "/opt/current/bin/python3", 1), true, true
						}
						if tc.name == "bad layout" {
							return "private_marker", true, true
						}
						return cleanPythonLayout, true, true
					}
					normal++
					if tool == "python3.12" {
						out, ok := s.tools["python3"][args]
						return out, ok, true
					}
				}
				return "", false, false
			}
			r, _ := d631Run(t, s)
			wantDiscovery := 1
			switch tc.name {
			case "adjacent", "adjacent-link", "resolved-override", "process-exe-link",
				"cfg-link", "bin-cfg-link", "resolved-cfg-link", "cfg-redirect", "separator", "lookalike", "ambiguous-config", "carriage-return":
				wantDiscovery = 0
			}
			if discovery != wantDiscovery || (tc.block && normal != 0) || (!tc.block && normal != 2) {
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

func TestPipSelectorProcessPath(t *testing.T) {
	s := d631Setup{
		tools: map[string]map[string]string{"python3": {}},
		links: map[string]string{"/home/u/.config/pip/pip.conf": "/proc/self/cwd/pip.conf"},
	}
	r, ran := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if len(ran) != 0 || row.Status != StatusGAP || !strings.Contains(row.Detail, "interpreter selection") {
		t.Fatalf("unexpected selector result, %d queries and row %+v", len(ran), row)
	}
}
