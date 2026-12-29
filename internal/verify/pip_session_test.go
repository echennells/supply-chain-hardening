//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// pip and pip3 beside the python3 that was asked can start another Python: an
// environment made again with a newer one, or two installers that share a
// folder (MEASURED).
func TestPipBesidePython3(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const script = "import sys\nfrom pip._internal.cli.main import main\nif __name__ == '__main__':\n    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n    sys.exit(main())\n"
	const cfg = "home = /usr/bin\n"
	type entries = map[string]string
	for _, tc := range []struct {
		name, first string
		links       entries
		other       bool
	}{
		{"its own python3", "#!/usr/bin/python3", nil, false},
		{"another name of it", "#!/usr/bin/python3.12", entries{"/usr/bin/python3.12": "python3"}, false},
		{"a link in another folder", "#!/opt/l/bin/python3", entries{"/opt/l/bin/python3": "/usr/bin/python3"}, false},
		{"another file", "#!/usr/bin/python3.11", nil, true},
		{"another folder", "#!/opt/old/bin/python3", nil, true},
		{"another environment of the same one", "#!/opt/env/bin/python3", entries{"/opt/env/bin/python3": "/usr/bin/python3"}, true},
		{"a copy in the same environment", "#!/usr/bin/python3.13", entries{"/usr/pyvenv.cfg": ""}, false},
		{"another version in the same environment", "#!/usr/bin/python3.11", entries{"/usr/pyvenv.cfg": ""}, true},
		{"another version of the same size in the same environment", "#!/usr/bin/python3.14", entries{"/usr/pyvenv.cfg": ""}, true},
		{"a copy in another folder", "#!/opt/copy/bin/python3", nil, true},
		{"the same environment through a link", "#!/srv/u/bin/python3", entries{"/usr/pyvenv.cfg": "", "/srv/u": "/usr"}, false},
		{"the base Python, from an environment", "#!/opt/l/bin/python3", entries{"/usr/pyvenv.cfg": "", "/opt/l/bin/python3": "/usr/bin/python3"}, true},
		{"one that is gone", "#!/opt/gone/bin/python3", nil, false},
		{"a shim", "#!/bin/sh", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.links = maps.Clone(s.links)
			if s.links == nil {
				s.links = entries{}
			}
			maps.Copy(s.links, tc.links)
			if _, env := tc.links["/usr/pyvenv.cfg"]; env { // the checked Python is in an environment
				delete(s.links, "/usr/pyvenv.cfg")
				s.files["/usr/pyvenv.cfg"] = "include-system-site-packages = false\n"
			}
			same := "#!/bin/sh\n" + strings.Repeat("#", 1<<17)
			maps.Copy(s.files, entries{"/usr/bin/python3": same, "/usr/bin/python3.13": same, "/usr/bin/python3.14": "#!/bin/sh " + same[len("#!/bin/sh\n"):], "/opt/copy/bin/python3": same})
			maps.Copy(s.files, entries{"/usr/bin/python3.11": same + "# 3.11\n", "/opt/old/bin/python3": "#!/bin/sh\n", "/opt/env/pyvenv.cfg": cfg,
				"/usr/bin/pip3": tc.first + "\n" + script})
			r, _ := d631Run(t, s)
			row := findRow(t, r, "pip native age gate")
			want := StatusOK
			if tc.other {
				want = StatusWEAK
			}
			if row.Status != want || strings.Contains(row.Detail, "pip3 on PATH may select a different installation") != tc.other {
				t.Errorf("%+v", row)
			}
		})
	}
}

// Variables of the session take pip away from the files of sch. pip answers
// for that itself, and its row names the variable.
func TestPipOfThisSession(t *testing.T) {
	testfs.NotOnWindows(t, "a tool is started by a .cmd file there, not by a link or a first line that names the interpreter (TestStartersOnWindows)")
	const list = "-m pip config list --log /dev/null"
	name, system := "XDG_CONFIG_DIRS", "/etc/xdg/pip/pip.conf"
	if goosDarwin {
		name, system = "XDG_DATA_DIRS", root.PipConfigDir+"/pip.conf"
	}
	folder := strings.TrimSuffix(system, "/pip/pip.conf")
	// A pip that follows the variables, with the settings in one file.
	ask := func(t *testing.T, env map[string]string, version, home string) Report {
		s := projectSession(t)
		answer := s.tools["python3"][list]
		s.files["/work/zzv-d/pip/.keep"] = "x\n"
		if home == "" {
			s.files[system] = "[global]\nonly-binary = :all:\n"
		}
		s.answer = func(tool string, env []string, args string) (string, bool, bool) {
			if tool != "python3" {
				return "", false, false
			}
			if args == "-m pip --version" {
				return "pip " + version + " from /usr/lib/python3/dist-packages/pip (python 3.12)\n", true, true
			}
			if args != list {
				return "", false, false
			}
			dirs, data := folder, ""
			for _, kv := range env {
				if v, ok := strings.CutPrefix(kv, name+"="); ok {
					dirs = v
				} else if v, ok := strings.CutPrefix(kv, "XDG_DATA_HOME="); ok {
					data = strings.TrimSpace(v)
				}
			}
			old := goosDarwin && version == "26.1.2"
			if home == "" && (old || slices.Contains(strings.Split(dirs, ":"), folder)) || home != "" && (old || data == home) {
				return answer, true, true
			}
			return "", true, true
		}
		r, _ := d631Run(t, d631With(s, env))
		assertCountInvariant(t, r)
		if strings.Contains(d54Text(t, r), "zzv") {
			t.Error("a value is printed")
		}
		return r
	}
	for _, tc := range []struct {
		label, value, version string
		gap                   bool
	}{
		{"not set", "", "26.3.1", false},
		{"without the folder", "/usr/share:/nix/zzv", "26.3.1", true},
		{"with it", "/nix/zzv:" + folder, "26.3.1", false},
		{"an older pip", "/usr/share:/nix/zzv", "26.1.2", !goosDarwin},
	} {
		t.Run(tc.label, func(t *testing.T) {
			env := map[string]string{}
			if tc.value != "" {
				env[name] = tc.value
			}
			r := ask(t, env, tc.version, "")
			for _, p := range pipRows {
				row := findRow(t, r, p)
				if (row.Status == StatusGAP) != tc.gap || strings.Contains(row.Detail, "because "+name+" does not list its folder") != tc.gap {
					t.Errorf("%+v", row)
				}
			}
		})
	}
	if !goosDarwin {
		return
	}
	for _, tc := range []struct {
		label, value, home, version string
		gap                         bool
	}{
		{"a folder with a file that pip reads", "/work/zzv-d", "/work/zzv-d", "26.3.1", false},
		{"no file where pip looks", "/work/zzv-d", "/elsewhere", "26.3.1", true},
		{"no folder pip", "/work/zzv-none", "/elsewhere", "26.3.1", true},
		{"an older pip", "/work/zzv-none", "/elsewhere", "26.1.2", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := ask(t, map[string]string{"XDG_DATA_HOME": tc.value}, tc.version, tc.home)
			for _, p := range pipRows {
				if row := findRow(t, r, p); (row.Status == StatusGAP) != tc.gap {
					t.Errorf("%+v", row)
				}
			}
		})
	}
	// Such a file can name another Python, so sch reads it before pip runs.
	s := projectSession(t)
	s.files["/work/zzv-d/pip/pip.conf"] = "[global]\npython = /opt/x/bin/python3\n"
	r, _ := d631Run(t, d631With(s, map[string]string{"XDG_DATA_HOME": "/work/zzv-d"}))
	if row := findRow(t, r, "pip native age gate"); row.Status != StatusGAP || !strings.Contains(row.Detail, pipSelector) {
		t.Errorf("%+v", row)
	}
}
