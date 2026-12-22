//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestPoetryFileOnly(t *testing.T) {
	const v = "/home/u/venv"
	const py = v + "/bin/python3"
	const site = v + "/lib/python3.12/site-packages/"
	const meta = "Metadata-Version: 2.1\nName: poetry\nVersion: "
	for _, tc := range []struct{ name, version, status, reason string }{
		{"direct mismatch", "2.3.0", StatusWEAK, "unconfirmed"},
		{"resolved mismatch", "2.3.0", StatusWEAK, "unconfirmed"},
		{"versionless egg", "2.3.0", StatusWEAK, "unconfirmed"},
		{"versionless wheel", "2.3.0", StatusWEAK, "unconfirmed"},
		{"shared site", "2.3.0", StatusWEAK, "unconfirmed"},
		{"invalid UTF8 policy", "2.3.0", StatusGAP, "min-release-age"},
		{"adjacent", "2.3.0", StatusWEAK, "unconfirmed"},
		{"invalid UTF8", "2.3.0", StatusWEAK, "unconfirmed"},
		{"virtualenv", "2.5.3", StatusWEAK, "2.5.3"},
		{"version discrepancy", "2.3.0", StatusWEAK, "unconfirmed"},
		{"version repeated", "2.3.0", StatusWEAK, "unconfirmed"},
		{"lib64 alias", "2.3.0", StatusGAP, "2.3.0"},
		{"lib64 conflict", "2.3.0", StatusWEAK, "unconfirmed"},
		{"dist conflict", "2.3.0", StatusWEAK, "unconfirmed"},
		{"bare CR metadata", "2.3.0", StatusWEAK, "unconfirmed"},
		{"folded version", "2.3.0", StatusWEAK, "unconfirmed"},
		{"malformed header", "2.3.0", StatusWEAK, "unconfirmed"},
		{"duplicate version", "2.3.0", StatusWEAK, "unconfirmed"},
		{"project target", "2.3.0", StatusGAP, "project"},
		{"ambiguous policy", "2.3.0", StatusGAP, "min-release-age"},
		{"competing cfg", "2.3.0", StatusWEAK, "unconfirmed"},
		{"linked cfg", "2.3.0", StatusWEAK, "unconfirmed"},
		{"ambiguous CR", "2.3.0", StatusWEAK, "unconfirmed"},
		{"writable cfg", "2.3.0", StatusWEAK, "unconfirmed"},
		{"ordinary", "2.5.3", StatusWEAK, "2.5.3"},
		{"threshold", "2.4.0", StatusWEAK, "2.4.0"},
		{"old", "2.3.0", StatusGAP, "2.3.0"},
		{"duplicate", "2.5.3", StatusWEAK, "unconfirmed"},
		{"opaque", "2.5.3", StatusWEAK, "unconfirmed"},
		{"missing", "2.5.3", StatusWEAK, "unconfirmed"},
		{"malformed", "2.5.3", StatusWEAK, "unconfirmed"},
		{"long launcher", "2.5.3", StatusWEAK, "2.5.3"},
		{"short policy", "2.5.3", StatusGAP, "min-release-age"},
		{"override", "2.5.3", StatusGAP, "POETRY_SOLVER_MIN_RELEASE_AGE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			md := site + "poetry-" + tc.version + ".dist-info/METADATA"
			conf := testPoetryDir() + "/config.toml"
			s := d631Setup{links: map[string]string{"/usr/bin/poetry": v + "/bin/poetry"}, files: map[string]string{
				v + "/bin/poetry": "#!" + py + "\n",
				py:                "#!/bin/sh\n",
				v + "/pyvenv.cfg": "include-system-site-packages = false\nversion = 3.12.3\n",
				md:                meta + tc.version + "\n\n",
				conf:              "[solver]\nmin-release-age = 2\n",
			}}
			switch tc.name {
			case "ambiguous CR":
				s.files[v+"/pyvenv.cfg"] += "home = /usr/bin\rinclude-system-site-packages = true\n"
			case "writable cfg":
				s.prep = func(tr *testfs.Tree) {
					tr.File(v+"/pyvenv.cfg", s.files[v+"/pyvenv.cfg"], 0, 0, 0o666)
				}
			case "competing cfg":
				s.files[v+"/bin/pyvenv.cfg"] = "include-system-site-packages = true\n"
			case "linked cfg":
				s.files["/work/ws/pyvenv.cfg"] = s.files[v+"/pyvenv.cfg"]
				delete(s.files, v+"/pyvenv.cfg")
				s.links[v+"/pyvenv.cfg"] = "/work/ws/pyvenv.cfg"
			case "direct mismatch":
				s.files[v+"/bin/poetry"] = "#!" + py + ".13\n"
				s.files[py+".13"] = "#!/bin/sh\n"
			case "resolved mismatch":
				delete(s.files, py)
				s.links[py] = "/usr/bin/python3.13"
				s.files["/usr/bin/python3.13"] = "#!/bin/sh\n"
			case "versionless egg":
				s.files[site+"Poetry.egg-info/PKG-INFO"] = meta + "2.5.3\n"
			case "versionless wheel":
				s.files[site+"poetry.dist-info/METADATA"] = meta + "2.5.3\n"
			case "shared site":
				s.files[v+"/pyvenv.cfg"] = "version = 3.12.3\ninclude-system-site-packages = true\n"
			case "adjacent":
				s.files[py+"._pth"] = "import site\n"
			case "invalid UTF8 policy":
				delete(s.files, conf)
				fallthrough
			case "invalid UTF8":
				s.files[md] += "\xff"
			case "virtualenv":
				s.files[v+"/pyvenv.cfg"] = "version_info = 3.12.3.final.0\n" + s.files[v+"/pyvenv.cfg"]
			case "version discrepancy":
				s.files[v+"/pyvenv.cfg"] += "version_info = 3.11.3.final.0\n"
			case "version repeated":
				s.files[v+"/pyvenv.cfg"] += "version = 3.12.3\n"
			case "lib64 alias":
				s.links[v+"/lib64"] = "lib"
			case "lib64 conflict":
				s.files[v+"/lib64/python3.12/site-packages/poetry-2.5.3.dist-info/METADATA"] = meta + "2.5.3\n"
			case "dist conflict":
				s.files[v+"/local/lib/python3.12/dist-packages/poetry-2.5.3.dist-info/METADATA"] = meta + "2.5.3\n"
			case "bare CR metadata":
				s.files[md] = "Name: poetry\nSummary: x\rVersion: 2.5.3\nVersion: 2.3.0\n"
			case "folded version":
				s.files[md] = meta + "2.3.0\n extra\n"
			case "malformed header":
				s.files[md] = "broken\n" + meta + "2.3.0\n"
			case "duplicate version":
				s.files[md] = meta + "2.3.0\nVersion: 2.5.3\n"
			case "duplicate":
				s.files[site+"poetry-2.3.0.dist-info/METADATA"] = meta + "2.3.0\n"
			case "missing":
				delete(s.files, md)
			case "opaque":
				s.files[v+"/bin/poetry"] = "#!/bin/sh\nexit 0\n"
			case "malformed":
				s.files[md] = meta + "PRIVATE_MARKER\n"
			case "ambiguous policy":
				s.files[site+"poetry.egg-info/PKG-INFO"] = meta + "2.5.3\n"
				delete(s.files, conf)
			case "project target":
				delete(s.files, py)
				s.links[py] = "/work/ws/python3"
				s.files["/work/ws/python3"] = "#!/bin/sh\n"
				s.files["/work/ws/.git"] = "fixture"
				fallthrough
			case "long launcher":
				s.files[v+"/bin/poetry"] = "#!/bin/sh\n'''exec' '" + py + "' \"$0\" \"$@\"\n' '''\n"
			case "short policy":
				delete(s.files, md)
				s.files[conf] = "[solver]\nmin-release-age = 1\n"
			case "override":
				delete(s.files, md)
				s.env = map[string]string{"POETRY_SOLVER_MIN_RELEASE_AGE": "1"}
			}
			r, seen := d631Run(t, s)
			row := findRow(t, r, "poetry publish-age gate")
			if row.Status == StatusGAP {
				want := ClassConfig
				if tc.name == "old" || tc.name == "lib64 alias" {
					want = ClassToolchain
				}
				for i, got := range r.Rows {
					if got.Protection == row.Protection && r.gapClass(i) != want {
						t.Errorf("wrong GAP class: %s", r.gapClass(i))
					}
				}
			}
			if len(seen) != 0 || row.Status != tc.status || row.Evidence != EvidencePresent || !strings.Contains(row.Detail, tc.reason) || strings.Contains(d54Text(t, r), "PRIVATE_MARKER") {
				t.Errorf("queries %d, row %+v", len(seen), row)
			}
		})
	}
}

// pip 24.0 distlib form for an environment under Application Support.
func TestPoetryTrampoline(t *testing.T) {
	const py = "/home/u/Library/Application Support/pypoetry/venv/bin/python3"
	const prefix, suffix = "#!/bin/sh\n'''exec' \"", "\" \"$0\" \"$@\"\n' '''\n"
	if got := poetryInterpreter(prefix + py + suffix); got != py {
		t.Errorf("literal path = %q", got)
	}
	for _, head := range []string{prefix + "/" + strings.Repeat("a/", 60) + "python3" + suffix, prefix + py + strings.TrimSuffix(suffix, "' '''\n"), prefix + "/$HOME/bin/python3" + suffix, "#!/bin/sh\nexec python3\n"} {
		if poetryInterpreter(head) != "" {
			t.Error("accepted opaque command")
		}
	}
}
