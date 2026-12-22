//go:build linux || darwin

package verify

import (
	"strings"
	"testing"
)

func TestPoetryFileOnly(t *testing.T) {
	const v = "/home/u/venv"
	const py = v + "/bin/python3"
	const site = v + "/lib/python3.12/site-packages/"
	const meta = "Metadata-Version: 2.1\nName: poetry\nVersion: "
	for _, tc := range []struct{ name, version, status, reason string }{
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
			case "duplicate":
				s.files[site+"poetry-2.3.0.dist-info/METADATA"] = meta + "2.3.0\n"
			case "missing":
				delete(s.files, md)
			case "opaque":
				s.files[v+"/bin/poetry"] = "#!/bin/sh\nexit 0\n"
			case "malformed":
				s.files[md] = meta + "PRIVATE_MARKER\n"
			case "long launcher":
				s.files[v+"/bin/poetry"] = "#!/bin/sh\n'''exec' '" + py + "' \"$0\" \"$@\"\n"
			case "short policy":
				delete(s.files, md)
				s.files[conf] = "[solver]\nmin-release-age = 1\n"
			case "override":
				delete(s.files, md)
				s.env = map[string]string{"POETRY_SOLVER_MIN_RELEASE_AGE": "1"}
			}
			r, seen := d631Run(t, s)
			row := findRow(t, r, "poetry publish-age gate")
			if len(seen) != 0 || row.Status != tc.status || row.Evidence != EvidencePresent || !strings.Contains(row.Detail, tc.reason) || strings.Contains(row.Detail, "PRIVATE_MARKER") {
				t.Errorf("queries %d, row %+v", len(seen), row)
			}
		})
	}
}
