//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestAgeTOMLExits(t *testing.T) {
	for _, tool := range []struct {
		name, path, table, key, age, short string
	}{
		{"poetry", testPoetryDir() + "/config.toml", "solver", "min-release-age", "7", "1"},
		{"cargo", "/home/u/.cargo/cooldown.toml", "registry", "global-min-publish-age", `"7 days"`, "'1 hour'"},
	} {
		header := "[" + tool.table + "] # policy\n"
		line := tool.key + " = " + tool.age + "\n"
		active := header + line
		for _, tc := range []struct {
			name, body string
			active     bool
		}{
			{"empty", "# only comments\n", false},
			{"table", active, true},
			{"dotted", tool.table + "." + line, true},
			{"inline", tool.table + " = { " + strings.TrimSpace(line) + " }\n", true},
			{"quoted keys", "'" + tool.table + "'.\"" + tool.key + "\" = " + tool.age, true},
			{"short", header + tool.key + " = " + tool.short, false},
			{"wrong table", "[other]\n" + tool.table + "." + line, false},
			{"multiline literal", "prompt = '''\n" + active + "'''\n", false},
			{"multiline basic", "prompt = \"\"\"\n" + active + "\"\"\"\n", false},
			{"duplicate", active + line, false},
			{"bad second value", active + tool.key + " = \"bad\"\n", false},
			{"broken end", active + "[broken\n", false},
			{"duplicate table", active + header, false},
			{"ambiguous", active + "note = \"\"\"\n", false},
		} {
			t.Run(tool.name+"/"+tc.name, func(t *testing.T) {
				rep, queries := d631Run(t, d631Setup{hours: 48, files: map[string]string{
					"/usr/bin/" + tool.name: "#!/bin/sh\nexit 1\n",
					tool.path:               tc.body,
				}})
				row := findRow(t, rep, tool.name+" publish-age gate")
				want, anyExit, cfgExit := StatusGAP, 1, 1
				if tc.active {
					cfgExit = 0
					if tool.name == "poetry" {
						want, anyExit = StatusWEAK, 0
					}
				}
				if len(queries) != 0 || row.Status != want || row.Evidence != EvidencePresent ||
					rep.ExitCode(false, "any") != anyExit || rep.ExitCode(false, "config") != cfgExit {
					t.Errorf("row %+v, exits %d/%d, queries %d", row, rep.ExitCode(false, "any"), rep.ExitCode(false, "config"), len(queries))
				}
			})
		}
	}
}

func TestPoetryProjectAge(t *testing.T) {
	for _, tc := range []struct {
		name, value, session string
		nested               bool
		gap                  int
	}{
		{"local override", "[solver]\nmin-release-age=0", "", false, 1},
		{"session overrides project", "solver.min-release-age=0", "2", false, 0},
		{"inherits", "[other]\nnote='demo'", "", false, 0},
		{"nearer project", "solver.min-release-age=0", "", true, 0},
		{"short session", "solver.min-release-age=7", "1", false, 1},
		{"ambiguous", "solver.min-release-age='bad'", "", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{hours: 48, workDir: "/work/ws/src", files: map[string]string{
				"/usr/bin/poetry":                "#!/bin/sh\nexit 1\n",
				testPoetryDir() + "/config.toml": "[solver]\nmin-release-age = 7\n",
				"/work/ws/pyproject.toml":        "[project]\nname='demo'\n",
				"/work/ws/poetry.toml":           tc.value,
				"/work/ws/src/file":              "demo",
			}}
			if tc.nested {
				s.files["/work/ws/src/pyproject.toml"] = "[project]\nname='child'\n"
			}
			if tc.session != "" {
				s.env = map[string]string{"POETRY_SOLVER_MIN_RELEASE_AGE": tc.session}
			}
			rep, seen := d631Run(t, s)
			row := findRow(t, rep, "poetry publish-age gate")
			if len(seen) != 0 || row.Evidence != EvidencePresent || rep.ExitCode(false, "config") != tc.gap || rep.ExitCode(false, "any") != tc.gap {
				t.Errorf("row %+v, exits %d/%d, queries %d", row, rep.ExitCode(false, "any"), rep.ExitCode(false, "config"), len(seen))
			}
		})
	}
}

func TestPoetryMarkerLocation(t *testing.T) {
	for _, tc := range []struct {
		name, root string
		child      bool
		want       int
	}{
		{"large marker", "/work/ws", false, 1},
		{"project at home", "/home/u", false, 1},
		{"nested large marker", "/work/ws", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			child := tc.root + "/src"
			files := map[string]string{
				"/usr/bin/poetry":                "#!/bin/sh\nexit 1\n",
				testPoetryDir() + "/config.toml": "solver.min-release-age = +7\n",
				tc.root + "/pyproject.toml":      "[project]\nname='example'\n",
				tc.root + "/poetry.toml":         "solver.min-release-age = 0\n",
				child + "/file":                  "",
			}
			marker := tc.root
			if tc.child {
				marker = child
			}
			files[marker+"/pyproject.toml"] = "#" + strings.Repeat("x", maxConfigBytes) + "\n[project]\nname='large'\n"
			rep, _ := d631Run(t, d631Setup{hours: 48, workDir: child, files: files})
			if rep.ExitCode(false, "config") != tc.want {
				t.Error(findRow(t, rep, "poetry publish-age gate"))
			}
		})
	}
}

func TestCooldownDuration(t *testing.T) {
	for _, tc := range []struct {
		text    string
		seconds uint64
	}{
		{"7 days", 604800}, {"7d", 0}, {"7 d", 0}, {"48 HOURS", 0},
		{"864000", 0}, {"1 month", 2592000}, {"2 weeks", 1209600},
		{"18446744073709551615 days", 0}, {"7 days extra", 0},
	} {
		if got := cargoPeriodSeconds(tc.text); got != tc.seconds {
			t.Errorf("%q: %d, want %d", tc.text, got, tc.seconds)
		}
	}
}

func TestPoetryInTemporaryDirectory(t *testing.T) {
	for _, tc := range []struct {
		name           string
		marker, policy bool
		exit           int
	}{
		{"no project", false, false, 0},
		{"no project policy", true, false, 0},
		{"untrusted policy", true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{hours: 48, workDir: "/tmp/work", files: map[string]string{
				"/usr/bin/poetry":                "#!/bin/sh\n",
				testPoetryDir() + "/config.toml": "solver.min-release-age=7\n",
			}, prep: func(tr *testfs.Tree) {
				tr.Dir("/tmp", 0, 0, 01777)
				tr.Dir("/tmp/work", testfs.UID, testfs.UserGID, 0700)
				if tc.marker {
					tr.File("/tmp/work/pyproject.toml", "[project]\n", testfs.UID, testfs.UserGID, 0600)
				}
				if tc.policy {
					tr.File("/tmp/work/poetry.toml", "solver.min-release-age=7\n", testfs.UID, testfs.UserGID, 0600)
				}
			}}
			rep, _ := d631Run(t, s)
			if rep.ExitCode(false, "config") != tc.exit {
				t.Error(findRow(t, rep, "poetry publish-age gate"))
			}
		})
	}
}
