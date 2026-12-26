//go:build linux || darwin

package verify

import (
	"strings"
	"testing"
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
