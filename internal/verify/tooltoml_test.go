//go:build linux || darwin

package verify

import (
	"strings"
	"testing"
)

func TestBunAndUVSettingsScope(t *testing.T) {
	const bun = "minimumReleaseAge = 172800\nignoreScripts = true\n"
	const uv = "exclude-newer = \"48 hours\"\nno-build = true\n"
	const age = "uv age gate"
	const build = "uv sdist builds blocked"
	const gap, weak = StatusGAP, StatusWEAK
	for _, tc := range []struct {
		name, bun, uv                 string
		bunAge, scripts, uvAge, build string
	}{
		{"managed", "[install]\n" + bun, uv, weak, weak, weak, weak},
		{"unrelated", "[test]\n" + bun, "[other]\n" + uv, gap, gap, gap, gap},
		{"wrong level", bun, "[pip]\n" + uv, gap, gap, gap, gap},
		{"nested", "[install.other]\n" + bun, "[[index]]\n" + uv, gap, gap, gap, gap},
		{"single quotes", "['install'] # a table\n'minimumReleaseAge' = 172800\n'ignoreScripts' = true\n", "'exclude-newer' = '48 hours'\n'no-build' = true\n", weak, weak, weak, weak},
		{"double quotes", "[\"install\"]\n\"minimumReleaseAge\" = 172800\n\"ignoreScripts\" = true # ok\n", "\"exclude-newer\" = \"48 hours\"\n\"no-build\" = true", weak, weak, weak, weak},
		{"dotted", "install.minimumReleaseAge = 172800\ninstall.ignoreScripts = true\n", uv, weak, weak, weak, weak},
		{"inline", "install = { minimumReleaseAge = 172800, ignoreScripts = true }", uv, weak, weak, weak, weak},
		{"later unrelated", "[install]\nignoreScripts = false\n[test]\n" + bun, "[other]\n" + uv, gap, gap, gap, gap},
		{"earlier unrelated", "[test]\nminimumReleaseAge=0\n[install]\n" + bun, uv + "[other]\nno-build = false\n", weak, weak, weak, weak},
		{"pip can shorten", "[install]\n" + bun, uv + "[pip]\nexclude-newer = '0 hours'\nno-build = false\n", weak, weak, gap, weak},
		{"pip does not protect lock", "[install]\n" + bun, "exclude-newer = '0 hours'\n[pip]\n" + uv, weak, weak, gap, gap},
		{"quoted dots are literal", "\"install.minimumReleaseAge\" = 172800\n'install.ignoreScripts' = true", "[other]\n" + uv, gap, gap, gap, gap},
		{"multiline content", "note = \"\"\"private-marker-928\n[install]\n" + bun + "\"\"\"", "note = \"\"\"private-marker-928\n" + uv + "\"\"\"", gap, gap, gap, gap},
		{"invalid tokens", "[install]\nignoreScripts = true!\nminimumReleaseAge = 172800x", "no-build = true!\nexclude-newer = '48 hours' xx", gap, gap, gap, gap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"bun": {"--version": "1.4.5\n"}, "uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{"/home/u/.bunfig.toml": tc.bun, "/home/u/.config/uv/uv.toml": tc.uv},
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for k, want := range map[string]string{"bun install age gate": tc.bunAge, "bun install scripts blocked": tc.scripts, age: tc.uvAge, build: tc.build} {
				if row := findRow(t, r, k); row.Status != want || strings.Contains(row.Detail, "private-marker-928") {
					t.Errorf("%+v want %s", row, want)
				}
			}
		})
	}
}
