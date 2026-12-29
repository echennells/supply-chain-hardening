//go:build linux || darwin || windows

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
		{"inline pip only", "[install]\n" + bun, "pip = {\nexclude-newer = '48 hours',\nno-build = true\n}", weak, weak, gap, gap},
		{"nested inside multiline", "install = { nested = {\nignoreScripts=true,\nminimumReleaseAge=172800\n} }", "pip = {\nno-build=true\n}", gap, gap, gap, gap},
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
			for k, want := range map[string]string{"bun install age gate": tc.bunAge, "bun install scripts blocked": StatusWEAK, age: tc.uvAge, build: tc.build} {
				if row := findRow(t, r, k); row.Status != want || k == "bun install scripts blocked" && strings.Contains(row.Detail, "ignoreScripts = true") != (tc.scripts == weak) || strings.Contains(row.Detail, "private-marker-928") {
					t.Errorf("%+v want %s", row, want)
				}
			}
		})
	}
}

func TestToolTOMLScopes(t *testing.T) {
	for _, tc := range []struct{ name, body, key, want string }{
		{"inline nested", "install = { cache = { disable = false, ignoreScripts = true, minimumReleaseAge = 172800, disableManifest = false } }", "install.ignoreScripts", ""},
		{"inline quoted", "install = { 'ignoreScripts' = true, auto = \"disable\" }", "install.ignoreScripts", "true"},
		{"inline quoted value", "install = { registry = 'x, ignoreScripts = true, y' }", "install.ignoreScripts", ""},
		{"inline cutoff", "pip = { exclude-newer = '0 hours' }", "pip.exclude-newer", "'0 hours'"},
		{"inline dot", "pip = { 'exclude.newer' = '0 hours' }", "pip.exclude-newer", ""},
		{"trailing comment", "no-build = true # \"\"\"\n", "no-build", "true"},
		{"trailing table comment", "[install] # '''\nignoreScripts=true", "install.ignoreScripts", "true"},
		{"conflict", "[install]\nignoreScripts=false\n'ignoreScripts'=true", "install.ignoreScripts", ""},
		{"index", "'index-strategy'='first-index'\n[other]\nindex-strategy='different'", "index-strategy", "'first-index'"},
		{"index in other table", "[other]\nindex-strategy='first-index'", "index-strategy", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := readToolTOML(tc.body)[tc.key]; got != tc.want {
				t.Errorf("%s = %q, want %q", tc.key, got, tc.want)
			}
		})
	}
}

func TestUVSeparateCutoffs(t *testing.T) {
	const main = "exclude-newer='48 hours'\n"
	const pip = main + "[pip]\nexclude-newer="
	for _, tc := range []struct{ name, body, env, status, detail string }{
		{"command only no-build", main + "pip = {\nno-build = true\n}", "", StatusWEAK, "48 hours"},
		{"no command cutoff", main + "pip = { extra-index-url = [\n] }", "", StatusWEAK, "48 hours"},
		{"quoted brackets", main + "pip = { extra-index-url = [\n'private-marker-928}#]', # }\n], exclude-newer = '1 day' }", "", StatusGAP, "shorter"},
		{"multi-line inline", main + "pip = { exclude-newer = '0 hours', extra-index-url = [\n] }", "", StatusGAP, "[pip]"},
		{"multi-line inline last", main + "pip = { extra-index-url = [\n], exclude-newer = '0 hours' }", "", StatusGAP, "[pip]"},
		{"inline", main + "pip = { exclude-newer = '0 hours' }", "", StatusGAP, "[pip]"},
		{"day", pip + "'1 day'", "", StatusGAP, "[pip]"},
		{"hour", pip + "'24h'", "", StatusGAP, "[pip]"},
		{"duration", pip + "'P1D'", "", StatusGAP, "[pip]"},
		{"unknown", pip + "'private-marker-928'", "", StatusWEAK, "manually"},
		{"date", pip + "'2026-12-06'", "", StatusWEAK, "local"},
		{"date for both", "exclude-newer='2026-12-06'", "", StatusWEAK, "local"},
		{"session wins", pip + "'0 hours'", "48 hours", StatusWEAK, "UV_EXCLUDE_NEWER"},
		{"session short", pip + "'48 hours'", "1 day", StatusGAP, "UV_EXCLUDE_NEWER"},
		{"short default", "exclude-newer='1 day'\n[pip]\nexclude-newer='48 hours'", "", StatusGAP, "shorter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
				files: map[string]string{"/home/u/.config/uv/uv.toml": tc.body},
			}
			if tc.env != "" {
				s.env = map[string]string{"UV_EXCLUDE_NEWER": tc.env}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			row := findRow(t, r, "uv age gate")
			if row.Status != tc.status || !strings.Contains(row.Detail, tc.detail) || strings.Contains(row.Detail, "private-marker-928") {
				t.Errorf("%+v want %s and %s", row, tc.status, tc.detail)
			}
		})
	}
}

func TestUVCommandGapClass(t *testing.T) {
	const pip = "[pip]\nexclude-newer = '48 hours'\n"
	const full = "exclude-newer = '2026-12-06T12:00:00Z'\n"
	check := func(body string) Report {
		t.Helper()
		s := d631Setup{
			tools: map[string]map[string]string{"uv": {"--version": "uv 0.9.16\n"}},
			files: map[string]string{"/home/u/.config/uv/uv.toml": "no-build=true\n" + body},
		}
		r, _ := d631Run(t, s)
		assertCountInvariant(t, r)
		return r
	}
	config, tools := check(full).GapCounts()
	for _, tc := range []struct {
		defaults     string
		wantC, wantT int
	}{
		{full, config, tools + 1},
		{"", config + 1, tools},
	} {
		r := check(tc.defaults + pip)
		c, n := r.GapCounts()
		row := findRow(t, r, "uv age gate")
		if c != tc.wantC || n != tc.wantT || !strings.Contains(row.Detail, "[pip]") || !strings.Contains(row.Detail, "0.9.17") {
			t.Errorf("%+v gaps %d/%d want %d/%d", row, c, n, tc.wantC, tc.wantT)
		}
	}
}

func TestUVSessionWindow(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"48h", true}, {"2 days", true}, {"P2D", true},
		{"47 hours", false}, {"P1D", false}, {"2026-12-06", false},
	} {
		if got := cutoffCoversWindow(tc.value, fixedNow, 48, true, false); got != tc.want {
			t.Errorf("%q got %v want %v", tc.value, got, tc.want)
		}
	}
}

func TestUVCommandSummary(t *testing.T) {
	const main = "exclude-newer='48 hours'\n"
	const pip = "[pip]\nexclude-newer='0 hours'\n"
	for _, tc := range []struct{ env, want, summary string }{
		{"", StatusGAP, "[pip]"},
		{"false", StatusGAP, "UV_EXCLUDE_NEWER"},
		{"FALSE", StatusWEAK, "unparsed"},
		{"48 hours", StatusWEAK, "relative"},
	} {
		s := d631Setup{
			tools: map[string]map[string]string{"uv": {"--version": "uv 0.13.15\n"}},
			files: map[string]string{"/home/u/.config/uv/uv.toml": main + pip},
		}
		if tc.env != "" {
			s.env = map[string]string{"UV_EXCLUDE_NEWER": tc.env}
		}
		r, _ := d631Run(t, s)
		assertCountInvariant(t, r)
		row := findRow(t, r, "uv age gate")
		if row.Status != tc.want || !strings.Contains(condenseDetail(row.Detail), tc.summary) || strings.Contains(strings.ToLower(row.Detail), "false") {
			t.Errorf("session %q: %+v", tc.env, row)
		}
	}
}
