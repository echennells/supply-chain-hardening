//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// A variable that leads npm to a global npmrc that is missing takes the usual
// one away (MEASURED: npm 10.9.9 and 11.19.1, pnpm 10.34.10). Where that file
// held the only settings, the rows are a gap and name the variable.
func TestGlobalNpmrcGone(t *testing.T) {
	const jsonList, plainList = "config list --json --logs-dir=/dev/null/x --logs-max=0", "config list --logs-dir=/dev/null/x --logs-max=0"
	npmRows := []string{"npm lifecycle scripts blocked", "npm age gate"}
	const pnpmRow = "pnpm lifecycle scripts blocked"
	for _, tc := range []struct {
		label   string
		env     map[string]string
		own     bool // the person's own files have the settings too
		builtin bool // npm's package names /etc/npmrc itself
		npm     bool // a gap for npm
		pnpm    bool
		names   string
		noAge   bool // a gap in npm's age row only
		empty   bool // the usual file has no settings: a gap for that reason
		dates   bool // npm works before out on each query: a gap in its age row
	}{
		{label: "none"},
		{label: "prefix", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv"}, npm: true, pnpm: true, names: "NPM_CONFIG_PREFIX"},
		{label: "PREFIX", env: map[string]string{"PREFIX": "/zzv"}, npm: true, pnpm: true, names: "PREFIX"},
		{label: "DESTDIR", env: map[string]string{"DESTDIR": "/zzv"}, npm: true, pnpm: true, names: "DESTDIR"},
		{label: "globalconfig", env: map[string]string{"npm_config_globalconfig": "/zzv/npmrc"}, npm: true, pnpm: true, names: "npm_config_globalconfig"},
		{label: "prefix, in a login shell", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}},
		{label: "prefix, one variable of the login shell", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv", "NPM_CONFIG_IGNORE_SCRIPTS": "true"}, noAge: true, names: "NPM_CONFIG_PREFIX"},
		{label: "prefix, a value that is no setting", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv", "NPM_CONFIG_IGNORE_SCRIPTS": "/zzv", "NPM_CONFIG_MIN_RELEASE_AGE": "/zzv"}, npm: true, pnpm: true, names: "NPM_CONFIG_PREFIX"},
		{label: "prefix, only the variables", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}, empty: true},
		{label: "prefix, in a login shell, with a date", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv", "NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}, dates: true},
		{label: "own files", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv"}, own: true},
		{label: "npm's own prefix", env: map[string]string{"NPM_CONFIG_PREFIX": "/usr"}},
		{label: "npm run's variables", env: map[string]string{"npm_config_globalconfig": "/usr/etc/npmrc", "npm_config_prefix": "/usr/zzv"}},
		{label: "Ubuntu's npm", env: map[string]string{"NPM_CONFIG_PREFIX": "/home/u/zzv"}, builtin: true, pnpm: true, names: "NPM_CONFIG_PREFIX"},
		{label: "Ubuntu's npm, globalconfig", env: map[string]string{"NPM_CONFIG_GLOBALCONFIG": "/zzv/npmrc"}, builtin: true, npm: true, pnpm: true, names: "NPM_CONFIG_GLOBALCONFIG"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			s := projectSession(t)
			s.tools["npm"] = maps.Clone(d59NpmPrefix["npm"])
			delete(s.tools["npm"], jsonList)
			maps.Copy(s.tools, d59Pnpm("10.34.10"))
			s.files["/usr/etc/npmrc"] = "ignore-scripts=true\n"
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				gone, scripts, days, before := tc.empty, "false", "null", "null"
				if tc.dates {
					before = `"2026-12-26T00:00:02.000Z"`
				}
				for _, kv := range env {
					k, v, _ := strings.Cut(kv, "=")
					if v == "/home/u/zzv" || strings.HasPrefix(v, "/zzv") {
						t.Errorf("%s got %s", tool, kv)
					}
					if strings.EqualFold(k, "npm_config_ignore_scripts") {
						scripts = v
					} else if strings.EqualFold(k, "npm_config_min_release_age") {
						days = v
					}
					moves := strings.EqualFold(k, "npm_config_globalconfig") ||
						!tc.builtin && (strings.EqualFold(k, "npm_config_prefix") || k == "PREFIX" || k == "DESTDIR")
					gone = gone || moves && v == noFile && !tc.own
				}
				if slices.Contains(env, "npm_config_globalconfig=/usr/etc/npmrc") {
					gone = false
				}
				switch {
				case tool == "npm" && args == jsonList && gone:
					return `{"ignore-scripts":` + scripts + `,"min-release-age":` + days + `,"before":` + before + `,"userconfig":"/home/u/.npmrc","globalconfig":"/dev/null/x","prefix":"/usr"}`, true, true
				case tool == "npm" && args == jsonList && tc.dates:
					return strings.Replace(d59NpmPrefix["npm"][jsonList], `"before":null`, `"before":"2026-12-26T00:00:01.000Z"`, 1), true, true
				case tool == "npm" && args == jsonList:
					return d59NpmPrefix["npm"][jsonList], true, true
				case tool == "npm" && args == plainList && gone:
					return "", true, true
				case tool == "pnpm" && args == "config get ignore-scripts" && gone && scripts == "false":
					return "undefined\n", true, true
				}
				return "", false, false
			}
			r, _ := d631Run(t, d631With(s, tc.env))
			assertCountInvariant(t, r)
			if strings.Contains(d54Text(t, r), "zzv") {
				t.Error("a value is printed")
			}
			for _, p := range append([]string{pnpmRow}, npmRows...) {
				want := tc.npm || tc.noAge && p == "npm age gate"
				if p == pnpmRow {
					want = tc.pnpm
				}
				row := findRow(t, r, p)
				if tc.empty || tc.dates && p == "npm age gate" {
					if tc.dates && strings.Contains(row.Detail, "global npmrc that is missing") {
						t.Errorf("another reason: %+v", row)
					}
					if row.Status != StatusGAP {
						t.Errorf("want a gap: %+v", row)
					}
					continue
				}
				if (row.Status == StatusGAP) != want || strings.Contains(row.Detail, "global npmrc that is missing") != want || want && !strings.Contains(row.Detail, tc.names) {
					t.Errorf("want a gap %v: %+v", want, row)
				}
			}
		})
	}
}
