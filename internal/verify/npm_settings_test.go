//go:build linux || darwin

package verify

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
)

func TestNpmSettingsBySource(t *testing.T) {
	const config = "config list --json --logs-dir=/dev/null/x --logs-max=0"
	const plain = "config list --logs-dir=/dev/null/x --logs-max=0"
	const named = "min-release-age-exclude[]=PrivateSentinel\n"
	const weak = "ignore-scripts=false\nmin-release-age=0\n"
	profile := map[string]string{"NPM_CONFIG_MIN_RELEASE_AGE": "2", "NPM_CONFIG_IGNORE_SCRIPTS": "true"}
	for _, tc := range []struct {
		name, json, project string
		session             map[string]string
		age, scripts        string
	}{
		{"ordinary", "[]", "", nil, StatusOK, StatusOK},
		{"named", "[\"PrivateSentinel\"]", "", nil, StatusWEAK, StatusOK},
		{"capped fallback", "capped", "", nil, StatusWEAK, StatusWEAK},
		{"capped plain", "capped plain", "", nil, StatusWEAK, StatusOK},
		{"fallback", "plain", "", nil, StatusWEAK, StatusOK},
		{"project list", "", named, nil, StatusWEAK, StatusOK},
		{"before", "", "before=\n", nil, StatusWEAK, StatusOK},
		{"short", "", "min-release-age=0\n", nil, StatusWEAK, StatusOK},
		{"scripts", "", "ignore-scripts=false\n", nil, StatusOK, StatusWEAK},
		{"dash first", "", "ignore-scripts=false\nignore_scripts=true\n", nil, StatusOK, StatusWEAK},
		{"dash last", "", "ignore_scripts=true\nignore-scripts=false\n", nil, StatusOK, StatusWEAK},
		{"camel first", "", "ignoreScripts=true\nignore-scripts=false\n", nil, StatusOK, StatusWEAK},
		{"camel last", "", "ignore-scripts=false\nignoreScripts=true\n", nil, StatusOK, StatusWEAK},
		{"bare age", "", "min-release-age=2\nmin-release-age\n", nil, StatusWEAK, StatusOK},
		{"array age", "", "min-release-age=2\nmin-release-age[]=0\n", nil, StatusWEAK, StatusOK},
		{"dotted age", "", "min-release-age=2\nmin-release-age.extra=null\n", nil, StatusWEAK, StatusOK},
		{"section age", "", "min-release-age=2\n[min-release-age.extra]\n", nil, StatusWEAK, StatusOK},
		{"nul", "", "ignore-scripts=false\n# \x00\n", nil, StatusWEAK, StatusWEAK},
		{"nul protected", "", "ignore-scripts=false\n# \x00\n", profile, StatusWEAK, StatusOK},
		{"whole decimal", "", "min-release-age=3.0\n", nil, StatusOK, StatusOK},
		{"empty scripts", "", "ignore-scripts=\n", nil, StatusOK, StatusOK},
		{"null scripts", "", "ignore-scripts=null\n", nil, StatusOK, StatusWEAK},
		{"expanded token", "", "//example.invalid/:_authToken=${PrivateSentinel}\n", nil, StatusOK, StatusOK},
		{"profile", "", weak, profile, StatusOK, StatusOK},
		{"partial profile", "", weak, map[string]string{"npm_config_min_release_age": "2"}, StatusOK, StatusWEAK},
		{"independent registry", "", "registry=https://example.invalid/\n", profile, StatusWEAK, StatusOK},
		{"stronger", "", "min-release-age=3\nignore-scripts=true\n", nil, StatusOK, StatusOK},
		{"equal", "", "min-release-age=2\nignore-scripts=true\n", nil, StatusOK, StatusOK},
		{"token", "", "//example.invalid/:_authToken=PrivateSentinel\n", nil, StatusOK, StatusOK},
		{"over limit", "", strings.Repeat(" ", maxConfigBytes+1), nil, StatusWEAK, StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := maps.Clone(d58Npm["npm"])
			if strings.HasPrefix(tc.json, "capped") {
				if tc.json == "capped" {
					m[config] = strings.Repeat(" ", probe.ToolOutputLimit)
				}
				m[plain] += "other = PrivateSentinel" + strings.Repeat("x", probe.ToolOutputLimit)
				m[plain] = m[plain][:probe.ToolOutputLimit]
			} else if tc.json == "plain" {
				delete(m, config)
				m[plain] += "min-release-age-exclude = [\"PrivateSentinel\"]\n"
			} else if tc.json != "" {
				m[config] = strings.TrimSuffix(m[config], "}") + ",\"min-release-age-exclude\":" + tc.json + "}"
			}
			s := d631Setup{tools: map[string]map[string]string{"npm": m}, env: tc.session}
			if tc.project != "" {
				s.files = map[string]string{"/work/ws/.npmrc": tc.project}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for n, want := range map[string]string{"npm age gate": tc.age, "npm lifecycle scripts blocked": tc.scripts} {
				if row := findRow(t, r, n); row.Status != want {
					t.Errorf("%+v want %s", row, want)
				}
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "PrivateSentinel") {
				t.Error("printed a private setting")
			}
		})
	}
}
