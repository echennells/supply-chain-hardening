//go:build linux || darwin || windows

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
	for _, tc := range []struct {
		name, json, age, scripts string
	}{
		{"ordinary", "[]", StatusOK, StatusOK},
		{"named", "[\"PrivateSentinel\"]", StatusWEAK, StatusOK},
		{"capped fallback", "capped", StatusWEAK, StatusWEAK},
		{"capped plain", "capped plain", StatusWEAK, StatusOK},
		{"fallback", "plain", StatusWEAK, StatusOK},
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
			s := d631Setup{tools: map[string]map[string]string{"npm": m}}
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
