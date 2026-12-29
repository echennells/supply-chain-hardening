//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPnpmGlobalAge(t *testing.T) {
	const eleven = "11.29.1"
	const twelve = "12.29.0"
	const low = "minimumReleaseAge: 60\n"
	const section = "globalPackagesConfig:\n  "
	const active = "pnpm global age override"
	home, _ := pnpmHomeDir(nil, "/home/u")
	config, _ := pnpmConfigDir(nil, "/home/u")
	outer := home + "/pnpm-workspace.yaml"
	inner := home + "/global/v11/pnpm-workspace.yaml"
	moved := "/home/u/alt/v11/pnpm-workspace.yaml"
	const custom = "globalDir: /home/u/alt\n"
	for _, tc := range []struct {
		name, version, workspace, data, file string
		env                                  map[string]string
		warn                                 bool
	}{
		{"ordinary", eleven, "", "", "", nil, false},
		{"ordinary twelve", twelve, "", "", "", nil, false},
		{"ten", "10.34.10", inner, low, "", nil, false},
		{"versioned", eleven, inner, low, "", nil, true},
		{"outer on eleven", eleven, outer, low, "", nil, false},
		{"outer on twelve", twelve, outer, low, "", nil, true},
		{"versioned on twelve", twelve, inner, low, "", nil, false},
		{"independent", twelve, outer, "fetchRetries: 5\n", "", nil, false},
		{"stronger", eleven, inner, "minimumReleaseAge: 3840\n", "", nil, false},
		{"excluded", eleven, inner, "minimumReleaseAgeExclude: ['PrivateSentinel']\n", "", nil, true},
		{"strict", twelve, outer, "minimumReleaseAgeStrict: false\n", "", nil, true},
		{"flow", twelve, outer, "{minimumReleaseAge: 60}\n", "", nil, true},
		{"protected", eleven, inner, low, "", d58PnpmTrio, false},
		{"protected outer", twelve, outer, low, "", d58PnpmTrio, false},
		{"partial", twelve, outer, "minimumReleaseAgeExclude: ['*']\n", "", map[string]string{"pnpm_config_minimum_release_age": "2880"}, true},
		{"inactive", eleven, moved, low, "", nil, false},
		{"moved", eleven, moved, low, custom, nil, true},
		{"old", eleven, inner, low, custom, nil, false},
		{"redirect", eleven, moved, low, "", map[string]string{"PNPM_CONFIG_GLOBAL_DIR": "/home/u/alt"}, true},
		{"outside", eleven, "", "", "globalDir: /other/PrivateSentinel\n", nil, true},
		{"too large", eleven, inner, strings.Repeat(" ", maxConfigBytes+1), "", nil, true},
		{"nested", twelve, "", "", section + low, nil, true},
		{"nested on eleven", eleven, "", "", section + low, nil, false},
		{"nested unrelated", twelve, "", "", section + "fetchRetries: 3\n", nil, false},
		{"nested equal", twelve, "", "", section + "minimumReleaseAge: 2880\n", nil, false},
		{"nested protected", twelve, "", "", section + low, d58PnpmTrio, false},
		{"expanded dir", eleven, moved, low, "globalDir: ${ALT:-/home/u/default}\n", map[string]string{"ALT": "/home/u/alt"}, true},
		{"expanded nested age", twelve, "", "", section + "minimumReleaseAge: ${WAIT:-2880}\n", map[string]string{"WAIT": "60"}, true},
		{"expanded on eleven", eleven, "", "", section + "minimumReleaseAge: ${WAIT:-2880}\n", map[string]string{"WAIT": "60"}, false},
		{"redirected config", twelve, "", "", section + low, map[string]string{"PNPM_CONFIG_HOME": "/home/u/elsewhere"}, true},
		{"protected and unrelated", twelve, outer, "minimumReleaseAge: 2880\nregistry: ${REGISTRY}\n", "", d58PnpmTrio, false},
		{"oversized eleven", eleven, "", "", "globalDir: /home/u/alt\n#" + strings.Repeat(" ", maxConfigBytes), nil, true},
		{"oversized twelve", twelve, "", "", section + low + "#" + strings.Repeat(" ", maxConfigBytes), nil, true},
		{"quoted section", twelve, "", "", "'globalPackagesConfig':\n  minimumReleaseAge: ${WAIT:-2880}\n", map[string]string{"WAIT": "60"}, true},
		{"nested query failed", twelve, "", "", section + low, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: d58PnpmAt(tc.version), files: map[string]string{}, env: tc.env}
			if tc.workspace != "" {
				s.files[tc.workspace] = tc.data
			}
			if tc.file != "" {
				dir := config
				if tc.name == "redirected config" {
					dir = tc.env["PNPM_CONFIG_HOME"]
				}
				s.files[dir+"/config.yaml"] = tc.file
			}
			m := s.tools["pnpm"]
			if tc.file == custom {
				m["config get global-dir --json"] = "\"/home/u/alt\""
			}
			if tc.name == "expanded dir" {
				m["config get global-dir --json"] = "\"/home/u/default\""
			}
			if tc.name == "outside" {
				m["config get global-dir --json"] = "\"/other/PrivateSentinel\""
			}
			if strings.HasPrefix(tc.file, section) && tc.version == twelve {
				for _, k := range []string{"minimumReleaseAge", "minimumReleaseAgeStrict", "minimumReleaseAgeExclude", "minimumReleaseAgeIgnoreMissingTime"} {
					m["config get globalPackagesConfig."+k+" --json"] = "null"
				}
				const key = "config get globalPackagesConfig.minimumReleaseAge --json"
				if tc.file == section+low && tc.name != "redirected config" && !strings.HasPrefix(tc.name, "oversized") {
					m[key] = "60"
				}
				if tc.name == "nested equal" || tc.name == "expanded nested age" {
					m[key] = "2880"
				}
				if tc.name == "nested query failed" {
					delete(m, key)
				}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			n := 0
			for _, row := range r.Rows {
				if row.Protection == active {
					n++
					wantEvidence := EvidencePresent
					if tc.name == "nested" {
						wantEvidence = EvidenceParsed
					}
					if row.Status != StatusWEAK || row.Evidence != wantEvidence {
						t.Errorf("unexpected global result %+v", row)
					}
				}
			}
			if (n == 1) != tc.warn || n > 1 {
				t.Fatalf("got %d global warnings, want warning %v", n, tc.warn)
			}
			if row := findRow(t, r, "pnpm age gate"); row.Status != StatusOK && tc.name != "redirect" && tc.name != "redirected config" && !strings.HasPrefix(tc.name, "oversized") {
				t.Errorf("local result changed %+v", row)
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "PrivateSentinel") {
				t.Fatal("disclosed private global setting")
			}
		})
	}
}
