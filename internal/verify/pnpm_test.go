//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestPnpmQueryBoundaries(t *testing.T) {
	const ageConfig = "config get minimumReleaseAgeExclude --json"
	const hookConfig = "config get global-pnpmfile --json"
	folder := "/home/u/.config/pnpm/"
	if goosDarwin {
		folder = "/home/u/Library/Preferences/pnpm/"
	}
	for _, tc := range []struct{ name, version, file, body, query, response, age, scripts string }{
		{"ten", "10.34.10", "", "", "", "", StatusOK, StatusOK},
		{"eleven", "11.29.1", "", "", "", "", StatusOK, StatusOK},
		{"twelve", "12.29.0", "", "", "", "", StatusOK, StatusOK},
		{"package", "11.29.1", "", "", ageConfig, "[\"PrivateSentinel\"]", StatusWEAK, StatusOK},
		{"star", "12.29.0", "", "", ageConfig, "[\"*\"]", StatusGAP, StatusOK},
		{"scope", "10.34.10", "", "", ageConfig, "[\"@demo/*\"]", StatusWEAK, StatusOK},
		{"text with a star", "10.34.10", "", "", ageConfig, "\"@demo/*\"", StatusGAP, StatusOK},
		{"star alone", "10.20.0", "", "", ageConfig, "\"*\"", StatusGAP, StatusOK},
		{"text without a star", "10.34.10", "", "", ageConfig, "\"@demo/tool\"", StatusWEAK, StatusOK},
		{"text in an earlier version", "10.18.0", "", "", ageConfig, "\"@demo/*\"", StatusWEAK, StatusOK},
		{"text in eleven", "11.29.1", "", "", ageConfig, "\"@demo/*\"", StatusWEAK, StatusOK},
		{"empty list", "11.29.1", "", "", ageConfig, "[]", StatusOK, StatusOK},
		{"unavailable", "11.29.1", "", "", ageConfig, "failed", StatusWEAK, StatusOK},
		{"malformed", "11.29.1", "", "", ageConfig, "PrivateSentinel", StatusWEAK, StatusOK},
		{"no output", "12.29.0", "", "", ageConfig, "", StatusWEAK, StatusOK},
		{"size limit", "12.29.0", "", "", ageConfig, "[]" + strings.Repeat(" ", 65534), StatusWEAK, StatusOK},
		{"global hook", "11.29.1", "", "", hookConfig, "\"PrivateSentinel\"", StatusWEAK, StatusWEAK},
		{"local hook", "10.34.10", "", "", "config get pnpmfile --json", "\"PrivateSentinel\"", StatusWEAK, StatusWEAK},
		{"unavailable hook", "12.29.0", "", "", hookConfig, "failed", StatusWEAK, StatusWEAK},
		{"config expansion", "11.29.1", folder + "config.yaml", "minimumReleaseAge: ${PrivateSentinel:-2880}\n", "", "", StatusWEAK, StatusOK},
		{"script expansion", "12.29.0", folder + "config.yaml", "ignoreScripts: ${PrivateSentinel:-true}\n", "", "", StatusOK, StatusWEAK},
		{"rc expansion", "10.34.10", folder + "rc", "minimum-release-age=${PrivateSentinel:-2880}\n", "", "", StatusWEAK, StatusOK},
		{"all scripts by a variable", "12.29.0", folder + "config.yaml", "dangerouslyAllowAllBuilds: ${PrivateSentinel:-false}\n", "", "", StatusOK, StatusWEAK},
		{"all scripts by a variable in rc", "10.34.10", folder + "rc", "dangerously-allow-all-builds=${PrivateSentinel:-false}\n", "", "", StatusOK, StatusWEAK},
		{"a script by a variable in rc", "10.26.0", folder + "rc", "only-built-dependencies[]=${PrivateSentinel:-none}\n", "", "", StatusOK, StatusWEAK},
		{"missing dates by a variable", "12.29.0", folder + "config.yaml", "minimumReleaseAgeIgnoreMissingTime: ${PrivateSentinel:-false}\n", "", "", StatusWEAK, StatusOK},
		{"auth", "10.34.10", "/home/u/.npmrc", "//example.invalid/:_authToken=${PrivateSentinel:-dummy}\n", "", "", StatusOK, StatusOK},
		{"legacy file", "11.29.1", "/home/u/.npmrc", "minimum-release-age=${PrivateSentinel:-2880}\n", "", "", StatusOK, StatusOK},
		{"modern ignores ini", "11.29.1", "/work/ws/.npmrc", "minimum-release-age=60\n", "", "", StatusOK, StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: d58PnpmAt(tc.version), files: map[string]string{}}
			if tc.file != "" {
				s.files[tc.file] = tc.body
			}
			if tc.query != "" {
				if tc.response == "failed" {
					delete(s.tools["pnpm"], tc.query)
				} else {
					s.tools["pnpm"][tc.query] = tc.response
				}
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for name, want := range map[string]string{"pnpm age gate": tc.age, "pnpm lifecycle scripts blocked": tc.scripts} {
				if row := findRow(t, r, name); row.Status != want {
					t.Errorf("%+v want %s", row, want)
				}
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "PrivateSentinel") {
				t.Error("disclosed a setting")
			}
		})
	}
}

func TestPnpmHookGuard(t *testing.T) {
	s := projectSession(t)
	called := false
	s.answer = func(tool string, env []string, args string) (string, bool, bool) {
		for _, key := range []string{"npm_config_ignore_pnpmfile=true", "pnpm_config_ignore_pnpmfile=true"} {
			if slices.Contains(env, key) != (tool == "pnpm") {
				t.Errorf("wrong environment for %s %s", tool, args)
			}
		}
		if tool == "pnpm" && args == "--version" {
			called = true
		}
		return "", false, false
	}
	d631Run(t, s)
	if !called {
		t.Error("missing version query")
	}
}

// Versions that do less, or answer otherwise, than their setting says. All of
// it was measured with the real ones.
func TestPnpmVersionsThatDiffer(t *testing.T) {
	const age, exotic = "pnpm age gate", "pnpm exotic-dep blocking"
	const ignore = "config get minimumReleaseAgeIgnoreMissingTime"
	for _, c := range []struct {
		version, row string
		answers, env map[string]string
		status, says string
	}{
		{"10.15.1", age, nil, nil, StatusGAP, "does NOT implement"},
		{"10.16.0", age, nil, nil, StatusWEAK, "a young release comes in after it was refused one to three times"},
		{"10.16.1", age, nil, nil, StatusWEAK, "10.16.0 and 10.16.1"},
		{"10.17.0", age, nil, nil, StatusOK, ""},
		{"11.0.0", age, map[string]string{ignore: "undefined\n"}, nil, StatusWEAK, "its cache holds without dates"},
		{"11.1.1", age, map[string]string{ignore: "true\n"}, nil, StatusWEAK, "unless minimumReleaseAgeIgnoreMissingTime is false"},
		{"11.1.1", age, map[string]string{ignore: "false\n"}, nil, StatusOK, ""},
		{"11.1.1", age, map[string]string{ignore: "false\n"}, map[string]string{pnpmMissingTimeEnv: "true"}, StatusWEAK, "its cache holds without dates"},
		{"11.1.2", age, map[string]string{ignore: "undefined\n"}, nil, StatusOK, ""},
		{"11.29.1", exotic, map[string]string{"config get block-exotic-subdeps": "undefined\n", "config get blockExoticSubdeps": "undefined\n"}, nil, StatusGAP, "did not report"},
		{"12.0.0", exotic, map[string]string{"config get block-exotic-subdeps": "undefined\n", "config get blockExoticSubdeps": "undefined\n"}, nil, StatusOK, "blocks these by itself"},
		{"12.21.0", exotic, map[string]string{"config get block-exotic-subdeps": "undefined\n", "config get blockExoticSubdeps": "undefined\n"}, nil, StatusOK, "blocks these by itself"},
		{"12.21.0", exotic, map[string]string{"config get block-exotic-subdeps": "undefined\n", "config get blockExoticSubdeps": "undefined\n"}, map[string]string{"pnpm_config_block_exotic_subdeps": "false"}, StatusGAP, "caller environment disables"},
		{"12.21.0", exotic, map[string]string{"config get block-exotic-subdeps": "false\n"}, nil, StatusGAP, "did not report"},
		{"12.22.0", exotic, map[string]string{"config get block-exotic-subdeps": "undefined\n", "config get blockExoticSubdeps": "undefined\n"}, nil, StatusGAP, "did not report"},
	} {
		s := d631Setup{tools: d58PnpmAt(c.version), files: map[string]string{}, env: c.env}
		maps.Copy(s.tools["pnpm"], c.answers)
		r, _ := d631Run(t, s)
		if row := findRow(t, r, c.row); row.Status != c.status || !strings.Contains(row.Detail, c.says) {
			t.Errorf("%s %v %v: %+v, want %s and %q", c.version, c.answers, c.env, row, c.status, c.says)
		}
	}
}

func TestPnpmSessionPrecedence(t *testing.T) {
	const workspace = "/work/ws/pnpm-workspace.yaml"
	home := "/home/u/.config/pnpm/config.yaml"
	if goosDarwin {
		home = "/home/u/Library/Preferences/pnpm/config.yaml"
	}
	for _, tc := range []struct {
		name, version, file, data, exclusions string
		env                                   map[string]string
		age, scripts, exotic                  string
	}{
		{"workspace age", "11.29.1", workspace, "minimumReleaseAge: 60\n", "", d58PnpmTrio, StatusOK, StatusOK, StatusOK},
		{"workspace strict", "12.29.0", workspace, "minimumReleaseAgeStrict: false\n", "", d58PnpmTrio, StatusOK, StatusOK, StatusOK},
		{"workspace exception", "11.29.1", workspace, "minimumReleaseAgeExclude: ['*']\n", "", d58PnpmTrio, StatusOK, StatusOK, StatusOK},
		{"home exception", "12.29.0", "", "", "[\"*\"]", d58PnpmTrio, StatusOK, StatusOK, StatusOK},
		{"upper clear eleven", "11.29.1", "", "", "[\"*\"]", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[]"}, StatusOK, StatusOK, StatusOK},
		{"upper clear twelve", "12.29.0", "", "", "[\"*\"]", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[]"}, StatusOK, StatusOK, StatusOK},
		{"early eleven", "11.0.2", "", "", "[\"*\"]", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[]"}, StatusGAP, StatusOK, StatusOK},
		{"upper age", "12.29.0", workspace, "minimumReleaseAge: 60\n", "", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE": "2880"}, StatusOK, StatusOK, StatusOK},
		{"upper strict", "11.29.1", workspace, "minimumReleaseAgeStrict: false\n", "", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT": "true"}, StatusOK, StatusOK, StatusOK},
		{"lower named", "11.29.1", "", "", "[\"*\"]", map[string]string{"pnpm_config_minimum_release_age_exclude": "[\"demo\"]"}, StatusWEAK, StatusWEAK, StatusWEAK},
		{"upper named", "12.29.0", "", "", "[\"*\"]", map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[\"demo\"]"}, StatusWEAK, StatusWEAK, StatusWEAK},
		{"empty with spaces", "12.29.0", "", "", "[\"*\"]", map[string]string{"pnpm_config_minimum_release_age_exclude": "[ ]"}, StatusWEAK, StatusWEAK, StatusWEAK},
		{"invalid replacement", "12.29.0", "", "", "[\"*\"]", map[string]string{"pnpm_config_minimum_release_age_exclude": "[null]"}, StatusGAP, StatusWEAK, StatusWEAK},
		{"wildcard replacement", "12.29.0", "", "", "[]", map[string]string{"pnpm_config_minimum_release_age_exclude": "[\"\\u002a\"]"}, StatusGAP, StatusWEAK, StatusWEAK},
		{"empty upper shadows lower", "12.29.0", "", "", "[\"*\"]", map[string]string{pnpmExcludeEnv: "[]", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": ""}, StatusGAP, StatusOK, StatusOK},
		{"upper wins", "12.29.0", "", "", "[\"*\"]", map[string]string{pnpmExcludeEnv: "[\"*\"]", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[]"}, StatusWEAK, StatusWEAK, StatusWEAK},
		{"order unknown", "11.29.1", "", "", "[\"*\"]", map[string]string{pnpmExcludeEnv: "[\"*\"]", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[]"}, StatusWEAK, StatusWEAK, StatusWEAK},
		{"both wildcard", "11.29.1", "", "", "[]", map[string]string{pnpmExcludeEnv: "[\"*\"]", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[ \"*\" ]"}, StatusGAP, StatusWEAK, StatusWEAK},
		{"both wildcard plus name", "11.29.1", "", "", "[\"*\"]", map[string]string{pnpmExcludeEnv: "[\"*\"]", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_EXCLUDE": "[\"demo\",\"*\"]"}, StatusGAP, StatusWEAK, StatusWEAK},
		{"single name", "11.29.1", "", "", "[\"*\"]", map[string]string{pnpmExcludeEnv: "demo"}, StatusWEAK, StatusWEAK, StatusWEAK},
		{"strict ignored on ten", "10.34.10", workspace, "minimumReleaseAgeStrict: false\n", "", nil, StatusOK, StatusOK, StatusNA},
		{"exception active on ten", "10.34.10", "", "", "[\"*\"]", d58PnpmTrio, StatusGAP, StatusOK, StatusNA},
		{"empty list", "11.29.1", workspace, "minimumReleaseAgeExclude: []\n", "", nil, StatusOK, StatusOK, StatusOK},
		{"workspace comment", "12.29.0", workspace, "minimumReleaseAge: 2880 # keep\nignoreScripts: true # keep\n", "", nil, StatusOK, StatusOK, StatusOK},
		{"multi", "12.29.0", home, "ignoreScripts:\n  ${NO_SCRIPTS:-true}\n", "", nil, StatusOK, StatusWEAK, StatusOK},
		{"home flow", "11.29.1", home, "{ignoreScripts: \"${NO_SCRIPTS:-true}\", minimumReleaseAge: \"${WAIT_MINUTES:-2880}\"}\n", "", nil, StatusWEAK, StatusWEAK, StatusOK},
		{"flow after directive", "11.29.1", home, "%YAML 1.2\n---\n{ignoreScripts: \"${NO_SCRIPTS:-true}\", minimumReleaseAge: \"${WAIT_MINUTES:-2880}\"}\n", "", nil, StatusWEAK, StatusWEAK, StatusOK},
		{"flow with tag", "12.29.0", home, "!!map {ignoreScripts: \"${NO_SCRIPTS:-true}\", minimumReleaseAge: \"${WAIT_MINUTES:-2880}\"}\n", "", nil, StatusWEAK, StatusWEAK, StatusOK},
		{"flow with anchor", "12.29.0", home, "&defaults {ignoreScripts: \"${NO_SCRIPTS:-true}\", minimumReleaseAge: \"${WAIT_MINUTES:-2880}\"}\n", "", nil, StatusWEAK, StatusWEAK, StatusOK},
		{"registry from a variable", "11.29.1", home, "registries:\n  dummy: ${PrivateSentinel}\nminimumReleaseAge: 2880\n", "", nil, StatusWEAK, StatusOK, StatusOK},
		{"nested mapping and sibling", "11.29.1", home, "registries:\n  {demo: 'https://example.invalid/'}\nignoreScripts: ${NO_SCRIPTS:-true}\n", "", d58PnpmTrio, StatusWEAK, StatusWEAK, StatusOK},
		{"comment with colon", "11.29.1", home, "minimumReleaseAge: # minutes, default: 2880\n  ${WAIT_MINUTES:-2880}\n", "", nil, StatusWEAK, StatusOK, StatusOK},
		{"script comment with colon", "12.29.0", home, "ignoreScripts: # default, local: true\n  ${NO_SCRIPTS:-true}\n", "", nil, StatusOK, StatusWEAK, StatusOK},
		{"exotic comment", "11.29.1", home, "blockExoticSubdeps: # local, default: true\n  ${NO_EXOTIC:-true}\n", "", nil, StatusOK, StatusOK, StatusWEAK},
		{"scoped registry from a variable", "12.29.0", home, "ignoreScripts: true\n'@demo:registry': '${PrivateSentinel}'\n", "", nil, StatusWEAK, StatusOK, StatusOK},
		{"inert comment", "12.29.0", home, "ignoreScripts: true # use ${NO_SCRIPTS} for local testing\n", "", nil, StatusOK, StatusOK, StatusOK},
		{"flow with comment", "11.29.1", home, "{ignoreScripts: # default, local: true\n  \"${NO_SCRIPTS:-true}\", minimumReleaseAge: 2880}\n", "", nil, StatusOK, StatusWEAK, StatusOK},
		{"indented siblings", "11.29.1", home, "  minimumReleaseAge: 2880\n  ignoreScripts: ${NO_SCRIPTS:-true}\n", "", nil, StatusOK, StatusWEAK, StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: d58PnpmAt(tc.version), files: map[string]string{}, env: tc.env}
			if tc.file != "" {
				s.files[tc.file] = tc.data
			}
			if tc.exclusions != "" {
				s.tools["pnpm"]["config get minimumReleaseAgeExclude --json"] = tc.exclusions
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for i, want := range []string{tc.age, tc.scripts, tc.exotic} {
				if row := findRow(t, r, pnpmRows[i]); row.Status != want {
					t.Errorf("%+v want %s", row, want)
				}
			}
		})
	}
}
