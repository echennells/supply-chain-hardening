//go:build linux || darwin

package verify

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestYarnBeforeVersion(t *testing.T) {
	const path = "yarnPath: SamplePrivateValue\n"
	for _, tc := range []struct {
		name, file, body string
		session          map[string]string
		allow            bool
	}{
		{"ordinary", "/home/u/.yarnrc.yml", "# plugins and yarnPath\nenableScripts: false\nnpmMinimalAgeGate: 2880\n", nil, true},
		{"scopes", "/home/u/.yarnrc.yml", "npmScopes: {\"demo\": {\"npmAuthToken\": \"SamplePrivateValue\"}}\n", nil, true},
		{"version selection", "/home/u/.yarnrc.yml", path, nil, false},
		{"override ignored", "/home/u/.yarnrc.yml", path + "ignorePath: true\n", nil, true},
		{"session reactivates", "/home/u/.yarnrc.yml", path + "ignorePath: true\n", map[string]string{"YARN_IGNORE_PATH": "0"}, false},
		{"session ignores", "/home/u/.yarnrc.yml", path, map[string]string{"YARN_IGNORE_PATH": "1"}, true},
		{"nested ignore", "/home/u/.yarnrc.yml", path + "other:\n  ignorePath: true\n", nil, false},
		{"external plugin", "/home/u/.yarnrc.yml", "plugins:\n  - path: SamplePrivateValue\n", nil, false},
		{"escaped key", "/home/u/.yarnrc.yml", "\"pl\\u0075gins\": [SamplePrivateValue]\n", nil, false},
		{"inject", "/home/u/.yarnrc.yml", "injectEnvironmentFiles: [SamplePrivateValue]\n", nil, false},
		{"root rc", "/.yarnrc.yml", "{plugins: [SamplePrivateValue]}", nil, false},
		{"root Classic", "/.yarnrc", "yarn-path SamplePrivateValue", nil, false},
		{"system config", "/etc/yarn/config", "yarn-path SamplePrivateValue", nil, false},
		{"system rc", "/etc/yarnrc", "yarn-path SamplePrivateValue", nil, false},
		{"classic", "/home/u/.yarnrc", "yarn-path SamplePrivateValue", nil, false},
		{"classic alt", "/home/u/.yarn/config", "yarn-path SamplePrivateValue", nil, false},
		{"classic config", "/home/u/.config/yarn/config", "yarn-path SamplePrivateValue", nil, false},
		{"classic config file", "/home/u/.config/yarn", "yarn-path SamplePrivateValue", nil, false},
		{"classic XDG", "/home/u/base/yarn", "yarn-path SamplePrivateValue", map[string]string{"XDG_CONFIG_HOME": "/home/u/base"}, false},
		{"oversize", "/home/u/.yarnrc.yml", strings.Repeat("#", 300<<10), nil, false},
		{"different tool", "/home/u/.config/yarn/config", "registry \"https://example.invalid\"\n", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: zfu3Yarn, env: tc.session, files: map[string]string{tc.file: tc.body}}
			calls := 0
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				if tool == "yarn" {
					calls++
					if !slices.Contains(env, "YARN_IGNORE_PATH=1") {
						t.Errorf("missing path guard on %s", args)
					}
				}
				return "", false, false
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			if (calls > 0) != tc.allow {
				t.Errorf("Yarn calls %d, allowed %t", calls, tc.allow)
			}
			for _, n := range yarnBerryRows {
				row := findRow(t, r, n)
				if tc.allow && row.Status != StatusOK || !tc.allow && (row.Status != StatusGAP || !strings.Contains(row.Detail, "not run")) {
					t.Errorf("%+v", row)
				}
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "SamplePrivateValue") {
				t.Error("disclosed a setting")
			}
		})
	}
}

func TestYarnEffectiveAge(t *testing.T) {
	const scopes = "config get npmScopes --json"
	const exempt = "config get npmPreapprovedPackages --json"
	for _, tc := range []struct{ name, version, scope, exceptions, want string }{
		{"absent", "4.19.0", "undefined", "[]", StatusOK},
		{"equal", "4.19.0", `{"x":{"npmMinimalAgeGate":2880}}`, "[]", StatusOK},
		{"stricter", "4.19.0", `{"x":{"npmMinimalAgeGate":4320}}`, "[]", StatusOK},
		{"zero", "4.19.0", `{"x":{"npmMinimalAgeGate":0}}`, "[]", StatusGAP},
		{"implicit default", "4.19.0", `{"x":{"npmAuthIdent":"SamplePrivateValue","npmMinimalAgeGate":1440}}`, "[]", StatusGAP},
		{"mixed", "4.17.0", `{"x":{"npmMinimalAgeGate":2880},"SamplePrivateValue":{"npmMinimalAgeGate":60}}`, `["SamplePrivateValue"]`, StatusGAP},
		{"exemption", "4.19.0", "{}", `["SamplePrivateValue"]`, StatusWEAK},
		{"older", "4.16.0", "fail", "[]", StatusOK},
		{"earliest", "4.10.0", "fail", `["SamplePrivateValue"]`, StatusWEAK},
		{"no age", "4.9.4", "fail", "fail", StatusGAP},
		{"bad scope", "4.19.0", `{"x":{}}`, "[]", StatusWEAK},
		{"missing", "4.19.0", "fail", "[]", StatusWEAK},
		{"null", "4.19.0", "null", "[]", StatusWEAK},
		{"bad type", "4.19.0", `{"x":{"npmMinimalAgeGate":"2880"}}`, "[]", StatusWEAK},
		{"extra", "4.19.0", "{}\nSamplePrivateValue", "[]", StatusWEAK},
		{"limit", "4.19.0", "{}" + strings.Repeat(" ", 65534), "[]", StatusWEAK},
		{"no approvals answer", "4.19.0", "undefined", "fail", StatusWEAK},
		{"bad approvals", "4.19.0", "undefined", "null", StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := maps.Clone(zfu3Yarn["yarn"])
			a["--version"] = tc.version
			a[scopes] = tc.scope
			a[exempt] = tc.exceptions
			s := d631Setup{tools: map[string]map[string]string{"yarn": a}}
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				if tc.version == "4.9.4" && (args == scopes || args == exempt) || (tc.version == "4.10.0" || tc.version == "4.16.0") && args == scopes {
					t.Error("asked unsupported query", args)
				}
				if a[args] == "fail" {
					return "", false, true
				}
				return "", false, false
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			if row := findRow(t, r, "yarn age gate"); row.Status != tc.want {
				t.Errorf("%+v, want %s", row, tc.want)
			}
			if row := findRow(t, r, "yarn lifecycle scripts blocked"); row.Status != StatusOK {
				t.Errorf("%+v", row)
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "SamplePrivateValue") {
				t.Error("disclosed query data")
			}
		})
	}
}

func TestYarnSettingsBoundaries(t *testing.T) {
	const secret = "SamplePrivateValue"
	for _, tc := range []struct {
		name, home, root, project string
		env                       map[string]string
		age, scripts              string
	}{
		// Decision 63.1 also withholds confidence in the script row for this session setting.
		{"session preapproval", "", "", "", map[string]string{"yarn_npm_preapproved_packages": secret}, StatusWEAK, StatusWEAK},
		{"ordinary list", "npmPreapprovedPackages:\n- demo\n", "", "", nil, StatusWEAK, StatusOK},
		{"comments", "plugins: [] # default\ninjectEnvironmentFiles: [] # none\nyarnPath: SamplePrivateValue\nignorePath: true # disabled\n", "", "", nil, StatusOK, StatusOK},
		{"empty lists", "plugins: []\ninjectEnvironmentFiles: []\n", "", "", nil, StatusOK, StatusOK},
		{"unknown plugin setting", "plugins: [SamplePrivateValue]\nignorePath: true\n", "", "", nil, StatusGAP, StatusGAP},
		{"quoted plugin", "'plugins': [SamplePrivateValue]\n", "", "", nil, StatusGAP, StatusGAP},
		{"conflicting paths", "yarnPath: SamplePrivateValue\nignorePath: true\n", "ignorePath: false\n", "", nil, StatusGAP, StatusGAP},
		{"publish only", "", "", "npmPublishRegistry: https://example.invalid\n", nil, StatusOK, StatusOK},
		{"audit only", "", "", "npmAuditRegistry: https://example.invalid\n", nil, StatusOK, StatusOK},
		{"install registry", "", "", "npmRegistryServer: https://example.invalid\n", nil, StatusWEAK, StatusOK},
		{"project injection", "", "", "injectEnvironmentFiles: [SamplePrivateValue]\n", nil, StatusWEAK, StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := projectSession(t)
			s.env = tc.env
			for file, body := range map[string]string{"/home/u/.yarnrc.yml": tc.home, "/.yarnrc.yml": tc.root, "/work/ws/.yarnrc.yml": tc.project} {
				if body != "" {
					s.files[file] = body
				}
			}
			s.answer = func(tool string, env []string, args string) (string, bool, bool) {
				if tool == "yarn" {
					if tc.age == StatusGAP {
						t.Error("Yarn was started")
					}
					if tc.name == "ordinary list" && args == "config get npmPreapprovedPackages --json" {
						return `["demo"]`, true, true
					}
				} else if slices.Contains(env, "YARN_IGNORE_PATH=1") {
					t.Errorf("Yarn environment forwarded to %s", tool)
				}
				return "", false, false
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			for n, want := range map[string]string{"yarn age gate": tc.age, "yarn lifecycle scripts blocked": tc.scripts, "npm age gate": StatusOK, "go checksum verification": StatusOK} {
				row := findRow(t, r, n)
				if tc.name == "session preapproval" && n == "yarn age gate" && !strings.Contains(row.Detail, "preapprovals") {
					t.Errorf("missing exception reason: %+v", row)
				}
				if row.Status != want {
					t.Errorf("%+v, want %s", row, want)
				}
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), secret) {
				t.Error("disclosed a setting")
			}
		})
	}
}

func TestYarnSessionDependentSettings(t *testing.T) {
	const ignored = "yarnPath: SamplePrivateValue\nignorePath: true\n"
	for _, tc := range []struct{ name, home, project, age, scripts string }{
		{"project override", ignored, "ignorePath: false\n", StatusWEAK, StatusWEAK},
		{"project retains ignore", ignored, "ignorePath: true\n", StatusOK, StatusOK},
		{"no selection", "enableScripts: false\n", "ignorePath: false\n", StatusOK, StatusOK},
		{"global", "npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"\n", "", StatusWEAK, StatusOK},
		{"scoped", "npmScopes:\n  demo:\n    npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"\n", "", StatusWEAK, StatusOK},
		{"inline scope", "npmScopes: {demo: {npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"}}\n", "", StatusWEAK, StatusOK},
		{"scripts", "enableScripts: \"${TEST_SCRIPTS:-false}\"\n", "", StatusOK, StatusWEAK},
		{"shared scope line", "npmScopes:\n  demo: {\n    npmAuthToken: dummy, npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"\n  }\n", "", StatusWEAK, StatusOK},
		{"comment after auth", "npmScopes:\n  demo:\n    npmAuthToken: \"${TEST_TOKEN:-SamplePrivateValue}\" # sample, illustrative\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"quoted comma", "npmScopes:\n  demo:\n    npmAuthIdent: \"${TEST_TOKEN:-Sample,Private}\"\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"quoted before age", "npmScopes:\n  demo: {\n    npmAuthIdent: \"${TEST_TOKEN:-Sample,Private}\", npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"\n  }\n", "", StatusWEAK, StatusOK},
		{"fixed after auth", "npmScopes:\n  demo: {\n    npmAuthToken: \"${TEST_TOKEN:-SamplePrivateValue}\", npmMinimalAgeGate: 2880\n  }\n", "", StatusOK, StatusOK},
		{"brace after auth", "npmScopes:\n  demo: {npmMinimalAgeGate: 2880,\n    npmAuthToken: \"${TEST_TOKEN:-SamplePrivateValue}\"}\n", "", StatusOK, StatusOK},
		{"plain fallback spaces", "npmScopes:\n  demo:\n    npmAuthIdent: ${TEST_TOKEN:-sample placeholder}\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"another scope after auth", "npmScopes: {demo: {npmMinimalAgeGate: 2880,\n    npmAuthToken: \"${TEST_TOKEN:-SamplePrivateValue}\"}, next: {npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"}}\n", "", StatusWEAK, StatusOK},
		{"fixed second scope", "npmScopes: {demo: {npmMinimalAgeGate: 2880,\n    npmAuthToken: \"${TEST_TOKEN:-SamplePrivateValue}\"}, next: {npmMinimalAgeGate: 2880}}\n", "", StatusOK, StatusOK},
		{"comment after plain auth", "npmScopes:\n  demo:\n    npmAuthToken: dummy # local, use ${TEST_TOKEN} in CI\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"combined plain", "npmScopes:\n  demo:\n    npmAuthIdent: ${TEST_USER:-dummy}:${TEST_TOKEN:-dummy}\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"plain token with comment", "npmScopes:\n  demo:\n    npmAuthToken: ${TEST_TOKEN:-dummy} # use ${TEST_TOKEN} in CI\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"plain identity with comment", "npmScopes:\n  demo:\n    npmAuthIdent: ${TEST_USER:-dummy}:${TEST_TOKEN:-dummy} # for *local* use, only\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"scope named like auth", "npmScopes:\n  npmAuthToken: {npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"}\n", "", StatusWEAK, StatusOK},
		{"literal backslash", "npmScopes:\n  demo:\n    npmAuthIdent: 'DOMAIN\\user:dummy'\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"escaped backslash", "npmScopes:\n  demo:\n    npmAuthIdent: \"DOMAIN\\\\user:dummy\"\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
		{"escaped quote before wait", "npmScopes:\n  demo: {\n    npmAuthIdent: \"demo\\\" # dummy\", npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"\n  }\n", "", StatusWEAK, StatusOK},
		{"doubled quote before wait", "npmScopes:\n  demo: {\n    npmAuthIdent: 'demo'' # dummy', npmMinimalAgeGate: \"${WAIT_MINUTES:-2880}\"\n  }\n", "", StatusWEAK, StatusOK},
		{"auth only", "npmScopes:\n  demo:\n    npmAuthToken: \"${TEST_TOKEN:-SamplePrivateValue}\"\n    npmMinimalAgeGate: 2880\n", "", StatusOK, StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{tools: zfu3Yarn, env: map[string]string{"WAIT_MINUTES": "60", "TEST_SCRIPTS": "true", "TEST_TOKEN": "SamplePrivateValue"}, files: map[string]string{"/home/u/.yarnrc.yml": tc.home}}
			if tc.project != "" {
				s.files["/work/ws/.yarnrc.yml"] = tc.project
			}
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			if tc.name == "project override" && findRow(t, r, "yarn repo config override").Status != StatusWEAK {
				t.Error("project switch was not flagged")
			}
			for n, want := range map[string]string{"yarn age gate": tc.age, "yarn lifecycle scripts blocked": tc.scripts} {
				if row := findRow(t, r, n); row.Status != want || strings.Contains(row.Detail, "WAIT_MINUTES") {
					t.Errorf("%+v, want %s", row, want)
				}
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "SamplePrivateValue") {
				t.Error("disclosed a setting")
			}
		})
	}
}
