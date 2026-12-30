//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// A pnpm 10 and a Yarn 4 that treat a missing variable as the real ones do:
// pnpm leaves out the whole file, Yarn stops.
func variableTools(t *testing.T, npmrc, yarnrc string, seen map[string][]string) func(string, []string, string) (string, bool, bool) {
	t.Helper()
	missing := func(text string, env []string) bool {
		return slices.ContainsFunc(regexp.MustCompile(`\$\{(\w+)\}`).FindAllStringSubmatch(text, -1), func(m []string) bool {
			return !slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, m[1]+"=") })
		})
	}
	return func(tool string, env []string, args string) (string, bool, bool) {
		seen[tool] = env
		switch {
		case tool == "yarn" && missing(yarnrc, env):
			return "", false, true
		case tool != "pnpm" || missing(npmrc, env):
		case args == "config get minimum-release-age" && strings.Contains(npmrc, "minimum-release-age=60"):
			return "60\n", true, true
		case args == "config get minimum-release-age" && strings.Contains(npmrc, "minimum-release-age=${DEMO_TOKEN}"):
			i := slices.IndexFunc(env, func(e string) bool { return strings.HasPrefix(e, "DEMO_TOKEN=") })
			return env[i][len("DEMO_TOKEN="):] + "\n", true, true
		case args == "config get minimumReleaseAgeExclude --json" && strings.Contains(npmrc, "exclude[]=demo"):
			return `["demo"]`, true, true
		case args == "config get ignore-scripts" && strings.Contains(npmrc, "ignore-scripts=false"):
			return "false\n", true, true
		}
		return "", false, false
	}
}

func TestVariablesInSettingsFiles(t *testing.T) {
	const token = "//r.example.test/:_authToken=${DEMO_TOKEN}\n"
	secret := map[string]string{"DEMO_TOKEN": "PrivateSentinel"}
	for _, tc := range []struct {
		name, npmrc  string
		env          map[string]string
		given        string // what pnpm gets for DEMO_TOKEN
		age, scripts string
		says         string
	}{
		{"short wait", token + "minimum-release-age=60\n", secret, "1", StatusGAP, StatusOK, ""},
		{"exception", token + "minimum-release-age-exclude[]=demo\n", secret, "1", StatusWEAK, StatusOK, "pnpm exempts packages"},
		{"scripts", token + "ignore-scripts=false\n", secret, "1", StatusOK, StatusGAP, ""},
		{"nothing else", token, secret, "1", StatusOK, StatusOK, ""},
		{"empty", token + "minimum-release-age=60\n", map[string]string{"DEMO_TOKEN": ""}, "", StatusGAP, StatusOK, ""},
		{"not set in the session either", token + "minimum-release-age=60\n", nil, "-", StatusOK, StatusOK, ""},
		{"default", "//r.example.test/:_authToken=${DEMO_TOKEN:-x}\n", secret, "-", StatusOK, StatusOK, ""},
		{"comment", "# ${DEMO_TOKEN}\n; ${NODE_OPTIONS}\n", map[string]string{"DEMO_TOKEN": "PrivateSentinel"}, "-", StatusOK, StatusOK, ""},
		{"wait from it", "minimum-release-age=${DEMO_TOKEN}\n", secret, "1", StatusGAP, StatusOK, "may expand differently"},
		{"name of a setting", "${DEMO_TOKEN}=60\n", secret, "1", StatusWEAK, StatusWEAK, "may expand differently"},
		{"name that node knows", "cache=${TMPDIR}/npm\nminimum-release-age=60\n", map[string]string{"TMPDIR": "/PrivateSentinel"}, "-", StatusWEAK, StatusWEAK, "/home/u/.npmrc names TMPDIR, which sch does not pass on"},
		{"version of node", "use-node-version=${DEMO_TOKEN}\nminimum-release-age=60\n", map[string]string{"DEMO_TOKEN": "22.1.0"}, "-", StatusWEAK, StatusWEAK, "names DEMO_TOKEN"},
		{"token for node", "_authToken=${NODE_AUTH_TOKEN}\nminimum-release-age=60\n", map[string]string{"NODE_AUTH_TOKEN": "PrivateSentinel"}, "-", StatusGAP, StatusWEAK, ""}, // node reads NODE_ names
		{"only sch sets it", "init-author-name=${NO_COLOR}\n", nil, "-", StatusWEAK, StatusWEAK, "names NO_COLOR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string][]string{}
			s := d631Setup{tools: d58PnpmAt("10.34.10"), files: map[string]string{"/home/u/.npmrc": tc.npmrc}, env: tc.env, answer: variableTools(t, tc.npmrc, "", seen)}
			r, _ := d631Run(t, s)
			for name, want := range map[string]string{pnpmRows[0]: tc.age, pnpmRows[1]: tc.scripts} {
				if row := findRow(t, r, name); row.Status != want {
					t.Errorf("%+v, want %s", row, want)
				}
			}
			if row := findRow(t, r, pnpmRows[0]); !strings.Contains(row.Detail, tc.says) {
				t.Errorf("%q lacks %q", row.Detail, tc.says)
			}
			got := "-"
			for _, e := range seen["pnpm"] {
				if v, ok := strings.CutPrefix(e, "DEMO_TOKEN="); ok {
					got = v
				}
				if strings.Contains(e, "PrivateSentinel") {
					t.Error("gave pnpm the session's value")
				}
			}
			if got != tc.given {
				t.Errorf("pnpm got %q, want %q", got, tc.given)
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "PrivateSentinel") {
				t.Error("disclosed a value")
			}
		})
	}
}

// pnpm can also leave out a file that sch may not read, or npm's global one.
func TestVariablesInOtherPnpmFiles(t *testing.T) {
	const global = "/home/u/node/etc/npmrc"
	seen := map[string][]string{}
	text := "//r.example.test/:_authToken=${DEMO_TOKEN}\nminimum-release-age=60\n"
	s := d631Setup{tools: d58PnpmAt("10.34.10"), files: map[string]string{global: text}, env: map[string]string{"DEMO_TOKEN": "x"}, answer: variableTools(t, text, "", seen)}
	s.tools["npm"] = map[string]string{}
	for args, out := range d59NpmPrefix["npm"] {
		s.tools["npm"][args] = strings.Replace(out, "/usr/etc/npmrc", global, 1)
	}
	r, _ := d631Run(t, s)
	if row := findRow(t, r, pnpmRows[0]); row.Status != StatusGAP {
		t.Errorf("global file: %+v", row)
	}
	s = d631Setup{tools: d58PnpmAt("10.34.10"), files: map[string]string{"/home/u/.npmrc": "a=" + strings.Repeat("x", maxConfigBytes)}}
	r, _ = d631Run(t, s)
	if row := findRow(t, r, pnpmRows[0]); row.Status != StatusWEAK || !strings.Contains(row.Detail, "sch could not read /home/u/.npmrc") {
		t.Errorf("large file: %+v", row)
	}
}

// Homebrew's folder is open to the administrators, whether npm's global file is
// in it or not.
func TestVariablesInHomebrewsFile(t *testing.T) {
	const global = "/opt/homebrew/etc/npmrc"
	text := "//r.example.test/:_authToken=${DEMO_TOKEN}\nminimum-release-age=60\n"
	for _, tc := range []struct{ text, age, scripts string }{
		{"", StatusOK, StatusOK},
		{text, StatusGAP, StatusOK},
	} {
		seen := map[string][]string{}
		s := d631Setup{tools: d58PnpmAt("10.34.10"), env: map[string]string{"DEMO_TOKEN": "x"}, answer: variableTools(t, tc.text, "", seen)}
		s.prep = func(tr *testfs.Tree) {
			tr.Dirs("/opt")
			tr.Dir("/opt/homebrew", testfs.UID, testfs.OtherGID, 0o775)
			tr.Dir("/opt/homebrew/etc", testfs.UID, testfs.OtherGID, 0o775)
			if tc.text != "" {
				tr.File(global, tc.text, testfs.UID, testfs.OtherGID, 0o644)
			}
		}
		s.tools["npm"] = map[string]string{}
		for args, out := range d59NpmPrefix["npm"] {
			s.tools["npm"][args] = strings.Replace(out, "/usr/etc/npmrc", global, 1)
		}
		r, _ := d631Run(t, s)
		for name, want := range map[string]string{pnpmRows[0]: tc.age, pnpmRows[1]: tc.scripts} {
			if row := findRow(t, r, name); row.Status != want {
				t.Errorf("%q: %+v, want %s", tc.text, row, want)
			}
		}
	}
}

func TestVariablesInYarnFile(t *testing.T) {
	for _, tc := range []struct {
		text, status string
		env          map[string]string
	}{
		{"npmAuthToken: \"${DEMO_TOKEN}\"\n", StatusOK, map[string]string{"DEMO_TOKEN": "PrivateSentinel"}},
		{"npmAuthToken: \"${DEMO_TOKEN}\"\n", StatusGAP, nil},
		{"npmMinimalAgeGate: \"${DEMO_WAIT}\"\n", StatusWEAK, map[string]string{"DEMO_WAIT": "0"}},
		{"npmAuthToken: \"${YARN_RC_FILENAME}\"\n", StatusGAP, map[string]string{"YARN_RC_FILENAME": ".yarnrc.yml"}},
	} {
		seen := map[string][]string{}
		s := d631Setup{tools: map[string]map[string]string{"yarn": d631All(t).tools["yarn"]}, files: map[string]string{"/home/u/.yarnrc.yml": tc.text}, env: tc.env, answer: variableTools(t, "", tc.text, seen)}
		r, _ := d631Run(t, s)
		if row := findRow(t, r, "yarn age gate"); row.Status != tc.status {
			t.Errorf("%q %v: %+v, want %s", tc.text, tc.env, row, tc.status)
		}
		if slices.ContainsFunc(seen["yarn"], func(e string) bool { return strings.Contains(e, "PrivateSentinel") }) {
			t.Error("gave Yarn the session's value")
		}
	}
}
