//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// Use the original hours in verify, independent of the writer. A two-day
// installation that worked for 48 hours falls short even at 49.
func TestWholeDaysInVerify(t *testing.T) {
	for _, tc := range []struct {
		hours             int
		days, session     string
		npm, fileEvidence string
	}{
		{48, "2", "", StatusOK, StatusWEAK},
		{49, "2", "", StatusGAP, StatusGAP},
		{71, "2", "", StatusGAP, StatusGAP},
		{71, "3", "2", StatusGAP, StatusGAP},
		{71, "3", "", StatusOK, StatusWEAK},
		{71, "4", "", StatusOK, StatusWEAK},
		{72, "3", "", StatusOK, StatusWEAK},
	} {
		d := tc.days
		s := d631Setup{hours: tc.hours, tools: map[string]map[string]string{
			"npm": {
				"--version": "11.21.3\n",
				"config list --json --logs-dir=/dev/null/x --logs-max=0": fmt.Sprintf(`{"ignore-scripts":true,"min-release-age":%s,"before":null}`, d),
				"config list --logs-dir=/dev/null/x --logs-max=0":        "ignore-scripts = true\nmin-release-age = " + d + "\n",
			},
			"bundle": d55Bundle["bundle"],
			"poetry": {"--no-plugins --version": "Poetry (version 2.5.3)\n"},
		}, files: map[string]string{
			"/home/u/.bundle/config":         "---\nBUNDLE_COOLDOWN: \"" + d + "\"\n",
			testPoetryDir() + "/config.toml": "[solver]\nmin-release-age = " + d + "\n",
		}}
		if tc.session != "" {
			s.env = map[string]string{"NPM_CONFIG_MIN_RELEASE_AGE": tc.session, "BUNDLE_COOLDOWN": tc.session, "POETRY_SOLVER_MIN_RELEASE_AGE": tc.session}
		}
		r, _ := d631Run(t, s)
		for key, want := range map[string]string{"npm age gate": tc.npm, "bundler publish-age gate": tc.fileEvidence, "poetry publish-age gate": tc.fileEvidence} {
			if row := findRow(t, r, key); row.Status != want {
				t.Errorf("%dh, %s days, session %q: %s = %s, want %s (%s)", tc.hours, d, tc.session, key, row.Status, want, row.Detail)
			}
		}
		// A wait that is too short in Poetry's file comes with the command that sets it.
		set := fmt.Sprintf("poetry config solver.min-release-age %d (needs Poetry 2.4 or later)", (tc.hours+23)/24)
		if row := findRow(t, r, "poetry publish-age gate"); row.Status == StatusGAP && tc.session == "" && !strings.HasSuffix(row.Detail, set) {
			t.Errorf("%dh: %s does not name %q", tc.hours, row.Detail, set)
		}
	}
}

func TestNpmUserWaitAndBefore(t *testing.T) {
	const (
		// BuildVerifyEnv supplies npm cache and logging settings even in a
		// clean session. npm includes them in the plain listing.
		envHeading = "; \"env\" config from environment\n\n"
		tail       = "\n" + envHeading + "cache = \"/dev/null/x\"\n; logs-max = 0 ; overridden by cli\nupdate-notifier = false\n\n" +
			"; \"cli\" config from command line options\n\nlogs-dir = \"/dev/null/x\"\nlogs-max = 0\n"

		user   = "; \"user\" config from HOME/.npmrc\n\n"
		global = "; \"global\" config from /opt/etc/npmrc\n\n"
		wait   = "min-release-age = 2\n"
		cutoff = "before = \"2100-01-01T00:00:00.000Z\"\n"
		stamp  = "before = \"STAMP\"\n"
		normal = "min-release-age=2\nignore-scripts=true\n"
		modern = global + cutoff + "\n" + user + wait
		fields = `,"min-release-age":2,"before":"2100-01-01T00:00:00.000Z"`
		old    = `,"min-release-age":null,"before":"STAMP"`
		both   = `,"min-release-age":2,"before":"STAMP"`
	)
	merged, err := npmrc.MergeWithOptions([]byte("min-release-age=3\n"), true, []byte("; Managed by sch verify\n"+normal), npmrc.Options{RemoveBefore: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, version, json, plain, file, want string
	}{
		{"stronger after apply", "11.21.3", strings.Replace(fields, ":2,", ":3,", 1), strings.Replace(modern, "age = 2", "age = 3", 1), string(merged.Content), StatusOK},
		{"generated before boundary", "11.13.0", old, user + stamp, normal, StatusOK},
		{"unexpected day count", "11.13.0", both, user + stamp + wait, normal, StatusGAP},
		{"missing day count", "11.14.0", old, user + stamp, normal, StatusGAP},
		{"legacy mismatch", "11.14.0", both, user + stamp, normal, StatusGAP},
		{"static near cutoff", "11.10.0", old, user + stamp, normal, StatusGAP},
		{"generated short", "11.10.0", old, user + stamp, "min-release-age=1\n", StatusGAP},
		{"generated wildcard", "11.10.0", old, user + stamp, normal + "min-release-age-exclude[]=*\n", StatusWEAK},
		{"generated only", "11.10.0", old, user + stamp, normal, StatusOK},
		{"generated and days", "11.14.0", both, user + stamp + wait, normal, StatusOK},
		{"old mixed sources", "11.14.0", fields, modern, normal, StatusGAP},
		{"old fixed date", "11.14.0", fields, user + cutoff + wait, normal, StatusGAP},
		{"generated in newer release", "11.15.0", both, user + stamp + wait, normal, StatusGAP},
		{"generated no file", "11.10.0", old, user + stamp, "", StatusGAP},
		{"generated for a different wait", "11.10.0", old, user + stamp, "min-release-age=3\n", StatusGAP},
		{"generated plus explicit", "11.14.0", both, user + stamp + wait, normal + "before=null\n", StatusGAP},
		{"new precedence", "11.15.0", fields, modern, normal, StatusOK},
		{"later release", "12.2.3", fields, modern, normal, StatusOK},
		{"global null", "11.21.3", `,"min-release-age":2,"before":null`, global + "before = null\n\n" + user + wait, normal, StatusOK},
		{"same source", "11.21.3", fields, user + cutoff + wait, normal + "before=2100-01-01\n", StatusGAP},
		{"reverse", "11.21.3", fields, global + wait + user + cutoff, "before=2100-01-01\n", StatusGAP},
		{"unknown release", "13.0.0", fields, modern, normal, StatusGAP},
		{"truncated version", "11.15.0" + strings.Repeat(" ", probe.ToolOutputLimit-len("11.15.0")), fields, modern, normal, StatusGAP},
		{"pre-release", "11.15.0-rc.1", fields, modern, normal, StatusGAP},
		{"shorter policy", "11.21.3", strings.Replace(fields, ":2,", ":1,", 1), strings.Replace(modern, "age = 2", "age = 1", 1), "min-release-age=1\n", StatusGAP},
		{"unreadable user", "11.21.3", fields, modern, "", StatusGAP},
		{"file disagrees", "11.21.3", fields, modern, "min-release-age=1\n", StatusGAP},
		{"file has before", "11.21.3", fields, modern, normal + "\"be\\u0066ore\"=null\n", StatusGAP},
		{"file has ambiguous wait", "11.21.3", fields, modern, normal + "min-release-age=2\n", StatusGAP},
		{"dynamic key", "11.21.3", fields, modern, normal + "$" + "{PrivateSentinel}=null\n", StatusGAP},
		{"env cutoff", "11.21.3", fields, user + wait + envHeading + cutoff, normal, StatusGAP},
		{"unknown config", "11.21.3", fields, global + cutoff + user + wait + "; \"other\" config from somewhere\n", normal, StatusGAP},
		{"first query disagrees", "11.21.3", fields, global + "before = null\n" + user + wait, normal, StatusGAP},
		{"generated but date differs", "11.10.0", old, user + cutoff, normal, StatusGAP},
		{"lost headings", "11.21.3", fields, cutoff + wait, normal, StatusGAP},
		{"duplicate", "11.21.3", fields, modern + cutoff, normal, StatusGAP},
		{"duplicate JSON wait", "11.21.3", `,"min-release-age":1` + fields, modern, normal, StatusGAP},
		{"duplicate JSON exceptions", "11.21.3", fields + `,"min-release-age-exclude":["PrivateSentinel"],"min-release-age-exclude":[]`, modern, normal, StatusGAP},
		{"another file", "11.21.3", fields, strings.Replace(modern, "HOME", "/other", 1), normal, StatusGAP},
		{"unexpected source", "11.21.3", fields, global + cutoff + "; \"project\" config from /project\n" + user + wait, normal, StatusGAP},
		{"missing plain", "11.21.3", fields, "", normal, StatusGAP},
		{"truncated plain", "11.21.3", fields, modern + strings.Repeat(" ", probe.ToolOutputLimit), normal, StatusGAP},
		{"no JSON", "11.21.3", "", modern, normal, StatusGAP},
		{"later exception", "11.21.3", fields, modern + "min-release-age-exclude = []\nmin-release-age-exclude = [\"PrivateSentinel\"]\n", normal, StatusWEAK},
		{"exception only in plain", "11.21.3", fields, modern + "min-release-age-exclude = [\"PrivateSentinel\"]\n", normal, StatusWEAK},
		{"exception only in file", "11.21.3", fields, modern, normal + "min-release-age-exclude[]=PrivateSentinel\n", StatusWEAK},
		{"exception", "11.21.3", fields + `,"min-release-age-exclude":["PrivateSentinel"]`, modern, normal, StatusWEAK},
		{"session before", "12.2.3", fields, modern, normal, StatusGAP},
		{"session shorter", "12.2.3", fields, modern, normal, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			if tc.file != "" {
				files["/home/u/.npmrc"] = tc.file
			}
			var env map[string]string
			switch tc.name {
			case "stronger after apply":
				env = map[string]string{"NPM_CONFIG_MIN_RELEASE_AGE": "2"}
			case "session before":
				env = map[string]string{"Npm_Config_Before": "PrivateSentinel"}
			case "session shorter":
				env = map[string]string{"NPM_CONFIG_MIN_RELEASE_AGE": "1"}
			}
			calls := 0
			var firstStamp string
			r, _ := d631Run(t, d631Setup{files: files, env: env, tools: map[string]map[string]string{"npm": {}},
				answer: func(tool string, env []string, args string) (string, bool, bool) {
					if tool != "npm" {
						return "", false, false
					}
					calls++
					home := ""
					for _, kv := range env {
						if name, v, _ := strings.Cut(kv, "="); name == "HOME" || goosWindows && name == "USERPROFILE" {
							home = v
						}
					}
					user := unix.Native(unix.FromNative(home) + "/.npmrc")
					var out string
					switch args {
					case "--version":
						return tc.version, true, true
					case "config list --json --logs-dir=/dev/null/x --logs-max=0":
						if tc.json == "" {
							return "", false, true
						}
						out = fmt.Sprintf(`{"userconfig":%q,"globalconfig":"/opt/etc/npmrc","ignore-scripts":true%s}`, user, tc.json)
					case "config list --logs-dir=/dev/null/x --logs-max=0":
						if tc.plain == "" {
							return "", false, true
						}
						out = strings.ReplaceAll(tc.plain, "HOME/.npmrc", user) + "\nignore-scripts = true\n" + tail
						if strings.Contains(out, "STAMP") {
							time.Sleep(2 * time.Millisecond)
						}
					default:
						t.Errorf("unexpected npm query %q", args)
					}
					shift := -48 * time.Hour
					if tc.name == "generated short" {
						shift = -24 * time.Hour
					}
					asOf := time.Now().UTC().Add(shift).Format("2006-01-02T15:04:05.000Z")
					if firstStamp == "" {
						firstStamp = asOf
					}
					if tc.name == "static near cutoff" {
						asOf = firstStamp
					}
					return strings.ReplaceAll(out, "STAMP", asOf), true, true
				}})
			assertCountInvariant(t, r)
			age, scripts := findRow(t, r, "npm age gate"), findRow(t, r, "npm lifecycle scripts blocked")
			wantScripts := StatusOK
			if strings.HasPrefix(tc.name, "session ") {
				wantScripts = StatusWEAK
			}
			if record, _ := json.Marshal(r); strings.Contains(string(record), "PrivateSentinel") {
				t.Error("private value in report")
			}
			if (tc.name == "generated wildcard" || tc.name == "generated short") && strings.Contains(age.Detail, "reports min-release-age") {
				t.Errorf("attributed inferred wait to npm: %s", age.Detail)
			}
			if tc.name == "stronger after apply" && !strings.Contains(age.Detail, "query") {
				t.Errorf("wait from the clean query presented as the session wait: %s", age.Detail)
			}
			if age.Status != tc.want || scripts.Status != wantScripts || calls != 3 {
				t.Fatalf("want %s, saw %+v and %+v with %d calls", tc.want, age, scripts, calls)
			}
		})
	}
}

// Hold the clock fixed to check millisecond boundaries independently of
// the tool stubs. A timestamp alone cannot prove a recurring wait.
func TestNpmGeneratedCutoffWindow(t *testing.T) {
	const path = "/home/u/.npmrc"
	start := time.Date(2026, time.December, 20, 10, 0, 0, 500_000, time.UTC)
	jsonQuery := npmQueryWindow{start, start.Add(60 * time.Millisecond)}
	plainQuery := npmQueryWindow{start.Add(80 * time.Millisecond), start.Add(150 * time.Millisecond)}
	cutoff := start.Truncate(time.Millisecond).Add(-48 * time.Hour)
	for _, tc := range []struct {
		name            string
		jsonMs, plainMs int
		ok              bool
	}{
		{"query window", 0, 150, true},
		{"adjacent bounds", 60, 80, true},
		{"both during JSON", 10, 50, false},
		{"both during plain", 90, 130, false},
		{"after JSON", 61, 130, false},
		{"before plain", 10, 79, false},
		{"fixed", 20, 20, false},
		{"backwards", 21, 20, false},
		{"stale", -1, 110, false},
		{"future", 0, 151, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stamp := func(ms int) string { return cutoff.Add(time.Duration(ms) * time.Millisecond).Format(npmTime) }
			cfg := map[string]any{"userconfig": path, "before": stamp(tc.jsonMs), "min-release-age": nil}
			plain := fmt.Sprintf("; \"user\" config from %s\nbefore = %q\n; \"env\" config from environment\n; \"cli\" config from command line options\n", path, stamp(tc.plainMs))
			days, _ := npmUserWait(policy.MustVersion("11.10.0"), cfg, plain, path, []byte("min-release-age=2\n"), jsonQuery, plainQuery)
			if (days == 2) != tc.ok {
				t.Fatalf("got %d days, want confirmed=%v", days, tc.ok)
			}
		})
	}
}
