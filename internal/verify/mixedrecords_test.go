//go:build linux || darwin || windows

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestReferenceMixedRecords(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	withZshenvLayer(t, false)
	sys := root.RecordDir + "/" + root.RecordName
	user := UserRecordPath("/home/u/.config")
	const active = `{"schema":"sch.root-record/v1","intent":{"applied_at":"2026-12-05T00:00:00Z","release_age_hours":48,"env_layer":true,"podman":true,"wrappers":true},"files":{}}`
	const home = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z","release_age_hours":48,"home_only":true},"files":{}}`
	s := d631Setup{files: map[string]string{sys: active, user: home, envLayerPath(): "export GOTOOLCHAIN=local\n"}, env: map[string]string{"GOTOOLCHAIN": "local"}}
	run := func(want string) {
		t.Helper()
		rep, _ := d631Run(t, s)
		if r := zfu3Row(rep, "env layer propagation"); r.Status != want {
			t.Errorf("propagation %+v, want %s", r, want)
		}
	}
	run(StatusOK)
	// A maintenance pass can change the requested window without
	// changing the system files. Older records have only second precision.
	for _, day := range []string{"2026-12-05", "2026-12-06"} {
		s.files[user] = strings.Replace(strings.Replace(home, "2026-12-06", day, 1), ":48", ":72", 1)
		rep, _ := d631Run(t, s)
		if r := zfu3Row(rep, "recorded release windows"); r.Status != StatusWEAK || rep.MinAgeHours == nil || *rep.MinAgeHours != 72 {
			t.Errorf("window disagreement on %s: %+v, hours %v", day, r, rep.MinAgeHours)
		}
		run(StatusOK)
	}
	s.files[user] = home
	delete(s.files, envLayerPath())
	run(StatusGAP)
	s.files[sys] = strings.Replace(active, `"env_layer":true`, `"env_layer":false`, 1)
	run(StatusNA)
	delete(s.files, sys)
	run(StatusNA)
	// A new full apply still expects the missing system layer after a rebuild.
	s.files[user] = strings.Replace(home, `"home_only":true`, `"home_only":false`, 1)
	rep, _ := d631Run(t, s)
	if r := zfu3Row(rep, "system layer rebuild drift"); r.Status != StatusGAP {
		t.Fatalf("full scope lost: %+v", r)
	}
}

func TestReferenceExternalXDGRecords(t *testing.T) {
	testfs.NotOnWindows(t, "sch writes no settings for all accounts there yet")
	withZshenvLayer(t, false)
	const outside = "/home/ux/config" // Shares a prefix with HOME, but is outside it.
	const home = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z","release_age_hours":72,"home_only":true},"files":{}}`
	const full = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-05T00:00:00Z","release_age_hours":48,"env_layer":true},"files":{}}`
	const system = `{"schema":"sch.root-record/v1","intent":{"applied_at":"2026-12-07","release_age_hours":96,"env_layer":true},"files":{}}`
	local, active := UserRecordPath("/home/u/.config"), UserRecordPath(outside)
	for _, tc := range []struct {
		name, xdg, personal, other, sys string
		hours                           int
		problem, drift, windows         string
	}{
		{"home only", outside, home, "", "", 72, "", "", ""},
		{"unrelated full", outside, full, "", "", 0, "", "", ""},
		{"legacy", outside, `{"schema":"sch.record/v1","files":{}}`, "", "", 0, "", "", ""},
		{"in home", "/home/u/config", home, "", "", 0, "", "", ""},
		{"home itself", "/home/u", home, "", "", 0, "", "", ""},
		{"bad external", outside, home, "{", "", 72, active, "", ""},
		{"bad personal", outside, "{", full, "", 48, local, StatusGAP, ""},
		{"newer personal", outside, home, full, "", 72, "", StatusGAP, StatusWEAK},
		{"newer external", outside, home, strings.Replace(full, "12-05", "12-07", 1), "", 48, "", StatusGAP, StatusWEAK},
		{"rapid switch", outside, strings.Replace(home, "00Z", "00.1Z", 1), strings.Replace(full, "12-05", "12-06", 1), "", 72, "", StatusGAP, StatusWEAK},
		{"equal time", outside, home, strings.Replace(full, "12-05T00:00:00Z", "12-05T19:00:00-05:00", 1), "", 48, "", StatusGAP, StatusWEAK},
		{"system newest", outside, home, full, system, 96, "", "", StatusWEAK},
		{"personal and system", outside, home, "", system, 96, "", "", StatusWEAK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				env:   map[string]string{"XDG_CONFIG_HOME": tc.xdg},
				files: map[string]string{local: tc.personal},
				tools: map[string]map[string]string{"go": {"version": "go version go1.25.14 linux/amd64"}},
			}
			if tc.other != "" {
				s.files[active] = tc.other
			}
			if tc.sys != "" {
				s.files[root.RecordDir+"/"+root.RecordName] = tc.sys
			}
			rep, calls := d631Run(t, s)
			if (rep.MinAgeHours == nil) != (tc.hours == 0) || rep.MinAgeHours != nil && *rep.MinAgeHours != tc.hours {
				t.Errorf("wrong recorded window, want %d", tc.hours)
			}
			if r := zfu3Row(rep, "hardening user record"); (tc.problem == "" && r.Status != "") ||
				(tc.problem != "" && (r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.problem))) {
				t.Errorf("wrong record diagnostic: %+v", r)
			}
			if r := zfu3Row(rep, "system layer rebuild drift"); r.Status != tc.drift {
				t.Errorf("rebuild drift: %+v, want %s", r, tc.drift)
			}
			if r := zfu3Row(rep, "recorded release windows"); r.Status != tc.windows ||
				(tc.windows != "" && (!strings.Contains(r.Detail, "72h") || (tc.sys != "" && !strings.Contains(r.Detail, "96h")) ||
					(tc.other != "" && !strings.Contains(r.Detail, "48h")))) {
				t.Errorf("window detail: %+v, want %s", r, tc.windows)
			}
			if !slices.ContainsFunc(calls["go"], func(v string) bool {
				return strings.HasPrefix(v, "XDG_CONFIG_HOME=") && strings.HasSuffix(v, tc.xdg)
			}) {
				t.Error("Go lost the session configuration directory")
			}
		})
	}
}

// When the scopes write separate pnpm rc files, the current configuration
// directory owns this switch. A repeat apply there can be a no-op even
// though the other directory has a more recent, different preference.
func TestReferenceExternalXDGPnpm(t *testing.T) {
	const xdg = "/home/u-settings"
	const active = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-05","release_age_hours":48,"pnpm_block_exotic_subdeps":true},"files":{}}`
	const personal = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06","release_age_hours":48,"home_only":true,"pnpm_block_exotic_subdeps":false},"files":{}}`
	for _, tc := range []struct {
		name, external, home, want string
	}{
		{"active enabled", active, personal, StatusGAP},
		{"active disabled", strings.Replace(active, "true", "false", 1), strings.Replace(personal, "false", "true", 1), StatusNA},
		{"personal only", "", strings.Replace(personal, "false", "true", 1), StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := d631Setup{
				env:   map[string]string{"XDG_CONFIG_HOME": xdg},
				files: map[string]string{UserRecordPath("/home/u/.config"): tc.home},
				tools: map[string]map[string]string{"pnpm": {
					"--version":                       "10.28.0",
					"config get block-exotic-subdeps": "false",
				}},
			}
			if tc.external != "" {
				s.files[UserRecordPath(xdg)] = tc.external
			}
			rep, _ := d631Run(t, s)
			if r := zfu3Row(rep, "pnpm exotic-dep blocking"); r.Status != tc.want ||
				(tc.want == StatusNA && !strings.Contains(r.Detail, "XDG_CONFIG_HOME")) {
				t.Errorf("pnpm: %+v, want %s", r, tc.want)
			}
		})
	}
}

func TestPendingUserIntent(t *testing.T) {
	const rec = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z","release_age_hours":168,"home_only":true},"files":{}}`
	const marker = "/home/u/" + safefs.ApplyPending
	path := UserRecordPath("/home/u/.config")
	s := d631Setup{files: map[string]string{path: rec, marker: "pending"}}
	rep, _ := d631Run(t, s)
	if row := findRow(t, rep, "hardening user record"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "unfinished apply") || rep.MinAgeHours != nil && *rep.MinAgeHours == 168 {
		t.Errorf("pending record was trusted: %+v", row)
	}
	tr := testfs.New(t)
	tr.Dirs("/home/u/.config/supply-chain-hardening")
	tr.File(path, rec, 0, 0, 0600)
	tr.File(marker, "pending", 0, 0, 0600)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := RunRootHome(r, "/home/u", &plan.Plan{}, fixedNow, nil)
	if err != nil || got.MinAgeHours != nil || findRow(t, got, "hardening user record").Status != StatusGAP {
		t.Errorf("pending root home record: %+v %v", got, err)
	}
}
