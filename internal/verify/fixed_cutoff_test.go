//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"strings"
	"testing"
)

// A record of --fixed-cutoff is part of every command that verify names for
// the wait of uv and pip. Without the option sch apply writes days again,
// which some uv or pip there refuses.
func TestFixedCutoffInTheAdvice(t *testing.T) {
	const rec = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z","release_age_hours":48,"home_only":true@},"files":{}}`
	const old, young = "2026-11-20T00:00:00Z", "2030-01-01T00:00:00Z"
	for name, tc := range map[string]struct{ extra, cut, want string }{
		"stale":          {`,"fixed_cutoff":true`, old, "re-run sch apply --home-only --fixed-cutoff to advance it"},
		"too new":        {`,"fixed_cutoff":true`, young, "re-run sch apply --home-only --fixed-cutoff"},
		"missing":        {`,"fixed_cutoff":true`, "", "re-run sch apply --home-only --fixed-cutoff"},
		"both options":   {`,"block_source_builds":true,"fixed_cutoff":true`, old, "re-run sch apply --home-only --block-source-builds --fixed-cutoff to advance it"},
		"no such option": {"", old, "re-run sch apply --home-only to advance it"},
	} {
		s := projectSession(t)
		s.sourceAllowed = true
		answer := "global.uploaded-prior-to='" + tc.cut + "'\n"
		if tc.cut == "" {
			answer = ""
		}
		s.tools["python3"]["-m pip config list --log /dev/null"] = answer
		s.files[UserRecordPath("/home/u/.config")] = strings.Replace(rec, "@", tc.extra, 1)
		r, _ := d631Run(t, s)
		if row := findRow(t, r, "pip native age gate"); !strings.HasSuffix(row.Detail, tc.want) {
			t.Errorf("%s: %+v", name, row)
		}
		var out bytes.Buffer
		FormatTable(&out, r, FormatOptions{})
		want := strings.TrimSuffix(tc.want, " to advance it") + " to refresh it"
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: no %q in\n%s", name, want, out.String())
		}
	}
}

// The advice repeats the recorded choice. "sch apply" alone would shorten a week to
// two days, and does nothing for an account that has its own files only.
func TestAdviceRepeatsTheRecordedOptions(t *testing.T) {
	for _, tc := range []struct {
		intent string
		hours  int
		want   string
	}{
		{`"release_age_hours":48`, 0, ""},
		{`"release_age_hours":168,"home_only":true`, 0, " --home-only --release-age-hours=168"},
		{`"release_age_hours":72,"agent_host":true,"podman":true`, 0, " --release-age-hours=72 --agent-host --podman"},
		{`"release_age_hours":48,"pnpm_block_exotic_subdeps":true,"block_source_builds":true,"fixed_cutoff":true`, 0, " --pnpm-block-exotic-subdeps --block-source-builds --fixed-cutoff"},
		{`"release_age_hours":48`, 96, " --release-age-hours=96"},
	} {
		s := projectSession(t)
		s.files[UserRecordPath("/home/u/.config")] = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z",` + tc.intent + `},"files":{}}`
		s.sourceAllowed, s.hours = true, tc.hours
		r, _ := d631Run(t, s)
		if got := r.again(); got != "sch apply"+tc.want {
			t.Errorf("%s: %q, want %q", tc.intent, got, tc.want)
		}
	}
}

func TestSettingsAsTheToolsReadThem(t *testing.T) {
	if v := parseYAMLKeyVal("---\nBUNDLE_COOLDOWN: \"2\"\nBUNDLE_COOLDOWN: \"0\"\n", "BUNDLE_COOLDOWN"); v != "0" {
		t.Errorf("Bundler takes the last line, sch %q", v)
	}
	for body, want := range map[string]string{
		"[global]\nuploaded-prior-to: P2D\n":                                "P2D",
		"[global]\nuploaded-prior-to = 2026-12-01T00:00:00Z\n":              "2026-12-01T00:00:00Z",
		"[global]\nindex-url: https://a.invalid/x=y\nuploaded-prior-to=P3D": "P3D",
	} {
		if v := parseIniSectionVal(body, "global", "uploaded-prior-to"); v != want {
			t.Errorf("%q: %q", body, v)
		}
	}
}
