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
		"stale":          {`,"fixed_cutoff":true`, old, "re-run sch apply --fixed-cutoff to advance it"},
		"too new":        {`,"fixed_cutoff":true`, young, "re-run sch apply --fixed-cutoff"},
		"missing":        {`,"fixed_cutoff":true`, "", "re-run sch apply --fixed-cutoff"},
		"both options":   {`,"block_source_builds":true,"fixed_cutoff":true`, old, "re-run sch apply --block-source-builds --fixed-cutoff to advance it"},
		"no such option": {"", old, "re-run sch apply to advance it"},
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
