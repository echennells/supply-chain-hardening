package render

import (
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// Decision 82: uv.toml and pip.conf say the wait itself where the caller asks
// for it, and the shell file counts pip's date at each login. A date that
// somebody chose stays as it is.
func TestRelativeCutoffs(t *testing.T) {
	const date = "2026-12-01T00:00:00Z"
	f := Facts{Now: time.Date(2026, 12, 3, 20, 31, 7, 0, time.UTC)}
	files := func(set func(*Settings)) map[string]string {
		s := Defaults()
		s.AgentHost = true
		set(&s)
		fs, err := Render(s, f)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range fs {
			out[f.Name] = string(f.Data)
		}
		return out
	}
	has := func(name, body, want string) {
		t.Helper()
		if n := strings.Count("\n"+body, "\n"+want+"\n"); n != 1 {
			t.Errorf("%s has %d lines %q:\n%s", name, n, want, body)
		}
	}
	all := func(s *Settings) {
		s.Decisions.UVRelative, s.Decisions.PipRelative, s.Decisions.CutoffAtLogin = true, true, true
	}
	const uv, pip = UserPrefix + "uv", UserPrefix + "pip"

	got := files(all)
	has(uv, got[uv], `exclude-newer = "48 hours"`)
	has(pip, got[pip], "uploaded-prior-to = P2D")
	if strings.Contains(got[uv]+got[pip], date) || strings.Contains(got[uv]+got[pip], "age-gate-refresh") {
		t.Errorf("a relative wait beside a date or a word on one:\n%s\n%s", got[uv], got[pip])
	}
	word, err := envfile.CutoffWord(48, date)
	if err != nil {
		t.Fatal(err)
	}
	has(ProfileEnv, got[ProfileEnv], "export PIP_UPLOADED_PRIOR_TO="+word)
	fill, err := envfile.FillCutoff("PIP_UPLOADED_PRIOR_TO", 48, date)
	if err != nil {
		t.Fatal(err)
	}
	has(ZshenvBlock, got[ZshenvBlock], fill)
	// uv writes its date into uv.lock, so that one stays until the next apply.
	has(ProfileEnv, got[ProfileEnv], "export UV_EXCLUDE_NEWER="+date)
	if fill, err = envfile.FillLine("UV_EXCLUDE_NEWER", date); err != nil {
		t.Fatal(err)
	}
	has(ZshenvBlock, got[ZshenvBlock], fill)

	// Both take whole hours and days: never less than what was asked for.
	for h, want := range map[int][2]string{1: {"1 hours", "P1D"}, 24: {"24 hours", "P1D"}, 25: {"25 hours", "P2D"}, 100: {"100 hours", "P5D"}, 8760: {"8760 hours", "P365D"}} {
		got := files(func(s *Settings) { all(s); s.ReleaseAgeHours = h })
		has(uv, got[uv], `exclude-newer = "`+want[0]+`"`)
		has(pip, got[pip], "uploaded-prior-to = "+want[1])
	}

	// Each choice is for its own tool, and the date is the default.
	got = files(func(s *Settings) { s.Decisions.UVRelative = true })
	has(uv, got[uv], `exclude-newer = "48 hours"`)
	has(pip, got[pip], "uploaded-prior-to = "+date)
	got = files(func(s *Settings) { s.Decisions.PipRelative = true })
	has(uv, got[uv], `exclude-newer = "`+date+`"`)
	has(pip, got[pip], "uploaded-prior-to = P2D")
	has(ProfileEnv, got[ProfileEnv], "export PIP_UPLOADED_PRIOR_TO="+date)

	const pin = "2026-01-02T03:04:05Z"
	got = files(func(s *Settings) { all(s); s.UVExcludeNewer = pin })
	has(uv, got[uv], `exclude-newer = "`+pin+`"`)
	has(pip, got[pip], "uploaded-prior-to = "+pin)
	has(ProfileEnv, got[ProfileEnv], "export PIP_UPLOADED_PRIOR_TO="+pin)
	has(ProfileEnv, got[ProfileEnv], "export UV_EXCLUDE_NEWER="+pin)
	got = files(func(s *Settings) { all(s); s.UVExcludeNewer, s.PipUploadedPriorTo = pin, policy.Rolling })
	has(uv, got[uv], `exclude-newer = "`+pin+`"`)
	has(pip, got[pip], "uploaded-prior-to = P2D")
	has(ProfileEnv, got[ProfileEnv], "export PIP_UPLOADED_PRIOR_TO="+word)
}
