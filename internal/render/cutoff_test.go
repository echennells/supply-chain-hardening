package render

import (
	"strconv"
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

// Cargo's own wait (since 1.100.0): in config.toml, the profile.d script and
// macOS's /etc/zshenv, not in /etc/environment. No [resolver] key: Cargo 1.85
// says on every build that it does not know that one (MEASURED).
func TestCargoWaitLines(t *testing.T) {
	for _, hours := range []int{48, 168} {
		s := Defaults()
		s.ReleaseAgeHours, s.Decisions.CargoWait = hours, true
		fs, err := Render(s, Facts{Now: time.Unix(1796301296, 0)})
		if err != nil {
			t.Fatal(err)
		}
		age := strconv.Itoa(hours) + " hours"
		fill, err := envfile.FillLine("CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", age)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{
			UserPrefix + "cargo": "\n[registry]\n# Cargo 1.100 and later take no release younger than this into a project's\n# Cargo.lock. An older Cargo ignores it (1.99 says so in a warning).\nglobal-min-publish-age = \"" + age + "\"\n",
			ProfileEnv:           "\nexport CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE='" + age + "'\n",
			ZshenvBlock:          "\n" + fill + "\n",
		}
		for _, f := range fs {
			body := string(f.Data)
			if line := want[f.Name]; !strings.Contains(body, line) {
				t.Errorf("%s: want %q in:\n%s", f.Name, line, body)
			}
			if f.Name == EnvBlock && strings.Contains(body, "CARGO_") {
				t.Error("a value with a space in /etc/environment")
			}
			if f.Name == UserPrefix+"cargo" && strings.Contains(body, "[resolver]") {
				t.Error("a [resolver] table")
			}
		}
	}
}
