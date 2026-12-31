package render

import (
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// The variables of an account on Windows have the values of the login script,
// and an npm that would warn about a name does not get it.
func TestAccountVariables(t *testing.T) {
	s := Defaults()
	s.Decisions.CargoWait, s.Decisions.NpmIgnoreExtension = true, true
	names := func(f Facts) string {
		f.Now = time.Date(2026, 12, 3, 20, 31, 7, 0, time.UTC)
		vars, err := AccountVariables(s, f)
		if err != nil {
			t.Fatal(err)
		}
		files, err := Render(s, f)
		if err != nil {
			t.Fatal(err)
		}
		var script string
		for _, file := range files {
			if file.Name == ProfileEnv {
				script = string(file.Data)
			}
		}
		var list []string
		for _, v := range vars {
			list = append(list, v.Name)
			if v.Name == "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE" {
				continue // only here
			}
			if !strings.Contains(script, "\nexport "+v.Name+"="+v.Value+"\n") && !strings.Contains(script, "\nexport "+v.Name+"='"+v.Value+"'\n") {
				t.Errorf("the login script does not set %s=%s", v.Name, v.Value)
			}
		}
		return strings.Join(list, " ")
	}
	const rest = "pnpm_config_minimum_release_age pnpm_config_minimum_release_age_exclude pnpm_config_minimum_release_age_strict POETRY_SOLVER_MIN_RELEASE_AGE " +
		"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE COMPOSER_POLICY_COOLDOWN_PERIOD COMPOSER_POLICY_COOLDOWN_BLOCK"
	for _, c := range []struct {
		npm  policy.Version
		want string
	}{
		{nil, "NPM_CONFIG_MIN_RELEASE_AGE NPM_CONFIG_ALLOW_GIT NPM_CONFIG_IGNORE_EXTENSION " + rest},
		{policy.Version{12, 2, 3}, "NPM_CONFIG_MIN_RELEASE_AGE NPM_CONFIG_ALLOW_GIT NPM_CONFIG_IGNORE_EXTENSION " + rest},
		{policy.Version{11, 9, 0}, "NPM_CONFIG_ALLOW_GIT " + rest},
		{policy.Version{11, 5, 2}, rest},
	} {
		f := Facts{}
		if c.npm != nil {
			f.NpmVersions = []policy.Version{c.npm}
		}
		if got := names(f); got != c.want {
			t.Errorf("npm %v:\n%s\nwant\n%s", c.npm, got, c.want)
		}
	}
}
