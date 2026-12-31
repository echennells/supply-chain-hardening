package render

import "github.com/echennells/supply-chain-hardening/internal/policy"

// Variable is a variable that sch sets for an account on Windows.
type Variable struct{ Name, Value, Reason string }

// AccountVariables are the variables that go before a project's own settings
// for the wait, on Windows, where there is no login script. Of the ones in
// profileEnv these are left out:
//
//   - what no project can change, and preferences: the account's files have them.
//   - NPM_CONFIG_IGNORE_SCRIPTS and COMPOSER_SKIP_SCRIPTS: they concern
//     scripts, not the wait, and stop a project's own ones too.
//   - UV_EXCLUDE_NEWER goes before an earlier date of a project as well.
//   - BUNDLE_COOLDOWN loses to a project's .bundle/config.
//
// CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE is only here: a project's "allow"
// turns the wait off (MEASURED on 1.100.1; Cargo before 1.98 reads neither
// variable, and 1.98 and 1.99 name both in a warning).
func AccountVariables(s Settings, f Facts) ([]Variable, error) {
	d, err := s.derive(f)
	if err != nil {
		return nil, err
	}
	var vars []Variable
	add := func(name, value, reason string) { vars = append(vars, Variable{name, value, reason}) }
	if d.npmAge {
		add("NPM_CONFIG_MIN_RELEASE_AGE", itoa(policy.NpmMinReleaseAgeDays(d.h)), "npm: the wait")
	}
	if d.npmAllowGit {
		add("NPM_CONFIG_ALLOW_GIT", "none", "npm: no Git sources, which have no date")
	}
	if d.npmIgnoreExtension {
		add("NPM_CONFIG_IGNORE_EXTENSION", "true", "npm 12: no code of a project that changes what npm installs")
	}
	// In small letters: pnpm 11.0.0 to 11.0.5 read no others.
	add("pnpm_config_minimum_release_age", itoa(policy.PnpmMinReleaseAgeMinutes(d.h)), "pnpm 11 and later: the wait")
	add("pnpm_config_minimum_release_age_exclude", d.pnpmExcludes, "pnpm: packages without it")
	add("pnpm_config_minimum_release_age_strict", "true", "pnpm: never a younger release instead")
	add("POETRY_SOLVER_MIN_RELEASE_AGE", itoa(policy.PoetryMinReleaseAgeDays(d.h)), "Poetry: the wait")
	if s.Decisions.CargoWait {
		add("CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", policy.CargoGlobalMinPublishAge(d.h), "Cargo: the wait")
		add("CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", "deny", "Cargo: the wait counts")
	}
	add("COMPOSER_POLICY_COOLDOWN_PERIOD", itoa(policy.ComposerCooldownSeconds(d.h)), "Composer: the wait")
	add("COMPOSER_POLICY_COOLDOWN_BLOCK", "1", "Composer: the wait counts")
	return vars, nil
}
