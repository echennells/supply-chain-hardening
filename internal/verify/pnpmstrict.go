package verify

import (
	"fmt"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// pnpmStrictEnv is the variable through which a session sets pnpm's
// minimumReleaseAgeStrict. pnpm 11 and 12 read it from the environment, and
// its upper-case form too except at 11.0.0 to 11.0.4 (round
// 2E-zshenv-followup2-2 MEASURED 11.0.2 to 11.0.4 not reading it, and
// 11.29.1, 12.2.1 and 12.29.0 reading it; verify takes it at every
// version), never a mixed-case one or another spelling (decisions 52 and
// 54, envcase.go); npm_config_*, the
// camelCase name, pnpm's rc files, ~/.npmrc, a project .npmrc and
// package.json's "pnpm" field change nothing (MEASURED in round
// 2E-zshenv-followup2: pnpm 10.34.10, 11.0.0, 11.29.1 and 12.29.0 on Linux
// and on macos-15; the upper-case form also at 11.0.3 and 12.2.1 on Linux).
// The env layer exports it as true (decision 50), which outranks pnpm's
// config.yaml and a project's pnpm-workspace.yaml.
const pnpmStrictEnv = "pnpm_config_minimum_release_age_strict"

// pnpmStrictDefaultOff reports whether pnpm v, with minimumReleaseAgeStrict
// unset, installs a release younger than minimumReleaseAge where no older
// one fits (MEASURED on Linux: 11.0.0 to 11.0.3, and 12.0.0 to 12.2.1, do;
// 11.0.4 to 11.29.1 and 12.3.0 to 12.29.0 refuse it). pnpm 10 refuses it
// whatever the setting says (MEASURED 10.17.0 to 10.34.10; see pnpmSkips).
func pnpmStrictDefaultOff(v policy.Version) bool {
	return pnpmIn(v, "11.0.0", "11.0.4") || pnpmIn(v, "12.0.0", "12.3.0")
}

// pnpmIn: v is lo or newer, and older than hi.
func pnpmIn(v policy.Version, lo, hi string) bool {
	return !v.Less(policy.MustVersion(lo)) && v.Less(policy.MustVersion(hi))
}

const pnpmMissingTimeEnv = "pnpm_config_minimum_release_age_ignore_missing_time"

// pnpmWantsDates: this pnpm installs no release without a date.
func (c *runCtx) pnpmWantsDates(bin string) bool {
	name, conflict := c.pnpmSessionKey(pnpmMissingTimeEnv)
	v, set := c.env[name]
	if !set {
		v, _ = c.runPnpm(bin, "config", "get", "minimumReleaseAgeIgnoreMissingTime")
	}
	return !conflict && strings.TrimSpace(v) == "false"
}

// pnpmSkips says when this pnpm does not keep to minimumReleaseAge although it
// has it, or "". sch apply does not write minimumReleaseAgeIgnoreMissingTime=false:
// from a registry that gives no dates, no version of pnpm would install anything then.
func (c *runCtx) pnpmSkips(bin string, ver policy.Version) string {
	switch {
	case pnpmIn(ver, "10.16.0", "10.17.0"):
		return "a young release comes in after it was refused one to three times, if its exact version is asked for (MEASURED: 10.16.0 and 10.16.1)"
	case pnpmIn(ver, "11.0.0", "11.1.2"):
		if !c.pnpmWantsDates(bin) {
			return "it does not wait for a package that its cache holds without dates, as from an install before this setting (MEASURED: 11.0.0 to 11.1.1), unless minimumReleaseAgeIgnoreMissingTime is false"
		}
	}
	return ""
}

// pnpmStrictOff says what keeps pnpm's age gate from being strict for this
// session (decision 48), or "" where it is strict. With
// minimumReleaseAgeStrict off, pnpm 11+ installs a release younger than
// minimumReleaseAge where no older one fits the range: an exact pin, or a
// package every release of which is young (MEASURED). Only the word "true"
// turns it on, and only "false" off, in the environment; the environment
// outranks a project's pnpm-workspace.yaml, which outranks pnpm's global
// config.yaml (MEASURED). The session's variable is judged here, since
// pnpm config get runs with verify's clean environment from /.
func (c *runCtx) pnpmStrictOff(bin string, ver policy.Version, verStr string) string {
	if ver.Less(policy.MustVersion("11.0.0")) {
		return ""
	}
	var bad []string
	lower := false
	for _, k := range envSpellings(c.env, pnpmStrictEnv) {
		switch {
		case c.env[k] != "true":
			bad = append(bad, k)
		case k == pnpmStrictEnv:
			lower = true
		}
	}
	if len(bad) > 0 {
		// A word other than true is false, or nothing; nothing leaves it off
		// at the versions where off is the default.
		return fmt.Sprintf("caller environment sets minimumReleaseAgeStrict via %s to a value other than true (value omitted): false turns it off, and pnpm then installs a release younger than the gate where no older one fits (decision 48)", envNameList(bad))
	}
	if lower {
		// Every pnpm 11 and 12 reads the lower-case name, and it outranks
		// every file (MEASURED).
		return ""
	}
	out, ok := c.runPnpm(bin, "config", "get", "minimumReleaseAgeStrict")
	switch v := strings.TrimSpace(firstLine(out)); {
	case !ok:
		return fmt.Sprintf("pnpm %s did not report minimumReleaseAgeStrict, so whether it installs a release younger than the gate where no older one fits is not known (decision 48)", verStr)
	case v == "true":
		return ""
	case v == "undefined" || v == "null" || v == "":
		if pnpmStrictDefaultOff(ver) {
			return fmt.Sprintf("minimumReleaseAgeStrict is not set, and pnpm %s leaves it off then (MEASURED: 11.0.0 to 11.0.3, 12.0.0 to 12.2.1): it installs a release younger than the gate where no older one fits (decision 48); this session does not have the env layer's %s=true (decision 50), and sch apply writes it in pnpm's config.yaml", verStr, pnpmStrictEnv)
		}
		return ""
	}
	return fmt.Sprintf("pnpm %s reports minimumReleaseAgeStrict other than true (value omitted): it then installs a release younger than the gate where no older one fits (decision 48), and this session does not have the env layer's %s=true, which outranks it (decision 50)", verStr, pnpmStrictEnv)
}
