package render

import (
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// Decision 83: sch's script block goes where each tool that reads the file has
// a list of approved packages, and stays everywhere else.
func TestD83_ScriptBlockPerTool(t *testing.T) {
	npm := func(vs ...string) []policy.Version {
		var out []policy.Version
		for _, v := range vs {
			out = append(out, policy.MustVersion(v))
		}
		return out
	}
	pnpm := func(s string) *policy.Version {
		if s == "" {
			return nil
		}
		v := policy.MustVersion(s)
		return &v
	}
	for _, tc := range []struct {
		name               string
		npm                []policy.Version
		pnpm               string
		keep               bool
		npmrc, env, pnpmRC bool // whether the block is there
	}{
		{"nothing found", nil, "", false, true, true, true},
		{"npm 12", npm("12.2.3"), "", false, false, false, true},
		{"npm 12 and 10", npm("12.2.3", "10.9.9"), "", false, true, true, true},
		{"npm 11", npm("11.19.1"), "", false, true, true, true},
		{"npm 12, pnpm 10", npm("12.0.0"), "10.26.0", false, false, false, false},
		{"npm 12, an early pnpm 10", npm("12.0.0"), "10.25.0", false, true, true, true},
		{"npm 12, pnpm 9", npm("12.2.3"), "9.15.9", false, true, true, true},
		{"npm 12, and a tool not known", npm("12.2.3"), "", true, true, true, true},
		{"npm 12, pnpm 10, and a tool not known", npm("12.2.3"), "10.34.10", true, true, true, true},
		{"npm 11, pnpm 12", npm("11.19.1"), "12.29.0", false, true, true, false},
	} {
		s := Defaults()
		s.Decisions.ToolApprovals, s.Decisions.EnvToolApprovals = true, true
		files, err := Render(s, Facts{Now: time.Unix(1796301296, 0), NpmVersions: tc.npm, Pnpm: pnpm(tc.pnpm), KeepScriptBlock: tc.keep})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range files {
			got[f.Name] = "\n" + string(f.Data) + "\n"
		}
		for _, c := range []struct {
			file, line string
			want       bool
		}{
			{NpmrcSettings, "ignore-scripts=true", tc.npmrc},
			{NpmrcSettings, "ignore-scripts=false", !tc.npmrc},
			{EtcNpmrc, "ignore-scripts=true", true},
			{UserPrefix + "npm-global", "ignore-scripts=true", true},
			{ProfileEnv, "export NPM_CONFIG_IGNORE_SCRIPTS=true", tc.env},
			{ProfileEnv, "export NPM_CONFIG_IGNORE_SCRIPTS=false", false},
			{EnvBlock, "NPM_CONFIG_IGNORE_SCRIPTS=true", tc.env},
			{UserPrefix + "pnpm-rc", "ignore-scripts=true", tc.pnpmRC},
			{UserPrefix + "pnpm-rc", "ignore-scripts=false", !tc.pnpmRC},
			{UserPrefix + "pnpm-yaml", "ignoreScripts: false", true},
			{UserPrefix + "pnpm-yaml", "ignoreScripts: true", false},
			{UserPrefix + "bun", "ignoreScripts = false", true},
		} {
			if has := strings.Contains(got[c.file], "\n"+c.line+"\n"); has != c.want {
				t.Errorf("%s: %s has %q: %v, want %v", tc.name, c.file, c.line, has, c.want)
			}
		}
		if strings.Contains(got[ZshenvBlock], "NPM_CONFIG_IGNORE_SCRIPTS") != tc.env {
			t.Errorf("%s: the zshenv block", tc.name)
		}
	}
}
