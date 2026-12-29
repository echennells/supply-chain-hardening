package verify

import (
	"errors"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

type storedVars struct {
	winvars.Store
	account, machine []winvars.Value
	err              error
}

func (s storedVars) Account() ([]winvars.Value, error) { return s.account, s.err }
func (s storedVars) Machine() ([]winvars.Value, error) { return s.machine, nil }

// inCapitals is what probe.UserEnv makes of a session on Windows.
func inCapitals(names map[string]string) map[string]string {
	env := map[string]string{}
	for k, v := range names {
		if !hasPrefixFold(k, "npm_") && !hasPrefixFold(k, "pnpm_") {
			k = strings.ToUpper(k)
		}
		env[k] = v
	}
	return env
}

// The row says what this session has and what a new one gets, and no value.
func TestAccountVariablesRow(t *testing.T) {
	const age, pnpm, block, cargo, poetry = "NPM_CONFIG_MIN_RELEASE_AGE", "pnpm_config_minimum_release_age", "COMPOSER_POLICY_COOLDOWN_BLOCK", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "POETRY_SOLVER_MIN_RELEASE_AGE"
	rec := map[string]root.VariableEntry{age: {Value: "2", Earlier: "1"}, pnpm: {Value: "2880"}, block: {Value: "1"}}
	// left: the same, but the person or all accounts had them.
	left := map[string]root.VariableEntry{age: {Value: "2", Left: true}, pnpm: {Value: "2880", Left: true}, block: {Value: "1", Left: true}}
	withCargo := map[string]root.VariableEntry{cargo: {Value: "48 hours"}, age: {Value: "2"}}
	withPoetry := map[string]root.VariableEntry{poetry: {Value: "2"}, age: {Value: "2"}}
	withList := map[string]root.VariableEntry{pnpmExcludeEnv: {Value: "[]", Left: true}, age: {Value: "2"}}
	of := winvars.Of
	good := []winvars.Value{of(age, "2"), of(pnpm, "2880"), of(block, "1")}
	all := map[string]string{age: "2", pnpm: "2880", block: "1"}
	with := func(name, value string) map[string]string {
		m := map[string]string{}
		for k, v := range all {
			m[k] = v
		}
		if delete(m, name); value != "" {
			m[name] = value
		}
		return m
	}
	for _, c := range []struct {
		name             string
		rec              map[string]root.VariableEntry
		env              map[string]string
		store            storedVars
		status           string
		says, saysNoneOf string
		ok, named        string
		version          string // of pnpm
		found            bool   // but it did not say its version
	}{
		{name: "all", rec: rec, env: all, store: storedVars{account: good}, status: StatusOK, says: "all 3 variables", ok: age},
		{name: "a terminal from before", rec: rec, env: map[string]string{"PATH": "x"}, store: storedVars{account: good}, status: StatusGAP, says: "Open a new terminal", saysNoneOf: "sch apply sets"},
		{name: "removed by hand", rec: rec, env: map[string]string{}, store: storedVars{}, status: StatusGAP, says: "sch apply sets them again", saysNoneOf: "Open a new terminal"},
		{name: "one missing", rec: rec, env: with(pnpm, ""), store: storedVars{account: good}, status: StatusWEAK, says: "lacks " + pnpm},
		{name: "one from an earlier apply", rec: rec, env: with(age, "1"), store: storedVars{account: good}, status: StatusWEAK, says: "from an earlier sch apply. Open a new terminal", named: age},
		{name: "a stricter one", rec: rec, env: with(age, "4242"), store: storedVars{account: good}, status: StatusOK, says: "at least as strict", ok: age},
		{name: "a weaker one", rec: rec, env: with(age, "0"), store: storedVars{account: good}, status: StatusWEAK, says: "another value for " + age, saysNoneOf: "Open a new", named: age},
		{name: "one that cannot be compared", rec: rec, env: with(block, "secret"), store: storedVars{account: good}, status: StatusWEAK, says: "another value for " + block, named: block},
		{name: "names in another case", rec: rec, env: map[string]string{strings.ToLower(age): "2", strings.ToUpper(pnpm): "2880", block: "1"}, store: storedVars{account: good}, status: StatusOK, says: "all 3"},
		{name: "Cargo reads capitals only", rec: withCargo, env: map[string]string{strings.ToLower(cargo): "48 hours", age: "2"},
			store: storedVars{account: []winvars.Value{of(cargo, "48 hours"), of(age, "2")}}, status: StatusWEAK, says: "lacks " + cargo + ". Open a new"},
		{name: "for all accounts in small letters", rec: withCargo, env: map[string]string{strings.ToLower(cargo): "48 hours", age: "2"},
			store:  storedVars{account: []winvars.Value{of(cargo, "48 hours"), of(age, "2")}, machine: []winvars.Value{of(strings.ToLower(cargo), "1 hour")}},
			status: StatusWEAK, says: "has " + cargo + " in other letters", saysNoneOf: "Open a new"},
		{name: "a weaker one beside it that Cargo does not read", rec: withCargo, env: map[string]string{strings.ToLower(cargo): "0", cargo: "48 hours", age: "2"},
			store: storedVars{account: []winvars.Value{of(cargo, "48 hours"), of(age, "2")}}, status: StatusOK, says: "all 2", ok: cargo},
		{name: "a weaker one beside it", rec: withPoetry, env: map[string]string{strings.ToLower(poetry): "0", poetry: "2", age: "2"},
			store: storedVars{account: []winvars.Value{of(poetry, "2"), of(age, "2")}}, status: StatusWEAK, says: "another value for " + strings.ToLower(poetry), named: poetry},
		{name: "pnpm in capitals, 11.0.5", version: "11.0.5", rec: rec, env: map[string]string{age: "2", strings.ToUpper(pnpm): "2880", block: "1"},
			store: storedVars{account: good, machine: []winvars.Value{of(strings.ToUpper(pnpm), "10")}}, status: StatusWEAK, says: "has " + pnpm + " in other letters"},
		{name: "pnpm in capitals, no version", found: true, rec: rec, env: map[string]string{age: "2", strings.ToUpper(pnpm): "2880", block: "1"},
			store: storedVars{account: good, machine: []winvars.Value{of(strings.ToUpper(pnpm), "10")}}, status: StatusWEAK, says: "in other letters. These are not read by pnpm before 11.0.6. An"},
		{name: "pnpm in capitals, no pnpm", rec: rec, env: map[string]string{age: "2", strings.ToUpper(pnpm): "2880", block: "1"},
			store: storedVars{account: good, machine: []winvars.Value{of(strings.ToUpper(pnpm), "10")}}, status: StatusOK, says: "all 3"},
		{name: "no version, the usual letters", found: true, rec: rec, env: all, store: storedVars{account: good}, status: StatusOK, says: "all 3"},
		{name: "pnpm in capitals, 11.0.6", version: "11.0.6", rec: rec, env: map[string]string{age: "2", strings.ToUpper(pnpm): "2880", block: "1"},
			store: storedVars{account: good, machine: []winvars.Value{of(strings.ToUpper(pnpm), "10")}}, status: StatusOK, says: "all 3"},
		{name: "pnpm in mixed letters, 11.29.1", version: "11.29.1", rec: rec, env: map[string]string{age: "2", "Pnpm_Config_Minimum_Release_Age": "2880", block: "1"},
			store: storedVars{account: good, machine: []winvars.Value{of("Pnpm_Config_Minimum_Release_Age", "10")}}, status: StatusWEAK, says: "has " + pnpm + " in other letters"},
		{name: "pnpm in mixed letters, 12.0.0", version: "12.0.0", rec: rec, env: map[string]string{age: "2", "Pnpm_Config_Minimum_Release_Age": "2880", block: "1"},
			store: storedVars{account: good, machine: []winvars.Value{of("Pnpm_Config_Minimum_Release_Age", "10")}}, status: StatusOK, says: "all 3"},
		{name: "left alone", rec: left, env: with(age, "7"), store: storedVars{account: []winvars.Value{of(age, "7"), good[1], good[2]}}, status: StatusOK, says: "at least as strict", ok: age},
		{name: "left alone, then deleted", rec: left, env: with(age, ""), store: storedVars{account: good[1:]}, status: StatusWEAK, says: "lacks " + age + ", and so does a new terminal", saysNoneOf: "Open a new"},
		{name: "left alone, then deleted, in a terminal from before", rec: left, env: with(age, "7"), store: storedVars{account: good[1:]}, status: StatusWEAK, says: "terminal does not get " + age, saysNoneOf: "at least as strict", ok: age},
		{name: "left alone, then weaker", rec: left, env: with(age, "0"), store: storedVars{account: []winvars.Value{of(age, "0"), good[1], good[2]}}, status: StatusWEAK, says: "another value for " + age, named: age},
		{name: "all for all accounts", rec: left, env: all, store: storedVars{machine: good}, status: StatusOK, says: "all 3"},
		{name: "all for all accounts, a terminal from before", rec: left, env: map[string]string{"PATH": "x"}, store: storedVars{machine: good}, status: StatusGAP, says: "Open a new terminal"},
		{name: "a list of one's own", rec: withList, env: map[string]string{pnpmExcludeEnv: `["secret"]`, age: "2"},
			store: storedVars{account: []winvars.Value{of(pnpmExcludeEnv, `["secret"]`), of(age, "2")}}, status: StatusOK, says: "a list of your own"},
		{name: "another list than sch set", rec: map[string]root.VariableEntry{pnpmExcludeEnv: {Value: "[]"}, age: {Value: "2"}}, env: map[string]string{pnpmExcludeEnv: `["secret"]`, age: "2"},
			store: storedVars{account: []winvars.Value{of(pnpmExcludeEnv, `[]`), of(age, "2")}}, status: StatusWEAK, says: "another value for " + pnpmExcludeEnv, named: pnpmExcludeEnv},
		{name: "changed since, not yet here", rec: rec, env: all, store: storedVars{account: []winvars.Value{of(age, "0"), good[1], good[2]}}, status: StatusWEAK, says: "terminal does not get " + age},
		{name: "changed to a stricter one", rec: rec, env: all, store: storedVars{account: []winvars.Value{of(age, "9"), good[1], good[2]}}, status: StatusOK, says: "all 3"},
		{name: "deleted, but there for all accounts", rec: rec, env: all, store: storedVars{account: good[1:], machine: []winvars.Value{of(age, "3")}}, status: StatusOK, says: "all 3"},
		{name: "the account's goes before", rec: rec, env: all, store: storedVars{account: []winvars.Value{of(age, "0"), good[1], good[2]}, machine: good}, status: StatusWEAK, says: "terminal does not get " + age},
		{name: "cannot be read", rec: rec, env: all, store: storedVars{err: errors.New("no")}, status: StatusOK, says: "says nothing about a new terminal"},
		{name: "none set", env: all, store: storedVars{account: good}, status: StatusWEAK, says: "sch has set no variables"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep := Report{}
			x := &runCtx{opts: Options{Variables: c.store}, env: inCapitals(c.env), names: c.env, intent: &root.Intent{EnvLayer: true}, userRec: root.Record{Variables: c.rec},
				envOK: map[string]bool{}, envNamed: map[string]bool{}, report: &rep}
			if c.version != "" {
				x.pnpmVer = policy.MustVersion(c.version)
			}
			if c.found {
				x.d66 = map[string]string{"pnpm": "others can change its folder"}
			}
			x.weakestSpellings()
			x.checkAccountVariables()
			row := rep.Rows[0]
			if row.Status != c.status || !strings.Contains(row.Detail, c.says) || c.saysNoneOf != "" && strings.Contains(row.Detail, c.saysNoneOf) {
				t.Errorf("%s %s", row.Status, row.Detail)
			}
			if strings.Contains(row.Detail, "secret") || strings.Contains(row.Detail, "4242") {
				t.Errorf("prints a value: %s", row.Detail)
			}
			if c.ok != "" && !x.envOK[c.ok] || c.named != "" && !x.envNamed[c.named] {
				t.Errorf("judged %v, named %v", x.envOK, x.envNamed)
			}
		})
	}
	// --home-only after a full apply leaves the variables as they are.
	home := Report{}
	x := &runCtx{opts: Options{Variables: storedVars{account: good}}, env: all, names: all, intent: &root.Intent{HomeOnly: true}, userRec: root.Record{Variables: rec},
		envOK: map[string]bool{}, envNamed: map[string]bool{}, report: &home}
	x.checkAccountVariables()
	if row := home.Rows[0]; row.Status != StatusOK {
		t.Errorf("--home-only: %s %s", row.Status, row.Detail)
	}
	rep := Report{}
	x = &runCtx{intent: &root.Intent{}, report: &rep}
	x.checkAccountVariables()
	if row := rep.Rows[0]; row.Status != StatusNA || !strings.Contains(row.Detail, "--env-layer=false") {
		t.Errorf("%s %s", row.Status, row.Detail)
	}
}

// Where a session has two spellings of a name, the rows of the tools judge the
// weaker value, and none that the tool does not read.
func TestWeakestSpellings(t *testing.T) {
	const poetry, cargo, deny, block = "POETRY_SOLVER_MIN_RELEASE_AGE", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", "COMPOSER_POLICY_COOLDOWN_BLOCK"
	for _, c := range []struct {
		name  string
		names map[string]string
		want  string // "" for none
	}{
		{poetry, map[string]string{poetry: "2", strings.ToLower(poetry): "0"}, "0"},
		{poetry, map[string]string{poetry: "0", strings.ToLower(poetry): "2"}, "0"},
		{poetry, map[string]string{poetry: "2", strings.ToLower(poetry): "x"}, "x"},
		{poetry, map[string]string{poetry: "x", strings.ToLower(poetry): "2"}, "x"},
		{poetry, map[string]string{poetry: "2", strings.ToLower(poetry): ""}, "2"},
		{poetry, map[string]string{strings.ToLower(poetry): "2"}, "2"},
		{block, map[string]string{block: "1", strings.ToLower(block): "0"}, "0"},
		{block, map[string]string{block: "0", strings.ToLower(block): "1"}, "0"},
		{cargo, map[string]string{cargo: "48 hours", strings.ToLower(cargo): "0"}, "48 hours"},
		{cargo, map[string]string{strings.ToLower(cargo): "48 hours"}, ""},
		{deny, map[string]string{strings.ToLower(deny): "allow"}, ""},
	} {
		x := &runCtx{env: inCapitals(c.names), names: c.names}
		x.weakestSpellings()
		if got := x.env[c.name]; got != c.want {
			t.Errorf("%v: %q, want %q", c.names, got, c.want)
		}
	}
}
