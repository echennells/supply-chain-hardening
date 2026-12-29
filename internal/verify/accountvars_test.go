package verify

import (
	"errors"
	"strings"
	"testing"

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

// The row says what this session has and what a new one gets, and no value.
func TestAccountVariablesRow(t *testing.T) {
	const age, pnpm, block, cargo = "NPM_CONFIG_MIN_RELEASE_AGE", "pnpm_config_minimum_release_age", "COMPOSER_POLICY_COOLDOWN_BLOCK", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"
	rec := map[string]root.VariableEntry{age: {Value: "2", Earlier: "1"}, pnpm: {Value: "2880"}, block: {Value: "1"}}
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
		{name: "Cargo reads capitals only", rec: map[string]root.VariableEntry{cargo: {Value: "48 hours"}, age: {Value: "2"}}, env: map[string]string{strings.ToLower(cargo): "48 hours", age: "2"},
			store: storedVars{account: []winvars.Value{of(cargo, "48 hours"), of(age, "2")}}, status: StatusWEAK, says: "lacks " + cargo},
		{name: "changed since, not yet here", rec: rec, env: all, store: storedVars{account: []winvars.Value{of(age, "0"), good[1], good[2]}}, status: StatusWEAK, says: "terminal does not get " + age},
		{name: "changed to a stricter one", rec: rec, env: all, store: storedVars{account: []winvars.Value{of(age, "9"), good[1], good[2]}}, status: StatusOK, says: "all 3"},
		{name: "deleted, but there for all accounts", rec: rec, env: all, store: storedVars{account: good[1:], machine: []winvars.Value{of(age, "3")}}, status: StatusOK, says: "all 3"},
		{name: "the account's goes before", rec: rec, env: all, store: storedVars{account: []winvars.Value{of(age, "0"), good[1], good[2]}, machine: good}, status: StatusWEAK, says: "terminal does not get " + age},
		{name: "cannot be read", rec: rec, env: all, store: storedVars{err: errors.New("no")}, status: StatusOK, says: "says nothing about a new terminal"},
		{name: "none set", env: all, store: storedVars{account: good}, status: StatusWEAK, says: "sch has set no variables"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep := Report{}
			x := &runCtx{opts: Options{Variables: c.store}, env: c.env, intent: &root.Intent{EnvLayer: true}, userRec: root.Record{Variables: c.rec},
				envOK: map[string]bool{}, envNamed: map[string]bool{}, report: &rep}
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
	x := &runCtx{opts: Options{Variables: storedVars{account: good}}, env: all, intent: &root.Intent{HomeOnly: true}, userRec: root.Record{Variables: rec},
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
