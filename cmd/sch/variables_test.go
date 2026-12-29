//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

// registry is what Windows does with the variables of an account: a name is
// found in any case, and one that is there keeps its case.
type registry struct {
	account, machine []winvars.Value
	left             int // changes until the run is cut short, -1 for never
	told, flushed    int
	broken           error
	record           func() // runs before the first change
}

var killed = errors.New("killed")

func (g *registry) Account() ([]winvars.Value, error) { return slices.Clone(g.account), g.broken }
func (g *registry) Machine() ([]winvars.Value, error) { return slices.Clone(g.machine), nil }
func (g *registry) Writable() error                   { return nil }
func (g *registry) Tell()                             { g.told++ }
func (g *registry) Flush() error                      { g.flushed++; return nil }

func (g *registry) step() {
	if g.record != nil {
		g.record()
		g.record = nil
	}
	if g.left == 0 {
		panic(killed)
	}
	g.left--
}

func (g *registry) Set(v winvars.Value) error {
	g.step()
	if old := winvars.Find(g.account, v.Name); old != nil {
		old.Type, old.Data = v.Type, v.Data
		return nil
	}
	g.account = append(g.account, v)
	return nil
}

func (g *registry) Delete(name string) error {
	g.step()
	g.account = slices.DeleteFunc(g.account, func(v winvars.Value) bool { return strings.EqualFold(v.Name, name) })
	return nil
}

// shown is the state in an order of its own.
func (g *registry) shown() string {
	var lines []string
	for _, v := range g.account {
		lines = append(lines, fmt.Sprintf("%s %d %q", v.Name, v.Type, v.Data))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func withRegistry(t *testing.T, account, machine []winvars.Value) *registry {
	t.Helper()
	g := &registry{account: account, machine: machine, left: -1}
	old := variableStore
	variableStore = func() winvars.Store { return g }
	t.Cleanup(func() { variableStore = old })
	return g
}

func wanted(t *testing.T, hours int, f render.Facts) []render.Variable {
	t.Helper()
	s := render.Defaults()
	s.ReleaseAgeHours, s.Decisions.CargoWait = hours, true
	f.Now = nowUTC()
	vars, err := render.AccountVariables(s, f)
	if err != nil {
		t.Fatal(err)
	}
	return vars
}

func expand(name, text string) winvars.Value {
	v := winvars.Of(name, text)
	v.Type = winvars.Expand
	return v
}

// The states that an account can be in before the first apply.
func priorStates() map[string][]winvars.Value {
	path := expand("Path", `%USERPROFILE%\bin`)
	return map[string][]winvars.Value{
		"nothing":  {path},
		"weaker":   {path, winvars.Of("NPM_CONFIG_MIN_RELEASE_AGE", "1"), winvars.Of("COMPOSER_POLICY_COOLDOWN_BLOCK", "0")},
		"expanded": {path, expand("POETRY_SOLVER_MIN_RELEASE_AGE", "%DAYS%")},
		"stricter": {path, winvars.Of("NPM_CONFIG_MIN_RELEASE_AGE", "30"), winvars.Of("CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "30 days")},
		"the same": {path, winvars.Of("NPM_CONFIG_MIN_RELEASE_AGE", "2"), expand("COMPOSER_POLICY_COOLDOWN_BLOCK", "1")},
		"other case": {path, winvars.Of("PNPM_CONFIG_MINIMUM_RELEASE_AGE", "5"), winvars.Of("Pnpm_Config_Minimum_Release_Age_Strict", "true"),
			winvars.Of("npm_config_min_release_age", "1")},
		"no plain text": {path, {Name: "NPM_CONFIG_ALLOW_GIT", Type: winvars.Text, Data: []byte{'a', 0, 'b'}}, {Name: "POETRY_SOLVER_MIN_RELEASE_AGE", Type: 4, Data: []byte{7, 0, 0, 0}},
			{Name: "COMPOSER_POLICY_COOLDOWN_PERIOD", Type: winvars.Text, Data: []byte{}}, {Name: "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE", Type: winvars.Text, Data: []byte{'x', 0, 0, 0, 'y', 0, 0, 0}}},
	}
}

// throughRecord is what a later run reads of the record.
func throughRecord(t *testing.T, vars map[string]root.VariableEntry) map[string]root.VariableEntry {
	t.Helper()
	data, err := encodeUserRecord(root.Record{Schema: root.UserRecordSchema, Files: map[string]root.RecordEntry{}, Variables: vars})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := root.ParseRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Variables
}

// Whatever was there is there again after remove: byte for byte, with its
// type and the case of its name. That holds also if one of the applies, or
// the remove itself, was killed at any point.
func TestVariablesComeBackExactly(t *testing.T) {
	old := policy.Version{11, 5, 2} // warns about min-release-age
	runs := [][]render.Variable{
		wanted(t, 48, render.Facts{}),
		wanted(t, 48, render.Facts{}),
		wanted(t, 96, render.Facts{}),
		wanted(t, 24, render.Facts{NpmVersions: []policy.Version{old}}),
		nil, // --env-layer=false
		wanted(t, 48, render.Facts{}),
	}
	for name, before := range priorStates() {
		for stop := -1; stop < 70; stop++ {
			g := withRegistry(t, slices.Clone(before), nil)
			start := g.shown()
			g.left = stop
			record, runDone := map[string]root.VariableEntry(nil), true
			guarded := func(f func()) (finished bool) {
				defer func() {
					if x := recover(); x != nil && x != killed {
						panic(x)
					} else if x != nil {
						g.left = -1 // one stop in each sequence
					}
				}()
				f()
				return true
			}
			for i, want := range runs {
				vs, err := planVariables(g, want, record)
				if err != nil {
					t.Fatal(err)
				}
				record = throughRecord(t, vs.record)
				runDone = guarded(func() { vs.write(t.Context()) }) && runDone
				for _, v := range want {
					if now := winvars.Find(g.account, v.Name); runDone && (now == nil || now.Text() != v.Value && !strings.Contains("30 days", now.Text())) {
						t.Fatalf("%s, run %d: %s is not set: %s", name, i, v.Name, g.shown())
					}
				}
			}
			var left map[string]root.VariableEntry
			if !guarded(func() { _, left = removeVariables(t.Context(), record, false) }) {
				_, left = removeVariables(t.Context(), record, false)
			}
			if got := g.shown(); got != start || len(left) > 0 {
				t.Fatalf("%s, killed at change %d: not as it was before.\nbefore:\n%s\nafter:\n%s\nin the record: %v", name, stop, start, got, left)
			}
		}
	}
}

func outcomes(rs []report.Result) map[string]string {
	m := map[string]string{}
	for _, r := range rs {
		name, _, _ := strings.Cut(r.Dest, "=")
		m[name] = r.Outcome + ": " + r.Detail
	}
	return m
}

// A value of the person stays where it is at least as strict; anything else is
// replaced, and the output says so.
func TestVariablesBesideOnesOwn(t *testing.T) {
	account := []winvars.Value{winvars.Of("npm_config_min_release_age", "7"), winvars.Of("POETRY_SOLVER_MIN_RELEASE_AGE", "0"),
		winvars.Of("COMPOSER_POLICY_COOLDOWN_PERIOD", ""), winvars.Of("pnpm_config_minimum_release_age_exclude", `["@own/*"]`),
		winvars.Of("PNPM_Config_Minimum_Release_Age", "2880"), winvars.Of("cargo_resolver_incompatible_publish_age", "deny")}
	machine := []winvars.Value{winvars.Of("CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "30 days"), winvars.Of("POETRY_SOLVER_MIN_RELEASE_AGE", "9"),
		winvars.Of("pnpm_config_minimum_release_age", "10"), winvars.Of("COMPOSER_POLICY_COOLDOWN_PERIOD", "999999")}
	g := withRegistry(t, account, machine)
	vs, err := planVariables(g, wanted(t, 48, render.Facts{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	rs := vs.write(t.Context())
	got := outcomes(rs)
	for name, want := range map[string]string{
		"NPM_CONFIG_MIN_RELEASE_AGE":              "kept: " + ownIsStrict,
		"POETRY_SOLVER_MIN_RELEASE_AGE":           "replaced: " + inPlaceOfOwn,
		"COMPOSER_POLICY_COOLDOWN_PERIOD":         "replaced: ", // an empty one is no variable, and hides the one for all accounts
		"CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE":   "kept: " + allIsStrict,
		"pnpm_config_minimum_release_age":         "replaced: ", // for the case of its name
		"pnpm_config_minimum_release_age_exclude": "kept: " + ownList,
		"CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE": "replaced: ", // Cargo reads capitals only
		"NPM_CONFIG_ALLOW_GIT":                    "created: ",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	for _, name := range []string{"NPM_CONFIG_MIN_RELEASE_AGE", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", excludesPnpm} {
		if _, ok := vs.record[name]; ok {
			t.Errorf("%s is in the record, so remove would touch it", name)
		}
	}
	// pnpm 11.0.4 reads its names in small letters only.
	if v := winvars.Find(g.account, "pnpm_config_minimum_release_age"); v == nil || v.Name != "pnpm_config_minimum_release_age" {
		t.Errorf("the name is written %v", v)
	}
	if g.told != 1 || g.flushed != 1 {
		t.Errorf("other programs were told %d times, flushed %d times", g.told, g.flushed)
	}
	if again, _ := planVariables(g, wanted(t, 48, render.Facts{}), vs.record); again.changes() {
		t.Errorf("a second apply changes something: %v", outcomes(again.preview()))
	}

	// All accounts get a longer wait later: the account's must not hide it.
	g = withRegistry(t, nil, nil)
	vs, _ = planVariables(g, wanted(t, 48, render.Facts{}), nil)
	vs.write(t.Context())
	g.machine = []winvars.Value{winvars.Of("pnpm_config_minimum_release_age", "99999"), winvars.Of("COMPOSER_POLICY_COOLDOWN_BLOCK", "1")}
	vs, _ = planVariables(g, wanted(t, 48, render.Facts{}), vs.record)
	got = outcomes(vs.write(t.Context()))
	if got["pnpm_config_minimum_release_age"] != "removed: "+allIsStrict || got["COMPOSER_POLICY_COOLDOWN_BLOCK"] != "unchanged: " {
		t.Errorf("a longer wait for all accounts: %v", got)
	}
}

// What the person changed since stays, and the output says so without the value.
func TestVariablesChangedSince(t *testing.T) {
	g := withRegistry(t, []winvars.Value{winvars.Of("POETRY_SOLVER_MIN_RELEASE_AGE", "1")}, nil)
	vs, _ := planVariables(g, wanted(t, 48, render.Facts{}), nil)
	vs.write(t.Context())
	g.Set(winvars.Of("POETRY_SOLVER_MIN_RELEASE_AGE", "secret"))
	g.Set(winvars.Of("NPM_CONFIG_MIN_RELEASE_AGE", "14"))
	g.Delete("NPM_CONFIG_ALLOW_GIT")
	rs, left := removeVariables(t.Context(), vs.record, false)
	got := outcomes(rs)
	if len(left) != 0 || got["POETRY_SOLVER_MIN_RELEASE_AGE"] != "kept: "+changedSince+priorNotBack || got["NPM_CONFIG_MIN_RELEASE_AGE"] != "kept: "+changedSince || got["NPM_CONFIG_ALLOW_GIT"] != "unchanged: "+asBefore {
		t.Errorf("left %v, results %v", left, got)
	}
	if want := "NPM_CONFIG_MIN_RELEASE_AGE 1 \"1\\x004\\x00\\x00\\x00\"\nPOETRY_SOLVER_MIN_RELEASE_AGE 1 " + fmt.Sprintf("%q", winvars.Of("", "secret").Data); g.shown() != want {
		t.Errorf("left:\n%s\nwant:\n%s", g.shown(), want)
	}
	if strings.Contains(fmt.Sprint(rs), "secret") {
		t.Error("a value is printed")
	}
}

// The commands, with the account's variables in place of root's login script.
func TestVariablesApplyAndRemove(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	own := []winvars.Value{winvars.Of("NPM_CONFIG_MIN_RELEASE_AGE", "1"), expand("TEMP", "%USERPROFILE%")}
	g := withRegistry(t, slices.Clone(own), nil)
	start := g.shown()
	record := "/var/roothome/.config/supply-chain-hardening/record.json"
	run := func(code int, args ...string) string {
		t.Helper()
		got, out, errs := runSch("", append([]string{"sch"}, args...)...)
		if got != code {
			t.Fatalf("%q: exit %d, want %d\n%s%s", args, got, code, out, errs)
		}
		return out
	}
	has := func(what, out string, texts ...string) {
		t.Helper()
		for _, text := range texts {
			if !strings.Contains(out, text) {
				t.Errorf("%s does not say %q:\n%s", what, text, out)
			}
		}
	}
	for _, args := range [][]string{{"preflight"}, {"apply", "--dry-run"}} {
		out := run(0, args...)
		has(args[0], out, variablesLabel, "would create  variable        NPM_CONFIG_ALLOW_GIT=none", "would replace variable        NPM_CONFIG_MIN_RELEASE_AGE=2: "+inPlaceOfOwn, "10 variables checked, 10 would change", sessionNote)
		if g.shown() != start || g.told != 0 {
			t.Fatalf("%s changed the variables: %s", args[0], g.shown())
		}
	}
	// The old state is in the record before the first change.
	g.record = func() {
		data, _ := tr.Read(record)
		rec, err := root.ParseRecord([]byte(data))
		if e := rec.Variables["NPM_CONFIG_MIN_RELEASE_AGE"]; err != nil || len(rec.Variables) != 10 || e.Prior == nil || e.Prior.Text() != "1" {
			t.Errorf("the record at the first change: %v %+v", err, rec.Variables)
		}
		if !tr.Exists("/var/roothome/.sch-apply-pending") {
			t.Error("no marker while the variables change")
		}
	}
	has("apply", run(0, "apply"), "created       variable        NPM_CONFIG_ALLOW_GIT=none", sessionNote)
	if g.told != 1 || len(g.account) != 11 || tr.Exists("/var/roothome/.sch-apply-pending") {
		t.Fatalf("told %d: %s", g.told, g.shown())
	}
	before := tr.Snapshot()
	has("a second apply", run(0, "apply"), "already up to date")
	tr.SameSnapshot(before)
	has("other options", run(0, "apply", "--release-age-hours", "96"), "replaced      variable        CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE=96 hours")
	if vs, _, refusal := (flags{homeOnly: true, scopes: &sharedFiles{}}).planVariables(nil, nil, probe.Result{}, nil, nil); vs != nil || refusal != nil {
		t.Error("--home-only is about files alone")
	}
	has("apply without them", run(0, "apply", "--env-layer=false"), "restored      variable        NPM_CONFIG_MIN_RELEASE_AGE", "removed       variable        NPM_CONFIG_ALLOW_GIT", sessionAfter)
	if g.shown() != start {
		t.Errorf("after --env-layer=false:\n%s\nwant\n%s", g.shown(), start)
	}
	run(0, "apply")
	has("remove --dry-run", run(0, "remove", "--dry-run"), "would restore variable        NPM_CONFIG_MIN_RELEASE_AGE", "10 variables checked, 10 would change")
	has("remove", run(0, "remove"), variablesLabel, "restored      variable        NPM_CONFIG_MIN_RELEASE_AGE", "10 variables checked, 10 changed", sessionAfter)
	if g.shown() != start || tr.Exists(record) {
		t.Errorf("after remove:\n%s\nwant\n%s", g.shown(), start)
	}
	// A registry that cannot be read stops the run before it changes a file.
	g.broken = errors.New("cannot be read")
	before = tr.Snapshot()
	has("a broken registry", run(1, "apply"), "refused       variable        HKEY_CURRENT_USER: cannot be read"+withoutLayer)
	tr.SameSnapshot(before)
	run(0, "apply", "--env-layer=false")
}

// A variable goes before the person's own files too, so it must not shorten a
// longer wait that sch leaves there.
func TestVariablesBesideOwnFiles(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.File("/var/roothome/npmrc", "min-release-age=30\nmin-release-age-exclude[]=9\n", 0, 0, 0o600)
	tr.File("/var/roothome/config.toml", "[solver]\nmin-release-age = 14\n", 0, 0, 0o600)
	tr.File("/var/roothome/cargo.toml", "[registry]\nglobal-min-publish-age = \"9 days\"\n", 0, 0, 0o600)
	tr.File("/var/roothome/composer.json", "{}\n", 0, 0, 0o600)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := &plan.Plan{Steps: []plan.Step{
		{Op: plan.MergeNpmrc, Dest: "/root/npmrc"},
		{Op: plan.WriteFile, Dest: "/root/config.toml", CreateOnly: true, Reason: "poetry age gate"},
		{Op: plan.WriteFile, Dest: "/root/cargo.toml", Reason: "cargo hardening"},
		{Op: plan.WriteFile, Dest: "/root/composer.json", Reason: "composer hardening"},
	}}
	rs := []report.Result{{Outcome: "updated"}, {Outcome: "unchanged"}, {Outcome: report.Refused}, {Outcome: report.Refused}}
	want, notes := besideOwnFiles(r, &plan.Executor{Policy: trust.RootCaller()}, p, rs, wanted(t, 48, render.Facts{}))
	got := map[string]string{}
	for _, v := range want {
		got[v.Name] = v.Value
	}
	names := slices.Sorted(maps.Keys(got))
	if got[npmAgeName] != "30" || got[poetryAgeName] != "14" || got["COMPOSER_POLICY_COOLDOWN_PERIOD"] != "172800" || strings.Contains(fmt.Sprint(names), "CARGO_") {
		t.Errorf("%v", got)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "Cargo gets no variables") || !strings.Contains(notes[0], "/root/cargo.toml") {
		t.Errorf("notes %q", notes)
	}
}
