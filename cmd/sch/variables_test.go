//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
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
	stuck            string // a name that cannot be written or deleted, "*" for all
	record           func() // runs before the first change
}

var killed = errors.New("killed")

func (g *registry) Account() ([]winvars.Value, error) { return slices.Clone(g.account), g.broken }
func (g *registry) Machine() ([]winvars.Value, error) { return slices.Clone(g.machine), nil }
func (g *registry) Writable() error                   { return nil }
func (g *registry) Tell()                             { g.told++ }
func (g *registry) Flush() error                      { g.flushed++; return nil }

func (g *registry) step(name string) error {
	if g.record != nil {
		g.record()
		g.record = nil
	}
	if g.stuck == "*" || g.stuck != "" && strings.EqualFold(name, g.stuck) {
		return errors.New("access is denied")
	}
	if g.left == 0 {
		panic(killed)
	}
	g.left--
	return nil
}

func (g *registry) Set(v winvars.Value) error {
	if err := g.step(v.Name); err != nil {
		return err
	}
	if old := winvars.Find(g.account, v.Name); old != nil {
		old.Type, old.Data = v.Type, v.Data
		return nil
	}
	g.account = append(g.account, v)
	return nil
}

func (g *registry) Delete(name string) error {
	if err := g.step(name); err != nil {
		return err
	}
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
	t.Setenv("SUDO_UID", "") // the tests themselves can run through sudo
	g := &registry{account: account, machine: machine, left: -1}
	old := variableStore
	variableStore = func() winvars.Store { return g }
	t.Cleanup(func() { variableStore = old })
	return g
}

func wanted(t *testing.T, hours int, f render.Facts) []render.Variable {
	t.Helper()
	s := render.Defaults()
	s.ReleaseAgeHours, s.Decisions.CargoWait, s.Decisions.NpmIgnoreExtension = hours, true, true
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
		for stop := -1; stop < 80; stop++ {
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
	before := g.shown()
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
		"NPM_CONFIG_IGNORE_EXTENSION":             "created: ",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	// The record knows these, for verify. remove leaves them alone.
	for _, name := range []string{"NPM_CONFIG_MIN_RELEASE_AGE", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", excludesPnpm} {
		if e, ok := vs.record[name]; !ok || !e.Left || e.Prior != nil || strings.Contains(e.Value, "@own") || e.Value == "7" {
			t.Errorf("%s in the record: %+v", name, e)
		}
	}
	if len(vs.record) != 11 {
		t.Errorf("%d variables in the record", len(vs.record))
	}
	// pnpm 11.0.4 reads its names in small letters only.
	if v := winvars.Find(g.account, "pnpm_config_minimum_release_age"); v == nil || v.Name != "pnpm_config_minimum_release_age" {
		t.Errorf("the name is written %v", v)
	}
	if g.told != 1 || g.flushed != 1 {
		t.Errorf("other programs were told %d times, flushed %d times", g.told, g.flushed)
	}
	if again, _ := planVariables(g, wanted(t, 48, render.Facts{}), vs.record); again.changes() || !maps.EqualFunc(again.record, vs.record, root.VariableEntry.Equal) {
		t.Errorf("a second apply changes something: %v", outcomes(again.preview()))
	}
	rs, left := removeVariables(t.Context(), throughRecord(t, vs.record), false)
	if g.shown() != before || len(left) != 0 || len(rs) != 8 {
		t.Errorf("remove: %v, in the record %v\n%s\nwant\n%s", outcomes(rs), left, g.shown(), before)
	}
	// Where nothing in the record is of sch, remove does not even ask.
	g.broken = errors.New("cannot be read")
	if rs, left := removeVariables(t.Context(), map[string]root.VariableEntry{npmAgeName: {Value: "2", Left: true}}, false); len(rs)+len(left) != 0 {
		t.Errorf("remove touches what sch left alone: %v %v", rs, left)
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

// Windows keeps the letters of a name for all accounts, and a tool may not read
// those. Then apply does not say that the variable works.
func TestVariablesInOtherLetters(t *testing.T) {
	const cargo, pnpm = "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", "pnpm_config_minimum_release_age"
	const admin = " does not read it: a variable for all accounts has this name in other letters"
	of := winvars.Of
	for _, c := range []struct {
		name             string
		account, machine []winvars.Value
		of, says         string
	}{
		{"Cargo", nil, []winvars.Value{of(strings.ToLower(cargo), "1 hour")}, cargo, "created: Cargo" + admin},
		{"Cargo, a longer wait", nil, []winvars.Value{of(strings.ToLower(cargo), "30 days")}, cargo, "created: Cargo" + admin},
		{"Cargo, one's own", []winvars.Value{of(strings.ToLower(cargo), "30 days")}, nil, cargo, "replaced: " + inPlaceOfOwn},
		{"pnpm in capitals", nil, []winvars.Value{of(strings.ToUpper(pnpm), "10")}, pnpm, "created: pnpm before 11.0.6" + admin},
		{"pnpm in capitals, a longer wait", nil, []winvars.Value{of(strings.ToUpper(pnpm), "99999")}, pnpm, "kept: " + allIsStrict + ". But pnpm before 11.0.6" + admin},
		{"pnpm in mixed letters", nil, []winvars.Value{of("Pnpm_Config_Minimum_Release_Age", "10")}, pnpm, "created: pnpm before 12.0.0" + admin},
		{"pnpm, a longer wait of one's own", []winvars.Value{of(strings.ToUpper(pnpm), "99999")}, nil, pnpm, "kept: " + ownIsStrict + ". But pnpm before 11.0.6 does not read it in these letters"},
		{"npm reads any", nil, []winvars.Value{of("npm_config_min_release_age", "1")}, npmAgeName, "created: "},
		{"an empty one is none", nil, []winvars.Value{of(strings.ToLower(cargo), "")}, cargo, "created: "},
	} {
		g := withRegistry(t, c.account, c.machine)
		vs, err := planVariables(g, wanted(t, 48, render.Facts{}), nil)
		if err != nil {
			t.Fatal(err)
		}
		got := outcomes(vs.preview())[c.of]
		got = strings.Replace(strings.Replace(got, "would create", "created", 1), "would replace", "replaced", 1)
		if !strings.HasPrefix(got, c.says) || strings.HasSuffix(c.says, ": ") && got != c.says {
			t.Errorf("%s: %q, want %q", c.name, got, c.says)
		}
		// It says so with each apply.
		vs.write(t.Context())
		again, _ := planVariables(g, wanted(t, 48, render.Facts{}), vs.record)
		if got := outcomes(again.preview())[c.of]; strings.Contains(c.says, admin) && !strings.Contains(got, admin) || again.changes() {
			t.Errorf("%s, a second apply: %q", c.name, got)
		}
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
		has(args[0], out, variablesLabel, "would create  variable        NPM_CONFIG_ALLOW_GIT=none", "would replace variable        NPM_CONFIG_MIN_RELEASE_AGE=2: "+inPlaceOfOwn, "11 variables checked, 11 would change", sessionNote)
		if g.shown() != start || g.told != 0 {
			t.Fatalf("%s changed the variables: %s", args[0], g.shown())
		}
	}
	// The old state is in the record before the first change.
	g.record = func() {
		data, _ := tr.Read(record)
		rec, err := root.ParseRecord([]byte(data))
		if e := rec.Variables["NPM_CONFIG_MIN_RELEASE_AGE"]; err != nil || len(rec.Variables) != 11 || e.Prior == nil || e.Prior.Text() != "1" {
			t.Errorf("the record at the first change: %v %+v", err, rec.Variables)
		}
		if !tr.Exists("/var/roothome/.sch-apply-pending") {
			t.Error("no marker while the variables change")
		}
	}
	has("apply", run(0, "apply"), "created       variable        NPM_CONFIG_ALLOW_GIT=none", sessionNote)
	if g.told != 1 || len(g.account) != 12 || tr.Exists("/var/roothome/.sch-apply-pending") {
		t.Fatalf("told %d: %s", g.told, g.shown())
	}
	before := tr.Snapshot()
	has("a second apply", run(0, "apply"), "already up to date")
	tr.SameSnapshot(before)
	has("other options", run(0, "apply", "--release-age-hours", "96"), "replaced      variable        CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE=96 hours")
	// --home-only is about files alone. A note names the variables that keep a
	// shorter wait, and there is none beside a longer one or without any.
	of := func(args ...string) string {
		f, _ := parseFlags("apply", args, io.Discard, true)
		f.scopes = &sharedFiles{own: root.Record{Variables: map[string]root.VariableEntry{npmAgeName: {Value: "4"}, poetryAgeName: {Value: "4", Left: true}, "NPM_CONFIG_ALLOW_GIT": {Value: "none"}}}}
		vs, notes, refusal := f.planVariables(nil, nil, probe.Result{}, nil, nil)
		if vs != nil || refusal != nil {
			t.Error("--home-only changes variables")
		}
		return strings.Join(notes, "\n")
	}
	if got := of("--home-only", "--release-age-hours=168"); !strings.Contains(got, "go before your files: "+npmAgeName+", "+poetryAgeName+". sch apply without --home-only") {
		t.Errorf("--home-only with a longer wait: %q", got)
	}
	if got := of("--home-only", "--release-age-hours=96") + of("--home-only"); got != "" {
		t.Errorf("--home-only with the same or a shorter wait: %q", got)
	}
	has("apply without them", run(0, "apply", "--env-layer=false"), "restored      variable        NPM_CONFIG_MIN_RELEASE_AGE", "removed       variable        NPM_CONFIG_ALLOW_GIT", sessionAfter)
	if g.shown() != start {
		t.Errorf("after --env-layer=false:\n%s\nwant\n%s", g.shown(), start)
	}
	run(0, "apply")
	has("remove --dry-run", run(0, "remove", "--dry-run"), "would restore variable        NPM_CONFIG_MIN_RELEASE_AGE", "11 variables checked, 11 would change")
	has("remove", run(0, "remove"), variablesLabel, "restored      variable        NPM_CONFIG_MIN_RELEASE_AGE", "11 variables checked, 11 changed", sessionAfter)
	if g.shown() != start || tr.Exists(record) {
		t.Errorf("after remove:\n%s\nwant\n%s", g.shown(), start)
	}
	// Only a variable changes in a second apply. The record must have that.
	g.Set(winvars.Of(poetryAgeName, "30"))
	has("apply beside a longer wait", run(0, "apply"), "kept          variable        "+poetryAgeName+": "+ownIsStrict)
	g.Delete(poetryAgeName)
	has("apply after it was deleted", run(0, "apply"), "created       variable        "+poetryAgeName+"=2")
	run(0, "remove")
	if g.shown() != start || tr.Exists(record) {
		t.Errorf("after an apply that changed only a variable, remove leaves:\n%s\nwant\n%s", g.shown(), start)
	}
	// A file is refused while apply writes: the variables stay, and it says so.
	hook := betweenCheckAndWrite
	t.Cleanup(func() { betweenCheckAndWrite = hook })
	betweenCheckAndWrite = func() { tr.Dir("/var/roothome/.npmrc", 0, 0, 0o700) }
	left := func(name, out string) {
		if !strings.Contains(out, variablesLeft) || strings.Contains(out, sessionNote) || strings.Contains(out, "goes before them") || g.shown() != start {
			t.Errorf("%s: %s\n%s", name, g.shown(), out)
		}
	}
	left("a file refused at the write", run(1, "apply"))
	betweenCheckAndWrite = hook
	for _, args := range [][]string{{"preflight"}, {"apply", "--dry-run"}} {
		if out := run(1, args...); strings.Contains(out, sessionNote) {
			t.Errorf("%s speaks of new variables although apply would leave them:\n%s", args, out)
		}
	}
	run(0, "remove")
	if err := os.Remove(tr.Path("/var/roothome/.npmrc")); err != nil {
		t.Fatal(err)
	}
	g.stuck = "*"
	left("no variable can be written", run(1, "apply"))
	// If only one cannot, the others are new.
	g.stuck = npmAgeName
	if out := run(1, "apply"); !strings.Contains(out, sessionNote) || strings.Contains(out, variablesLeft) || g.shown() == start {
		t.Errorf("one variable cannot be written: %s\n%s", g.shown(), out)
	}
	g.stuck = ""
	run(0, "remove")
	// remove cannot write one of them: the record keeps its old value for the
	// next remove.
	run(0, "apply")
	g.stuck = npmAgeName
	has("a remove that cannot write", run(1, "remove"), "refused       variable        "+npmAgeName+": cannot be written: access is denied", "1 refused; 10 variables checked, 10 changed")
	g.stuck = ""
	has("the next one", run(0, "remove"), "restored      variable        "+npmAgeName)
	if g.shown() != start || tr.Exists(record) {
		t.Errorf("after a second remove:\n%s\nwant\n%s", g.shown(), start)
	}
	// The files are counted without the variables.
	files := regexp.MustCompile(`\((\d+) files checked`)
	with := files.FindString(run(0, "preflight"))
	variableStore = func() winvars.Store { return nil }
	if without := files.FindString(run(0, "preflight")); with != without || with == "" {
		t.Errorf("%q with the variables, %q without", with, without)
	}
	variableStore = func() winvars.Store { return g }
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
	tr.File("/var/roothome/other", "min-release-age=40\n", 0, 0, 0o600)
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
		{Op: plan.MergeNpmrc, Dest: "/root/other", Reason: "npm user hardening for sessions with HOME"},
	}}
	rs := []report.Result{{Outcome: "updated"}, {Outcome: "unchanged"}, {Outcome: report.Refused}, {Outcome: report.Refused}}
	want, notes := besideOwnFiles(r, &plan.Executor{Policy: trust.RootCaller()}, p, rs, wanted(t, 48, render.Facts{}))
	got := map[string]string{}
	for _, v := range want {
		got[v.Name] = v.Value
	}
	names := slices.Sorted(maps.Keys(got))
	if got[npmAgeName] != "40" || got[poetryAgeName] != "14" || got["COMPOSER_POLICY_COOLDOWN_PERIOD"] != "172800" || strings.Contains(fmt.Sprint(names), "CARGO_") {
		t.Errorf("%v", got)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "Cargo gets no variables") || !strings.Contains(notes[0], "/root/cargo.toml") {
		t.Errorf("notes %q", notes)
	}
	// Where sch reads nothing, it says so, except beside a value of one's own.
	here := probe.Places{Pnpm: "/C/l/pnpm/config", Poetry: "/C/r/pypoetry", Composer: "/C/r/Composer"}
	record := map[string]root.VariableEntry{npmAgeName: {Value: "2"}, pnpmAgeName: {Value: "2880", Left: true}, cargoAgeName: {Value: "48 hours"}, poetryAgeName: {Value: "2"}, composerAge: {Value: "172800"}}
	places := here
	places.Far, places.HomeAway = []string{"CARGO_HOME", "GRADLE_USER_HOME", "XDG_CONFIG_HOME"}, `\\server\home`
	appdata := here
	appdata.Composer, appdata.Poetry, appdata.Pnpm = "", "", ""
	away := appdata
	away.Far = []string{"COMPOSER_HOME", "XDG_CONFIG_HOME"}
	for _, tc := range []struct {
		pr   probe.Result
		left bool // the pnpm variable is the person's own
		want []string
	}{
		{probe.Result{Places: places}, true, []string{"CARGO_HOME leads. The variable " + cargoAgeName + " = 48 hours goes", "HOME leads. The variable " + npmAgeName + " = 2 goes"}},
		{probe.Result{Places: here}, true, nil},
		{probe.Result{Places: appdata}, false, []string{"APPDATA leads. The variable " + composerAge, "APPDATA leads. The variable " + poetryAgeName, "LOCALAPPDATA leads. The variable " + pnpmAgeName}},
		{probe.Result{Places: appdata, ComposerHome: "/C/c", XDGConfigHome: "/C/x"}, false, []string{"APPDATA leads. The variable " + poetryAgeName}},
		{probe.Result{Places: away}, false, []string{"COMPOSER_HOME leads. The variable " + composerAge, "APPDATA leads. The variable " + poetryAgeName, "XDG_CONFIG_HOME leads. The variable " + pnpmAgeName}},
	} {
		record[pnpmAgeName] = root.VariableEntry{Value: "2880", Left: tc.left}
		notes := unreadWaits(tc.pr, record)
		if len(notes) != len(tc.want) {
			t.Errorf("notes %q, want %q", notes, tc.want)
			continue
		}
		for i, want := range tc.want {
			if !strings.Contains(notes[i], "where "+want) {
				t.Errorf("%q, want %q", notes[i], want)
			}
		}
	}
}
