//go:build linux || darwin || windows

package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

// The variables of the account (Windows). On Linux and macOS root writes them
// for all accounts; there variableStore gives nil, and nothing here runs.
var variableStore = winvars.Open

const (
	opVariable     = "variable"
	variablesLabel = "== variables of your account"
	withoutLayer   = "; sch apply --env-layer=false leaves the variables out"

	// sch never prints a value that it did not set itself.
	inPlaceOfOwn  = "in place of a value of yours that is weaker, or that sch cannot compare; sch remove puts it back"
	ownIsStrict   = "yours is at least as strict; left as it is"
	ownList       = "yours; left as it is, and it goes before a project's too"
	allIsStrict   = "the one for all accounts is at least as strict; it stays in force"
	asBefore      = "as it was before sch"
	changedSince  = "changed since sch set it; left as it is"
	priorNotBack  = ". The value that you had before sch is not put back"
	sessionNote   = "Programs that are open now do not have the new variables, this terminal and your editor included. Open a new terminal and start the editor again before you install anything. sch verify says what a session has."
	variablesLeft = "The variables of your account are as they were, because a file was refused. Until sch apply goes through, a project's own settings can change the wait."
	sessionAfter  = "Programs that are open now still have the variables of sch, this terminal included. A new terminal has the ones that are there now."
	excludesPnpm  = "pnpm_config_minimum_release_age_exclude"
	npmAgeName    = "NPM_CONFIG_MIN_RELEASE_AGE"
	pnpmAgeName   = "pnpm_config_minimum_release_age"
	cargoAgeName  = "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"
	composerAge   = "COMPOSER_POLICY_COOLDOWN_PERIOD"
	poetryAgeName = "POETRY_SOLVER_MIN_RELEASE_AGE"
)

// variableStep is one variable: what is there (now), and what it becomes (to),
// nil for nothing.
type variableStep struct {
	name    string
	now, to *winvars.Value
	res     report.Result
}

type variables struct {
	store  winvars.Store
	steps  []variableStep
	record map[string]root.VariableEntry // what the record holds from then on
}

func same(a, b *winvars.Value) bool {
	return (a == nil) == (b == nil) && (a == nil || a.Same(*b))
}

// ours reports whether the variable has a value that sch gave it.
func ours(had root.VariableEntry, now *winvars.Value) bool {
	return now != nil && (now.Text() == had.Value || had.Earlier != "" && now.Text() == had.Earlier)
}

// cutShort: a name changes its case in two steps, and sch was stopped between
// them.
func cutShort(name string, had root.VariableEntry, now *winvars.Value) bool {
	return now == nil && had.Prior != nil && had.Prior.Name != name
}

// judge says what an apply does with the variable v: had is its entry in the
// record, now the account's value, all the one for all accounts. It returns
// the entry for the record.
func judge(v render.Variable, had *root.VariableEntry, now, all *winvars.Value) (variableStep, root.VariableEntry) {
	if had != nil && had.Left {
		had = nil // not a value of sch
	}
	want := winvars.Of(v.Name, v.Value)
	s := variableStep{name: v.Name, now: now, to: &want, res: report.Result{Op: opVariable, Dest: v.Name + "=" + v.Value, Reason: v.Reason}}
	strict := func(x *winvars.Value) bool {
		switch {
		case x == nil || strings.HasPrefix(v.Name, "CARGO_") && x.Name != v.Name: // Cargo reads no other letters
			return false
		case x.Text() == v.Value: // the same in the name that every version reads
			return x.Name == v.Name || !strings.HasPrefix(v.Name, "pnpm_")
		}
		return verify.AtLeastAsStrict(v.Name, v.Value, x.Text())
	}
	leave := func(why string) (variableStep, root.VariableEntry) {
		s.to, s.res.Dest, s.res.Outcome, s.res.Detail = now, v.Name, report.Kept, why
		return s, root.VariableEntry{Value: v.Value, Left: true}
	}
	entry := root.VariableEntry{Value: v.Value}
	switch {
	case had != nil && ours(*had, now):
		if had.Prior == nil && strict(all) && all.Text() != v.Value {
			// The account's value would go before a stricter one.
			s.to, s.res.Dest, s.res.Outcome, s.res.Detail = nil, v.Name, "removed", allIsStrict
			return s, *had
		}
		entry.Prior = had.Prior
		switch {
		case now.Text() != v.Value:
			entry.Earlier = now.Text()
		case had.Value == v.Value:
			entry.Earlier = had.Earlier
		}
	case had != nil && cutShort(v.Name, *had, now):
		entry.Prior = had.Prior
	case now == nil && strict(all):
		return leave(allIsStrict)
	case strict(now):
		return leave(ownIsStrict)
	case v.Name == excludesPnpm && now != nil && now.Text() != "":
		return leave(ownList)
	default:
		entry.Prior = now
		if now != nil && now.Text() != "" && now.Text() != v.Value {
			s.res.Detail = inPlaceOfOwn
		}
	}
	switch {
	case same(now, s.to):
		s.res.Outcome = "unchanged"
	case now == nil:
		s.res.Outcome = "created"
	default:
		s.res.Outcome = "replaced"
	}
	return s, entry
}

// otherLetters says who does not read the variable of a new session because of
// the letters of its name. Windows keeps the ones of a variable for all
// accounts, also where the account's value counts (MEASURED).
func otherLetters(name string, account, all *winvars.Value) string {
	if all != nil && all.Text() != "" {
		if who := verify.UnreadBy(name, all.Name); who != "" {
			return fmt.Sprintf("%s does not read it: a variable for all accounts has this name in other letters, and Windows keeps those. A project can change this setting until an administrator renames or deletes that variable", who)
		}
	} else if account != nil {
		if who := verify.UnreadBy(name, account.Name); who != "" {
			return fmt.Sprintf("%s does not read it in these letters", who)
		}
	}
	return ""
}

// takeBack says what gives the variable back the state from before sch.
func takeBack(name string, had root.VariableEntry, now *winvars.Value) variableStep {
	s := variableStep{name: name, now: now, to: now, res: report.Result{Op: opVariable, Dest: name}}
	switch {
	case same(now, had.Prior):
		s.res.Outcome, s.res.Detail = "unchanged", asBefore
	case ours(had, now) || cutShort(name, had, now):
		s.to, s.res.Outcome = had.Prior, "removed"
		if had.Prior != nil {
			s.res.Outcome = "restored"
		}
	default:
		s.res.Outcome, s.res.Detail = report.Kept, changedSince
		if had.Prior != nil {
			s.res.Detail += priorNotBack
		}
	}
	return s
}

// planVariables compares the variables in want with what is there. One that is
// in the record and not in want gets its old state back.
func planVariables(store winvars.Store, want []render.Variable, had map[string]root.VariableEntry) (*variables, error) {
	now, err := store.Account()
	if err != nil {
		return nil, err
	}
	all, err := store.Machine()
	if err != nil {
		return nil, err
	}
	vs := &variables{store: store, record: map[string]root.VariableEntry{}}
	for _, v := range want {
		var entry *root.VariableEntry
		if e, ok := had[v.Name]; ok {
			entry = &e
		}
		forAll := winvars.Find(all, v.Name)
		s, kept := judge(v, entry, winvars.Find(now, v.Name), forAll)
		if why := otherLetters(v.Name, s.to, forAll); why != "" {
			s.res.Detail = strings.TrimPrefix(s.res.Detail+". But "+why, ". But ")
		}
		vs.record[v.Name] = kept
		vs.steps = append(vs.steps, s)
	}
	for _, name := range slices.Sorted(maps.Keys(had)) {
		if !had[name].Left && !slices.ContainsFunc(want, func(v render.Variable) bool { return v.Name == name }) {
			s := takeBack(name, had[name], winvars.Find(now, name))
			if !same(s.now, s.to) {
				// The entry stays until the next run finds the old state there.
				vs.record[name] = had[name]
			}
			vs.steps = append(vs.steps, s)
		}
	}
	if vs.changes() {
		if err := store.Writable(); err != nil {
			return nil, err
		}
	}
	return vs, nil
}

func (vs *variables) changes() bool {
	return vs != nil && slices.ContainsFunc(vs.steps, func(s variableStep) bool { return !same(s.now, s.to) })
}

// preview is the result of each step if it were done.
func (vs *variables) preview() []report.Result {
	if vs == nil {
		return nil
	}
	var rs []report.Result
	for _, s := range vs.steps {
		switch s.res.Outcome {
		case "created":
			s.res.Outcome = "would create"
		case "replaced":
			s.res.Outcome = "would replace"
		case "removed":
			s.res.Outcome = "would remove"
		case "restored":
			s.res.Outcome = "would restore"
		}
		rs = append(rs, s.res)
	}
	return rs
}

// write does the steps. The record must hold the old states already: after an
// interruption at any point it says what to put back.
func (vs *variables) write(ctx context.Context) []report.Result {
	if vs == nil {
		return nil
	}
	var rs []report.Result
	changed := false
	for _, s := range vs.steps {
		if !same(s.now, s.to) {
			err := ctx.Err()
			if err != nil {
				s.res.Detail = report.Interrupted
			} else if err = vs.change(s); err != nil {
				s.res.Detail = "cannot be written: " + err.Error()
			}
			if err != nil {
				s.res.Outcome = report.Refused
			} else {
				changed = true
			}
		}
		rs = append(rs, s.res)
	}
	if changed {
		if err := vs.store.Flush(); err != nil {
			rs = append(rs, report.Result{Op: opVariable, Dest: "HKEY_CURRENT_USER", Outcome: report.Refused, Detail: "the changes may not be on the disk yet: " + err.Error()})
		}
		vs.store.Tell()
	}
	return rs
}

func (vs *variables) change(s variableStep) error {
	// Windows keeps the case of a name that is there, and pnpm 11.0.4 reads its
	// names in small letters only.
	if s.now != nil && (s.to == nil || s.now.Name != s.to.Name) {
		if err := vs.store.Delete(s.now.Name); err != nil {
			return err
		}
	}
	if s.to == nil {
		return nil
	}
	return vs.store.Set(*s.to)
}

// planVariables is the plan for this run's options, nil where the run leaves
// the variables alone. rs are the results of the file steps in p.
func (f flags) planVariables(r *trust.Resolver, ex *plan.Executor, pr probe.Result, p *plan.Plan, rs []report.Result) (*variables, []string, *report.Result) {
	store := variableStore()
	if store == nil || f.planPath != "" || f.scopes == nil {
		return nil, nil, nil
	}
	wanted := func() ([]render.Variable, error) {
		settings := render.Defaults()
		settings.ReleaseAgeHours = f.opts.ReleaseAgeHours
		settings.Decisions.CargoWait = true
		return render.AccountVariables(settings, pr.Facts(nowUTC()))
	}
	if f.homeOnly {
		if want, err := wanted(); err == nil {
			return nil, shorterThanFiles(store, want, f.scopes.own.Variables), nil
		}
		return nil, nil, nil
	}
	refused := func(err error) (*variables, []string, *report.Result) {
		return nil, nil, &report.Result{Op: opVariable, Dest: "HKEY_CURRENT_USER", Outcome: report.Refused, Detail: err.Error() + withoutLayer}
	}
	var want []render.Variable
	var notes []string
	if f.opts.EnvLayer {
		var err error
		if want, err = wanted(); err != nil {
			return refused(err)
		}
		want, notes = besideOwnFiles(r, ex, p, rs, want)
	}
	vs, err := planVariables(store, want, f.scopes.own.Variables)
	if err != nil {
		if !f.opts.EnvLayer && len(f.scopes.own.Variables) == 0 {
			return nil, nil, nil
		}
		return refused(err)
	}
	if f.opts.EnvLayer {
		notes = append(notes, unreadWaits(pr, vs.record)...)
	}
	return vs, notes, nil
}

// shorterThanFiles: --home-only leaves the variables of an earlier apply as they
// are. The note names the ones with a shorter wait than the files get now.
func shorterThanFiles(store winvars.Store, want []render.Variable, had map[string]root.VariableEntry) []string {
	now, err := store.Account()
	all, errAll := store.Machine()
	if err != nil || errAll != nil {
		return nil
	}
	var names []string
	for _, v := range want {
		x := winvars.Find(now, v.Name)
		if x == nil {
			x = winvars.Find(all, v.Name)
		}
		_, known := had[v.Name]
		wait := verify.AtLeastAsStrict(v.Name, v.Value, v.Value)
		if known && wait && x != nil && x.Text() != "" && !verify.AtLeastAsStrict(v.Name, v.Value, x.Text()) {
			names = append(names, v.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []string{"--home-only leaves the variables of your account as they are. These have a shorter wait than this run, and they go before your files: " + strings.Join(names, ", ") + ". sch apply without --home-only sets them again"}
}

// besideOwnFiles: a variable goes before the person's own files too. Where sch
// leaves a longer wait in one of them, the variable says that one.
func besideOwnFiles(r *trust.Resolver, ex *plan.Executor, p *plan.Plan, rs []report.Result, want []render.Variable) ([]render.Variable, []string) {
	var notes []string
	longer := func(name string, days int, dest string) {
		for i, v := range want {
			if n, _ := strconv.Atoi(v.Value); v.Name == name && days > n {
				want[i].Value = strconv.Itoa(days)
				want[i].Reason += ", the longer one in your " + trust.Quote(dest)
			}
		}
	}
	for i, s := range p.Steps {
		if s.Unread != "" || s.Op != plan.MergeNpmrc && s.Op != plan.WriteFile {
			continue
		}
		tool, prefix, keys := ownWait(s.Reason)
		refused := i < len(rs) && rs[i].Outcome == report.Refused
		switch {
		case s.Op == plan.MergeNpmrc:
			for _, set := range npmrc.Settings(readOwn(r, ex, s.Dest)) {
				if n, err := strconv.Atoi(set.Value); err == nil && !set.List && set.Key == "min-release-age" {
					longer(npmAgeName, n, s.Dest)
				}
			}
		case s.CreateOnly && strings.HasPrefix(s.Reason, "poetry"):
			longer(poetryAgeName, verify.PoetryAge(readOwn(r, ex, s.Dest)), s.Dest)
		case refused && tool != "":
			// --skip-refused leaves this file as it is.
			text := string(readOwn(r, ex, s.Dest))
			if slices.ContainsFunc(keys, func(k string) bool { return strings.Contains(text, k) }) {
				want = slices.DeleteFunc(want, func(v render.Variable) bool { return strings.HasPrefix(v.Name, prefix) })
				notes = append(notes, fmt.Sprintf("%s gets no variables: they would go before the wait in your %s, which sch leaves as it is. A project can change that wait", tool, trust.Quote(s.Dest)))
			}
		}
	}
	return want, notes
}

// unreadWaits: sch does not read a person's settings on a network share, where a
// longer wait than the one of its variables can be.
func unreadWaits(pr probe.Result, record map[string]root.VariableEntry) (notes []string) {
	at, far := pr.Places, func(name string) bool { return slices.Contains(pr.Places.Far, name) }
	for _, c := range []struct {
		place, variable string
		unread          bool
	}{
		{"CARGO_HOME", cargoAgeName, far("CARGO_HOME")},
		{"COMPOSER_HOME", composerAge, far("COMPOSER_HOME")},
		{"APPDATA", composerAge, at.Composer == "" && pr.ComposerHome == "" && !far("COMPOSER_HOME")},
		{"APPDATA", poetryAgeName, at.Poetry == ""},
		{"XDG_CONFIG_HOME", pnpmAgeName, far("XDG_CONFIG_HOME")},
		{"LOCALAPPDATA", pnpmAgeName, at.Pnpm == "" && pr.XDGConfigHome == "" && !far("XDG_CONFIG_HOME")},
		{"HOME", npmAgeName, at.HomeAway != ""},
	} {
		if e, ok := record[c.variable]; ok && !e.Left && c.unread {
			notes = append(notes, fmt.Sprintf("sch cannot read your settings where %s leads. The variable %s = %s goes before them. If you have a longer wait there, set the variable to it yourself, and sch leaves it so", c.place, c.variable, e.Value))
		}
	}
	return notes
}

// ownWait names the settings of a tool's file that its variables go before.
func ownWait(reason string) (tool, prefix string, keys []string) {
	switch {
	case strings.HasPrefix(reason, "pnpm 11"):
		return "pnpm", "pnpm_config_", []string{"minimumReleaseAge"}
	case strings.HasPrefix(reason, "cargo hardening"):
		return "Cargo", "CARGO_", []string{"min-publish-age", "incompatible-publish-age"}
	case strings.HasPrefix(reason, "composer"):
		return "Composer", "COMPOSER_", []string{"cooldown"}
	}
	return "", "", nil
}

// readOwn is a settings file of the person, nothing where it cannot be read.
func readOwn(r *trust.Resolver, ex *plan.Executor, dest string) []byte {
	fh, err := r.OpenFile(dest, ex.Policy)
	if err != nil {
		return nil
	}
	defer fh.Close()
	if !fh.Info().IsRegular() {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(fh.File(), plan.MaxPlanBytes))
	if err != nil {
		return nil
	}
	return data
}

// removeVariables gives every variable of sch in the record its old state back.
// left are the entries that must stay in the record.
func removeVariables(ctx context.Context, recorded map[string]root.VariableEntry, dryRun bool) (rs []report.Result, left map[string]root.VariableEntry) {
	had := maps.Clone(recorded)
	maps.DeleteFunc(had, func(_ string, e root.VariableEntry) bool { return e.Left })
	if len(had) == 0 {
		return nil, nil
	}
	fail := func(why string) ([]report.Result, map[string]root.VariableEntry) {
		return []report.Result{{Op: opVariable, Dest: "HKEY_CURRENT_USER", Outcome: report.Refused, Detail: why}}, had
	}
	store := variableStore()
	if store == nil {
		return fail("the record names variables of Windows")
	}
	vs, err := planVariables(store, nil, had)
	if err != nil {
		return fail(err.Error())
	}
	if dryRun {
		return vs.preview(), nil
	}
	rs = vs.write(ctx)
	if len(rs) > len(vs.steps) {
		return rs, had
	}
	left = map[string]root.VariableEntry{}
	for i, s := range vs.steps {
		if rs[i].Outcome == report.Refused {
			left[s.name] = had[s.name]
		}
	}
	return rs, left
}

// printYours prints the results of the files, then the ones of the variables.
func printYours(w io.Writer, rs []report.Result) {
	var files, vars []report.Result
	for _, r := range rs {
		if r.Op == opVariable {
			vars = append(vars, r)
		} else {
			files = append(files, r)
		}
	}
	report.Print(w, files)
	if len(vars) > 0 {
		fmt.Fprintln(w, variablesLabel)
		report.Print(w, vars)
	}
}

// countVariables is the part of a summary about variables, "" without any.
func countVariables(rs []report.Result, would bool) (text string, changed int) {
	n := 0
	for _, r := range rs {
		if r.Op == opVariable && r.Outcome != report.Refused {
			n++
			if report.Changes(r.Outcome) {
				changed++
			}
		}
	}
	if n == 0 {
		return "", 0
	}
	word := "changed"
	if would {
		word = "would change"
	}
	return fmt.Sprintf("; %d variables checked, %d %s", n, changed, word), changed
}
