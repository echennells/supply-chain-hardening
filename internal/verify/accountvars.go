//go:build linux || darwin || windows

package verify

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

const (
	noVersion  = "none"
	cargoNames = "CARGO_"
	pnpmNames  = "pnpm_"
)

// readSince is the first version of the tool that reads its variable name when
// it is written as other: "" for every one, noVersion for none. Windows finds a
// name in any case, but Cargo and pnpm 11 look through the names themselves:
// Cargo for capitals (MEASURED with 1.100.1), pnpm for small letters, and from
// 11.0.6 for capitals too. pnpm 12 asks Windows (MEASURED with 11.0.4 to 12.29.0).
func readSince(name, other string) string {
	switch {
	case name == other:
	case strings.HasPrefix(name, cargoNames):
		return noVersion
	case strings.HasPrefix(name, pnpmNames) && other == strings.ToUpper(other):
		return "11.0.6"
	case strings.HasPrefix(name, pnpmNames):
		return "12.0.0"
	}
	return ""
}

// UnreadBy says who does not read the variable name when it is written as
// other, "" for nobody.
func UnreadBy(name, other string) string {
	switch since := readSince(name, other); since {
	case "":
		return ""
	case noVersion:
		return "Cargo"
	default:
		return "pnpm before " + since
	}
}

// reads is readSince for the pnpm that this session has.
func (c *runCtx) reads(name, other string) bool {
	since := readSince(name, other)
	return since == "" || since != noVersion && (c.pnpmVer == nil || !c.pnpmVer.Less(policy.MustVersion(since)))
}

// spellings are the names under which the session has the variable name, in
// letters that its tool reads. An empty one is none.
func (c *runCtx) spellings(name string) []string {
	var found []string
	for _, k := range slices.Sorted(maps.Keys(c.names)) {
		if strings.EqualFold(k, name) && c.names[k] != "" && c.reads(name, k) {
			found = append(found, k)
		}
	}
	return found
}

// weakestSpellings: c.env has the names of these tools in capitals (ourEnv).
// Where the session has two spellings of one, the rows of the tools judge the
// weaker value: which one counts depends on their order in the session (MEASURED
// for Poetry and Composer), which sch does not see. A spelling that the tool does
// not read is not there.
func (c *runCtx) weakestSpellings() {
	for name, strictest := range map[string]string{
		"POETRY_SOLVER_MIN_RELEASE_AGE": "", "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE": "", "COMPOSER_POLICY_COOLDOWN_PERIOD": "",
		"CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE": "deny", "COMPOSER_POLICY_COOLDOWN_BLOCK": "1",
	} {
		// One that cannot be compared is the weakest: it may switch the wait off.
		good := func(old, v string) bool { return v == strictest || envAtLeastAsStrict(name, old, v) }
		delete(c.env, name)
		for _, k := range c.spellings(name) {
			v := c.names[k]
			if old, twice := c.env[name]; !twice || good(old, old) && !good(old, v) {
				c.env[name] = v
			}
		}
	}
}

// checkAccountVariables is the row "env layer propagation" on Windows, where
// sch sets variables for the account and not a login script. A new session
// gets the ones for all accounts, then the account's own, which count. But a
// program hands its own variables down: what an open terminal or editor starts
// has the ones from the time when that was started. So both are looked at,
// what this session has and what a new one would get, for each variable that
// the last apply wanted, whoever set it. Only names are printed.
func (c *runCtx) checkAccountVariables() {
	const row = "env layer propagation"
	const open = "a project's own settings can change the wait"
	add := func(status, evidence, detail string) {
		meta := rowMeta{skipTools: true}
		if status == StatusGAP {
			meta.class = ClassConfig
		}
		c.report.add(status, evidence, row, detail, meta)
	}
	recorded := c.userRec.Variables
	switch {
	case c.opts.ApplyRun:
		add(StatusNA, EvidenceByDesign, "skipped during --apply-run (a new terminal has the variables)")
		return
	case c.intent != nil && !c.intent.EnvLayer && !(c.intent.HomeOnly && len(recorded) > 0): // --home-only leaves the ones that are there
		add(StatusNA, EvidenceByDesign, "the last sch apply was told to set no variables (--env-layer=false or --home-only): "+open)
		return
	case len(recorded) == 0:
		add(StatusWEAK, EvidencePresent, "sch has set no variables for this account: "+open+". sch apply sets them")
		return
	}
	names := slices.Sorted(maps.Keys(recorded))

	var account, machine []winvars.Value
	unread := c.opts.Variables == nil
	if !unread {
		var err, errAll error
		account, err = c.opts.Variables.Account()
		machine, errAll = c.opts.Variables.Machine()
		unread = err != nil || errAll != nil
	}
	var missing, gone, earlier, other, lost, letters, deaf, stricter []string
	unknown := c.pnpmVer == nil && (c.checkedTools["pnpm"] != "" || c.d66["pnpm"] != "") // it is there, and did not say its version
	list := func(names []string) string { return summarizeEnvNames(names, 5) }
	note, lacks := "", 0
	c.layerCompared = map[string]bool{}
	for _, name := range names {
		want := recorded[name]
		ownList := func(v string) bool { return want.Left && name == pnpmExcludeEnv && v != "" && v != want.Value }
		good := func(v string) bool {
			return v == want.Value || envAtLeastAsStrict(name, want.Value, v) || ownList(v)
		}
		c.layerCompared[envKey(name)] = true

		// What a new session gets. Windows keeps the letters of the name that is
		// there first, which is the one for all accounts.
		stored, all := winvars.Find(account, name), winvars.Find(machine, name)
		written := name
		if all != nil && all.Text() != "" {
			written = all.Name
		} else if stored != nil {
			written = stored.Name
		}
		if stored == nil {
			stored = all
		}
		kept := unread || stored != nil && good(stored.Text())

		who := UnreadBy(name, written)
		if c.reads(name, written) && !unknown {
			who = ""
		}

		found := c.spellings(name)
		if len(found) == 0 {
			lacks++
		}
		switch {
		case kept && !unread && who != "":
			letters = append(letters, name)
			if !slices.Contains(deaf, who) {
				deaf = append(deaf, who)
			}
		case kept && len(found) == 0:
			missing = append(missing, name)
		case kept:
		case len(found) == 0:
			gone = append(gone, name)
		default:
			lost = append(lost, name)
		}
		for _, k := range found {
			got, key := c.names[k], k
			if _, there := c.env[k]; !there {
				key = name // ourEnv
			}
			switch {
			case ownList(got): // the row of pnpm judges it
				note += fmt.Sprintf(". Note: %s is a list of your own", list([]string{k}))
			case good(got):
				c.envOK[key] = true
				if got != want.Value && kept {
					stricter = append(stricter, k)
				}
			default:
				c.envNamed[key] = true
				if want.Earlier != "" && got == want.Earlier {
					earlier = append(earlier, k)
				} else {
					other = append(other, k)
				}
			}
		}
	}
	if len(stricter) > 0 {
		note += fmt.Sprintf(". Note: %s with a value at least as strict as the one of sch", list(stricter))
	}
	if unread {
		note += ". The stored variables of the account cannot be read, so this says nothing about a new terminal"
	}
	const renew = "Open a new terminal, and start an editor again that has one. If that does not help, sign out of Windows and in again"
	const since = "deleted or weakened since the last sch apply. sch apply sets them again"
	var parts []string
	say := func(names []string, format string, more ...any) {
		if len(names) > 0 {
			parts = append(parts, fmt.Sprintf(format, append([]any{list(names)}, more...)...))
		}
	}
	status := StatusWEAK
	if lacks == len(names) {
		status = StatusGAP
		parts = append(parts, fmt.Sprintf("none of the %d variables of sch is set in this session, so %s here", len(names), open))
		if len(missing) > 0 {
			parts = append(parts, "it is older than the last sch apply. "+renew)
		}
		say(gone, "a new terminal does not get %s either: %s", since)
	} else {
		say(missing, "this session lacks %s. %s", renew)
		say(gone, "this session lacks %s, and so does a new terminal: %s", since)
	}
	say(earlier, "this session has %s from an earlier sch apply. %s", renew)
	say(other, "this session has another value for %s, weaker or not one that sch can compare: from the program that started it, or from a profile script")
	say(lost, "a new terminal does not get %s: %s", since)
	say(letters, "a new terminal has %s in other letters. These are not read by %s. An administrator has to rename or delete the variable for all accounts. If there is none, delete yours and run sch apply", strings.Join(deaf, " and "))
	if len(parts) == 0 {
		add(StatusOK, EvidenceFunctional, fmt.Sprintf("this session has all %d variables that go before a project's own settings%s", len(names), note))
		return
	}
	for i := range parts {
		if i > 0 || status == StatusWEAK {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	add(status, EvidenceFunctional, strings.Join(parts, ". ")+note)
}
