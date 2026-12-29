//go:build linux || darwin || windows

package verify

import (
	"fmt"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

// ReadsName reports whether a version of the tool that has the variable name
// also reads it when it is written as other. Windows takes any case, but Cargo
// reads capitals only (MEASURED with 1.100.1). pnpm 11.0.4 reads small letters
// only, 11.29.1 capitals as well, and 12.2.1 any case (MEASURED).
func ReadsName(name, other string) bool {
	return name == other || strings.EqualFold(name, other) && !strings.HasPrefix(name, "CARGO_")
}

// checkAccountVariables is the row "env layer propagation" on Windows, where
// sch sets variables for the account and not a login script. A new session
// gets the ones for all accounts, then the account's own, which count. But a
// program hands its own variables down: what an open terminal or editor starts
// has the ones from the time when that was started. So both are looked at,
// what this session has and what a new one would get. Only names are printed.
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
		add(StatusWEAK, EvidencePresent, "sch has set no variables for this account: "+open+". sch apply sets them, or says which ones were there")
		return
	}
	var names []string
	for name := range recorded {
		names = append(names, name)
	}
	slices.Sort(names)

	var account, machine []winvars.Value
	unread := c.opts.Variables == nil
	if !unread {
		var err, errAll error
		account, err = c.opts.Variables.Account()
		machine, errAll = c.opts.Variables.Machine()
		unread = err != nil || errAll != nil
	}
	var missing, earlier, other, lost, stricter []string
	c.layerCompared = map[string]bool{}
	for _, name := range names {
		want := recorded[name]
		good := func(v string) bool { return v == want.Value || envAtLeastAsStrict(name, want.Value, v) }
		c.layerCompared[envKey(name)] = true
		stored := winvars.Find(account, name)
		if stored == nil {
			stored = winvars.Find(machine, name)
		}
		kept := unread || stored != nil && good(stored.Text())
		if !kept {
			lost = append(lost, name)
		}
		key := name
		for k := range c.env {
			if ReadsName(name, k) {
				key = k
			}
		}
		switch got, has := c.env[key]; {
		case !has || got == "":
			missing = append(missing, name)
		case good(got):
			c.envOK[key] = true
			if got != want.Value {
				stricter = append(stricter, name)
			}
		default:
			c.envNamed[key] = true
			if want.Earlier != "" && got == want.Earlier {
				earlier = append(earlier, name)
			} else {
				other = append(other, name)
			}
		}
	}
	list := func(names []string) string { return summarizeEnvNames(names, 5) }
	note := ""
	if len(stricter) > 0 {
		note = fmt.Sprintf(". Note: %s with a value at least as strict as the one of sch", list(stricter))
	}
	if unread {
		note += ". The stored variables of the account cannot be read, so this says nothing about a new terminal"
	}
	const renew = "Open a new terminal, and start an editor again that has one"
	gone := ""
	if len(lost) > 0 {
		gone = fmt.Sprintf("a new terminal does not get %s as sch set it: deleted or changed since. sch apply sets it again", list(lost))
	}
	if len(missing) == len(names) {
		detail := fmt.Sprintf("none of the %d variables of sch is set in this session, so %s here. ", len(names), open)
		if len(lost) == len(names) {
			add(StatusGAP, EvidenceFunctional, detail+"They were deleted or changed since sch set them. sch apply sets them again")
			return
		}
		detail += "It is older than the last sch apply. " + renew
		if gone != "" {
			detail += ". And " + gone
		}
		add(StatusGAP, EvidenceFunctional, detail+note)
		return
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, fmt.Sprintf("this session lacks %s. %s", list(missing), renew))
	}
	if len(earlier) > 0 {
		parts = append(parts, fmt.Sprintf("this session has %s from an earlier sch apply. %s", list(earlier), renew))
	}
	if len(other) > 0 {
		parts = append(parts, fmt.Sprintf("this session has another value for %s, weaker or not one that sch can compare: from the program that started it, or from a profile script", list(other)))
	}
	if gone != "" {
		parts = append(parts, gone)
	}
	if len(parts) == 0 {
		add(StatusOK, EvidenceFunctional, fmt.Sprintf("this session has all %d variables of sch, which go before a project's own settings%s", len(names), note))
		return
	}
	for i := range parts {
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	add(StatusWEAK, EvidenceFunctional, strings.Join(parts, ". ")+note)
}
