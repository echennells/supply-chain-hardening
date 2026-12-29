//go:build linux || darwin || windows

package main

import (
	"fmt"
	filepath "path"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

// shorterWaitNotes names the settings files that make pip or uv wait longer
// for a new release than this apply does, when what this apply writes comes
// before them: the person would get the shorter wait without a word. pipConf
// and uvToml are the files this apply writes, empty for one that it does not
// write or that the tool does not read. A wait that is a date or not clear is
// left out. Only the file and its wait are printed. Root looks at no file in
// /etc/xdg: the few files root may read outside its home are listed in
// internal/root/allowlist.go, and a note is no reason to add to them.
func shorterWaitNotes(r *trust.Resolver, pol trust.Policy, uid int, home, pipConf, uvToml string, f flags) []string {
	// read gives the text of the file at p, and whether there is something.
	read := func(p string) (string, bool) {
		if uid == 0 && strings.HasPrefix(p, "/etc/xdg/") {
			return "", false
		}
		h, err := r.OpenDir(filepath.Dir(p), pol)
		if err != nil {
			return "", false
		}
		defer h.Close()
		ent, data, err := safefs.ReadFile(h, filepath.Base(p), plan.MaxPlanBytes)
		return string(data), err != nil || ent.Kind != safefs.Missing
	}
	uvSystem := "/etc/uv/uv.toml"
	if _, there := read("/etc/xdg/uv/uv.toml"); there {
		uvSystem = "/etc/xdg/uv/uv.toml" // uv reads one of the two
	}
	uvEnv := f.opts.AgentHost
	if v := f.opts.UVExcludeNewerEnv; v != nil {
		uvEnv = *v
	}
	envLayer := f.opts.EnvLayer && !f.homeOnly

	type found struct {
		tool, file  string
		hours, ours int
	}
	var all []found
	most := 0
	for _, t := range []struct {
		tool, own string
		kind      selfcheck.Kind
		variable  bool // the env layer sets the wait too
		wait      func(string, time.Time) (int, bool)
		hours     int      // the wait of this apply
		files     []string // those that own comes before, the first one counts
	}{
		{"pip", pipConf, selfcheck.Pip, envLayer, verify.PipWait, (f.opts.ReleaseAgeHours + 23) / 24 * 24,
			[]string{filepath.Join(home, ".pip", "pip.conf"), filepath.Join(root.PipConfigDir, "pip.conf"), "/etc/xdg/pip/pip.conf"}},
		{"uv", uvToml, selfcheck.UV, envLayer && uvEnv, verify.UVWait, f.opts.ReleaseAgeHours, []string{uvSystem}},
	} {
		if t.own == "" {
			continue
		}
		if personalFile(r, pol, t.own, t.kind) {
			// The apply refuses this file, or replaces it. When it is left
			// out, a variable still comes before it.
			if !f.acceptUserOverwrite && !(f.opts.SkipRefused && t.variable) {
				continue
			}
			t.files = append([]string{t.own}, t.files...)
		}
		for _, p := range t.files {
			text, there := read(p)
			if !there {
				continue
			}
			hours, named := t.wait(text, nowUTC())
			if hours > t.hours {
				all = append(all, found{t.tool, p, hours, t.hours})
				most = max(most, hours)
			}
			if named {
				break
			}
		}
	}
	var notes []string
	for _, w := range all {
		keep := ""
		if most <= root.MaxReleaseAgeHours {
			keep = fmt.Sprintf(". To keep the longer wait, use --release-age-hours=%d. It is then the wait of every tool", most)
		}
		notes = append(notes, fmt.Sprintf("%s: %s waits %s for new releases. %s will use the shorter wait of sch, %s%s",
			w.tool, trust.Quote(w.file), span(w.hours), w.tool, span(w.ours), keep))
	}
	return notes
}

// span is a number of hours for a person, in days when it is whole days.
func span(hours int) string {
	n, unit := hours, "hour"
	if hours%24 == 0 {
		n, unit = hours/24, "day"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}
