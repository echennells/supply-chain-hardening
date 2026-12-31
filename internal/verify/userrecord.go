//go:build linux || darwin || windows

package verify

import (
	"fmt"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// loadUserRecords mirrors apply's record locations. It must not change
// c.xdg, which controls the configuration the tools actually see.
func (c *runCtx) loadUserRecords() {
	home := probe.CleanAbsEnv(c.opts.Home)
	if home != "" {
		h, err := c.opts.Resolver.OpenDir(home, c.opts.Policy)
		if err == nil {
			err = safefs.CheckPending(h)
			h.Close()
		}
		if err != nil && !isNotExist(err) {
			c.userRecNotes = append(c.userRecNotes, "could not confirm user record after apply: "+err.Error())
			return
		}
	}
	c.userRec, c.hasUserRec = c.readUserRecord(c.xdg)
	if home == "" || c.xdg == home || within(c.xdg, home) {
		return
	}
	// A home-only apply cannot write to an external XDG_CONFIG_HOME.
	// Ignore unrelated full installs left in the default directory.
	rec, ok := c.readUserRecord(filepath.Join(home, ".config"))
	if !ok || rec.Intent == nil || !rec.Intent.HomeOnly {
		return
	}
	if c.userRec.Intent == nil {
		c.userRec, c.hasUserRec = rec, true
		return
	}
	if rec.Intent.Wrappers {
		c.otherWrapperRecord = &rec
	}
	c.extraHome = rec.Intent
}

func (c *runCtx) readUserRecord(dir string) (root.Record, bool) {
	path := UserRecordPath(dir)
	raw, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, path, 1<<20)
	if err == nil {
		var rec root.Record
		rec, err = root.ParseRecord(raw)
		if err == nil {
			return rec, true
		}
	}
	if !isNotExist(err) {
		c.userRecNotes = append(c.userRecNotes, fmt.Sprintf("user record at %s could not be read: %s", trust.Quote(path), err))
	}
	return root.Record{}, false
}

// Report one disagreement even when both user locations and the
// system have different windows. The comparison may be a CLI override.
func (c *runCtx) checkRecordedWindows() {
	var labels []string
	first, differ := 0, false
	add := func(label string, intent *root.Intent) {
		if intent == nil || policy.CheckHours(intent.ReleaseAgeHours) != nil {
			return
		}
		h := intent.ReleaseAgeHours
		if first == 0 {
			first = h
		}
		differ = differ || h != first
		labels = append(labels, fmt.Sprintf("%s %dh", label, h))
	}
	if c.extraHome == nil {
		add("user", c.userRec.Intent)
	} else {
		add("XDG_CONFIG_HOME", c.userRec.Intent)
		add("HOME/.config", c.extraHome)
	}
	add("system", c.sysRec.Intent)
	if differ {
		c.report.add(StatusWEAK, EvidencePresent, "recorded release windows",
			fmt.Sprintf("recorded windows differ (%s, checking %dh). Review the policies before applying again.", strings.Join(labels, ", "), c.wantHours),
			rowMeta{skipTools: true})
	}
}
