//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
)

// Only called after the global check passed. Modern Yarn reports minutes
// after resolving defaults, including for scopes that specify only auth.
// The answer can contain credentials. Never format it or a decoder error.
func (c *runCtx) checkYarnExceptions(bin string, env []string, ver policy.Version) {
	const row = "yarn age gate"
	query := func(key string) (string, bool) {
		out, ok := c.runTool(bin, env, "config", "get", key, "--json")
		// At the tool output limit even complete-looking JSON may be a prefix.
		return strings.TrimSpace(out), ok && len(out) < probe.ToolOutputLimit
	}
	if !ver.Less(policy.MustVersion("4.17.0")) {
		out, ok := query("npmScopes")
		var scopes map[string]struct {
			Minutes *int `json:"npmMinimalAgeGate"`
		}
		// Yarn prints the bare word undefined for an empty map, even with --json.
		if !ok || (out != "undefined" && (json.Unmarshal([]byte(out), &scopes) != nil || scopes == nil)) {
			c.limitGate(row, StatusWEAK, "could not confirm Yarn scope waiting periods")
			return
		}
		incomplete := false
		for _, s := range scopes {
			if s.Minutes == nil {
				incomplete = true
			} else if *s.Minutes < c.wantHours*60 {
				c.limitGate(row, StatusGAP, fmt.Sprintf("a Yarn scope has a waiting period below %dh", c.wantHours))
				return
			}
		}
		if incomplete {
			c.limitGate(row, StatusWEAK, "Yarn did not report a scope waiting period")
			return
		}
	}
	out, ok := query("npmPreapprovedPackages")
	exempt := envSpellingsWhere(c.env, "YARN_NPM_PREAPPROVED_PACKAGES", func(s string) bool {
		return strings.TrimSpace(s) != ""
	})
	var packages []string
	if !ok || json.Unmarshal([]byte(out), &packages) != nil || packages == nil {
		c.limitGate(row, StatusWEAK, "could not confirm Yarn package exceptions")
	} else if len(packages) > 0 || len(exempt) > 0 {
		c.limitGate(row, StatusWEAK, "Yarn package preapprovals can bypass the waiting period")
	}
}
