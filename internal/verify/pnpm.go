//go:build linux || darwin

package verify

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
)

func (c *runCtx) runPnpm(bin string, args ...string) (string, bool) {
	return c.runTool(bin, probe.PnpmProbeEnv(c.childEnv), args...)
}

func (c *runCtx) limitPnpmHooks() {
	c.pnpmUnconfirmed("pnpm hooks can change settings during installation and were disabled during verification")
}

// Ask for individual values only. A complete configuration dump can contain
// credentials. Neither query results nor decoder errors belong in the report.
func (c *runCtx) checkPnpmSettings(bin string) {
	query := func(key string) (string, bool) {
		raw, ok := c.runPnpm(bin, "config", "get", key, "--json")
		if !ok || len(raw) >= probe.ToolOutputLimit {
			return "", false
		}
		// A missing setting prints nothing in 10/11, and null in 12.
		v := strings.TrimSpace(raw)
		if v == "" && pnpmFrom12(c) {
			return "", false
		}
		if v == "null" {
			v = ""
		}
		return v, true
	}
	if raw, ok := query("global-pnpmfile"); !ok || raw != "" {
		c.limitPnpmHooks()
	}
	if pnpmBelow11(c) {
		if raw, ok := query("pnpmfile"); !ok || raw != "" {
			c.limitPnpmHooks()
		}
	}
	if !c.pnpmVer.Less(policy.MustVersion("10.16.0")) && !c.pnpmSessionCovers("minimumreleaseageexclude") {
		raw, ok := query("minimumReleaseAgeExclude")
		var pkgs []string
		switch {
		case !ok || (raw != "" && json.Unmarshal([]byte(raw), &pkgs) != nil):
			c.limitGate(pnpmRows[0], StatusWEAK, "could not confirm pnpm age exclusions")
		case slices.Contains(pkgs, "*") && c.pnpmExclusionsUncertain():
			c.limitGate(pnpmRows[0], StatusWEAK, "a session setting may replace the pnpm age exclusions")
		case slices.Contains(pkgs, "*"):
			c.limitGate(pnpmRows[0], StatusGAP, "pnpm exempts every package from the waiting period")
		case len(pkgs) > 0:
			c.limitGate(pnpmRows[0], StatusWEAK, "pnpm exempts packages from the waiting period")
		}
	}
	settings := c.env
	if !pnpmFrom12(c) {
		settings = map[string]string{"XDG_CONFIG_HOME": c.env["XDG_CONFIG_HOME"]}
	}
	dir, _ := pnpmConfigDir(settings, c.opts.Home)
	if pnpmBelow11(c) {
		c.pnpmExpansions(filepath.Join(dir, "rc"), true)
		c.pnpmExpansions(filepath.Join(c.opts.Home, ".npmrc"), true)
	} else {
		config, dynamic := c.pnpmExpansions(filepath.Join(dir, "config.yaml"), false)
		if why, evidence := c.pnpmGlobalAge(config, dynamic, query); why != "" {
			c.report.add(StatusWEAK, evidence, "pnpm global age override", why, rowMeta{})
		}
	}
}

func pnpmKey(k string) string {
	k = strings.TrimSuffix(strings.Trim(strings.TrimSpace(k), "'\""), "[]")
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(k), "-", ""), "_", "")
}

// pnpm 11.0.6 added the uppercase spelling. When both are set, 12
// prefers uppercase. On 11 conflicts can depend on environment order,
// which we do not retain, so do not rely on either to protect a file.
func (c *runCtx) pnpmSessionKey(name string) (key string, conflict bool) {
	upper := strings.ToUpper(name)
	hi, set := c.env[upper]
	if !set || c.pnpmVer.Less(policy.MustVersion("11.0.6")) {
		return name, false
	}
	if lo, ok := c.env[name]; ok && lo != hi && !pnpmFrom12(c) {
		// Order cannot change the outcome if both lists exempt
		// every package, whichever spelling wins.
		if name == pnpmExcludeEnv {
			_, allLo := pnpmExclusions(lo)
			_, allHi := pnpmExclusions(hi)
			if allLo && allHi {
				return name, false
			}
		}
		return "", true
	}
	// Even an empty uppercase value hides the lowercase name on 12.
	return upper, false
}

const pnpmExcludeEnv = "pnpm_config_minimum_release_age_exclude"

// A valid array replaces the file list. It can itself contain exceptions.
// Reject null elements, which JSON would silently decode as empty strings.
func pnpmExclusions(raw string) (valid, wildcard bool) {
	var names []*string
	if json.Unmarshal([]byte(raw), &names) != nil || names == nil {
		return false, false
	}
	for _, name := range names {
		if name == nil {
			return false, false
		}
		wildcard = wildcard || *name == "*"
	}
	return true, wildcard
}

// pnpm 11 can also interpret a single string as a list. Without an
// unambiguous replacement we cannot tell whether a file wildcard wins.
func (c *runCtx) pnpmExclusionsUncertain() bool {
	if pnpmBelow11(c) || pnpmFrom12(c) {
		return false
	}
	name, conflict := c.pnpmSessionKey(pnpmExcludeEnv)
	return conflict || c.env[name] != ""
}

// The session overrides individual file settings on 11 and later. A
// replacement list is graded separately by the session exclusion check.
func (c *runCtx) pnpmSessionCovers(k string) bool {
	if pnpmBelow11(c) {
		return k == "minimumreleaseagestrict" // always strict
	}
	switch k {
	case "minimumreleaseage":
		name, _ := c.pnpmSessionKey("pnpm_config_minimum_release_age")
		n, err := strconv.Atoi(c.env[name])
		return err == nil && n >= policy.PnpmMinReleaseAgeMinutes(c.wantHours)
	case "minimumreleaseageexclude":
		name, _ := c.pnpmSessionKey(pnpmExcludeEnv)
		valid, _ := pnpmExclusions(c.env[name])
		return valid
	case "minimumreleaseagestrict":
		name, _ := c.pnpmSessionKey(pnpmStrictEnv)
		return c.env[name] == "true"
	}
	return false
}

func (c *runCtx) pnpmUnconfirmed(reason string) {
	for _, row := range pnpmRows {
		c.limitGate(row, StatusWEAK, reason)
	}
}

// A key can start a block line at any indentation or follow a flow
// separator. Use only the field name and never retain its value.
var pnpmYAMLField = regexp.MustCompile(`(?:^|[,{])[ \t]*("[^"\\]*"|'[^']*'|[A-Za-z0-9_.-]+)[ \t]*:`)

// Comments may contain both commas and placeholders. Leave hashes in
// quoted values and unseparated fragments alone.
func pnpmYAMLLine(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		b := s[i]
		if quote != 0 {
			if quote == '"' && b == '\\' {
				i++
			} else if b == quote {
				quote = 0
			}
			continue
		}
		if b == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
		if b == '\'' || b == '"' {
			quote = b
		}
	}
	return s
}

// The child receives a filtered environment. A literal fallback in its
// answer can differ from the session's value for the same field.
func (c *runCtx) pnpmExpansions(path string, ini bool) ([]byte, bool) {
	data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, path, maxConfigBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return data, false
	}
	if err != nil {
		c.pnpmUnconfirmed("pnpm configuration could not be checked for session-dependent settings")
		// An unreadable file can also redirect global installs.
		return nil, true
	}
	const reason = "pnpm settings may expand differently in this session"
	body := strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r", "\n")
	if !strings.Contains(body, "${") {
		return data, false
	}
	var field string
	var globalSection, dynamic bool
	mark := func() {
		if field == "globaldir" && !pnpmFrom12(c) {
			dynamic = true
			return
		}
		if strings.HasPrefix(field, "minimumreleaseage") {
			if pnpmFrom12(c) && !c.pnpmSessionCovers(field) {
				dynamic = true
			}
			if globalSection {
				return
			}
		}
		c.pnpmDynamic(field, reason)
	}
	for line := range strings.Lines(body) {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || (ini && t[0] == ';') {
			continue
		}
		if ini {
			key, value, ok := strings.Cut(t, "=")
			if ok && strings.Contains(value, "${") {
				c.pnpmDynamic(pnpmKey(key), reason)
			}
			continue
		}
		t = pnpmYAMLLine(t)
		if t == "---" {
			continue
		}
		t = strings.TrimSpace(strings.TrimPrefix(t, "--- "))
		// Only an unambiguous top-level global section can be
		// excluded from the local age check.
		if line[0] != ' ' && line[0] != '\t' {
			key, _, _ := strings.Cut(t, ":")
			globalSection = strings.Trim(strings.TrimSpace(key), "'\"") == "globalPackagesConfig"
		}
		// Look for keys on this line. A directive, tag or anchor can
		// precede a flow mapping, even on a separate line.
		start := 0
		for _, m := range pnpmYAMLField.FindAllStringSubmatchIndex(t, -1) {
			// A fallback such as ${NAME:-true} is part of this value.
			if m[0] > 0 && t[m[0]] == '{' && t[m[0]-1] == '$' {
				continue
			}
			if strings.Contains(t[start:m[0]], "${") {
				mark()
			}
			field = pnpmKey(t[m[2]:m[3]])
			start = m[1]
		}
		if strings.Contains(t[start:], "${") {
			mark()
		}
	}
	return data, dynamic
}

// Registry expansion and brace globs alone give no reason to distrust
// the script or exotic dependency setting. Encoded names and hooks can
// affect all three protections. The project registry check covers age.
func (c *runCtx) pnpmUncertainProject(data []byte) {
	const why = "project pnpm settings could not be checked"
	text := pnpmKey(string(data))
	if strings.ContainsAny(text, "\\\x00") || strings.Contains(text, "pnpmfile") || strings.Contains(text, "configdependencies") {
		c.pnpmUnconfirmed(why)
		return
	}
	if strings.Contains(text, "ignorescripts") {
		c.limitGate(pnpmRows[1], StatusWEAK, why)
	}
	if strings.Contains(text, "blockexoticsubdeps") {
		c.limitGate(pnpmRows[2], StatusWEAK, why)
	}
}

func (c *runCtx) pnpmDynamic(key, reason string) {
	if c.pnpmSessionCovers(key) {
		return
	}
	switch key {
	case "minimumreleaseage", "minimumreleaseageexclude", "minimumreleaseagestrict":
		c.limitGate(pnpmRows[0], StatusWEAK, reason)
	case "ignorescripts":
		c.limitGate(pnpmRows[1], StatusWEAK, reason)
	case "blockexoticsubdeps":
		c.limitGate(pnpmRows[2], StatusWEAK, reason)
	case "globalpnpmfile", "pnpmfile":
		if key == "globalpnpmfile" || pnpmBelow11(c) {
			c.limitPnpmHooks()
		}
	}
}

// Only one simple declaration can confirm that an override preserves policy.
func pnpmFileSatisfies(data []byte, ini bool, k string, good func(string) bool) bool {
	sep := ":"
	if ini {
		sep = "="
	}

	count := 0
	for line := range strings.Lines(string(data)) {
		name, v, ok := strings.Cut(line, sep)
		if !ok || pnpmKey(name) != k {
			continue
		}
		if !ini {
			if i := strings.IndexByte(v, '#'); i > 0 && (v[i-1] == ' ' || v[i-1] == '\t') {
				v = v[:i]
			}
		}
		if !good(strings.TrimSpace(v)) {
			return false
		}
		count++
	}
	return count == 1
}

func (c *runCtx) pnpmAgeOK(k, v string) bool {
	switch k {
	case "minimumreleaseage":
		n, err := strconv.Atoi(v)
		return err == nil && n >= policy.PnpmMinReleaseAgeMinutes(c.wantHours)
	case "minimumreleaseageexclude":
		return v == "[]"
	case "minimumreleaseageignoremissingtime":
		return v == "false"
	case "minimumreleaseagestrict":
		return v == "true"
	}
	return false
}

// Preserve simple equal or stronger settings. Leave unfamiliar or competing
// declarations to the existing project warning and limit the affected row.
func (c *runCtx) pnpmProjectSettings(data []byte, ini bool, keys []string) {
	const reason = "project pnpm settings can override the default"
	yes := func(v string) bool { return v == "true" }
	for _, raw := range keys {
		k := pnpmKey(raw)
		if c.pnpmSessionCovers(k) {
			continue
		}
		switch k {
		case "minimumreleaseage", "minimumreleaseageexclude", "minimumreleaseageignoremissingtime", "minimumreleaseagestrict":
			if !pnpmFileSatisfies(data, ini, k, func(v string) bool { return c.pnpmAgeOK(k, v) }) {
				c.limitGate(pnpmRows[0], StatusWEAK, reason)
			}
		case "ignorescripts":
			if !pnpmFileSatisfies(data, ini, k, yes) {
				c.limitGate(pnpmRows[1], StatusWEAK, reason)
			}
		case "blockexoticsubdeps":
			if !pnpmFileSatisfies(data, ini, k, yes) {
				c.limitGate(pnpmRows[2], StatusWEAK, reason)
			}
		case "pnpmfile", "globalpnpmfile":
			c.limitPnpmHooks()
		}
	}
}
