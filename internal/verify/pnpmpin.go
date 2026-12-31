package verify

import (
	"encoding/json"
	"fmt"
	filepath "path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/sources"
)

// span is the versions from lo on and before hi; hi nil: no end.
type span struct {
	lo policy.Version
	hi *policy.Version
}

func (s span) empty() bool { return s.hi != nil && !s.lo.Less(*s.hi) }

// from cuts what is before v off.
func (s span) from(v policy.Version) span {
	if s.lo.Less(v) {
		s.lo = v
	}
	return s
}

func (s span) until(v policy.Version) span {
	if s.hi == nil || v.Less(*s.hi) {
		s.hi = &v
	}
	return s
}

var pnpmRangeRe = regexp.MustCompile(`^(>=|<=|>|<|=|\^|~>?|)v?([0-9]{1,4}|[xX*])(?:\.([0-9]{1,6}|[xX*]))?(?:\.([0-9]{1,6}|[xX*]))?(?:[+-][0-9A-Za-z.+-]*)?$`)

// pnpmRange reads what a project writes for the version of its pnpm: one, or a
// range as npm writes them. ok is false for anything else, such as a tag.
func pnpmRange(text string) (out []span, ok bool) {
	ver := func(major, minor, patch int) policy.Version {
		return policy.MustVersion(fmt.Sprintf("%d.%d.%d", major, minor, patch))
	}
	for _, part := range strings.Split(text, "||") {
		f := strings.Fields(part)
		if len(f) == 3 && f[1] == "-" {
			f = []string{">=" + f[0], "<=" + f[2]}
		}
		s := span{lo: ver(0, 0, 0)}
		for i := 0; i < len(f); i++ {
			w := f[i]
			if strings.Trim(w, "<>=^~") == "" && i+1 < len(f) { // ">= 9"
				i++
				w += f[i]
			}
			m := pnpmRangeRe.FindStringSubmatch(w)
			if m == nil {
				return nil, false
			}
			var n [3]int
			given := 0
			for given < 3 && m[given+2] != "" && !strings.ContainsAny(m[given+2], "xX*") {
				fmt.Sscan(m[given+2], &n[given])
				given++
			}
			lo, next := ver(n[0], n[1], n[2]), ver(n[0], n[1], n[2]+1)
			switch given { // the first version after all that the word names
			case 1:
				next = ver(n[0]+1, 0, 0)
			case 2:
				next = ver(n[0], n[1]+1, 0)
			}
			switch op := m[1]; {
			case given == 0: // any
			case op == ">=":
				s = s.from(lo)
			case op == ">":
				s = s.from(next)
			case op == "<":
				s = s.until(lo)
			case op == "<=":
				s = s.until(next)
			case op == "^":
				s = s.from(lo).until(ver(n[0]+1, 0, 0))
			case op == "~" || op == "~>":
				if given == 3 {
					next = ver(n[0], n[1]+1, 0)
				}
				s = s.from(lo).until(next)
			default:
				s = s.from(lo).until(next)
			}
		}
		if !s.empty() {
			out = append(out, s)
		}
	}
	return out, len(out) > 0
}

// The names under which pnpm takes a package.json, the first one in a folder.
var pnpmManifests = []string{"package.json", "package.json5", "package.yaml"}

// pnpmAsked is what the project of the working directory asks for as its pnpm,
// "" for nothing, and the package.json that says so, as a pnpm host finds it
// (MEASURED with 10.34.10, 11.29.1 and 12.29.0): the one beside the
// pnpm-workspace.yaml above, else the nearest. pnpm 11 and later take
// devEngines before packageManager, pnpm 10 does not read it.
func (c *runCtx) pnpmAsked(host policy.Version) (text, file string, err error) {
	if c.projects == nil || !strings.HasPrefix(c.projects.SearchFrom, "/") {
		return "", "", nil
	}
	dir, near, there := filepath.Clean(c.projects.SearchFrom), "", func(p string) bool {
		_, err := c.opts.Resolver.Peek(p, 0)
		return err == nil
	}
	for range 64 {
		p := filepath.Join(dir, pnpmManifests[0])
		for _, name := range pnpmManifests[1:] {
			if !there(p) && there(filepath.Join(dir, name)) {
				p = filepath.Join(dir, name)
			}
		}
		if near == "" && there(p) {
			near = p
		}
		if there(filepath.Join(dir, "pnpm-workspace.yaml")) {
			near = p
			break
		}
		if dir == "/" {
			break
		}
		dir = filepath.Dir(dir)
	}
	if near == "" || !there(near) {
		return "", "", nil
	}
	data, err := probe.Content(c.opts.Resolver, near, maxProjectFile)
	if err != nil {
		return "", near, err
	}
	if !strings.HasSuffix(near, ".json") {
		body, err := sources.AsJSON(near, data)
		if err != nil && sources.MayHide(data, "packageManager") {
			return "", near, probe.ErrNotRead
		}
		data = body
	}
	pm, raw := projectTool(data)
	if pm == "?" { // a YAML text over several lines
		return "", near, probe.ErrNotRead
	}
	if !host.Less(policy.MustVersion("11.0.0")) {
		var all []map[string]any
		if json.Unmarshal(raw, &all) != nil {
			var one map[string]any
			if json.Unmarshal(raw, &one) == nil {
				all = []map[string]any{one}
			}
		}
		for _, e := range all {
			version, _ := e["version"].(string)
			if n, ok := e["version"].(float64); ok {
				version = strconv.FormatFloat(n, 'f', -1, 64)
			}
			if (e["name"] == "pnpm" || e["name"] == "?") && version != "" {
				if fail, _ := e["onFail"].(string); fail == "warn" || fail == "ignore" {
					return "", "", nil
				}
				if e["name"] == "?" || version == "?" {
					return "", near, probe.ErrNotRead
				}
				return version, near, nil
			}
		}
	}
	if version, ok := strings.CutPrefix(pm, "pnpm@"); ok {
		return version, near, nil
	}
	return "", "", nil
}

// projectTool is packageManager in a package.json, and what devEngines says
// about it; nothing for a file that is no JSON, which the tools refuse too.
func projectTool(data []byte) (own string, engines json.RawMessage) {
	// Maps, because the tools tell packagemanager from packageManager.
	var p, e map[string]json.RawMessage
	if json.Unmarshal([]byte(strings.TrimPrefix(string(data), "\ufeff")), &p) != nil {
		return "", nil
	}
	if json.Unmarshal(p["packageManager"], &own) != nil {
		own = ""
	}
	if json.Unmarshal(p["devEngines"], &e) != nil {
		return own, nil
	}
	return own, e["packageManager"]
}

// inPackage is a folder that holds an installed package: Corepack passes over
// its package.json.
var inPackage = regexp.MustCompile(`/node_modules/(?:@[^/]*/)?[^@/][^/]*$`)

// corepackAsked is the version of tool that Corepack takes from the project of
// the working directory, "" for its own default (CHECKED, Corepack 0.36.0,
// loadSpecAndEnv): packageManager of the nearest package.json that has one,
// else devEngines of the topmost package.json, a range too.
func (c *runCtx) corepackAsked(tool string) (text, file string, err error) {
	if c.projects == nil || !strings.HasPrefix(c.projects.SearchFrom, "/") || c.env["COREPACK_ENABLE_PROJECT_SPEC"] == "0" {
		return "", "", nil
	}
	var engines json.RawMessage
	dir := filepath.Clean(c.projects.SearchFrom)
	for range 64 {
		if !inPackage.MatchString(dir) {
			p := filepath.Join(dir, "package.json")
			data, err := probe.Content(c.opts.Resolver, p, maxProjectFile)
			if err != nil {
				return "", p, err
			}
			if data != nil {
				var own string
				own, engines = projectTool(data)
				file = p
				if version, ok := strings.CutPrefix(own, tool+"@"); ok {
					return version, p, nil
				}
				if own != "" {
					return "", "", nil // it starts no other tool than that one
				}
			}
		}
		if dir == "/" {
			break
		}
		dir = filepath.Dir(dir)
	}
	var one map[string]any
	if json.Unmarshal(engines, &one) == nil && one["name"] == tool {
		text, _ = one["version"].(string)
	}
	return text, file, nil
}

// handOver is a tool that can start another version of itself for a project.
type handOver struct {
	tool, scripts, wait string         // and its two rows
	hasList, hasWait    policy.Version // the first versions with these
}

var (
	npmHandOver  = handOver{"npm", "npm lifecycle scripts blocked", "npm age gate", policy.MustVersion("12.0.0"), policy.MustVersion("11.10.0")}
	yarnHandOver = handOver{"yarn", yarnBerryRows[0], yarnBerryRows[1], policy.MustVersion("2.0.0"), policy.MustVersion("4.10.0")}
	pnpmHandOver = handOver{"pnpm", pnpmRows[1], pnpmRows[0], policy.MustVersion("10.26.0"), policy.MustVersion("10.16.0")}
)

// checkPin: Corepack, and pnpm 10 and later and Yarn by themselves, hand over to the version
// that a project asks for, and an older one has neither the list of approved
// scripts nor the wait. The rows are about the version that verify asked, so
// they say it.
func (c *runCtx) checkPin(h handOver, bin string, host policy.Version, blocked bool) {
	who := h.tool + " " + host.String() + " hands"
	var text, file string
	var err error
	if h.tool == "yarn" { // the last word, also after Corepack
		text, file, err = c.yarnPathAsked()
	}
	if text == "" && err == nil && corepackFound(c, h.wait) {
		if text, file, err = c.corepackAsked(h.tool); text != "" {
			who = "Corepack hands"
		}
	}
	if text == "" && err == nil {
		if h.tool != "pnpm" || host.Less(policy.MustVersion("10.0.0")) {
			return
		}
		if text, file, err = c.pnpmAsked(host); err == nil && text != "" && c.pnpmStays(bin, host) {
			return
		}
	}
	if err != nil {
		for _, row := range []string{h.wait, h.scripts} {
			c.limitGate(row, StatusWEAK, fmt.Sprintf("sch could not read %s, which can ask for an older %s", sanitizeText(file), h.tool))
		}
		return
	}
	spans, known := pnpmRange(text)
	if text == "" || text == "latest" || slices.ContainsFunc(spans, func(s span) bool { return !host.Less(s.lo) && (s.hi == nil || host.Less(*s.hi)) }) {
		return // it is this one
	}
	reaches := func(v policy.Version) bool { // the newest that the project allows runs
		if who == "Corepack hands" { // or the newest of these in its cache
			return known && !slices.ContainsFunc(spans, func(s span) bool { return s.lo.Less(v) })
		}
		return known && slices.ContainsFunc(spans, func(s span) bool { return s.hi == nil || v.Less(*s.hi) })
	}
	if len(text) > 60 {
		text = text[:60] + "..."
	}
	why, one := fmt.Sprintf("this project asks for %s %s (%s), and %s over to it", h.tool, sanitizeText(text), sanitizeText(file), who), "That one"
	if !known {
		why = fmt.Sprintf("this project asks for %s %s (%s). sch does not know which version that is, and %s over to it", h.tool, sanitizeText(text), sanitizeText(file), who)
	}
	if !reaches(h.hasWait) {
		if !known {
			one = "One before " + h.hasWait.String()
		}
		c.limitGate(h.wait, StatusWEAK, why+". "+one+" knows no waiting period")
	}
	if h.tool == "yarn" { // Yarn 1, which sch cannot block
		if !reaches(h.hasList) {
			if !known {
				one = "Yarn 1"
			}
			c.limitGate(h.scripts, StatusWEAK, fmt.Sprintf("%s. %s runs every install script: use yarn install --ignore-scripts there", why, one))
		}
		return
	}
	// The older one reads npm's settings.
	if h.tool == "pnpm" {
		blocked = blocked && pnpmBelow11(c)
	}
	for _, k := range envSpellings(c.env, "npm_config_ignore_scripts") {
		blocked = blocked || strings.EqualFold(strings.TrimSpace(c.env[k]), "true")
	}
	if data, ok := c.readUserFile(c.homeFile(".npmrc")); ok {
		v, known := npmrc.EffectiveIgnoreScripts(data)
		blocked = blocked || known && v
	}
	if !reaches(h.hasList) && !blocked {
		if !known {
			one = "One before " + h.hasList.String()
		}
		runs, rebuild := "every install script", " rebuild NAME for a package that needs its script"
		if h.tool == "pnpm" && reaches(policy.MustVersion("10.0.0")) {
			runs, rebuild = "the prepare script of a package from Git without an approval", " rebuild for the scripts that the project approves"
		}
		c.limitGate(h.scripts, StatusWEAK, fmt.Sprintf("%s. %s runs %s: use %s install --ignore-scripts there, and then %s%s", why, one, runs, h.tool, h.tool, rebuild))
	}
}

// checkOtherCopies: verify asks the copy that the shell starts outside of a
// project. A version manager can start another one in some folder, and apply
// looks at them all.
func (c *runCtx) checkOtherCopies(tool, row string) {
	if data, ok := c.readUserFile(c.homeFile(".npmrc")); ok {
		if v, known := npmrc.EffectiveIgnoreScripts(data); known && v {
			return // each one that has no list of its own reads this file
		}
	}
	if why := probe.ScriptBlockWhy(c.opts.Resolver, c.opts.Policy, tool, c.opts.Home, c.opts.WorkDir, c.env, c.askTool); why != "" {
		c.limitGate(row, StatusWEAK, fmt.Sprintf("sch also found %s. No setting blocks its install scripts now: run %s again", why, c.report.again()))
	}
}

// pnpmStays: the person's settings keep pnpm from handing over. pnpm 11 and
// later have another setting for it.
func (c *runCtx) pnpmStays(bin string, host policy.Version) bool {
	key, off := "manage-package-manager-versions", []string{"false"}
	if !host.Less(policy.MustVersion("11.0.0")) {
		key, off = "pm-on-fail", []string{"ignore", "warn"}
	}
	out, ok := c.runPnpm(bin, "config", "get", key)
	return ok && slices.Contains(off, strings.TrimSpace(firstLine(out)))
}
