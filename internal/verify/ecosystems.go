//go:build linux || darwin

package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/goenv"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// reason is one reason sch verify gives for not confirming a protection
// (decisions 41, 56): the text, and the section of NotConfirmedDoc that
// explains it. The zero value is no reason.
type reason struct{ why, doc string }

// The sections of NotConfirmedDoc (docs/v3/not-confirmed.md), one per
// reason; a test holds each to a heading of the doc.
const (
	docToolChangeable   = "tool-changeable-by-another-account"
	docToolNotJudged    = "tool-sch-could-not-judge"
	docHome             = "home-that-fails-the-root-rule"
	docMount            = "mount-below-home"
	docNoVersion        = "tool-gave-no-version"
	docCorepackNoCache  = "corepack-shim-without-a-cache"
	docCorepackDistrust = "corepack-cache-sch-does-not-trust"
	docHomeGroup        = "home-writable-by-a-group-sch-cannot-place"
	docRootNoTools      = "root-without-home-only"
)

func (c *runCtx) findTool(name string) (virt, bin string, ok bool) {
	if c.rootTools {
		// Decision 38: the first file of that name decides, as the shell's
		// lookup would; one root does not run is reported, never skipped.
		var err error
		virt, bin, err = probe.LookRootTool(c.opts.Resolver, c.toolPol, c.rootHost, name, c.rootSearch, c.searchPath)
		if err != nil {
			// Decision 41's first reason: what keeps it from being root's
			// alone, or why sch could not judge it; and the way out. The
			// tool's own reason comes first: it stays when HOME is fixed.
			why := reason{fmt.Sprintf("%s was not run: %s", trust.Quote(virt), probe.RootToolRefusal(err)), docToolNotJudged}
			if probe.RootToolChangeable(err) {
				why.doc = docToolChangeable
			}
			if c.homeRefused.why != "" {
				why.why += "; and as well, " + c.homeRefused.why
			}
			c.refused[name] = why
			return virt, "", false
		}
		if virt != "" && c.homeRefused.why != "" {
			c.refused[name] = reason{fmt.Sprintf("%s was not run: %s", trust.Quote(virt), c.homeRefused.why), c.homeRefused.doc}
			return virt, "", false
		}
	} else {
		virt, bin = probe.LookPath(c.opts.Resolver, c.opts.Policy, c.rootHost, name, c.searchPath)
	}
	if bin == "" {
		return "", "", false
	}
	c.checkedTools[name] = virt
	return virt, bin, true
}

// hasTool: is name installed? For a tool verify does not run (it reads
// only that tool's files): as root's --home-only, the first file of that
// name on the search path counts whether or not root would run it.
func (c *runCtx) hasTool(name string) bool {
	if c.rootTools {
		virt, _, _ := probe.LookRootTool(c.opts.Resolver, c.toolPol, c.rootHost, name, c.rootSearch, c.searchPath)
		if virt != "" {
			c.checkedTools[name] = virt
		}
		return virt != ""
	}
	_, _, ok := c.findTool(name)
	return ok
}

type walkHit struct {
	path string
	data []byte
}

// walkUpFiles searches WorkDir and each ancestor directory up to "/" (bounded
// to 64 levels) returning trusted readable files matching names (closest first)
// plus any untrusted/unreadable paths that failed with a non-ENOENT error so
// callers fail closed with WEAK instead of reporting N/A or OK (P2B1-5).
// Always returns nil, nil when running as root or when WorkDir is unset.
func (c *runCtx) walkUpFiles(names ...string) (hits []walkHit, skipped []string) {
	if c.skipWorkdir || c.isRoot {
		return nil, nil
	}
	dir := probe.CleanAbsEnv(c.opts.WorkDir)
	if dir == "" || dir == "/" {
		return nil, nil
	}
	homeClean := probe.CleanAbsEnv(c.opts.Home)
	seenSkip := map[string]bool{}
	for depth := 0; depth < 64 && dir != "" && dir != "/"; depth++ {
		if homeClean != "" && dir == homeClean {
			// Skip user's own home dir so ~/.npmrc or ~/.yarnrc.yml is not mistaken for a repo override.
			break
		}
		if dh, derr := c.opts.Resolver.OpenDir(dir, c.opts.Policy); derr != nil {
			if !isNotExist(derr) && !seenSkip[dir] {
				seenSkip[dir] = true
				skipped = append(skipped, trust.Quote(dir))
			}
		} else {
			dh.Close()
			for _, n := range names {
				p := filepath.Join(dir, n)
				data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, p, maxConfigBytes)
				if err == nil {
					hits = append(hits, walkHit{path: p, data: data})
				} else if !isNotExist(err) && !seenSkip[p] {
					seenSkip[p] = true
					skipped = append(skipped, trust.Quote(p))
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return hits, skipped
}

func (c *runCtx) absRow(protection, detail string) {
	if why := c.refusedFor(detail); why.why != "" {
		// Decision 41: a protection sch cannot confirm is a GAP.
		c.report.addExplained(StatusGAP, EvidenceFunctional, protection, why.why, why.doc, rowMeta{class: ClassToolchain})
		return
	}
	c.report.add(StatusNA, c.report.absentEvidence(), protection, detail, rowMeta{skipTools: true})
}

// unconfirmed is decision 41: a protection sch cannot confirm through the
// tool is a GAP. fileGap, when not "", is what sch's own check of the
// configuration file found missing or wrong: that stays the reason whatever
// the tool does (review AVM1-4; class config, so --fail-on=config fails on
// it). Otherwise the reason is why, why the tool did not confirm it (class
// toolchain): toolWhy's two texts. Either way the row names the section of
// NotConfirmedDoc that explains why (decision 56).
func (c *runCtx) unconfirmed(protection string, why reason, fileGap string) {
	if fileGap != "" {
		c.report.addExplained(StatusGAP, EvidencePresent, protection, fileGap+"; also, "+why.why, why.doc, rowMeta{class: ClassConfig})
		return
	}
	c.report.addExplained(StatusGAP, EvidenceFunctional, protection, why.why, why.doc, rowMeta{class: ClassToolchain})
}

// toolWhy is why name's protections cannot be confirmed through it
// (decision 41): root does not run the one found (what keeps it from being
// root's alone, and what would settle it), or it gave no version (what to
// run).
func (c *runCtx) toolWhy(name, virt string) reason {
	if why := c.refused[name]; why.why != "" {
		return why
	}
	return c.noVersionWhy(name, virt)
}

// refusedFor: when detail says a tool is not installed and one was found
// that root's --home-only does not run (decision 38), why not.
func (c *runCtx) refusedFor(detail string) reason {
	if len(c.refused) == 0 {
		return reason{}
	}
	var names []string
	if n, ok := strings.CutSuffix(detail, " not installed"); ok {
		names = append(names, n)
	} else if detail == "neither bun nor bunx installed" {
		names = append(names, "bun", "bunx")
	}
	for _, n := range names {
		switch n {
		case "pip":
			n = "python3"
		case "bundler":
			n = "bundle"
		}
		if why := c.refused[n]; why.why != "" {
			return why
		}
	}
	return reason{}
}

// notChecked reports protections that need the version a tool did not give
// (decision 41's second reason): GAP, saying what to run. Before decision 41
// they were WEAK "could not be checked"; v2 reports them as gaps too
// (files/verify-probes.sh, the pnpm, yarn and bun rows).
func (c *runCtx) notChecked(tool, virt string, protections ...string) {
	why := c.noVersionWhy(tool, virt)
	for _, p := range protections {
		c.unconfirmed(p, why, "")
	}
}

// noVersionWhy is decision 41's second text: tool gave no version, so sch
// cannot confirm what needs it, and what to run. For a Corepack shim (a file
// below a corepack directory, as v2 tells one), also the cache it was given,
// or why it was given none.
func (c *runCtx) noVersionWhy(tool, virt string) reason {
	what := fmt.Sprintf("%s gave no version (`%s --version`, run from /, printed none), so sch cannot confirm this; run `%s --version` to see what it says", trust.Quote(virt), tool, trust.ShellWord(virt))
	h, err := c.opts.Resolver.OpenFile(virt, c.opts.Policy)
	if err != nil {
		return reason{what, docNoVersion}
	}
	shim := strings.Contains(h.Path(), "/corepack/")
	h.Close()
	if !shim {
		return reason{what, docNoVersion}
	}
	if c.corepack.Refused {
		// Review AVM2-3: the cache was refused by the rule, not missing, so
		// running the tool to fill it would change nothing sch decides.
		settle := fmt.Sprintf("a Corepack cache that every directory from / down to it, and every file in it, pass (each root's or this account's, and not writable by group or others), or a %s installed outside Corepack", tool)
		if c.rootTools {
			settle = fmt.Sprintf("a %s installed outside Corepack that passes the root tool rule; as root, sch gives a Corepack shim only HOME's own ~/.cache/node/corepack, and only when every directory from / down to it and every file in it is root's and not writable by group or others", tool)
		}
		return reason{fmt.Sprintf("%s is a Corepack shim and gave no version, so sch cannot confirm this: it was given no Corepack cache: %s; running `%s --version` to fill that cache would not change this; what would settle it: %s", trust.Quote(virt), c.corepack.Why, tool, settle), docCorepackDistrust}
	}
	where := "it was given no Corepack cache: " + c.corepack.Why
	if c.corepack.Why == "" {
		where = fmt.Sprintf("Corepack found no %s it could run in its cache %s", tool, trust.Quote(c.corepack.Dir))
	}
	return reason{fmt.Sprintf("%s is a Corepack shim and gave no version, so sch cannot confirm this: %s, and sch keeps Corepack offline (COREPACK_ENABLE_NETWORK=0), so it downloads nothing; run `%s --version` once with the network on, as this account, so Corepack caches %s", trust.Quote(virt), where, tool, tool), docCorepackNoCache}
}

// ---- 1. npm ----

func (c *runCtx) checkNpm() {
	virt, bin, ok := c.findTool("npm")
	if !ok && c.refused["npm"].why != "" {
		// Decision 41; what sch's own read of ~/.npmrc finds missing stays
		// a config gap whatever npm would say (review AVM1-4).
		gap := ""
		data, has := c.readUserFile(filepath.Join(c.opts.Home, ".npmrc"))
		if v, set := npmrc.EffectiveIgnoreScripts(data); !has || !set || !v {
			gap = "~/.npmrc missing ignore-scripts=true"
		}
		c.unconfirmed("npm lifecycle scripts blocked", c.toolWhy("npm", virt), gap)
		c.unconfirmed("npm age gate", c.toolWhy("npm", virt), "")
		c.unconfirmed("npm repo config override", c.toolWhy("npm", virt), "")
		return
	}
	if !ok {
		c.absRow("npm lifecycle scripts blocked", "npm not installed")
		c.absRow("npm age gate", "npm not installed")
		c.absRow("npm repo config override", "npm not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	var ver policy.Version
	verStr := ""
	if verOK {
		ver, verStr, _ = probe.ExtractSemver(firstLine(verOut))
	}

	// Pass --logs-dir and --logs-max=0 so a hostile checkout or read-only home
	// never receives npm debug logs (07-verify-root-checkout D4).
	// MEASURED across npm 10.9.9, 11.21.3, and 12.2.3: `npm config list --json`
	// always prints `"before": null` even when `before` is unset, whereas plain
	// `npm config list` prints `before = null` ONLY when explicitly configured
	// (e.g. `before=null` or `before=`). For npm >= 11.10.0 we run both.
	cfg := map[string]any{}
	parsedJSON := false
	if out, ok := c.runTool(bin, c.childEnv, "config", "list", "--json", "--logs-dir=/dev/null/x", "--logs-max=0"); ok {
		if err := json.Unmarshal([]byte(out), &cfg); err == nil {
			parsedJSON = true
		}
	}
	var cfgText string
	hasPlain := false
	needPlain := !parsedJSON || (ver != nil && !ver.Less(policy.MustVersion("11.10.0")))
	if needPlain {
		if out, ok := c.runTool(bin, c.childEnv, "config", "list", "--logs-dir=/dev/null/x", "--logs-max=0"); ok {
			cfgText = out
			hasPlain = true
		}
	}

	// Lifecycle scripts (check disabling case-insensitive caller env overrides first; P2B1-6).
	var badIgnoreEnv []string
	for _, k := range envMatchesFold(c.env, "npm_config_ignore_scripts") {
		if !strings.EqualFold(strings.TrimSpace(c.env[k]), "true") {
			badIgnoreEnv = append(badIgnoreEnv, k)
		}
	}
	ignoreScripts, hasIgnore := npmBoolSetting(cfg, parsedJSON, cfgText, "ignore-scripts")
	switch {
	case len(badIgnoreEnv) > 0:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			fmt.Sprintf("caller environment overrides ignore-scripts via %s (value omitted); unset it or re-source the env layer", strings.Join(badIgnoreEnv, ", ")),
			rowMeta{class: ClassConfig})
	case hasIgnore && ignoreScripts:
		c.report.add(StatusOK, EvidenceParsed, "npm lifecycle scripts blocked",
			"npm reports ignore-scripts=true", rowMeta{})
	case hasIgnore && !ignoreScripts:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			"npm reports ignore-scripts=false; re-run sch apply or check higher-precedence npmrc/env overrides",
			rowMeta{class: ClassConfig})
	default:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			fmt.Sprintf("npm (%s) did not report ignore-scripts=true", trust.Quote(virt)),
			rowMeta{class: ClassConfig})
	}

	// Wildcard min-release-age-exclude check on user/system npmrcs (labels/line numbers only).
	var wildFiles []string
	if c.opts.Home != "" {
		if data, ok := c.readUserFile(filepath.Join(c.opts.Home, ".npmrc")); ok {
			if lns := npmrc.WildcardExcludeLines(data); len(lns) > 0 {
				wildFiles = append(wildFiles, fmt.Sprintf("%s (line(s) %s)", trust.Quote(filepath.Join(c.opts.Home, ".npmrc")), joinInts(lns)))
			}
		}
	}
	for _, pair := range [][2]string{{"/etc", "npmrc"}, {"/usr/etc", "npmrc"}, {"/usr/local/etc", "npmrc"}} {
		if data, ok := c.readTrustedRootFile(pair[0], pair[1]); ok {
			if lns := npmrc.WildcardExcludeLines(data); len(lns) > 0 {
				wildFiles = append(wildFiles, fmt.Sprintf("%s/%s (line(s) %s)", pair[0], pair[1], joinInts(lns)))
			}
		}
	}

	if parsedJSON && npmJSONHasStarExclude(cfg) && len(wildFiles) == 0 {
		wildFiles = append(wildFiles, "npm config list (min-release-age-exclude=*)")
	}

	// Age gate.
	wantDays := policy.NpmMinReleaseAgeDays(c.wantHours)
	switch {
	case ver == nil:
		c.unconfirmed("npm age gate", c.noVersionWhy("npm", virt), "")
	case ver.Less(policy.MustVersion("11.10.0")):
		c.report.add(StatusGAP, EvidenceFunctional, "npm age gate",
			fmt.Sprintf("npm %s does NOT implement min-release-age (added in npm 11.10.0); key is written where safe and activates once npm >= 11.10.0", verStr),
			rowMeta{class: ClassToolchain})
	default:
		beforeSet, beforeChecked := npmBeforeState(cfg, parsedJSON, cfgText, hasPlain, c.env)
		var badAgeEnv []string
		for _, k := range envMatchesFold(c.env, "npm_config_min_release_age") {
			if d, err := parsePosFloat(c.env[k]); err != nil || d < float64(wantDays) {
				badAgeEnv = append(badAgeEnv, k)
			}
		}
		var exclEnvWild, exclEnvScoped []string
		for _, k := range envMatchesFold(c.env, "npm_config_min_release_age_exclude") {
			tv := strings.TrimSpace(c.env[k])
			if tv == "" || tv == "[]" {
				continue
			}
			if strings.ContainsRune(tv, '*') {
				exclEnvWild = append(exclEnvWild, k)
			} else {
				exclEnvScoped = append(exclEnvScoped, k)
			}
		}
		if beforeSet {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports an active `before` setting (including before=null or npm_config_before), which overrides min-release-age; re-run sch apply or unset it", verStr),
				rowMeta{class: ClassConfig})
		} else if len(badAgeEnv) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s: caller environment lowers or invalidates min-release-age via %s (value omitted; want >= %d day(s))", verStr, strings.Join(badAgeEnv, ", "), wantDays),
				rowMeta{class: ClassConfig})
		} else if len(exclEnvWild) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s: caller environment sets wildcard min-release-age exclusion via %s (value omitted)", verStr, strings.Join(exclEnvWild, ", ")),
				rowMeta{class: ClassConfig})
		} else if days, ok := npmFloatSetting(cfg, parsedJSON, cfgText, "min-release-age"); !ok || days < float64(wantDays) {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age below required %d day(s) (%dh window); re-run sch apply", verStr, wantDays, c.wantHours),
				rowMeta{class: ClassConfig})
		} else if !beforeChecked {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age=%g day(s), but plain `npm config list` failed so explicit before=null could not be ruled out", verStr, days),
				rowMeta{})
		} else if len(exclEnvScoped) > 0 {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age=%g day(s), but caller environment exempts package(s) via %s (value omitted)", verStr, days, strings.Join(exclEnvScoped, ", ")),
				rowMeta{})
		} else if len(wildFiles) > 0 {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age=%g day(s), but wildcard min-release-age-exclude(*) exists in %s", verStr, days, strings.Join(wildFiles, ", ")),
				rowMeta{})
		} else {
			c.report.add(StatusOK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s implements min-release-age and reports %g day(s) (want >= %d)", verStr, days, wantDays),
				rowMeta{})
		}
	}

	// Repo-local .npmrc override scan via internal/npmrc ini 6.0.0 scanner (P2B1-5).
	repoHits, repoSkipped := c.walkUpFiles(".npmrc")
	if len(repoHits) == 0 && len(repoSkipped) == 0 {
		c.absRow("npm repo config override", "no project .npmrc at or above working directory")
		return
	}
	var reasons []string
	for _, f := range repoHits {
		keys, uncertain := npmrc.ScanProjectOverrides(f.data)
		if len(keys) > 0 && uncertain {
			reasons = append(reasons, fmt.Sprintf("%s sets %s (plus unparsed/dynamic lines)", trust.Quote(f.path), strings.Join(keys, ", ")))
		} else if len(keys) > 0 {
			reasons = append(reasons, fmt.Sprintf("%s sets %s", trust.Quote(f.path), strings.Join(keys, ", ")))
		} else if uncertain {
			reasons = append(reasons, fmt.Sprintf("%s contains unparsed/dynamic syntax (not judged)", trust.Quote(f.path)))
		}
	}
	if len(repoSkipped) > 0 {
		reasons = append(reasons, fmt.Sprintf("untrusted/unreadable ancestor(s) not judged: %s", summarizeList(repoSkipped, 4)))
	}
	if len(reasons) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "npm repo config override",
			fmt.Sprintf("project .npmrc override risk (values omitted): %s", strings.Join(reasons, "; ")),
			rowMeta{})
		return
	}
	c.report.add(StatusOK, EvidencePresent, "npm repo config override",
		fmt.Sprintf("checked %d project .npmrc file(s); no conflicting hardening keys found", len(repoHits)),
		rowMeta{})
}

func npmBoolSetting(cfg map[string]any, isJSON bool, text, key string) (bool, bool) {
	if isJSON {
		v, ok := cfg[key]
		if !ok {
			return false, false
		}
		switch x := v.(type) {
		case bool:
			return x, true
		case string:
			if strings.EqualFold(x, "true") {
				return true, true
			}
			if strings.EqualFold(x, "false") {
				return false, true
			}
		}
		return false, false
	}
	val, ok := parseNpmConfigListLine(text, key)
	if !ok {
		return false, false
	}
	if strings.EqualFold(val, "true") {
		return true, true
	}
	if strings.EqualFold(val, "false") {
		return false, true
	}
	return false, false
}

func npmFloatSetting(cfg map[string]any, isJSON bool, text, key string) (float64, bool) {
	if isJSON {
		v, ok := cfg[key]
		if !ok || v == nil {
			return 0, false
		}
		switch x := v.(type) {
		case float64:
			return x, true
		case string:
			f, err := parsePosFloat(x)
			return f, err == nil
		}
		return 0, false
	}
	val, ok := parseNpmConfigListLine(text, key)
	if !ok {
		return 0, false
	}
	f, err := parsePosFloat(val)
	return f, err == nil
}

// npmBeforeState reports whether `before` is actively configured (including
// explicit `before=null` or `before=`) and whether plain `npm config list` was
// available to distinguish explicit `before=null` from npm's unset default
// (`"before": null` in `--json`).
func npmBeforeState(cfg map[string]any, isJSON bool, plainText string, hasPlain bool, env map[string]string) (isSet, verified bool) {
	if len(envMatchesFold(env, "npm_config_before")) > 0 {
		return true, true
	}
	if isJSON {
		if v, exists := cfg["before"]; exists && v != nil {
			return true, true
		}
	}
	if hasPlain {
		_, exists := parseNpmConfigListLine(plainText, "before")
		return exists, true
	}
	return false, false
}

func npmJSONHasStarExclude(cfg map[string]any) bool {
	raw, ok := cfg["min-release-age-exclude"]
	if !ok || raw == nil {
		return false
	}
	switch xs := raw.(type) {
	case string:
		return strings.ContainsRune(xs, '*')
	case []any:
		for _, item := range xs {
			if s, ok := item.(string); ok && strings.ContainsRune(s, '*') {
				return true
			}
		}
	}
	return false
}

func parseNpmConfigListLine(text, key string) (string, bool) {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"'`), true
		}
	}
	return "", false
}

// ---- 2. yarn ----

func (c *runCtx) checkYarn() {
	yarnVirt, bin, ok := c.findTool("yarn")
	if !ok {
		c.absRow("yarn age gate", "yarn not installed")
		c.absRow("yarn lifecycle scripts blocked", "yarn not installed")
		c.absRow("yarn repo config override", "yarn not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	if !verOK || !hasVer {
		c.notChecked("yarn", yarnVirt, "yarn age gate", "yarn lifecycle scripts blocked")
	} else if ver.Less(policy.MustVersion("2.0.0")) {
		c.report.add(StatusGAP, EvidenceFunctional, "yarn hardening",
			fmt.Sprintf("yarn %s is Yarn Classic and ignores .yarnrc.yml entirely (needs Yarn 4.10+ for age gate)", verStr),
			rowMeta{class: ClassToolchain})
	} else {
		esOut, esOK := c.runTool(bin, c.childEnv, "config", "get", "enableScripts")
		if ev, hasEv := c.env["YARN_ENABLE_SCRIPTS"]; hasEv && !strings.EqualFold(strings.TrimSpace(ev), "false") && strings.TrimSpace(ev) != "0" {
			c.report.add(StatusGAP, EvidenceParsed, "yarn lifecycle scripts blocked",
				fmt.Sprintf("yarn %s: caller environment overrides enableScripts via YARN_ENABLE_SCRIPTS (value omitted)", verStr),
				rowMeta{class: ClassConfig})
		} else if esOK && strings.EqualFold(strings.TrimSpace(firstLine(esOut)), "false") {
			c.report.add(StatusOK, EvidenceParsed, "yarn lifecycle scripts blocked",
				fmt.Sprintf("yarn %s reports enableScripts=false", verStr), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "yarn lifecycle scripts blocked",
				fmt.Sprintf("yarn %s did not report enableScripts=false", verStr), rowMeta{class: ClassConfig})
		}
		if ver.Less(policy.MustVersion("4.10.0")) {
			c.report.add(StatusGAP, EvidenceParsed, "yarn age gate",
				fmt.Sprintf("yarn %s has no npmMinimalAgeGate (added in Yarn 4.10.0)", verStr),
				rowMeta{class: ClassToolchain})
		} else if ev, hasEv := c.env["YARN_NPM_MINIMAL_AGE_GATE"]; hasEv && !yarnAgeCoversHours(ver, strings.TrimSpace(ev), c.wantHours) {
			c.report.add(StatusGAP, EvidenceParsed, "yarn age gate",
				fmt.Sprintf("yarn %s: caller environment lowers npmMinimalAgeGate via YARN_NPM_MINIMAL_AGE_GATE (value omitted; want >= %dh)", verStr, c.wantHours),
				rowMeta{class: ClassConfig})
		} else {
			agOut, agOK := c.runTool(bin, c.childEnv, "config", "get", "npmMinimalAgeGate")
			agVal := strings.Trim(strings.TrimSpace(firstLine(agOut)), `"'`)
			if agOK && yarnAgeCoversHours(ver, agVal, c.wantHours) {
				c.report.add(StatusOK, EvidenceParsed, "yarn age gate",
					fmt.Sprintf("yarn %s reports npmMinimalAgeGate covering >= %dh", verStr, c.wantHours), rowMeta{})
			} else {
				c.report.add(StatusGAP, EvidenceParsed, "yarn age gate",
					fmt.Sprintf("yarn %s npmMinimalAgeGate missing or shorter than %dh", verStr, c.wantHours),
					rowMeta{class: ClassConfig})
			}
		}
	}

	hits, skipped := c.walkUpFiles(".yarnrc.yml", ".yarnrc")
	if len(hits) == 0 && len(skipped) == 0 {
		c.absRow("yarn repo config override", "no .yarnrc.yml at or above working directory")
		return
	}
	var flagged []string
	yarnKeys := []string{"enableScripts", "npmMinimalAgeGate", "npmPreapprovedPackages", "enableHardenedMode", "yarnPath", "yarn-path", "plugins"}
	for _, f := range hits {
		keys, uncertain := scanYAMLOrRCKeys(f.data, yarnKeys)
		if len(keys) > 0 && uncertain {
			flagged = append(flagged, fmt.Sprintf("%s (%s; plus unparsed syntax)", trust.Quote(f.path), strings.Join(keys, ", ")))
		} else if len(keys) > 0 {
			flagged = append(flagged, fmt.Sprintf("%s (%s)", trust.Quote(f.path), strings.Join(keys, ", ")))
		} else if uncertain {
			flagged = append(flagged, fmt.Sprintf("%s (unparsed/flow YAML syntax; not judged)", trust.Quote(f.path)))
		}
	}
	if len(skipped) > 0 {
		flagged = append(flagged, fmt.Sprintf("untrusted/unreadable ancestor(s) not judged: %s", summarizeList(skipped, 4)))
	}
	if len(flagged) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "yarn repo config override",
			"project yarn config override risk (values omitted): "+strings.Join(flagged, "; "),
			rowMeta{})
		return
	}
	c.report.add(StatusOK, EvidencePresent, "yarn repo config override",
		fmt.Sprintf("checked %d project yarn config file(s); no conflicting hardening keys found", len(hits)),
		rowMeta{})
}

func yarnAgeCoversHours(ver policy.Version, v string, wantHours int) bool {
	if v == "" || v == "undefined" || v == "null" {
		return false
	}
	// Plain integer is minutes on Yarn 4.10+.
	if n, err := strconv.Atoi(v); err == nil {
		return n >= wantHours*60
	}
	// Yarn 4.10.x reads duration strings like "2d" as leading integer minutes
	// (e.g. 2 minutes); duration suffixes are parsed only from Yarn 4.11.0+.
	if ver == nil || ver.Less(policy.MustVersion("4.11.0")) {
		return false
	}
	if strings.HasSuffix(v, "m") {
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "m")); err == nil {
			return n >= wantHours*60
		}
	}
	if strings.HasSuffix(v, "h") {
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "h")); err == nil {
			return n >= wantHours
		}
	}
	if strings.HasSuffix(v, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "d")); err == nil {
			return n*24 >= wantHours
		}
	}
	return false
}

// ---- 3. pnpm ----

func (c *runCtx) checkPnpm() {
	pnpmVirt, bin, ok := c.findTool("pnpm")
	if !ok {
		c.absRow("pnpm lifecycle scripts blocked", "pnpm not installed")
		c.absRow("pnpm age gate", "pnpm not installed")
		c.absRow("pnpm exotic-dep blocking", "pnpm not installed")
		c.absRow("pnpm repo config override", "pnpm not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	if !verOK || !hasVer {
		c.notChecked("pnpm", pnpmVirt, "pnpm lifecycle scripts blocked", "pnpm age gate", "pnpm repo config override")
		return
	}

	var badPnpmIgnoreEnv []string
	for _, target := range []string{"pnpm_config_ignore_scripts", "npm_config_ignore_scripts"} {
		for _, k := range envMatchesFold(c.env, target) {
			if !strings.EqualFold(strings.TrimSpace(c.env[k]), "true") {
				badPnpmIgnoreEnv = append(badPnpmIgnoreEnv, k)
			}
		}
	}
	isOut, isOK := c.runTool(bin, c.childEnv, "config", "get", "ignore-scripts")
	if len(badPnpmIgnoreEnv) > 0 {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm lifecycle scripts blocked",
			fmt.Sprintf("pnpm %s: caller environment overrides ignore-scripts via %s (value omitted)", verStr, strings.Join(badPnpmIgnoreEnv, ", ")),
			rowMeta{class: ClassConfig})
	} else if isOK && strings.EqualFold(strings.TrimSpace(firstLine(isOut)), "true") {
		c.report.add(StatusOK, EvidenceParsed, "pnpm lifecycle scripts blocked",
			fmt.Sprintf("pnpm %s reports ignore-scripts=true", verStr), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm lifecycle scripts blocked",
			fmt.Sprintf("pnpm %s did not report ignore-scripts=true", verStr), rowMeta{class: ClassConfig})
	}

	wantMin := policy.PnpmMinReleaseAgeMinutes(c.wantHours)
	// pnpm < 10.16.0 echoes minimum-release-age back while enforcing nothing (P2B1-2).
	if ver.Less(policy.MustVersion("10.16.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
			fmt.Sprintf("pnpm %s does NOT implement minimum-release-age (added in pnpm 10.16.0); config get echoes it back inertly", verStr),
			rowMeta{class: ClassToolchain})
	} else {
		var badPnpmAgeEnv, pnpmExclWild, pnpmExclScoped []string
		for _, target := range []string{"pnpm_config_minimum_release_age", "npm_config_minimum_release_age"} {
			for _, k := range envMatchesFold(c.env, target) {
				if mins, err := parsePosFloat(c.env[k]); err != nil || mins < float64(wantMin) {
					badPnpmAgeEnv = append(badPnpmAgeEnv, k)
				}
			}
		}
		for _, target := range []string{"pnpm_config_minimum_release_age_exclude", "npm_config_minimum_release_age_exclude"} {
			for _, k := range envMatchesFold(c.env, target) {
				tv := strings.TrimSpace(c.env[k])
				if tv == "" || tv == "[]" {
					continue
				}
				if strings.ContainsRune(tv, '*') {
					pnpmExclWild = append(pnpmExclWild, k)
				} else {
					pnpmExclScoped = append(pnpmExclScoped, k)
				}
			}
		}
		agOut, agOK := c.runTool(bin, c.childEnv, "config", "get", "minimum-release-age")
		if !agOK || strings.TrimSpace(agOut) == "" || strings.TrimSpace(agOut) == "undefined" {
			agOut, agOK = c.runTool(bin, c.childEnv, "config", "get", "minimumReleaseAge")
		}
		if len(badPnpmAgeEnv) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
				fmt.Sprintf("pnpm %s: caller environment lowers or invalidates minimumReleaseAge via %s (value omitted; want >= %d minutes)", verStr, strings.Join(badPnpmAgeEnv, ", "), wantMin),
				rowMeta{class: ClassConfig})
		} else if len(pnpmExclWild) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
				fmt.Sprintf("pnpm %s: caller environment sets wildcard minimumReleaseAge exclusion via %s (value omitted)", verStr, strings.Join(pnpmExclWild, ", ")),
				rowMeta{class: ClassConfig})
		} else if n, err := strconv.Atoi(strings.TrimSpace(firstLine(agOut))); agOK && err == nil && n >= wantMin {
			if len(pnpmExclScoped) > 0 {
				c.report.add(StatusWEAK, EvidenceParsed, "pnpm age gate",
					fmt.Sprintf("pnpm %s reports minimumReleaseAge=%d minutes, but caller environment exempts package(s) via %s (value omitted)", verStr, n, strings.Join(pnpmExclScoped, ", ")),
					rowMeta{})
			} else {
				c.report.add(StatusOK, EvidenceParsed, "pnpm age gate",
					fmt.Sprintf("pnpm %s reports minimumReleaseAge=%d minutes (want >= %d)", verStr, n, wantMin), rowMeta{})
			}
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
				fmt.Sprintf("pnpm %s did not report minimumReleaseAge >= %d minutes", verStr, wantMin),
				rowMeta{class: ClassConfig})
		}
	}

	// pnpm < 10.26.0 echoes block-exotic-subdeps back while enforcing nothing (P2B1-2).
	if ver.Less(policy.MustVersion("11.0.0")) && !c.wantPnpmRC {
		c.report.add(StatusNA, EvidenceByDesign, "pnpm exotic-dep blocking",
			fmt.Sprintf("pnpm %s < 11 and --pnpm-block-exotic-subdeps not enabled", verStr), rowMeta{})
	} else if ver.Less(policy.MustVersion("10.26.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
			fmt.Sprintf("pnpm %s does NOT implement block-exotic-subdeps (added in pnpm 10.26.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else {
		var badExEnv []string
		for _, target := range []string{"pnpm_config_block_exotic_subdeps", "npm_config_block_exotic_subdeps"} {
			for _, k := range envMatchesFold(c.env, target) {
				if isComposerFalsy(c.env[k]) {
					badExEnv = append(badExEnv, k)
				}
			}
		}
		exOut, exOK := c.runTool(bin, c.childEnv, "config", "get", "block-exotic-subdeps")
		if !exOK || strings.TrimSpace(exOut) == "" || strings.TrimSpace(exOut) == "undefined" {
			exOut, exOK = c.runTool(bin, c.childEnv, "config", "get", "blockExoticSubdeps")
		}
		if len(badExEnv) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s: caller environment disables blockExoticSubdeps via %s (value omitted)", verStr, strings.Join(badExEnv, ", ")),
				rowMeta{class: ClassConfig})
		} else if exOK && strings.EqualFold(strings.TrimSpace(firstLine(exOut)), "true") {
			c.report.add(StatusOK, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s reports blockExoticSubdeps=true", verStr), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s did not report blockExoticSubdeps=true", verStr), rowMeta{class: ClassConfig})
		}
	}

	hits, skipped := c.walkUpFiles("pnpm-workspace.yaml", ".npmrc", ".pnpmfile.cjs")
	if len(hits) == 0 && len(skipped) == 0 {
		c.absRow("pnpm repo config override", "no pnpm-workspace.yaml, .npmrc, or .pnpmfile.cjs at or above working directory")
		return
	}
	var flagged []string
	pnpmKeys := []string{
		"minimumReleaseAge", "minimum-release-age",
		"minimumReleaseAgeExclude", "minimum-release-age-exclude",
		"minimumReleaseAgeStrict", "minimum-release-age-strict",
		"ignoreScripts", "ignore-scripts",
		"ignoreDepScripts", "ignore-dep-scripts",
		"enablePrePostScripts", "enable-pre-post-scripts",
		"onlyBuiltDependencies", "only-built-dependencies",
		"neverBuiltDependencies", "never-built-dependencies",
		"ignoredBuiltDependencies", "ignored-built-dependencies",
		"allowBuilds", "allow-builds",
		"strictDepBuilds", "strict-dep-builds",
		"blockExoticSubdeps", "block-exotic-subdeps",
		"configDependencies", "config-dependencies",
		"managePackageManagerVersions", "manage-package-manager-versions",
		"pnpmfile", "ignorePnpmfile", "ignore-pnpmfile",
		"trustPolicy", "trust-policy",
		"trustPolicyExclude", "trust-policy-exclude",
		"sideEffectsCache", "side-effects-cache",
	}
	for _, f := range hits {
		base := filepath.Base(f.path)
		switch base {
		case ".pnpmfile.cjs":
			flagged = append(flagged, fmt.Sprintf("%s (executes JS hooks during install)", trust.Quote(f.path)))
		case ".npmrc":
			keys, uncertain := npmrc.ScanPnpmProjectNpmrc(f.data)
			if len(keys) > 0 || uncertain {
				if len(keys) > 0 {
					flagged = append(flagged, fmt.Sprintf("%s (%s)", trust.Quote(f.path), strings.Join(keys, ", ")))
				} else {
					flagged = append(flagged, fmt.Sprintf("%s (unparsed/dynamic .npmrc syntax; not judged)", trust.Quote(f.path)))
				}
			}
		default:
			keys, uncertain := scanYAMLOrRCKeys(f.data, pnpmKeys)
			if len(keys) > 0 && uncertain {
				flagged = append(flagged, fmt.Sprintf("%s (%s; plus unparsed syntax)", trust.Quote(f.path), strings.Join(keys, ", ")))
			} else if len(keys) > 0 {
				flagged = append(flagged, fmt.Sprintf("%s (%s)", trust.Quote(f.path), strings.Join(keys, ", ")))
			} else if uncertain {
				flagged = append(flagged, fmt.Sprintf("%s (unparsed/flow YAML syntax; not judged)", trust.Quote(f.path)))
			}
		}
	}
	if len(skipped) > 0 {
		flagged = append(flagged, fmt.Sprintf("untrusted/unreadable ancestor(s) not judged: %s", summarizeList(skipped, 4)))
	}
	if len(flagged) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "pnpm repo config override",
			"project pnpm config override risk (values omitted): "+strings.Join(flagged, "; "),
			rowMeta{})
		return
	}
	c.report.add(StatusOK, EvidencePresent, "pnpm repo config override",
		fmt.Sprintf("checked %d project pnpm config file(s); no conflicting keys found", len(hits)), rowMeta{})
}

// ---- 4. bun ----

func (c *runCtx) checkBun() {
	virt, bin, ok := c.findTool("bun")
	c.checkBunRuntime(virt, virt != "")
	bunPath := filepath.Join(c.opts.Home, ".bunfig.toml")
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		bunPath = filepath.Join(x, ".bunfig.toml")
	}
	data, hasCfg := c.readUserFile(bunPath)
	body := string(data)
	wantSec := policy.BunMinReleaseAgeSeconds(c.wantHours)
	bunAge, hasBunAge := findTOMLInt(body, "minimumReleaseAge")
	// Review AVM1-4: what sch's own check of the file finds missing is a
	// gap whatever bun does.
	scriptsGap, ageGap := "", ""
	if !(hasCfg && bunIgnoreScriptsRe.MatchString(body)) {
		scriptsGap = fmt.Sprintf("%s missing ignoreScripts = true", trust.Quote(bunPath))
	}
	if !(hasCfg && hasBunAge && bunAge >= wantSec) {
		ageGap = fmt.Sprintf("%s missing minimumReleaseAge >= %d", trust.Quote(bunPath), wantSec)
	}
	if !ok {
		if c.refused["bun"].why != "" {
			c.unconfirmed("bun install scripts blocked", c.toolWhy("bun", virt), scriptsGap)
			c.unconfirmed("bun install age gate", c.toolWhy("bun", virt), ageGap)
			return
		}
		c.absRow("bun install scripts blocked", "bun not installed")
		c.absRow("bun install age gate", "bun not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))

	switch {
	case !verOK || !hasVer:
		c.unconfirmed("bun install scripts blocked", c.toolWhy("bun", virt), scriptsGap)
	case ver.Less(policy.MustVersion("1.2.0")):
		c.report.add(StatusGAP, EvidenceFunctional, "bun install scripts blocked",
			fmt.Sprintf("bun %s ignores ignoreScripts (added in bun 1.2.0)", verStr), rowMeta{class: ClassToolchain})
	case hasCfg && bunIgnoreScriptsRe.MatchString(body):
		c.report.add(StatusWEAK, EvidencePresent, "bun install scripts blocked",
			fmt.Sprintf("bun %s and %s sets ignoreScripts = true (bun has no config readback; file presence only)", verStr, trust.Quote(bunPath)),
			rowMeta{})
	default:
		c.report.add(StatusGAP, EvidencePresent, "bun install scripts blocked",
			fmt.Sprintf("%s missing ignoreScripts = true", trust.Quote(bunPath)), rowMeta{class: ClassConfig})
	}

	switch {
	case !verOK || !hasVer:
		c.unconfirmed("bun install age gate", c.toolWhy("bun", virt), ageGap)
	case ver.Less(policy.MustVersion("1.3.0")):
		c.report.add(StatusGAP, EvidenceFunctional, "bun install age gate",
			fmt.Sprintf("bun %s has no minimumReleaseAge (added in bun 1.3.0)", verStr), rowMeta{class: ClassToolchain})
	case hasCfg && hasBunAge && bunAge >= wantSec:
		c.report.add(StatusWEAK, EvidencePresent, "bun install age gate",
			fmt.Sprintf("bun %s and %s sets minimumReleaseAge = %d (want >= %d; bun has no config readback; file presence only)", verStr, trust.Quote(bunPath), bunAge, wantSec),
			rowMeta{})
	default:
		c.report.add(StatusGAP, EvidencePresent, "bun install age gate",
			fmt.Sprintf("%s missing minimumReleaseAge >= %d", trust.Quote(bunPath), wantSec), rowMeta{class: ClassConfig})
	}

	if hits, skipped := c.walkUpFiles("bunfig.toml"); len(hits) > 0 || len(skipped) > 0 {
		var parts []string
		for _, f := range hits {
			parts = append(parts, trust.Quote(f.path))
		}
		if len(skipped) > 0 {
			parts = append(parts, "untrusted/unreadable ancestor(s) not judged: "+summarizeList(skipped, 4))
		}
		c.report.add(StatusWEAK, EvidencePresent, "bun repo config override",
			"project bunfig.toml override risk: "+strings.Join(parts, ", "), rowMeta{})
	}
}

// checkBunRuntime reports the two run-time holes no bun configuration closes
// (as v2's verifier does): `bun run` installs and executes a missing import,
// and bunx fetches and executes a package in one step. bunfig is not
// consulted for either. Only a wrapper closes them, and v3 has none before
// Phase 3, so both are gaps of the toolchain class whatever the wrapper rows
// say (they say whether wrappers were asked for, not what bun does).
func (c *runCtx) checkBunRuntime(bunVirt string, hasBun bool) {
	// Whether root would run them or not (decision 38), they are there and
	// not wrapped: these rows need no answer from them.
	bunxVirt, _, _ := c.findTool("bunx")
	hasBunx := bunxVirt != ""
	wrapper := "only a wrapper closes this (v3 wrappers: Phase 3)"
	if hasBun {
		c.report.add(StatusGAP, EvidencePresent, "bun runtime auto-install blocked",
			fmt.Sprintf("bun at %s is not wrapped: `bun run` downloads and executes missing imports, and bunfig is not consulted for `bun run`; %s", trust.Quote(bunVirt), wrapper),
			rowMeta{class: ClassToolchain})
	} else {
		c.absRow("bun runtime auto-install blocked", "bun not installed")
	}
	switch {
	case hasBunx:
		c.report.add(StatusGAP, EvidencePresent, "bunx fetch-and-execute blocked",
			fmt.Sprintf("bunx at %s is not wrapped: `bunx <pkg>` fetches and executes a package in one step, with no age gate and no script blocking; %s", trust.Quote(bunxVirt), wrapper),
			rowMeta{class: ClassToolchain, skipTools: true})
	case hasBun:
		c.report.add(StatusGAP, EvidencePresent, "bunx fetch-and-execute blocked",
			fmt.Sprintf("bunx is not on PATH, but bun at %s is not wrapped: `bun x <pkg>` fetches and executes a package in one step, with no age gate and no script blocking; %s", trust.Quote(bunVirt), wrapper),
			rowMeta{class: ClassToolchain, skipTools: true})
	default:
		c.absRow("bunx fetch-and-execute blocked", "neither bun nor bunx installed")
	}
}

// ---- 5. uv ----

var (
	tomlStrRe          = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"`)
	tomlIntRe          = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_-]+)\s*=\s*([0-9]+)\s*(?:#.*)?$`)
	uvNoBuildRe        = regexp.MustCompile(`(?m)^\s*no-build\s*=\s*true\b`)
	bunIgnoreScriptsRe = regexp.MustCompile(`(?m)^\s*ignoreScripts\s*=\s*true\b`)
	pipDurDaysRe       = regexp.MustCompile(`^P([0-9]+)D$`)
)

func (c *runCtx) checkUV() {
	uvVirt, bin, ok := c.findTool("uv")
	if !ok && c.refused["uv"].why != "" {
		userUVPath := filepath.Join(c.xdg, "uv", "uv.toml")
		userData, hasUser := c.readUserFile(userUVPath)
		sysData, hasSys := c.readTrustedRootFile("/etc/uv", "uv.toml")
		body := string(userData) + "\n" + string(sysData)
		buildGap, ageGap := "", ""
		if !hasUser && !hasSys {
			buildGap = "neither user uv.toml nor /etc/uv/uv.toml exists"
			ageGap = buildGap
		} else {
			if !uvNoBuildRe.MatchString(body) {
				buildGap = "uv.toml missing no-build = true"
			}
			if findTOMLString(body, "exclude-newer") == "" {
				ageGap = "uv.toml has no cutoff configured"
			}
		}
		c.unconfirmed("uv sdist builds blocked", c.toolWhy("uv", uvVirt), buildGap)
		c.unconfirmed("uv age gate", c.toolWhy("uv", uvVirt), ageGap)
		return
	}
	if !ok {
		c.absRow("uv", "uv not installed")
		return
	}
	verOut, _ := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, _ := probe.ExtractSemver(firstLine(verOut))

	userUVPath := filepath.Join(c.xdg, "uv", "uv.toml")
	userData, hasUser := c.readUserFile(userUVPath)
	sysData, hasSys := c.readTrustedRootFile("/etc/uv", "uv.toml")
	srcPath := userUVPath
	body := string(userData)
	if !hasUser && hasSys {
		srcPath = "/etc/uv/uv.toml"
		body = string(sysData)
	}
	if !hasUser && !hasSys {
		c.report.add(StatusGAP, EvidencePresent, "uv sdist builds blocked",
			"neither user uv.toml nor /etc/uv/uv.toml exists; run sch apply", rowMeta{class: ClassConfig})
		c.report.add(StatusGAP, EvidencePresent, "uv age gate",
			"neither user uv.toml nor /etc/uv/uv.toml exists; run sch apply", rowMeta{class: ClassConfig})
		return
	}
	if ev, hasEv := c.env["UV_NO_BUILD"]; hasEv && isComposerFalsy(ev) {
		c.report.add(StatusGAP, EvidencePresent, "uv sdist builds blocked",
			"caller environment disables no-build via UV_NO_BUILD (value omitted)", rowMeta{class: ClassConfig})
	} else if uvNoBuildRe.MatchString(body) {
		c.report.add(StatusWEAK, EvidencePresent, "uv sdist builds blocked",
			fmt.Sprintf("%s sets no-build = true (file presence check)", trust.Quote(srcPath)), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "uv sdist builds blocked",
			fmt.Sprintf("%s missing no-build = true", trust.Quote(srcPath)), rowMeta{class: ClassConfig})
	}

	// Cutoff parsing & staleness detection (honor UV_EXCLUDE_NEWER env override).
	cutoff := findTOMLString(body, "exclude-newer")
	cutSrc := srcPath
	if ev := strings.TrimSpace(c.env["UV_EXCLUDE_NEWER"]); ev != "" {
		cutoff = ev
		cutSrc = "UV_EXCLUDE_NEWER"
	}
	c.gradeCutoffRow("uv age gate", ver, verStr, cutSrc, cutoff, true)

	if strings.EqualFold(findTOMLString(body, "index-strategy"), "first-index") {
		c.report.add(StatusWEAK, EvidencePresent, "uv dependency-confusion gate",
			fmt.Sprintf("%s sets index-strategy = \"first-index\" (also uv's default)", trust.Quote(srcPath)), rowMeta{})
	}

	hits, skipped := c.walkUpFiles("uv.toml", "pyproject.toml")
	var flagged []string
	for _, f := range hits {
		b := string(f.data)
		if filepath.Base(f.path) == "uv.toml" || strings.Contains(b, "[tool.uv") || strings.Contains(b, "tool.uv.") {
			if strings.Contains(b, "no-build") || strings.Contains(b, "exclude-newer") || strings.Contains(b, "index-strategy") || strings.Contains(b, "extra-index-url") {
				flagged = append(flagged, trust.Quote(f.path))
			}
		}
	}
	if len(skipped) > 0 {
		flagged = append(flagged, "untrusted/unreadable ancestor(s) not judged: "+summarizeList(skipped, 4))
	}
	if len(flagged) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "uv repo config override",
			"project uv config override risk: "+strings.Join(flagged, ", "), rowMeta{})
	} else {
		c.absRow("uv repo config override", "no conflicting uv.toml or [tool.uv] at or above working directory")
	}
}

func (c *runCtx) gradeCutoffRow(protection string, ver policy.Version, verStr, srcPath, val string, isUV bool) {
	if val == "" {
		c.report.add(StatusGAP, EvidencePresent, protection,
			fmt.Sprintf("%s has no cutoff configured; run sch apply", trust.Quote(srcPath)),
			rowMeta{class: ClassConfig})
		return
	}
	// Relative span (e.g. "48 hours") for uv >= 0.9.17.
	if isUV && strings.HasSuffix(val, " hours") {
		hStr := strings.TrimSpace(strings.TrimSuffix(val, " hours"))
		if h, err := strconv.Atoi(hStr); err == nil {
			if ver != nil && ver.Less(policy.MustVersion("0.9.17")) {
				c.report.add(StatusGAP, EvidencePresent, protection,
					fmt.Sprintf("uv %s rejects relative exclude-newer span %q (needs uv >= 0.9.17)", verStr, val),
					rowMeta{class: ClassToolchain})
				return
			}
			if h >= c.wantHours {
				c.report.add(StatusWEAK, EvidencePresent, protection,
					fmt.Sprintf("%s sets relative cutoff %q (want >= %dh; file presence check)", trust.Quote(srcPath), val, c.wantHours),
					rowMeta{})
				return
			}
			c.report.add(StatusGAP, EvidencePresent, protection,
				fmt.Sprintf("%s sets relative cutoff %q, shorter than %dh window; re-run sch apply", trust.Quote(srcPath), val, c.wantHours),
				rowMeta{class: ClassConfig})
			return
		}
	}
	ts, ok := parseCutoffTime(val)
	if !ok {
		c.report.add(StatusWEAK, EvidencePresent, protection,
			fmt.Sprintf("%s has unparsed cutoff format; check manually", trust.Quote(srcPath)), rowMeta{})
		return
	}
	if !c.opts.Now.IsZero() {
		age := c.opts.Now.Sub(ts)
		minAge := time.Duration(c.wantHours) * time.Hour
		maxAge := time.Duration(c.wantHours+staleGraceHours) * time.Hour
		if age+time.Minute < minAge {
			c.report.add(StatusGAP, EvidencePresent, protection,
				fmt.Sprintf("%s cutoff %s is newer than the %dh age window; re-run sch apply", trust.Quote(srcPath), ts.UTC().Format(time.RFC3339), c.wantHours),
				rowMeta{class: ClassConfig})
			return
		}
		if age > maxAge {
			staleHrs := int(age / time.Hour)
			c.report.add(StatusWEAK, EvidencePresent, protection,
				fmt.Sprintf("%s cutoff %s is stale (%dh old vs %dh window + %dh grace) — re-run sch apply to advance it",
					trust.Quote(srcPath), ts.UTC().Format(time.RFC3339), staleHrs, c.wantHours, staleGraceHours),
				rowMeta{})
			return
		}
	}
	c.report.add(StatusWEAK, EvidencePresent, protection,
		fmt.Sprintf("%s sets fresh cutoff %s (%dh window; file presence check)", trust.Quote(srcPath), ts.UTC().Format(time.RFC3339), c.wantHours),
		rowMeta{})
}

func parseCutoffTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// cutoffCoversWindow checks whether an env-supplied cutoff value validly
// covers wantHours without weakening the gate (used so profile.d exports of
// UV_EXCLUDE_NEWER and PIP_UPLOADED_PRIOR_TO do not false-positive as redirects).
func cutoffCoversWindow(val string, now time.Time, wantHours int, isUV, isPip bool) bool {
	s := strings.TrimSpace(val)
	if s == "" {
		return false
	}
	if isUV && strings.HasSuffix(s, " hours") {
		if h, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(s, " hours"))); err == nil {
			return h >= wantHours
		}
		return false
	}
	if isPip && strings.HasPrefix(s, "P") {
		days, overflow, ok := parsePipDurationDays(s)
		if !ok {
			return false
		}
		if overflow {
			return true
		}
		wantDays := (wantHours + 23) / 24
		return days > 0 && days >= wantDays
	}
	ts, ok := parseCutoffTime(s)
	if !ok {
		return false
	}
	if now.IsZero() {
		return true
	}
	return now.Sub(ts)+time.Minute >= time.Duration(wantHours)*time.Hour
}

// ---- 6. pip & poetry ----

func (c *runCtx) checkPipAndPoetry() {
	_, pyBin, hasPy := c.findTool("python3")
	var pipVer *policy.Version
	pipOK := false
	if hasPy {
		if out, ok := c.runTool(pyBin, c.childEnv, "-m", "pip", "--version"); ok {
			pipVer = probe.ParseMajorMinor(out)
			pipOK = pipVer != nil
		}
	}
	if !pipOK {
		c.absRow("pip source-build blocking", "pip not installed")
		c.absRow("pip native age gate", "pip not installed")
	} else {
		cfgOut, cfgOK := c.runTool(pyBin, c.childEnv, "-m", "pip", "config", "list")
		onlyBinEnvBad := false
		if ev, hasEv := c.env["PIP_ONLY_BINARY"]; hasEv && strings.TrimSpace(ev) != ":all:" {
			onlyBinEnvBad = true
		}
		noBinEnvBad := strings.TrimSpace(c.env["PIP_NO_BINARY"]) != ""
		obGlobal := parsePipConfigSectionVal(cfgOut, "global", "only-binary")
		obInstall := parsePipConfigSectionVal(cfgOut, "install", "only-binary")
		switch {
		case onlyBinEnvBad:
			c.report.add(StatusGAP, EvidenceParsed, "pip source-build blocking",
				"caller environment overrides only-binary via PIP_ONLY_BINARY (value omitted)", rowMeta{class: ClassConfig})
		case noBinEnvBad:
			c.report.add(StatusGAP, EvidenceParsed, "pip source-build blocking",
				"caller environment forces source builds via PIP_NO_BINARY (value omitted)", rowMeta{class: ClassConfig})
		case cfgOK && (obGlobal == ":all:" || obInstall == ":all:"):
			c.report.add(StatusWEAK, EvidenceParsed, "pip source-build blocking",
				"pip reports only-binary=:all: — refuses index sdists, but NOT local path/URL sdists (pip install ./x.tar.gz still runs setup.py); prefer uv",
				rowMeta{})
		default:
			c.report.add(StatusGAP, EvidenceParsed, "pip source-build blocking",
				"pip did not report global/install only-binary=:all:; re-run sch apply", rowMeta{class: ClassConfig})
		}

		if pipVer.Less(policy.MustVersion("26.0")) {
			c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
				fmt.Sprintf("pip %s does NOT implement --uploaded-prior-to (added in pip 26.0); key is written in pip.conf but inert", pipVer),
				rowMeta{class: ClassToolchain})
		} else if ev := strings.TrimSpace(c.env["PIP_UPLOADED_PRIOR_TO"]); ev != "" {
			if strings.HasPrefix(ev, "P") {
				c.gradePipDuration(*pipVer, "PIP_UPLOADED_PRIOR_TO", ev, true)
			} else {
				c.gradeCutoffRow("pip native age gate", *pipVer, pipVer.String(), "PIP_UPLOADED_PRIOR_TO", ev, false)
			}
		} else if cfgOK {
			// Tool readback succeeded: require global.uploaded-prior-to; never
			// promote a disk file fallback to OK PARSED when pip omitted it (P2B1-3).
			if gCut := parsePipConfigSectionVal(cfgOut, "global", "uploaded-prior-to"); gCut != "" {
				if strings.HasPrefix(gCut, "P") {
					c.gradePipDuration(*pipVer, "pip config list", gCut, true)
				} else {
					c.gradeCutoffRow("pip native age gate", *pipVer, pipVer.String(), "pip config list", gCut, false)
				}
			} else if iCut := parsePipConfigSectionVal(cfgOut, "install", "uploaded-prior-to"); iCut != "" {
				c.report.add(StatusWEAK, EvidenceParsed, "pip native age gate",
					fmt.Sprintf("pip %s reports install.uploaded-prior-to only (move under [global] so pip download/wheel are also gated)", pipVer),
					rowMeta{})
			} else {
				c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
					fmt.Sprintf("pip %s implements --uploaded-prior-to but `pip config list` reports no global.uploaded-prior-to; re-run sch apply", pipVer),
					rowMeta{class: ClassConfig})
			}
		} else {
			// Tool readback failed: disk fallback is PRESENT only (at most WEAK).
			cutoff, src := "", ""
			if c.xdg != "" {
				pipPath := filepath.Join(c.xdg, "pip", "pip.conf")
				if data, ok := c.readUserFile(pipPath); ok {
					cutoff = parseIniSectionVal(string(data), "global", "uploaded-prior-to")
					src = pipPath
				}
			}
			if cutoff == "" {
				if data, ok := c.readTrustedRootFile("/etc", "pip.conf"); ok {
					cutoff = parseIniSectionVal(string(data), "global", "uploaded-prior-to")
					src = "/etc/pip.conf"
				}
			}
			if strings.HasPrefix(cutoff, "P") {
				c.gradePipDuration(*pipVer, src, cutoff, false)
			} else {
				c.gradeCutoffRow("pip native age gate", *pipVer, pipVer.String(), src, cutoff, false)
			}
		}
	}

	poetryVirt, poetryBin, hasPoetry := c.findTool("poetry")
	wantPDays := policy.PoetryMinReleaseAgeDays(c.wantHours)
	poetryFileGap := func() string {
		pPath := filepath.Join(c.xdg, "pypoetry", "config.toml")
		data, ok := c.readUserFile(pPath)
		if d, has := findTOMLSectionInt(string(data), "solver", "min-release-age"); ok && has && d >= wantPDays {
			return ""
		}
		return fmt.Sprintf("%s missing active [solver] min-release-age >= %d", trust.Quote(pPath), wantPDays)
	}
	if !hasPoetry {
		if c.refused["poetry"].why != "" {
			c.unconfirmed("poetry publish-age gate", c.toolWhy("poetry", poetryVirt), poetryFileGap())
			return
		}
		c.absRow("poetry publish-age gate", "poetry not installed")
		return
	}
	pvOut, pvOK := c.runTool(poetryBin, c.childEnv, "--no-plugins", "--version")
	pv, pvStr, hasPV := probe.ExtractSemver(firstLine(pvOut))
	if !pvOK || !hasPV {
		c.unconfirmed("poetry publish-age gate", c.toolWhy("poetry", poetryVirt), poetryFileGap())
	} else if pv.Less(policy.MustVersion("2.4.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "poetry publish-age gate",
			fmt.Sprintf("poetry %s has no solver.min-release-age (added in poetry 2.4.0)", pvStr),
			rowMeta{class: ClassToolchain})
	} else {
		wantDays := policy.PoetryMinReleaseAgeDays(c.wantHours)
		if ev := strings.TrimSpace(c.env["POETRY_SOLVER_MIN_RELEASE_AGE"]); ev != "" {
			if d, err := parsePosFloat(ev); err != nil || d < float64(wantDays) {
				c.report.add(StatusGAP, EvidencePresent, "poetry publish-age gate",
					fmt.Sprintf("poetry %s: caller environment weakens min-release-age via POETRY_SOLVER_MIN_RELEASE_AGE (value omitted; want >= %d day(s))", pvStr, wantDays),
					rowMeta{class: ClassConfig})
				return
			}
		}
		pPath := filepath.Join(c.xdg, "pypoetry", "config.toml")
		data, ok := c.readUserFile(pPath)
		pDays, hasPDays := findTOMLSectionInt(string(data), "solver", "min-release-age")
		if ok && hasPDays && pDays >= wantDays {
			c.report.add(StatusWEAK, EvidencePresent, "poetry publish-age gate",
				fmt.Sprintf("poetry %s and %s sets solver.min-release-age = %d day(s) (want >= %d; file presence check)", pvStr, trust.Quote(pPath), pDays, wantDays),
				rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "poetry publish-age gate",
				fmt.Sprintf("poetry %s: %s missing active [solver] min-release-age >= %d", pvStr, trust.Quote(pPath), wantDays),
				rowMeta{class: ClassConfig})
		}
	}
}

func parsePipDurationDays(val string) (days int, overflow, ok bool) {
	m := pipDurDaysRe.FindStringSubmatch(val)
	if m == nil {
		return 0, false, false
	}
	u, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, true, true
		}
		return 0, false, false
	}
	const maxSafeDays = 1 << 30
	if u > maxSafeDays {
		return maxSafeDays, true, true
	}
	return int(u), false, true
}

func (c *runCtx) gradePipDuration(pipVer policy.Version, src, val string, parsed bool) {
	ev := EvidencePresent
	if parsed {
		ev = EvidenceParsed
	}
	// Never echo raw unparsed val strings into output (rule 1.9, P2B1-15).
	if pipVer.Less(policy.MustVersion("26.1")) {
		c.report.add(StatusGAP, ev, "pip native age gate",
			fmt.Sprintf("pip %s rejects relative uploaded-prior-to durations (P<n>D requires pip >= 26.1)", pipVer),
			rowMeta{class: ClassConfig})
		return
	}
	days, overflow, ok := parsePipDurationDays(val)
	if !ok {
		c.report.add(StatusGAP, ev, "pip native age gate",
			fmt.Sprintf("pip %s rejects uploaded-prior-to from %s (only whole-day P<n>D durations are accepted)", pipVer, trust.Quote(src)),
			rowMeta{class: ClassConfig})
		return
	}
	if !overflow && days <= 0 {
		c.report.add(StatusGAP, ev, "pip native age gate",
			fmt.Sprintf("pip %s reports uploaded-prior-to duration of 0 days (refuses nothing)", pipVer),
			rowMeta{class: ClassConfig})
		return
	}
	wantDays := (c.wantHours + 23) / 24
	if !overflow && days < wantDays {
		c.report.add(StatusWEAK, ev, "pip native age gate",
			fmt.Sprintf("pip %s reports uploaded-prior-to of %d day(s) (%dh from %s), shorter than %dh declared window", pipVer, days, days*24, trust.Quote(src), c.wantHours),
			rowMeta{})
		return
	}
	durDesc := fmt.Sprintf("%d day(s) (%dh >= %dh", days, days*24, c.wantHours)
	if overflow {
		durDesc = fmt.Sprintf(">= %d day(s) (exceeds clamp, >= %dh", wantDays, c.wantHours)
	}
	if !parsed {
		c.report.add(StatusWEAK, EvidencePresent, "pip native age gate",
			fmt.Sprintf("pip %s: %s sets relative uploaded-prior-to of %s; pip config list failed, file presence only)", pipVer, trust.Quote(src), durDesc),
			rowMeta{})
		return
	}
	c.report.add(StatusOK, EvidenceParsed, "pip native age gate",
		fmt.Sprintf("pip %s reports relative uploaded-prior-to of %s from %s)", pipVer, durDesc, trust.Quote(src)),
		rowMeta{})
}

func parsePipConfigSectionVal(out, section, key string) string {
	want := section + "." + key
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == want {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// ---- 7. go ----

func (c *runCtx) checkGo() {
	_, bin, ok := c.findTool("go")
	if !ok {
		c.absRow("go checksum verification", "go not installed")
		c.absRow("go toolchain switching", "go not installed")
		return
	}
	// A GOTOOLCHAIN naming another go makes every go command download that
	// go and run it, except `go env GOTOOLCHAIN` with exactly these two
	// arguments, which the installed go answers (MEASURED, go 1.25.14, with a
	// go/env holding GOTOOLCHAIN=go1.99.0: `go env -json GOTOOLCHAIN ...`
	// tried to download go1.99.0, `go env GOTOOLCHAIN` printed it). So the
	// verifier asks that alone, and pins GOTOOLCHAIN=local for the rest: it
	// downloads nothing and runs no go but the one it judged.
	tcOut, tcOK := c.runTool(bin, c.childEnv, "env", "GOTOOLCHAIN")
	goEnv := append(append([]string{}, c.childEnv...), "GOTOOLCHAIN=local")
	out, ok := c.runTool(bin, goEnv, "env", "-json", "GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GOENV", "GOFLAGS")
	vals := map[string]string{}
	if !ok || json.Unmarshal([]byte(out), &vals) != nil {
		c.report.add(StatusGAP, EvidenceParsed, "go checksum verification", "go env -json failed", rowMeta{class: ClassToolchain})
		c.report.add(StatusGAP, EvidenceParsed, "go toolchain switching", "go env -json failed", rowMeta{class: ClassToolchain})
		return
	}
	// Decision 39: sch apply keeps a value the go/env file sets. Where a weak
	// value comes from there, the row says so: a re-run does not change it.
	fileSets := map[string]bool{}
	envFile := probe.CleanAbsEnv(vals["GOENV"])
	if data, ok := c.readUserFile(envFile); ok {
		for _, k := range goenv.Keys(data) {
			fileSets[k] = true
		}
	}
	fix := func(keys ...string) string {
		var set []string
		for _, k := range keys {
			if fileSets[k] {
				set = append(set, k)
			}
		}
		if len(set) == 0 {
			return "re-run sch apply"
		}
		return fmt.Sprintf("%s sets %s there; sch apply keeps a value set in that file (decision 39), so change it there", trust.Quote(envFile), strings.Join(set, ", "))
	}
	var badSumEnv []string
	if ev, ok := c.env["GOSUMDB"]; ok && strings.TrimSpace(ev) != "sum.golang.org" {
		badSumEnv = append(badSumEnv, "GOSUMDB")
	}
	if ev, ok := c.env["GONOSUMDB"]; ok && strings.TrimSpace(ev) != "" {
		badSumEnv = append(badSumEnv, "GONOSUMDB")
	}
	if ev, ok := c.env["GOPRIVATE"]; ok && strings.TrimSpace(ev) != "" {
		badSumEnv = append(badSumEnv, "GOPRIVATE")
	}
	sumdb := vals["GOSUMDB"]
	if len(badSumEnv) > 0 {
		c.report.add(StatusGAP, EvidenceParsed, "go checksum verification",
			fmt.Sprintf("caller environment weakens or exempts checksum verification via %s (value omitted)", strings.Join(badSumEnv, ", ")),
			rowMeta{class: ClassConfig})
	} else if sumdb == "sum.golang.org" && vals["GONOSUMDB"] == "" && vals["GOPRIVATE"] == "" {
		c.report.add(StatusOK, EvidenceParsed, "go checksum verification",
			"go reports GOSUMDB='sum.golang.org' with no GONOSUMDB/GOPRIVATE exemption", rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "go checksum verification",
			"go GOSUMDB is disabled or exempted via GONOSUMDB/GOPRIVATE; "+fix("GOSUMDB", "GONOSUMDB", "GOPRIVATE"),
			rowMeta{class: ClassConfig})
	}
	tc := ""
	if tcOK {
		tc = firstLine(tcOut)
	}
	if ev, ok := c.env["GOTOOLCHAIN"]; ok && strings.TrimSpace(ev) != "local" {
		c.report.add(StatusGAP, EvidenceParsed, "go toolchain switching",
			"caller environment overrides GOTOOLCHAIN (value omitted; want 'local')",
			rowMeta{class: ClassConfig})
	} else if !tcOK {
		c.report.add(StatusGAP, EvidenceParsed, "go toolchain switching", "go env GOTOOLCHAIN failed", rowMeta{class: ClassToolchain})
	} else if tc == "local" {
		c.report.add(StatusOK, EvidenceParsed, "go toolchain switching",
			"go reports GOTOOLCHAIN=local (survives stripped env via go/env)", rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "go toolchain switching",
			"go GOTOOLCHAIN is not set to 'local' (value omitted); "+fix("GOTOOLCHAIN"),
			rowMeta{class: ClassConfig})
	}
	// Decision 24: sch deliberately omits GOFLAGS=-mod=readonly.
	c.report.add(StatusNA, EvidenceByDesign, "go module mode",
		"GOFLAGS=-mod=readonly is omitted by design (decision 24; Go defaults protect go.mod/go.sum without breaking go get)",
		rowMeta{})
}

// ---- 8. composer ----

func (c *runCtx) checkComposer() {
	composerVirt, bin, ok := c.findTool("composer")
	composerFileGap := func() string {
		if _, has := c.readComposerGlobalConfig(); has {
			return ""
		}
		return "no trusted global config.json exists"
	}
	if !ok && c.refused["composer"].why != "" {
		c.unconfirmed("composer config in effect", c.toolWhy("composer", composerVirt), composerFileGap())
		for _, p := range []string{"composer plugin execution blocked", "composer audit blocking", "composer publish-age gate", "composer lifecycle scripts blocked", "composer repo config override"} {
			c.unconfirmed(p, c.toolWhy("composer", composerVirt), "")
		}
		return
	}
	if !ok {
		c.absRow("composer config in effect", "composer not installed")
		c.absRow("composer plugin execution blocked", "composer not installed")
		c.absRow("composer audit blocking", "composer not installed")
		c.absRow("composer publish-age gate", "composer not installed")
		c.absRow("composer lifecycle scripts blocked", "composer not installed")
		c.absRow("composer repo config override", "composer not installed")
		return
	}
	compEnv := append(append([]string{}, c.childEnv...), "COMPOSER=/dev/null/nonexistent-composer.json")
	verOut, verOK := c.runTool(bin, compEnv, "--no-ansi", "--no-plugins", "--version")
	ver := probe.ParseComposerVersion(verOut)
	if !verOK || ver == nil {
		c.unconfirmed("composer config in effect", c.toolWhy("composer", composerVirt), composerFileGap())
		return
	}
	verStr := ver.String()
	// Check for global config.json BEFORE invoking `composer config --global --list`,
	// because real composer auto-creates ~/.composer/config.json on first --global
	// read, breaking read-only verification and masking missing configs (P2B2-6).
	compCfgData, hasCompCfg := c.readComposerGlobalConfig()
	cfgOut := ""
	if !hasCompCfg {
		c.report.add(StatusGAP, EvidenceParsed, "composer config in effect",
			fmt.Sprintf("composer %s ran, but no trusted global config.json exists (skipped `composer config --global --list` to stay read-only); run sch apply", verStr),
			rowMeta{class: ClassConfig})
	} else {
		// P2B4-1: if caller had another XDG_* env var (e.g. XDG_CACHE_HOME)
		// without XDG_CONFIG_HOME, forward default XDG_CONFIG_HOME so Composer's
		// Factory::useXdg() inside stripped c.childEnv matches the caller's env.
		listEnv := compEnv
		if probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]) == "" && hasAnyXDGEnv(c.env) && c.opts.Home != "" {
			listEnv = append(append([]string{}, compEnv...), "XDG_CONFIG_HOME="+hostJoin(c.rootHost, filepath.Join(c.opts.Home, ".config")))
		}
		var cfgOK bool
		cfgOut, cfgOK = c.runTool(bin, listEnv, "--no-ansi", "--no-plugins", "config", "--global", "--list")
		if !cfgOK {
			c.report.add(StatusGAP, EvidenceParsed, "composer config in effect",
				fmt.Sprintf("composer %s config --global --list failed", verStr), rowMeta{class: ClassConfig})
			return
		}
		c.report.add(StatusOK, EvidenceParsed, "composer config in effect",
			fmt.Sprintf("composer %s reported global configuration cleanly", verStr), rowMeta{})
	}

	// Composer flattens an empty `"allow-plugins": {}` map to NO [allow-plugins]
	// line in `config --global --list` (MEASURED on composer 2.2/2.7/2.11.3).
	if ver.Less(policy.MustVersion("2.2.0")) {
		c.report.add(StatusGAP, EvidenceFunctional, "composer plugin execution blocked",
			fmt.Sprintf("composer %s does not implement allow-plugins (added in 2.2.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if !hasCompCfg {
		c.report.add(StatusWEAK, EvidencePresent, "composer plugin execution blocked",
			"no global composer config.json present; relying on Composer's built-in empty allow-plugins {} default", rowMeta{})
	} else {
		apVal, allowedCount := parseComposerAllowPlugins(cfgOut)
		switch {
		case apVal == "false":
			c.report.add(StatusOK, EvidenceParsed, "composer plugin execution blocked",
				"composer global config sets allow-plugins=false, blocking all plugins", rowMeta{})
		case apVal == "true":
			c.report.add(StatusGAP, EvidenceParsed, "composer plugin execution blocked",
				"composer global config sets allow-plugins=true — every plugin declared by a checkout runs",
				rowMeta{class: ClassConfig})
		case apVal == "" || apVal == "{}" || apVal == "[]":
			if allowedCount > 0 {
				c.report.add(StatusGAP, EvidenceParsed, "composer plugin execution blocked",
					fmt.Sprintf("composer global allow-plugins permits %d plugin(s) (names omitted)", allowedCount),
					rowMeta{class: ClassConfig})
			} else {
				c.report.add(StatusOK, EvidenceParsed, "composer plugin execution blocked",
					"composer global config uses empty allow-plugins {} allowlist (unlisted plugins refused non-interactively)",
					rowMeta{})
			}
		default:
			c.report.add(StatusGAP, EvidenceParsed, "composer plugin execution blocked",
				"composer global allow-plugins is set to an unexpected value", rowMeta{class: ClassConfig})
		}
	}

	policyOff, policyOffWhy := composerPolicyDisabled(cfgOut, c.env)
	auditEnvOff := composerAuditDisabledEnv(c.env)
	if ver.Less(policy.MustVersion("2.9.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s lacks audit.block-insecure/block-abandoned (needs >= 2.9.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if policyOff {
		c.report.add(StatusGAP, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s: %s — advisory blocking disabled", verStr, policyOffWhy),
			rowMeta{class: ClassConfig})
	} else if len(auditEnvOff) > 0 {
		c.report.add(StatusGAP, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s: caller environment disables audit blocking via %s (value omitted)", verStr, strings.Join(auditEnvOff, ", ")),
			rowMeta{class: ClassConfig})
	} else if parseComposerVal(cfgOut, "audit.block-insecure") == "true" && parseComposerVal(cfgOut, "audit.block-abandoned") == "true" {
		c.report.add(StatusOK, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s reports audit.block-insecure=true and audit.block-abandoned=true", verStr), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s global config missing audit.block-insecure/block-abandoned", verStr),
			rowMeta{class: ClassConfig})
	}

	// Composer cooldown is stored under policy.cooldown.period / policy.cooldown.block.
	// COMPOSER_POLICY_COOLDOWN_PERIOD and _BLOCK outrank every file and are NOT
	// reflected in `composer config --global --list`. COMPOSER_NO_BLOCKING and
	// COMPOSER_NO_SECURITY_BLOCKING also disable cooldown blocking (P2B2-3).
	wantSec := policy.ComposerCooldownSeconds(c.wantHours)
	cdEnvOff := composerCooldownDisabledEnv(c.env)
	if ver.Less(policy.MustVersion("2.11.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
			fmt.Sprintf("composer %s ignores policy.cooldown (needs >= 2.11.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if policyOff {
		c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
			fmt.Sprintf("composer %s: %s — cooldown gate disabled", verStr, policyOffWhy),
			rowMeta{class: ClassConfig})
	} else if len(cdEnvOff) > 0 {
		c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
			fmt.Sprintf("composer %s: caller environment disables cooldown blocking via %s (value omitted)", verStr, strings.Join(cdEnvOff, ", ")),
			rowMeta{class: ClassConfig})
	} else {
		cper := parseComposerVal(cfgOut, "policy.cooldown.period")
		cpsrc := "global config"
		if ev := strings.TrimSpace(c.env["COMPOSER_POLICY_COOLDOWN_PERIOD"]); ev != "" {
			cper = ev
			cpsrc = "COMPOSER_POLICY_COOLDOWN_PERIOD"
		}
		cblk := parseComposerVal(cfgOut, "policy.cooldown.block")
		if ev := strings.TrimSpace(c.env["COMPOSER_POLICY_COOLDOWN_BLOCK"]); ev != "" {
			if isComposerFalsy(ev) {
				cblk = "false"
			} else {
				cblk = "true"
			}
		}
		ignCount, ignWild := parseComposerCooldownIgnores(cfgOut)
		if hasCompCfg {
			jCount, jWild := parseComposerJSONCooldownIgnores(compCfgData)
			if jWild {
				ignWild = true
			}
			if jCount > ignCount {
				ignCount = jCount
			}
		}
		sec, secOK := parseComposerPeriodSeconds(cper)
		switch {
		case cper == "" || cper == "null":
			c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s missing policy.cooldown.period >= %ds", verStr, wantSec),
				rowMeta{class: ClassConfig})
		case !secOK:
			c.report.add(StatusWEAK, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s reports unparsed cooldown period from %s", verStr, cpsrc),
				rowMeta{})
		case sec == 0:
			c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s cooldown period is 0 from %s (gate disabled)", verStr, cpsrc),
				rowMeta{class: ClassConfig})
		case cblk == "false":
			c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s sets policy.cooldown.block=false — packages inside the window install anyway", verStr),
				rowMeta{class: ClassConfig})
		case ignWild:
			c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s global policy.cooldown.ignore contains a wildcard matching all packages", verStr),
				rowMeta{class: ClassConfig})
		case sec < wantSec:
			c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s reports policy.cooldown.period=%ds from %s, below declared %ds (%dh); re-run sch apply", verStr, sec, cpsrc, wantSec, c.wantHours),
				rowMeta{class: ClassConfig})
		case ignCount > 0:
			c.report.add(StatusWEAK, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s reports cooldown %ds from %s, with %d scoped ignore entry(ies) (names omitted)", verStr, sec, cpsrc, ignCount),
				rowMeta{})
		default:
			c.report.add(StatusOK, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s reports policy.cooldown.period=%ds from %s (want >= %ds)", verStr, sec, cpsrc, wantSec),
				rowMeta{})
		}
	}

	// Composer 2.8.6+ honors COMPOSER_SKIP_SCRIPTS=<comma-separated event names>.
	skipRaw := strings.TrimSpace(c.env["COMPOSER_SKIP_SCRIPTS"])
	if ver.Less(policy.MustVersion("2.8.6")) {
		c.report.add(StatusGAP, EvidenceParsed, "composer lifecycle scripts blocked",
			fmt.Sprintf("composer %s ignores COMPOSER_SKIP_SCRIPTS (needs >= 2.8.6 or Phase 3 wrapper)", verStr),
			rowMeta{class: ClassToolchain})
	} else if skipRaw == "" {
		c.report.add(StatusGAP, EvidenceParsed, "composer lifecycle scripts blocked",
			"COMPOSER_SKIP_SCRIPTS is not active in this shell (needs login shell env layer or Phase 3 wrapper)",
			rowMeta{class: ClassToolchain})
	} else if missing := missingComposerSkipEvents(skipRaw); len(missing) == 0 {
		c.report.add(StatusOK, EvidenceParsed, "composer lifecycle scripts blocked",
			fmt.Sprintf("COMPOSER_SKIP_SCRIPTS covers core lifecycle events in this shell (composer %s)", verStr), rowMeta{})
	} else {
		c.report.add(StatusWEAK, EvidenceParsed, "composer lifecycle scripts blocked",
			fmt.Sprintf("COMPOSER_SKIP_SCRIPTS is set in this shell but omits core event(s): %s (raw value omitted)", summarizeList(missing, 5)),
			rowMeta{})
	}

	hits, skipped := c.walkUpFiles("composer.json")
	if len(hits) == 0 && len(skipped) == 0 {
		c.absRow("composer repo config override", "no composer.json at or above working directory")
	} else {
		var flagged []string
		for _, f := range hits {
			keys, uncertain := scanComposerJSONOverrides(f.data)
			if len(keys) > 0 {
				flagged = append(flagged, fmt.Sprintf("%s (%s)", trust.Quote(f.path), strings.Join(keys, ", ")))
			} else if uncertain {
				flagged = append(flagged, fmt.Sprintf("%s (unparsed JSON; not judged)", trust.Quote(f.path)))
			}
		}
		if len(skipped) > 0 {
			flagged = append(flagged, "untrusted/unreadable ancestor(s) not judged: "+summarizeList(skipped, 4))
		}
		if len(flagged) > 0 {
			c.report.add(StatusWEAK, EvidencePresent, "composer repo config override",
				"project composer.json override risk (values omitted): "+strings.Join(flagged, "; "), rowMeta{})
		} else {
			c.report.add(StatusOK, EvidencePresent, "composer repo config override",
				fmt.Sprintf("checked %d composer.json file(s); no override keys found", len(hits)), rowMeta{})
		}
	}
}

// readComposerGlobalConfig mirrors Composer's Factory::getHomeDir() under
// c.env (XDG directory first when XDG_CONFIG_HOME or any other XDG_* var is
// present in env or /etc/xdg exists, then ~/.composer; stops at the FIRST
// existing directory without falling through past an empty/untrusted XDG
// composer/ dir; P2B2-6, P2B3-2, P2B4-1).
func (c *runCtx) readComposerGlobalConfig() ([]byte, bool) {
	if c.opts.Home == "" {
		return nil, false
	}
	var dirs []string
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		dirs = append(dirs, filepath.Join(x, "composer"))
	} else if hasAnyXDGEnv(c.env) {
		dirs = append(dirs, filepath.Join(c.opts.Home, ".config", "composer"))
	} else {
		dh, err := c.opts.Resolver.OpenDir("/etc/xdg", c.opts.Policy)
		if err == nil {
			dh.Close()
			dirs = append(dirs, filepath.Join(c.opts.Home, ".config", "composer"))
		} else if !isNotExist(err) {
			// /etc/xdg exists even if untrusted; PHP is_dir('/etc/xdg') still returns true.
			dirs = append(dirs, filepath.Join(c.opts.Home, ".config", "composer"))
		}
	}
	dirs = append(dirs, filepath.Join(c.opts.Home, ".composer"))
	for _, d := range dirs {
		dh, err := c.opts.Resolver.OpenDir(d, c.opts.Policy)
		if err == nil {
			dh.Close()
			return c.readUserFile(filepath.Join(d, "config.json"))
		}
		if !isNotExist(err) {
			return nil, false
		}
	}
	return nil, false
}

func hasAnyXDGEnv(env map[string]string) bool {
	for k := range env {
		if strings.HasPrefix(k, "XDG_") {
			return true
		}
	}
	return false
}

func composerCooldownDisabledEnv(env map[string]string) []string {
	var bad []string
	for _, k := range []string{"COMPOSER_NO_BLOCKING", "COMPOSER_NO_SECURITY_BLOCKING"} {
		if v, ok := env[k]; ok && isTruthyEnv(v) {
			bad = append(bad, k)
		}
	}
	return bad
}

func composerAuditDisabledEnv(env map[string]string) []string {
	var bad []string
	for _, k := range []string{"COMPOSER_NO_SECURITY_BLOCKING", "COMPOSER_NO_BLOCKING", "COMPOSER_NO_AUDIT"} {
		if v, ok := env[k]; ok && isTruthyEnv(v) {
			bad = append(bad, k)
		}
	}
	for _, k := range []string{"COMPOSER_POLICY_ADVISORIES_BLOCK", "COMPOSER_POLICY_ABANDONED_BLOCK", "COMPOSER_POLICY_MALWARE_BLOCK", "COMPOSER_SECURITY_BLOCKING_ABANDONED"} {
		if v, ok := env[k]; ok && v != "" && isComposerFalsy(v) {
			bad = append(bad, k)
		}
	}
	if v, ok := env["COMPOSER_AUDIT_ABANDONED"]; ok && strings.TrimSpace(v) != "" && !strings.EqualFold(strings.TrimSpace(v), "fail") {
		bad = append(bad, "COMPOSER_AUDIT_ABANDONED")
	}
	return bad
}

var composerAllWildcardRe = regexp.MustCompile(`^\*+(?:/\*+)?$`)

// isComposerAllWildcard reports whether pat matches every vendor/package in
// Composer's BasePackage::packageNameToRegexp (where `*` becomes `.*`, so `*`,
// `*/*`, `**`, `**/*`, `*/**`, etc. all exempt every package; P2B3-3).
func isComposerAllWildcard(pat string) bool {
	return composerAllWildcardRe.MatchString(strings.TrimSpace(pat))
}

// parseComposerJSONCooldownIgnores inspects config.policy.cooldown.ignore
// directly in global config.json so empty nested maps like `{"*": {}}` (which
// Composer flattens to zero `--list` lines) cannot bypass verification (P2B2-2).
func parseComposerJSONCooldownIgnores(data []byte) (count int, wildcard bool) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return 0, false
	}
	cfg, _ := doc["config"].(map[string]any)
	pol, _ := cfg["policy"].(map[string]any)
	cd, _ := pol["cooldown"].(map[string]any)
	ign, exists := cd["ignore"]
	if !exists || ign == nil {
		return 0, false
	}
	switch x := ign.(type) {
	case []any:
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				continue
			}
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if isComposerAllWildcard(s) {
				wildcard = true
			}
			count++
		}
	case map[string]any:
		for k, v := range x {
			pat := strings.TrimSpace(k)
			if pat == "" {
				continue
			}
			if b, isBool := v.(bool); isBool && !b {
				continue
			}
			if isComposerAllWildcard(pat) {
				wildcard = true
			}
			count++
		}
	}
	return count, wildcard
}

func scanComposerJSONOverrides(data []byte) (keys []string, uncertain bool) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return nil, true
	}
	found := map[string]bool{}
	if _, ok := doc["scripts"]; ok {
		found["scripts"] = true
	}
	if rawCfg, ok := doc["config"]; ok {
		cfg, ok := rawCfg.(map[string]any)
		if !ok {
			uncertain = true
		} else {
			for _, k := range []string{"allow-plugins", "audit", "policy", "secure-http"} {
				if _, has := cfg[k]; has {
					found[k] = true
				}
			}
		}
	}
	for _, k := range []string{"allow-plugins", "audit", "policy", "scripts", "secure-http"} {
		if found[k] {
			keys = append(keys, k)
		}
	}
	return keys, uncertain
}

func parseComposerVal(out, key string) string {
	prefix := "[" + key + "]"
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, prefix) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(t, prefix))
		// Strip trailing " (source)" annotation if present (composer --source).
		if idx := strings.LastIndex(rest, " ("); idx >= 0 && strings.HasSuffix(rest, ")") {
			rest = strings.TrimSpace(rest[:idx])
		}
		return rest
	}
	return ""
}

func parseComposerAllowPlugins(out string) (top string, allowedCount int) {
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "[allow-plugins") {
			continue
		}
		closeIdx := strings.IndexByte(t, ']')
		if closeIdx < 0 {
			continue
		}
		k := t[1:closeIdx]
		val := strings.TrimSpace(t[closeIdx+1:])
		if idx := strings.LastIndex(val, " ("); idx >= 0 && strings.HasSuffix(val, ")") {
			val = strings.TrimSpace(val[:idx])
		}
		if k == "allow-plugins" {
			top = val
		} else if strings.HasPrefix(k, "allow-plugins.") && val != "false" {
			allowedCount++
		}
	}
	return top, allowedCount
}

func parseComposerCooldownIgnores(out string) (count int, wildcard bool) {
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "[policy.cooldown.ignore") {
			continue
		}
		closeIdx := strings.IndexByte(t, ']')
		if closeIdx < 0 {
			continue
		}
		k := t[1:closeIdx]
		val := strings.TrimSpace(t[closeIdx+1:])
		if idx := strings.LastIndex(val, " ("); idx >= 0 && strings.HasSuffix(val, ")") {
			val = strings.TrimSpace(val[:idx])
		}
		if k == "policy.cooldown.ignore" {
			if val == "" || val == "[]" || val == "{}" || val == "false" {
				continue
			}
			// Real composer 2.11.3 formats JSON arrays as `[*]`, `[*/*]`, `[a/b, *]` (P2B1-8).
			inner := val
			if strings.HasPrefix(inner, "[") && strings.HasSuffix(inner, "]") {
				inner = strings.TrimSpace(inner[1 : len(inner)-1])
			}
			if inner == "" {
				continue
			}
			for _, part := range strings.Split(inner, ",") {
				elem := strings.Trim(strings.TrimSpace(part), `"'`)
				if elem == "" {
					continue
				}
				if isComposerAllWildcard(elem) {
					wildcard = true
				}
				seen[elem] = true
			}
			continue
		}
		if strings.HasPrefix(k, "policy.cooldown.ignore.") {
			pat := strings.TrimPrefix(k, "policy.cooldown.ignore.")
			rootPat, _, _ := strings.Cut(pat, ".")
			if isComposerAllWildcard(pat) || isComposerAllWildcard(rootPat) || isComposerAllWildcard(val) {
				wildcard = true
			}
			seen[rootPat] = true
		}
	}
	return len(seen), wildcard
}

func isComposerFalsy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off":
		return true
	}
	return false
}

func composerPolicyDisabled(cfgOut string, env map[string]string) (bool, string) {
	if ev := strings.TrimSpace(env["COMPOSER_POLICY"]); ev != "" {
		if isComposerFalsy(ev) {
			return true, "COMPOSER_POLICY disables policy checks"
		}
		return false, ""
	}
	if parseComposerVal(cfgOut, "policy") == "false" {
		return true, "global config sets policy=false"
	}
	return false, ""
}

var composerPeriodRe = regexp.MustCompile(`^([0-9]+)\s*(seconds?|minutes?|hours?|days?|weeks?|[smhdw])?$`)

func parseComposerPeriodSeconds(v string) (int, bool) {
	s := strings.ToLower(strings.TrimSpace(v))
	m := composerPeriodRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 0 {
		return 0, false
	}
	mult := 1
	switch m[2] {
	case "", "s", "second", "seconds":
		mult = 1
	case "m", "minute", "minutes":
		mult = 60
	case "h", "hour", "hours":
		mult = 3600
	case "d", "day", "days":
		mult = 86400
	case "w", "week", "weeks":
		mult = 604800
	default:
		return 0, false
	}
	if mult > 1 && n > (1<<30)/mult {
		return 1 << 30, true
	}
	return n * mult, true
}

var coreComposerSkipEvents = []string{
	"pre-install-cmd",
	"post-install-cmd",
	"pre-update-cmd",
	"post-update-cmd",
	"pre-autoload-dump",
	"post-autoload-dump",
	"pre-package-install",
	"post-package-install",
	"pre-package-update",
	"post-package-update",
}

func missingComposerSkipEvents(raw string) []string {
	have := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if e := strings.TrimSpace(part); e != "" {
			have[e] = true
		}
	}
	var missing []string
	for _, req := range coreComposerSkipEvents {
		if !have[req] {
			missing = append(missing, req)
		}
	}
	return missing
}

// ---- 9. bundler ----

func (c *runCtx) checkBundler() {
	bundleVirt, bin, ok := c.findTool("bundle")
	if !ok && c.refused["bundle"].why != "" {
		cfgData, hasCfg := c.readUserFile(filepath.Join(c.opts.Home, ".bundle", "config"))
		frozenGap := ""
		if !(hasCfg && strings.EqualFold(parseYAMLKeyVal(string(cfgData), "BUNDLE_FROZEN"), "true")) {
			frozenGap = "~/.bundle/config missing BUNDLE_FROZEN: true"
		}
		cdGap := ""
		want := policy.BundlerCooldownDays(c.wantHours)
		if d, err := strconv.Atoi(parseYAMLKeyVal(string(cfgData), "BUNDLE_COOLDOWN")); !hasCfg || err != nil || d < want {
			cdGap = fmt.Sprintf("~/.bundle/config missing BUNDLE_COOLDOWN >= %d day(s)", want)
		}
		c.unconfirmed("bundler lockfile pinning", c.toolWhy("bundle", bundleVirt), frozenGap)
		c.unconfirmed("bundler publish-age gate", c.toolWhy("bundle", bundleVirt), cdGap)
		c.unconfirmed("bundler local config override", c.toolWhy("bundle", bundleVirt), "")
		return
	}
	if !ok {
		c.absRow("bundler lockfile pinning", "bundler not installed")
		c.absRow("bundler publish-age gate", "bundler not installed")
		c.absRow("bundler local config override", "bundler not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	cfgData, hasCfg := c.readUserFile(filepath.Join(c.opts.Home, ".bundle", "config"))
	cfgStr := string(cfgData)
	if ev, hasEv := c.env["BUNDLE_FROZEN"]; hasEv && strings.TrimSpace(ev) != "" && isComposerFalsy(ev) {
		c.report.add(StatusGAP, EvidencePresent, "bundler lockfile pinning",
			"caller environment disables frozen mode via BUNDLE_FROZEN (value omitted)", rowMeta{class: ClassConfig})
	} else if hasCfg && strings.EqualFold(parseYAMLKeyVal(cfgStr, "BUNDLE_FROZEN"), "true") {
		c.report.add(StatusWEAK, EvidencePresent, "bundler lockfile pinning",
			"~/.bundle/config sets BUNDLE_FROZEN: true (file presence check; Ruby still runs extconf.rb on native gems)", rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "bundler lockfile pinning",
			"~/.bundle/config missing BUNDLE_FROZEN: true; run sch apply", rowMeta{class: ClassConfig})
	}
	wantBundlerDays := policy.BundlerCooldownDays(c.wantHours)
	cdVal := parseYAMLKeyVal(cfgStr, "BUNDLE_COOLDOWN")
	cdDays, cdErr := strconv.Atoi(cdVal)
	cdEnvBad := false
	if ev := strings.TrimSpace(c.env["BUNDLE_COOLDOWN"]); ev != "" {
		if d, err := parsePosFloat(ev); err != nil || d < float64(wantBundlerDays) {
			cdEnvBad = true
		}
	}
	if !verOK || !hasVer {
		cdGap := ""
		if !(hasCfg && cdErr == nil && cdDays >= wantBundlerDays) {
			cdGap = fmt.Sprintf("~/.bundle/config missing BUNDLE_COOLDOWN >= %d day(s)", wantBundlerDays)
		}
		c.unconfirmed("bundler publish-age gate", c.toolWhy("bundle", bundleVirt), cdGap)
	} else if ver.Less(policy.MustVersion("4.0.13")) {
		c.report.add(StatusGAP, EvidenceParsed, "bundler publish-age gate",
			fmt.Sprintf("bundler %s does NOT implement cooldown (added in 4.0.13); key is written and ignored", verStr),
			rowMeta{class: ClassToolchain})
	} else if cdEnvBad {
		c.report.add(StatusGAP, EvidencePresent, "bundler publish-age gate",
			fmt.Sprintf("bundler %s: caller environment lowers cooldown via BUNDLE_COOLDOWN (value omitted; want >= %d day(s))", verStr, wantBundlerDays),
			rowMeta{class: ClassConfig})
	} else if hasCfg && cdErr == nil && cdDays >= wantBundlerDays {
		c.report.add(StatusWEAK, EvidencePresent, "bundler publish-age gate",
			fmt.Sprintf("bundler %s and ~/.bundle/config sets BUNDLE_COOLDOWN=%d day(s) (want >= %d; file presence check)", verStr, cdDays, wantBundlerDays), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "bundler publish-age gate",
			fmt.Sprintf("bundler %s: ~/.bundle/config missing BUNDLE_COOLDOWN >= %d day(s)", verStr, wantBundlerDays), rowMeta{class: ClassConfig})
	}
	if hits, skipped := c.walkUpFiles(filepath.Join(".bundle", "config")); len(hits) > 0 || len(skipped) > 0 {
		var ps []string
		for _, f := range hits {
			ps = append(ps, trust.Quote(f.path))
		}
		if len(skipped) > 0 {
			ps = append(ps, "untrusted/unreadable ancestor(s) not judged: "+summarizeList(skipped, 4))
		}
		c.report.add(StatusWEAK, EvidencePresent, "bundler local config override",
			"project .bundle/config override risk: "+strings.Join(ps, ", "), rowMeta{})
	} else {
		c.absRow("bundler local config override", "no project .bundle/config at or above working directory")
	}
}

// ---- 10. cargo, deno, maven, gradle, nuget ----

func (c *runCtx) checkCargo() {
	if !c.hasTool("cargo") {
		c.absRow("cargo publish-age gate", "cargo not installed")
		return
	}
	cargoHome := filepath.Join(c.opts.Home, ".cargo")
	if ch := probe.CleanAbsEnv(c.env["CARGO_HOME"]); ch != "" {
		cargoHome = ch
	}
	cp := filepath.Join(cargoHome, "cooldown.toml")
	if data, ok := c.readUserFile(cp); ok {
		rawAge := findTOMLSectionString(string(data), "registry", "global-min-publish-age")
		if sec, sok := parseComposerPeriodSeconds(rawAge); sok && sec >= c.wantHours*3600 {
			// Nothing in force reads this file. cargo itself reads config.toml
			// only (its native gate, cargo 1.100+, is
			// registry.global-min-publish-age there): MEASURED on cargo 1.100.1,
			// a value cargo rejects in cooldown.toml changed nothing and the
			// same value in config.toml failed the command (docs/v3/README.md).
			// cargo-cooldown reads it, but only when cargo is run through it,
			// which takes a wrapper, and v3 has none before Phase 3.
			c.report.add(StatusGAP, EvidencePresent, "cargo publish-age gate",
				fmt.Sprintf("%s sets [registry] global-min-publish-age (%dh >= %dh), but nothing in force reads it: cargo reads config.toml, not cooldown.toml, and only cargo-cooldown reads this file, when a wrapper routes cargo through it (v3 wrappers: Phase 3)", trust.Quote(cp), sec/3600, c.wantHours),
				rowMeta{class: ClassToolchain})
			return
		}
		c.report.add(StatusGAP, EvidencePresent, "cargo publish-age gate",
			fmt.Sprintf("%s missing active [registry] global-min-publish-age >= %dh; run sch apply", trust.Quote(cp), c.wantHours),
			rowMeta{class: ClassConfig})
		return
	}
	c.report.add(StatusGAP, EvidencePresent, "cargo publish-age gate",
		"cargo cooldown.toml missing; run sch apply", rowMeta{class: ClassConfig})
}

func (c *runCtx) checkDeno() {
	if !c.hasTool("deno") {
		c.absRow("deno publish-age gate", "deno not installed")
		return
	}
	if c.wantWrappers {
		c.report.add(StatusGAP, EvidencePresent, "deno publish-age gate",
			"deno age gate wrapper not built yet (Phase 3)", rowMeta{class: ClassToolchain})
		return
	}
	c.report.add(StatusWEAK, EvidencePresent, "deno publish-age gate",
		"deno installed; cooldown wrapper is scheduled for Phase 3", rowMeta{})
}

func (c *runCtx) checkMavenGradleNuget() {
	jvmHome := c.opts.JVMHome
	if jvmHome == "" {
		jvmHome = c.opts.Home
	}
	if !c.hasTool("mvn") {
		c.absRow("maven", "mvn not installed")
	} else {
		c.foundMaven = true
		p := filepath.Join(jvmHome, ".m2", "settings.xml")
		if data, ok := c.readUserFile(p); ok && mavenHasFailChecksumPolicy(data) {
			c.report.add(StatusWEAK, EvidencePresent, "maven settings honored",
				fmt.Sprintf("%s sets <checksumPolicy>fail</checksumPolicy> (file presence check)", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "maven settings honored",
				fmt.Sprintf("%s missing active <checksumPolicy>fail</checksumPolicy>; run sch apply", trust.Quote(p)), rowMeta{class: ClassConfig})
		}
	}

	if !c.hasTool("gradle") {
		c.absRow("gradle HTTPS-only repos", "gradle not installed")
	} else {
		c.foundGradle = true
		gHome := filepath.Join(jvmHome, ".gradle")
		if gh := probe.CleanAbsEnv(c.env["GRADLE_USER_HOME"]); gh != "" {
			gHome = gh
		}
		p := filepath.Join(gHome, "init.d", "supply-chain-security.gradle")
		if _, ok := c.readUserFile(p); ok {
			c.report.add(StatusWEAK, EvidencePresent, "gradle HTTPS-only repos",
				fmt.Sprintf("%s present (file presence check)", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "gradle HTTPS-only repos",
				fmt.Sprintf("%s missing; run sch apply", trust.Quote(p)), rowMeta{class: ClassConfig})
		}
	}

	if !c.hasTool("dotnet") {
		c.absRow("nuget config read by dotnet", "dotnet not installed")
	} else {
		dHome := c.opts.Home
		if dh := probe.CleanAbsEnv(c.env["DOTNET_CLI_HOME"]); dh != "" {
			dHome = dh
		}
		p := filepath.Join(dHome, ".nuget", "NuGet", "NuGet.Config")
		if ev, hasEv := c.env["DOTNET_NUGET_SIGNATURE_VERIFICATION"]; hasEv && strings.TrimSpace(ev) != "" && isComposerFalsy(ev) {
			c.report.add(StatusGAP, EvidencePresent, "nuget config read by dotnet",
				"caller environment disables NuGet signature verification via DOTNET_NUGET_SIGNATURE_VERIFICATION (value omitted)",
				rowMeta{class: ClassConfig})
		} else if data, ok := c.readUserFile(p); ok && nugetConfigHardened(data) {
			c.report.add(StatusWEAK, EvidencePresent, "nuget config read by dotnet",
				fmt.Sprintf("%s sets signatureValidationMode=require, <trustedSigners>, and <clear /> (file presence check)", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "nuget config read by dotnet",
				fmt.Sprintf("%s missing hardening settings (signatureValidationMode=require, trustedSigners, clear); run sch apply", trust.Quote(p)), rowMeta{class: ClassConfig})
		}
	}
}

var (
	xmlCommentRe  = regexp.MustCompile(`(?s)<!--.*?-->`)
	mvnFailRe     = regexp.MustCompile(`(?i)<checksumPolicy>\s*fail\s*</checksumPolicy>`)
	mvnWeakRe     = regexp.MustCompile(`(?i)<checksumPolicy>\s*(?:warn|ignore)\s*</checksumPolicy>`)
	nugetSigRe    = regexp.MustCompile(`(?is)<add\s+[^>]*key\s*=\s*"signatureValidationMode"[^>]*value\s*=\s*"require"[^>]*>`)
	nugetSigRevRe = regexp.MustCompile(`(?is)<add\s+[^>]*value\s*=\s*"require"[^>]*key\s*=\s*"signatureValidationMode"[^>]*>`)
	nugetClearRe  = regexp.MustCompile(`(?i)<clear\s*/?>`)
)

func mavenHasFailChecksumPolicy(data []byte) bool {
	if selfcheck.Classify(selfcheck.Maven, data) == selfcheck.Ours {
		return true
	}
	clean := xmlCommentRe.ReplaceAllString(string(data), "")
	return mvnFailRe.MatchString(clean) && !mvnWeakRe.MatchString(clean)
}

func nugetConfigHardened(data []byte) bool {
	if selfcheck.Classify(selfcheck.NuGet, data) == selfcheck.Ours {
		return true
	}
	clean := xmlCommentRe.ReplaceAllString(string(data), "")
	return (nugetSigRe.MatchString(clean) || nugetSigRevRe.MatchString(clean)) && strings.Contains(clean, "<trustedSigners>") && nugetClearRe.MatchString(clean)
}

// ---- small pure helpers ----

func firstLine(s string) string {
	s = strings.TrimLeft(s, "\r\n")
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

var strictPosDecimalRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?$`)

// parsePosFloat accepts only strict, finite ASCII non-negative decimal numbers
// (rejecting Infinity, Inf, +Inf, NaN, underscores like 1_000, signs, and
// scientific notation, which npm/pnpm reject or clear to null; P2B2-1).
func parsePosFloat(s string) (float64, error) {
	t := strings.TrimSpace(s)
	if !strictPosDecimalRe.MatchString(t) {
		return 0, fmt.Errorf("invalid number")
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0 || f-f != 0 {
		return 0, fmt.Errorf("invalid number")
	}
	return f, nil
}

func findTOMLString(body, key string) string {
	for _, m := range tomlStrRe.FindAllStringSubmatch(body, -1) {
		if m[1] == key {
			return m[2]
		}
	}
	return ""
}

func findTOMLInt(body, key string) (int, bool) {
	for _, m := range tomlIntRe.FindAllStringSubmatch(body, -1) {
		if m[1] == key {
			if n, err := strconv.Atoi(m[2]); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func parseYAMLKeyVal(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || t == "---" {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		return strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return ""
}

func parseIniSectionVal(body, section, key string) string {
	cur := ""
	val := ""
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		if t[0] == '[' && strings.HasSuffix(t, "]") {
			cur = strings.ToLower(strings.TrimSpace(t[1 : len(t)-1]))
			continue
		}
		if cur != strings.ToLower(section) {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			val = strings.TrimSpace(v)
		}
	}
	return val
}

func findTOMLSectionInt(body, section, key string) (int, bool) {
	cur := ""
	var out int
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if t[0] == '[' {
			hdr := t
			if ci := strings.IndexByte(hdr, '#'); ci >= 0 {
				hdr = strings.TrimSpace(hdr[:ci])
			}
			if strings.HasSuffix(hdr, "]") {
				cur = strings.TrimSpace(hdr[1 : len(hdr)-1])
				continue
			}
		}
		if cur != section {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		if ci := strings.IndexByte(v, '#'); ci >= 0 {
			v = v[:ci]
		}
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			out = n
			found = true
		}
	}
	return out, found
}

func findTOMLSectionString(body, section, key string) string {
	cur := ""
	out := ""
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if t[0] == '[' {
			hdr := t
			if ci := strings.IndexByte(hdr, '#'); ci >= 0 {
				hdr = strings.TrimSpace(hdr[:ci])
			}
			if strings.HasSuffix(hdr, "]") {
				cur = strings.TrimSpace(hdr[1 : len(hdr)-1])
				continue
			}
		}
		if cur != section {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' {
			if end := strings.IndexByte(v[1:], '"'); end >= 0 {
				out = v[1 : 1+end]
			}
		}
	}
	return out
}

var (
	plainYAMLColonRe  = regexp.MustCompile(`^([A-Za-z0-9_.-]+)[ \t]*:(?:[ \t]+(.*)|[ \t]*)$`)
	plainYAMLWSRe     = regexp.MustCompile(`^([A-Za-z0-9_.-]+)[ \t]+(.*)$`)
	quotedYAMLColonRe = regexp.MustCompile(`^(?:"([A-Za-z0-9_.-]+)"|'([A-Za-z0-9_.-]+)')([ \t]*:(?:[ \t]+(.*)|[ \t]*))$`)
	quotedYAMLWSRe    = regexp.MustCompile(`^(?:"([A-Za-z0-9_.-]+)"|'([A-Za-z0-9_.-]+)')[ \t]+(.*)$`)
	docStartPrefixRe  = regexp.MustCompile(`^---[ \t]+(.*)$`)
	yamlAnchorAliasRe = regexp.MustCompile(`(?:^|[:,\-\[\s])[&*!][A-Za-z0-9_!\-<]`)
)

func isYAMLBlockHeader(rest string) bool {
	s := strings.TrimSpace(rest)
	if s == "" || s[0] == '#' {
		return true
	}
	return s[0] == '|' || s[0] == '>'
}

// scanYAMLOrRCKeys scans project .yarnrc.yml / .yarnrc / pnpm-workspace.yaml
// using a strict positive allowlist (docs/verify.md, P2B2-5, P2B3-1): any NUL
// byte, Unicode line separator (U+0085, U+2028, U+2029), `# yarn lockfile v1`,
// flow braces, YAML tag (`!`), explicit key (`?`), anchor/alias (`&`/`*`),
// merge key (`<<:`), backslash escape/continuation, indented top-level line
// (not following a column-0 YAML `key:` block header), tab indentation, or
// top-level line outside simple unescaped `[A-Za-z0-9_.-]+` keys sets
// uncertain=true so nothing fails open.
func scanYAMLOrRCKeys(data []byte, wantKeys []string) (keys []string, uncertain bool) {
	raw := string(data)
	if strings.IndexByte(raw, 0) >= 0 ||
		strings.ContainsRune(raw, '\u0085') ||
		strings.ContainsRune(raw, '\u2028') ||
		strings.ContainsRune(raw, '\u2029') ||
		strings.Contains(strings.ToLower(raw), "# yarn lockfile v1") {
		return nil, true
	}
	body := strings.TrimPrefix(raw, "\xef\xbb\xbf")
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")

	wantSet := map[string]bool{}
	for _, wk := range wantKeys {
		wantSet[wk] = true
	}
	found := map[string]bool{}
	allowIndentedChild := false
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if t == "---" || t == "..." {
			allowIndentedChild = false
			continue
		}
		if dm := docStartPrefixRe.FindStringSubmatch(line); dm != nil {
			allowIndentedChild = false
			line = strings.TrimLeft(dm[1], " \t")
			t = strings.TrimSpace(line)
			if t == "" || t[0] == '#' {
				continue
			}
		}
		if strings.HasSuffix(t, `\`) || strings.ContainsAny(t, "{}") || strings.Contains(t, "<<:") ||
			strings.Contains(t, `\u`) || strings.Contains(t, `\U`) || strings.Contains(t, `\x`) ||
			yamlAnchorAliasRe.MatchString(t) {
			uncertain = true
		}
		indented := line[0] == ' ' || line[0] == '\t'
		if indented {
			if !allowIndentedChild || line[0] == '\t' || t[0] == '?' || t[0] == '!' || t[0] == '&' || t[0] == '*' {
				uncertain = true
			}
			continue
		}
		keyTok := ""
		isColon := false
		rest := ""
		if m := plainYAMLColonRe.FindStringSubmatch(line); m != nil {
			keyTok, isColon, rest = m[1], true, m[2]
		} else if m := quotedYAMLColonRe.FindStringSubmatch(line); m != nil {
			if m[1] != "" {
				keyTok = m[1]
			} else {
				keyTok = m[2]
			}
			isColon, rest = true, m[4]
		} else if m := plainYAMLWSRe.FindStringSubmatch(line); m != nil {
			keyTok = m[1]
		} else if m := quotedYAMLWSRe.FindStringSubmatch(line); m != nil {
			if m[1] != "" {
				keyTok = m[1]
			} else {
				keyTok = m[2]
			}
		} else {
			// Unrecognized top-level construct (e.g. `!!str`, `? key`, escaped
			// `"yarn\-path"`, multiline key, flow sequence, etc.): fail closed.
			allowIndentedChild = false
			uncertain = true
			continue
		}
		allowIndentedChild = isColon && isYAMLBlockHeader(rest)
		if wantSet[keyTok] {
			found[keyTok] = true
		}
	}
	for _, wk := range wantKeys {
		if found[wk] {
			keys = append(keys, wk)
		}
	}
	return keys, uncertain
}

func joinInts(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, ", ")
}
