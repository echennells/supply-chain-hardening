//go:build linux || darwin

package verify

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func (c *runCtx) findTool(name string) (virt, bin string, ok bool) {
	virt, bin = probe.LookPath(c.opts.Resolver, c.opts.Policy, c.rootHost, name, c.searchPath)
	if bin == "" {
		return "", "", false
	}
	c.checkedTools[name] = virt
	return virt, bin, true
}

// walkUpFiles searches WorkDir and each ancestor directory up to "/" (bounded
// to 64 levels) returning trusted readable files matching filename, closest first.
// Always returns nil when running as root or when WorkDir is unset.
func (c *runCtx) walkUpFiles(names ...string) []struct {
	path string
	data []byte
} {
	if c.skipWorkdir || c.isRoot {
		return nil
	}
	dir := probe.CleanAbsEnv(c.opts.WorkDir)
	if dir == "" || dir == "/" {
		return nil
	}
	homeClean := probe.CleanAbsEnv(c.opts.Home)
	var out []struct {
		path string
		data []byte
	}
	for depth := 0; depth < 64 && dir != "" && dir != "/"; depth++ {
		if homeClean != "" && dir == homeClean {
			// Skip user's own home dir so ~/.npmrc or ~/.yarnrc.yml is not mistaken for a repo override.
			break
		}
		for _, n := range names {
			p := filepath.Join(dir, n)
			if data, ok := c.readUserFile(p); ok {
				out = append(out, struct {
					path string
					data []byte
				}{path: p, data: data})
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return out
}

func (c *runCtx) absRow(protection, detail string) {
	c.report.add(StatusNA, c.report.absentEvidence(), protection, detail, rowMeta{skipTools: true})
}

// ---- 1. npm ----

func (c *runCtx) checkNpm() {
	virt, bin, ok := c.findTool("npm")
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

	// Lifecycle scripts.
	ignoreScripts, hasIgnore := npmBoolSetting(cfg, parsedJSON, cfgText, "ignore-scripts")
	switch {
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
		c.report.add(StatusGAP, EvidenceFunctional, "npm age gate",
			fmt.Sprintf("npm (%s) did not report a valid semver version; age gate could not be judged", trust.Quote(virt)),
			rowMeta{class: ClassToolchain})
	case ver.Less(policy.MustVersion("11.10.0")):
		c.report.add(StatusGAP, EvidenceFunctional, "npm age gate",
			fmt.Sprintf("npm %s does NOT implement min-release-age (added in npm 11.10.0); key is written where safe and activates once npm >= 11.10.0", verStr),
			rowMeta{class: ClassToolchain})
	default:
		beforeSet, beforeChecked := npmBeforeState(cfg, parsedJSON, cfgText, hasPlain, c.env)
		if beforeSet {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports an active `before` setting (including before=null or NPM_CONFIG_BEFORE), which overrides min-release-age; re-run sch apply to strip it", verStr),
				rowMeta{class: ClassConfig})
		} else if days, ok := npmFloatSetting(cfg, parsedJSON, cfgText, "min-release-age"); !ok || days < float64(wantDays) {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age below required %d day(s) (%dh window); re-run sch apply", verStr, wantDays, c.wantHours),
				rowMeta{class: ClassConfig})
		} else if !beforeChecked {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age=%g day(s), but plain `npm config list` failed so explicit before=null could not be ruled out", verStr, days),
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

	// Repo-local .npmrc override scan (plain file read, zero execution).
	repoHits := c.walkUpFiles(".npmrc")
	if len(repoHits) == 0 {
		c.absRow("npm repo config override", "no project .npmrc at or above working directory")
		return
	}
	var reasons []string
	for _, f := range repoHits {
		body := string(f.data)
		var keys []string
		for _, k := range []string{"ignore-scripts", "ignore_scripts", "ignoreScripts", "min-release-age", "min_release_age", "before", "ignore-extension", "allow-git", "script-shell", "logs-dir"} {
			if hasIniKeyAssignment(body, k) {
				keys = append(keys, k)
			}
		}
		if lns := npmrc.WildcardExcludeLines(f.data); len(lns) > 0 {
			keys = append(keys, "min-release-age-exclude(*)")
		}
		if len(keys) > 0 {
			reasons = append(reasons, fmt.Sprintf("%s sets %s", trust.Quote(f.path), strings.Join(keys, ", ")))
		}
	}
	if len(reasons) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "npm repo config override",
			fmt.Sprintf("project .npmrc defines security-sensitive key(s) (values omitted) that outrank user config without env vars: %s", strings.Join(reasons, "; ")),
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
	if _, ok := env["NPM_CONFIG_BEFORE"]; ok {
		return true, true
	}
	if _, ok := env["npm_config_before"]; ok {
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
		return strings.TrimSpace(xs) == "*"
	case []any:
		for _, item := range xs {
			if s, ok := item.(string); ok && strings.TrimSpace(s) == "*" {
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
	_, bin, ok := c.findTool("yarn")
	if !ok {
		c.absRow("yarn age gate", "yarn not installed")
		c.absRow("yarn lifecycle scripts blocked", "yarn not installed")
		c.absRow("yarn repo config override", "yarn not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	if !verOK || !hasVer {
		c.report.add(StatusGAP, EvidenceFunctional, "yarn age gate",
			"yarn --version returned no version (offline Corepack shim or uninitialized yarn)",
			rowMeta{class: ClassToolchain})
		c.report.add(StatusGAP, EvidenceFunctional, "yarn lifecycle scripts blocked",
			"yarn --version returned no version (offline Corepack shim or uninitialized yarn)",
			rowMeta{class: ClassToolchain})
	} else if ver.Less(policy.MustVersion("2.0.0")) {
		c.report.add(StatusGAP, EvidenceFunctional, "yarn hardening",
			fmt.Sprintf("yarn %s is Yarn Classic and ignores .yarnrc.yml entirely (needs Yarn 4.10+ for age gate)", verStr),
			rowMeta{class: ClassToolchain})
	} else {
		esOut, esOK := c.runTool(bin, c.childEnv, "config", "get", "enableScripts")
		if esOK && strings.EqualFold(strings.TrimSpace(firstLine(esOut)), "false") {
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

	hits := c.walkUpFiles(".yarnrc.yml", ".yarnrc")
	if len(hits) == 0 {
		c.absRow("yarn repo config override", "no .yarnrc.yml at or above working directory")
		return
	}
	var flagged []string
	for _, f := range hits {
		b := string(f.data)
		var keys []string
		for _, k := range []string{"enableScripts", "npmMinimalAgeGate", "enableHardenedMode", "yarnPath", "plugins"} {
			if hasYAMLOrIniKey(b, k) {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			flagged = append(flagged, fmt.Sprintf("%s (%s)", trust.Quote(f.path), strings.Join(keys, ", ")))
		}
	}
	if len(flagged) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "yarn repo config override",
			"project yarn config sets key(s) that can override global settings: "+strings.Join(flagged, "; "),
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
	_, bin, ok := c.findTool("pnpm")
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
		c.report.add(StatusGAP, EvidenceFunctional, "pnpm lifecycle scripts blocked",
			"pnpm --version returned no version (offline Corepack shim or uninitialized pnpm)",
			rowMeta{class: ClassToolchain})
		c.report.add(StatusGAP, EvidenceFunctional, "pnpm age gate",
			"pnpm --version returned no version (offline Corepack shim or uninitialized pnpm)",
			rowMeta{class: ClassToolchain})
		c.report.add(StatusWEAK, EvidencePresent, "pnpm repo config override",
			"pnpm did not report a version; project override precedence not verified", rowMeta{})
		return
	}

	isOut, isOK := c.runTool(bin, c.childEnv, "config", "get", "ignore-scripts")
	if isOK && strings.EqualFold(strings.TrimSpace(firstLine(isOut)), "true") {
		c.report.add(StatusOK, EvidenceParsed, "pnpm lifecycle scripts blocked",
			fmt.Sprintf("pnpm %s reports ignore-scripts=true", verStr), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm lifecycle scripts blocked",
			fmt.Sprintf("pnpm %s did not report ignore-scripts=true", verStr), rowMeta{class: ClassConfig})
	}

	wantMin := policy.PnpmMinReleaseAgeMinutes(c.wantHours)
	agOut, agOK := c.runTool(bin, c.childEnv, "config", "get", "minimum-release-age")
	if !agOK || strings.TrimSpace(agOut) == "" || strings.TrimSpace(agOut) == "undefined" {
		agOut, agOK = c.runTool(bin, c.childEnv, "config", "get", "minimumReleaseAge")
	}
	if n, err := strconv.Atoi(strings.TrimSpace(firstLine(agOut))); agOK && err == nil && n >= wantMin {
		c.report.add(StatusOK, EvidenceParsed, "pnpm age gate",
			fmt.Sprintf("pnpm %s reports minimumReleaseAge=%d minutes (want >= %d)", verStr, n, wantMin), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
			fmt.Sprintf("pnpm %s did not report minimumReleaseAge >= %d minutes", verStr, wantMin),
			rowMeta{class: ClassConfig})
	}

	if ver.Less(policy.MustVersion("11.0.0")) && !c.wantPnpmRC {
		c.report.add(StatusNA, EvidenceByDesign, "pnpm exotic-dep blocking",
			fmt.Sprintf("pnpm %s < 11 and --pnpm-block-exotic-subdeps not enabled", verStr), rowMeta{})
	} else {
		exOut, exOK := c.runTool(bin, c.childEnv, "config", "get", "block-exotic-subdeps")
		if !exOK || strings.TrimSpace(exOut) == "" || strings.TrimSpace(exOut) == "undefined" {
			exOut, exOK = c.runTool(bin, c.childEnv, "config", "get", "blockExoticSubdeps")
		}
		if exOK && strings.EqualFold(strings.TrimSpace(firstLine(exOut)), "true") {
			c.report.add(StatusOK, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s reports blockExoticSubdeps=true", verStr), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s did not report blockExoticSubdeps=true", verStr), rowMeta{class: ClassConfig})
		}
	}

	hits := c.walkUpFiles("pnpm-workspace.yaml")
	if len(hits) == 0 {
		c.absRow("pnpm repo config override", "no pnpm-workspace.yaml at or above working directory")
		return
	}
	var flagged []string
	for _, f := range hits {
		b := string(f.data)
		var keys []string
		for _, k := range []string{"minimumReleaseAge", "minimumReleaseAgeExclude", "ignoreScripts", "onlyBuiltDependencies", "blockExoticSubdeps"} {
			if hasYAMLOrIniKey(b, k) {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			flagged = append(flagged, fmt.Sprintf("%s (%s)", trust.Quote(f.path), strings.Join(keys, ", ")))
		}
	}
	if len(flagged) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "pnpm repo config override",
			"pnpm-workspace.yaml defines key(s) that can override global settings: "+strings.Join(flagged, "; "),
			rowMeta{})
		return
	}
	c.report.add(StatusOK, EvidencePresent, "pnpm repo config override",
		fmt.Sprintf("checked %d pnpm-workspace.yaml file(s); no conflicting keys found", len(hits)), rowMeta{})
}

// ---- 4. bun ----

func (c *runCtx) checkBun() {
	_, bin, ok := c.findTool("bun")
	if !ok {
		c.absRow("bun install scripts blocked", "bun not installed")
		c.absRow("bun install age gate", "bun not installed")
		return
	}
	verOut, verOK := c.runTool(bin, c.childEnv, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	bunPath := filepath.Join(c.opts.Home, ".bunfig.toml")
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		bunPath = filepath.Join(x, ".bunfig.toml")
	}
	data, hasCfg := c.readUserFile(bunPath)
	body := string(data)

	switch {
	case !verOK || !hasVer:
		c.report.add(StatusGAP, EvidenceFunctional, "bun install scripts blocked",
			"bun --version returned no version", rowMeta{class: ClassToolchain})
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

	wantSec := policy.BunMinReleaseAgeSeconds(c.wantHours)
	bunAge, hasBunAge := findTOMLInt(body, "minimumReleaseAge")
	switch {
	case !verOK || !hasVer:
		c.report.add(StatusGAP, EvidenceFunctional, "bun install age gate",
			"bun --version returned no version", rowMeta{class: ClassToolchain})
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

	if hits := c.walkUpFiles("bunfig.toml"); len(hits) > 0 {
		var paths []string
		for _, f := range hits {
			paths = append(paths, trust.Quote(f.path))
		}
		c.report.add(StatusWEAK, EvidencePresent, "bun repo config override",
			"project bunfig.toml present (can override global bunfig): "+strings.Join(paths, ", "), rowMeta{})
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
	_, bin, ok := c.findTool("uv")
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
	if uvNoBuildRe.MatchString(body) {
		c.report.add(StatusWEAK, EvidencePresent, "uv sdist builds blocked",
			fmt.Sprintf("%s sets no-build = true (file presence check)", trust.Quote(srcPath)), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "uv sdist builds blocked",
			fmt.Sprintf("%s missing no-build = true", trust.Quote(srcPath)), rowMeta{class: ClassConfig})
	}

	// Cutoff parsing & staleness detection.
	cutoff := findTOMLString(body, "exclude-newer")
	c.gradeCutoffRow("uv age gate", ver, verStr, srcPath, cutoff, true)

	if strings.EqualFold(findTOMLString(body, "index-strategy"), "first-index") {
		c.report.add(StatusWEAK, EvidencePresent, "uv dependency-confusion gate",
			fmt.Sprintf("%s sets index-strategy = \"first-index\" (also uv's default)", trust.Quote(srcPath)), rowMeta{})
	}

	hits := c.walkUpFiles("uv.toml", "pyproject.toml")
	var flagged []string
	for _, f := range hits {
		b := string(f.data)
		if filepath.Base(f.path) == "uv.toml" || strings.Contains(b, "[tool.uv]") {
			if strings.Contains(b, "no-build") || strings.Contains(b, "exclude-newer") || strings.Contains(b, "index-strategy") || strings.Contains(b, "extra-index-url") {
				flagged = append(flagged, trust.Quote(f.path))
			}
		}
	}
	if len(flagged) > 0 {
		c.report.add(StatusWEAK, EvidencePresent, "uv repo config override",
			"project uv config sets override key(s): "+strings.Join(flagged, ", "), rowMeta{})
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
		if cfgOK && (strings.Contains(cfgOut, "only-binary=':all:'") || strings.Contains(cfgOut, "only-binary=:all:") || strings.Contains(cfgOut, `only-binary=":all:"`)) {
			c.report.add(StatusWEAK, EvidenceParsed, "pip source-build blocking",
				"pip reports only-binary=:all: — refuses index sdists, but NOT local path/URL sdists (pip install ./x.tar.gz still runs setup.py); prefer uv",
				rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pip source-build blocking",
				"pip did not report only-binary=:all:; re-run sch apply", rowMeta{class: ClassConfig})
		}

		if pipVer.Less(policy.MustVersion("26.0")) {
			c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
				fmt.Sprintf("pip %s does NOT implement --uploaded-prior-to (added in pip 26.0); key is written in pip.conf but inert", pipVer),
				rowMeta{class: ClassToolchain})
		} else {
			cutoff := parsePipConfigVal(cfgOut, "uploaded-prior-to")
			src := "pip config list"
			if cutoff == "" && c.xdg != "" {
				pipPath := filepath.Join(c.xdg, "pip", "pip.conf")
				if data, ok := c.readUserFile(pipPath); ok {
					cutoff = parseIniVal(string(data), "uploaded-prior-to")
					src = pipPath
				}
			}
			if cutoff == "" {
				if data, ok := c.readTrustedRootFile("/etc", "pip.conf"); ok {
					cutoff = parseIniVal(string(data), "uploaded-prior-to")
					src = "/etc/pip.conf"
				}
			}
			if strings.HasPrefix(cutoff, "P") {
				c.gradePipDuration(*pipVer, src, cutoff)
			} else {
				c.gradeCutoffRow("pip native age gate", *pipVer, pipVer.String(), src, cutoff, false)
			}
		}
	}

	_, poetryBin, hasPoetry := c.findTool("poetry")
	if !hasPoetry {
		c.absRow("poetry publish-age gate", "poetry not installed")
		return
	}
	pvOut, pvOK := c.runTool(poetryBin, c.childEnv, "--no-plugins", "--version")
	pv, pvStr, hasPV := probe.ExtractSemver(firstLine(pvOut))
	if !pvOK || !hasPV {
		c.report.add(StatusGAP, EvidencePresent, "poetry publish-age gate",
			"poetry --version returned no version", rowMeta{class: ClassToolchain})
	} else if pv.Less(policy.MustVersion("2.4.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "poetry publish-age gate",
			fmt.Sprintf("poetry %s has no solver.min-release-age (added in poetry 2.4.0)", pvStr),
			rowMeta{class: ClassToolchain})
	} else {
		pPath := filepath.Join(c.xdg, "pypoetry", "config.toml")
		data, ok := c.readUserFile(pPath)
		if ok && strings.Contains(string(data), "min-release-age") {
			c.report.add(StatusWEAK, EvidencePresent, "poetry publish-age gate",
				fmt.Sprintf("poetry %s and %s sets min-release-age (file presence check)", pvStr, trust.Quote(pPath)),
				rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "poetry publish-age gate",
				fmt.Sprintf("poetry %s: %s missing min-release-age", pvStr, trust.Quote(pPath)),
				rowMeta{class: ClassConfig})
		}
	}
}

func (c *runCtx) gradePipDuration(pipVer policy.Version, src, val string) {
	if pipVer.Less(policy.MustVersion("26.1")) {
		c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
			fmt.Sprintf("pip %s rejects relative uploaded-prior-to duration %q (P<n>D requires pip >= 26.1)", pipVer, val),
			rowMeta{class: ClassConfig})
		return
	}
	m := pipDurDaysRe.FindStringSubmatch(val)
	if m == nil {
		c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
			fmt.Sprintf("pip %s rejects uploaded-prior-to=%q (only whole-day P<n>D durations are accepted)", pipVer, val),
			rowMeta{class: ClassConfig})
		return
	}
	days, err := strconv.Atoi(m[1])
	if err != nil || days <= 0 {
		c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
			fmt.Sprintf("pip %s reports uploaded-prior-to=%q (window of zero refuses nothing)", pipVer, val),
			rowMeta{class: ClassConfig})
		return
	}
	hrs := days * 24
	if hrs < c.wantHours {
		c.report.add(StatusWEAK, EvidenceParsed, "pip native age gate",
			fmt.Sprintf("pip %s reports uploaded-prior-to=%s (%dh from %s), shorter than %dh declared window", pipVer, val, hrs, trust.Quote(src), c.wantHours),
			rowMeta{})
		return
	}
	c.report.add(StatusOK, EvidenceParsed, "pip native age gate",
		fmt.Sprintf("pip %s reports relative uploaded-prior-to=%s (%dh >= %dh from %s)", pipVer, val, hrs, c.wantHours, trust.Quote(src)),
		rowMeta{})
}

func parsePipConfigVal(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == key || strings.HasSuffix(k, "."+key) {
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
	out, ok := c.runTool(bin, c.childEnv, "env", "-json", "GOTOOLCHAIN", "GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GOENV", "GOFLAGS")
	vals := map[string]string{}
	if !ok || json.Unmarshal([]byte(out), &vals) != nil {
		c.report.add(StatusGAP, EvidenceParsed, "go checksum verification", "go env -json failed", rowMeta{class: ClassToolchain})
		c.report.add(StatusGAP, EvidenceParsed, "go toolchain switching", "go env -json failed", rowMeta{class: ClassToolchain})
		return
	}
	sumdb := vals["GOSUMDB"]
	if sumdb == "sum.golang.org" && vals["GONOSUMDB"] == "" && vals["GOPRIVATE"] == "" {
		c.report.add(StatusOK, EvidenceParsed, "go checksum verification",
			"go reports GOSUMDB='sum.golang.org' with no GONOSUMDB/GOPRIVATE exemption", rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "go checksum verification",
			"go GOSUMDB is disabled or exempted via GONOSUMDB/GOPRIVATE; check go env and go/env",
			rowMeta{class: ClassConfig})
	}
	if vals["GOTOOLCHAIN"] == "local" {
		c.report.add(StatusOK, EvidenceParsed, "go toolchain switching",
			"go reports GOTOOLCHAIN=local (survives stripped env via go/env)", rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceParsed, "go toolchain switching",
			fmt.Sprintf("go reports GOTOOLCHAIN=%q instead of 'local'; re-run sch apply", vals["GOTOOLCHAIN"]),
			rowMeta{class: ClassConfig})
	}
	// Decision 24: sch deliberately omits GOFLAGS=-mod=readonly.
	c.report.add(StatusNA, EvidenceByDesign, "go module mode",
		"GOFLAGS=-mod=readonly is omitted by design (decision 24; Go defaults protect go.mod/go.sum without breaking go get)",
		rowMeta{})
}

// ---- 8. composer ----

func (c *runCtx) checkComposer() {
	_, bin, ok := c.findTool("composer")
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
		c.report.add(StatusGAP, EvidenceFunctional, "composer config in effect",
			"composer --version failed or returned no version", rowMeta{class: ClassToolchain})
		return
	}
	verStr := ver.String()
	cfgOut, cfgOK := c.runTool(bin, compEnv, "--no-ansi", "--no-plugins", "config", "--global", "--list")
	if !cfgOK {
		c.report.add(StatusGAP, EvidenceParsed, "composer config in effect",
			fmt.Sprintf("composer %s config --global --list failed", verStr), rowMeta{class: ClassConfig})
		return
	}
	c.report.add(StatusOK, EvidenceParsed, "composer config in effect",
		fmt.Sprintf("composer %s reported global configuration cleanly", verStr), rowMeta{})

	// Composer flattens an empty `"allow-plugins": {}` map to NO [allow-plugins]
	// line in `config --global --list` (MEASURED on composer 2.2/2.7/2.11.3).
	if ver.Less(policy.MustVersion("2.2.0")) {
		c.report.add(StatusGAP, EvidenceFunctional, "composer plugin execution blocked",
			fmt.Sprintf("composer %s does not implement allow-plugins (added in 2.2.0)", verStr),
			rowMeta{class: ClassToolchain})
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
	if ver.Less(policy.MustVersion("2.9.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s lacks audit.block-insecure/block-abandoned (needs >= 2.9.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if policyOff {
		c.report.add(StatusGAP, EvidenceParsed, "composer audit blocking",
			fmt.Sprintf("composer %s: %s — advisory blocking disabled", verStr, policyOffWhy),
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
	// reflected in `composer config --global --list`.
	wantSec := policy.ComposerCooldownSeconds(c.wantHours)
	if ver.Less(policy.MustVersion("2.11.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
			fmt.Sprintf("composer %s ignores policy.cooldown (needs >= 2.11.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if policyOff {
		c.report.add(StatusGAP, EvidenceParsed, "composer publish-age gate",
			fmt.Sprintf("composer %s: %s — cooldown gate disabled", verStr, policyOffWhy),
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
		case ignCount > 0:
			c.report.add(StatusWEAK, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s reports cooldown %ds from %s, with %d scoped ignore entry(ies) (names omitted)", verStr, sec, cpsrc, ignCount),
				rowMeta{})
		case sec < wantSec:
			c.report.add(StatusWEAK, EvidenceParsed, "composer publish-age gate",
				fmt.Sprintf("composer %s reports policy.cooldown.period=%ds from %s, below declared %ds (%dh)", verStr, sec, cpsrc, wantSec, c.wantHours),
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

	hits := c.walkUpFiles("composer.json")
	if len(hits) == 0 {
		c.absRow("composer repo config override", "no composer.json at or above working directory")
	} else {
		var flagged []string
		for _, f := range hits {
			b := string(f.data)
			if strings.Contains(b, `"allow-plugins"`) || strings.Contains(b, `"scripts"`) || strings.Contains(b, `"audit"`) || strings.Contains(b, `"policy"`) || strings.Contains(b, `"secure-http"`) {
				flagged = append(flagged, trust.Quote(f.path))
			}
		}
		if len(flagged) > 0 {
			c.report.add(StatusWEAK, EvidencePresent, "composer repo config override",
				"project composer.json defines scripts/allow-plugins/audit/policy keys: "+strings.Join(flagged, ", "), rowMeta{})
		} else {
			c.report.add(StatusOK, EvidencePresent, "composer repo config override",
				fmt.Sprintf("checked %d composer.json file(s); no override keys found", len(hits)), rowMeta{})
		}
	}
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
			if val == "*" || val == "*/*" {
				wildcard = true
			}
			seen[val] = true
			continue
		}
		if strings.HasPrefix(k, "policy.cooldown.ignore.") {
			pat := strings.TrimPrefix(k, "policy.cooldown.ignore.")
			if pat == "*" || pat == "*/*" || val == "*" || val == "*/*" {
				wildcard = true
			}
			seen[pat] = true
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

func parseComposerPeriodSeconds(v string) (int, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return 0, false
	}
	mult := 1
	switch {
	case strings.HasSuffix(s, "s"):
		s = strings.TrimSuffix(s, "s")
	case strings.HasSuffix(s, "m"):
		s = strings.TrimSuffix(s, "m")
		mult = 60
	case strings.HasSuffix(s, "h"):
		s = strings.TrimSuffix(s, "h")
		mult = 3600
	case strings.HasSuffix(s, "d"):
		s = strings.TrimSuffix(s, "d")
		mult = 86400
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return 0, false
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
	_, bin, ok := c.findTool("bundle")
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
	if hasCfg && strings.EqualFold(parseYAMLKeyVal(cfgStr, "BUNDLE_FROZEN"), "true") {
		c.report.add(StatusWEAK, EvidencePresent, "bundler lockfile pinning",
			"~/.bundle/config sets BUNDLE_FROZEN: true (file presence check; Ruby still runs extconf.rb on native gems)", rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "bundler lockfile pinning",
			"~/.bundle/config missing BUNDLE_FROZEN: true; run sch apply", rowMeta{class: ClassConfig})
	}
	wantBundlerDays := policy.BundlerCooldownDays(c.wantHours)
	cdVal := parseYAMLKeyVal(cfgStr, "BUNDLE_COOLDOWN")
	cdDays, cdErr := strconv.Atoi(cdVal)
	if !verOK || !hasVer {
		c.report.add(StatusGAP, EvidencePresent, "bundler publish-age gate",
			"bundle --version returned no version", rowMeta{class: ClassToolchain})
	} else if ver.Less(policy.MustVersion("4.0.13")) {
		c.report.add(StatusGAP, EvidenceParsed, "bundler publish-age gate",
			fmt.Sprintf("bundler %s does NOT implement cooldown (added in 4.0.13); key is written and ignored", verStr),
			rowMeta{class: ClassToolchain})
	} else if hasCfg && cdErr == nil && cdDays >= wantBundlerDays {
		c.report.add(StatusWEAK, EvidencePresent, "bundler publish-age gate",
			fmt.Sprintf("bundler %s and ~/.bundle/config sets BUNDLE_COOLDOWN=%d day(s) (want >= %d; file presence check)", verStr, cdDays, wantBundlerDays), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "bundler publish-age gate",
			fmt.Sprintf("bundler %s: ~/.bundle/config missing BUNDLE_COOLDOWN >= %d day(s)", verStr, wantBundlerDays), rowMeta{class: ClassConfig})
	}
	if hits := c.walkUpFiles(filepath.Join(".bundle", "config")); len(hits) > 0 {
		var ps []string
		for _, f := range hits {
			ps = append(ps, trust.Quote(f.path))
		}
		c.report.add(StatusWEAK, EvidencePresent, "bundler local config override",
			"project .bundle/config present: "+strings.Join(ps, ", "), rowMeta{})
	} else {
		c.absRow("bundler local config override", "no project .bundle/config at or above working directory")
	}
}

// ---- 10. cargo, deno, maven, gradle, nuget ----

func (c *runCtx) checkCargo() {
	if _, _, ok := c.findTool("cargo"); !ok {
		c.absRow("cargo publish-age gate", "cargo not installed")
		return
	}
	cargoHome := filepath.Join(c.opts.Home, ".cargo")
	if ch := probe.CleanAbsEnv(c.env["CARGO_HOME"]); ch != "" {
		cargoHome = ch
	}
	if data, ok := c.readUserFile(filepath.Join(cargoHome, "cooldown.toml")); ok && strings.Contains(string(data), "global-min-publish-age") {
		c.report.add(StatusWEAK, EvidencePresent, "cargo publish-age gate",
			fmt.Sprintf("%s sets global-min-publish-age (enforced once Cargo 1.100+ native gate or Phase 3 wrapper is active)", trust.Quote(filepath.Join(cargoHome, "cooldown.toml"))),
			rowMeta{})
		return
	}
	c.report.add(StatusGAP, EvidencePresent, "cargo publish-age gate",
		"cargo cooldown.toml missing; run sch apply", rowMeta{class: ClassConfig})
}

func (c *runCtx) checkDeno() {
	if _, _, ok := c.findTool("deno"); !ok {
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
	if _, _, ok := c.findTool("mvn"); !ok {
		c.absRow("maven", "mvn not installed")
	} else {
		c.foundMaven = true
		p := filepath.Join(jvmHome, ".m2", "settings.xml")
		if data, ok := c.readUserFile(p); ok && strings.Contains(string(data), "checksumPolicy") {
			c.report.add(StatusWEAK, EvidencePresent, "maven settings honored",
				fmt.Sprintf("%s sets checksumPolicy (file presence check)", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "maven settings honored",
				fmt.Sprintf("%s missing hardening settings; run sch apply", trust.Quote(p)), rowMeta{class: ClassConfig})
		}
	}

	if _, _, ok := c.findTool("gradle"); !ok {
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

	if _, _, ok := c.findTool("dotnet"); !ok {
		c.absRow("nuget config read by dotnet", "dotnet not installed")
	} else {
		dHome := c.opts.Home
		if dh := probe.CleanAbsEnv(c.env["DOTNET_CLI_HOME"]); dh != "" {
			dHome = dh
		}
		p := filepath.Join(dHome, ".nuget", "NuGet", "NuGet.Config")
		if data, ok := c.readUserFile(p); ok && strings.Contains(string(data), "packageSourceMapping") {
			c.report.add(StatusWEAK, EvidencePresent, "nuget config read by dotnet",
				fmt.Sprintf("%s sets packageSourceMapping (file presence check)", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "nuget config read by dotnet",
				fmt.Sprintf("%s missing hardening settings; run sch apply", trust.Quote(p)), rowMeta{class: ClassConfig})
		}
	}
}

// ---- small pure helpers ----

func firstLine(s string) string {
	s = strings.TrimLeft(s, "\r\n")
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

func parsePosFloat(s string) (float64, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || f < 0 || f != f {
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

func parseIniVal(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || t[0] == ';' || t[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func hasIniKeyAssignment(body, key string) bool {
	lk := strings.ToLower(key)
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == ';' || t[0] == '#' || t[0] == '[' {
			continue
		}
		k, _, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.Trim(strings.TrimSpace(k), `"'`))
		k = strings.TrimSuffix(k, "[]")
		if k == lk {
			return true
		}
	}
	return false
}

func hasYAMLOrIniKey(body, key string) bool {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		if strings.HasPrefix(t, key+":") || strings.HasPrefix(t, key+" ") || strings.HasPrefix(t, `"`+key+`"`) {
			return true
		}
	}
	return false
}

func joinInts(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, ", ")
}
