//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	filepath "path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/composer"
	"github.com/echennells/supply-chain-hardening/internal/gemrc"
	"github.com/echennells/supply-chain-hardening/internal/goenv"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// findTool returns the copy of name verify asks (decision 66: the one the
// shell would run). Where the shell would run one verify may not ask, or
// that one would start an interpreter or hand over to a copy verify may not
// ask, it records why (gradeShellCopies) and returns none.
func (c *runCtx) findTool(name string) (virt, bin string, ok bool) {
	virt, bin, where := c.sessionCopy(name)
	var sites []shimSite
	why := ""
	switch {
	case where != "":
		why = d66Detail(name, where)
	case bin != "":
		sites, why = c.toolShims(name, virt)
	}
	if why != "" {
		c.notAsked(name, why)
		return "", "", false
	}
	if bin == "" {
		return "", "", false
	}
	c.checkedTools[name] = virt
	c.noteShims(name, bin, sites)
	return virt, bin, true
}

// notAsked keeps why verify does not use the answers of a tool.
func (c *runCtx) notAsked(name, why string) {
	if c.d66 == nil {
		c.d66 = map[string]string{}
	}
	c.d66[name] = why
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
	// Older releases turn a wait into a date. Bound each UTC timestamp
	// separately so that a date from the other query cannot corroborate it.
	legacyWait := len(ver) == 3 && !ver.Less(policy.MustVersion("11.10.0")) && ver.Less(policy.MustVersion("11.15.0"))
	var jsonQuery, plainQuery npmQueryWindow
	ask := func(env []string) (raw string, cfg map[string]any, parsed bool) {
		raw, ok := c.runTool(bin, env, "config", "list", "--json", "--logs-dir=/dev/null/x", "--logs-max=0")
		cfg = map[string]any{}
		return raw, cfg, ok && len(raw) < probe.ToolOutputLimit && json.Unmarshal([]byte(raw), &cfg) == nil
	}
	npmEnv := c.childEnv
	if legacyWait {
		jsonQuery.start = time.Now().UTC()
	}
	raw, cfg, parsedJSON := ask(npmEnv)
	if legacyWait {
		jsonQuery.end = time.Now().UTC()
	}
	if u, _ := cfg["userconfig"].(string); !goosWindows && len(u) > 2 && u[1:3] == `:\` {
		// A script of the account's own can start the npm of Windows too.
		c.notAsked("npm", d66Detail("npm", fromWindows+trust.Quote(virt)))
		c.absRow("npm lifecycle scripts blocked", "")
		c.absRow("npm age gate", "")
		return
	}
	if parsedJSON {
		c.npmCfg = cfg
	}
	// Where the session leads npm away from its usual global file to one that
	// is missing, the rows are about npm's answer without that file.
	if moved, names := c.globalNpmrcGone("npm lifecycle scripts blocked"); len(names) > 0 {
		npmEnv = append(npmEnv[:len(npmEnv):len(npmEnv)], moved...)
		if on, _ := npmBoolSetting(cfg, parsedJSON, "", "ignore-scripts"); on {
			npmEnv = append(npmEnv, c.alsoInSession("npm_config_ignore_scripts", isTrue)...)
		}
		if days, _ := npmFloatSetting(cfg, parsedJSON, "", "min-release-age"); days >= float64(policy.NpmMinReleaseAgeDays(c.wantHours)) {
			npmEnv = append(npmEnv, c.alsoInSession("npm_config_min_release_age", isDays)...)
		}
		if legacyWait {
			jsonQuery.start = time.Now().UTC()
		}
		raw, cfg, parsedJSON = ask(npmEnv)
		if legacyWait {
			jsonQuery.end = time.Now().UTC()
		}
		defer c.nameGoneNpmrc(names, cfg)
	}
	var cfgText string
	hasPlain := false
	needPlain := !parsedJSON || (ver != nil && !ver.Less(policy.MustVersion("11.10.0")))
	if needPlain {
		if legacyWait {
			plainQuery.start = time.Now().UTC()
		}
		if out, ok := c.runTool(bin, npmEnv, "config", "list", "--logs-dir=/dev/null/x", "--logs-max=0"); ok {
			cfgText = out
			hasPlain = true
		}
		if legacyWait {
			plainQuery.end = time.Now().UTC()
		}
	}

	// Lifecycle scripts (check disabling case-insensitive caller env overrides first; P2B1-6).
	var badIgnoreEnv []string
	for _, k := range envSpellings(c.env, "npm_config_ignore_scripts") {
		if !strings.EqualFold(strings.TrimSpace(c.env[k]), "true") {
			badIgnoreEnv = append(badIgnoreEnv, k)
		}
	}
	ignoreScripts, hasIgnore := npmBoolSetting(cfg, parsedJSON, cfgText, "ignore-scripts")
	// Decision 83: npm 12 and later run only the scripts that the project
	// lists in allowScripts, unless this setting has them all run.
	runsAll, hasRunsAll := npmBoolSetting(cfg, parsedJSON, cfgText, "dangerously-allow-all-scripts")
	ownList := ver != nil && policy.NpmBlocksScripts([]policy.Version{ver}) && hasIgnore && !ignoreScripts
	var allowAllEnv []string // npm passes over an empty one
	for _, k := range envSpellings(c.env, "npm_config_dangerously_allow_all_scripts") {
		if v := strings.TrimSpace(c.env[k]); v != "" && !strings.EqualFold(v, "false") {
			allowAllEnv = append(allowAllEnv, k)
		}
	}
	switch {
	case ownList && len(allowAllEnv) > 0:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			fmt.Sprintf("npm %s: %s lets every install script run (value omitted); unset it", verStr, envNameList(allowAllEnv)), rowMeta{class: ClassConfig})
	case ownList && hasRunsAll && !runsAll:
		c.report.add(StatusOK, EvidenceParsed, "npm lifecycle scripts blocked",
			fmt.Sprintf("npm %s runs an install script of a dependency only if the project approves it", verStr), rowMeta{})
		c.checkOtherCopies("npm", "npm lifecycle scripts blocked")
		if _, bin, where := c.sessionCopy("pnpm"); bin == "" && where == "" {
			c.checkOtherCopies("pnpm", "npm lifecycle scripts blocked")
		}
	case ownList && runsAll:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			"npm reports dangerously-allow-all-scripts=true; "+c.npmFix("npm_config_dangerously_allow_all_scripts", "take it out of the npmrc that sets it"),
			rowMeta{class: ClassConfig})
	case len(badIgnoreEnv) > 0:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			fmt.Sprintf("caller environment overrides ignore-scripts via %s (value omitted); unset it or re-source the env layer", envNameList(badIgnoreEnv)),
			rowMeta{class: ClassConfig})
	case hasIgnore && ignoreScripts:
		c.report.add(StatusOK, EvidenceParsed, "npm lifecycle scripts blocked",
			"npm reports ignore-scripts=true", rowMeta{})
	case hasIgnore && !ignoreScripts:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			"npm reports ignore-scripts=false; "+c.npmFix("npm_config_ignore_scripts", "re-run "+c.report.again()+" or check higher-precedence npmrc/env overrides"),
			rowMeta{class: ClassConfig})
	default:
		c.report.add(StatusGAP, EvidenceParsed, "npm lifecycle scripts blocked",
			fmt.Sprintf("npm (%s) did not report ignore-scripts=true", trust.Quote(virt)),
			rowMeta{class: ClassConfig})
	}

	// Wildcard min-release-age-exclude check on user/system npmrcs (labels/line numbers only).
	var wildFiles []string
	var userFile []byte
	if c.opts.Home != "" {
		if data, ok := c.readUserFile(c.homeFile(".npmrc")); ok {
			userFile = data
			if lns := npmrc.WildcardExcludeLines(data); len(lns) > 0 {
				wildFiles = append(wildFiles, fmt.Sprintf("%s (line(s) %s)", trust.Quote(c.homeFile(".npmrc")), joinInts(lns)))
			}
		}
	}
	for _, pair := range [][2]string{{"/etc", "npmrc"}, {"/usr/etc", "npmrc"}, {"/usr/local/etc", "npmrc"}} {
		read := c.readTrustedRootFile
		if goosWindows { // the only one is where npm says
			own := c.npmOwn("globalconfig")
			pair = [2]string{filepath.Dir(own), filepath.Base(own)}
			read = func(dir, name string) ([]byte, bool) { return c.readUserFile(filepath.Join(dir, name)) }
		}
		if data, ok := read(pair[0], pair[1]); ok {
			if lns := npmrc.WildcardExcludeLines(data); len(lns) > 0 {
				wildFiles = append(wildFiles, fmt.Sprintf("%s/%s (line(s) %s)", pair[0], pair[1], joinInts(lns)))
			}
		}
		if goosWindows {
			break
		}
	}

	if parsedJSON && npmJSONHasStarExclude(cfg) && len(wildFiles) == 0 {
		wildFiles = append(wildFiles, "npm config list (min-release-age-exclude=*)")
	}

	// Age gate.
	wantDays := policy.NpmMinReleaseAgeDays(c.wantHours)
	switch {
	case ver == nil:
		c.report.add(StatusGAP, EvidencePresent, "npm age gate",
			fmt.Sprintf("npm (%s) did not report a valid semver version; age gate could not be judged", trust.Quote(virt)),
			rowMeta{class: ClassToolchain})
	case ver.Less(policy.MustVersion("11.10.0")):
		c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
			fmt.Sprintf("npm %s lacks min-release-age. Use npm 11.10.0 or newer. Check the setting again after upgrading.", verStr),
			rowMeta{class: ClassToolchain})
	default:
		beforeSet, beforeChecked := npmBeforeState(cfg, parsedJSON, cfgText, hasPlain, c.env)
		days, hasDays := npmFloatSetting(cfg, parsedJSON, cfgText, "min-release-age")
		var userDays int
		var userExemptions bool
		if beforeSet && parsedJSON && hasPlain && len(envSpellings(c.env, "npm_config_before")) == 0 &&
			len(verOut) < probe.ToolOutputLimit && strings.TrimSpace(verOut) == ver.String() && uniqueNpmFields(raw, cfg) {
			userPath := unix.Native(hostJoin(c.rootHost, c.homeFile(".npmrc")))
			userDays, userExemptions = npmUserWait(ver, cfg, cfgText, userPath, userFile, jsonQuery, plainQuery)
			if userDays > 0 {
				days, hasDays, beforeSet = float64(userDays), true, false
			}
		}
		waitDetail := fmt.Sprintf("npm %s reports min-release-age=%g day(s)", verStr, days)
		if userDays > 0 {
			waitDetail = fmt.Sprintf("npm %s query shows a %d-day user wait over global before", verStr, userDays)
			if ver.Less(policy.MustVersion("11.15.0")) {
				waitDetail = fmt.Sprintf("npm %s generated cutoffs matching the %d-day user wait", verStr, userDays)
			}
		}
		var badAgeEnv []string
		for _, k := range envSpellings(c.env, "npm_config_min_release_age") {
			if d, err := parsePosFloat(c.env[k]); err != nil || d < float64(wantDays) {
				badAgeEnv = append(badAgeEnv, k)
			}
		}
		var exclEnvWild, exclEnvScoped []string
		for _, k := range envSpellings(c.env, "npm_config_min_release_age_exclude") {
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
				fmt.Sprintf("npm %s cannot confirm a rolling wait with `before` present. Check the source of the cutoff and npm_config_before", verStr),
				rowMeta{class: ClassConfig})
		} else if len(badAgeEnv) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s: caller environment lowers or invalidates min-release-age via %s (value omitted; want >= %d day(s))", verStr, envNameList(badAgeEnv), wantDays),
				rowMeta{class: ClassConfig})
		} else if len(exclEnvWild) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s: caller environment sets wildcard min-release-age exclusion via %s (value omitted)", verStr, envNameList(exclEnvWild)),
				rowMeta{class: ClassConfig})
		} else if userDays > 0 && userDays < wantDays {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s user wait of %d day(s) is below the required %d", verStr, userDays, wantDays), rowMeta{class: ClassConfig})
		} else if !hasDays || days < float64(wantDays) {
			c.report.add(StatusGAP, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age below required %d day(s) (%dh window); %s", verStr, wantDays, c.wantHours, c.npmFix("npm_config_min_release_age", "re-run "+c.report.again())),
				rowMeta{class: ClassConfig})
		} else if !beforeChecked {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s reports min-release-age=%g day(s), but plain `npm config list` failed so explicit before=null could not be ruled out", verStr, days),
				rowMeta{})
		} else if len(exclEnvScoped) > 0 {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("%s, but caller environment exempts package(s) via %s (value omitted)", waitDetail, envNameList(exclEnvScoped)),
				rowMeta{})
		} else if len(wildFiles) > 0 {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("%s, but wildcard min-release-age-exclude(*) exists in %s", waitDetail, strings.Join(wildFiles, ", ")),
				rowMeta{})
		} else if userExemptions || npmHasExemptions(cfg, parsedJSON, cfgText) {
			c.report.add(StatusWEAK, EvidenceParsed, "npm age gate", "npm configuration contains a waiting-period exception setting (values omitted)", rowMeta{})
		} else if userDays > 0 {
			c.report.add(StatusOK, EvidenceParsed, "npm age gate", waitDetail, rowMeta{})
		} else {
			c.report.add(StatusOK, EvidenceParsed, "npm age gate",
				fmt.Sprintf("npm %s implements min-release-age and reports %g day(s) (want >= %d)", verStr, days, wantDays),
				rowMeta{})
		}
	}

	if npmOtherRegistry(cfg) {
		c.limitGate("npm age gate", StatusWEAK, ownRegistry)
	}

	// A partial listing can establish an explicit override, but the unseen
	// part may include a later setting or an exception.
	if len(cfgText) >= probe.ToolOutputLimit {
		const reason = "npm configuration listing reached the output limit"
		c.limitGate("npm age gate", StatusWEAK, reason)
		if !parsedJSON {
			c.limitGate("npm lifecycle scripts blocked", StatusWEAK, reason)
		}
	}
	c.checkPin(npmHandOver, bin, ver, hasIgnore && ignoreScripts)
}

// npmFix is what helps where npm's settings do not protect. verify asks npm
// without the variables of the session. Where one of them protects this shell,
// as after another account's sch apply, the row says so and stays a gap.
func (c *runCtx) npmFix(variable, usual string) string {
	if len(envSpellings(c.env, variable)) == 0 {
		return usual
	}
	return "a variable protects this shell, but nothing that starts without it, such as a cron job. Run sch apply --home-only as this account"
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
	if len(envSpellings(env, "npm_config_before")) > 0 {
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

// An exception can name a single package. Never put names or patterns
// in a report. The wildcard check supplies its own diagnostics.
func npmHasExemptions(cfg map[string]any, parsed bool, plain string) bool {
	const key = "min-release-age-exclude"
	if !parsed {
		v, ok := parseNpmConfigListLine(plain, key)
		return ok && v != "" && v != "[]"
	}
	switch v := cfg[key].(type) {
	case nil:
		return false
	case []any:
		return len(v) > 0
	case string:
		return v != ""
	default:
		return true
	}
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
	_, bin, ok := c.findTool("yarn")
	if !ok {
		c.absRow("yarn age gate", "yarn not installed")
		c.absRow("yarn lifecycle scripts blocked", "yarn not installed")
		return
	}
	var ignore *bool
	if len(envSpellings(c.env, "YARN_IGNORE_PATH")) != 0 {
		v := yarnIgnorePath(c.env)
		ignore = &v
	}
	env, startup := probe.YarnProbeEnv(c.opts.Resolver, c.opts.Policy, c.opts.Home, c.xdg, c.childEnv, ignore)
	var verOut string
	var verOK bool
	if startup != nil {
		// Without a value for a held name Yarn gives no answer, which is a GAP.
		data, _ := c.readUserFile(filepath.Join(c.opts.Home, ".yarnrc.yml"))
		more, _ := c.standIns(data, env)
		env = append(env, more...)
		verOut, verOK = c.runTool(bin, env, "--version")
	}
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	if startup == nil {
		for _, name := range yarnBerryRows {
			c.report.add(StatusGAP, EvidencePresent, name, "Yarn not run: could not rule out startup path selection, plugins or injected settings. Review Yarn startup files", rowMeta{class: ClassConfig})
		}
	} else if !verOK || !hasVer {
		c.report.add(StatusGAP, EvidencePresent, "yarn age gate",
			"yarn --version returned no version (offline Corepack shim or uninitialized yarn)",
			rowMeta{class: ClassToolchain})
		c.report.add(StatusGAP, EvidencePresent, "yarn lifecycle scripts blocked",
			"yarn --version returned no version (offline Corepack shim or uninitialized yarn)",
			rowMeta{class: ClassToolchain})
	} else if ver.Less(policy.MustVersion("2.0.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "yarn hardening",
			fmt.Sprintf("yarn %s is Yarn Classic and lacks modern Yarn protections (needs Yarn 4.10+ for age gate)", verStr),
			rowMeta{class: ClassToolchain})
	} else {
		c.yarnModern = true
		esOut, esOK := c.runTool(bin, env, "config", "get", "enableScripts")
		// ZFU2-2, decision 52: Yarn reads its YARN_ names in any case
		// (envcase.go), and verify asks it with a clean environment.
		if bad := envSpellingsWhere(c.env, "YARN_ENABLE_SCRIPTS", yarnScriptsOn); len(bad) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "yarn lifecycle scripts blocked",
				fmt.Sprintf("yarn %s: caller environment overrides enableScripts via %s (value omitted)", verStr, envNameList(bad)),
				rowMeta{class: ClassConfig})
		} else if esOK && strings.EqualFold(strings.TrimSpace(firstLine(esOut)), "false") {
			c.report.add(StatusOK, EvidenceParsed, "yarn lifecycle scripts blocked",
				fmt.Sprintf("yarn %s reports enableScripts=false for dependencies by default; workspace scripts and explicit build approvals are exceptions", verStr), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "yarn lifecycle scripts blocked",
				fmt.Sprintf("yarn %s did not report enableScripts=false", verStr), rowMeta{class: ClassConfig})
		}
		if ver.Less(policy.MustVersion("4.10.0")) {
			c.report.add(StatusGAP, EvidenceParsed, "yarn age gate",
				fmt.Sprintf("yarn %s has no npmMinimalAgeGate (added in Yarn 4.10.0)", verStr),
				rowMeta{class: ClassToolchain})
		} else if bad := envSpellingsWhere(c.env, "YARN_NPM_MINIMAL_AGE_GATE", func(v string) bool {
			return !yarnAgeCoversHours(ver, strings.TrimSpace(v), c.wantHours)
		}); len(bad) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "yarn age gate",
				fmt.Sprintf("yarn %s: caller environment lowers npmMinimalAgeGate via %s (value omitted; want >= %dh)", verStr, envNameList(bad), c.wantHours),
				rowMeta{class: ClassConfig})
		} else {
			agOut, agOK := c.runTool(bin, env, "config", "get", "npmMinimalAgeGate")
			agVal := strings.Trim(strings.TrimSpace(firstLine(agOut)), `"'`)
			if agOK && yarnAgeCoversHours(ver, agVal, c.wantHours) {
				c.report.add(StatusOK, EvidenceParsed, "yarn age gate",
					fmt.Sprintf("yarn %s reports global npmMinimalAgeGate covering >= %dh", verStr, c.wantHours), rowMeta{})
				c.checkYarnExceptions(bin, env, ver)
			} else {
				c.report.add(StatusGAP, EvidenceParsed, "yarn age gate",
					fmt.Sprintf("yarn %s npmMinimalAgeGate missing or shorter than %dh", verStr, c.wantHours),
					rowMeta{class: ClassConfig})
			}
		}
	}

	if c.yarnModern {
		if startup.DynamicAge {
			c.limitGate("yarn age gate", StatusWEAK, "Yarn age settings may expand differently in this session")
		}
		if startup.DynamicScripts {
			c.limitGate("yarn lifecycle scripts blocked", StatusWEAK, "Yarn script settings may expand differently in this session")
		}
		c.checkPin(yarnHandOver, bin, ver, false)
	}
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
		return
	}
	verOut, verOK := c.runPnpm(bin, "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	if !verOK || !hasVer {
		c.report.add(StatusGAP, EvidencePresent, "pnpm lifecycle scripts blocked",
			"pnpm --version returned no version (offline Corepack shim or uninitialized pnpm)",
			rowMeta{class: ClassToolchain})
		c.report.add(StatusGAP, EvidencePresent, "pnpm age gate",
			"pnpm --version returned no version (offline Corepack shim or uninitialized pnpm)",
			rowMeta{class: ClassToolchain})
		return
	}
	c.pnpmVer = ver
	c.pnpmBin = bin
	files := []string{filepath.Join(c.pnpmSettingsDir(), "config.yaml")}
	if pnpmBelow11(c) {
		files = []string{c.homeFile(".npmrc"), c.npmOwn("globalconfig"), filepath.Join(c.pnpmSettingsDir(), "rc")}
	}
	if why := c.pnpmStandIns(files...); why != "" {
		defer c.pnpmUnconfirmed(why)
	}
	if pnpmBelow11(c) {
		// pnpm 10 stops at a prefix that is no folder, so it gets the file.
		c.pnpmOwn("globalconfig") // the switches ask for both later
		c.pnpmOwn("npm-globalconfig")
		if _, names := c.globalNpmrcGone("pnpm lifecycle scripts blocked"); len(names) > 0 {
			if out, ok := c.runPnpm(bin, "config", "get", "ignore-scripts"); ok && isTrue(firstLine(out)) {
				c.pnpmEnv = append(c.pnpmEnv, c.alsoInSession("npm_config_ignore_scripts", isTrue)...)
			}
			c.pnpmEnv = append(c.pnpmEnv, "npm_config_globalconfig="+noFile)
			defer c.nameGoneNpmrc(names, nil)
		}
	}

	var badPnpmIgnoreEnv []string
	for _, target := range []string{"pnpm_config_ignore_scripts", "npm_config_ignore_scripts"} {
		for _, k := range envSpellings(c.env, target) {
			if !strings.EqualFold(strings.TrimSpace(c.env[k]), "true") {
				badPnpmIgnoreEnv = append(badPnpmIgnoreEnv, k)
			}
		}
	}
	isOut, isOK := c.runPnpm(bin, "config", "get", "ignore-scripts")
	blocked := isOK && strings.EqualFold(strings.TrimSpace(firstLine(isOut)), "true")
	if !blocked && isOK && policy.PnpmBlocksScripts(&ver) {
		c.checkPnpmApprovals(bin, verStr)
	} else if len(badPnpmIgnoreEnv) > 0 {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm lifecycle scripts blocked",
			fmt.Sprintf("pnpm %s: caller environment overrides ignore-scripts via %s (value omitted)", verStr, envNameList(badPnpmIgnoreEnv)),
			rowMeta{class: ClassConfig})
	} else if blocked {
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
			for _, k := range envSpellings(c.env, target) {
				if mins, err := parsePosFloat(c.env[k]); err != nil || mins < float64(wantMin) {
					badPnpmAgeEnv = append(badPnpmAgeEnv, k)
				}
			}
		}
		for _, target := range []string{pnpmExcludeEnv, "npm_config_minimum_release_age_exclude"} {
			for _, k := range envSpellings(c.env, target) {
				if target == pnpmExcludeEnv && !pnpmBelow11(c) {
					name, conflict := c.pnpmSessionKey(target)
					if conflict {
						pnpmExclScoped = append(pnpmExclScoped, k)
						continue
					}
					if k != name {
						continue
					}
				}
				tv := strings.TrimSpace(c.env[k])
				if tv == "" || tv == "[]" {
					continue
				}
				valid, wildcard := pnpmExclusions(tv)
				if wildcard || (!valid && strings.ContainsRune(tv, '*')) {
					pnpmExclWild = append(pnpmExclWild, k)
				} else {
					pnpmExclScoped = append(pnpmExclScoped, k)
				}
			}
		}
		agOut, agOK := c.runPnpm(bin, "config", "get", "minimum-release-age")
		if !agOK || strings.TrimSpace(agOut) == "" || strings.TrimSpace(agOut) == "undefined" {
			agOut, agOK = c.runPnpm(bin, "config", "get", "minimumReleaseAge")
		}
		if len(badPnpmAgeEnv) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
				fmt.Sprintf("pnpm %s: caller environment lowers or invalidates minimumReleaseAge via %s (value omitted; want >= %d minutes)", verStr, envNameList(badPnpmAgeEnv), wantMin),
				rowMeta{class: ClassConfig})
		} else if len(pnpmExclWild) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
				fmt.Sprintf("pnpm %s: caller environment sets wildcard minimumReleaseAge exclusion via %s (value omitted)", verStr, envNameList(pnpmExclWild)),
				rowMeta{class: ClassConfig})
		} else if n, err := strconv.Atoi(strings.TrimSpace(firstLine(agOut))); agOK && err == nil && n >= wantMin {
			var weak []string
			if len(pnpmExclScoped) > 0 {
				weak = append(weak, "caller environment exempts package(s) via "+envNameList(pnpmExclScoped)+" (value omitted)")
			}
			if off := c.pnpmStrictOff(bin, ver, verStr); off != "" {
				// Decision 48: the gate is not strict.
				weak = append(weak, off)
			}
			if skips := c.pnpmSkips(bin, ver); skips != "" {
				weak = append(weak, skips)
			}
			if len(weak) > 0 {
				c.report.add(StatusWEAK, EvidenceParsed, "pnpm age gate",
					fmt.Sprintf("pnpm %s reports minimumReleaseAge=%d minutes, but %s", verStr, n, strings.Join(weak, "; and ")),
					rowMeta{})
			} else {
				c.report.add(StatusOK, EvidenceParsed, "pnpm age gate",
					fmt.Sprintf("pnpm %s reports minimumReleaseAge=%d minutes for local installs (want >= %d)", verStr, n, wantMin), rowMeta{})
			}
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm age gate",
				fmt.Sprintf("pnpm %s did not report minimumReleaseAge >= %d minutes", verStr, wantMin),
				rowMeta{class: ClassConfig})
		}
	}

	// pnpm < 10.26.0 echoes block-exotic-subdeps back while enforcing nothing (P2B1-2).
	if ver.Less(policy.MustVersion("11.0.0")) && !c.wantPnpmRC {
		detail := fmt.Sprintf("pnpm %s < 11 and --pnpm-block-exotic-subdeps not enabled", verStr)
		if c.extraHome != nil && c.extraHome.PnpmBlockExoticSubdeps {
			detail += " for the active XDG_CONFIG_HOME. The home-only request applies to a different pnpm rc file."
		}
		c.report.add(StatusNA, EvidenceByDesign, "pnpm exotic-dep blocking", detail, rowMeta{})
	} else if ver.Less(policy.MustVersion("10.26.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
			fmt.Sprintf("pnpm %s does NOT implement block-exotic-subdeps (added in pnpm 10.26.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else {
		var badExEnv []string
		for _, target := range []string{"pnpm_config_block_exotic_subdeps", "npm_config_block_exotic_subdeps"} {
			for _, k := range envSpellings(c.env, target) {
				if isComposerFalsy(c.env[k]) {
					badExEnv = append(badExEnv, k)
				}
			}
		}
		exOut, exOK := c.runPnpm(bin, "config", "get", "block-exotic-subdeps")
		if !exOK || strings.TrimSpace(exOut) == "" || strings.TrimSpace(exOut) == "undefined" {
			exOut, exOK = c.runPnpm(bin, "config", "get", "blockExoticSubdeps")
		}
		if len(badExEnv) > 0 {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s: caller environment disables blockExoticSubdeps via %s (value omitted)", verStr, envNameList(badExEnv)),
				rowMeta{class: ClassConfig})
		} else if exOK && strings.EqualFold(strings.TrimSpace(firstLine(exOut)), "true") {
			c.report.add(StatusOK, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s reports blockExoticSubdeps=true", verStr), rowMeta{})
		} else if v := strings.TrimSpace(exOut); exOK && (v == "undefined" || v == "") && pnpmIn(ver, "12.0.0", "12.22.0") {
			c.report.add(StatusOK, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s blocks these by itself. It says undefined because it does not read blockExoticSubdeps in its config.yaml, whether that says true or false (MEASURED: 12.0.0 to 12.21.0)", verStr), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pnpm exotic-dep blocking",
				fmt.Sprintf("pnpm %s did not report blockExoticSubdeps=true", verStr), rowMeta{class: ClassConfig})
		}
	}

	c.checkPnpmSettings(bin)
	c.checkPin(pnpmHandOver, bin, ver, blocked)
}

// checkPnpmApprovals grades the scripts of pnpm 10 and later where nothing
// blocks them all: these run only the ones that the project approves, unless
// dangerouslyAllowAllBuilds has them all run (decision 83).
func (c *runCtx) checkPnpmApprovals(bin, verStr string) {
	const row = "pnpm lifecycle scripts blocked"
	for _, name := range []string{"pnpm_config_dangerously_allow_all_builds", "npm_config_dangerously_allow_all_builds"} {
		for _, k := range envSpellings(c.env, name) {
			if !strings.EqualFold(strings.TrimSpace(c.env[k]), "false") {
				c.report.add(StatusGAP, EvidenceParsed, row,
					fmt.Sprintf("pnpm %s: %s lets every install script run (value omitted)", verStr, envNameList([]string{k})), rowMeta{class: ClassConfig})
				return
			}
		}
	}
	out, ok := c.runPnpm(bin, "config", "get", "dangerously-allow-all-builds")
	switch v := strings.TrimSpace(firstLine(out)); {
	case ok && (v == "" || v == "undefined" || strings.EqualFold(v, "false")):
		c.report.add(StatusOK, EvidenceParsed, row,
			fmt.Sprintf("pnpm %s runs an install script of a dependency only if the project approves it", verStr), rowMeta{})
		c.checkOtherCopies("pnpm", row)
	case ok:
		c.report.add(StatusGAP, EvidenceParsed, row,
			fmt.Sprintf("pnpm %s reports dangerously-allow-all-builds, which lets every install script run", verStr), rowMeta{class: ClassConfig})
	default:
		c.report.add(StatusGAP, EvidenceParsed, row,
			fmt.Sprintf("pnpm %s did not say whether every install script may run", verStr), rowMeta{class: ClassConfig})
	}
}

// ---- 4. bun ----

func (c *runCtx) checkBun() {
	virt, bin, ok := c.findTool("bun")
	var verOut string
	var verOK bool
	if ok {
		verOut, verOK = c.runTool(bin, c.childEnv, "--version")
	}
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	if verOK && hasVer {
		c.bunVer = ver
	}
	c.checkBunRuntime(virt, ok)
	if !ok {
		c.absRow("bun install scripts blocked", "bun not installed")
		c.absRow("bun install age gate", "bun not installed")
		return
	}
	bunPath := filepath.Join(c.opts.Home, ".bunfig.toml")
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		bunPath = filepath.Join(x, ".bunfig.toml")
	}
	data, hasCfg := c.readUserFile(bunPath)
	settings := readToolTOML(string(data))

	switch {
	case !verOK || !hasVer:
		c.report.add(StatusGAP, EvidencePresent, "bun install scripts blocked",
			"bun --version returned no version", rowMeta{class: ClassToolchain})
	case ver.Less(policy.MustVersion("1.2.0")):
		c.report.add(StatusGAP, EvidenceParsed, "bun install scripts blocked",
			fmt.Sprintf("bun %s ignores ignoreScripts (added in bun 1.2.0)", verStr), rowMeta{class: ClassToolchain})
	case hasCfg && settings["install.ignoreScripts"] == "true":
		c.report.add(StatusWEAK, EvidencePresent, "bun install scripts blocked",
			fmt.Sprintf("bun %s and %s sets ignoreScripts = true (bun has no config readback; file presence only)", verStr, trust.Quote(bunPath)),
			rowMeta{})
	default:
		// Decision 83: bun has no setting that lets every script run.
		c.report.add(StatusWEAK, EvidenceStatic, "bun install scripts blocked",
			fmt.Sprintf("bun %s runs an install script of a dependency only if the project trusts it or bun's own list has it (from its version; bun has no config readback)", verStr), rowMeta{})
	}

	wantSec := policy.BunMinReleaseAgeSeconds(c.wantHours)
	bunAge, ageErr := strconv.Atoi(settings["install.minimumReleaseAge"])
	switch {
	case !verOK || !hasVer:
		c.report.add(StatusGAP, EvidencePresent, "bun install age gate",
			"bun --version returned no version", rowMeta{class: ClassToolchain})
	case ver.Less(policy.MustVersion("1.3.0")):
		c.report.add(StatusGAP, EvidenceParsed, "bun install age gate",
			fmt.Sprintf("bun %s has no minimumReleaseAge (added in bun 1.3.0)", verStr), rowMeta{class: ClassToolchain})
	case hasCfg && ageErr == nil && bunAge >= wantSec:
		c.report.add(StatusWEAK, EvidencePresent, "bun install age gate",
			fmt.Sprintf("bun %s and %s sets minimumReleaseAge = %d (want >= %d; bun has no config readback; file presence only)", verStr, trust.Quote(bunPath), bunAge, wantSec),
			rowMeta{})
	default:
		c.report.add(StatusGAP, EvidencePresent, "bun install age gate",
			fmt.Sprintf("%s missing minimumReleaseAge >= %d", trust.Quote(bunPath), wantSec), rowMeta{class: ClassConfig})
	}
}

// bunItself says that the scripts of a project here start the real Bun, "" for no
// such project. With [run] bun in its bunfig.toml, Bun puts itself first on their
// PATH, as bun and as node, so the wrapper is not in between (MEASURED, 1.1.20 to
// 1.5.0). It then fetches what is missing where there is no node_modules, and with
// [install] auto = "force", "fallback" or true everywhere (from 1.2.23).
func (c *runCtx) bunItself() (why string, always bool) {
	if c.projects == nil || !strings.HasPrefix(c.projects.SearchFrom, "/") {
		return "", false
	}
	dir := filepath.Clean(c.projects.SearchFrom)
	for range 64 {
		file := filepath.Join(dir, "bunfig.toml")
		data, err := probe.Content(c.opts.Resolver, file, maxProjectFile)
		if err != nil {
			return "sch could not read " + trust.Quote(file) + ", which can make the scripts of this project start Bun past the wrapper", false
		}
		run, install := readTableSettings(string(data), true, "run"), readTableSettings(string(data), true, "install")
		if (run == nil || install == nil) && len(data) > 0 {
			return "sch does not follow " + trust.Quote(file) + ", which can make the scripts of this project start Bun past the wrapper", false
		}
		if strings.Trim(run["run.bun"], `"'`) == "true" {
			auto := strings.Trim(install["install.auto"], `"'`)
			if auto == "disable" || auto == "false" {
				return "", false
			}
			why := trust.Quote(file) + " sets bun = true under [run], so a bun or node in a script of this project goes past the wrapper"
			if auto != "" && auto != "auto" {
				return why + ", and with auto = " + trust.Quote(auto) + " under [install] it fetches missing packages and runs them", true
			}
			return why + ", and fetches missing packages where there is no node_modules", false
		}
		if dir == "/" {
			break
		}
		dir = filepath.Dir(dir)
	}
	return "", false
}

// Runtime imports and bunx need their own checks even with an install age gate.
func (c *runCtx) checkBunRuntime(bunVirt string, hasBun bool) {
	bunxVirt, _, hasBunx := c.findTool("bunx")
	advice := c.useWrappers()
	if itself, always := c.bunItself(); hasBun && c.wrapped["bun"] && itself != "" {
		status := StatusWEAK
		if always {
			status = StatusGAP
		}
		c.report.add(status, EvidencePresent, "bun runtime auto-install blocked", itself, rowMeta{class: ClassConfig})
	} else if hasBun && c.wrapped["bun"] {
		c.report.add(StatusOK, EvidenceStatic, "bun runtime auto-install blocked", "recorded bun wrapper injects --no-install on PATH; direct invocations and cached packages remain outside this check", rowMeta{})
	} else if hasBun {
		c.report.add(StatusGAP, EvidencePresent, "bun runtime auto-install blocked",
			fmt.Sprintf("bun at %s: cannot confirm a wrapper blocks runtime auto-install. Without one, `bun run` can fetch missing imports regardless of bunfig. %s", trust.Quote(bunVirt), advice),
			rowMeta{class: ClassToolchain})
	} else if why := c.d66["bun"]; why != "" {
		c.report.add(StatusGAP, EvidencePresent, "bun runtime auto-install blocked", why, rowMeta{class: ClassConfig})
	} else {
		c.absRow("bun runtime auto-install blocked", "bun not installed")
	}
	active := (hasBun || hasBunx) && (!hasBunx || c.wrapped["bunx"]) && (!hasBun || c.wrapped["bun"]) && c.d66["bun"] == "" && c.d66["bunx"] == ""
	switch {
	case active && !wrapper.BunxTakesFlag(c.bunVer):
		c.report.add(StatusGAP, EvidenceStatic, "bunx fetch-and-execute blocked", "bunx and bun x ignore --no-install before bun 1.1.44, and sch found no newer version, so the wrappers do not stop them", rowMeta{class: ClassToolchain, skipTools: !hasBunx})
	case active:
		c.report.add(StatusOK, EvidenceStatic, "bunx fetch-and-execute blocked", "recorded wrappers inject --no-install for available bunx and bun x commands on PATH. bun create NAME still fetches the package it names", rowMeta{skipTools: !hasBunx})
	case hasBunx:
		c.report.add(StatusGAP, EvidencePresent, "bunx fetch-and-execute blocked",
			fmt.Sprintf("bunx at %s: cannot confirm a wrapper blocks `bunx <pkg>` from fetching and running a package. %s", trust.Quote(bunxVirt), advice),
			rowMeta{class: ClassToolchain})
	case c.d66["bunx"] != "":
		c.report.add(StatusGAP, EvidencePresent, "bunx fetch-and-execute blocked", c.d66["bunx"],
			rowMeta{class: ClassConfig})
	case hasBun:
		c.report.add(StatusGAP, EvidencePresent, "bunx fetch-and-execute blocked",
			fmt.Sprintf("bunx is not on PATH, but bun at %s supports `bun x <pkg>`. sch cannot confirm a wrapper blocks fetching and running a package. %s", trust.Quote(bunVirt), advice),
			rowMeta{class: ClassToolchain, skipTools: true})
	case c.d66["bun"] != "":
		// The shell could still run bun x through the skipped Bun.
		c.report.add(StatusGAP, EvidencePresent, "bunx fetch-and-execute blocked", c.d66["bun"],
			rowMeta{class: ClassConfig, skipTools: true})
	default:
		c.absRow("bunx fetch-and-execute blocked", "neither bun nor bunx installed")
	}
}

// ---- 5. uv ----

var pipDurDaysRe = regexp.MustCompile(`^P([0-9]+)D$`)

// A missing file has empty settings. A file that may exist but could
// not be read or parsed has nil settings and blocks inheritance.
type uvFile struct {
	path    string
	values  toolTOML
	exempts bool
	links   bool // find-links
}

type uvLayers struct {
	user, system    uvFile
	systemUncertain bool
}

// Resolve the default and [pip] keys independently. A missing key
// permits inheritance. An unreadable file never proves a key absent.
func (u uvLayers) setting(key string) (uvFile, bool) {
	if _, present := u.user.values[key]; present || u.user.values == nil {
		return u.user, present
	}
	if _, present := u.system.values[key]; present || u.system.values == nil {
		if u.systemUncertain {
			return uvFile{path: "system uv.toml (UV_NO_SYSTEM_CONFIG support unknown)"}, false
		}
		return u.system, present
	}
	return uvFile{path: "uv.toml", values: toolTOML{}}, false
}

func (c *runCtx) uvFile(dir string, rootFile bool) uvFile {
	path := filepath.Join(dir, "uv.toml")
	var data []byte
	var ok bool
	if rootFile {
		data, ok = c.readTrustedRootFile(dir, "uv.toml")
	} else {
		data, ok = c.readUserFile(path)
	}
	if ok {
		text := strings.TrimPrefix(string(data), "\ufeff")
		return uvFile{path, readTOMLSettings(text, true), uvExempts(text), uvFindLinks(text)}
	}
	if c.mayExist(dir, "uv.toml") {
		return uvFile{path: path}
	}
	return uvFile{values: toolTOML{}}
}

// uv 0.13.15 chooses a single system file. Only open fixed system
// paths. A custom location can trigger a separate session redirect.
func (c *runCtx) uvSystemFile() uvFile {
	if c.uvNoSystemConfig() {
		return uvFile{values: toolTOML{}}
	}
	if goosWindows {
		return c.uvFile(systemData("uv"), false)
	}
	for _, dir := range uvConfigDirs(c.env["XDG_CONFIG_DIRS"]) {
		if hasDotDotEntry(dir) {
			return uvFile{path: "system uv.toml"}
		}
		if sameLocDir(dir, "/etc/xdg") {
			if xdg := c.uvFile("/etc/xdg/uv", false); xdg.path != "" {
				return xdg
			}
		}
	}
	return c.uvFile("/etc/uv", true)
}

// A command-specific strategy does not protect uv lock. Record the gate
// even when only the session sets it, so gradeCodeSwitches can apply the
// session rule. Only an explicit first-index overrides unsafe file choices
// in the safe direction (uv 0.13.15, lock and pip compile --show-settings).
func (c *runCtx) checkUVIndex(layers uvLayers) {
	const gate = "uv dependency-confusion gate"
	session, set := c.env["UV_INDEX_STRATEGY"]
	if session == "first-index" {
		c.report.add(StatusWEAK, EvidencePresent, gate,
			"UV_INDEX_STRATEGY selects the first index in this session", rowMeta{})
		return
	}

	if layers.user.values == nil {
		c.report.add(StatusGAP, EvidencePresent, gate,
			"cannot check user uv.toml for index-strategy overrides", rowMeta{class: ClassConfig})
		return
	}
	var problems, notes []string
	if set && !unsafeUVIndex(session) {
		notes = append(notes, "UV_INDEX_STRATEGY unconfirmed (value omitted)")
	}
	for _, scope := range []struct{ key, name string }{
		{"index-strategy", "default"},
		{"pip.index-strategy", "[pip]"},
	} {
		file, present := layers.setting(scope.key)
		if file.values == nil {
			problems = append(problems, "cannot check inherited "+scope.name+" index-strategy in "+trust.Quote(file.path))
			continue
		}
		if !present {
			continue
		}
		if file.path == layers.system.path {
			scope.name = "system " + scope.name
		}
		strategy := file.values.text(scope.key)
		switch {
		case unsafeUVIndex(strategy):
			problems = append(problems, scope.name+" index-strategy allows later indexes for the same package")
		case strategy == "":
			// An unreadable command table can supply its own strategy
			// or inherit one. Neither can be ruled out.
			problems = append(problems, scope.name+" index-strategy unconfirmed in uv.toml")
		case strategy == "first-index":
			notes = append(notes, scope.name+" sets index-strategy to first-index")
		default:
			notes = append(notes, scope.name+" index-strategy unconfirmed")
		}
	}
	if len(problems) != 0 {
		c.report.add(StatusGAP, EvidencePresent, gate, strings.Join(append(problems, notes...), "; "), rowMeta{class: ClassConfig})
		return
	}
	if len(notes) == 0 && (set || (c.uvNoSystemConfig() && !c.uvUserFile)) {
		notes = append(notes, "no explicit index-strategy confirmed in uv.toml")
	}
	if len(notes) != 0 {
		c.report.add(StatusWEAK, EvidencePresent, gate, strings.Join(notes, "; "), rowMeta{})
	}
}

func (c *runCtx) checkUV() {
	_, bin, ok := c.findTool("uv")
	if !ok {
		c.absRow("uv", "uv not installed")
		return
	}
	var verStr string
	if out, ok := c.runTool(bin, c.childEnv, "--version"); ok {
		c.uvVer, verStr, _ = probe.ExtractSemver(firstLine(out))
	}
	layers := uvLayers{
		user:            c.uvFile(c.uvDir(), false),
		system:          c.uvSystemFile(),
		systemUncertain: c.uvVer == nil && c.uvSystemOptOut(),
	}
	c.checkUVSettings(layers, verStr)
}

func (c *runCtx) checkUVSettings(layers uvLayers, verStr string) {
	c.uvUserFile = layers.user.path != ""
	// UV_NO_BUILD=false cannot unset a file restriction. The flag alone
	// cannot prove uv pip blocks builds either (uv 0.13.15).
	build, _ := layers.setting("no-build")
	if !c.wantNoSource && build.values["no-build"] != "true" {
		c.report.add(StatusNA, EvidenceByDesign, "uv sdist builds blocked", sourceBuildsAllowed, rowMeta{})
	} else if build.values["no-build"] == "true" {
		c.report.add(StatusWEAK, EvidencePresent, "uv sdist builds blocked",
			fmt.Sprintf("%s sets no-build = true (file presence check)", trust.Quote(build.path)), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidencePresent, "uv sdist builds blocked",
			fmt.Sprintf("cannot confirm no-build = true in %s", trust.Quote(build.path)), rowMeta{class: ClassConfig})
	}

	base, _ := layers.setting("exclude-newer")
	cutoff := base.values.text("exclude-newer")
	cutSrc, cutEnv := base.path, false
	if ev := strings.TrimSpace(c.env["UV_EXCLUDE_NEWER"]); ev != "" {
		cutoff = ev
		cutSrc, cutEnv = "UV_EXCLUDE_NEWER", true
	}
	// uv 0.13.15 accepts the lowercase session switch for both
	// uv lock and uv pip. Other spellings may be rejected by uv.
	if c.env["UV_EXCLUDE_NEWER"] == "false" {
		c.report.add(StatusGAP, EvidencePresent, "uv age gate",
			"UV_EXCLUDE_NEWER disables the age cutoff (value omitted)", rowMeta{class: ClassConfig})
	} else if !cutEnv && base.values == nil {
		c.report.add(StatusGAP, EvidencePresent, "uv age gate",
			"cannot check exclude-newer in "+trust.Quote(base.path), rowMeta{class: ClassConfig})
	} else {
		c.gradeCutoffRow("uv age gate", c.uvVer, verStr, cutSrc, cutoff, true, cutEnv, EvidencePresent)
	}

	// uv lock uses the top-level cutoff. uv pip can select a different
	// cutoff from [pip]. A stronger command setting cannot fix the default.
	if cmd, present := layers.setting("pip.exclude-newer"); (present || cmd.values == nil) && !cutEnv {
		pip := runCtx{opts: c.opts, wantHours: c.wantHours, report: &Report{}}
		if cut := cmd.values.text("pip.exclude-newer"); cut == "" {
			pip.report.add(StatusGAP, EvidencePresent, "uv age gate",
				"cannot confirm the separate exclude-newer setting for uv pip in "+trust.Quote(cmd.path), rowMeta{class: ClassConfig})
		} else {
			pip.gradeCutoffRow("uv age gate", c.uvVer, verStr, cmd.path, cut, true, false, EvidencePresent)
		}
		i := len(c.report.Rows) - 1
		row, command := &c.report.Rows[i], pip.report.Rows[0]
		// Count one gap. Prefer a usable configuration fix if both fail.
		if command.Status == StatusGAP && (row.Status != StatusGAP || pip.report.meta[0].class == ClassConfig) {
			row.Status = StatusGAP
			c.report.meta[i].class = pip.report.meta[0].class
			row.Detail = sanitizeText("[pip] " + command.Detail + "; default: " + row.Detail)
		} else {
			row.Detail = sanitizeText(row.Detail + "; [pip] " + command.Detail)
		}
	}

	if layers.user.exempts || layers.system.exempts {
		c.limitGate("uv age gate", StatusWEAK, ownExemption)
	}
	for _, f := range []uvFile{layers.user, layers.system} {
		if f.links {
			c.limitGate("uv age gate", StatusWEAK, trust.Quote(f.path)+" has find-links or a flat index. "+uvFindLinksDoes)
		}
	}

	c.checkUVIndex(layers)
}

// Only whole hours and days in simple uv spans are comparable here.
// Keep other units and compound durations unconfirmed.
var uvSpan = regexp.MustCompile(`^(?:([0-9]+) *(h|hours?|days?)|P([0-9]+)D)$`)

func uvSpanHours(s string) (int, bool) {
	m := uvSpan.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseUint(m[1]+m[3], 10, 32)
	if err != nil {
		return 0, false
	}
	if m[3] != "" || strings.HasPrefix(m[2], "day") {
		n *= 24
	}
	return int(n), uint64(int(n)) == n
}

// gradeCutoffRow grades the age-gate cutoff val, read from srcPath. fromEnv
// says val came from the session's environment (srcPath is then the
// variable's name): it is graded by name, and its value is never printed,
// whatever the name looks like (rule 1.9, ZFU2b-4).
func (c *runCtx) gradeCutoffRow(protection string, ver policy.Version, verStr, srcPath, val string, isUV, fromEnv bool, evidence string) {
	quoted := fmt.Sprintf("%q", val)
	if fromEnv {
		quoted = "(value omitted)"
	}
	if val == "" {
		c.report.add(StatusGAP, evidence, protection,
			fmt.Sprintf("%s has no cutoff configured; run %s", trust.Quote(srcPath), c.report.again()),
			rowMeta{class: ClassConfig})
		return
	}
	// Relative span (e.g. "48 hours") for uv >= 0.9.17.
	if isUV {
		if h, parsed := uvSpanHours(val); parsed {
			if ver != nil && ver.Less(policy.MustVersion("0.9.17")) {
				c.report.add(StatusGAP, evidence, protection,
					fmt.Sprintf("uv %s rejects relative exclude-newer span %s (needs uv >= 0.9.17). sch apply --fixed-cutoff writes a date in your own file", verStr, quoted),
					rowMeta{class: ClassToolchain})
				return
			}
			if h >= c.wantHours {
				c.report.add(StatusWEAK, evidence, protection,
					fmt.Sprintf("%s sets relative cutoff %s (want >= %dh; file presence check)", trust.Quote(srcPath), quoted, c.wantHours),
					rowMeta{})
				return
			}
			c.report.add(StatusGAP, evidence, protection,
				fmt.Sprintf("%s sets relative cutoff %s, shorter than %dh window; re-run %s", trust.Quote(srcPath), quoted, c.wantHours, c.report.again()),
				rowMeta{class: ClassConfig})
			return
		}
	}
	ts, ok := parseCutoffTime(val)
	if ok && !isUV && strings.HasPrefix(val, "0000-") {
		c.report.add(StatusGAP, evidence, protection, trust.Quote(srcPath)+" has an invalid pip cutoff year", rowMeta{class: ClassConfig})
		return
	}
	if !ok || (!isUV && !pipClockOK(val)) {
		c.report.add(StatusWEAK, evidence, protection,
			fmt.Sprintf("%s has unparsed cutoff format; check manually", trust.Quote(srcPath)), rowMeta{})
		return
	}
	// uv includes the named day, ending at the next local midnight.
	// UTC midnight at its start cannot establish a sufficient wait.
	if isUV && len(val) == len("2006-01-02") {
		if !c.opts.Now.IsZero() && c.opts.Now.Sub(ts) < time.Duration(c.wantHours)*time.Hour {
			c.report.add(StatusGAP, evidence, protection,
				trust.Quote(srcPath)+" includes a day newer than the requested age window", rowMeta{class: ClassConfig})
			return
		}
		c.report.add(StatusWEAK, evidence, protection,
			trust.Quote(srcPath)+" includes the named day through the next local midnight. Check the effective cutoff manually", rowMeta{})
		return
	}
	shown := ts.UTC().Format(time.RFC3339)
	if fromEnv {
		shown = "(value omitted)"
	}
	if !c.opts.Now.IsZero() {
		age := c.opts.Now.Sub(ts)
		minAge := time.Duration(c.wantHours) * time.Hour
		maxAge := time.Duration(c.wantHours+staleGraceHours) * time.Hour
		if age < minAge-time.Minute {
			c.report.add(StatusGAP, evidence, protection,
				fmt.Sprintf("%s cutoff %s is newer than the %dh age window; re-run %s", trust.Quote(srcPath), shown, c.wantHours, c.report.again()),
				rowMeta{class: ClassConfig})
			return
		}
		if age > maxAge {
			if fromEnv {
				c.report.add(StatusWEAK, evidence, protection, trust.Quote(srcPath)+" session cutoff is stale (value omitted). Check the session setting", rowMeta{})
				return
			}
			staleHrs := int(age / time.Hour)
			c.report.add(StatusWEAK, evidence, protection,
				fmt.Sprintf("%s cutoff %s is stale (%dh old vs %dh window + %dh grace) — re-run %s to advance it",
					trust.Quote(srcPath), shown, staleHrs, c.wantHours, staleGraceHours, c.report.again()),
				rowMeta{})
			return
		}
	}
	// A fixed date can go stale even when pip confirms it today.
	source := "file presence check"
	if fromEnv {
		source = "session setting"
	} else if evidence == EvidenceParsed {
		source = "reported by pip, fixed date needs refreshing"
	}
	c.report.add(StatusWEAK, evidence, protection,
		fmt.Sprintf("%s sets fresh cutoff %s (%dh window; %s)", trust.Quote(srcPath), shown, c.wantHours, source),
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
	if isUV {
		if h, ok := uvSpanHours(s); ok {
			return h >= wantHours
		}
		if len(s) == len("2006-01-02") {
			return false // local end of day is unknown
		}
	}
	if isPip && strings.HasPrefix(s, "P") {
		days, ok := parsePipDurationDays(s, now)
		return ok && val == s && days > 0 && days >= (wantHours+23)/24
	}
	ts, ok := parseCutoffTime(s)
	if !ok || (isPip && (!pipClockOK(s) || strings.HasPrefix(s, "0000-"))) {
		return false
	}
	if now.IsZero() {
		return true
	}
	return now.Sub(ts) >= time.Duration(wantHours)*time.Hour-time.Minute
}

// ---- 6. pip & poetry ----

func (c *runCtx) pythonDirs() (string, string) {
	if goosWindows {
		return c.places.Pip, c.places.Poetry
	}
	pip, poetry := probe.PythonConfigDirs(c.opts.Resolver, c.opts.Policy, c.opts.Home, probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]))
	if d := c.pipDataDir(); d != "" && c.pipVer != nil && !c.pipVer.Less(pipReadsData) {
		pip = d
	}
	return pip, poetry
}

// countedAtLogin reports whether the env layer counts name at each login, far
// enough back, and the session has that date or an older one: a new login gets
// a new one, so it does not go stale as a date in a file does. fresh says that
// this login was in the last week.
func (c *runCtx) countedAtLogin(name, date string) (counted, fresh bool) {
	vars, _ := c.envLayerVars()
	for _, v := range vars {
		if v.name == name && v.hours >= c.wantHours && earlierCutoff(v.value, date) {
			now, ok := parseCutoffTime(v.value)
			then, ok2 := parseCutoffTime(date)
			return ok && ok2, now.Sub(then) <= 7*24*time.Hour
		}
	}
	return false, false
}

// pip normalizes the part after PIP_ in environment order. We have a
// map, so grade each possible winner and keep the worst result. A date
// we cannot parse must not mask a spelling that disables the wait.
func (c *runCtx) gradePipSession(v policy.Version, complete bool) bool {
	var worst Row
	var meta rowMeta
	var uncovered bool
	for _, k := range envSpellings(c.env, "PIP_UPLOADED_PRIOR_TO") {
		ev := strings.TrimSpace(c.env[k])
		if ev == "" {
			continue
		}
		// Use the same grading rules and evidence as for a single value.
		one := runCtx{opts: c.opts, wantHours: c.wantHours, report: &Report{}}
		if strings.HasPrefix(ev, "P") {
			one.gradePipDuration(v, k, c.env[k], complete, true)
		} else {
			one.gradeCutoffRow("pip native age gate", v, v.String(), k, ev, false, true, EvidencePresent)
			if counted, fresh := c.countedAtLogin(k, ev); counted && !fresh {
				one.report = &Report{}
				one.report.add(StatusWEAK, EvidencePresent, "pip native age gate",
					fmt.Sprintf("session %s (value omitted) is more than a week older than the date that %s gives a new login. It is as strict, and refuses more of the newer releases every day", trust.Quote(k), envLayerName()), rowMeta{})
			} else if counted && complete {
				one.report = &Report{}
				one.report.add(StatusOK, EvidenceStatic, "pip native age gate",
					fmt.Sprintf("session %s (value omitted) meets the %dh policy. %s sets a new one at each login, unless a file after it has its own (pip %s)", trust.Quote(k), c.wantHours, envLayerName(), v), rowMeta{})
			}
		}
		row := one.report.Rows[0]
		if row.Status == StatusGAP {
			worst, meta = row, one.report.meta[0]
			break
		}
		// A short wait and a fresh fixed date can both be WEAK.
		// Prefer the first value that fails to cover the window.
		// If all cover it, report a date that needs refreshing.
		if uncovered {
			continue
		}
		uncovered = !cutoffCoversWindow(c.env[k], c.opts.Now, c.wantHours, false, true)
		if uncovered || worst.Status == "" || !strings.HasPrefix(ev, "P") {
			worst, meta = row, one.report.meta[0]
		}
	}
	if worst.Status == "" {
		return false
	}
	c.report.add(worst.Status, worst.Evidence, worst.Protection, worst.Detail, meta)
	return true
}

func (c *runCtx) checkPipAndPoetry() {
	c.checkPip()
	c.checkPoetry()
}

// pip ignores an empty value. A nonempty setting can relax the file restriction.
func pipOnlyBinaryOverride(v string) bool {
	return v != "" && strings.TrimSpace(v) != ":all:"
}

// :none: resets no-binary without removing an existing only-binary rule.
// Still require pip's configuration listing to confirm the restriction.
func pipNoBinaryOverride(v string) bool {
	return strings.TrimSpace(v) != "" && v != ":none:"
}

func (c *runCtx) checkPip() {
	env := append(probe.PipChildEnv(c.childEnv), c.pipDirsEnv()...)
	absent, start := "pip not installed", ""
	if py, bin, ok := c.findPython(); ok {
		graded, note := c.askPip(py, bin, env)
		if graded {
			c.limitOtherPips(pythonCmd+" -m pip", py, "")
			return
		}
		if start = note; note != "" {
			absent = "pip not found in Python's folders; " + note // a start file can name one more
		}
	}
	// Leave a deliberately withheld Python query for gradeShellCopies.
	// An unrelated pip on PATH must not mask a project-code refusal.
	if c.d66["python3"] == "" && c.askPathPip(env) {
		c.limitPip(StatusWEAK, start)
		return
	}
	c.absRow("pip source-build blocking", absent)
	c.absRow("pip native age gate", absent)
}

// askPathPip grades the pip that the shell would start where the active Python
// has none, as in an environment that uv made. That is the pip of the Python in
// its first line. It reports whether there is a pip on PATH.
func (c *runCtx) askPathPip(env []string) bool {
	for _, cmd := range []string{"pip", "pip3"} {
		i, path, f := c.shellHit(cmd, nil)
		if i < 0 {
			continue
		}
		where := whereUnknown
		if path != "" {
			where, _, _ = c.copyGap(i, path, f)
		}
		if where != "" {
			c.pipWithheld(d66Detail(cmd, where))
			return true
		}
		f, _ = c.shellFile(path, 4096)
		py, noUser := pipLauncher(string(f.Head))
		if goosWindows {
			py = c.launcherPython(path)
		}
		if noUser {
			env = append(env[:len(env):len(env)], "PYTHONNOUSERSITE=1")
		}
		var sites []shimSite
		graded, why := false, ""
		exe, ok := c.shellFile(py, 0)
		if ok = ok && exe.Exec && !c.projectDir(filepath.Dir(py)) && !c.projectDir(filepath.Dir(exe.Path)); ok {
			sites, why = c.toolShims("python3", py)
		}
		if ok && why == "" && len(sites) == 0 {
			graded, _ = c.askPip(py, c.runPath(py, exe), env)
		}
		if !graded {
			c.pipWithheld("there is no " + pythonCmd + " -m pip, and the pip on PATH, " + trust.Quote(path) + ", could not be asked. Check it with: pip config list")
			return true
		}
		// The rules for session variables look for the Python of these rows.
		if c.checkedTools["python3"] == "" {
			c.checkedTools["python3"] = py
		}
		c.limitOtherPips(path, path, py)
		c.limitPip(StatusOK, "this is about "+trust.Quote(path)+", because there is no "+pythonCmd+" -m pip")
		return true
	}
	return false
}

// limitPip is limitGate for both pip rows, where there is a reason.
func (c *runCtx) limitPip(status, why string) {
	for _, row := range pipRows {
		if why != "" {
			c.limitGate(row, status, why)
		}
	}
}

// otherPython reports whether the Python that a pip script names is another
// installation than program: another environment or another file. An environment
// can have copies of its Python, and also another version from an earlier
// python -m venv. It leaves out what it cannot find.
func (c *runCtx) otherPython(py, program string) bool {
	if py == "" || py == program {
		return false
	}
	const head = 1 << 16 // more than up to the build ID, also in a file for two processors
	a, ok := c.shellFile(py, head)
	b, ok2 := c.shellFile(program, head)
	if !ok || !ok2 {
		return false
	}
	env := c.pythonEnv(py)
	if env != c.pythonEnv(program) {
		return true
	}
	copied := env != "" && a.Head != nil && a.Info.Size == b.Info.Size && bytes.Equal(a.Head, b.Head)
	return !samePath(a.Path, b.Path) && !copied
}

// pythonEnv is the folder of the virtual environment that py is in, or "".
func (c *runCtx) pythonEnv(py string) string {
	f, ok := c.shellFile(filepath.Join(filepath.Dir(filepath.Dir(py)), "pyvenv.cfg"), 0)
	if !ok {
		return ""
	}
	return filepath.Dir(f.Path)
}

// limitOtherPips makes the pip rows WEAK where pip or pip3 on PATH lies in
// another folder than the program that was checked, or starts another Python
// than launcher, when that is known.
func (c *runCtx) limitOtherPips(checked, program, launcher string) {
	var other []string
	for _, cmd := range []string{"pip", "pip3"} {
		i, path, f := c.shellHit(cmd, nil)
		if i < 0 {
			continue
		}
		if goosWindows && c.pipVer != nil && (c.pathEntries[i].project || c.pathEntries[i].one) { // no rare case there, see looksHereFirst
			if why, _, _ := c.copyGap(i, path, f); why != "" {
				c.limitPip(StatusGAP, d66Detail(cmd, why))
				continue
			}
		}
		differs := path == "" || c.pathEntries[i].project || !goosWindows && filepath.Dir(path) != filepath.Dir(program)
		if goosWindows {
			differs = differs || c.otherPipOnWindows(path, program, launcher)
		} else if !differs {
			f, _ := c.shellFile(path, 4096)
			py, _ := pipLauncher(string(f.Head))
			if launcher != "" {
				differs = py != launcher
			} else {
				differs = c.otherPython(py, program)
			}
		}
		if differs {
			other = append(other, cmd)
		}
	}
	if launcher == "" {
		launcher = program
	}
	c.limitPy(checked, launcher)
	if c.pipVer != nil && len(other) != 0 {
		c.limitPip(StatusWEAK, strings.Join(other, " and ")+" on PATH may select a different installation; checked "+checked)
	}
}

// askPip grades the pip that py -m pip would start. It grades nothing where
// that Python has none: note then names the start files that could bring one.
func (c *runCtx) askPip(py, pyBin string, pipEnv []string) (graded bool, note string) {
	if c.pipStartupBlocked(py) {
		why := pipSelector
		if goosWindows {
			why += ". See " + trust.Quote(c.pipBlocker)
		}
		c.pipWithheld(why)
		return true, ""
	}
	pip, note, found, why := c.pipCommand(py, pyBin, pipEnv)
	if why != "" {
		c.pipWithheld(why)
		return true, ""
	}
	out, ok := c.runTool(pyBin, pipEnv, append(pip, "pip", "--version")...)
	pipVer := probe.ParseMajorMinor(out)
	if !ok || pipVer == nil {
		if found {
			c.pipWithheld("pip gave no answer, so its settings are not known. Check it with: " + trust.Quote(py) + " -m pip config list")
		}
		return found, note
	}
	c.pipVer = *pipVer
	defer func() {
		c.limitPip(StatusWEAK, note)
		c.nameSkippedPipFile()
	}()

	// [config] can narrow the listing or isolate it from user files.
	// Clear those selectors for the listing alone. Its output may
	// contain credentials, so override pip's own file log as well.
	listEnv := append(pipEnv[:len(pipEnv):len(pipEnv)],
		"PIP_USER=0", "PIP_SITE=0", "PIP_GLOBAL=0", "PIP_ISOLATED=0")
	cfgOut, cfgOK := c.runTool(pyBin, listEnv, append(pip, append([]string{"pip", "config", "list"}, pipNoLog...)...)...)
	cfgOut = c.withoutOutranked(cfgOut)
	// Decision 52: pip reads PIP_ and then the name in any case
	// (envcase.go), PIP_No_Binary too (ZFU2-7).
	onlyBinEnvBad := envSpellingsWhere(c.env, "PIP_ONLY_BINARY", pipOnlyBinaryOverride)
	noBinEnvBad := envSpellingsWhere(c.env, "PIP_NO_BINARY", pipNoBinaryOverride)
	if v, conflict := pipOption(cfgOut, "global", "python"); cfgOK && (v != "" || conflict) {
		c.pipWithheld(pipSelector)
		return true, ""
	}
	switch {
	case !c.wantNoSource && !(cfgOK && len(cfgOut) < probe.ToolOutputLimit && len(onlyBinEnvBad)+len(noBinEnvBad) == 0 && pipBlocksIndexSources(cfgOut)):
		c.report.add(StatusNA, EvidenceByDesign, "pip source-build blocking", sourceBuildsAllowed, rowMeta{})
	case len(onlyBinEnvBad) > 0:
		c.report.add(StatusGAP, EvidenceStatic, "pip source-build blocking",
			"caller environment overrides only-binary via "+envNameList(onlyBinEnvBad)+" (value omitted)", rowMeta{class: ClassConfig})
	case len(noBinEnvBad) > 0:
		c.report.add(StatusGAP, EvidenceStatic, "pip source-build blocking",
			"caller environment forces source builds via "+envNameList(noBinEnvBad)+" (value omitted)", rowMeta{class: ClassConfig})
	case !cfgOK:
		c.report.add(StatusGAP, EvidencePresent, "pip source-build blocking",
			"pip configuration listing failed, so index source restrictions could not be confirmed", rowMeta{class: ClassConfig})
	case len(cfgOut) >= probe.ToolOutputLimit:
		c.report.add(StatusGAP, EvidencePresent, "pip source-build blocking",
			"pip configuration reached the output limit, so index source exceptions cannot be ruled out", rowMeta{class: ClassConfig})
	case pipBlocksIndexSources(cfgOut):
		c.report.add(StatusWEAK, EvidenceParsed, "pip source-build blocking",
			"pip install can run build code from direct paths and URLs. Index packages have only-binary=:all: set. Other commands such as pip lock have separate settings",
			rowMeta{})
	default:
		c.report.add(StatusGAP, EvidenceParsed, "pip source-build blocking",
			"pip install lacks confirmed only-binary=:all: or has a source exception. Check [global], [install] and [:env:] settings", rowMeta{class: ClassConfig})
	}

	if pipVer.Less(policy.MustVersion("26.0")) {
		c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
			fmt.Sprintf("pip %s does NOT implement --uploaded-prior-to (added in pip 26.0); key is written in "+pipConf+" but inert", pipVer),
			rowMeta{class: ClassToolchain})
	} else if complete := cfgOK && len(cfgOut) < probe.ToolOutputLimit; c.gradePipSession(*pipVer, complete) {
		// A partial list can omit a higher-priority value that replaces
		// an invalid entry. Keep the incomplete session result unconfirmed.
		if complete {
			c.checkPipOverrides(*pipVer, cfgOut, true)
		}
		// pip normalizes aliases in environment order. The map does
		// not tell us if an empty spelling cleared the selected value.
		if len(envSpellingsWhere(c.env, "PIP_UPLOADED_PRIOR_TO", func(s string) bool { return strings.TrimSpace(s) == "" })) != 0 {
			c.limitPipAge(StatusWEAK, "pip has empty and nonempty cutoff variables. Check which one takes precedence")
		}
	} else if cfgOK {
		// Tool readback succeeded: require global.uploaded-prior-to; never
		// promote a disk file fallback to OK PARSED when pip omitted it (P2B1-3).
		gCut, conflict := pipOption(cfgOut, "global", "uploaded-prior-to")
		if conflict {
			c.report.add(StatusWEAK, EvidenceParsed, "pip native age gate", "pip reports conflicting global cutoffs; precedence unconfirmed", rowMeta{})
		} else if gCut != "" {
			if strings.HasPrefix(gCut, "P") {
				c.gradePipDuration(*pipVer, "pip config list", gCut, true, false)
			} else {
				c.gradeCutoffRow("pip native age gate", *pipVer, pipVer.String(), "pip config list", gCut, false, false, EvidenceParsed)
			}
		} else if len(cfgOut) >= probe.ToolOutputLimit {
			c.report.add(StatusGAP, EvidencePresent, "pip native age gate",
				"pip configuration reached the output limit before the global cutoff could be confirmed", rowMeta{class: ClassConfig})
		} else if iCut, _ := pipOption(cfgOut, "install", "uploaded-prior-to"); iCut != "" {
			c.report.add(StatusWEAK, EvidenceParsed, "pip native age gate",
				fmt.Sprintf("pip %s reports install.uploaded-prior-to without a global cutoff. Set the default under [global] and check command overrides", pipVer),
				rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidenceParsed, "pip native age gate",
				fmt.Sprintf("pip %s implements --uploaded-prior-to but `pip config list` reports no global.uploaded-prior-to; re-run %s", pipVer, c.report.again())+c.pipReadsAnother(),
				rowMeta{class: ClassConfig})
		}
		if len(cfgOut) >= probe.ToolOutputLimit && (gCut != "" || conflict) {
			c.limitPipAge(StatusWEAK, "pip configuration reached the output limit, so command overrides could not be ruled out")
		}
		// A command cutoff can be decisive even when the global
		// default is missing or conflicts across files.
		c.checkPipOverrides(*pipVer, cfgOut, false)
	} else {
		// Tool readback failed: disk fallback is PRESENT only (at most WEAK).
		cutoff, src := "", ""
		if c.xdg != "" {
			pipDir, _ := c.pythonDirs()
			pipPath := filepath.Join(pipDir, pipConf)
			if data, ok := c.readUserFile(pipPath); ok {
				cutoff = parseIniSectionVal(string(data), "global", "uploaded-prior-to")
				src = pipPath
			}
		}
		if cutoff == "" {
			if data, path, ok := c.systemPipFile(); ok {
				cutoff = parseIniSectionVal(string(data), "global", "uploaded-prior-to")
				src = path
			}
		}
		if strings.HasPrefix(cutoff, "P") {
			c.gradePipDuration(*pipVer, src, cutoff, false, false)
		} else {
			c.gradeCutoffRow("pip native age gate", *pipVer, pipVer.String(), src, cutoff, false, false, EvidencePresent)
		}
	}
	if pipFindLinks(cfgOut) {
		c.limitPipAge(StatusWEAK, pipConf+" has find-links. "+pipFindLinksDoes)
	}
	return true, note
}

func (c *runCtx) checkPoetry() {
	launcher, _, hasPoetry := c.findTool("poetry")
	if !hasPoetry {
		c.absRow("poetry publish-age gate", "poetry not installed")
		return
	}
	pv := c.poetryVersion(launcher)
	pvStr, needs := "version unconfirmed", " (needs Poetry 2.4 or later)"
	if pv != nil {
		pvStr, needs = pv.String()+" in installation metadata", ""
	}
	if pv != nil && pv.Less(policy.MustVersion("2.4.0")) {
		c.report.add(StatusGAP, EvidencePresent, "poetry publish-age gate",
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
		_, poetryDir := c.pythonDirs()
		pPath := filepath.Join(poetryDir, "config.toml")
		data, ok := c.readUserFile(pPath)
		pDays, valid := poetryAge(data, 0)
		if ok && valid && pDays >= wantDays {
			c.report.add(StatusWEAK, EvidencePresent, "poetry publish-age gate",
				fmt.Sprintf("poetry %s and %s sets solver.min-release-age = %d day(s) (want >= %d; file presence check)", pvStr, trust.Quote(pPath), pDays, wantDays),
				rowMeta{})
			if poetryExempts(data) {
				c.limitGate("poetry publish-age gate", StatusWEAK, ownExemption)
			}
		} else {
			c.report.add(StatusGAP, EvidencePresent, "poetry publish-age gate",
				fmt.Sprintf("poetry %s: %s has no confirmed active [solver] min-release-age >= %d. Set it with: poetry config solver.min-release-age %[3]d%[4]s", pvStr, trust.Quote(pPath), wantDays, needs),
				rowMeta{class: ClassConfig})
		}
	}
}

// pip converts a whole-day wait to a Python datetime. A duration that
// overflows or predates year one cannot establish a working cutoff.
func parsePipDurationDays(val string, now time.Time) (int, bool) {
	m := pipDurDaysRe.FindStringSubmatch(val)
	if m == nil || len(m[1]) > 4300 { // Python's default decimal conversion limit
		return 0, false
	}
	n, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil || n > 3652058 { // days between 0001-01-01 and 9999-12-31
		return 0, false
	}
	// Use seconds from the supplied instant, without time zone lookup.
	first := (time.Time{}).Unix()
	return int(n), now.Unix()-int64(n)*86400 >= first
}

func pipDays(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

// A duration reported by the filtered child is the file default. The
// session value is inspected separately and must never be displayed.
func (c *runCtx) gradePipDuration(pipVer policy.Version, src, val string, complete, fromEnv bool) {
	const gate = "pip native age gate"
	ev := EvidencePresent
	label := "global default"
	if complete {
		ev = EvidenceParsed
	}
	if fromEnv {
		label = "session " + trust.Quote(src) + " (value omitted)"
		if complete {
			ev = EvidenceStatic
		}
	}
	if !complete && !fromEnv {
		label = "File only, pip listing failed. " + trust.Quote(src) + " global default"
	}
	if pipVer.Less(policy.MustVersion("26.1")) {
		c.report.add(StatusGAP, ev, gate,
			fmt.Sprintf("pip %s rejects relative uploaded-prior-to durations (P<n>D requires pip >= 26.1). sch apply --fixed-cutoff writes a date in your own file", pipVer),
			rowMeta{class: ClassConfig})
		return
	}
	days, ok := parsePipDurationDays(val, c.opts.Now)
	if !ok {
		c.report.add(StatusGAP, ev, gate, label+" has an invalid or unsupported pip duration. Check the whole-day P<n>D format and range", rowMeta{class: ClassConfig})
		return
	}
	if !fromEnv {
		label += " " + pipDays(days)
	}
	if days == 0 {
		c.report.add(StatusGAP, ev, gate, label+" does not require a wait", rowMeta{class: ClassConfig})
		return
	}
	status := StatusOK
	detail := fmt.Sprintf("%s meets the %dh policy", label, c.wantHours)
	if days < (c.wantHours+23)/24 {
		status = StatusWEAK
		detail = fmt.Sprintf("%s is shorter than the %dh policy", label, c.wantHours)
	}
	if !complete {
		status = StatusWEAK
		if fromEnv {
			detail = "Incomplete pip listing, " + detail + ". The pip configuration listing failed or reached its output limit"
		}
	}
	c.report.add(status, ev, gate, fmt.Sprintf("%s (pip %s)", detail, pipVer), rowMeta{})
}

// ---- 7. go ----

// The caller and the session warning both require the literal value.
func nonLocalGoToolchain(value string) bool { return value != "local" }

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
	// MEASURED on Linux, Go 1.25.14: GOTELEMETRY=off alone still
	// initializes counters and starts a telemetry helper. Redirect only
	// the counter directory, keeping the real HOME, XDG and go/env.
	queryEnv := append(c.childEnv[:len(c.childEnv):len(c.childEnv)], "TEST_TELEMETRY_DIR=/dev/null")
	tcOut, tcOK := c.runTool(bin, queryEnv, "env", "GOTOOLCHAIN")
	goEnv := append(queryEnv, "GOTOOLCHAIN=local")
	out, ok := c.runTool(bin, goEnv, "env", "-json", "GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GOENV", "GOFLAGS", "GOROOT", "GO111MODULE", "GOWORK", "GOVERSION")
	var vals map[string]string
	var complete bool
	if ok {
		vals, complete = goSettings(out)
	}
	c.goRoot = vals["GOROOT"]
	// Decision 39: sch apply keeps a value the go/env file sets. Where a weak
	// value comes from there, the row says so: a re-run does not change it.
	fileSets := map[string]bool{}
	var data []byte
	var fileKnown bool
	envFile := probe.CleanAbsEnv(vals["GOENV"])
	if complete && !c.isRoot && envFile != "" {
		// Only a missing file establishes that apply can supply every
		// key. A refused or oversized file can already set any of them.
		var err error
		data, err = probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, envFile, maxConfigBytes)
		fileKnown = err == nil || isNotExist(err)
	}
	// Go defaults an absent or empty GONOSUMDB to GOPRIVATE. When
	// both values match, name GONOSUMDB separately only if the file
	// confirms a separate setting. The exemption still counts.
	mayInherit := vals["GONOSUMDB"] == vals["GOPRIVATE"] && (!fileKnown || !goenv.HasValue(data, "GONOSUMDB"))
	if fileKnown {
		for _, k := range goenv.Keys(data) {
			fileSets[k] = true
		}
	}
	const unknownSource = "could not confirm the source in go/env"
	fix := func(keys ...string) string {
		if !fileKnown {
			return unknownSource
		}
		var set []string
		for _, k := range keys {
			if fileSets[k] {
				set = append(set, k)
			}
		}
		if len(set) == 0 {
			return "re-run " + c.report.again()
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
	// Decision 60 (envinventory.go, CHECKED in go 1.25.14): GO111MODULE=off
	// is GOPATH mode, with no go.sum and no checksum database.
	if c.env["GO111MODULE"] == "off" {
		badSumEnv = append(badSumEnv, "GO111MODULE")
	}
	var badSum []string
	if sum, known := vals["GOSUMDB"]; known && sum != "sum.golang.org" {
		badSum = append(badSum, "GOSUMDB")
	}
	if vals["GONOSUMDB"] != "" && !mayInherit {
		badSum = append(badSum, "GONOSUMDB")
	}
	if vals["GOPRIVATE"] != "" {
		badSum = append(badSum, "GOPRIVATE")
	}
	// A partial answer cannot prove safety. A setting it did report
	// can still establish a configuration gap in its own right.
	redirects, warning, note := c.goSelections(vals)
	var reasons []string
	evidence := EvidenceParsed
	if len(badSumEnv) > 0 {
		evidence = EvidencePresent
		reasons = append(reasons, fmt.Sprintf("caller environment weakens or exempts checksum verification via %s (value omitted)", strings.Join(badSumEnv, ", ")))
	}
	if vals["GO111MODULE"] == "off" {
		reasons = append(reasons, "go reports GO111MODULE=off. GOPATH mode reads no go.sum and asks no checksum database. Check go env and go/env")
	}
	if len(badSum) > 0 {
		reasons = append(reasons, "Check "+strings.Join(badSum, ", ")+" for checksum coverage. "+fix(badSum...))
	}
	reasons = append(reasons, redirects...)
	const gate = "go checksum verification"
	const incomplete = "go env -json failed or was incomplete"
	switch {
	case len(reasons) > 0:
		if !complete {
			reasons = append(reasons, incomplete)
		}
		c.report.add(StatusGAP, evidence, gate, strings.Join(reasons, "; "), rowMeta{class: ClassConfig})
	case !complete:
		c.report.add(StatusGAP, EvidencePresent, gate, incomplete, rowMeta{class: ClassToolchain})
	default:
		c.report.add(StatusOK, EvidenceParsed, gate, "go reports GOSUMDB='sum.golang.org' with no GONOSUMDB/GOPRIVATE exemption", rowMeta{})
	}
	if warning != "" {
		c.limitGate(gate, StatusWEAK, warning)
	}
	if note != "" {
		c.limitGate(gate, StatusOK, note)
	}
	// Only the final linefeed belongs to the command. Go preserves
	// whitespace in a file value, including the CR in a CRLF file.
	tc := strings.TrimSuffix(tcOut, "\n")
	if tcOK && tc == "" && goPredatesSwitching(vals["GOVERSION"]) {
		c.report.add(StatusNA, EvidenceByDesign, "go toolchain switching",
			"This Go predates toolchain switching (introduced in Go 1.21)", rowMeta{})
	} else if ev, ok := c.env["GOTOOLCHAIN"]; ok && nonLocalGoToolchain(ev) {
		c.report.add(StatusGAP, EvidencePresent, "go toolchain switching",
			"caller environment overrides GOTOOLCHAIN (value omitted; want 'local')",
			rowMeta{class: ClassConfig})
	} else if !tcOK {
		c.report.add(StatusGAP, EvidencePresent, "go toolchain switching", "go env GOTOOLCHAIN failed", rowMeta{class: ClassToolchain})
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

var composerBuilds = probe.ComposerBuilds()

func (c *runCtx) checkComposer() {
	virt, _, ok := c.findTool("composer")
	if !ok {
		c.absRow("composer config in effect", "composer not installed")
		c.absRow("composer plugin execution blocked", "composer not installed")
		c.absRow("composer audit blocking", "composer not installed")
		c.absRow("composer publish-age gate", "composer not installed")
		c.absRow("composer lifecycle scripts blocked", "composer not installed")
		return
	}
	// Match only a tested build and inspect local data. A successful
	// match does not say whether a future PHP invocation will succeed.
	build, _ := composerBuilds.Identify(c.opts.Resolver, c.opts.Policy, virt)
	ver := build.Version
	identity := "Composer (unrecognized build or wrapper)"
	missingPHP := false
	if ver != nil {
		identity = "Composer " + ver.String()
		c.composerVer = *ver
		if build.Interpreter != "" {
			php, err := c.opts.Resolver.OpenFile(build.Interpreter, trust.Root())
			missingPHP = err != nil
			if err == nil {
				selected, found := c.shellFile(build.Interpreter, 0)
				missingPHP = !found || !selected.Exec || !php.Info().SameFile(selected.Info)
				php.Close()
			}
		} else if _, php, _ := c.shellHit("php", nil); php == "" {
			missingPHP = true
		}
	}
	if missingPHP {
		identity += " (this shell could not find PHP)"
	}
	data, path := c.readComposerGlobalConfig(build.LegacyHome)
	fileSettings := parseComposerFile(data)
	var configProblem string
	switch {
	case path == "":
		configProblem = "no readable trusted global config.json found"
	case !fileSettings.valid:
		configProblem = "cannot confirm settings from an invalid global config.json"
	case !c.composerAuthCompatible(filepath.Dir(path)):
		configProblem = "cannot confirm global settings because the adjacent auth.json is unreadable, untrusted or contains additional policy settings"
	}
	switch {
	case configProblem != "":
		c.report.add(StatusGAP, EvidencePresent, "composer config in effect", identity+": "+configProblem, rowMeta{class: ClassConfig})
		fileSettings = composerFileSettings{}
	case missingPHP:
		c.report.add(StatusGAP, EvidenceStatic, "composer config in effect", identity+": checked config.json without execution", rowMeta{class: ClassToolchain})
	case ver == nil:
		c.report.add(StatusWEAK, EvidenceStatic, "composer config in effect", identity+": checked local config.json", rowMeta{})
	default:
		c.report.add(StatusOK, EvidenceStatic, "composer config in effect", identity+": checked config.json without execution", rowMeta{})
	}
	// Keep observable failures for wrappers and distro packages too.
	// A complete setting cannot establish support in an unknown build.
	first := len(c.report.Rows)
	c.gradeComposerSettings(c.composerVer, fileSettings)
	if missingPHP || ver == nil {
		for i := first; i < len(c.report.Rows); i++ {
			row := &c.report.Rows[i]
			if row.Status == StatusOK {
				row.Status = StatusWEAK
				row.Detail = "Local setting found, enforcement unconfirmed. " + identity + ". " + row.Detail
			}
		}
	}
}

func (c *runCtx) gradeComposerSettings(ver policy.Version, fileSettings composerFileSettings) {
	hasCompCfg := fileSettings.valid
	verStr := ver.String()
	if ver == nil {
		verStr = "(unknown build)"
	}
	switch {
	case c.wrapped["composer"]:
		c.report.add(StatusOK, EvidenceStatic, "composer plugin execution blocked", "recorded composer wrapper adds --no-plugins on PATH; direct PHP invocations are separate", rowMeta{})
	case !hasCompCfg:
		c.report.add(StatusWEAK, EvidencePresent, "composer plugin execution blocked", "no confirmed global Composer config.json", rowMeta{})
	case !fileSettings.pluginsDenied:
		c.report.add(StatusGAP, EvidenceStatic, "composer plugin execution blocked", "global allow-plugins does not deny all plugins (names omitted)", rowMeta{class: ClassConfig})
	default:
		c.report.add(StatusOK, EvidenceStatic, "composer plugin execution blocked", "global config allows no plugins non-interactively", rowMeta{})
	}

	invalid := ""
	if ver != nil {
		invalid = fileSettings.invalidInput(ver, c.env)
	}
	policyOff, policyOffWhy := composerPolicyDisabled(fileSettings.off, c.env)
	auditConflicts := composerAuditConflicts(c.env, ver)
	if ver != nil && ver.Less(policy.MustVersion("2.9.0")) {
		c.report.add(StatusGAP, EvidenceStatic, "composer audit blocking",
			fmt.Sprintf("composer %s lacks audit.block-insecure (needs >= 2.9.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if invalid != "" {
		c.report.add(StatusGAP, EvidenceStatic, "composer audit blocking",
			"cannot confirm Composer policy with invalid "+invalid+" (value omitted)", rowMeta{class: ClassConfig})
	} else if (ver == nil || !ver.Less(policy.MustVersion("2.10.0"))) && policyOff {
		c.report.add(StatusGAP, EvidenceStatic, "composer audit blocking",
			fmt.Sprintf("composer %s: %s — advisory blocking disabled", verStr, policyOffWhy),
			rowMeta{class: ClassConfig})
	} else if len(auditConflicts) > 0 {
		c.report.add(StatusGAP, EvidenceStatic, "composer audit blocking",
			fmt.Sprintf("composer %s: caller environment conflicts with the required audit settings via %s (values omitted)", verStr, strings.Join(auditConflicts, ", ")),
			rowMeta{class: ClassConfig})
	} else if ver == nil {
		if fileSettings.auditGapAcrossReaders(c.env) {
			c.report.add(StatusGAP, EvidenceStatic, "composer audit blocking", "unrecognized build and no tested audit policy would confirm blocking for security advisories", rowMeta{class: ClassConfig})
		} else {
			c.report.add(StatusWEAK, EvidenceStatic, "composer audit blocking", "cannot determine audit policy support for an unrecognized Composer build or wrapper", rowMeta{})
		}
	} else {
		status := fileSettings.auditStatus(c.env, ver)
		detail := "blocking for security advisories is not confirmed in this session"
		meta := rowMeta{class: ClassConfig}
		if status == StatusOK {
			detail = "blocking for security advisories is on (abandoned packages are not judged)"
			meta = rowMeta{}
		} else if status == StatusWEAK {
			detail = "audit blocking has exceptions or rules that need review (names omitted)"
			meta = rowMeta{}
		}
		c.report.add(status, EvidenceStatic, "composer audit blocking",
			fmt.Sprintf("composer %s: %s", verStr, detail), meta)
	}

	// Composer cooldown is stored under policy.cooldown.period / policy.cooldown.block.
	// COMPOSER_POLICY_COOLDOWN_PERIOD and _BLOCK outrank every file.
	// COMPOSER_NO_BLOCKING and
	// COMPOSER_NO_SECURITY_BLOCKING also disable cooldown blocking (P2B2-3).
	// Only the 2.11 reader supports cooldown in the tested releases.
	// Use its validation for unknown builds without claiming support.
	if ver == nil {
		invalid = fileSettings.invalidInput(policy.MustVersion("2.11.0"), c.env)
	}
	wantSec := policy.ComposerCooldownSeconds(c.wantHours)
	cdEnvOff := composerCooldownDisabledEnv(c.env)
	if !hasCompCfg {
		c.report.add(StatusGAP, EvidencePresent, "composer publish-age gate", "cannot confirm the global cooldown or its exceptions without a readable config.json", rowMeta{class: ClassConfig})
	} else if ver != nil && ver.Less(policy.MustVersion("2.11.0")) {
		c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
			fmt.Sprintf("composer %s ignores policy.cooldown (needs >= 2.11.0)", verStr),
			rowMeta{class: ClassToolchain})
	} else if invalid != "" {
		c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
			"cannot confirm Composer policy with invalid "+invalid+" (value omitted)", rowMeta{class: ClassConfig})
	} else if policyOff {
		c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
			fmt.Sprintf("composer %s: %s — cooldown gate disabled", verStr, policyOffWhy),
			rowMeta{class: ClassConfig})
	} else if len(cdEnvOff) > 0 {
		c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
			fmt.Sprintf("composer %s: caller environment disables cooldown blocking via %s (value omitted)", verStr, strings.Join(cdEnvOff, ", ")),
			rowMeta{class: ClassConfig})
	} else {
		cooldown, _ := fileSettings.policy["cooldown"].(map[string]any)
		cper := ""
		switch value := cooldown["period"].(type) {
		case json.Number:
			cper = value.String()
		case string:
			cper = value
		}
		cpsrc, cpEnv := "global config", false
		if ev := strings.TrimSpace(c.env["COMPOSER_POLICY_COOLDOWN_PERIOD"]); ev != "" {
			cper = ev
			cpsrc, cpEnv = "COMPOSER_POLICY_COOLDOWN_PERIOD", true
		}
		flag, explicit := cooldown["block"]
		// File values are cast by PHP. In particular, 0 and "0" turn
		// blocking off. Accept only the documented boolean or the default.
		block := !explicit || flag == true
		if c.env["COMPOSER_POLICY_COOLDOWN_BLOCK"] != "" {
			// Invalid and disabling values were handled before this branch.
			block = true
		}
		ignCount, ignWild := parseComposerJSONCooldownIgnores(cooldown)
		sec, secOK := parseComposerPeriodSeconds(cper)
		// A period from the session is never printed (decision 54, ZFU2c-3).
		secShown := strconv.Itoa(sec) + "s"
		if cpEnv {
			secShown = "(value omitted)"
		}
		switch {
		case cper == "" || cper == "null":
			c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s missing policy.cooldown.period >= %ds", verStr, wantSec),
				rowMeta{class: ClassConfig})
		case !block:
			c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s cannot confirm policy.cooldown.block is enabled", verStr),
				rowMeta{class: ClassConfig})
		case ignWild:
			c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s global policy.cooldown.ignore contains a wildcard matching all packages", verStr),
				rowMeta{class: ClassConfig})
		case !secOK:
			c.report.add(StatusWEAK, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s has unparsed cooldown period from %s", verStr, cpsrc),
				rowMeta{})
		case sec == 0:
			c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s cooldown period is 0 from %s (gate disabled)", verStr, cpsrc),
				rowMeta{class: ClassConfig})
		case sec < wantSec:
			c.report.add(StatusGAP, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s has policy.cooldown.period=%s from %s, below declared %ds (%dh); re-run %s", verStr, secShown, cpsrc, wantSec, c.wantHours, c.report.again()),
				rowMeta{class: ClassConfig})
		case ignCount > 0:
			c.report.add(StatusWEAK, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s has cooldown %s from %s, with %d scoped ignore entry(ies) (names omitted)", verStr, secShown, cpsrc, ignCount),
				rowMeta{})
		default:
			c.report.add(StatusOK, EvidenceStatic, "composer publish-age gate",
				fmt.Sprintf("composer %s has policy.cooldown.period=%s from %s (want >= %ds)", verStr, secShown, cpsrc, wantSec),
				rowMeta{})
		}
	}

	// Composer 2.8.6+ honors COMPOSER_SKIP_SCRIPTS=<comma-separated event names>.
	skipRaw := strings.TrimSpace(c.env["COMPOSER_SKIP_SCRIPTS"])
	if c.wrapped["composer"] {
		c.report.add(StatusOK, EvidenceStatic, "composer lifecycle scripts blocked", "recorded composer wrapper adds --no-scripts on PATH except for explicit script runs; direct PHP invocations are separate", rowMeta{})
	} else if ver != nil && ver.Less(policy.MustVersion("2.8.6")) {
		c.report.add(StatusGAP, EvidenceStatic, "composer lifecycle scripts blocked",
			fmt.Sprintf("composer %s ignores COMPOSER_SKIP_SCRIPTS (needs >= 2.8.6%s)", verStr, orWrapper),
			rowMeta{class: ClassToolchain})
	} else if skipRaw == "" {
		c.report.add(StatusGAP, EvidenceStatic, "composer lifecycle scripts blocked",
			"COMPOSER_SKIP_SCRIPTS is not active in this shell ("+composerSkipNeeds+")",
			rowMeta{class: ClassToolchain})
	} else if missing := missingComposerSkipEvents(skipRaw); len(missing) == 0 {
		c.report.add(StatusOK, EvidenceStatic, "composer lifecycle scripts blocked",
			fmt.Sprintf("COMPOSER_SKIP_SCRIPTS covers core lifecycle events in this shell (composer %s)", verStr), rowMeta{})
	} else {
		c.report.add(StatusGAP, EvidenceStatic, "composer lifecycle scripts blocked",
			fmt.Sprintf("COMPOSER_SKIP_SCRIPTS is set in this shell but omits core event(s): %s (raw value omitted)", summarizeList(missing, 5)),
			rowMeta{class: ClassConfig})
	}
}

// Composer merges auth.json as configuration. Accept normal authentication. A second policy source can
// override entire groups.
func (c *runCtx) composerAuthCompatible(dir string) bool {
	if c.isRoot {
		return false
	}
	data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(dir, "auth.json"), maxConfigBytes)
	if err != nil {
		return isNotExist(err)
	}
	var doc any
	if !utf8.Valid(data) || json.Unmarshal(data, &doc) != nil {
		return false
	}
	switch auth := doc.(type) {
	case map[string]any:
		for key := range auth {
			group, _, _ := strings.Cut(key, ".")
			switch group {
			case "audit", "policy", "allow-plugins":
				return false
			}
		}
		return true
	case []any:
		return len(auth) == 0
	}
	return false
}

// readComposerGlobalConfig mirrors Composer's Factory::getHomeDir() under
// c.env (XDG directory first when XDG_CONFIG_HOME or any other XDG_* var is
// present in env or /etc/xdg exists, then ~/.composer; stops at the FIRST
// existing directory without falling through past an empty/untrusted XDG
// composer/ dir; P2B2-6, P2B3-2, P2B4-1).
func (c *runCtx) readComposerGlobalConfig(legacy bool) ([]byte, string) {
	if c.opts.Home == "" {
		return nil, ""
	}
	if goosWindows {
		path := filepath.Join(c.places.Composer, "config.json")
		if data, ok := c.readUserFile(path); ok && c.places.Composer != "" {
			return data, path
		}
		return nil, ""
	}
	var dirs []string
	if !legacy {
		if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
			dirs = append(dirs, filepath.Join(x, "composer"))
		} else if hasAnyXDGEnv(c.env) {
			dirs = append(dirs, filepath.Join(c.opts.Home, ".config", "composer"))
		} else {
			xdg, err := composer.HasXDG(c.opts.Resolver)
			if err != nil {
				return nil, ""
			}
			if xdg {
				dirs = append(dirs, filepath.Join(c.opts.Home, ".config", "composer"))
			}
		}
	}
	dirs = append(dirs, filepath.Join(c.opts.Home, ".composer"))
	for _, d := range dirs {
		dh, err := c.opts.Resolver.OpenDir(d, c.opts.Policy)
		if err == nil {
			dh.Close()
			path := filepath.Join(d, "config.json")
			data, ok := c.readUserFile(path)
			if !ok {
				return nil, ""
			}
			return data, path
		}
		if !isNotExist(err) {
			return nil, ""
		}
	}
	return nil, ""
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
		if v, ok := env[k]; ok && composerCommandSwitch(v) {
			bad = append(bad, k)
		}
	}
	if isComposerFalsy(env["COMPOSER_POLICY_COOLDOWN_BLOCK"]) {
		bad = append(bad, "COMPOSER_POLICY_COOLDOWN_BLOCK")
	}
	return bad
}

func composerAuditConflicts(env map[string]string, ver policy.Version) []string {
	var bad []string
	for _, key := range []string{"COMPOSER_NO_BLOCKING", "COMPOSER_NO_SECURITY_BLOCKING"} {
		if composerOptionApplies(key, ver, env) && composerCommandSwitch(env[key]) {
			bad = append(bad, key)
		}
	}
	for _, key := range []string{"COMPOSER_POLICY_ADVISORIES_BLOCK", "COMPOSER_POLICY_MALWARE_BLOCK"} {
		if composerOptionApplies(key, ver, env) && isComposerFalsy(env[key]) {
			bad = append(bad, key)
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

// Empty maps such as {"*": {}} disappear from the listing.
func parseComposerJSONCooldownIgnores(cd map[string]any) (count int, wildcard bool) {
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
			// PHP treats canonical integer keys as list indexes. Composer
			// 2.11.0/3/4 accepted a one-day release under a seven-day cutoff
			// with {"0":"*"} but not {"02":"*"} (Linux, 2026-12-19).
			pat := strings.TrimSpace(k)
			if composerIndex(k) {
				item, _ := v.(string)
				pat = strings.TrimSpace(item)
			}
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

func isComposerFalsy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off":
		return true
	}
	return false
}

func composerPolicyDisabled(disabled bool, env map[string]string) (bool, string) {
	if ev := strings.TrimSpace(env["COMPOSER_POLICY"]); ev != "" {
		if isComposerFalsy(ev) {
			return true, "COMPOSER_POLICY disables policy checks"
		}
		return false, ""
	}
	if disabled {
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

func missingComposerSkipEvents(raw string) []string {
	have := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if e := strings.TrimSpace(part); e != "" {
			have[e] = true
		}
	}
	var missing []string
	for _, req := range strings.Split(render.ComposerSkipScripts, ",") {
		if !have[req] {
			missing = append(missing, req)
		}
	}
	return missing
}

// ---- 9. bundler ----

// gemEnv is GEM_HOME and GEM_PATH for the question to bundle: RubyGems
// starts the newest Bundler that it finds in their folders, whichever bundle
// is on PATH (MEASURED), so without them the answer is for a copy that the
// shell does not run (decision 67). A project's folder is left out: verify
// runs no project code (decision 66). project tells that one holds a Bundler.
func (c *runCtx) gemEnv() (env []string, project bool) {
	for _, k := range []string{"GEM_HOME", "GEM_PATH"} {
		v, set := c.env[k]
		if !set {
			continue
		}
		var keep []string
		for _, d := range strings.Split(v, ":") {
			if d == "" { // in GEM_PATH: the usual folders too
				keep = append(keep, d)
				continue
			}
			if !strings.HasPrefix(d, "/") {
				d = filepath.Join(c.opts.WorkDir, d)
			}
			d = filepath.Clean(d)
			if !strings.HasPrefix(d, "/") { // the working directory is not known
				project = true
				continue
			}
			if !c.projectDir(d) {
				keep = append(keep, hostJoin(c.rootHost, d))
				continue
			}
			f, _ := c.shellFile(filepath.Join(d, "specifications"), 4096)
			project = project || len(f.Names) == 4096 ||
				slices.ContainsFunc(f.Names, func(n string) bool { return strings.HasPrefix(n, "bundler-") })
		}
		env = append(env, k+"="+strings.Join(keep, ":"))
	}
	return env, project
}

func (c *runCtx) checkBundler() {
	_, bin, ok := c.findTool("bundle")
	if !ok {
		c.absRow("bundler publish-age gate", "bundler not installed")
		return
	}
	gems, project := c.gemEnv()
	if project {
		for _, p := range bundlerRows {
			c.report.add(StatusGAP, EvidencePresent, p, d66Detail("bundle", "from a project directory"), rowMeta{class: ClassConfig})
		}
		return
	}
	verOut, verOK := c.runTool(bin, append(slices.Clone(c.childEnv), gems...), "--version")
	ver, verStr, hasVer := probe.ExtractSemver(firstLine(verOut))
	cfgData, hasCfg := c.readUserFile(c.homeFile(".bundle", "config"))
	cfgStr := string(cfgData)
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
		c.report.add(StatusGAP, EvidencePresent, "bundler publish-age gate",
			"bundle --version returned no version", rowMeta{class: ClassToolchain})
	} else if ver.Less(bundlerWait) {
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
	if hasCfg && bundleMirror.MatchString(cfgStr) {
		c.limitGate("bundler publish-age gate", StatusWEAK, ownRegistry)
	}
	if verOK && hasVer && !ver.Less(bundlerWait) {
		if !ver.Less(gemWait) {
			if file, days := c.gemrcWait(); days < wantBundlerDays {
				c.limitGate("bundler publish-age gate", StatusWEAK, fmt.Sprintf("%s has no :cooldown: >= %d, so a project can shorten the wait, and gem install has none: run %s", file, wantBundlerDays, c.report.again()))
			}
		}
		c.checkBundlerPin("bundler publish-age gate", ver, cfgStr)
	}
}

// bundlerWait: the first Bundler with a waiting period. gemWait: the first
// RubyGems with one, and the first Bundler that takes the longer of the two
// (MEASURED, 4.1.4: a project's own BUNDLE_COOLDOWN of 0 then changes nothing).
var bundlerWait, gemWait = policy.MustVersion("4.0.13"), policy.MustVersion("4.1.0")

// gemrcWait is the waiting period in the gemrc that RubyGems reads.
func (c *runCtx) gemrcWait() (named string, days int) {
	dot := c.homeFile(".gemrc")
	data, ok := c.readUserFile(dot)
	if !ok && !c.mayExist(dot) {
		other, named := c.homeFile(".config", "gem", "gemrc"), "~/.config/gem/gemrc"
		if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
			other, named = filepath.Join(x, "gem", "gemrc"), "$XDG_CONFIG_HOME/gem/gemrc"
		}
		if data, ok = c.readUserFile(other); ok {
			return named, gemrc.Days(data)
		}
	}
	return "~/.gemrc", gemrc.Days(data)
}

// ---- 10. cargo, deno, maven, gradle, nuget ----

// cargoPeriodRe is what cargo takes as a wait (MEASURED, 1.100.0): anything
// else, such as 2d, stops it with an error. 0 needs no unit.
var cargoPeriodRe = regexp.MustCompile(`^([0-9]+) ?(second|minute|hour|day|week|month)s?$`)

// cargoPeriodSeconds returns zero for a disabled or unconfirmed duration.
func cargoPeriodSeconds(value string) uint64 {
	m := cargoPeriodRe.FindStringSubmatch(value)
	if m == nil {
		return 0
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	unit := map[string]uint64{"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 7 * 86400, "month": 30 * 86400}[m[2]]
	if err != nil || n > ^uint64(0)/unit {
		return 0
	}
	return n * unit
}

// cargoWait: the first cargo with a waiting period.
var cargoWait = policy.MustVersion("1.100.0")

// cargoVersion asks cargo, which rustup starts: from the folders of this
// session, and the toolchain that RUSTUP_TOOLCHAIN names, if that is a name. A
// path is code that sch does not start (codeswitch.go names the variable).
// rustup makes its folder where there is none, and has no cargo to start then.
func (c *runCtx) cargoVersion(virt, bin string) (ver policy.Version, text string, ok, rustup bool) {
	rustup = c.isRustup(virt)
	env := append(slices.Clone(c.childEnv), "RUSTUP_AUTO_INSTALL=0")
	home := filepath.Join(c.opts.Home, ".rustup")
	for _, k := range []string{"CARGO_HOME", "RUSTUP_HOME"} {
		if d := probe.CleanAbsEnv(c.env[k]); d != "" && !c.projectDir(d) {
			env = append(env, k+"="+hostJoin(c.rootHost, d))
			if k == "RUSTUP_HOME" {
				home = d
			}
		}
	}
	if v := c.env["RUSTUP_TOOLCHAIN"]; releaseRe.MatchString(v) {
		env = append(env, "RUSTUP_TOOLCHAIN="+v)
	}
	if rustup && !c.mayExistDir(home) {
		return nil, "", false, true
	}
	out, ran := c.runTool(bin, env, "--version")
	ver, text, ok = probe.ExtractSemver(firstLine(out))
	return ver, text, ok && ran, rustup
}

// isRustup: cargo is a link to rustup or a copy of it, which has rustup beside
// it in either case.
func (c *runCtx) isRustup(virt string) bool {
	for _, p := range probe.ProgramFiles(filepath.Join(filepath.Dir(virt), "rustup")) {
		if f, ok := c.shellFile(p, 0); ok && f.Info.IsRegular() {
			return true
		}
	}
	return false
}

func (c *runCtx) checkCargo() {
	const row = "cargo publish-age gate"
	virt, bin, ok := c.findTool("cargo")
	if !ok {
		c.absRow(row, "cargo not installed")
		return
	}
	add := func(status, class, detail string) {
		c.report.add(status, EvidencePresent, row, detail, rowMeta{class: class})
	}
	ver, text, ok, rustup := c.cargoVersion(virt, bin)
	if !ok {
		add(StatusGAP, ClassToolchain, "cargo --version returned no version")
		return
	}
	if ver.Less(cargoWait) {
		add(StatusGAP, ClassToolchain, fmt.Sprintf("cargo %s has no waiting period (added in cargo 1.100.0)", text))
		return
	}
	if bad := c.cargoAgeEnvOff(); len(bad) > 0 {
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: caller environment turns off or shortens cargo's publish-age gate via %s (value omitted)", text, envNameList(bad)))
		return
	}
	dir := filepath.Join(c.opts.Home, ".cargo")
	d := probe.CleanAbsEnv(c.env["CARGO_HOME"])
	if d != "" {
		dir = d
	}
	// The old name goes first where both are there.
	file := "config"
	data, found := c.readUserFile(filepath.Join(dir, file))
	if !found && (c.isRoot || !c.mayExist(filepath.Join(dir, file))) {
		file = "config.toml"
		data, found = c.readUserFile(filepath.Join(dir, file))
	}
	named := trust.Quote(filepath.Join(dir, file))
	if d != "" {
		named = "$CARGO_HOME/" + file // rule 1.9: no value of the session
	}
	if !found && !c.isRoot && c.mayExist(filepath.Join(dir, file)) {
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: sch could not read %s, which can turn the wait off", text, named))
		return
	}
	want := uint64(c.wantHours) * 3600
	body := strings.TrimPrefix(string(data), "\ufeff")
	of := func(table, key string) string {
		return strings.Trim(readTableSettings(body, true, table)[table+"."+key], `"'`)
	}
	where := named + " sets"
	age := of("registry", "global-min-publish-age")
	if v := c.env["CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE"]; v != "" { // it goes before the file
		age, where = v, "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE sets"
	}
	// cargo takes the words allow and deny, in any TOML spelling, and stops at
	// another one; the session's goes before the file's (MEASURED, 1.100.0).
	policyWord := of("resolver", "incompatible-publish-age")
	unsure := readTableSettings(body, true, "resolver") == nil && cargoMaySetPolicy.MatchString(body)
	denied := c.env["CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE"] == "deny"
	switch {
	case cargoOwnRegistryAge.MatchString(body):
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: %s has a min-publish-age for one registry, which goes before the general one. sch does not compare it: check the file", text, named))
		return
	case cargoEscapedKey.MatchString(body):
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: %s spells the name of a setting with an escape (\\u). sch does not read that, and it can turn the wait off: check the file", text, named))
		return
	case !denied && policyWord == "allow":
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: %s sets incompatible-publish-age = \"allow\", which turns the wait off", text, named))
		return
	case !denied && (unsure || policyWord != "" && policyWord != "deny"):
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: sch cannot tell whether %s sets incompatible-publish-age = \"allow\", which turns the wait off: check the file", text, named))
		return
	case cargoPeriodSeconds(age) < want:
		add(StatusGAP, ClassConfig, fmt.Sprintf("cargo %s: %s has no confirmed active [registry] global-min-publish-age >= %dh; check the file and run %s", text, named, c.wantHours, c.report.again()))
		return
	}
	add(StatusWEAK, "", fmt.Sprintf("cargo %s and %s a wait of %dh for a project's dependencies (want >= %dh; cargo does not report it). `cargo install NAME` does not wait",
		text, where, cargoPeriodSeconds(age)/3600, c.wantHours))
	if cargoInclude.MatchString(body) {
		c.limitGate(row, StatusWEAK, named+" has cargo read other files too (include), which can turn the wait off. sch does not read them")
	}
	if v := c.env["RUSTUP_TOOLCHAIN"]; v != "" && !releaseRe.MatchString(v) {
		c.limitGate(row, StatusWEAK, "RUSTUP_TOOLCHAIN names another cargo, which sch did not start")
	} else if rustup && v == "" {
		c.checkRustPin(row)
	}
}

// cargoOwnRegistryAge is a wait for one registry in cargo's settings.
var cargoOwnRegistryAge = regexp.MustCompile(`(?m)^[^#\n]*[^-\w]min-publish-age|^min-publish-age`)

// cargoEscapedKey is a key, or a part of a table's name, with an escape that can
// spell a letter. What does not name a setting, such as a folder on Windows or a
// quote in cfg(), has no such escape.
var cargoEscapedKey = regexp.MustCompile(`"(?:[^"\\\n]|\\[^uUx\n])*\\[uUx][^"\n]*"[ \t]*[=.\]]`)

// cargoMaySetPolicy finds the policy in a file that sch cannot read whole.
var cargoMaySetPolicy = regexp.MustCompile(`incompatible-publish-age`)

// cargoInclude is the key with which cargo's settings name other files. What
// those say counts where this one says nothing (MEASURED, 1.100.0).
var cargoInclude = regexp.MustCompile(`(?m)^[ \t]*(?:\[\[[ \t]*)?["']?include["']?[ \t]*[]=]`)

// cargoAgeEnvOff returns the session variables that turn off or shorten
// cargo's publish-age gate (decision 60, envinventory.go; CHECKED in cargo
// 1.100.1, resolver/version_prefs.rs and context/mod.rs, and in
// cargo-cooldown 0.4.2, which reads cooldown.toml): a global or per-registry
// minimum shorter than the window, an incompatible-publish-age policy of
// allow, and two test hooks cargo reads in release builds: the time it takes
// as now, and another crates.io index.
func (c *runCtx) cargoAgeEnvOff() []string {
	var bad []string
	for k, v := range c.env {
		switch {
		case v == "":
		case k == "CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE", strings.HasPrefix(k, "CARGO_REGISTRIES_") && strings.HasSuffix(k, "_MIN_PUBLISH_AGE"):
			if cargoPeriodSeconds(v) < uint64(c.wantHours)*3600 {
				bad = append(bad, k)
			}
		case k == "CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE":
			if strings.TrimSpace(v) == "allow" {
				bad = append(bad, k)
			}
		case k == "__CARGO_TEST_INVOCATION_TIME", k == "__CARGO_TEST_CRATES_IO_URL_DO_NOT_USE_THIS":
			bad = append(bad, k)
		}
	}
	sort.Strings(bad)
	return bad
}

// denoWait: the first deno that reads min-release-age in ~/.npmrc, for npm and
// JSR packages (MEASURED: 2.7.14 does not, 2.8.0 and 2.9.10 do).
var denoWait = policy.MustVersion("2.8.0")

func (c *runCtx) checkDeno() {
	const row = "deno publish-age gate"
	_, bin, ok := c.findTool("deno")
	if !ok {
		c.absRow(row, "deno not installed")
		return
	}
	add := func(status, class, detail string) {
		c.report.add(status, EvidencePresent, row, detail, rowMeta{class: class})
	}
	out, ran := c.runTool(bin, append(slices.Clone(c.childEnv), "DENO_NO_UPDATE_CHECK=1"), "--version")
	ver, text, ok := probe.ExtractSemver(firstLine(out))
	if !ran || !ok {
		add(StatusGAP, ClassToolchain, "deno --version returned no version")
		return
	}
	c.denoVer = ver
	if ver.Less(denoWait) {
		add(StatusGAP, ClassToolchain, fmt.Sprintf("deno %s does not read min-release-age in ~/.npmrc (added in deno 2.8.0). A wait for one command: --minimum-dependency-age", text))
		return
	}
	path, want := filepath.Join(c.opts.Home, ".npmrc"), policy.NpmMinReleaseAgeDays(c.wantHours)
	data, _ := c.readUserFile(path)
	days, ok := npmrc.DenoWaitDays(data)
	if !ok || days < want {
		add(StatusGAP, ClassConfig, fmt.Sprintf("deno %s: %s has no confirmed min-release-age >= %d day(s), which deno reads too; check the file and run %s", text, trust.Quote(path), want, c.report.again()))
		return
	}
	add(StatusWEAK, "", fmt.Sprintf("deno %s takes min-release-age = %d day(s) from %s for npm and JSR packages (want >= %d; file presence check). Code from other web addresses has no release date", text, days, trust.Quote(path), want))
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
		if data, ok := c.readUserFile(p); ok && mavenHasFailChecksumPolicy(data) {
			why := fmt.Sprintf("%s sets <checksumPolicy>fail</checksumPolicy> (file presence check)", trust.Quote(p))
			if strings.Contains(string(data), "<mirrorOf>external:http:*</mirrorOf>") {
				why += ". Only Maven 3.8.1 and later refuses http repositories with it: see mvn --version"
			}
			c.report.add(StatusWEAK, EvidencePresent, "maven settings honored", why, rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "maven settings honored",
				fmt.Sprintf("%s missing active <checksumPolicy>fail</checksumPolicy>; run %s", trust.Quote(p), c.report.again()), rowMeta{class: ClassConfig})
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
		data, ok := c.readUserFile(p)
		if ok && render.MatchesGradleInit(data) {
			c.report.add(StatusWEAK, EvidencePresent, "gradle HTTPS-only repos",
				fmt.Sprintf("%s matches the sch init script, which allows only https and no dynamic or SNAPSHOT versions. Gradle execution and coverage unconfirmed", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "gradle HTTPS-only repos",
				fmt.Sprintf("cannot confirm the sch init script at %s, which allows only https and no dynamic or SNAPSHOT versions. Check missing, unreadable or custom content", trust.Quote(p)), rowMeta{class: ClassConfig})
		}
		c.limitGradleJava()
	}

	if _, _, ok := c.findTool("dotnet"); !ok {
		c.absRow("nuget config read by dotnet", "dotnet not installed")
	} else {
		dHome := c.opts.Home
		if dh := probe.CleanAbsEnv(c.env["DOTNET_CLI_HOME"]); dh != "" {
			dHome = dh
		}
		p := filepath.Join(dHome, ".nuget", "NuGet", "NuGet.Config")
		if goosWindows {
			p = filepath.Join(c.places.NuGet, "NuGet.Config")
		}
		if ev, hasEv := c.env["DOTNET_NUGET_SIGNATURE_VERIFICATION"]; hasEv && strings.TrimSpace(ev) != "" && isComposerFalsy(ev) {
			c.report.add(StatusGAP, EvidencePresent, "nuget config read by dotnet",
				"caller environment disables NuGet signature verification via DOTNET_NUGET_SIGNATURE_VERIFICATION (value omitted)",
				rowMeta{class: ClassConfig})
		} else if data, ok := c.readUserFile(p); ok && nugetConfigHardened(data) {
			c.report.add(StatusWEAK, EvidencePresent, "nuget config read by dotnet",
				fmt.Sprintf("%s sets signatureValidationMode=require, <trustedSigners>, and <clear /> (file presence check)", trust.Quote(p)), rowMeta{})
		} else {
			c.report.add(StatusGAP, EvidencePresent, "nuget config read by dotnet",
				fmt.Sprintf("%s missing hardening settings (signatureValidationMode=require, trustedSigners, clear); run %s", trust.Quote(p), c.report.again()), rowMeta{class: ClassConfig})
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
	clean := xmlCommentRe.ReplaceAllString(string(data), "")
	return mvnFailRe.MatchString(clean) && !mvnWeakRe.MatchString(clean)
}

func nugetConfigHardened(data []byte) bool {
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

// parseYAMLKeyVal: of a key that stands twice, Bundler takes the last one.
func parseYAMLKeyVal(body, key string) (val string) {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || t == "---" {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		val = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return val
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
		at := strings.IndexAny(t, "=:")
		if at > 0 && strings.EqualFold(strings.TrimSpace(t[:at]), key) {
			val = strings.TrimSpace(t[at+1:])
		}
	}
	return val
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

// scanYAMLOrRCKeys scans a .yarnrc.yml, .yarnrc or pnpm-workspace.yaml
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
