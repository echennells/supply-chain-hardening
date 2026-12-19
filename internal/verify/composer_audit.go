//go:build linux || darwin

package verify

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// BaseCommand casts command switches to PHP bool. The text "false" sets
// the switch. PolicyConfig uses a different parser for its own flags.
func composerCommandSwitch(value string) bool {
	return value != "" && value != "0"
}

var composerPolicyKeys = []string{
	"COMPOSER_POLICY", "COMPOSER_POLICY_ADVISORIES_BLOCK", "COMPOSER_POLICY_ABANDONED_BLOCK",
	"COMPOSER_POLICY_MALWARE_BLOCK", "COMPOSER_SECURITY_BLOCKING_ABANDONED", "COMPOSER_AUDIT_ABANDONED",
	"COMPOSER_POLICY_COOLDOWN_BLOCK", "COMPOSER_POLICY_COOLDOWN_PERIOD",
}

// CHECKED in Composer 2.11.4 CooldownPolicyConfig::parseDuration.
// The shared duration converter also accepts abbreviations for other tools.
var composerPeriodSetting = regexp.MustCompile(`^[0-9]+(?:[[:space:]]*(?:second|minute|hour|day|week)s?)?$`)

// Composer constructs one policy. Failure to parse a recognized input
// leaves both gates unconfirmed. It parses the legacy alias even when
// the canonical setting takes precedence. MEASURED on Linux with
// Composer 2.9.5, 2.10.3 and 2.11.4.
func invalidComposerSetting(key, value string, ver policy.Version) bool {
	if ver == nil || !composerOptionApplies(key, ver, nil) {
		return false
	}
	switch key {
	case "COMPOSER_AUDIT_ABANDONED":
		return value != "ignore" && value != "report" && value != "fail"
	case "COMPOSER_POLICY_COOLDOWN_PERIOD":
		return value != "" && !composerPeriodSetting.MatchString(value)
	}
	switch value {
	case "0", "1":
		return false
	case "", "true", "false", "on", "off":
		return ver.Less(policy.MustVersion("2.10.0"))
	}
	return true
}

func composerInvalidSettingName(env map[string]string, ver policy.Version) string {
	for _, key := range composerPolicyKeys {
		if value, exists := env[key]; exists && invalidComposerSetting(key, value, ver) {
			return key
		}
	}
	return ""
}

func (file composerFileSettings) invalidInput(ver policy.Version, env map[string]string) string {
	if name := composerInvalidSettingName(env, ver); name != "" {
		return name
	}
	return file.invalidSetting(ver, env)
}

// For an unknown build, check each distinct audit reader. Legacy flags,
// the session alias, modern sections and cooldown validation entered at
// different releases. An invalid input prevents constructing the policy.
func (file composerFileSettings) auditGapAcrossReaders(env map[string]string) bool {
	for _, release := range []string{"2.9.0", "2.9.2", "2.10.0", "2.11.0"} {
		ver := policy.MustVersion(release)
		if file.invalidInput(ver, env) == "" && file.auditStatus(env, ver) != StatusGAP {
			return false
		}
	}
	return true
}

func composerIndex(key string) bool {
	n, err := strconv.ParseInt(key, 10, 64)
	return err == nil && strconv.FormatInt(n, 10) == key
}

// Composer constructs each named rule before filtering by operation.
// The reason is optional text, and the two operation flags are optional
// booleans. In particular, on-block=false cannot rescue a malformed rule.
func composerRuleOptionsOK(value any) bool {
	switch opts := value.(type) {
	case []any:
		return true // PHP arrays without named options use the defaults.
	case map[string]any:
		if _, ok := opts["reason"].(string); !ok && opts["reason"] != nil {
			return false
		}
		for _, key := range []string{"on-block", "on-audit"} {
			if _, ok := opts[key].(bool); !ok && opts[key] != nil {
				return false
			}
		}
		return true
	}
	return false
}

// A numbered entry must name the exemption. An object containing
// options belongs under a name, not under an index. Composer also
// accepts a null package rule. IDs and severities require strings.
func invalidComposerRules(rules any, packages bool) bool {
	invalid := func(item any) bool {
		_, ok := item.(string)
		return !ok && !(packages && item == nil)
	}
	switch entries := rules.(type) {
	case nil:
	case []any:
		for _, entry := range entries {
			if invalid(entry) {
				return true
			}
		}
	case map[string]any:
		for key, entry := range entries {
			if composerIndex(key) {
				if invalid(entry) {
					return true
				}
				continue
			}
			if _, ok := entry.(string); ok || entry == nil {
				continue
			}
			if packages {
				if list := composerPackageRuleList(entry); len(list) > 0 {
					for _, item := range list {
						if !composerRuleOptionsOK(item) {
							return true
						}
					}
					continue
				}
			}
			if !composerRuleOptionsOK(entry) {
				return true
			}
		}
	default:
		return true
	}
	return false
}

type composerFileSettings struct {
	valid, off    bool
	pluginsDenied bool
	policy, audit map[string]any
}

func parseComposerFile(data []byte) composerFileSettings {
	// Preserve the original number token. Composer rejects decimal and
	// exponent durations even when they represent a whole second count.
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !utf8.Valid(data) || !json.Valid(data) || dec.Decode(&doc) != nil {
		return composerFileSettings{}
	}
	cfg, _ := doc["config"].(map[string]any)
	pol, _ := cfg["policy"].(map[string]any)
	audit, _ := cfg["audit"].(map[string]any)
	plugins, set := cfg["allow-plugins"]
	_, hasConfig := doc["config"]
	_, hasAudit := cfg["audit"]
	if doc == nil || (hasConfig && cfg == nil) || (hasAudit && audit == nil) {
		return composerFileSettings{}
	}
	if value, ok := cfg["policy"]; ok && pol == nil && value != true && value != false {
		return composerFileSettings{}
	}
	return composerFileSettings{valid: true, off: cfg["policy"] == false, policy: pol, audit: audit, pluginsDenied: !set || composerPluginsDenied(plugins)}
}

// A second flattened listing entry can obscure the real permission.
// Accept only a blanket denial, an empty list or a map of denials.
func composerPluginsDenied(value any) bool {
	switch v := value.(type) {
	case bool:
		return !v
	case []any:
		return len(v) == 0
	case map[string]any:
		for _, permission := range v {
			if permission != false {
				return false
			}
		}
		return true
	}
	return false
}

// The policy is constructed once. A rejected input prevents both
// checks, including when the session would replace the file period.
// MEASURED on Linux with Composer 2.10.3 and 2.11.0/4.
func (file composerFileSettings) invalidSetting(ver policy.Version, env map[string]string) string {
	if ver.Less(policy.MustVersion("2.10.0")) {
		return ""
	}
	// The listing cannot distinguish the string "true" from a boolean.
	// The 2.10+ policy constructor requires native booleans for the
	// legacy flags it reads. Modern sections replace them independently.
	groups := file.policy
	for _, flag := range []struct{ group, key string }{
		{"advisories", "block-insecure"}, {"abandoned", "block-abandoned"},
	} {
		if groups[flag.group] != nil || file.audit[flag.key] == nil {
			continue
		}
		if _, set := env["COMPOSER_SECURITY_BLOCKING_ABANDONED"]; set && flag.group == "abandoned" {
			continue // Config replaces the raw legacy value first.
		}
		if _, ok := file.audit[flag.key].(bool); !ok {
			return "audit." + flag.key
		}
	}
	for _, key := range []string{"advisories", "abandoned", "malware", "cooldown"} {
		group, _ := groups[key].(map[string]any)
		if group == nil {
			continue
		}
		// On 2.10 cooldown can still be a custom list. Its exceptions
		// are parsed even though the age setting has no effect.
		if key == "cooldown" && !ver.Less(policy.MustVersion("2.11.0")) {
			switch period := group["period"].(type) {
			case nil:
			case string:
				if invalidComposerSetting("COMPOSER_POLICY_COOLDOWN_PERIOD", period, ver) {
					return "policy.cooldown.period"
				}
			case json.Number:
				if n, err := period.Int64(); err != nil || n < 0 {
					return "policy.cooldown.period"
				}
			default:
				return "policy.cooldown.period"
			}
		}
		if invalidComposerRules(group["ignore"], true) {
			return "policy." + key + ".ignore"
		}
		if key == "advisories" {
			for _, field := range []string{"ignore-id", "ignore-severity"} {
				if invalidComposerRules(group[field], false) {
					return "policy.advisories." + field
				}
			}
		}
	}
	return ""
}

// Keep environment diagnostics and the two gates on the same reader.
// With no reported version, retain the warning for a possible switch.
func composerOptionApplies(key string, ver policy.Version, env map[string]string) bool {
	if ver == nil || key == "COMPOSER_NO_AUDIT" || key == "COMPOSER_AUDIT_ABANDONED" {
		return true
	}
	if key == "COMPOSER_POLICY_COOLDOWN_BLOCK" || key == "COMPOSER_POLICY_COOLDOWN_PERIOD" {
		return !ver.Less(policy.MustVersion("2.11.0"))
	}
	if key == "COMPOSER_NO_SECURITY_BLOCKING" || key == "COMPOSER_SECURITY_BLOCKING_ABANDONED" {
		if key == "COMPOSER_SECURITY_BLOCKING_ABANDONED" && !ver.Less(policy.MustVersion("2.10.0")) &&
			env["COMPOSER_POLICY_ABANDONED_BLOCK"] != "" {
			return false
		}
		return !ver.Less(policy.MustVersion("2.9.2"))
	}
	return !ver.Less(policy.MustVersion("2.10.0"))
}

func (file composerFileSettings) auditStatus(env map[string]string, ver policy.Version) string {
	if !file.valid {
		return StatusGAP
	}
	modern := !ver.Less(policy.MustVersion("2.10.0"))
	audit := file.audit
	var groups map[string]any
	if modern {
		groups = file.policy
	}
	// Measured on 2.9.0–5, 2.10.0/3 and 2.11.0/3/4. Each modern group
	// replaces its legacy flag and exceptions, even for an empty
	// object (no lines in --list). Advisory blocking defaults to on.
	status := StatusOK
	for _, group := range []string{"advisories", "abandoned"} {
		advisory := group == "advisories"
		legacyKey, ignoreKey := "block-abandoned", "ignore-abandoned"
		if advisory {
			legacyKey, ignoreKey = "block-insecure", "ignore"
		}
		raw, selected := groups[group]
		section, _ := raw.(map[string]any)
		enabled := advisory
		switch {
		case !selected:
			if flag, explicit := audit[legacyKey]; explicit {
				enabled = flag == true || (!modern && flag == "true")
			}
		case raw == false:
			enabled = false
		case section != nil:
			if flag, explicit := section["block"]; explicit {
				value, ok := flag.(bool)
				if !ok {
					return StatusGAP
				}
				enabled = value
			}
		case raw != true:
			return StatusGAP
		}
		if !composerGroupEnabled(group, enabled, selected, ver, env) {
			return StatusGAP
		}
		ignore := audit[ignoreKey]
		kind := composerLegacyRules
		if selected {
			kind = composerPackageRules
			ignore = section["ignore"]
		}
		// Auditor matches abandoned package names as patterns. Advisory
		// identifiers are exact keys, so "*" alone proves no blanket bypass.
		exempt := composerAuditIgnores(ignore, kind, ver)
		if !advisory && exempt == StatusGAP {
			return StatusGAP
		}
		if exempt != StatusOK {
			status = StatusWEAK
		}
		if advisory {
			severity := audit["ignore-severity"]
			if selected {
				kind = composerAdvisoryRules
				severity = section["ignore-severity"]
				if composerAuditIgnores(section["ignore-id"], kind, ver) != StatusOK {
					status = StatusWEAK
				}
			}
			if composerAuditIgnores(severity, kind, ver) != StatusOK {
				status = StatusWEAK
			}
		}
	}
	return status
}

// A canonical group override wins over the legacy alias. An empty
// alias resets only the legacy abandoned setting to its default.
func composerGroupEnabled(group string, enabled, selected bool, ver policy.Version, env map[string]string) bool {
	modern := !ver.Less(policy.MustVersion("2.10.0"))
	override := ""
	if modern {
		override = env["COMPOSER_POLICY_ABANDONED_BLOCK"]
		if group == "advisories" {
			override = env["COMPOSER_POLICY_ADVISORIES_BLOCK"]
		}
	}
	const aliasKey = "COMPOSER_SECURITY_BLOCKING_ABANDONED"
	if alias, exists := env[aliasKey]; exists && group == "abandoned" {
		if composerOptionApplies(aliasKey, ver, env) {
			if !modern {
				return alias == "1"
			}
			if alias == "" && !selected {
				return false
			}
			override = alias
		}
	}
	if override == "" {
		return enabled
	}
	return override == "1" || override == "true" || override == "on"
}

type composerRuleKind int

const (
	composerLegacyRules composerRuleKind = iota
	composerPackageRules
	composerAdvisoryRules
)

// Nested maps can disappear from the listing. The abandoned filter
// receives only names and reasons, even with a version constraint.
// Measured with Composer's Auditor on 2.9.0–5, 2.10.0/3 and 2.11.0/3/4.
func composerAuditIgnores(ignore any, kind composerRuleKind, ver policy.Version) string {
	status := StatusOK
	check := func(pattern string, value any) {
		options, _ := value.(map[string]any)
		if kind == composerLegacyRules && options["apply"] == "audit" && !ver.Less(policy.MustVersion("2.9.2")) {
			return
		}
		if kind != composerLegacyRules && options["on-block"] == false {
			return
		}
		if isComposerAllWildcard(pattern) {
			status = StatusGAP
		} else if status == StatusOK {
			status = StatusWEAK
		}
	}
	switch rules := ignore.(type) {
	case nil:
	case []any:
		for _, item := range rules {
			name, _ := item.(string)
			check(name, nil)
		}
	case map[string]any:
		for name, rule := range rules {
			// PHP treats canonical integer keys as indexes. For these
			// entries a string is the pattern, not a reason. Early 2.9
			// can reject sparse lists, which also leaves blocking unconfirmed.
			if composerIndex(name) {
				pattern, _ := rule.(string)
				check(pattern, nil)
				continue
			}
			// A package can have several rules. An advisory ID or
			// severity always has one, even if its value contains a list.
			if kind == composerPackageRules {
				if items := composerPackageRuleList(rule); len(items) > 0 {
					for _, item := range items {
						check(name, item)
					}
					continue
				}
			}
			check(name, rule)
		}
	default:
		return StatusWEAK
	}
	return status
}

// Composer recognizes a list of package rules by index zero, including
// when PHP decoded it from a JSON object with sparse numeric keys.
func composerPackageRuleList(rule any) []any {
	switch items := rule.(type) {
	case []any:
		if len(items) > 0 && items[0] != nil {
			return items
		}
	case map[string]any:
		if items["0"] != nil {
			return slices.Collect(maps.Values(items))
		}
	}
	return nil
}
