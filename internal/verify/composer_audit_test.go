//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestComposerAuditPolicy(t *testing.T) {
	testfs.RequireRoot(t)
	const legacy = "[audit.block-insecure] true\n[audit.block-abandoned] true\n"
	const disabled = "[audit.block-insecure] false\n[audit.block-abandoned] false\n"
	const modern = "[policy.advisories.block] true\n[policy.abandoned.block] true\n"
	const off = "[policy.advisories.block] false\n[policy.abandoned.block] false\n"
	const enabledJSON = "{\"advisories\":{\"block\":true},\"abandoned\":{\"block\":true}}"
	const disabledJSON = "{\"advisories\":{\"block\":false},\"abandoned\":{\"block\":false}}"
	for _, tc := range []struct {
		name, policy, reply, want string
	}{
		{"legacy", "true", legacy, StatusOK},
		{"legacy off", "true", disabled, StatusGAP},
		{"modern only", enabledJSON, modern, StatusOK},
		{"modern override", enabledJSON, disabled + modern, StatusOK},
		{"disabled override", disabledJSON, legacy + off, StatusGAP},
		{"advisories disabled", "{\"advisories\":false}", legacy + "[policy.advisories] false\n", StatusGAP},
		{"abandoned disabled", "{\"abandoned\":false}", legacy + "[policy.abandoned] false\n", StatusGAP},
		{"empty abandoned group", "{\"abandoned\":{}}", legacy, StatusGAP},
		{"abandoned audit only", "{\"abandoned\":{\"audit\":\"fail\"}}", legacy + "[policy.abandoned.audit] fail\n", StatusGAP},
		{"implicit advisories", "{\"abandoned\":{\"block\":true}}", "[policy.abandoned.block] true\n", StatusOK},
		{"empty advisories group", "{\"advisories\":{},\"abandoned\":{\"block\":true}}", disabled + "[policy.abandoned.block] true\n", StatusOK},
		{"mixed sections", "{\"advisories\":{\"block\":true}}", "[policy.advisories.block] true\n[audit.block-abandoned] true\n", StatusOK},
		{"unrelated setting", "{\"cooldown\":{\"period\":172800}}", legacy + "[policy.cooldown.period] 172800\n", StatusOK},
		{"invalid group", "{\"abandoned\":null}", legacy + "[policy.abandoned] \n", StatusGAP},
		{"invalid flag", "{\"advisories\":{\"block\":null}}", legacy + "[policy.advisories.block] \n", StatusGAP},
		{"no confirmation", enabledJSON, legacy, StatusGAP},
	} {
		for _, version := range []string{"2.10.0", "2.11.4"} {
			t.Run(version+"/"+tc.name, func(t *testing.T) {
				want := tc.want
				tools := map[string]map[string]string{"composer": {
					"--no-ansi --no-plugins --version":                                          "Composer version " + version + "\n",
					"--no-ansi --no-plugins config --list --file /home/u/.composer/config.json": tc.reply,
				}}
				files := map[string]string{"/home/u/.composer/config.json": "{\"config\":{\"policy\":" + tc.policy + "}}"}
				rep := d55Run(t, tools, nil, files)
				if row := findRow(t, rep, "composer audit blocking"); row.Status != want {
					t.Errorf("got %+v, want %s", row, want)
				}
			})
		}
	}
}

func testComposerSettings(t *testing.T, version, settings, reply string, env map[string]string) Report {
	t.Helper()
	tools := map[string]map[string]string{"composer": {
		"--no-ansi --no-plugins --version":                                          "Composer version " + version + "\n",
		"--no-ansi --no-plugins config --list --file /home/u/.composer/config.json": reply,
	}}
	files := map[string]string{"/home/u/.composer/config.json": "{\"config\":" + settings + "}"}
	return d55Run(t, tools, env, files)
}

func TestComposerSessionAndDefaults(t *testing.T) {
	testfs.RequireRoot(t)
	const legacy = "{\"audit\":{\"block-abandoned\":true}}"
	const line = "[audit.block-abandoned] true\n"
	const both = "{\"audit\":{\"block-abandoned\":true,\"block-insecure\":true}}"
	const lines = line + "[audit.block-insecure] true\n"
	const modern = "{\"policy\":{\"abandoned\":{\"block\":true}}}"
	const modernLine = "[policy.abandoned.block] true\n"
	const key = "COMPOSER_POLICY_ABANDONED_BLOCK"
	const alias = "COMPOSER_SECURITY_BLOCKING_ABANDONED"
	for _, tc := range []struct {
		name, ver, config, listing string
		env                        map[string]string
		want                       string
	}{
		{"default advisory", "2.9.0", legacy, line, nil, StatusOK},
		{"explicit false", "2.9.5", "{\"audit\":{\"block-abandoned\":true,\"block-insecure\":false}}", line + "[audit.block-insecure] false\n", nil, StatusGAP},
		{"reordered flags", "2.9.5", both, lines, nil, StatusOK},
		{"unread policy", "2.9.5", both, lines, map[string]string{"COMPOSER_POLICY": "0", key: "0"}, StatusOK},
		{"old switch absent", "2.9.1", both, lines, map[string]string{"COMPOSER_NO_SECURITY_BLOCKING": "1"}, StatusOK},
		{"old switch", "2.9.2", both, lines, map[string]string{"COMPOSER_NO_SECURITY_BLOCKING": "false"}, StatusGAP},
		{"new switch absent", "2.9.5", both, lines, map[string]string{"COMPOSER_NO_BLOCKING": "1"}, StatusOK},
		{"modern wins", "2.11.4", modern, modernLine, map[string]string{key: "1", alias: "0"}, StatusOK},
		{"modern off", "2.11.4", modern, modernLine, map[string]string{key: "0", alias: "1"}, StatusGAP},
		{"legacy override", "2.11.4", "{\"audit\":{\"block-abandoned\":false}}", "[audit.block-abandoned] false\n", map[string]string{key: "true"}, StatusOK},
		{"advisory override", "2.10.0", "{\"policy\":{\"advisories\":false,\"abandoned\":{\"block\":true}}}", modernLine + "[policy.advisories] false\n", map[string]string{"COMPOSER_POLICY_ADVISORIES_BLOCK": "1"}, StatusOK},
		{"master", "2.11.4", modern, modernLine, map[string]string{key: "1", "COMPOSER_POLICY": "0"}, StatusGAP},
		{"empty legacy", "2.11.4", both, lines, map[string]string{alias: ""}, StatusGAP},
		{"empty modern", "2.11.4", modern, modernLine, map[string]string{alias: ""}, StatusOK},
		{"empty modern name", "2.11.4", modern, modernLine, map[string]string{key: "", alias: "0"}, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := testComposerSettings(t, tc.ver, tc.config, tc.listing, tc.env)
			if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
				t.Errorf("got %+v, want %s", row, tc.want)
			}
		})
	}
}

func TestComposerCommandFlags(t *testing.T) {
	testfs.RequireRoot(t)
	const settings = "{\"policy\":{\"abandoned\":{\"block\":true},\"cooldown\":{\"period\":172800,\"block\":true}}}"
	const reply = "[policy.abandoned.block] true\n[policy.cooldown.period] 172800\n[policy.cooldown.block] true\n"
	for _, key := range []string{"COMPOSER_NO_BLOCKING", "COMPOSER_NO_SECURITY_BLOCKING", "COMPOSER_NO_AUDIT"} {
		for _, value := range []string{"unset", "", "0", "1", "false", "off", "HiddenMarker"} {
			env := map[string]string{}
			if value != "unset" {
				env[key] = value
			}
			rep := testComposerSettings(t, "2.11.4", settings, reply, env)
			active := value != "" && value != "0" && value != "unset"
			want := StatusOK
			// Skipping the audit report leaves the session unvouched.
			// Only a blocking switch establishes that enforcement is off.
			if active && key == "COMPOSER_NO_AUDIT" {
				want = StatusWEAK
			} else if active {
				want = StatusGAP
			}
			for _, gate := range []string{"composer audit blocking", "composer publish-age gate"} {
				if row := findRow(t, rep, gate); row.Status != want {
					t.Errorf("%s %q: got %+v, want %s", key, value, row, want)
				}
			}
			if strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, key) != active || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("session reporting for %s %q", key, value)
			}
		}
	}
}

func TestComposerAuditExclusions(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ name, rule, want string }{
		{"universal", "[\"*\"]", StatusGAP},
		{"all vendors", "{\"*/*\":{}}", StatusGAP},
		{"audit only", "{\"*\":{\"on-block\":false}}", StatusOK},
		{"version", "{\"*\":{\"constraint\":\"<1.0\"}}", StatusGAP},
		{"scoped", "[\"HiddenMarker/package\"]", StatusWEAK},
		{"no exemption", "[]", StatusOK},
	} {
		s := "{\"policy\":{\"abandoned\":{\"block\":true,\"ignore\":" + tc.rule + "}}}"
		rep := testComposerSettings(t, "2.11.4", s, "[policy.abandoned.block] true\n", nil)
		row := findRow(t, rep, "composer audit blocking")
		if row.Status != tc.want || strings.Contains(d54Text(t, rep), "HiddenMarker") {
			t.Errorf("%s got %+v, want %s", tc.name, row, tc.want)
		}
	}
	const both = "[audit.block-insecure] true\n[audit.block-abandoned] true\n"
	const audit = "\"audit\":{\"block-insecure\":true,\"block-abandoned\":true,\"ignore-abandoned\":[\"*\"]}"
	for _, modern := range []bool{false, true} {
		raw, reply, want := "{"+audit, both, StatusGAP
		if modern {
			raw += ",\"policy\":{\"abandoned\":{\"block\":true}}"
			reply += "[policy.abandoned.block] true\n"
			want = StatusOK
		}
		rep := testComposerSettings(t, "2.11.4", raw+"}", reply, nil)
		if row := findRow(t, rep, "composer audit blocking"); row.Status != want {
			t.Errorf("legacy ignore, modern=%t got %+v", modern, row)
		}
	}
}

func TestComposerExemptionMatching(t *testing.T) {
	testfs.RequireRoot(t)
	for _, version := range []string{"2.9.0", "2.9.1", "2.9.2", "2.9.5", "2.10.0", "2.11.4"} {
		for _, tc := range []struct{ key, want string }{
			{"ignore-abandoned", StatusGAP},
			{"ignore", StatusWEAK},
		} {
			cfg := "{\"audit\":{\"block-abandoned\":true,\"" + tc.key + "\":[\"*\"]}}"
			rep := testComposerSettings(t, version, cfg, "[audit.block-abandoned] true\n", nil)
			if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
				t.Errorf("%s %s got %+v, want %s", version, tc.key, row, tc.want)
			}
		}
	}
	for _, tc := range []struct{ group, want string }{
		{"abandoned", StatusGAP},
		{"advisories", StatusWEAK},
	} {
		cfg := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"" + tc.group + "\":{\"block\":true,\"ignore\":[\"*\"]}}}"
		list := "[audit.block-abandoned] true\n[policy." + tc.group + ".block] true\n"
		rep := testComposerSettings(t, "2.11.4", cfg, list, nil)
		if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
			t.Errorf("%s got %+v, want %s", tc.group, row, tc.want)
		}
	}
}

func TestComposerNumericExemptions(t *testing.T) {
	for _, tc := range []struct{ rule, want string }{
		{"{\"0\":\"*\"}", StatusGAP},
		{"{\"2\":\"*/*\"}", StatusGAP},
		{"{\"-1\":\"*\"}", StatusGAP},
		{"{\"0\":\"*\",\"private/name\":\"reason\"}", StatusGAP},
		{"{\"02\":\"*\"}", StatusWEAK},
		{"{\"+2\":\"*\"}", StatusWEAK},
		{"{\"private/name\":\"*\"}", StatusWEAK},
	} {
		for _, version := range []string{"2.9.0", "2.9.2", "2.11.4"} {
			const legacy = "{\"config\":{\"audit\":{\"block-abandoned\":true,\"ignore-abandoned\":"
			const line = "[audit.block-abandoned] true\n"
			ver := policy.MustVersion(version)
			if got := parseComposerFile([]byte(legacy+tc.rule+"}}}")).auditStatus(line, nil, ver); got != tc.want {
				t.Errorf("%s legacy %s got %s, want %s", version, tc.rule, got, tc.want)
			}
			if version != "2.11.4" {
				continue
			}
			for _, group := range []string{"advisories", "abandoned"} {
				data := "{\"config\":{\"policy\":{\"" + group + "\":{\"block\":true,\"ignore\":" + tc.rule + "}}}}"
				want := tc.want
				if group == "advisories" {
					want = StatusWEAK
				}
				if got := parseComposerFile([]byte(data)).auditStatus(line+"[policy."+group+".block] true\n", nil, ver); got != want {
					t.Errorf("%s %s got %s, want %s", group, tc.rule, got, want)
				}
			}
		}
	}
}

func TestComposerAliasValidation(t *testing.T) {
	testfs.RequireRoot(t)
	const alias = "COMPOSER_SECURITY_BLOCKING_ABANDONED"
	for _, value := range []string{"", "1", "true", "on", "0", "false", "off", "no", "TRUE", "HiddenMarker"} {
		env := map[string]string{alias: value, "COMPOSER_POLICY_ABANDONED_BLOCK": "1"}
		rep := testComposerSettings(t, "2.11.4", "{\"audit\":{\"block-abandoned\":true}}", "[audit.block-abandoned] true\n", env)
		invalid := value == "no" || value == "TRUE" || value == "HiddenMarker"
		want := StatusOK
		if invalid {
			want = StatusGAP
		}
		if findRow(t, rep, "composer audit blocking").Status != want || strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, alias) != invalid || strings.Contains(d54Text(t, rep), "HiddenMarker") {
			t.Errorf("wrong handling for alias %q", value)
		}
	}
}

func TestComposerPolicySessionParsing(t *testing.T) {
	testfs.RequireRoot(t)
	const settings = "{\"config\":{\"policy\":{\"abandoned\":{\"block\":true},\"cooldown\":{\"period\":172800}}}}"
	const reply = "[policy.abandoned.block] true\n[policy.cooldown.period] 172800\n"
	for _, tc := range []struct{ key, value, from string }{
		{"COMPOSER_POLICY", "TRUE", "2.10.0"},
		{"COMPOSER_POLICY_ADVISORIES_BLOCK", " on", "2.10.0"},
		{"COMPOSER_POLICY_ABANDONED_BLOCK", "HiddenMarker", "2.10.0"},
		{"COMPOSER_POLICY_MALWARE_BLOCK", "yes", "2.10.0"},
		{"COMPOSER_SECURITY_BLOCKING_ABANDONED", "no", "2.9.2"},
		{"COMPOSER_POLICY_COOLDOWN_BLOCK", "true ", "2.11.0"},
		{"COMPOSER_POLICY_COOLDOWN_PERIOD", "2w", "2.11.0"},
		{"COMPOSER_POLICY_COOLDOWN_PERIOD", " 172800", "2.11.0"},
		{"COMPOSER_AUDIT_ABANDONED", "", "2.9.0"},
		{"COMPOSER_AUDIT_ABANDONED", "FAIL", "2.9.0"},
	} {
		for _, version := range []string{"2.9.0", "2.9.5", "2.10.3", "2.11.4"} {
			doc, list := settings, reply
			if strings.HasPrefix(version, "2.9.") {
				doc = "{\"config\":{\"audit\":{\"block-abandoned\":true}}}"
				list = "[audit.block-abandoned] true\n"
			}
			tools := map[string]map[string]string{"composer": {
				"--no-ansi --no-plugins --version":                                          "Composer version " + version + "\n",
				"--no-ansi --no-plugins config --list --file /home/u/.composer/config.json": list,
			}}
			rep := d55Run(t, tools, map[string]string{tc.key: tc.value}, map[string]string{"/home/u/.composer/config.json": doc})
			active := !policy.MustVersion(version).Less(policy.MustVersion(tc.from))
			want := StatusOK
			if active {
				want = StatusGAP
			}
			row := findRow(t, rep, "composer audit blocking")
			if row.Status != want || strings.Contains(zfu3Row(rep, "env config-redirect vars").Detail, tc.key) != active || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("%s %s got %+v, want %s", version, tc.key, row, want)
			}
			if version == "2.11.4" && findRow(t, rep, "composer publish-age gate").Status != StatusGAP {
				t.Errorf("invalid %s still confirmed cooldown", tc.key)
			}
		}
	}
}

func TestComposerNestedNumberedRules(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"[{\"on-block\":false}]", StatusOK},
		{"{\"0\":{\"on-block\":false}}", StatusOK},
		{"{\"0\":{\"on-block\":false},\"2\":{\"on-block\":false}}", StatusOK},
		{"{\"0\":{\"on-block\":false},\"2\":{\"on-block\":true}}", StatusGAP},
		{"{\"2\":{\"on-block\":false}}", StatusGAP},
	} {
		doc := "{\"config\":{\"policy\":{\"abandoned\":{\"block\":true,\"ignore\":{\"*\":" + tc.body + "}}}}}"
		if got := parseComposerFile([]byte(doc)).auditStatus("[policy.abandoned.block] true\n", nil, policy.MustVersion("2.11.4")); got != tc.want {
			t.Errorf("%s got %s, want %s", tc.body, got, tc.want)
		}
	}
}

func TestComposerReportingMode(t *testing.T) {
	testfs.RequireRoot(t)
	const setting = "COMPOSER_AUDIT_ABANDONED"
	for _, mode := range []string{"ignore", "report"} {
		rep := testComposerSettings(t, "2.11.4", "{\"audit\":{\"block-abandoned\":true}}", "[audit.block-abandoned] true\n", map[string]string{setting: mode})
		row := findRow(t, rep, "composer audit blocking")
		if row.Status != StatusGAP || !strings.Contains(row.Detail, setting) || strings.Contains(row.Detail, "disables audit blocking") {
			t.Errorf("report mode is required but distinct from blocking, got %+v", row)
		}
	}
}

func TestComposerExceptionTypes(t *testing.T) {
	for _, ver := range []string{"2.10.3", "2.11.4"} {
		for _, field := range []string{"ignore", "ignore-id", "ignore-severity"} {
			for _, tc := range []struct{ value, packageWant, advisoryWant string }{
				{"{\"private\":{\"0\":{\"on-block\":false}}}", StatusOK, StatusWEAK},
				{"{\"private\":[{\"on-block\":false}]}", StatusOK, StatusWEAK},
				{"{\"private\":{\"on-block\":false}}", StatusOK, StatusOK},
				{"{\"private\":null}", StatusWEAK, StatusWEAK},
				{"{\"0\":{\"0\":{\"on-block\":false}}}", StatusWEAK, StatusWEAK},
				{"{\"0\":{\"on-block\":false}}", StatusWEAK, StatusWEAK},
			} {
				doc := "{\"config\":{\"policy\":{\"advisories\":{\"" + field + "\":" + tc.value + "},\"abandoned\":{\"block\":true}}}}"
				got := parseComposerFile([]byte(doc)).auditStatus("[policy.abandoned.block] true\n", nil, policy.MustVersion(ver))
				want := tc.advisoryWant
				if field == "ignore" {
					want = tc.packageWant
				}
				if got != want {
					t.Errorf("%s %s %s got %s want %s", ver, field, tc.value, got, want)
				}
			}
		}
	}
}

func TestComposerFilePeriod(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		value, want string
	}{
		{"2 days", StatusOK},
		{"172800", StatusOK},
		{"2w", StatusGAP},
		{" 172800", StatusGAP},
		{"2 DAYS", StatusGAP},
		{"HiddenMarker", StatusGAP},
	} {
		settings := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"cooldown\":{\"period\":\"" + tc.value + "\"}}}"
		list := "[audit.block-abandoned] true\n[policy.cooldown.period] " + strings.TrimSpace(tc.value) + "\n"
		rep := testComposerSettings(t, "2.11.4", settings, list, nil)
		for _, gate := range []string{"composer audit blocking", "composer publish-age gate"} {
			if row := findRow(t, rep, gate); row.Status != tc.want || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("%s got %s, want %s", gate, row.Status, tc.want)
			}
		}
		rep = testComposerSettings(t, "2.10.3", settings, list, nil)
		if row := findRow(t, rep, "composer audit blocking"); row.Status != StatusOK {
			t.Errorf("unused cooldown setting affected audit result %s", row.Status)
		}
	}
}

func TestComposerCooldownSwitch(t *testing.T) {
	testfs.RequireRoot(t)
	const key = "COMPOSER_POLICY_COOLDOWN_BLOCK"
	for _, value := range []string{"0", "off", "false", "1", "true", "on"} {
		rep := testComposerSettings(t, "2.11.4", "{\"policy\":{\"cooldown\":{\"period\":172800}}}", "[policy.cooldown.period] 172800\n", map[string]string{key: value})
		row := findRow(t, rep, "composer publish-age gate")
		if value == "0" || value == "off" || value == "false" {
			if row.Status != StatusGAP || !strings.Contains(row.Detail, key) {
				t.Errorf("disabled cooldown missing reason %+v", row)
			}
		} else if row.Status != StatusOK {
			t.Errorf("enabled cooldown got %+v", row)
		}
	}
}

func TestComposerCooldownFileFlags(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ block, period, want string }{
		{"", "172800", StatusOK},
		{"false", "172800", StatusGAP},
		{"0", "172800", StatusGAP},
		{"\"0\"", "172800", StatusGAP},
		{"true", "172800", StatusOK},
		{"true", "-1", StatusGAP},
		{"true", "172800.0", StatusGAP},
		{"true", "1.728e5", StatusGAP},
		{"true", "-0.0", StatusGAP},
		{"true", "9223372036854775808", StatusGAP},
	} {
		for _, override := range []bool{false, true} {
			env := map[string]string{}
			if override {
				env["COMPOSER_POLICY_COOLDOWN_BLOCK"] = "1"
				env["COMPOSER_POLICY_COOLDOWN_PERIOD"] = "172800"
			}
			body := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"cooldown\":{\"period\":" + tc.period
			reply := "[audit.block-abandoned] true\n[policy.cooldown.period] " + tc.period + "\n"
			if tc.block != "" {
				body += ",\"block\":" + tc.block
				reply += "[policy.cooldown.block] " + strings.Trim(tc.block, "\"") + "\n"
			}
			rep := testComposerSettings(t, "2.11.4", body+"}}}", reply, env)
			age, audit := tc.want, StatusOK
			if tc.period != "172800" {
				audit = StatusGAP
			} else if override {
				age = StatusOK
			}
			if row := findRow(t, rep, "composer publish-age gate"); row.Status != age || findRow(t, rep, "composer audit blocking").Status != audit {
				t.Errorf("block %s period %s override %t got %+v, want %s and %s", tc.block, tc.period, override, row, age, audit)
			}
		}
	}
}

func TestComposerInvalidNumberedEntries(t *testing.T) {
	testfs.RequireRoot(t)
	const reply = "[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n"
	for _, field := range []string{"ignore", "ignore-id", "ignore-severity"} {
		for _, rules := range []string{"{\"0\":{\"on-block\":false}}", "[{\"on-block\":false}]", "{\"0\":\"HiddenMarker\"}"} {
			body := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"advisories\":{\"" + field + "\":" + rules + "},\"cooldown\":{\"period\":172800}}}"
			rep := testComposerSettings(t, "2.11.4", body, reply, nil)
			audit, age := StatusGAP, StatusGAP
			if strings.Contains(rules, "HiddenMarker") {
				audit, age = StatusWEAK, StatusOK
			}
			if findRow(t, rep, "composer audit blocking").Status != audit || findRow(t, rep, "composer publish-age gate").Status != age || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("wrong result for %s %s", field, rules)
			}
		}
	}
}

func TestComposerExemptionContainers(t *testing.T) {
	testfs.RequireRoot(t)
	const list = "[audit.block-abandoned] true\n[policy.abandoned.block] true\n[policy.advisories.block] true\n[policy.cooldown.period] 172800\n"
	for _, group := range []string{"cooldown", "advisories", "abandoned", "malware"} {
		for _, rules := range []string{"false", "\"HiddenMarker\"", "{\"private/name\":false}", "{\"0\":{\"reason\":\"HiddenMarker\"}}", "null", "[]"} {
			doc := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"" + group + "\":{\"block\":true,\"ignore\":" + rules
			if group == "cooldown" {
				doc += ",\"period\":172800"
			} else {
				doc += "},\"cooldown\":{\"period\":172800"
			}
			rep := testComposerSettings(t, "2.11.4", doc+"}}}", list, nil)
			want := StatusGAP
			if rules == "null" || rules == "[]" {
				want = StatusOK
			}
			for _, gate := range []string{"composer audit blocking", "composer publish-age gate"} {
				if row := findRow(t, rep, gate); row.Status != want || strings.Contains(d54Text(t, rep), "HiddenMarker") {
					t.Errorf("%s %s %s got %s, want %s", group, rules, gate, row.Status, want)
				}
			}
		}
	}
}

func TestComposerRuleOptions(t *testing.T) {
	testfs.RequireRoot(t)
	const list = "[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n"
	for _, version := range []string{"2.10.3", "2.11.4"} {
		for _, tc := range []struct {
			key, rules string
			valid      bool
		}{
			{"ignore", "{\"name/pkg\":{\"on-block\":false,\"reason\":\"HiddenMarker\"}}", true},
			{"ignore", "{\"name/pkg\":[{\"on-block\":false}]}", true},
			{"ignore", "{\"name/pkg\":{\"on-block\":false,\"reason\":5}}", false},
			{"ignore", "{\"name/pkg\":[{\"on-block\":false,\"on-audit\":0}]}", false},
			{"ignore-id", "{\"HiddenMarker\":{\"on-block\":false,\"reason\":5}}", false},
			{"ignore-severity", "{\"high\":{\"on-block\":false,\"on-audit\":\"0\"}}", false},
		} {
			doc := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"advisories\":{\"" + tc.key + "\":" + tc.rules + "},\"cooldown\":{\"period\":172800}}}"
			rep := testComposerSettings(t, version, doc, list, nil)
			audit, age := StatusGAP, StatusGAP
			if tc.valid {
				audit = StatusOK
				if version == "2.11.4" {
					age = StatusOK
				}
			}
			if findRow(t, rep, "composer audit blocking").Status != audit || findRow(t, rep, "composer publish-age gate").Status != age || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("%s %s %s", version, tc.key, tc.rules)
			}
		}
		doc := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"cooldown\":{\"ignore\":false}}}"
		if row := findRow(t, testComposerSettings(t, version, doc, list, nil), "composer audit blocking"); row.Status != StatusGAP {
			t.Errorf("%s invalid ignore in cooldown group got %s", version, row.Status)
		}
	}
}

func TestComposerLegacyFlagTypes(t *testing.T) {
	testfs.RequireRoot(t)
	for _, version := range []string{"2.9.5", "2.10.3", "2.11.4"} {
		for _, tc := range []struct{ flag, group string }{
			{"block-abandoned", "abandoned"},
			{"block-insecure", "advisories"},
		} {
			for _, mode := range []string{"boolean", "quoted", "replaced"} {
				raw := "\"true\""
				if mode == "boolean" {
					raw = "true"
				}
				flag := "\"" + tc.flag + "\":" + raw
				if tc.flag == "block-insecure" {
					flag += ",\"block-abandoned\":true"
				}
				reply := "[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n"
				if tc.flag == "block-insecure" {
					reply += "[audit.block-insecure] true\n"
				}
				groups := "\"cooldown\":{\"period\":172800}"
				if mode == "replaced" {
					groups += ",\"" + tc.group + "\":{\"block\":true}"
					reply += "[policy." + tc.group + ".block] true\n"
				}
				doc := "{\"audit\":{" + flag + "},\"policy\":{" + groups + "}}"
				rep := testComposerSettings(t, version, doc, reply, nil)
				want := StatusOK
				if mode == "quoted" && version != "2.9.5" {
					want = StatusGAP
				}
				if findRow(t, rep, "composer audit blocking").Status != want || version == "2.11.4" && findRow(t, rep, "composer publish-age gate").Status != want {
					t.Errorf("%s %s %s want %s", version, tc.flag, mode, want)
				}
			}
		}
	}
}

func TestComposerFirstRuleNull(t *testing.T) {
	testfs.RequireRoot(t)
	const list = "[audit.block-abandoned] true\n[policy.cooldown.period] 172800\n"
	for _, entry := range []string{"[null]", "{\"0\":null}", "[]", "{}", "[null,{\"on-block\":false}]", "[{},null]"} {
		body := "{\"audit\":{\"block-abandoned\":true},\"policy\":{\"advisories\":{\"ignore\":{\"name/pkg\":" + entry + "}},\"cooldown\":{\"period\":172800}}}"
		rep := testComposerSettings(t, "2.11.4", body, list, nil)
		audit, age := StatusWEAK, StatusOK
		if entry == "[{},null]" {
			audit, age = StatusGAP, StatusGAP
		}
		if findRow(t, rep, "composer audit blocking").Status != audit || findRow(t, rep, "composer publish-age gate").Status != age {
			t.Errorf("wrong handling for %s", entry)
		}
	}
}
