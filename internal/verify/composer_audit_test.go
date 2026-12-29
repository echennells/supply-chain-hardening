//go:build linux || darwin || windows

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestComposerAuditPolicy(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ name, legacy, policy, want string }{
		{"legacy", "true", "true", StatusOK},
		{"legacy off", "false", "true", StatusGAP},
		{"modern only", "false", `{"advisories":{"block":true}}`, StatusOK},
		{"disabled override", "true", `{"advisories":{"block":false}}`, StatusGAP},
		{"advisories disabled", "true", `{"advisories":false}`, StatusGAP},
		{"implicit advisories", "false", `{"advisories":{}}`, StatusOK},
		{"unrelated setting", "true", `{"cooldown":{"period":172800}}`, StatusOK},
		{"invalid group", "true", `{"advisories":null}`, StatusGAP},
		{"invalid flag", "true", `{"advisories":{"block":null}}`, StatusGAP},
		// Abandoned packages are not blocked by sch and not judged here.
		{"abandoned disabled", "true", `{"abandoned":false}`, StatusOK},
		{"empty abandoned group", "true", `{"abandoned":{}}`, StatusOK},
		{"abandoned audit only", "true", `{"abandoned":{"audit":"fail"}}`, StatusOK},
		{"abandoned blocked too", "true", `{"abandoned":{"block":true}}`, StatusOK},
		// CONTROL: blocking those does not stand in for advisories.
		{"abandoned blocked only", "false", `{"abandoned":{"block":true}}`, StatusGAP},
	} {
		for _, version := range []string{"2.10.0", "2.11.4"} {
			t.Run(version+"/"+tc.name, func(t *testing.T) {
				rep := testComposerSettings(t, version, `{"audit":{"block-insecure":`+tc.legacy+`},"policy":`+tc.policy+"}", nil)
				if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
					t.Errorf("got %+v, want %s", row, tc.want)
				}
			})
		}
	}
}

func testComposerSettings(t *testing.T, version, settings string, env map[string]string) Report {
	t.Helper()
	tools := map[string]map[string]string{"composer": {"fixture": version}}
	return d55Run(t, tools, env, map[string]string{"/home/u/.composer/config.json": `{"config":` + settings + "}"})
}

func TestComposerSessionAndDefaults(t *testing.T) {
	testfs.RequireRoot(t)
	const written = `{"audit":{"block-insecure":true,"abandoned":"fail"}}`
	const modern = `{"policy":{"advisories":{"block":true}}}`

	const key = "COMPOSER_POLICY_ADVISORIES_BLOCK"
	const abandoned = "COMPOSER_POLICY_ABANDONED_BLOCK"
	const alias = "COMPOSER_SECURITY_BLOCKING_ABANDONED"
	for _, tc := range []struct {
		name, ver, config string
		env               map[string]string
		want              string
	}{
		{"default advisory", "2.9.0", "{\"audit\":{\"abandoned\":\"fail\"}}", nil, StatusOK},
		{"explicit false", "2.9.5", "{\"audit\":{\"block-insecure\":false}}", nil, StatusGAP},
		{"as written", "2.9.5", written, nil, StatusOK},
		{"unread policy", "2.9.5", written, map[string]string{"COMPOSER_POLICY": "0", key: "0"}, StatusOK},
		{"old switch absent", "2.9.1", written, map[string]string{"COMPOSER_NO_SECURITY_BLOCKING": "1"}, StatusOK},
		{"old switch", "2.9.2", written, map[string]string{"COMPOSER_NO_SECURITY_BLOCKING": "false"}, StatusGAP},
		{"new switch absent", "2.9.5", written, map[string]string{"COMPOSER_NO_BLOCKING": "1"}, StatusOK},
		{"modern off", "2.11.4", modern, map[string]string{key: "0"}, StatusGAP},
		{"legacy override", "2.11.4", "{\"audit\":{\"block-insecure\":false}}", map[string]string{key: "true"}, StatusOK},
		{"advisory override", "2.10.0", "{\"policy\":{\"advisories\":false}}", map[string]string{key: "1"}, StatusOK},
		{"empty override", "2.11.4", modern, map[string]string{key: ""}, StatusOK},
		{"master", "2.11.4", modern, map[string]string{key: "1", "COMPOSER_POLICY": "0"}, StatusGAP},
		// Off for abandoned packages is what sch leaves, by either name.
		{"abandoned off", "2.11.4", written, map[string]string{abandoned: "0"}, StatusOK},
		{"abandoned off, old name", "2.11.4", written, map[string]string{alias: "0"}, StatusOK},
		{"abandoned off, old release", "2.9.5", written, map[string]string{alias: "0"}, StatusOK},
		// CONTROL: blocking those does not stand in for advisories.
		{"abandoned on, advisories off", "2.11.4", modern, map[string]string{abandoned: "1", alias: "1", key: "0"}, StatusGAP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := testComposerSettings(t, tc.ver, tc.config, tc.env)
			if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
				t.Errorf("got %+v, want %s", row, tc.want)
			}
			named := zfu3Row(rep, "env config-redirect vars").Detail
			if strings.Contains(named, abandoned) || strings.Contains(named, alias) {
				t.Errorf("named an override that changes nothing: %s", named)
			}
		})
	}
}

func TestComposerCommandFlags(t *testing.T) {
	testfs.RequireRoot(t)
	const settings = "{\"policy\":{\"advisories\":{\"block\":true},\"cooldown\":{\"period\":172800,\"block\":true}}}"

	for _, key := range []string{"COMPOSER_NO_BLOCKING", "COMPOSER_NO_SECURITY_BLOCKING", "COMPOSER_NO_AUDIT"} {
		for _, value := range []string{"unset", "", "0", "1", "false", "off", "HiddenMarker"} {
			env := map[string]string{}
			if value != "unset" {
				env[key] = value
			}
			rep := testComposerSettings(t, "2.11.4", settings, env)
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
		{"universal", "[\"*\"]", StatusWEAK},
		{"all vendors", "{\"*/*\":{}}", StatusWEAK},
		{"audit only", "{\"*\":{\"on-block\":false}}", StatusOK},
		{"version", "{\"*\":{\"constraint\":\"<1.0\"}}", StatusWEAK},
		{"scoped", "[\"HiddenMarker/package\"]", StatusWEAK},
		{"no exemption", "[]", StatusOK},
	} {
		s := "{\"policy\":{\"advisories\":{\"block\":true,\"ignore\":" + tc.rule + "}}}"
		rep := testComposerSettings(t, "2.11.4", s, nil)
		row := findRow(t, rep, "composer audit blocking")
		if row.Status != tc.want || strings.Contains(d54Text(t, rep), "HiddenMarker") {
			t.Errorf("%s got %+v, want %s", tc.name, row, tc.want)
		}
	}

	const audit = "\"audit\":{\"block-insecure\":true,\"ignore\":[\"*\"]}"
	for _, modern := range []bool{false, true} {
		raw, want := "{"+audit, StatusWEAK
		if modern {
			raw += ",\"policy\":{\"advisories\":{\"block\":true}}"

			want = StatusOK
		}
		rep := testComposerSettings(t, "2.11.4", raw+"}", nil)
		if row := findRow(t, rep, "composer audit blocking"); row.Status != want {
			t.Errorf("legacy ignore, modern=%t got %+v", modern, row)
		}
	}
}

func TestComposerExemptionMatching(t *testing.T) {
	testfs.RequireRoot(t)
	for _, version := range []string{"2.9.0", "2.9.1", "2.9.2", "2.9.5", "2.10.0", "2.11.4"} {
		for _, tc := range []struct{ key, want string }{
			{"ignore-abandoned", StatusOK}, // not blocked in the first place
			{"ignore", StatusWEAK},
		} {
			cfg := "{\"audit\":{\"block-insecure\":true,\"" + tc.key + "\":[\"*\"]}}"
			rep := testComposerSettings(t, version, cfg, nil)
			if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
				t.Errorf("%s %s got %+v, want %s", version, tc.key, row, tc.want)
			}
		}
	}
	for _, tc := range []struct{ group, want string }{
		{"abandoned", StatusOK},
		{"advisories", StatusWEAK},
	} {
		cfg := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"" + tc.group + "\":{\"block\":true,\"ignore\":[\"*\"]}}}"

		rep := testComposerSettings(t, "2.11.4", cfg, nil)
		if row := findRow(t, rep, "composer audit blocking"); row.Status != tc.want {
			t.Errorf("%s got %+v, want %s", tc.group, row, tc.want)
		}
	}
}

func TestComposerNumericExemptions(t *testing.T) {
	for _, rule := range []string{
		"{\"0\":\"*\"}", "{\"2\":\"*/*\"}", "{\"-1\":\"*\"}", "{\"0\":\"*\",\"private/name\":\"reason\"}",
		"{\"02\":\"*\"}", "{\"+2\":\"*\"}", "{\"private/name\":\"*\"}",
	} {
		for _, version := range []string{"2.9.0", "2.9.2", "2.11.4"} {
			ver := policy.MustVersion(version)
			docs := map[string]string{ // an exception for advisories, and CONTROL: the same one for abandoned packages
				"{\"audit\":{\"ignore\":" + rule + "}}":           StatusWEAK,
				"{\"audit\":{\"ignore-abandoned\":" + rule + "}}": StatusOK,
			}
			if version == "2.11.4" {
				docs["{\"policy\":{\"advisories\":{\"block\":true,\"ignore\":"+rule+"}}}"] = StatusWEAK
				docs["{\"policy\":{\"abandoned\":{\"block\":true,\"ignore\":"+rule+"}}}"] = StatusOK
			}
			for doc, want := range docs {
				if got := parseComposerFile([]byte("{\"config\":"+doc+"}")).auditStatus(nil, ver); got != want {
					t.Errorf("%s %s got %s, want %s", version, doc, got, want)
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
		rep := testComposerSettings(t, "2.11.4", "{\"audit\":{\"block-insecure\":true}}", env)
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
	const settings = "{\"config\":{\"policy\":{\"advisories\":{\"block\":true},\"cooldown\":{\"period\":172800}}}}"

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
			doc := settings
			if strings.HasPrefix(version, "2.9.") {
				doc = "{\"config\":{\"audit\":{\"block-insecure\":true}}}"

			}
			tools := map[string]map[string]string{"composer": {"fixture": version}}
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
		{"{\"0\":{\"on-block\":false},\"2\":{\"on-block\":true}}", StatusWEAK},
		{"{\"2\":{\"on-block\":false}}", StatusWEAK},
	} {
		doc := "{\"config\":{\"policy\":{\"advisories\":{\"block\":true,\"ignore\":{\"*\":" + tc.body + "}}}}}"
		if got := parseComposerFile([]byte(doc)).auditStatus(nil, policy.MustVersion("2.11.4")); got != tc.want {
			t.Errorf("%s got %s, want %s", tc.body, got, tc.want)
		}
	}
}

func TestComposerReportingMode(t *testing.T) {
	testfs.RequireRoot(t)
	const setting = "COMPOSER_AUDIT_ABANDONED"
	for _, mode := range []string{"ignore", "report"} {
		rep := testComposerSettings(t, "2.11.4", "{\"audit\":{\"block-insecure\":true}}", map[string]string{setting: mode})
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
				doc := "{\"config\":{\"policy\":{\"advisories\":{\"" + field + "\":" + tc.value + "}}}}"
				got := parseComposerFile([]byte(doc)).auditStatus(nil, policy.MustVersion(ver))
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
		settings := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"cooldown\":{\"period\":\"" + tc.value + "\"}}}"

		rep := testComposerSettings(t, "2.11.4", settings, nil)
		for _, gate := range []string{"composer audit blocking", "composer publish-age gate"} {
			if row := findRow(t, rep, gate); row.Status != tc.want || strings.Contains(d54Text(t, rep), "HiddenMarker") {
				t.Errorf("%s got %s, want %s", gate, row.Status, tc.want)
			}
		}
		rep = testComposerSettings(t, "2.10.3", settings, nil)
		if row := findRow(t, rep, "composer audit blocking"); row.Status != StatusOK {
			t.Errorf("unused cooldown setting affected audit result %s", row.Status)
		}
	}
}

func TestComposerCooldownSwitch(t *testing.T) {
	testfs.RequireRoot(t)
	const key = "COMPOSER_POLICY_COOLDOWN_BLOCK"
	for _, value := range []string{"0", "off", "false", "1", "true", "on"} {
		rep := testComposerSettings(t, "2.11.4", "{\"policy\":{\"cooldown\":{\"period\":172800}}}", map[string]string{key: value})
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
			body := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"cooldown\":{\"period\":" + tc.period

			if tc.block != "" {
				body += ",\"block\":" + tc.block

			}
			rep := testComposerSettings(t, "2.11.4", body+"}}}", env)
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

	for _, field := range []string{"ignore", "ignore-id", "ignore-severity"} {
		for _, rules := range []string{"{\"0\":{\"on-block\":false}}", "[{\"on-block\":false}]", "{\"0\":\"HiddenMarker\"}"} {
			body := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"advisories\":{\"" + field + "\":" + rules + "},\"cooldown\":{\"period\":172800}}}"
			rep := testComposerSettings(t, "2.11.4", body, nil)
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

	for _, group := range []string{"cooldown", "advisories", "abandoned", "malware"} {
		for _, rules := range []string{"false", "\"HiddenMarker\"", "{\"private/name\":false}", "{\"0\":{\"reason\":\"HiddenMarker\"}}", "null", "[]"} {
			doc := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"" + group + "\":{\"block\":true,\"ignore\":" + rules
			if group == "cooldown" {
				doc += ",\"period\":172800"
			} else {
				doc += "},\"cooldown\":{\"period\":172800"
			}
			rep := testComposerSettings(t, "2.11.4", doc+"}}}", nil)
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
			doc := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"advisories\":{\"" + tc.key + "\":" + tc.rules + "},\"cooldown\":{\"period\":172800}}}"
			rep := testComposerSettings(t, version, doc, nil)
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
		doc := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"cooldown\":{\"ignore\":false}}}"
		if row := findRow(t, testComposerSettings(t, version, doc, nil), "composer audit blocking"); row.Status != StatusGAP {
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
				groups := "\"cooldown\":{\"period\":172800}"
				if mode == "replaced" {
					groups += ",\"" + tc.group + "\":{\"block\":true}"

				}
				doc := "{\"audit\":{" + flag + "},\"policy\":{" + groups + "}}"
				rep := testComposerSettings(t, version, doc, nil)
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

	for _, entry := range []string{"[null]", "{\"0\":null}", "[]", "{}", "[null,{\"on-block\":false}]", "[{},null]"} {
		body := "{\"audit\":{\"block-insecure\":true},\"policy\":{\"advisories\":{\"ignore\":{\"name/pkg\":" + entry + "}},\"cooldown\":{\"period\":172800}}}"
		rep := testComposerSettings(t, "2.11.4", body, nil)
		audit, age := StatusWEAK, StatusOK
		if entry == "[{},null]" {
			audit, age = StatusGAP, StatusGAP
		}
		if findRow(t, rep, "composer audit blocking").Status != audit || findRow(t, rep, "composer publish-age gate").Status != age {
			t.Errorf("wrong handling for %s", entry)
		}
	}
}

func TestComposerNestedSettings(t *testing.T) {
	testfs.RequireRoot(t)

	// Composer reads no key with a literal dot, so its own default holds:
	// advisories are blocked and there is no cooldown.
	const flat = `{"audit.block-insecure":false,"policy.cooldown.period":172800}`
	const nested = `{"audit":{"block-insecure":true},"policy":{"cooldown":{"period":172800}}}`
	for _, tc := range []struct {
		name, settings string
		env            map[string]string
		audit, age     string
	}{
		{"nested", nested, nil, StatusOK, StatusOK},
		{"literal dots", flat, nil, StatusOK, StatusGAP},
		{"nested dot", `{"audit":{"block-insecure":true},"policy":{"cooldown.period":172800}}`, nil, StatusOK, StatusGAP},
		{"defaults", `{}`, nil, StatusOK, StatusGAP},
		{"disagreement", `{"audit":{"block-insecure":false},"policy":{"cooldown":{"period":60}}}`, nil, StatusGAP, StatusGAP},
		{"session", flat, map[string]string{"COMPOSER_POLICY_COOLDOWN_PERIOD": "172800"}, StatusOK, StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := testComposerSettings(t, "2.11.4", tc.settings, tc.env)
			for gate, want := range map[string]string{"composer audit blocking": tc.audit, "composer publish-age gate": tc.age} {
				if row := findRow(t, rep, gate); row.Status != want {
					t.Errorf("%s got %s, want %s", gate, row.Status, want)
				}
			}
		})
	}
}

func TestComposerCooldownNumberedRules(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct{ index, want string }{{"0", StatusGAP}, {"2", StatusGAP}, {"-1", StatusGAP}, {"02", StatusWEAK}} {
		cfg := `{"policy":{"cooldown":{"period":172800,"ignore":{"` + tc.index + `":"*"}}}}`
		rep := testComposerSettings(t, "2.11.4", cfg, nil)
		if row := findRow(t, rep, "composer publish-age gate"); row.Status != tc.want {
			t.Errorf("index %s: %+v, want %s", tc.index, row, tc.want)
		}
	}
}
