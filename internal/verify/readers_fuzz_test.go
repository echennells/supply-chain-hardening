//go:build linux || darwin

package verify

import (
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// A second key or malformed tail cannot turn an explicit negative into
// positive file evidence. Exercise both standalone and inherited settings.
func FuzzVerifierSettings(f *testing.F) {
	for _, s := range []string{
		"", "no-build=true", "[pip]\nexclude-newer='1 hour'", "pip={index-strategy='first-index'}",
		"[global]\nonly_binary=:all:\n[install]\nno-binary=example", "python\x1f=other",
		"install.uploaded-prior-to='P1D'", "2026-12-08T01:00:00Z", "P2D", "\xff\x00",
		"enableScripts: true", `{"config":{"allow-plugins":true}}`, "BUNDLE_FROZEN: 'true'",
	} {
		f.Add(s)
	}
	pip := policy.MustVersion("26.3.1")
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 16<<10 {
			return
		}
		if readToolTOML("no-build=false\n" + body)["no-build"] == "true" {
			t.Fatal("duplicate setting established file protection")
		}
		_ = readTOMLSettings(body, true).text("pip.exclude-newer")
		if days, ok := poetryAge([]byte("solver.min-release-age=0\n"+body), 0); ok && days > 0 {
			t.Fatal("duplicate setting established a Poetry age gate")
		}
		cargo := readTableSettings("registry.global-min-publish-age='0'\n"+body, true, "registry")
		if cargoPeriodSeconds(cargo.text("registry.global-min-publish-age")) != 0 {
			t.Fatal("duplicate setting established a Cargo age gate")
		}
		if !pipMaySelectPython("[global]\npython=other\n" + body) {
			t.Fatal("lost a Python selector")
		}
		if pipFileBlocksSources([]byte("[install]\nonly-binary=:none:\n" + body)) {
			t.Fatal("lost an install exception")
		}
		c := runCtx{opts: Options{Now: fixedNow}, wantHours: 48}
		for _, value := range append(pipValues(body, "install", "uploaded-prior-to"), body) {
			status, _ := c.pipCommandCutoff(pip, value, false)
			if status != "" && status != StatusWEAK && status != StatusGAP {
				t.Fatal("unexpected cutoff grade")
			}
		}
		_ = parseYAMLKeyVal(body, "BUNDLE_FROZEN")
		yamlNames := []string{"enableScripts", "yarnPath", "registry"}
		yamlKeys, _ := scanYAMLOrRCKeys([]byte(body), yamlNames)
		jsonKeys, _ := scanComposerJSONOverrides([]byte(body))
		for _, k := range yamlKeys {
			if !slices.Contains(yamlNames, k) {
				t.Fatal("YAML scanner returned an unrequested name")
			}
		}
		for _, k := range jsonKeys {
			if !slices.Contains([]string{"allow-plugins", "audit", "policy", "scripts", "secure-http"}, k) {
				t.Fatal("JSON scanner returned an unrequested name")
			}
		}
	})
}

func FuzzVerifierOutput(f *testing.F) {
	for _, s := range []string{"", "npm_config_Yes", "YARN_enableScripts", "PIP_ONLY_BINARY", "\xff\x1b]0;title\a", "\x9b31mline\r\n\u202e", "\u0085\u2068"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 16<<10 {
			return
		}
		_ = envNonCanonical(input)
		short := condenseDetail(input)
		if utf8.RuneCountInString(short) > 66 {
			t.Fatal("summary exceeds its display limit")
		}
		for _, s := range []string{short, sanitizeText(input), sanitizeText(envKey(input)), sanitizeText(envNameList([]string{input}))} {
			if !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 ||
				strings.ContainsAny(s, "\u061c\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069") {
				t.Fatal("untrusted text left a control in output")
			}
		}
	})
}
