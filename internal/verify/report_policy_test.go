//go:build linux || darwin || windows

package verify

import (
	"bytes"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func TestTableShowsGapClass(t *testing.T) {
	var r Report
	r.add(StatusGAP, EvidenceParsed, "npm age gate", "Upgrade npm. Review the age setting.", rowMeta{class: ClassToolchain})
	r.add(StatusGAP, EvidenceStatic, "gradle HTTPS-only repos", "Check the init script.", rowMeta{class: ClassConfig})
	r.add(StatusWEAK, EvidenceStatic, "composer publish-age gate", "Enforcement unconfirmed.", rowMeta{})
	r.Result = ComputeResult(r.Rows, r.meta)
	for _, verbose := range []bool{false, true} {
		var buf bytes.Buffer
		FormatTable(&buf, r, FormatOptions{Verbose: verbose})
		for _, want := range []string{"[toolchain] Upgrade npm. Review the age setting.", "[config] Check the init script.", "1 configuration gap(s), 1 toolchain gap(s)"} {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("missing %q in %s", want, buf.String())
			}
		}
		if strings.Count(buf.String(), "[config]") != 1 || strings.Count(buf.String(), "[toolchain]") != 1 {
			t.Error("wrong gap markers")
		}
	}
	var out bytes.Buffer
	if err := FormatJSON(&out, r); err != nil || strings.Contains(out.String(), "[toolchain]") || strings.Contains(out.String(), "[config]") {
		t.Errorf("table labels in JSON or format error: %v", err)
	}
}

func TestVersionOnlyEvidence(t *testing.T) {
	for _, tc := range []struct{ tool, version, gate, evidence string }{
		{"npm", "10.9.0", "npm age gate", EvidenceParsed},
		{"npm", "", "npm age gate", EvidencePresent},
		{"yarn", "1.22.0", "yarn hardening", EvidenceParsed},
		{"yarn", "", "yarn age gate", EvidencePresent},
		{"pnpm", "", "pnpm age gate", EvidencePresent},
		{"bun", "1.0.0", "bun install age gate", EvidenceParsed},
		{"bun", "", "bun install scripts blocked", EvidencePresent},
	} {
		t.Run(tc.tool+tc.version, func(t *testing.T) {
			rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{tc.tool: {"--version": tc.version}}})
			row := findRow(t, rep, tc.gate)
			if row.Status != StatusGAP || row.Evidence != tc.evidence {
				t.Errorf("want GAP %s, got %+v", tc.evidence, row)
			}
			if tc.tool == "npm" && tc.version != "" && !strings.Contains(condenseDetail(row.Detail), "11.10.0") {
				t.Errorf("missing required version in %q", condenseDetail(row.Detail))
			}
		})
	}
}

func TestShortReasonFirst(t *testing.T) {
	rep := d58Run(t, d59NpmPrefix, map[string]string{"NPM_CONFIG_USERCONFIG": "/home/zzv/sample", "npm_config_yes": "true"}, nil, nil)
	for gate, key := range map[string]string{"env config-redirect vars": "NPM_CONFIG_USERCONFIG", d59Unrev: "npm_config_yes"} {
		row := findRow(t, rep, gate)
		if !strings.Contains(condenseDetail(row.Detail), key) || strings.Contains(row.Detail, "zzv") {
			t.Errorf("missing name or leaked value in %+v", row)
		}
	}
	rep, _ = d631Run(t, projectSession(t))
	row := findRow(t, rep, "pip source-build blocking")
	if !strings.Contains(condenseDetail(row.Detail), "build code") || !strings.Contains(row.Detail, "only-binary=:all:") {
		t.Errorf("missing pip exception: %+v", row)
	}
	if got := condenseDetail(strings.Repeat("ü ", 30) + "123456789"); got != strings.TrimSpace(strings.Repeat("ü ", 30))+"..." {
		t.Errorf("cut inside a word: %q", got)
	}
}

func TestSessionNamesSafeToDisplay(t *testing.T) {
	const unsafe = "npm_config_//user:PrivateMarker@r.example/:registry"
	const safe = "npm_config_yes"
	for _, version := range []string{"", "11.12.0"} {
		s := d631Setup{tools: map[string]map[string]string{"npm": {"--version": version}}, env: map[string]string{
			unsafe: "value-marker", safe: "value-marker",
		}}
		rep, _ := d631Run(t, s)
		row := findRow(t, rep, d59Unrev)
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, safe) || !strings.Contains(row.Detail, "1 name omitted") {
			t.Errorf("expected a warning with safe name and omission count")
		}
		for _, format := range []string{"short", "verbose", "json"} {
			var buf bytes.Buffer
			if format == "json" {
				if err := FormatJSON(&buf, rep); err != nil {
					t.Fatal(err)
				}
			} else {
				FormatTable(&buf, rep, FormatOptions{Verbose: format == "verbose"})
			}
			text := buf.String()
			if strings.Contains(text, "PrivateMarker") || strings.Contains(text, "value-marker") || strings.Contains(text, "r.example") || !strings.Contains(text, safe) {
				t.Errorf("%s disclosed private data or suppressed ordinary names", format)
			}
		}
	}
}

func TestSessionNameOmissionCount(t *testing.T) {
	hidden := []string{"npm_config_@private:registry", "PIP_\nFIELD", "PIP_\u202eNAME", "NPM_CONFIG_FOO=other", strings.Repeat("a", 512)}
	if got := envNameList(append(hidden, "Npm_Config_foo-bar")); got != "Npm_Config_foo-bar, 5 names omitted" {
		t.Errorf("expected ordinary name and an omission count")
	}
}

func TestSessionNamePropagation(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	withZshenvLayer(t, false)
	const profile = "#!/bin/sh\n# Managed by ansible-supply-chain-security\nexport YARN_ENABLE_SCRIPTS=false\n"
	for _, tc := range []struct{ name, alias, want string }{
		{"safe", "yarn_enable_scripts", "yarn_enable_scripts"},
		{"dotted", "YARN_ENABLE.SCRIPTS", "1 name omitted"},
		{"long", "YARN_ENABLE" + strings.Repeat("_", 111) + "SCRIPTS", "1 name omitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"/etc/profile.d/supply-chain-hardening.sh": profile}
			rep := d58Run(t, nil, map[string]string{tc.alias: "true"}, files, nil)
			row := findRow(t, rep, "env layer propagation")
			if row.Status != StatusWEAK || !strings.Contains(row.Detail, tc.want) {
				t.Errorf("unexpected propagation: %+v", row)
			}
			var table bytes.Buffer
			FormatTable(&table, rep, FormatOptions{})
			if tc.name != "safe" && strings.Contains(table.String()+d54Text(t, rep), tc.alias) {
				t.Error("unsafe alias reached a report")
			}
		})
	}
}

func TestCappedSessionNames(t *testing.T) {
	names := []string{"PIP_SAFE", "YARN_PRIVATE.NAME", "ANOTHER", "UNSHOWN", "ONE_MORE"}
	if got := summarizeEnvNames(names, 3); got != "PIP_SAFE, ANOTHER, 1 name omitted (+2 more)" {
		t.Errorf("unexpected capped summary %q", got)
	}
	if got := summarizeEnvNames(names[:3], 3); got != "PIP_SAFE, ANOTHER, 1 name omitted" {
		t.Errorf("unexpected summary at cap %q", got)
	}
}
