//go:build linux || darwin

package verify

import (
	"bytes"
	"strings"
	"testing"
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
