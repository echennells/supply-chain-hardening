package verify

import (
	"maps"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Review 2E-zshenv-followup2-1: ZFU2-1, ZFU2-2 and ZFU2-4 (decision 52: a
// variable's name is matched the way its tool reads it), ZFU2-5 (the way
// out of an earlier env layer) and ZFU2-6 (the ACL text's mode test).

// zfu3Run runs verify as uid 1000 with the session env and fake tools: each
// key of tools is a program under /usr/bin, answering by its arguments
// (joined by spaces) from the map; any other question fails.
func zfu3Run(t *testing.T, tools map[string]map[string]string, env map[string]string) Report {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr", "/usr/bin", "/home", "/home/u", "/work/ws")
	for name := range tools {
		tr.File("/usr/bin/"+name, "#!/bin/sh\n", 0, 0, 0o755)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := map[string]string{"PATH": "/usr/bin"}
	maps.Copy(e, env)
	return Run(Options{
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: func(bin string, _ []string, args ...string) (string, bool) {
			answers, ok := tools[bin[strings.LastIndex(bin, "/")+1:]]
			if !ok {
				return "", false
			}
			out, ok := answers[strings.Join(args, " ")]
			return out, ok
		},
	})
}

// zfu3Row is the row named protection, or a zero Row where there is none.
func zfu3Row(rep Report, protection string) Row {
	for _, r := range rep.Rows {
		if r.Protection == protection {
			return r
		}
	}
	return Row{}
}

const zfu3Secret = "value-never-printed"

// ZFU2-1 and ZFU2-2 (the redirect row), decision 52: yarn 4.19.0 reads its
// YARN_ variables in any case, and pip reads a PIP_ variable whatever the
// case after its exact PIP_ (MEASURED, round 2E-zshenv-followup2-2, the
// table in d52rules_test.go): such a spelling that relaxes a gate is named
// on the redirect row, never its value. A spelling the tool does not read is
// not: Go, uv, Poetry, Composer and Bundler match their names exactly, and
// pip its PIP_ prefix and PIP_CONFIG_FILE. CONTROL: on 239079e no lower- or
// mixed-case YARN_ name, and no mixed-case PIP_ one, is named.
func TestZFU2_1RedirectRowReadsEachToolsSpellings(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		named       bool
	}{
		// ZFU2-1 (decision 51's yarn variable) and ZFU2-2.
		{"YARN_NPM_PREAPPROVED_PACKAGES", zfu3Secret, true},
		{"yarn_npm_preapproved_packages", zfu3Secret, true},
		{"Yarn_Npm_Preapproved_Packages", zfu3Secret, true},
		{"yarn_enable_scripts", "true", true},
		{"Yarn_Enable_Scripts", "1", true},
		{"yarn_enable_scripts", "false", false},
		{"yarn_npm_minimal_age_gate", "0", true},
		{"YARN_NPM_MINIMAL_AGE_GATE", "0", true},
		{"yarn_npm_minimal_age_gate", "2880", false},
		{"yarn_enable_scripts", "0", false},
		// pip: PIP_ exact, the rest any case.
		{"PIP_No_Binary", ":all:", true},
		{"PIP_Only_Binary", ":none:", true},
		{"PIP_Uploaded_Prior_To", "2099-01-01T00:00:00Z", true},
		{"pip_no_binary", ":all:", false},
		{"Pip_Only_Binary", ":none:", false},
		// The exact ones: a spelling these tools do not read stays unnamed.
		{"UV_NO_CONFIG", "1", true},
		{"uv_no_config", "1", false},
		{"Uv_No_Config", "1", false},
		{"poetry_solver_min_release_age_exclude", zfu3Secret, false},
		{"GOSUMDB", "off", true},
		{"gosumdb", "off", false},
		{"Gosumdb", "off", false},
		{"composer_no_audit", "1", false},
		{"bundle_frozen", "false", false},
		{"cargo_home", "/tmp/x", false},
	} {
		row := zfu3Row(zfu3Run(t, nil, map[string]string{tc.name: tc.value}), "env config-redirect vars")
		if got := row.Status == StatusWEAK && strings.Contains(row.Detail, tc.name); got != tc.named {
			t.Errorf("%s=%s: named %v, want %v: %+v", tc.name, tc.value, got, tc.named, row)
		}
		if strings.Contains(row.Detail, zfu3Secret) || (len(tc.value) > 5 && strings.Contains(row.Detail, tc.value)) {
			t.Errorf("%s: the value is printed: %+v", tc.name, row)
		}
	}
}

// zfu3Yarn is a yarn 4.19.0 whose own config (asked with a clean
// environment) has the gate and scripts off.
var zfu3Yarn = map[string]map[string]string{"yarn": {
	"--version":                                "4.19.0\n",
	"config get enableScripts":                 "false\n",
	"config get npmMinimalAgeGate":             "2880\n",
	"config get npmScopes --json":              "undefined\n",
	"config get npmPreapprovedPackages --json": "[]\n",
}}

// ZFU2-2: with yarn_enable_scripts=true in the session a dependency's
// postinstall runs, and with yarn_npm_minimal_age_gate=0 a young release
// installs (MEASURED by the review, yarn 4.19.0); verify asks yarn with a
// clean environment and looked at the upper-case names only, so both rows
// said OK. Each spelling yarn reads now makes its row a GAP, named, no value
// printed. CONTROL: on 239079e both rows are OK for the lower- and
// mixed-case spellings; the upper-case ones were already a GAP.
func TestZFU2_2YarnRowsReadEverySpelling(t *testing.T) {
	for _, tc := range []struct {
		name, value, row string
		gap              bool
	}{
		{"yarn_enable_scripts", "true", "yarn lifecycle scripts blocked", true},
		{"Yarn_Enable_Scripts", "1", "yarn lifecycle scripts blocked", true},
		{"YARN_ENABLE_SCRIPTS", "true", "yarn lifecycle scripts blocked", true},
		{"yarn_enable_scripts", "false", "yarn lifecycle scripts blocked", false},
		{"yarn_npm_minimal_age_gate", "0", "yarn age gate", true},
		{"Yarn_Npm_Minimal_Age_Gate", "60", "yarn age gate", true},
		{"YARN_NPM_MINIMAL_AGE_GATE", "0", "yarn age gate", true},
		{"yarn_npm_minimal_age_gate", "2880", "yarn age gate", false},
	} {
		row := findRow(t, zfu3Run(t, zfu3Yarn, map[string]string{tc.name: tc.value}), tc.row)
		if gap := row.Status == StatusGAP && strings.Contains(row.Detail, tc.name); gap != tc.gap {
			t.Errorf("%s=%s: GAP naming it %v, want %v: %+v", tc.name, tc.value, gap, tc.gap, row)
		}
		if !tc.gap && row.Status != StatusOK {
			t.Errorf("CONTROL: %s=%s: %+v", tc.name, tc.value, row)
		}
	}
	for _, r := range []string{"yarn lifecycle scripts blocked", "yarn age gate"} {
		if row := findRow(t, zfu3Run(t, zfu3Yarn, nil), r); row.Status != StatusOK {
			t.Errorf("CONTROL: a clean session: %+v", row)
		}
	}
}

// d52Good is a cutoff that covers the window: 50 hours before fixedNow.
var d52Good = fixedNow.Add(-50 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")

// zfu3Pip is a pip 26.3.1 whose own config has only-binary and a cutoff
// 55 hours before fixedNow.
func zfu3Pip(t *testing.T) map[string]map[string]string {
	t.Helper()
	cut := fixedNow.Add(-55 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	return map[string]map[string]string{"python3": {
		"-m pip --version":                   "pip 26.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n",
		"-m pip config list --log /dev/null": "global.only-binary=':all:'\nglobal.uploaded-prior-to='" + cut + "'\n",
	}}
}

// ZFU2-7 by way of decision 52: pip 26.3.1 reads PIP_No_Binary (the review
// MEASURED it building six from its sdist), so the source-build row is a
// GAP naming that spelling, as for PIP_NO_BINARY; a lower-case pip_ prefix
// is not read, and the row keeps its usual WEAK. A cutoff under another
// spelling is graded the same way. CONTROL: on 239079e the mixed-case rows
// are the usual WEAK and OK.
func TestZFU2_1PipRowsReadPipsSpellings(t *testing.T) {
	pip := zfu3Pip(t)
	for _, tc := range []struct {
		env    map[string]string
		row    string
		status string
		names  string
	}{
		{map[string]string{"PIP_No_Binary": ":all:"}, "pip source-build blocking", StatusGAP, "PIP_No_Binary"},
		{map[string]string{"PIP_NO_BINARY": ":all:"}, "pip source-build blocking", StatusGAP, "PIP_NO_BINARY"},
		{map[string]string{"PIP_Only_Binary": ":none:"}, "pip source-build blocking", StatusGAP, "PIP_Only_Binary"},
		{map[string]string{"pip_no_binary": ":all:"}, "pip source-build blocking", StatusWEAK, ""},
		{map[string]string{"PIP_Uploaded_Prior_To": "2099-01-01T00:00:00Z"}, "pip native age gate", StatusGAP, "PIP_Uploaded_Prior_To"},
		// pip's own cutoff, asked of pip: its usual WEAK.
		{nil, "pip native age gate", StatusWEAK, `"pip config list" sets fresh cutoff`},
		{map[string]string{"pip_uploaded_prior_to": "2099-01-01T00:00:00Z"}, "pip native age gate", StatusWEAK, `"pip config list" sets fresh cutoff`},
		// Which of two spellings pip uses depends on their order: the one
		// that does not cover the window is graded, and named.
		{map[string]string{"PIP_UPLOADED_PRIOR_TO": d52Good, "PIP_Uploaded_Prior_To": "2099-01-01T00:00:00Z"}, "pip native age gate", StatusGAP, "PIP_Uploaded_Prior_To"},
		// A cutoff from the session is graded by name, never printed.
		{map[string]string{"PIP_Uploaded_Prior_To": d52Good}, "pip native age gate", StatusWEAK, "PIP_Uploaded_Prior_To"},
	} {
		row := findRow(t, zfu3Run(t, pip, tc.env), tc.row)
		if row.Status != tc.status || (tc.names != "" && !strings.Contains(row.Detail, tc.names)) || strings.Contains(row.Detail, "2099") || strings.Contains(row.Detail, d52Good[:16]) {
			t.Errorf("%v: want %s naming %q: %+v", tc.env, tc.status, tc.names, row)
		}
	}
}

// ZFU2-4, decision 52: npm 10.9.9 and 11.21.3 read npm_config_save_exact and
// Npm_Config_Save_Exact over the layer's NPM_CONFIG_SAVE_EXACT (MEASURED by
// the review: npm config get save-exact gives false), and the propagation
// row stayed OK. Every spelling of a protective variable its tool reads is
// now compared with the layer's value, on both platforms, and named; a
// spelling the tool does not read is not: gosumdb (Go matches exactly), a
// mixed-case pnpm_config_ name (no pnpm 11 or 12 reads one).
// A spelling with the layer's value stands for the variable: npm reads
// npm_config_ignore_scripts=true where NPM_CONFIG_IGNORE_SCRIPTS is unset.
// CONTROL: on 239079e the first cases are OK and the last is WEAK
// "(missing: NPM_CONFIG_IGNORE_SCRIPTS)".
func TestZFU2_4PropagationComparesEverySpelling(t *testing.T) {
	testfs.RequireRoot(t)
	profile, zshenv, want := d45Values(t, func(*render.Settings) {})
	later := fixedNow.Add(-1 * 3600e9).UTC().Format("2006-01-02T15:04:05Z")
	for _, zsh := range []bool{false, true} {
		for _, c := range []d45Case{
			{"npm_config_save_exact", "false"},
			{"Npm_Config_Save_Exact", "false"},
			{"npm_config_ignore_scripts", "false"},
			{"PNPM_CONFIG_MINIMUM_RELEASE_AGE", "1"},
			{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT", "false"},
			{"PIP_Uploaded_Prior_To", later},
		} {
			row := d45Run(t, zsh, profile, zshenv, want, c)
			if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's ("+c.name+")") || d45Printed(row, c) {
				t.Errorf("zsh %v: %s=%s: %+v", zsh, c.name, c.value, row)
			}
		}
		for _, c := range []d45Case{{"gosumdb", "off"}, {"GoSumDB", "off"}, {"pip_uploaded_prior_to", later}, {"npm_config_save_exact", "true"},
			{"Pnpm_Config_Minimum_Release_Age_Strict", "false"}, {"Pnpm_Config_Minimum_Release_Age", "1"}} {
			if row := d45Run(t, zsh, profile, zshenv, want, c); row.Status != StatusOK {
				t.Errorf("CONTROL: zsh %v: %s=%s, which the tool does not read or reads as the layer's: %+v", zsh, c.name, c.value, row)
			}
		}
		// A preference's other spelling is this session's own value: a
		// note naming it, not counted.
		if row := d45Run(t, zsh, profile, zshenv, want, d45Case{"npm_config_fund", "true"}); row.Status != StatusOK || !strings.Contains(row.Detail, "1 with this session's own value (npm_config_fund)") {
			t.Errorf("zsh %v: npm_config_fund=true: %+v", zsh, row)
		}
		lower := maps.Clone(want)
		delete(lower, "NPM_CONFIG_IGNORE_SCRIPTS")
		lower["npm_config_ignore_scripts"] = "true"
		if row := d45Run(t, zsh, profile, zshenv, lower); row.Status != StatusOK {
			t.Errorf("zsh %v: npm_config_ignore_scripts=true for NPM_CONFIG_IGNORE_SCRIPTS: %+v", zsh, row)
		}
	}
}

// ZFU2-5: after sch apply --env-layer=false the WEAK said only "apply with
// the env layer to update it"; a person who chose no layer had no way out.
// It now names it: sch remove, then sch apply --env-layer=false (MEASURED on
// Linux, round 2E-zshenv-followup2-2). CONTROL: on 239079e neither text
// names sch remove.
func TestZFU2_5TheEarlierLayerNamesTheWayOut(t *testing.T) {
	testfs.RequireRoot(t)
	profile, zshenv, _ := fullLayer(t)
	for _, tc := range []struct {
		zsh        bool
		file, body string
	}{{false, "/etc/profile.d/supply-chain-hardening.sh", profile}, {true, root.ZshenvPath, zshenv}} {
		withZshenvLayer(t, tc.zsh)
		row := findRow(t, zfu2Run(t, 1000, false, []string{tc.file}, map[string]string{tc.file: tc.body}, nil), "env layer propagation")
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, "to take it out, run sch remove, then sch apply --env-layer=false") {
			t.Fatalf("%s: %+v", tc.file, row)
		}
	}
}

// ZFU2-6: the ACL text is for a mode that lets every account read the file
// (others' read bit, 0004); a group's read bit alone (0640) does not, and
// its words are the mode's. The review's mutant e4 (0040 for 0004) passed
// every test, which tried 0644 and 0600 only. CONTROL: 239079e passes;
// the mutant fails it.
func TestZFU2_6TheACLTextIsForOthersRead(t *testing.T) {
	deny := &safefs.Error{Path: "/etc/zshenv", Reason: "cannot be opened", Err: unix.EACCES}
	for _, tc := range []struct {
		mode uint32
		acl  bool
	}{{0o640, false}, {0o440, false}, {0o040, false}, {0o604, true}, {0o004, true}, {0o644, true}} {
		why, _ := zshenvSeen{readErr: deny, mode: tc.mode}.why()
		if acl := strings.Contains(why, "an ACL or another access policy denies it"); acl != tc.acl {
			t.Errorf("%04o: ACL text %v, want %v: %q", tc.mode, acl, tc.acl, why)
		}
	}
}
