//go:build linux || darwin || windows

package verify

// Review 2E-zshenv-followup-1, verify's half: decision 47
// (NPM_CONFIG_SAVE_EXACT is protective), decision 48 (pnpm's
// minimumReleaseAgeStrict, ZFU1-10), ZFU1-2 (a host line above an earlier
// block), ZFU1-3 (an earlier apply's env layer where none is asked for) and
// ZFU1-7 (an ACL, not the mode, denies the read).

import (
	"maps"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 47: NPM_CONFIG_SAVE_EXACT is protective. A session value other
// than the layer's (false, 0, empty, TRUE) or none counts, naming it, on both
// platforms; where the layer says false, a session's true is stricter
// (decision 45). CONTROL: on 92a98a7 each of these rows is OK, with a
// preference note.
func TestD47_SaveExactIsProtective(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	profile, zshenv, want := d45Values(t, func(*render.Settings) {})
	if want["NPM_CONFIG_SAVE_EXACT"] != "true" {
		t.Fatalf("the layer's NPM_CONFIG_SAVE_EXACT is %q", want["NPM_CONFIG_SAVE_EXACT"])
	}
	for _, zsh := range []bool{false, true} {
		for _, v := range []string{"false", "0", "", "TRUE"} {
			row := d45Run(t, zsh, profile, zshenv, want, d45Case{"NPM_CONFIG_SAVE_EXACT", v})
			if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's (NPM_CONFIG_SAVE_EXACT)") ||
				strings.Contains(row.Detail, "own value (NPM_CONFIG_SAVE_EXACT") {
				t.Fatalf("zsh %v: %q: %+v", zsh, v, row)
			}
		}
		unset := maps.Clone(want)
		delete(unset, "NPM_CONFIG_SAVE_EXACT")
		if row := d45Run(t, zsh, profile, zshenv, unset); row.Status != StatusWEAK || !strings.Contains(row.Detail, "(missing: NPM_CONFIG_SAVE_EXACT)") {
			t.Fatalf("zsh %v: unset: %+v", zsh, row)
		}
		if row := d45Run(t, zsh, profile, zshenv, want); row.Status != StatusOK {
			t.Fatalf("CONTROL: zsh %v: the layer's values: %+v", zsh, row)
		}
	}
	profile, zshenv, want = d45Values(t, func(s *render.Settings) { s.NpmSaveExact = false })
	for _, zsh := range []bool{false, true} {
		row := d45Run(t, zsh, profile, zshenv, want, d45Case{"NPM_CONFIG_SAVE_EXACT", "true"})
		if row.Status != StatusOK || !strings.Contains(row.Detail, "note: 1"+d45Note+"NPM_CONFIG_SAVE_EXACT)") {
			t.Fatalf("zsh %v: true over false: %+v", zsh, row)
		}
	}
}

// zfu2Pnpm runs verify with a pnpm of version ver that reports
// minimum-release-age 2880 and, for config get minimumReleaseAgeStrict,
// strict (nil: the command fails), in a session holding env. It returns the
// pnpm age gate row, the env config-redirect row (zero when there is none),
// and whether verify asked pnpm for the strict setting.
func zfu2Pnpm(t *testing.T, ver string, strict *string, env map[string]string) (age, redirect Row, asked bool) {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr", "/usr/bin", "/home", "/home/u", "/work/ws")
	tr.File("/usr/bin/pnpm", "#!/bin/sh\n", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := maps.Clone(fixtureEnv)
	maps.Copy(e, env)
	rep := Run(Options{blockSource: true,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 1000,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: askedBy(func(bin string, _ []string, args ...string) (string, bool) {
			if !strings.HasSuffix(bin, "/pnpm") {
				return "", false
			}
			switch strings.Join(args, " ") {
			case "--version":
				return ver + "\n", true
			case "config get global-pnpmfile --json", "config get pnpmfile --json", "config get minimumReleaseAgeExclude --json":
				return "null", true
			case "config get ignore-scripts":
				return "true\n", true
			case "config get minimum-release-age":
				return "2880\n", true
			case "config get minimumReleaseAgeIgnoreMissingTime": // TestPnpmVersionsThatDiffer has the others
				return "false\n", true
			case "config get minimumReleaseAgeStrict":
				asked = true
				if strict == nil {
					return "", false
				}
				return *strict + "\n", true
			}
			return "true\n", true
		}),
	})
	for _, row := range rep.Rows {
		if row.Protection == "env config-redirect vars" {
			redirect = row
		}
	}
	return findRow(t, rep, "pnpm age gate"), redirect, asked
}

func zfu2Str(s string) *string { return &s }

// Decision 48 (ZFU1-10), the session: pnpm 11 and 12 read
// pnpm_config_minimum_release_age_strict, either case, from the environment,
// and it outranks every file; false turns the gate lenient (a release
// younger than it is installed where no older one fits), and no other word
// turns it on (MEASURED). verify ran pnpm with a clean environment and never
// looked at the session's: any value but true is now WEAK on the age gate
// row and listed among the redirect variables, by name only. Lower-case true
// is strict whatever pnpm's files say. CONTROL: on 92a98a7 the age gate row
// is OK for each of these, and no redirect row names the variable.
func TestD48_SessionStrictOffIsWeak(t *testing.T) {
	und := zfu2Str("undefined")
	for _, tc := range []struct {
		name, ver string
		strict    *string
		env       map[string]string
		weak      bool
	}{
		{"none set", "12.29.0", und, nil, false},
		{"false", "12.29.0", und, map[string]string{pnpmStrictEnv: "false"}, true},
		{"upper-case 0", "12.29.0", und, map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT": "0"}, true},
		{"empty", "11.29.1", und, map[string]string{pnpmStrictEnv: ""}, true},
		{"TRUE", "11.29.1", und, map[string]string{pnpmStrictEnv: "TRUE"}, true},
		{"value-never-printed", "11.0.4", und, map[string]string{pnpmStrictEnv: "value-never-printed"}, true},
		{"true beside a false", "12.29.0", und, map[string]string{pnpmStrictEnv: "true", "PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT": "false"}, true},
		{"true outranks pnpm's false", "12.29.0", zfu2Str("false"), map[string]string{pnpmStrictEnv: "true"}, false},
		{"true where off is the default", "11.0.2", und, map[string]string{pnpmStrictEnv: "true"}, false},
		// pnpm 11.0.0 does not read the upper-case name: pnpm's own setting decides.
		{"upper-case true alone, off by default", "11.0.2", und, map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT": "true"}, true},
		{"upper-case true alone, strict by default", "11.29.1", und, map[string]string{"PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT": "true"}, false},
		// npm_config_* and the camelCase name change nothing (MEASURED).
		{"npm_config_", "12.29.0", und, map[string]string{"npm_config_minimum_release_age_strict": "false"}, false},
		{"camelCase", "12.29.0", und, map[string]string{"pnpm_config_minimumReleaseAgeStrict": "false"}, false},
	} {
		row, redirect, _ := zfu2Pnpm(t, tc.ver, tc.strict, tc.env)
		if !tc.weak {
			// Decision 63.1: a spelling pnpm does not read is not vouched
			// for either, so the OK row is WEAK naming it as unvouched; true
			// in a spelling pnpm reads is judged and keeps the row OK.
			got := row
			if tc.name == "npm_config_" || tc.name == "camelCase" {
				if got = pre631(row); row.Status != StatusWEAK {
					t.Errorf("%s: %+v, want WEAK as unvouched", tc.name, row)
				}
			}
			if got.Status != StatusOK || strings.Contains(redirect.Detail, "_STRICT") || strings.Contains(redirect.Detail, "_strict") {
				t.Errorf("%s: %+v; redirect %+v", tc.name, row, redirect)
			}
			continue
		}
		if row.Status != StatusWEAK || !strings.Contains(row.Detail, "(decision 48)") || strings.Contains(row.Detail, "value-never-printed") {
			t.Errorf("%s: %+v", tc.name, row)
		}
		for k, v := range tc.env {
			if v != "true" && strings.EqualFold(k, pnpmStrictEnv) && (!strings.Contains(row.Detail, k) || !strings.Contains(redirect.Detail, k)) {
				t.Errorf("%s: %s not named: %+v; redirect %+v", tc.name, k, row, redirect)
			}
		}
	}
}

// Decision 48, pnpm's own setting (its config.yaml, read from /): anything
// but true is WEAK, and so is a pnpm that does not report it. Unset is
// strict from pnpm 11.0.4 and 12.3.0, and lenient at 11.0.0 to 11.0.3 and
// 12.0.0 to 12.2.1 (MEASURED on Linux, each version's install of an exact
// pin younger than the gate), so unset is WEAK there only. CONTROL: on
// 92a98a7 every row here is OK.
func TestD48_PnpmStrictSetting(t *testing.T) {
	for _, tc := range []struct {
		ver    string
		strict *string
		weak   string
	}{
		{"12.29.0", zfu2Str("true"), ""},
		{"12.29.0", zfu2Str("false"), "reports minimumReleaseAgeStrict other than true"},
		{"11.29.1", zfu2Str("0"), "reports minimumReleaseAgeStrict other than true"},
		{"12.29.0", nil, "did not report minimumReleaseAgeStrict"},
		{"11.0.0", zfu2Str("undefined"), "leaves it off then"},
		{"11.0.3", zfu2Str("undefined"), "leaves it off then"},
		{"11.0.4", zfu2Str("undefined"), ""},
		{"11.29.1", zfu2Str("undefined"), ""},
		{"12.0.0", zfu2Str("undefined"), "leaves it off then"},
		{"12.2.1", zfu2Str("null"), "leaves it off then"},
		{"12.3.0", zfu2Str("undefined"), ""},
		{"12.29.0", zfu2Str(""), ""},
		{"11.0.2", zfu2Str("true"), ""},
	} {
		row, _, asked := zfu2Pnpm(t, tc.ver, tc.strict, nil)
		switch {
		case !asked:
			t.Errorf("%s: pnpm was not asked", tc.ver)
		case tc.weak == "" && row.Status != StatusOK:
			t.Errorf("%s %v: %+v", tc.ver, tc.strict, row)
		case tc.weak != "" && (row.Status != StatusWEAK || !strings.Contains(row.Detail, tc.weak) || !strings.Contains(row.Detail, "(decision 48)")):
			t.Errorf("%s %v: %+v", tc.ver, tc.strict, row)
		}
	}
}

// Decision 48: pnpm 10 refuses a release younger than the gate whatever
// minimumReleaseAgeStrict says, in the environment or a file (MEASURED
// 10.16.0 to 10.34.10), so neither is asked of it or counted. CONTROL: pnpm
// 11.0.0 with the same is WEAK.
func TestD48_Pnpm10IsStrictWhateverItSays(t *testing.T) {
	env := map[string]string{pnpmStrictEnv: "false"}
	if row, _, asked := zfu2Pnpm(t, "10.34.10", zfu2Str("false"), env); pre631(row).Status != StatusOK || asked {
		t.Fatalf("pnpm 10: %+v (asked %v)", row, asked)
	}
	if row, _, _ := zfu2Pnpm(t, "11.0.0", zfu2Str("false"), env); row.Status != StatusWEAK {
		t.Fatalf("CONTROL: pnpm 11: %+v", row)
	}
	// With an exclusion as well, the row says both.
	env["pnpm_config_minimum_release_age_exclude"] = "left-pad"
	row, _, _ := zfu2Pnpm(t, "12.29.0", zfu2Str("true"), env)
	if row.Status != StatusWEAK || !strings.Contains(row.Detail, "exempts package(s) via pnpm_config_minimum_release_age_exclude") ||
		!strings.Contains(row.Detail, "; and caller environment sets minimumReleaseAgeStrict via "+pnpmStrictEnv) {
		t.Fatalf("both: %+v", row)
	}
}

// zfu2Run runs verify as euid over root's record (intent env_layer as
// envLayer, naming the files in wrote) and the files planted.
func zfu2Run(t *testing.T, euid int, envLayer bool, wrote []string, files map[string]string, env map[string]string) Report {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/etc", "/etc/profile.d", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/work/ws", "/home", "/home/u", root.RecordDir)
	var recFiles []string
	for _, p := range wrote {
		recFiles = append(recFiles, `"`+p+`":{"sha256":"`+strings.Repeat("ab", 32)+`","prior":"absent"}`)
	}
	el := "false"
	if envLayer {
		el = "true"
	}
	tr.File(root.RecordDir+"/"+root.RecordName, `{"schema":"sch.root-record/v1","intent":{"applied_at":"2026-12-08T00:00:00Z","release_age_hours":48,"env_layer":`+el+`,"home_only":false},"files":{`+strings.Join(recFiles, ",")+`}}`, 0, 0, 0o644)
	for p, c := range files {
		tr.File(p, c, 0, 0, 0o644)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := map[string]string{"PATH": "/usr/bin", "SHELL": "/bin/zsh"}
	maps.Copy(e, env)
	return Run(Options{blockSource: true,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: euid,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: "/work/ws", Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: func(string, []string, ...string) (string, bool) { return "", false },
	})
}

// ZFU1-3: an apply without the env layer (--env-layer=false, or after a
// refused write and that way out) neither updates nor takes out the env
// layer an earlier apply wrote, and verify showed the propagation row N/A
// "not requested". Where root's record names the env layer's file and sch's
// variables are still in it, the row is now WEAK, saying so, for the person
// and for root, on both platforms; a /etc/zshenv sch does not take says what
// of the block is in force. CONTROL: on 92a98a7 each row is N/A.
func TestZFU1_3AnEarlierEnvLayerIsNotNA(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	profile, zshenv, _ := fullLayer(t)
	const pd = "/etc/profile.d/supply-chain-hardening.sh"
	for _, tc := range []struct {
		name  string
		zsh   bool
		file  string
		body  string
		wants []string
	}{
		{"the profile.d script", false, pd, profile, []string{"this host's configuration does not ask for the env layer, but /etc/profile.d/supply-chain-hardening.sh from an earlier apply is still there, with that apply's values", "neither updates it nor takes it out"}},
		{"the block in /etc/zshenv", true, root.ZshenvPath, zshenv, []string{"but sch's block in /etc/zshenv from an earlier apply is still there, with that apply's values", "neither updates it nor takes it out"}},
		{"a /etc/zshenv sch does not take", true, root.ZshenvPath, zshenv + "# a\r\n", []string{"this host's configuration does not ask for the env layer, but ", "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file"}},
	} {
		withZshenvLayer(t, tc.zsh)
		for _, euid := range []int{1000, 0} {
			files := map[string]string{tc.file: tc.body}
			row := findRow(t, zfu2Run(t, euid, false, []string{tc.file}, files, nil), "env layer propagation")
			if row.Status != StatusWEAK {
				t.Fatalf("%s, euid %d: %+v", tc.name, euid, row)
			}
			for _, w := range tc.wants {
				if !strings.Contains(row.Detail, w) {
					t.Fatalf("%s, euid %d: no %q: %+v", tc.name, euid, w, row)
				}
			}
			// CONTROL: root's record does not name the file (sch did not
			// write it), or the file holds nothing of sch's: N/A.
			for _, c := range []struct {
				wrote []string
				files map[string]string
			}{{nil, files}, {[]string{tc.file}, map[string]string{tc.file: "# nothing of sch's\n"}}} {
				if row := findRow(t, zfu2Run(t, euid, false, c.wrote, c.files, nil), "env layer propagation"); row.Status != StatusNA {
					t.Fatalf("CONTROL: %s, euid %d, %v: %+v", tc.name, euid, c.wrote, row)
				}
			}
		}
	}
}

// ZFU1-2: with a host line zsh stops at above the block an earlier apply
// wrote (return 0 with a CR, which sch does not take), no zsh reads the
// block; the rows said it was "in force for every zsh that reads the file".
// They now say how many lines of the host's zsh runs first. CONTROL: on
// 92a98a7 both rows say "in force for every zsh that reads the file".
func TestZFU1_2VerifyAHostLineAboveTheBlock(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	withZshenvLayer(t, true)
	plant := func(tr *testfs.Tree) { tr.File("/etc/zshenv", "return 0 # host\r\n"+zshenvWithBlock, 0, 0, 0o644) }
	for _, euid := range []int{1000, 0} {
		name := "env layer propagation"
		if euid == 0 {
			name = "env layer zshenv block"
		}
		env := map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "true", "GOTOOLCHAIN": "local"}
		row := findRow(t, zsh2Run(t, euid, true, env, plant), name)
		if row.Status != StatusGAP || strings.Contains(row.Detail, "in force for every zsh") ||
			!strings.Contains(row.Detail, "below 1 line(s) of the host's that zsh runs first: it is in force only for a zsh that reads the file and that those lines let through to it") {
			t.Fatalf("euid %d: %+v", euid, row)
		}
	}
}

// ZFU1-7: a file whose mode lets every account read it, denied to this one
// all the same (an ACL), was blamed on its mode ("a mode every account may
// read (0644) does"). It now says an ACL or another access policy denies it.
// CONTROL: a 0600 file keeps the mode's words.
func TestZFU1_7AnACLNotTheMode(t *testing.T) {
	deny := &safefs.Error{Path: "/etc/zshenv", Reason: "cannot be opened", Err: unix.EACCES}
	why, again := zshenvSeen{readErr: deny, mode: 0o644, wrote: true}.why()
	if again || !strings.Contains(why, "though its mode (0644) lets every account read it: an ACL or another access policy denies it") ||
		strings.Contains(why, "a mode every account may read (0644) does") || strings.Contains(why, "earlier apply") {
		t.Fatalf("0644 denied: %q", why)
	}
	why, _ = zshenvSeen{readErr: deny, mode: 0o600}.why()
	if !strings.Contains(why, "this account cannot read /etc/zshenv (mode 0600)") || strings.Contains(why, "ACL") {
		t.Fatalf("CONTROL: 0600: %q", why)
	}
}

// Decision 48's question asked of the other tools: these four, in the
// caller's environment, each let an exact pin younger than the gate install
// (MEASURED, survey: uv 0.13.15, Poetry 2.5.3, yarn 4.19.0), and verify,
// which runs each tool with a clean environment, never looked at them. Each
// is now named on the redirect row, its value never printed; an empty one is
// not. CONTROL: on 92a98a7 no row names any of them.
func TestD48_OtherToolsSessionSwitches(t *testing.T) {
	for _, k := range []string{"UV_NO_CONFIG", "POETRY_SOLVER_MIN_RELEASE_AGE_EXCLUDE", "POETRY_SOLVER_MIN_RELEASE_AGE_EXCLUDE_SOURCE", "YARN_NPM_PREAPPROVED_PACKAGES"} {
		_, redirect, _ := zfu2Pnpm(t, "12.29.0", zfu2Str("true"), map[string]string{k: "value-never-printed"})
		if redirect.Status != StatusWEAK || !strings.Contains(redirect.Detail, k) || strings.Contains(redirect.Detail, "value-never-printed") {
			t.Errorf("%s: %+v", k, redirect)
		}
		if _, redirect, _ := zfu2Pnpm(t, "12.29.0", zfu2Str("true"), map[string]string{k: " "}); redirect.Status != "" {
			t.Errorf("CONTROL: %s empty: %+v", k, redirect)
		}
	}
}

// Decision 50: the env layer exports pnpm_config_minimum_release_age_strict=
// true, a protective variable, ordered (true is the strict end): a session
// value other than the word true (false, 0, empty, TRUE, which pnpm 11.0.0 to
// 11.0.3 and 12.0.0 to 12.2.1 read as off) counts against the propagation
// row, named, on both platforms, and so does its absence; the layer's own
// value is OK. CONTROL: on f3a37b0 the layer has no such variable.
func TestD50_PnpmStrictIsProtective(t *testing.T) {
	testfs.NotOnWindows(t, "sch prints no line for a shell of Unix on Windows")
	testfs.RequireRoot(t)
	profile, zshenv, want := d45Values(t, func(*render.Settings) {})
	if want[pnpmStrictEnv] != "true" {
		t.Fatalf("the layer's %s is %q", pnpmStrictEnv, want[pnpmStrictEnv])
	}
	for _, zsh := range []bool{false, true} {
		for _, v := range []string{"false", "0", "", "TRUE"} {
			row := d45Run(t, zsh, profile, zshenv, want, d45Case{pnpmStrictEnv, v})
			if row.Status != StatusWEAK || !strings.Contains(row.Detail, "1 set to a value other than the env layer's ("+pnpmStrictEnv+")") {
				t.Fatalf("zsh %v: %q: %+v", zsh, v, row)
			}
		}
		unset := maps.Clone(want)
		delete(unset, pnpmStrictEnv)
		if row := d45Run(t, zsh, profile, zshenv, unset); row.Status != StatusWEAK || !strings.Contains(row.Detail, "(missing: "+pnpmStrictEnv+")") {
			t.Fatalf("zsh %v: unset: %+v", zsh, row)
		}
		if row := d45Run(t, zsh, profile, zshenv, want); row.Status != StatusOK {
			t.Fatalf("CONTROL: zsh %v: the layer's values: %+v", zsh, row)
		}
	}
}
