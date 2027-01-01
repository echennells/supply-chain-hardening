package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

type goldenCase struct {
	Name     string            `json:"name"`
	Vars     map[string]any    `json:"vars"`
	Epoch    int64             `json:"epoch"`
	NpmProbe []string          `json:"npm_probe"`
	Yarn     string            `json:"yarn"`
	Bun      string            `json:"bun"`
	Composer string            `json:"composer"`
	Values   map[string]string `json:"values"`
	Files    map[string]string `json:"files"`
	// Refused: the role's assert task that refused the case (v2 wrote none
	// of these files).
	Refused string `json:"refused"`
	// DoublyExempt: pnpm_doubly_exempt, the packages v2 warns about under
	// pnpm_allowlist_conflict_action=warn, sorted (v2's order is not stable).
	DoublyExempt []string `json:"doubly_exempt"`
}

// stricterThanV2: the cases v2 renders and Render refuses, on purpose. Each is
// a DECISION FOR ERIC.
var stricterThanV2 = map[string]string{
	"h8761": "release_age_hours above 8760 (v2 has no upper bound)",
	"pnpm-exclude-final-newline": "a pnpm package name ending in a newline (v2's assert, Python's re.match, " +
		"lets it through: $ matches before a final newline; v2 writes the break inside the quoted YAML, read as \"name \")",
	"uvZ-nl":          "uv_exclude_newer ending in a newline (v2's assert uses Python $, so v2 writes invalid TOML)",
	"pip-nl":          "pip_uploaded_prior_to ending in a newline (v2's assert uses Python $, and v2's pip.conf is valid)",
	"uvdate-nl-nopip": "uv_exclude_newer date ending in a newline with pip_age_gate off (v2's assert uses Python $, so v2 writes invalid TOML)",
}

func loadManifest(t *testing.T) []goldenCase {
	t.Helper()
	b, err := os.ReadFile("testdata/v2/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Cases []goldenCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m.Cases
}

func ptr[T any](v T) *T { return &v }

// apply sets a role variable, by its v2 name, as the case's include
// parameters set it.
func apply(t *testing.T, s *Settings, name string, v any) {
	t.Helper()
	b := func() bool { return v.(bool) }
	str := func() string { return v.(string) }
	list := func() []string {
		var out []string
		for _, x := range v.([]any) {
			out = append(out, x.(string))
		}
		return out
	}
	switch name {
	case "release_age_hours":
		s.ReleaseAgeHours = int(v.(float64))
	case "agent_host":
		s.AgentHost = b()
		// In v2 python_safe_path followed agent_host. Here it is off unless it is
		// asked for (Settings.pythonSafePath), so v2's files are compared with it on.
		if s.PythonSafePath == nil {
			s.PythonSafePath = ptr(b())
		}
	case "npm_ignore_scripts":
		s.NpmIgnoreScripts = b()
	case "npm_audit":
		s.NpmAudit = b()
	case "npm_save_exact":
		s.NpmSaveExact = b()
	case "npm_fund":
		s.NpmFund = b()
	case "npm_update_notifier":
		s.NpmUpdateNotifier = b()
	case "pnpm_minimum_release_age_strict":
		s.PnpmMinReleaseAgeStrict = b()
	case "pnpm_verify_store_integrity":
		s.PnpmVerifyStoreIntegrity = b()
	case "pnpm_prefer_frozen_lockfile":
		s.PnpmPreferFrozenLockfile = ptr(b())
	case "pnpm_minimum_release_age_exclude":
		s.PnpmMinReleaseAgeExclude = list()
	case "pnpm_built_dependencies":
		s.PnpmBuiltDependencies = list()
	case "pnpm_allowlist_conflict_action":
		s.PnpmAllowlistConflictAction = str()
	case "bun_exact":
		s.BunExact = b()
	case "bun_ignore_scripts":
		s.BunIgnoreScripts = b()
	case "bun_frozen_lockfile", "composer_audit_block_abandoned":
		_ = b() // v3 has no such setting: notWritten takes v2's line out
	case "bun_save_text_lockfile":
		s.BunSaveTextLockfile = b()
	case "bun_auto":
		s.BunAuto = str()
	case "bun_security_scanner":
		s.BunSecurityScanner = str()
	case "yarn_enable_scripts":
		s.YarnEnableScripts = b()
	case "yarn_enable_immutable_installs":
		s.YarnEnableImmutableInstalls = b()
	case "yarn_enable_immutable_cache":
		s.YarnEnableImmutableCache = b()
	case "yarn_enable_hardened_mode":
		s.YarnEnableHardenedMode = b()
	case "yarn_checksum_behavior":
		s.YarnChecksumBehavior = str()
	case "yarn_unsafe_http_whitelist":
		s.YarnUnsafeHTTPWhitelist = list()
	case "pip_only_binary":
		s.PipOnlyBinary = b()
	case "pip_disable_version_check":
		s.PipDisableVersionCheck = b()
	case "pip_age_gate":
		s.PipAgeGate = b()
	case "pip_uploaded_prior_to":
		s.PipUploadedPriorTo = str()
	case "python_dont_write_bytecode":
		s.PythonDontWriteBytecode = b()
	case "python_safe_path":
		s.PythonSafePath = ptr(b())
	case "uv_no_build":
		s.UVNoBuild = b()
	case "uv_exclude_newer_env":
		s.UVExcludeNewerEnv = ptr(b())
	case "uv_exclude_newer":
		s.UVExcludeNewer = str()
	case "uv_index_strategy":
		s.UVIndexStrategy = str()
	case "uv_allow_insecure_host":
		s.UVAllowInsecureHost = list()
	case "go_sumdb":
		s.GoSumDB = str()
	case "go_proxy":
		s.GoProxy = str()
	case "go_private":
		s.GoPrivate = str()
	case "go_noproxy":
		s.GoNoProxy = str()
	case "go_insecure":
		s.GoInsecure = str()
	case "go_nosumdb":
		s.GoNoSumDB = str()
	case "goflags_mod":
		s.GoFlagsMod = str()
	case "composer_audit_abandoned":
		s.ComposerAuditAbandoned = str()
	case "composer_audit_block_insecure":
		s.ComposerAuditBlockInsecure = b()
	case "composer_allow_plugins":
		s.ComposerAllowPlugins = b()
	case "cargo_cooldown_violation_action":
		s.CargoCooldownViolationAction = str()
	case "cargo_install_root":
		s.CargoInstallRoot = str()
	case "cargo_cooldown_allow_exact":
		for _, x := range v.([]any) {
			m := x.(map[string]any)
			s.CargoCooldownAllowExact = append(s.CargoCooldownAllowExact, CrateVersion{m["crate"].(string), m["version"].(string)})
		}
	case "podman_allowed_registries":
		s.PodmanAllowedRegistries = list()
	default:
		t.Fatalf("case sets %s, which Settings does not have", name)
	}
}

func version(t *testing.T, s string) *policy.Version {
	if s == "" {
		return nil
	}
	v, err := policy.ParseVersion(s)
	if err != nil {
		t.Fatal(err)
	}
	return &v
}

func caseInputs(t *testing.T, c goldenCase) (Settings, Facts) {
	s := Defaults()
	names := make([]string, 0, len(c.Vars))
	for k := range c.Vars {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		apply(t, &s, k, c.Vars[k])
	}
	f := Facts{Now: time.Unix(c.Epoch, 0), NpmVersions: policy.NpmVersionsFromProbe(c.NpmProbe),
		Yarn: version(t, c.Yarn), Bun: version(t, c.Bun), Composer: version(t, c.Composer)}
	return s, f
}

// withDayMinimum changes only the historical day settings and their
// checksums. Hours, timestamps, minutes and seconds must stay byte-identical.
func withDayMinimum(key string, data []byte, h int) []byte {
	if h < 24 || h%24 == 0 {
		return data
	}
	old, next := itoa(h/24), itoa(h/24+1)
	text := string(data)
	for _, format := range []string{
		"min-release-age=%s\n", "min-release-age = %s\n", "BUNDLE_COOLDOWN: \"%s\"\n",
		"NPM_CONFIG_MIN_RELEASE_AGE=%s\n", "BUNDLE_COOLDOWN=%s\n", "POETRY_SOLVER_MIN_RELEASE_AGE=%s\n",
		"--minimum-dependency-age=P%sD'",
	} {
		text = strings.ReplaceAll(text, fmt.Sprintf(format, old), fmt.Sprintf(format, next))
	}
	if key == "user-npmrc-new" || key == UserPrefix+"bundler" || key == UserPrefix+"npm-global" {
		sum := func(s string) string {
			_, body, _ := strings.Cut(s, "\n")
			if key == "user-npmrc-new" {
				body = strings.TrimSuffix(body, npmrc.End+"\n")
			} else if key == UserPrefix+"bundler" {
				// Bundler's marker is on line two after the YAML document start.
				_, body, _ = strings.Cut(body, "\n")
				body = "---\n" + body
			}
			return selfcheck.Sum("sha256", []byte(body))
		}
		text = strings.Replace(text, sum(string(data)), sum(text), 1)
	}
	return []byte(text)
}

// Every file of every case, byte for byte as v2 rendered it with ansible-core
// (testdata/v2/manifest.json and blobs/, from tests/v2golden/generate.py),
// with v3 additions, the settings v3 leaves out (notWritten) and the whole-day
// minimum, and no file Render makes that v2 did not, or the other way round. ~/.npmrc's
// merge into an empty file is package npmrc's, checked here on these settings.
func TestRenderMatchesV2(t *testing.T) {
	cases := loadManifest(t)
	if len(cases) < 100 {
		t.Fatalf("only %d cases", len(cases))
	}
	compared, distinct, refused, stricter := 0, map[string]bool{}, 0, 0
	left, wrote := map[string]int{}, map[string]int{}
	for _, c := range cases {
		s, f := caseInputs(t, c)
		files, err := Render(s, f)
		if why, ok := stricterThanV2[c.Name]; ok {
			if err == nil || c.Refused != "" {
				t.Errorf("%s: v2 refused %q, Render %v; listed as stricter than v2: %s", c.Name, c.Refused, err, why)
			}
			stricter++
			continue
		}
		if c.Refused != "" {
			if err == nil {
				t.Errorf("%s: rendered; v2 refused it (%s)", c.Name, c.Refused)
			}
			refused++
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if d := DoublyExempt(s); strings.Join(d, ",") != strings.Join(c.DoublyExempt, ",") {
			t.Errorf("%s: DoublyExempt %q, v2 %q", c.Name, d, c.DoublyExempt)
		}
		got := map[string][]byte{}
		for _, fl := range files {
			got[fl.Name] = fl.Data
		}
		for key, blob := range c.Files {
			want, err := os.ReadFile("testdata/v2/blobs/" + blob)
			if err != nil {
				t.Fatal(err)
			}
			want = withoutDailyBreakers(t, c, s, f, key, withV3Additions(t, key, want), left)
			want = withDayMinimum(key, want, s.ReleaseAgeHours)
			wrote[key]++
			if key == "user-npmrc-new" {
				r, err := npmrc.Merge(nil, false, got[NpmrcSettings])
				if err != nil || !bytes.Equal(r.Content, want) {
					t.Errorf("%s %s: %v\n got %q\nwant %q", c.Name, key, err, r.Content, want)
				}
				compared++
				distinct[blob] = true
				continue
			}
			g, ok := got[key]
			if !ok {
				t.Errorf("%s: v2 wrote %s, Render did not", c.Name, key)
				continue
			}
			if !bytes.Equal(g, want) {
				t.Errorf("%s %s:\n%s", c.Name, key, firstDiff(g, want))
			}
			compared++
			distinct[blob] = true
		}
		for name := range got {
			// sch's block in /etc/zshenv (decision 33) is v3's: v2 wrote no
			// shell file on macOS. Its variables are the profile.d script's
			// (root's TestZshenvBlockMatchesProfile).
			if _, ok := c.Files[name]; !ok && name != ZshenvBlock {
				t.Errorf("%s: Render made %s, which v2's matrix does not have", c.Name, name)
			}
		}
	}
	// CONTROL: v2 wrote its frozen settings in every file of theirs, and
	// block-abandoned in some of Composer's and not in others.
	if left["BUNDLE_FROZEN"] != wrote[UserPrefix+"bundler"] || left["frozenLockfile"] != wrote[UserPrefix+"bun"] || left["mirrorOf *"] != wrote[UserPrefix+"maven"] ||
		left["block-abandoned"] == 0 || left["block-abandoned"] >= wrote[UserPrefix+"composer"] {
		t.Errorf("settings left out %v, of files %v", left, wrote)
	}
	// CONTROL: the matrix reaches the role's refusals and the stricter cases
	if refused < 10 || stricter != len(stricterThanV2) {
		t.Errorf("%d refused, %d stricter than v2", refused, stricter)
	}
	t.Logf("%d cases (%d refused as v2 refuses them, %d refused where v2 renders), %d files compared (%d distinct), settings left out %v",
		len(cases), refused, stricter, compared, len(distinct), left)
}

// The derived values the cases recorded (defaults/main.yml's), as Render's
// inputs give them.
func TestDerivedValuesMatchV2(t *testing.T) {
	for _, c := range loadManifest(t) {
		if _, ok := stricterThanV2[c.Name]; ok || c.Refused != "" {
			continue
		}
		s, f := caseInputs(t, c)
		d, err := s.derive(f)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		py := func(b bool) string {
			if b {
				return "True"
			}
			return "False"
		}
		got := map[string]string{
			"sch_uv_cutoff": d.cut.UV, "sch_pip_cutoff": d.cut.Pip, "sch_uv_env_cutoff": d.cut.UVEnv,
			"sch_npm_writes_min_release_age": py(d.npmAge), "sch_npm_writes_allow_git": py(d.npmAllowGit),
			"sch_pnpm_exclude_json":            d.pnpmExcludes,
			"npm_minimum_release_age_days":     itoa(policy.NpmMinReleaseAgeDays(d.h)),
			"pnpm_minimum_release_age_minutes": itoa(policy.PnpmMinReleaseAgeMinutes(d.h)),
			"bun_minimum_release_age_seconds":  itoa(policy.BunMinReleaseAgeSeconds(d.h)),
			"composer_cooldown_seconds":        itoa(policy.ComposerCooldownSeconds(d.h)),
			"bundler_cooldown_days":            itoa(policy.BundlerCooldownDays(d.h)),
			"poetry_min_release_age_days":      itoa(policy.PoetryMinReleaseAgeDays(d.h)),
			"yarn_minimal_age_gate":            itoa(policy.YarnMinimalAgeGate(d.h)),
			"deno_minimum_dependency_age":      policy.DenoMinimumDependencyAge(d.h),
		}
		for k, want := range c.Values {
			switch k {
			case "npm_minimum_release_age_days", "bundler_cooldown_days", "poetry_min_release_age_days":
				want = itoa((d.h + 23) / 24)
			case "deno_minimum_dependency_age":
				want = "P" + itoa((d.h+23)/24) + "D"
			}
			if got[k] != want {
				t.Errorf("%s %s: got %q, want %q", c.Name, k, got[k], want)
			}
		}
		if len(c.Values) != len(got) {
			t.Errorf("%s: v2 recorded %d values, the test knows %d", c.Name, len(c.Values), len(got))
		}
	}
}

func firstDiff(got, want []byte) string {
	i := 0
	for i < len(got) && i < len(want) && got[i] == want[i] {
		i++
	}
	lo := max(0, i-80)
	return fmt.Sprintf("first difference at byte %d:\n got ...%q\nwant ...%q", i, got[lo:min(len(got), i+80)], want[lo:min(len(want), i+80)])
}

// validation: for every string and []string field of Settings, a value just
// inside what Render takes and one just outside it, and the v2 variable the
// refusal names; or, in notCharset, why the field has no charset of its own.
var validation = map[string]struct {
	v2        string
	good, bad any
}{
	"PnpmMinReleaseAgeExclude":        {"pnpm_minimum_release_age_exclude", []string{"@types/node"}, []string{"@acme/*"}},
	"PnpmBuiltDependencies":           {"pnpm_built_dependencies", []string{"@swc/core"}, []string{"@swc/core\n"}},
	"PnpmAllowlistConflictAction":     {"pnpm_allowlist_conflict_action", "warn", "Fail"},
	"BunAuto":                         {"bun_auto", "fallback", "fall_back"},
	"BunSecurityScanner":              {"bun_security_scanner", "@socketsecurity/bun-security-scanner", "@socketsecurity/bun security scanner"},
	"YarnChecksumBehavior":            {"yarn_checksum_behavior", "ignore", "Ignore"},
	"YarnUnsafeHTTPWhitelist":         {"yarn_unsafe_http_whitelist", []string{"*.corp.example"}, []string{"*.corp.example/"}},
	"UVExcludeNewer":                  {"uv_exclude_newer", "2026-10-19T00:00:00Z", "2026-10-19T00:00:00"},
	"UVIndexStrategy":                 {"uv_index_strategy", "unsafe-best-match", "unsafe_best_match"},
	"UVAllowInsecureHost":             {"uv_allow_insecure_host", []string{"localhost:8080"}, []string{"localhost:8080/"}},
	"PipUploadedPriorTo":              {"pip_uploaded_prior_to", "2026-09-01T00:00:00Z", "2026-09-01T00:00:00+00:00"},
	"GoSumDB":                         {"go_sumdb", "off", "of f"},
	"GoProxy":                         {"go_proxy", "https://goproxy.corp.example|direct", "https://goproxy.corp.example|direct'"},
	"GoPrivate":                       {"go_private", "*.corp.example,github.com/acme", "*.corp.example;github.com/acme"},
	"GoNoProxy":                       {"go_noproxy", "github.com/acme", "github.com/$acme"},
	"GoInsecure":                      {"go_insecure", "git.corp.example", "git.corp.example\\"},
	"GoNoSumDB":                       {"go_nosumdb", "example.com", "example.com`"},
	"GoFlagsMod":                      {"goflags_mod", "readonly", "readonly\""},
	"ComposerAuditAbandoned":          {"composer_audit_abandoned", "report", "Report"},
	"CargoCooldownViolationAction":    {"cargo_cooldown_violation_action", "fallback", "fall back"},
	"CargoInstallRoot":                {"cargo_install_root", "/opt/cargo", "opt/cargo"},
	"PodmanAllowedRegistries":         {"podman_allowed_registries", []string{"ghcr.io/acme"}, []string{"ghcr.io//acme"}},
	"CargoCooldownAllowExact.Crate":   {"cargo_cooldown_allow_exact crate", "serde", "serde!"},
	"CargoCooldownAllowExact.Version": {"cargo_cooldown_allow_exact version", "1.0.219", "1.0 219"},
}

// set puts v in Settings' field name (a path "Field" or "Field.Sub" into a
// one-element slice of structs).
func set(t *testing.T, s *Settings, name string, v any) {
	t.Helper()
	top, sub, _ := strings.Cut(name, ".")
	f := reflect.ValueOf(s).Elem().FieldByName(top)
	if !f.IsValid() {
		t.Fatalf("Settings has no %s", top)
	}
	if sub != "" {
		e := reflect.New(f.Type().Elem()).Elem()
		for i := 0; i < e.NumField(); i++ {
			e.Field(i).SetString("x")
		}
		e.FieldByName(sub).Set(reflect.ValueOf(v))
		f.Set(reflect.Append(reflect.MakeSlice(f.Type(), 0, 1), e))
		return
	}
	f.Set(reflect.ValueOf(v))
}

// Every string and []string field of Settings (and of its slices of structs)
// is refused just outside the characters or words Render takes, naming the v2
// variable and not the value, and taken just inside (the control). So
// deleting any one check fails this test. The window and the cutoffs are
// policy's: TestValidateRanges.
func TestValidateRefuses(t *testing.T) {
	now := Facts{Now: time.Unix(1796301296, 0)}
	seen := map[string]bool{}
	st := reflect.TypeOf(Settings{})
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		switch {
		case f.Type.Kind() == reflect.String, f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.String:
			seen[f.Name] = true
		case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct:
			for j := 0; j < f.Type.Elem().NumField(); j++ {
				seen[f.Name+"."+f.Type.Elem().Field(j).Name] = true
			}
		}
	}
	for name := range seen {
		if _, ok := validation[name]; !ok {
			t.Errorf("Settings.%s takes text, and the test has no value outside what Render takes for it", name)
		}
	}
	for name, c := range validation {
		if !seen[name] {
			t.Errorf("validation names %s, which is not a text field of Settings", name)
		}
		s := Defaults()
		set(t, &s, name, c.good)
		if _, err := Render(s, now); err != nil {
			t.Errorf("%s: %q refused: %v", name, c.good, err)
		}
		checkBad := func(val any) {
			t.Helper()
			s := Defaults()
			set(t, &s, name, val)
			_, err := Render(s, now)
			switch {
			case err == nil:
				t.Errorf("%s: %q accepted", name, val)
			case !strings.Contains(err.Error(), c.v2):
				t.Errorf("%s: the refusal does not name %s: %v", name, c.v2, err)
			case strings.Contains(err.Error(), fmt.Sprint(val)) || strings.Contains(err.Error(), strings.Trim(fmt.Sprint(val), "[]")):
				t.Errorf("%s: the refusal carries the value: %v", name, err)
			}
		}
		checkBad(c.bad)
		// S3C1R2-3 & S3C1R3-3: every text field must also refuse structural
		// characters (\n, \r, ', ", space, #, ;, $, `) attached to a valid
		// value, so weakening a regex charset or adding (?m) fails this test.
		inject := func(g string) []string {
			return []string{g + "\n" + g, g + "\n", g + "\r", g + "'", g + "\"", g + " ", g + "#", g + ";", g + "$", g + "`"}
		}
		switch g := c.good.(type) {
		case string:
			for _, bad := range inject(g) {
				checkBad(bad)
			}
		case []string:
			for _, bad := range inject(g[0]) {
				checkBad([]string{bad})
			}
		}
	}
	if _, err := Render(Defaults(), now); err != nil {
		t.Fatal(err)
	}
}

// The window: 1 to 8760 hours (v2 has no upper bound: DECISION FOR ERIC).
func TestValidateRanges(t *testing.T) {
	now := Facts{Now: time.Unix(1796301296, 0)}
	for h, ok := range map[int]bool{0: false, -1: false, 1: true, 8760: true, 8761: false} {
		s := Defaults()
		s.ReleaseAgeHours = h
		if _, err := Render(s, now); (err == nil) != ok {
			t.Errorf("release_age_hours %d: %v", h, err)
		}
	}
}

// tasks/pnpm.yml:43-88: a package on both pnpm lists is refused by default
// ("fail", also the zero value); "warn" renders, and DoublyExempt names the
// packages, once each, sorted (v2's order is not stable, see DoublyExempt);
// lists with nothing in common render under either (the control).
func TestPnpmAllowlistConflict(t *testing.T) {
	now := Facts{Now: time.Unix(1796301296, 0)}
	both := Defaults()
	both.PnpmBuiltDependencies = []string{"esbuild", "@swc/core", "esbuild", "sharp"}
	both.PnpmMinReleaseAgeExclude = []string{"sharp", "left-pad", "esbuild"}
	for _, action := range []string{"", "fail"} {
		s := both
		s.PnpmAllowlistConflictAction = action
		_, err := Render(s, now)
		if err == nil || !strings.Contains(err.Error(), "esbuild, sharp on both") {
			t.Errorf("action %q: %v", action, err)
		}
	}
	s := both
	s.PnpmAllowlistConflictAction = "warn"
	if _, err := Render(s, now); err != nil {
		t.Errorf("warn: %v", err)
	}
	if d := DoublyExempt(s); strings.Join(d, ",") != "esbuild,sharp" {
		t.Errorf("DoublyExempt %q", d)
	}
	s.PnpmBuiltDependencies = []string{"sharp", "esbuild", "sharp"}
	if d := DoublyExempt(s); strings.Join(d, ",") != "esbuild,sharp" {
		t.Errorf("DoublyExempt %q, want it sorted", d)
	}
	// CONTROL: disjoint lists
	for _, action := range []string{"", "fail", "warn"} {
		s := Defaults()
		s.PnpmBuiltDependencies = []string{"esbuild"}
		s.PnpmMinReleaseAgeExclude = []string{"left-pad"}
		s.PnpmAllowlistConflictAction = action
		if _, err := Render(s, now); err != nil || len(DoublyExempt(s)) != 0 {
			t.Errorf("disjoint, action %q: %v %q", action, err, DoublyExempt(s))
		}
	}
}

func fileOf(t *testing.T, fs []File, name string) string {
	t.Helper()
	for _, f := range fs {
		if f.Name == name {
			return string(f.Data)
		}
	}
	t.Fatalf("no %s", name)
	return ""
}

// The Decisions switch to action/harden.sh's behaviour where it differs from
// the role's; their zero value is what TestRenderMatchesV2 holds to the
// goldens.
func TestDecisions(t *testing.T) {
	now := Facts{Now: time.Date(2026, 12, 3, 20, 31, 7, 0, time.UTC)}
	role, err := Render(Defaults(), now)
	if err != nil {
		t.Fatal(err)
	}
	s := Defaults()
	s.Decisions = Decisions{CutoffPrecision: policy.CutoffToTheSecond, PnpmRCBlockExoticSubdeps: true}
	alt, err := Render(s, now)
	if err != nil {
		t.Fatal(err)
	}

	// action/harden.sh:3037: to the second, in uv.toml and pip.conf alike
	for _, n := range []string{EtcUVToml, UserPrefix + string(selfcheck.UV)} {
		if !strings.Contains(fileOf(t, alt, n), `exclude-newer = "2026-12-01T20:31:07Z"`) ||
			!strings.Contains(fileOf(t, role, n), `exclude-newer = "2026-12-01T00:00:00Z"`) {
			t.Errorf("%s: cutoff precision not applied", n)
		}
	}
	if !strings.Contains(fileOf(t, alt, EtcPipConf), "uploaded-prior-to = 2026-12-01T20:31:07Z") {
		t.Error("pip.conf: cutoff precision not applied")
	}

	// action/harden.sh:3742: the line replaces the role's note that it is not
	// written; nothing else in the file changes
	rc, roleRC := fileOf(t, alt, UserPrefix+string(selfcheck.PnpmRC)), fileOf(t, role, UserPrefix+string(selfcheck.PnpmRC))
	if strings.Count(rc, "\nblock-exotic-subdeps=true\n") != 1 || strings.Contains(rc, "is NOT emitted here") {
		t.Errorf("pnpm rc:\n%s", rc)
	}
	if strings.Contains(roleRC, "block-exotic-subdeps=true\n") {
		t.Error("the role's rc sets block-exotic-subdeps")
	}
	if c := selfcheck.Classify(selfcheck.PnpmRC, []byte(rc)); c != selfcheck.Ours {
		t.Errorf("the rc it writes is %s", c)
	}
	if !strings.HasPrefix(rc, "; Managed by ansible-supply-chain-security; self-check sha256:") ||
		!strings.Contains(rc, "minimum-release-age-strict=true\nblock-exotic-subdeps=true\n; Store integrity") {
		t.Errorf("pnpm rc layout:\n%s", rc)
	}
}

// Yarn 2 refuses a key that it does not know, so it gets a file without the wait.
func TestYarn2(t *testing.T) {
	for v, want := range map[string]bool{"2.4.3": false, "3.0.0": true, "4.19.0": true, "": true} {
		f := Facts{Now: time.Unix(1796301296, 0)}
		if v != "" {
			f.Yarn = version(t, v)
		}
		w, s := &writer{}, Defaults()
		d, err := s.derive(f)
		if err != nil {
			t.Fatal(err)
		}
		yarnrc(w, s, d, f)
		text := string(w.bytes())
		if got := strings.Contains(text, "\nnpmMinimalAgeGate: "); got != want || !strings.Contains(text, "\nenableScripts: false\n") {
			t.Errorf("yarn %q: %v\n%s", v, got, text)
		}
	}
}
