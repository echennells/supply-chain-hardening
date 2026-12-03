package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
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
	// pnpm_allowlist_conflict_action=warn.
	DoublyExempt []string `json:"doubly_exempt"`
}

// stricterThanV2: the cases v2 renders and Render refuses, on purpose. Each is
// a DECISION FOR ERIC.
var stricterThanV2 = map[string]string{
	"h8761": "release_age_hours above 8760 (v2 has no upper bound)",
	"pnpm-exclude-final-newline": "a pnpm package name ending in a newline (v2's assert, Python's re.match, " +
		"lets it through: $ matches before a final newline; v2 then writes a blank line after it)",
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
	case "bun_frozen_lockfile":
		s.BunFrozenLockfile = b()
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
	case "composer_audit_block_abandoned":
		s.ComposerAuditBlockAbandoned = b()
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

// Every file of every case, byte for byte as v2 rendered it with ansible-core
// (testdata/v2/manifest.json and blobs/, from tests/v2golden/generate.py), and
// no file Render makes that v2 did not, or the other way round. ~/.npmrc's
// merge into an empty file is package npmrc's, checked here on these settings.
func TestRenderMatchesV2(t *testing.T) {
	cases := loadManifest(t)
	if len(cases) < 100 {
		t.Fatalf("only %d cases", len(cases))
	}
	compared, distinct, refused, stricter := 0, map[string]bool{}, 0, 0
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
			if _, ok := c.Files[name]; !ok {
				t.Errorf("%s: Render made %s, which v2's matrix does not have", c.Name, name)
			}
		}
	}
	// CONTROL: the matrix reaches the role's refusals and the stricter cases
	if refused < 10 || stricter != len(stricterThanV2) {
		t.Errorf("%d refused, %d stricter than v2", refused, stricter)
	}
	t.Logf("%d cases (%d refused as v2 refuses them, %d refused where v2 renders), %d files compared (%d distinct)",
		len(cases), refused, stricter, compared, len(distinct))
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
			if got[k] != want {
				t.Errorf("%s %s: got %q, v2 %q", c.Name, k, got[k], want)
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

// A tunable that would change a file's structure is refused, naming the
// variable and not the value.
func TestValidateRefuses(t *testing.T) {
	now := Facts{Now: time.Unix(1796301296, 0)}
	for name, mod := range map[string]func(*Settings){
		"pnpm":     func(s *Settings) { s.PnpmMinReleaseAgeExclude = []string{`x"\n- y`} },
		"yarn":     func(s *Settings) { s.YarnUnsafeHTTPWhitelist = []string{"a b"} },
		"go":       func(s *Settings) { s.GoProxy = "https://x' ; rm -rf ~ ; '" },
		"podman":   func(s *Settings) { s.PodmanAllowedRegistries = []string{`docker.io": [{}], "x`} },
		"cargo":    func(s *Settings) { s.CargoInstallRoot = "relative/path" },
		"crate":    func(s *Settings) { s.CargoCooldownAllowExact = []CrateVersion{{"serde\"", "1"}} },
		"scanner":  func(s *Settings) { s.BunSecurityScanner = "x\ny" },
		"hours":    func(s *Settings) { s.ReleaseAgeHours = 0 },
		"uvpin":    func(s *Settings) { s.UVExcludeNewer = "yesterday" },
		"strategy": func(s *Settings) { s.UVIndexStrategy = "First" },
	} {
		s := Defaults()
		mod(&s)
		_, err := Render(s, now)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "rm -rf") || strings.Contains(err.Error(), "serde\"") {
			t.Errorf("%s: the error carries the value: %v", name, err)
		}
	}
	if _, err := Render(Defaults(), now); err != nil {
		t.Fatal(err)
	}
}

// tasks/pnpm.yml:43-88: a package on both pnpm lists is refused by default
// ("fail", also the zero value); "warn" renders, and DoublyExempt names the
// packages, once each, in pnpm_built_dependencies' order; lists with nothing
// in common render under either (the control).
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
