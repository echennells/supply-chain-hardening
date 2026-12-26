package policy

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"
)

// goldenMeta is the generator's record of what produced a golden file.
type goldenMeta struct {
	Generator string `json:"generator"`
	Ansible   string `json:"ansible"`
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// Keep v2's measurements for every window. For a partial day, use the
// next whole day's reference for just the four day-based settings.
func TestDerivedValuesMatchV2ForEveryWindow(t *testing.T) {
	var g struct {
		Meta  goldenMeta          `json:"meta"`
		Names []string            `json:"names"`
		Hours map[string][]string `json:"hours"`
	}
	readJSON(t, "testdata/v2/derived.json", &g)
	want := []string{"npm_minimum_release_age_days", "pnpm_minimum_release_age_minutes",
		"bun_minimum_release_age_seconds", "composer_cooldown_seconds", "bundler_cooldown_days",
		"poetry_min_release_age_days", "yarn_minimal_age_gate", "deno_minimum_dependency_age"}
	if len(g.Names) != len(want) {
		t.Fatalf("golden names %v", g.Names)
	}
	for i := range want {
		if g.Names[i] != want[i] {
			t.Fatalf("golden names %v", g.Names)
		}
	}
	if len(g.Hours) != MaxHours {
		t.Fatalf("golden has %d windows, want %d (CONTROL: every window measured)", len(g.Hours), MaxHours)
	}
	bad := 0
	for h := MinHours; h <= MaxHours; h++ {
		row, ok := g.Hours[strconv.Itoa(h)]
		if !ok {
			t.Fatalf("window %d missing from golden", h)
		}
		got := []string{
			strconv.Itoa(NpmMinReleaseAgeDays(h)), strconv.Itoa(PnpmMinReleaseAgeMinutes(h)),
			strconv.Itoa(BunMinReleaseAgeSeconds(h)), strconv.Itoa(ComposerCooldownSeconds(h)),
			strconv.Itoa(BundlerCooldownDays(h)), strconv.Itoa(PoetryMinReleaseAgeDays(h)),
			strconv.Itoa(YarnMinimalAgeGate(h)), DenoMinimumDependencyAge(h),
		}
		dayRow := g.Hours[strconv.Itoa((h+23)/24*24)]
		for i, name := range want {
			expected := row[i]
			switch name {
			case "npm_minimum_release_age_days", "bundler_cooldown_days", "poetry_min_release_age_days", "deno_minimum_dependency_age":
				expected = dayRow[i]
			}
			if got[i] != expected {
				bad++
				if bad < 20 {
					t.Errorf("h=%d %s: got %q, want %q", h, name, got[i], expected)
				}
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d derived values differ from the expected policy", bad)
	}
}

// The rolling cutoff equals v2's `date -u -d @(epoch - h*3600)
// +%Y-%m-%dT00:00:00Z` (defaults/main.yml sch_uv_cutoff / sch_pip_cutoff),
// over clock values at and around midnight, leap days and year ends.
func TestRollingCutoffMatchesV2(t *testing.T) {
	var g struct {
		Cases []struct {
			Epoch int64  `json:"epoch"`
			Hours int    `json:"hours"`
			UV    string `json:"uv"`
			Pip   string `json:"pip"`
		} `json:"cases"`
	}
	readJSON(t, "testdata/v2/cutoffs.json", &g)
	if len(g.Cases) < 100 {
		t.Fatalf("only %d cutoff cases", len(g.Cases))
	}
	for _, c := range g.Cases {
		got, err := RollingCutoff(time.Unix(c.Epoch, 0), c.Hours)
		if err != nil {
			t.Fatalf("epoch %d h %d: %v", c.Epoch, c.Hours, err)
		}
		if got != c.UV || got != c.Pip {
			t.Errorf("epoch %d h %d: got %s, v2 uv %s pip %s", c.Epoch, c.Hours, got, c.UV, c.Pip)
		}
	}
	// The clock's own zone never matters: the same instant in another zone.
	loc := time.FixedZone("x", -11*3600)
	a, _ := RollingCutoff(time.Unix(1796256000, 0), 1)
	b, _ := RollingCutoff(time.Unix(1796256000, 0).In(loc), 1)
	if a != b || a != "2026-12-02T00:00:00Z" {
		t.Fatalf("zone changed the cutoff: %s vs %s", a, b)
	}
}

// civilDate agrees with the time package (which tests may use) over every day
// from 1900 to 2200, and at each second around a midnight.
func TestCivilDate(t *testing.T) {
	start := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	end := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	for u := start; u < end; u += 86400 - 1 {
		y, m, d := civilDate(u)
		ty, tm, td := time.Unix(u, 0).UTC().Date()
		if y != int64(ty) || m != int(tm) || d != td {
			t.Fatalf("%d: %d-%d-%d, time says %d-%d-%d", u, y, m, d, ty, tm, td)
		}
	}
}

func TestHoursRange(t *testing.T) {
	for _, h := range []int{0, -1, 8761, 1 << 40} {
		if CheckHours(h) == nil {
			t.Errorf("CheckHours(%d) accepted", h)
		}
		if _, err := RollingCutoff(time.Unix(1796256000, 0), h); err == nil {
			t.Errorf("RollingCutoff(h=%d) accepted", h)
		}
	}
	for _, h := range []int{1, 48, 8760} {
		if err := CheckHours(h); err != nil {
			t.Errorf("CheckHours(%d): %v", h, err)
		}
	}
	// A clock outside four-digit years cannot give v2's shape.
	if _, err := RollingCutoff(time.Date(10000, 1, 2, 0, 0, 0, 0, time.UTC), 1); err == nil {
		t.Error("year 10000 accepted")
	}
	if _, err := RollingCutoff(time.Date(1969, 12, 31, 0, 0, 0, 0, time.UTC), 1); err == nil {
		t.Error("1969 accepted")
	}
}

func TestParseVersion(t *testing.T) {
	ok := map[string]string{"1": "1", "4.10.3": "4.10.3", "11.10.0": "11.10.0", "0.0.1": "0.0.1", "007.1": "7.1"}
	for in, want := range ok {
		v, err := ParseVersion(in)
		if err != nil || v.String() != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %s", in, v, err, want)
		}
	}
	for _, in := range []string{"", "v1.2.3", "1.2.3-rc1", "1..2", ".1", "1.", "1.2.3 ", " 1", "1.2.x", "99999999999999999999.1"} {
		if _, err := ParseVersion(in); err == nil {
			t.Errorf("ParseVersion(%q) accepted", in)
		}
	}
	less := [][2]string{{"1.2", "1.2.0"}, {"1.9.9", "1.10.0"}, {"4.0.0", "4.0.1"}, {"2", "10"}}
	for _, p := range less {
		a, b := MustVersion(p[0]), MustVersion(p[1])
		if !a.Less(b) || b.Less(a) {
			t.Errorf("%s < %s", p[0], p[1])
		}
	}
	if MustVersion("1.2.3").Less(MustVersion("1.2.3")) {
		t.Error("equal versions are not less")
	}
}

// The tiers, at and around each boundary v2 uses. An undetected tool (nil) is
// treated as v2 treats ” (templates/*.j2 `v == ”` branches).
func TestTiers(t *testing.T) {
	type tier struct {
		name string
		f    func(*Version) bool
		nil_ bool
		at   string
		just string // just below the boundary
	}
	for _, c := range []tier{
		{"yarn enableHardenedMode", YarnHasHardenedMode, true, "4.0.0", "3.99.99"},
		{"bun saveTextLockfile", BunHasTextLockfile, true, "1.2.0", "1.1.99"},
		{"bun ignoreScripts", BunHasIgnoreScripts, true, "1.2.0", "1.1.99"},
		{"bun minimumReleaseAge", BunHasMinReleaseAge, true, "1.3.0", "1.2.99"},
		{"composer audit", ComposerHasAudit, false, "2.7.0", "2.6.99"},
		{"composer audit block", ComposerHasAuditBlock, false, "2.9.0", "2.8.99"},
	} {
		if c.f(nil) != c.nil_ {
			t.Errorf("%s: undetected gave %v", c.name, !c.nil_)
		}
		at, below := MustVersion(c.at), MustVersion(c.just)
		if !c.f(&at) || c.f(&below) {
			t.Errorf("%s: boundary %s wrong", c.name, c.at)
		}
	}
}

// sch_npm_versions and the two key rules (defaults/main.yml), over the probe
// shapes tasks/npm_versions.yml prints.
func TestNpmKeyRules(t *testing.T) {
	for _, c := range []struct {
		probe    []string
		age, git bool
	}{
		{nil, true, true},
		{[]string{"-"}, true, true},
		{[]string{"-", "11.5.0"}, true, true},
		{[]string{"11.1.9"}, true, true},
		{[]string{"11.2.0"}, false, false},
		{[]string{"11.8.9"}, false, false},
		{[]string{"11.9.0"}, false, true},
		{[]string{"11.9.9"}, false, true},
		{[]string{"11.10.0"}, true, true},
		{[]string{"12.2.3"}, true, true},
		{[]string{"11.5.0", "11.10.0"}, true, true},
		{[]string{"11.5.0", "11.9.3"}, false, true},
		{[]string{"10.9.2", "11.5.0"}, true, true},
		{[]string{"11.5.0-pre", "11.5.0"}, false, false}, // the odd line is dropped; 11.5.0 is first
		{[]string{"11.5.0", "v11.10.0"}, false, false},
		{[]string{"11.5.0-pre"}, true, true},
		{[]string{"11.10"}, true, true},
	} {
		vs := NpmVersionsFromProbe(c.probe)
		if NpmWritesMinReleaseAge(vs) != c.age || NpmWritesAllowGit(vs) != c.git {
			t.Errorf("probe %q: age %v git %v, want %v %v", c.probe, NpmWritesMinReleaseAge(vs), NpmWritesAllowGit(vs), c.age, c.git)
		}
	}
}

func TestNpmIgnoreExtension(t *testing.T) {
	for _, c := range []struct {
		probe []string
		want  bool
	}{
		{nil, true}, {[]string{"-"}, true}, {[]string{"8.5.1"}, true}, {[]string{"11.1.9"}, true}, {[]string{"12.0.0"}, true},
		{[]string{"11.2.0"}, false}, {[]string{"11.21.3"}, false}, {[]string{"11.21.3", "8.5.1"}, false},
		{[]string{"8.5.1", "11.21.3"}, false}, // the distribution's npm is found first
		{[]string{"8.5.1", "11.21.3", "12.2.3"}, true}, {[]string{"11.21.3", "12.2.3"}, true}, {[]string{"8.5.1", "10.9.2"}, true},
	} {
		if got := NpmWritesIgnoreExtension(NpmVersionsFromProbe(c.probe)); got != c.want {
			t.Errorf("probe %q: %v", c.probe, got)
		}
	}
}

func TestYarnTakesAgeGate(t *testing.T) {
	for v, want := range map[string]bool{"1.22.22": true, "2.0.0": false, "2.4.3": false, "3.0.0": true, "4.19.0": true} {
		if ver := MustVersion(v); YarnTakesAgeGate(&ver) != want {
			t.Errorf("%s: not %v", v, want)
		}
	}
	if !YarnTakesAgeGate(nil) {
		t.Error("not found: left out")
	}
}

func TestCutoffs(t *testing.T) {
	now := time.Unix(1796301296, 0) // 2026-12-03T12:34:56Z
	roll := "2026-12-01T00:00:00Z"
	for _, c := range []struct {
		uv, pip      string
		env, pipGate bool
		want         Cutoffs
		bad          bool
	}{
		{"rolling", "", false, true, Cutoffs{roll, roll, ""}, false},
		{"rolling", "", true, true, Cutoffs{roll, roll, roll}, false},
		{"2026-10-19T00:00:00Z", "", true, true, Cutoffs{"2026-10-19T00:00:00Z", "2026-10-19T00:00:00Z", "2026-10-19T00:00:00Z"}, false},
		{"2026-10-19T00:00:00.5Z", "", true, true, Cutoffs{"2026-10-19T00:00:00.5Z", "2026-10-19T00:00:00.5Z", "2026-10-19T00:00:00.5Z"}, false},
		{"2026-10-19T00:00:00+02:00", "rolling", true, true, Cutoffs{"2026-10-19T00:00:00+02:00", roll, "2026-10-19T00:00:00+02:00"}, false},
		{"2026-10-19", "rolling", true, true, Cutoffs{"2026-10-19", roll, ""}, false},
		{"2 days", "rolling", false, true, Cutoffs{"2 days", roll, ""}, false},
		{"P2D", "rolling", true, true, Cutoffs{"P2D", roll, ""}, false},
		{"rolling", "2026-09-01T00:00:00Z", false, true, Cutoffs{roll, "2026-09-01T00:00:00Z", ""}, false},
		// pip inherits a uv pin that pip cannot read: preflight.yml stops the play
		{"2026-10-19", "", false, true, Cutoffs{}, true},
		// ... unless pip's gate is off
		{"2026-10-19", "", false, false, Cutoffs{"2026-10-19", "2026-10-19", ""}, false},
		{"garbage", "rolling", false, true, Cutoffs{}, true},
		{"", "rolling", false, true, Cutoffs{}, true},
		{"2026-10-19T00:00:00Z\n", "rolling", false, true, Cutoffs{}, true},
		{"rolling", "P2D", false, true, Cutoffs{}, true},
		{"rolling", "2026-09-01T00:00:00", false, true, Cutoffs{}, true},
	} {
		got, err := ComputeCutoffs(now, 48, c.uv, c.pip, c.env, c.pipGate, CutoffToTheDay)
		if c.bad {
			if err == nil {
				t.Errorf("%q/%q accepted: %+v", c.uv, c.pip, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q/%q env=%v: got %+v, %v; want %+v", c.uv, c.pip, c.env, got, err, c.want)
		}
	}
}

// DECISION FOR ERIC (cutoff precision): action/harden.sh outside --home-only
// keeps the cutoff to the second (`date -u -d "N hours ago"
// +%Y-%m-%dT%H:%M:%SZ`, action/harden.sh:3037); the role rounds down to
// midnight UTC. CutoffToTheSecond is that switch; off is the role.
func TestCutoffToTheSecond(t *testing.T) {
	now := time.Date(2026, 12, 3, 20, 31, 7, 999, time.UTC)
	for _, c := range []struct {
		h    int
		want string
	}{{48, "2026-12-01T20:31:07Z"}, {1, "2026-12-03T19:31:07Z"}, {21, "2026-12-02T23:31:07Z"}, {8760, "2025-12-03T20:31:07Z"}} {
		got, err := RollingCutoffToTheSecond(now, c.h)
		if err != nil || got != c.want {
			t.Errorf("h=%d: %q, %v; want %q", c.h, got, err, c.want)
		}
	}
	// the zone of now does not matter
	loc := time.FixedZone("x", -7*3600)
	if a, _ := RollingCutoffToTheSecond(now.In(loc), 48); a != "2026-12-01T20:31:07Z" {
		t.Errorf("zone: %q", a)
	}
	got, err := ComputeCutoffs(now, 48, Rolling, "", true, true, CutoffToTheSecond)
	if err != nil || got != (Cutoffs{"2026-12-01T20:31:07Z", "2026-12-01T20:31:07Z", "2026-12-01T20:31:07Z"}) {
		t.Errorf("ComputeCutoffs: %+v, %v", got, err)
	}
	// CONTROL: the role's rounding, from the same clock
	got, _ = ComputeCutoffs(now, 48, Rolling, "", true, true, CutoffToTheDay)
	if got.UV != "2026-12-01T00:00:00Z" {
		t.Errorf("role: %+v", got)
	}
}
