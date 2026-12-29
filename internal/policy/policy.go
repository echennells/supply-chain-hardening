// Package policy derives per-tool settings from release_age_hours and the
// version tiers that decide which keys a tool's file gets. The historical
// reference in testdata/v2 covers every window from 1 to 8760 hours.
//
// Pure: no file, environment, clock or process. The time comes in as a value.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ZshenvOnlyZsh is the note a macOS apply or preflight that writes the env
// layer prints (decision 33). A bash or sh started from a zsh inherits the
// variables it exported (ZSH1-4); a program started without a shell, as a
// GUI app or a launchd job is, gets none (MEASURED by review 2E-zshenv-1 on
// macos-15: a launchd job running env saw no variable of the block).
const ZshenvOnlyZsh = "on macOS the env layer is a block in /etc/zshenv, which every zsh reads (login or not) and bash and sh never do: a bash or sh session not started from a zsh, and a GUI app or launchd job started without a shell, gets the config files only"

// ZshenvOwnerGroupOnly is ZshenvOnlyZsh where the file's kept mode lets
// only its owner and group read it (ZFU1-6): the zsh of every other account
// skips the file, and so the block.
const ZshenvOwnerGroupOnly = "on macOS the env layer is a block in /etc/zshenv, and this file's mode, which sch keeps, lets only its owner and group read it (its line above says so): the zsh of every other account skips it, and bash and sh never read it; a mode every account may read (0644) gives every zsh the block. A bash or sh session not started from a zsh, and a GUI app or launchd job started without a shell, gets the config files only"

// ZshenvKept is the note a macOS apply prints when root leaves a host
// /etc/zshenv it does not take as it is alone, and the env layer is not
// written (decision 36). It says the rest of the run went on without it, not
// that the rest was applied: another step may still refuse the run (ZSH2-5).
// ZshenvKeptNote gives it for a preview, and where an earlier apply's block
// stays in force (ZSH2-4).
const ZshenvKept = "on macOS the env layer was not written: root does not take this host's /etc/zshenv as it is (its line above says why), and the rest of the run went on without it; sch verify shows the env layer as a gap. To have it, change what that line says and apply again; to go without it, apply with --env-layer=false"

// ZshenvKeptNote is ZshenvKept for a run: preview (sch preflight, apply
// --dry-run, or a run that changed nothing) says what an apply would do
// (ZSH2-5); earlier says that the block an earlier apply wrote in the file
// stays in force, which --env-layer=false does not change (ZSH2-4).
func ZshenvKeptNote(preview, earlier bool) string {
	switch {
	case !preview && !earlier:
		return ZshenvKept
	case !earlier:
		return "on macOS the env layer would not be written: root does not take this host's /etc/zshenv as it is (its line above says why), and the rest of the run would go on without it; sch verify would show the env layer as a gap. To have it, change what that line says and apply again; to go without it, apply with --env-layer=false"
	case !preview:
		return "on macOS this apply did not write the env layer: root does not take this host's /etc/zshenv as it is (its line above says why), and the rest of the run went on without it. What the host's change kept of the block an earlier apply wrote there stays in the file, with that apply's values (its line above says for which zsh it is in force), and --env-layer=false does not take it out; sch verify shows the env layer as a gap. To have this apply's values, change what that line says and apply again"
	}
	return "on macOS this apply would not write the env layer: root does not take this host's /etc/zshenv as it is (its line above says why), and the rest of the run would go on without it. What the host's change kept of the block an earlier apply wrote there stays in the file, with that apply's values (its line above says for which zsh it is in force), and --env-layer=false does not take it out; sch verify shows the env layer as a gap. To have this apply's values, change what that line says and apply again"
}

// The window's range (decisions.md 10: validation, not a policy change).
const (
	MinHours = 1
	MaxHours = 8760
)

// CheckHours refuses a window outside MinHours..MaxHours. DECISION FOR ERIC:
// v2 refuses below 1 only (tasks/preflight.yml:31-34; action/harden.sh
// :2885-2894); the upper bound is the brief's.
func CheckHours(h int) error {
	if h < MinHours || h > MaxHours {
		return fmt.Errorf("release_age_hours %d is outside %d..%d", h, MinHours, MaxHours)
	}
	return nil
}

// days is the smallest whole number of days covering the requested minimum.
// DECISION FOR ERIC (approved): v2 truncated partial days above 24 hours.
// Subtract before dividing so an exact multiple keeps its original wait.
func days(h int) int { return 1 + (h-1)/24 }

// NpmMinReleaseAgeDays is min-release-age in the npmrc files and
// NPM_CONFIG_MIN_RELEASE_AGE (defaults/main.yml:56 npm_minimum_release_age_days).
func NpmMinReleaseAgeDays(h int) int { return days(h) }

// PipWait is pip's wait in days, for pip 26.1 and later. pip takes whole days.
func PipWait(h int) string { return "P" + strconv.Itoa(days(h)) + "D" }

// UVWait is uv's wait as a span, for uv 0.9.17 and later.
func UVWait(h int) string { return strconv.Itoa(h) + " hours" }

// PnpmMinReleaseAgeMinutes is pnpm's minimumReleaseAge, minutes
// (defaults/main.yml:57 pnpm_minimum_release_age_minutes: release_age_hours * 60).
func PnpmMinReleaseAgeMinutes(h int) int { return h * 60 }

// BunMinReleaseAgeSeconds is bun's minimumReleaseAge, a bare integer of seconds
// (defaults/main.yml:66 bun_minimum_release_age_seconds: release_age_hours * 3600).
func BunMinReleaseAgeSeconds(h int) int { return h * 3600 }

// ComposerCooldownSeconds is config.policy.cooldown.period and
// COMPOSER_POLICY_COOLDOWN_PERIOD (defaults/main.yml:74 composer_cooldown_seconds).
func ComposerCooldownSeconds(h int) int { return h * 3600 }

// BundlerCooldownDays is BUNDLE_COOLDOWN (defaults/main.yml:79 bundler_cooldown_days).
func BundlerCooldownDays(h int) int { return days(h) }

// PoetryMinReleaseAgeDays is solver.min-release-age and
// POETRY_SOLVER_MIN_RELEASE_AGE (defaults/main.yml:83 poetry_min_release_age_days).
func PoetryMinReleaseAgeDays(h int) int { return days(h) }

// YarnMinimalAgeGate is npmMinimalAgeGate, integer minutes
// (defaults/main.yml:164 yarn_minimal_age_gate: release_age_hours * 60).
func YarnMinimalAgeGate(h int) int { return h * 60 }

// DenoMinimumDependencyAge expresses the whole-day minimum as an ISO 8601 duration.
func DenoMinimumDependencyAge(h int) string {
	return "P" + strconv.Itoa(days(h)) + "D"
}

// CargoGlobalMinPublishAge is cargo-cooldown's global-min-publish-age
// (templates/cargo-cooldown.toml.j2:64 "{{ release_age_hours | int }} hours").
func CargoGlobalMinPublishAge(h int) string { return strconv.Itoa(h) + " hours" }

// RollingCutoff is the uv and pip cutoff when it is "rolling": the window back
// from now, rounded down to midnight UTC. defaults/main.yml:135-136
// (sch_uv_cutoff, sch_pip_cutoff) run `date -u -d @<epoch - h*3600>
// +%Y-%m-%dT00:00:00Z`, where epoch is whole seconds; the refresh timer
// (templates/age-gate-refresh.sh.j2:43) uses the same formula. Only the
// instant of now is used, never its zone.
func RollingCutoff(now time.Time, h int) (string, error) {
	if err := CheckHours(h); err != nil {
		return "", err
	}
	y, m, d := civilDate(now.Unix() - int64(h)*3600)
	// v2's preflight asserts four year digits (tasks/preflight.yml:509).
	// DECISION FOR ERIC: v3 also refuses a year before 1970, which v2 takes.
	if y < 1970 || y > 9999 {
		return "", fmt.Errorf("the clock gives a cutoff in year %d", y)
	}
	return fmt.Sprintf("%04d-%02d-%02dT00:00:00Z", y, m, d), nil
}

// CutoffPrecision is how a rolling cutoff is rounded. DECISION FOR ERIC: the
// role rounds down to midnight UTC (CutoffToTheDay, the zero value);
// action/harden.sh outside --home-only keeps it to the second
// (CutoffToTheSecond, action/harden.sh:3037-3052).
type CutoffPrecision int

const (
	CutoffToTheDay CutoffPrecision = iota
	CutoffToTheSecond
)

// RollingCutoffToTheSecond is action/harden.sh's cutoff outside --home-only:
// `date -u -d "N hours ago" +%Y-%m-%dT%H:%M:%SZ` (action/harden.sh:3037), the
// window back from now to the whole second.
func RollingCutoffToTheSecond(now time.Time, h int) (string, error) {
	if err := CheckHours(h); err != nil {
		return "", err
	}
	u := now.Unix() - int64(h)*3600
	y, m, d := civilDate(u)
	if y < 1970 || y > 9999 {
		return "", fmt.Errorf("the clock gives a cutoff in year %d", y)
	}
	sec := u % 86400
	if sec < 0 {
		sec += 86400
	}
	return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, sec/3600, sec/60%60, sec%60), nil
}

// civilDate is the UTC calendar date of a Unix time, by arithmetic alone
// (H. Hinnant's days-to-civil), so no zone database is consulted.
func civilDate(unix int64) (y int64, m, d int) {
	days := unix / 86400
	if unix%86400 < 0 {
		days--
	}
	z := days + 719468
	era := z / 146097
	if z < 0 && z%146097 != 0 {
		era--
	}
	doe := z - era*146097
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365
	y = yoe + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	d = int(doy - (153*mp+2)/5 + 1)
	if mp < 10 {
		m = int(mp + 3)
	} else {
		m = int(mp - 9)
	}
	if m <= 2 {
		y++
	}
	return y, m, d
}

// Rolling is the value of uv_exclude_newer and pip_uploaded_prior_to that
// means the formula above, kept current; anything else is a pin.
const Rolling = "rolling"

var (
	// tasks/preflight.yml:509, the pip cutoff: an absolute instant with a literal Z.
	pipCutoffRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z$`)
	// defaults/main.yml:346 (sch_uv_env_cutoff) and the first form of
	// tasks/preflight.yml:541: an absolute instant, Z or an offset.
	instantRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$`)
	// tasks/preflight.yml:542-544: the other uv forms.
	uvOtherRe = []*regexp.Regexp{
		regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`),
		regexp.MustCompile(`^[0-9]+ ?(second|minute|hour|day|week)s?$`),
		regexp.MustCompile(`^P(T[0-9]+[HMS]|[0-9]+[DW])$`),
	}
)

// Cutoffs are the three cutoff values the files and the env layer carry.
type Cutoffs struct {
	UV    string // exclude-newer in uv.toml (sch_uv_cutoff)
	Pip   string // uploaded-prior-to in pip.conf, PIP_UPLOADED_PRIOR_TO (sch_pip_cutoff)
	UVEnv string // UV_EXCLUDE_NEWER in the env layer, "" for none (sch_uv_env_cutoff)
}

// ComputeCutoffs resolves the cutoffs as defaults/main.yml does, and refuses
// what tasks/preflight.yml would stop the play on.
//
// uvExcludeNewer is uv_exclude_newer: Rolling or a pin. pipUploadedPriorTo is
// pip_uploaded_prior_to; "" stands for its default, "{{ uv_exclude_newer }}".
// uvEnv is uv_exclude_newer_env; pipGate is pip_age_gate (preflight checks the
// pip value only when it is on); p is how "rolling" is rounded. A value is
// matched whole: DECISION FOR ERIC: a trailing newline, which Python's `$`
// would let through (writing invalid TOML for uv and valid pip.conf for pip),
// is refused.
func ComputeCutoffs(now time.Time, h int, uvExcludeNewer, pipUploadedPriorTo string, uvEnv, pipGate bool, p CutoffPrecision) (Cutoffs, error) {
	var c Cutoffs
	roll, err := RollingCutoff(now, h)
	if p == CutoffToTheSecond {
		roll, err = RollingCutoffToTheSecond(now, h)
	}
	if err != nil {
		return c, err
	}
	if pipUploadedPriorTo == "" {
		pipUploadedPriorTo = uvExcludeNewer
	}
	c.UV, c.Pip = uvExcludeNewer, pipUploadedPriorTo
	if c.UV == Rolling {
		c.UV = roll
	}
	if c.Pip == Rolling {
		c.Pip = roll
	}
	if strings.ContainsAny(c.UV, "\n\r") || !validUV(c.UV) {
		return Cutoffs{}, errors.New("uv_exclude_newer must be rolling, an absolute RFC 3339 instant, a date, or a span uv 0.9.17+ accepts")
	}
	if pipGate && !pipCutoffRe.MatchString(c.Pip) {
		return Cutoffs{}, errors.New("pip_uploaded_prior_to must be rolling or an absolute RFC 3339 instant ending in a literal Z")
	}
	if uvEnv && instantRe.MatchString(c.UV) {
		c.UVEnv = c.UV
	}
	return c, nil
}

func validUV(s string) bool {
	if instantRe.MatchString(s) {
		return true
	}
	for _, re := range uvOtherRe {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// Version is a tool version as its numeric components.
type Version []int

var versionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// ParseVersion reads a dotted run of decimal numbers ("4.10.3"). Anything else
// is refused: telling a version out of a tool's --version output is the probe's
// job, and a suffix is never guessed at here. DECISION FOR ERIC: v2 compares
// with LooseVersion and takes "1.2.3-rc.1" as at least 1.2.3; action/harden.sh
// strips such a version to X.Y.Z first.
func ParseVersion(s string) (Version, error) {
	if !versionRe.MatchString(s) {
		return nil, fmt.Errorf("not a version: %q", s)
	}
	parts := strings.Split(s, ".")
	v := make(Version, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n > 1<<30 {
			return nil, fmt.Errorf("not a version: %q", s)
		}
		v[i] = n
	}
	return v, nil
}

// MustVersion is ParseVersion for constants.
func MustVersion(s string) Version {
	v, err := ParseVersion(s)
	if err != nil {
		panic(err)
	}
	return v
}

func (v Version) String() string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

// Less compares component by component, and a version that is a prefix of
// another is the lesser, as Ansible's `version` test (LooseVersion, its
// default) compares numeric versions.
func (v Version) Less(w Version) bool {
	for i := 0; i < len(v) && i < len(w); i++ {
		if v[i] != w[i] {
			return v[i] < w[i]
		}
	}
	return len(v) < len(w)
}

func atLeast(v *Version, min string) bool { return !v.Less(MustVersion(min)) }

// YarnHasHardenedMode: enableHardenedMode is written for Yarn 4.0.0 and later,
// and when Yarn was not found (templates/yarnrc.yml.j2:2,
// `v == ” or v is version('4.0.0', '>=')`). v is nil when not found.
func YarnHasHardenedMode(v *Version) bool { return v == nil || atLeast(v, "4.0.0") }

// YarnTakesAgeGate: Yarn 2 refuses every command while its settings hold a key
// that it does not know (MEASURED 2.4.1). Yarn 3.0.0 to 4.9 pass over
// npmMinimalAgeGate, and Yarn 1 does not read the file.
func YarnTakesAgeGate(v *Version) bool {
	return v == nil || !atLeast(v, "2.0.0") || atLeast(v, "3.0.0")
}

// BunHasTextLockfile: saveTextLockfile for bun 1.2.0 and later, or not found
// (templates/bunfig.toml.j2:2).
func BunHasTextLockfile(v *Version) bool { return v == nil || atLeast(v, "1.2.0") }

// BunHasIgnoreScripts: ignoreScripts for bun 1.2.0 and later, or not found
// (templates/bunfig.toml.j2:3).
func BunHasIgnoreScripts(v *Version) bool { return v == nil || atLeast(v, "1.2.0") }

// BunHasMinReleaseAge: minimumReleaseAge for bun 1.3.0 and later, or not found
// (templates/bunfig.toml.j2:4).
func BunHasMinReleaseAge(v *Version) bool { return v == nil || atLeast(v, "1.3.0") }

// ComposerHasAudit: the audit block, for a FOUND Composer 2.7.0 or later only
// (templates/composer-config.json.j2:42, `v != ” and v is version('2.7.0', '>=')`).
func ComposerHasAudit(v *Version) bool { return v != nil && atLeast(v, "2.7.0") }

// ComposerHasAuditBlock: block-insecure (in v2 block-abandoned too), for a
// found Composer 2.9.0 or later (templates/composer-config.json.j2:43).
func ComposerHasAuditBlock(v *Version) bool { return v != nil && atLeast(v, "2.9.0") }

// NpmBlocksScripts: every npm found is 12.0.0 or later. Those run no install
// script of a dependency that the project does not list in allowScripts, and
// ignore-scripts=true turns that list off (MEASURED, npm 12.2.3).
func NpmBlocksScripts(vs []Version) bool {
	return len(vs) > 0 && !slices.ContainsFunc(vs, func(v Version) bool { return !atLeast(&v, "12.0.0") })
}

// PnpmBlocksScripts: pnpm 10.26 and later run no build script of a dependency
// that the project does not list (onlyBuiltDependencies, allowBuilds). The list
// came with 10.0, but until 10.26 pnpm ran the prepare script of a package from
// Git without asking it (CVE-2025-69264; MEASURED, 10.15.0).
func PnpmBlocksScripts(v *Version) bool { return v != nil && atLeast(v, "10.26.0") }

var npmProbeRe = regexp.MustCompile(`^[0-9]+[.][0-9]+[.][0-9]+$`)

// NpmVersionsFromProbe is sch_npm_versions (defaults/main.yml:207): the lines
// tasks/npm_versions.yml prints, the npm in use first, "-" first when it gave
// no version, and nothing when there is no npm. Lines that are not exactly
// X.Y.Z are dropped.
func NpmVersionsFromProbe(lines []string) []Version {
	if len(lines) == 0 || lines[0] == "-" {
		return nil
	}
	var vs []Version
	for _, l := range lines {
		if npmProbeRe.MatchString(l) {
			if v, err := ParseVersion(l); err == nil {
				vs = append(vs, v)
			}
		}
	}
	return vs
}

// npmWrites is the rule of defaults/main.yml:208-209: written when no npm said
// its version, when the npm in use is older than 11.2.0 (it warns about no
// unknown key), or when any npm found knows the key.
func npmWrites(vs []Version, knows string) bool {
	if len(vs) == 0 || vs[0].Less(MustVersion("11.2.0")) {
		return true
	}
	for _, v := range vs {
		if !v.Less(MustVersion(knows)) {
			return true
		}
	}
	return false
}

// NpmWritesMinReleaseAge is sch_npm_writes_min_release_age (npm 11.10.0 knows
// min-release-age).
func NpmWritesMinReleaseAge(vs []Version) bool { return npmWrites(vs, "11.10.0") }

// NpmWritesAllowGit is sch_npm_writes_allow_git (npm 11.9.0 knows allow-git).
func NpmWritesAllowGit(vs []Version) bool { return npmWrites(vs, "11.9.0") }

// NpmWritesIgnoreExtension: npm 12.0.0 knows ignore-extension. npm 11.2 to 11.x
// warns about it at every command, so it is left out as soon as one of those is
// found and no npm 12. Which one is found first does not matter: that is often
// an old npm of the distribution, which nobody uses.
func NpmWritesIgnoreExtension(vs []Version) bool {
	has := func(min string) bool {
		return slices.ContainsFunc(vs, func(v Version) bool { return atLeast(&v, min) })
	}
	return has("12.0.0") || !has("11.2.0")
}
