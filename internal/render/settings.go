// Package render produces the bytes of every config file v2 writes, from the
// same inputs v2 uses: the role's tunables (Settings, with v2's defaults) and
// what was found on the host (Facts: the clock, the tool versions). Each
// renderer reproduces one of v2's Jinja templates or task bodies, named in its
// comment, and testdata/v2 holds what v2 itself rendered over a matrix of
// inputs (tests/v2golden); the tests reproduce every one of those files byte
// for byte, but for the differences they name (v3Additions, notWritten and the
// whole-day minimum).
//
// Per-user files are returned as v2's files/user-config.sh writes them (signed:
// package selfcheck); ~/.npmrc as the settings package npmrc merges.
//
// Pure: no file, environment, clock or process.
package render

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// Settings are the role's tunables that reach a config file, by their v2
// names; Defaults gives defaults/main.yml's values.
//
// DECISION FOR ERIC: three settings v2 writes are not here, because each made
// an ordinary "add a dependency" fail (MEASURED with the real tools):
//   - BUNDLE_FROZEN in ~/.bundle/config: `bundle add` was refused in every
//     project (Bundler 4.1.2).
//   - bun_frozen_lockfile (:475), frozenLockfile in the user bunfig: `bun add`
//     was refused beside a bun.lock, and in a new project it exited 0 without
//     writing one (bun 1.4.5).
//   - composer_audit_block_abandoned (:586), audit.block-abandoned: `composer
//     require` of any package was refused in a project whose lock file already
//     had an abandoned package (Composer 2.11.4).
//
// They are left out, not written as false: the tool's own default is off, and
// a project or a CI job that turns one on keeps it.
type Settings struct {
	ReleaseAgeHours int  // release_age_hours (defaults/main.yml:4)
	AgentHost       bool // agent_host (:34): the default of UVExcludeNewerEnv

	NpmIgnoreScripts  bool // npm_ignore_scripts (:177)
	NpmAudit          bool // npm_audit (:186)
	NpmSaveExact      bool // npm_save_exact (:187)
	NpmFund           bool // npm_fund (:188)
	NpmUpdateNotifier bool // npm_update_notifier (:189)

	PnpmMinReleaseAgeStrict  bool     // pnpm_minimum_release_age_strict (:383)
	PnpmMinReleaseAgeExclude []string // pnpm_minimum_release_age_exclude (:387)
	PnpmBuiltDependencies    []string // pnpm_built_dependencies (:431)
	PnpmVerifyStoreIntegrity bool     // pnpm_verify_store_integrity (:440)
	PnpmPreferFrozenLockfile *bool    // pnpm_prefer_frozen_lockfile (:449); nil is null: not written
	// PnpmAllowlistConflictAction is pnpm_allowlist_conflict_action (:458):
	// what to do about a package on both PnpmBuiltDependencies and
	// PnpmMinReleaseAgeExclude, which leaves it no gate (tasks/pnpm.yml:43-88).
	// "fail" refuses; "warn" renders, and DoublyExempt names the packages for
	// the warning v2 prints. "" is its default, "fail".
	PnpmAllowlistConflictAction string

	BunExact            bool   // bun_exact (:461)
	BunIgnoreScripts    bool   // bun_ignore_scripts (:474)
	BunAuto             string // bun_auto (:476)
	BunSaveTextLockfile bool   // bun_save_text_lockfile (:486)
	BunSecurityScanner  string // bun_security_scanner (:505)

	YarnEnableScripts           bool     // yarn_enable_scripts (:523)
	YarnEnableImmutableInstalls bool     // yarn_enable_immutable_installs (:525)
	YarnEnableImmutableCache    bool     // yarn_enable_immutable_cache (:533)
	YarnChecksumBehavior        string   // yarn_checksum_behavior (:534)
	YarnUnsafeHTTPWhitelist     []string // yarn_unsafe_http_whitelist (:536)
	YarnEnableHardenedMode      bool     // yarn_enable_hardened_mode (:537)

	PipOnlyBinary           bool     // pip_only_binary (:226)
	PipDisableVersionCheck  bool     // pip_disable_version_check (:227)
	PipAgeGate              bool     // pip_age_gate (:256)
	PipUploadedPriorTo      string   // pip_uploaded_prior_to (:257); "" is its default, uv_exclude_newer
	PythonDontWriteBytecode bool     // python_dont_write_bytecode (:258)
	PythonSafePath          *bool    // python_safe_path (:295); nil is off, also with agent_host
	UVNoBuild               bool     // uv_no_build (:298)
	UVExcludeNewer          string   // uv_exclude_newer (:121): policy.Rolling or a pin
	UVExcludeNewerEnv       *bool    // uv_exclude_newer_env (:339); nil is its default, agent_host
	UVIndexStrategy         string   // uv_index_strategy (:348)
	UVAllowInsecureHost     []string // uv_allow_insecure_host (:349)

	GoSumDB    string // go_sumdb (:352)
	GoProxy    string // go_proxy (:353)
	GoPrivate  string // go_private (:356)
	GoNoProxy  string // go_noproxy (:357)
	GoInsecure string // go_insecure (:358)
	GoNoSumDB  string // go_nosumdb (:360)
	GoFlagsMod string // goflags_mod (:377)

	ComposerAuditAbandoned     string // composer_audit_abandoned (:584)
	ComposerAuditBlockInsecure bool   // composer_audit_block_insecure (:585)
	ComposerAllowPlugins       bool   // composer_allow_plugins (:598)

	CargoCooldownViolationAction string         // cargo_cooldown_violation_action (:679)
	CargoCooldownAllowExact      []CrateVersion // cargo_cooldown_allow_exact (:700)
	CargoInstallRoot             string         // cargo_install_root (:709)

	PodmanAllowedRegistries []string // podman_allowed_registries (:851)

	Decisions Decisions
}

// Decisions switch, where step 3C-2 needs it, to what action/harden.sh writes
// where it differs from the role: v2 has no single answer, so each is a
// DECISION FOR ERIC. The zero value is the role's behaviour, which is what the
// goldens hold.
//
// The other points where harden.sh differs, with no switch (Render writes the
// role's):
//   - --home-only writes exclude-newer = "<h> hours" to the user's uv.toml
//     when every uv found is 0.9.17 or later (action/harden.sh:3980-3993,
//     4036-4045), and writes no /etc file in that mode: Settings say it as
//     UVExcludeNewer "<h> hours" and PipUploadedPriorTo policy.Rolling.
//   - harden.sh exports no pnpm_config_* (the comment after
//     action/harden.sh:3752: in CI the project's own pnpm settings stand);
//     Render writes the role's two exports, in supply-chain-env.sh and the
//     /etc/environment block (tasks/shell_env.yml:61-63), files harden.sh
//     does not write: it has its own env file (action/harden.sh:2913-2938).
//   - Maven settings.xml (role: mirrorOf *, tasks/maven.yml:55-119; harden.sh:
//     external:http:* blocked, :6060-6113; Render writes harden.sh's mirror,
//     bodies.go says why), Gradle (role: a Groovy init.d
//     script, tasks/gradle.yml:101-104; harden.sh: init.gradle.kts,
//     :6201-6211), COMPOSER_SKIP_SCRIPTS (role: 24 events; harden.sh: 15,
//     :4202-4203), cargo's cooldown.toml (role: cargo_cooldown_violation_action
//     and [[allow.exact]]; harden.sh: deny or fallback, :4934-4935), and the
//     uv/pip pins harden.sh does not take (:3037).
type Decisions struct {
	// CutoffPrecision rounds a rolling uv/pip cutoff: the role to midnight
	// UTC (defaults/main.yml:135-136), action/harden.sh outside --home-only to
	// the second (action/harden.sh:3037-3052).
	CutoffPrecision policy.CutoffPrecision
	// PnpmRCBlockExoticSubdeps writes block-exotic-subdeps=true to pnpm's rc
	// file, as action/harden.sh does (action/harden.sh:3742). The role leaves
	// it out and says why in the file (templates/pnpm-rc.j2).
	PnpmRCBlockExoticSubdeps bool
	// NpmIgnoreExtension writes ignore-extension=true to npmrc files to block
	// npm 12 extension scripts (.npm-extension.cjs) even when a user or project
	// file tried to set ignore-extension=false (DECISION FOR ERIC, checkpoint 2
	// item 26; zero value false keeps v2 golden byte parity).
	NpmIgnoreExtension bool
	// UVRelative and PipRelative write a rolling cutoff of the person's own
	// uv.toml and pip.conf as a wait ("48 hours", P2D), which uv and pip count
	// back from each run. v2 wrote a date, which only the next apply moves
	// (DECISION FOR ERIC, approved: decision 82). An older uv refuses the
	// whole file at a span, and pip 26.0 stops at a wait in days, so package
	// probe says where these can be used, and the files in /etc, which every
	// uv and pip on the host reads, keep the date.
	UVRelative, PipRelative bool
	//
	// uv writes the form and the date into uv.lock, and takes another one for
	// a change of the project. So UVRelative stays off where the env layer has
	// UV_EXCLUDE_NEWER, which has to be a date for an older uv.
	//
	// CutoffAtLogin has the env layer count pip's rolling cutoff at each login
	// (envfile.CutoffWord, decision 82) and not at the apply. The variable
	// outranks the files above, and every version takes a date. uv's variable
	// stays the date of the apply: uv.lock would change with it every day.
	CutoffAtLogin bool
	// ToolApprovals leaves the install scripts of dependencies to the lists of
	// npm 12, pnpm 10 and later and bun, which run none that the project does
	// not approve (DECISION FOR ERIC, approved: decision 83). ignore-scripts
	// turns those lists off, and hides the message that names the package.
	// npm's block in ~/.npmrc reaches pnpm 10 and older too, so it goes only
	// where each npm and pnpm found has a list. It is for the person's own
	// files: npm's global files keep the block for everybody else.
	ToolApprovals bool
	// EnvToolApprovals leaves NPM_CONFIG_IGNORE_SCRIPTS out of the env layer
	// where every npm found has a list: it outranks ~/.npmrc.
	EnvToolApprovals bool
	// CargoWait writes Cargo's own waiting period, which Cargo has since
	// 1.100.0, into config.toml and the profile.d script (DECISION FOR ERIC,
	// approved). v2 has only the file of cargo-cooldown.
	CargoWait bool
}

// CrateVersion is one cargo_cooldown_allow_exact entry.
type CrateVersion struct{ Crate, Version string }

// Defaults are defaults/main.yml's values.
func Defaults() Settings {
	return Settings{
		ReleaseAgeHours:  48,
		NpmIgnoreScripts: true, NpmAudit: true, NpmSaveExact: true,
		PnpmMinReleaseAgeStrict: true, PnpmVerifyStoreIntegrity: true,
		BunExact: true, BunIgnoreScripts: true, BunAuto: "disable", BunSaveTextLockfile: true,
		YarnEnableImmutableInstalls: true, YarnChecksumBehavior: "throw", YarnEnableHardenedMode: true,
		PipOnlyBinary: true, PipDisableVersionCheck: true, PipAgeGate: true, PythonDontWriteBytecode: true,
		UVNoBuild: true, UVExcludeNewer: policy.Rolling, UVIndexStrategy: "first-index",
		GoSumDB: "sum.golang.org", GoProxy: "https://proxy.golang.org,direct",
		ComposerAuditAbandoned: "fail", ComposerAuditBlockInsecure: true,
		CargoCooldownViolationAction: "deny",
		PodmanAllowedRegistries:      []string{"docker.io", "docker.io/library", "ghcr.io", "quay.io", "mcr.microsoft.com", "gcr.io"},
	}
}

// pythonSafePath: only where it is asked for. v2 turned it on with agent_host
// too, but it stops a script from importing the file next to it, `python -m`
// on a project's own package and Django's manage.py, with an error that names
// neither sch nor the variable (decided 31 December 2026).
func (s Settings) pythonSafePath() bool { return s.PythonSafePath != nil && *s.PythonSafePath }

// UVCutoffInEnv reports whether the env layer exports UV_EXCLUDE_NEWER.
func (s Settings) UVCutoffInEnv() bool {
	if s.UVExcludeNewerEnv != nil {
		return *s.UVExcludeNewerEnv
	}
	return s.AgentHost
}

// Facts are what v2 finds on the host before it renders.
type Facts struct {
	Now time.Time // ansible_facts.date_time.epoch: only its instant is used
	// NpmVersions is sch_npm_versions: policy.NpmVersionsFromProbe of what
	// tasks/npm_versions.yml prints.
	NpmVersions []policy.Version
	// The detected versions, nil when the tool was not found (v2's '').
	Yarn, Bun, Composer *policy.Version
	Pnpm                *policy.Version // v3 only: decision 83
	// KeepScriptBlock: a tool found here that reads npm's settings runs every
	// install script, or may, because its version is not known (decision 83).
	KeepScriptBlock bool
	// Held is v3 only, for root's files.
	Held Held
}

// Held are the settings that sch's own system files hold already. The versions
// of the person who applies decide what a new file gets, but root's files count
// for every account, so they do not take these out again.
type Held struct{ NpmAge, NpmAllowGit, YarnAge, YarnHardened bool }

// derived holds what defaults/main.yml computes from Settings and Facts.
type derived struct {
	h                  int
	cut                policy.Cutoffs
	uvRelative         bool // Decisions.UVRelative, for a rolling cutoff
	pipRelative        bool
	pipAtLogin         bool // Decisions.CutoffAtLogin, for a rolling cutoff
	npmAge             bool // sch_npm_writes_min_release_age
	npmAllowGit        bool // sch_npm_writes_allow_git
	npmIgnoreExtension bool // NpmIgnoreExtension && policy.NpmWritesIgnoreExtension (P1R1-6)
	pnpmExcludes       string
	npmApproves        bool // Decisions.ToolApprovals, and each npm and pnpm found has a list
	npmEnvApproves     bool // Decisions.EnvToolApprovals, and each npm found has a list
	pnpmRCApproves     bool // Decisions.ToolApprovals, and the pnpm found has a list
}

// Charsets for the values that land in files unescaped (v2 interpolates them
// as they are into YAML, TOML, JSON, ini and shell). A value outside these
// would change the file's structure, not just its value, so it is refused.
// v2 refuses only the pnpm package names (pkgRe); every other refusal here is
// v3's (DECISION FOR ERIC: v2 writes such values as given).
var (
	// pkgRe is v2's assert on the pnpm package names (tasks/pnpm.yml:33-41),
	// "^@?[a-zA-Z0-9_./-]+$". v2 checks it with Python's re.match, whose $
	// also matches before a final newline: v2 takes "name\n" and writes the
	// line break inside the quoted YAML scalar, which a YAML reader folds to
	// "name " (an exclusion that matches no package). Go's $ does not, so v3
	// refuses it (DECISION FOR ERIC). v3 checks bun_security_scanner against
	// it too.
	pkgRe      = regexp.MustCompile(`^@?[a-zA-Z0-9_./-]+$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9*.:_-]+$`)
	wordRe     = regexp.MustCompile(`^[a-z][a-z-]*$`)
	registryRe = regexp.MustCompile(`^[A-Za-z0-9.:_-]+(/[A-Za-z0-9._-]+)*$`)
	pathRe     = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
	crateRe    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	versionRe  = regexp.MustCompile(`^[0-9A-Za-z.+-]+$`)
	// The Go variables are written single-quoted for the shell and bare in
	// /etc/environment: no quote, backslash, space, $ or backtick.
	goRe = regexp.MustCompile(`^[A-Za-z0-9.,:/|*_+=@%~-]*$`)
)

func (s Settings) validate() error {
	var errs []error
	check := func(name string, re *regexp.Regexp, vs ...string) {
		for _, v := range vs {
			if !re.MatchString(v) {
				errs = append(errs, fmt.Errorf("%s: a value outside %s", name, re))
			}
		}
	}
	check("pnpm_built_dependencies", pkgRe, s.PnpmBuiltDependencies...)
	check("pnpm_minimum_release_age_exclude", pkgRe, s.PnpmMinReleaseAgeExclude...)
	namesOK := len(errs) == 0
	switch s.PnpmAllowlistConflictAction {
	case "", "fail", "warn":
		// tasks/pnpm.yml:43-88: "fail" (the default) refuses a package on both
		// lists; v2 checks after the names, as here
		if d := DoublyExempt(s); namesOK && len(d) > 0 && s.PnpmAllowlistConflictAction != "warn" {
			errs = append(errs, fmt.Errorf("pnpm: %s on both pnpm_built_dependencies (may run build scripts) and "+
				"pnpm_minimum_release_age_exclude (skip the age gate), which leaves no supply-chain gate: take each off "+
				"one list, or set pnpm_allowlist_conflict_action to warn", strings.Join(d, ", ")))
		}
	default:
		errs = append(errs, errors.New("pnpm_allowlist_conflict_action must be fail or warn"))
	}
	check("bun_auto", wordRe, s.BunAuto)
	if s.BunSecurityScanner != "" {
		check("bun_security_scanner", pkgRe, s.BunSecurityScanner)
	}
	check("yarn_checksum_behavior", wordRe, s.YarnChecksumBehavior)
	check("yarn_unsafe_http_whitelist", hostRe, s.YarnUnsafeHTTPWhitelist...)
	check("uv_index_strategy", wordRe, s.UVIndexStrategy)
	check("uv_allow_insecure_host", hostRe, s.UVAllowInsecureHost...)
	check("go_sumdb", goRe, s.GoSumDB)
	check("go_proxy", goRe, s.GoProxy)
	check("go_private", goRe, s.GoPrivate)
	check("go_noproxy", goRe, s.GoNoProxy)
	check("go_insecure", goRe, s.GoInsecure)
	check("go_nosumdb", goRe, s.GoNoSumDB)
	check("goflags_mod", goRe, s.GoFlagsMod)
	check("composer_audit_abandoned", wordRe, s.ComposerAuditAbandoned)
	check("cargo_cooldown_violation_action", wordRe, s.CargoCooldownViolationAction)
	for _, a := range s.CargoCooldownAllowExact {
		check("cargo_cooldown_allow_exact crate", crateRe, a.Crate)
		check("cargo_cooldown_allow_exact version", versionRe, a.Version)
	}
	if s.CargoInstallRoot != "" {
		check("cargo_install_root", pathRe, s.CargoInstallRoot)
	}
	check("podman_allowed_registries", registryRe, s.PodmanAllowedRegistries...)
	return errors.Join(errs...)
}

// DoublyExempt is pnpm_doubly_exempt (tasks/pnpm.yml:55-62): the packages on
// both PnpmBuiltDependencies and PnpmMinReleaseAgeExclude, each once, sorted.
// Only the set is v2's: Ansible's intersect is list(set(a) & set(b)), whose
// order follows Python's per-process string hashing and changes from run to
// run. Render refuses them unless PnpmAllowlistConflictAction is "warn"; then
// the caller warns with them, as v2's debug task does.
func DoublyExempt(s Settings) []string {
	var out []string
	for _, b := range s.PnpmBuiltDependencies {
		if slices.Contains(s.PnpmMinReleaseAgeExclude, b) && !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out
}

func (s Settings) derive(f Facts) (derived, error) {
	if err := policy.CheckHours(s.ReleaseAgeHours); err != nil {
		return derived{}, err
	}
	if err := s.validate(); err != nil {
		return derived{}, err
	}
	cut, err := policy.ComputeCutoffs(f.Now, s.ReleaseAgeHours, s.UVExcludeNewer, s.PipUploadedPriorTo, s.UVCutoffInEnv(), s.PipAgeGate, s.Decisions.CutoffPrecision)
	if err != nil {
		return derived{}, err
	}
	// npm and pnpm read the same ~/.npmrc and the same variable, so sch's
	// script block goes only where each one found has a list of approved scripts.
	keep := f.KeepScriptBlock || f.Pnpm != nil && !policy.PnpmBlocksScripts(f.Pnpm)
	npmOwn := !keep && policy.NpmBlocksScripts(f.NpmVersions)
	uvRolls := s.UVExcludeNewer == policy.Rolling
	pipRolls := s.PipUploadedPriorTo == policy.Rolling || s.PipUploadedPriorTo == "" && uvRolls
	return derived{
		h: s.ReleaseAgeHours, cut: cut,
		uvRelative:         s.Decisions.UVRelative && uvRolls,
		pipRelative:        s.Decisions.PipRelative && pipRolls,
		pipAtLogin:         s.Decisions.CutoffAtLogin && pipRolls,
		npmAge:             policy.NpmWritesMinReleaseAge(f.NpmVersions) || f.Held.NpmAge,
		npmAllowGit:        policy.NpmWritesAllowGit(f.NpmVersions) || f.Held.NpmAllowGit,
		npmIgnoreExtension: s.Decisions.NpmIgnoreExtension && policy.NpmWritesIgnoreExtension(f.NpmVersions),
		pnpmExcludes:       jsonList(s.PnpmMinReleaseAgeExclude),
		npmApproves:        s.Decisions.ToolApprovals && npmOwn,
		npmEnvApproves:     s.Decisions.EnvToolApprovals && npmOwn,
		pnpmRCApproves:     s.Decisions.ToolApprovals && !keep && policy.PnpmBlocksScripts(f.Pnpm),
	}, nil
}

// jsonList is `to_json(separators=[',', ':'])` of a list of strings
// (sch_pnpm_exclude_json, defaults/main.yml:394), for values pkgRe allows,
// which need no escaping.
func jsonList(vs []string) string {
	b := []byte{'['}
	for i, v := range vs {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, v...)
		b = append(b, '"')
	}
	return string(append(b, ']'))
}
