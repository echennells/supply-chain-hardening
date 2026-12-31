// Code assembled from v2's templates/*.j2: the static text is theirs, byte for
// byte; the Go between it does what each Jinja tag does. TestRenderMatchesV2
// compares the output with what ansible-core rendered from the templates.

package render

import (
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// npmrcSettings is templates/npmrc.j2: the npm settings, both the block merged into ~/.npmrc
// and npm's global config (files/user-config.sh npm-global).
// npm's global config keeps the script block (Decisions.ToolApprovals).
func npmrcSettings(w *writer, s Settings, d derived, _ Facts) {
	npmrcLines(w, s, d, s.NpmIgnoreScripts && !d.npmApproves)
}

func npmGlobal(w *writer, s Settings, d derived, _ Facts) { npmrcLines(w, s, d, s.NpmIgnoreScripts) }

func npmrcLines(w *writer, s Settings, d derived, ignoreScripts bool) {
	w.text(`; Managed by ansible-supply-chain-security
; npm config — npm-RECOGNISED keys only. Deployed both as per-user ~/.npmrc and
; as npm's resolved global config on non-apt layouts (e.g. /usr/etc/npmrc on
; NodeSource/nvm/fnm/volta). The pnpm-only keys (minimum-release-age*) are
; deliberately NOT emitted here: npm warns ` + "`" + `Unknown global config` + "`" + ` about them on
; every command (measured npm 11.19). pnpm 9 and 10 do read that global file, so
; ` + "`" + `ignore-scripts` + "`" + ` reaches them there and their age gate does not. See
; templates/etc-npmrc.j2 (ECH-196).
`)
	if d.npmApproves {
		w.text(`; npm 12 runs the install scripts of a dependency only if the project approves
; it: npm install-scripts approve NAME. true here turns that list off.
`)
	}
	w.line("ignore-scripts=", tf(ignoreScripts))
	w.text(`; audit: install-time vulnerability REPORT only. It prints counts and blocks
; nothing, and POSTs the dependency tree to the registry. Observability, not a
; gate — do not count it among the protections. See defaults/main.yml (npm_audit).
`)
	w.line("audit=", tf(s.NpmAudit))
	w.line("save-exact=", tf(s.NpmSaveExact))
	w.line("fund=", tf(s.NpmFund))
	w.line("update-notifier=", tf(s.NpmUpdateNotifier))
	if d.npmAge {
		w.line("min-release-age=", itoa(policy.NpmMinReleaseAgeDays(d.h)))
	}
	if d.npmAllowGit {
		w.text(`allow-git=none
`)
	}
	if d.npmIgnoreExtension {
		w.text(`ignore-extension=true
`)
	}
}

// etcNpmrc is templates/etc-npmrc.j2: /etc/npmrc.
func etcNpmrc(w *writer, s Settings, d derived, f Facts) {
	w.text(`; Managed by ansible-supply-chain-security
; System-wide npm config. npm reads this file as its global config only on
; Debian/Ubuntu apt npm, and where its prefix is /. npm keys only: npm 11.2.0 to
; 11.19.1 print ` + "`" + `Unknown global config` + "`" + ` about a pnpm key on every command, and
; pnpm does not read this file (MEASURED, pnpm 9.15.9 and 10.34.9 on Debian 13,
; Ubuntu 24.04 and the node image: pnpm reads <node prefix>/etc/npmrc, so
; /usr/etc/npmrc or /usr/local/etc/npmrc; pnpm 11 reads neither). The pnpm keys
; that were here protected no one. pnpm's settings are in ~/.config/pnpm.
;
; User-level config still wins: npm treats it as higher precedence.

`)
	w.line("ignore-scripts=", tf(s.NpmIgnoreScripts))
	w.line("audit=", tf(s.NpmAudit))
	w.line("save-exact=", tf(s.NpmSaveExact))
	w.line("fund=", tf(s.NpmFund))
	w.line("update-notifier=", tf(s.NpmUpdateNotifier))
	if d.npmAge {
		w.line("min-release-age=", itoa(policy.NpmMinReleaseAgeDays(d.h)))
	}
	if d.npmAllowGit {
		w.text(`allow-git=none
`)
	}
	if d.npmIgnoreExtension {
		w.text(`ignore-extension=true
`)
	}
}

// pnpmYAMLScripts is v2's choice of ignoreScripts.
func pnpmYAMLScripts(w *writer, s Settings) {
	w.text(`# So: true by default (strictly stronger: it also blocks a build the user
# later approves). false when pnpm_built_dependencies is non-empty, the same
# as pnpm-rc.j2 (pnpm 10) and the GitHub Action, because an operator who set an
# allowlist asked for approved builds to run, and under true no project's
# allowBuilds can take effect. The names in the list only reach pnpm 10.
`)
	if len(s.PnpmBuiltDependencies) > 0 {
		w.text(`ignoreScripts: false
`)
	} else {
		w.text(`ignoreScripts: true
`)
	}
}

// pnpmYAML is templates/pnpm-config.yaml.j2: pnpm 11+'s config.yaml.
func pnpmYAML(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Managed by ansible-supply-chain-security
#
# pnpm 11+ only reads settings from this YAML file (camelCase keys).
# It deliberately ignores ~/.npmrc, ~/.config/pnpm/rc (the older
# ini-format file), /etc/npmrc, and NPM_CONFIG_* environment
# variables for non-auth settings. See
# https://pnpm.io/settings : "Only auth and registry settings are
# read from .npmrc files. All other settings must be configured in
# pnpm-workspace.yaml or the global ~/.config/pnpm/config.yaml."
#
# This file is deployed alongside ~/.config/pnpm/rc (kept for pnpm
# 10 and earlier) so the host stays protected across pnpm version
# upgrades. They are NOT redundant — different pnpm majors read
# different files.
#
# Build-script allowlist note: pnpm 11 rejects ` + "`" + `onlyBuiltDependencies` + "`" + `
# in this global file (warns "Move them to a project-level
# pnpm-workspace.yaml"), and ignores ` + "`" + `allowBuilds` + "`" + ` here too (MEASURED:
# 11.28.12 warns and ignores it, 12.21.0 ignores it; esbuild stayed unbuilt
# with ERR_PNPM_IGNORED_BUILDS), so pnpm 11+ has no global allowlist: the
# packages are named per project, as ` + "`" + `allowBuilds` + "`" + ` in its pnpm-workspace.yaml.
#
# pnpm 10+ default-DENIES every dependency build script independently of
# ignoreScripts (the approve-builds gate; MEASURED on pnpm 10.34 / 11.28 /
# 12.18, 2026-11-08), so ` + "`" + `ignoreScripts: false` + "`" + ` does NOT "run all scripts".
#
# What ignoreScripts decides on pnpm 11+ (MEASURED on 11.28.12 and 12.21.0,
# 2026-11-19, a project depending on esbuild 0.25.0):
#   true  - no dependency build runs, SILENTLY (rc=0, no message), and a
#           project's ` + "`" + `allowBuilds: {esbuild: true}` + "`" + ` is silently inert too.
#           The project's own lifecycle scripts are blocked.
#   false - a dependency named in the project's allowBuilds builds; any other
#           is refused loudly (ERR_PNPM_IGNORED_BUILDS, rc=1). The project's
#           own lifecycle scripts (package.json postinstall etc.) run.
# A project can also set ` + "`" + `ignoreScripts: false` + "`" + ` in its own
# pnpm-workspace.yaml, which outranks this file (MEASURED, same versions).
#
`)
	if s.Decisions.ToolApprovals {
		w.text(`# So: false. pnpm names the packages that it did not build, and pnpm
# approve-builds allows one for the project.
ignoreScripts: false
`)
	} else {
		pnpmYAMLScripts(w, s)
	}
	w.line("minimumReleaseAge: ", itoa(policy.PnpmMinReleaseAgeMinutes(d.h)))
	w.line("minimumReleaseAgeStrict: ", tf(s.PnpmMinReleaseAgeStrict))
	if len(s.PnpmMinReleaseAgeExclude) > 0 {
		w.text(`minimumReleaseAgeExclude:
`)
		for _, p := range s.PnpmMinReleaseAgeExclude {
			w.line(`  - "`, p, `"`)
		}
	} else {
		w.text(`minimumReleaseAgeExclude: []
`)
	}
	w.text(`blockExoticSubdeps: true
# Store integrity (see defaults/main.yml): hash-checks the store against the
# lockfile. Readable from this global file, unlike onlyBuiltDependencies.
`)
	w.line("verifyStoreIntegrity: ", tf(s.PnpmVerifyStoreIntegrity))
	if s.PnpmPreferFrozenLockfile != nil {
		w.text(`# Written only because pnpm_prefer_frozen_lockfile was set explicitly:
# an explicit value turns OFF pnpm's own CI frozen-lockfile default on pnpm 10.x
# (10.34.9 still), 11 before 11.28.1 and 12 before 12.8.0. MEASURED with CI=true
# and an out-of-sync lockfile: those versions rewrote the lockfile with the key
# set and refused without it (ERR_PNPM_OUTDATED_LOCKFILE).
`)
		w.line("preferFrozenLockfile: ", tf(*s.PnpmPreferFrozenLockfile))
	}
}

// pnpmRC is templates/pnpm-rc.j2: pnpm 10's rc.
func pnpmRC(w *writer, s Settings, d derived, f Facts) {
	w.text(`; Managed by ansible-supply-chain-security
`)
	w.line("minimum-release-age=", itoa(policy.PnpmMinReleaseAgeMinutes(d.h)))
	w.line("minimum-release-age-strict=", tf(s.PnpmMinReleaseAgeStrict))
	for _, p := range s.PnpmMinReleaseAgeExclude {
		w.line("minimum-release-age-exclude[]=", p)
	}
	if s.Decisions.PnpmRCBlockExoticSubdeps {
		// DECISION FOR ERIC: action/harden.sh:3742's line, in place of the
		// role's note (to "the verifier reports a GAP there.") that it is not
		// written.
		w.text("block-exotic-subdeps=true\n")
	} else {
		w.text(`; block-exotic-subdeps is NOT emitted here (yet).
;
; It refuses git / http(s) / tarball-URL SUBdependencies. pnpm 11+ enforces it
; by default but does not read this file at all (only config.yaml, where
; pnpm-config.yaml.j2 writes blockExoticSubdeps: true). pnpm 10.26.0 to 10.34.9
; have the control, off by default, and honour block-exotic-subdeps=true HERE
; (MEASURED with a tarball-URL dependency of a dependency; 10.25.0 has none). An
; earlier note called this line dead on pnpm 10 from ` + "`" + `pnpm add <tarball-url>` + "`" + ` on
; 10.34.5, but a direct exotic dependency is allowed by design and proves nothing.
; action/harden.sh writes it to rc. The role does not: tasks/pnpm.yml records
; pnpm older than 11 in the end-of-run "protections NOT applied" summary, and
; the verifier reports a GAP there.
`)
	}
	w.text(`; Store integrity (see defaults/main.yml): hash-check store contents against
; the lockfile.
`)
	w.line("verify-store-integrity=", tf(s.PnpmVerifyStoreIntegrity))
	if s.PnpmPreferFrozenLockfile != nil {
		w.text(`; Written only because pnpm_prefer_frozen_lockfile was set explicitly:
; an explicit value turns OFF pnpm's own CI frozen-lockfile default on pnpm 10.x
; (10.34.9 still), 11 before 11.28.1 and 12 before 12.8.0. MEASURED with CI=true
; and an out-of-sync lockfile: those versions rewrote the lockfile with the key
; set and refused without it (ERR_PNPM_OUTDATED_LOCKFILE).
`)
		w.line("prefer-frozen-lockfile=", tf(*s.PnpmPreferFrozenLockfile))
	}
	if d.pnpmRCApproves && len(s.PnpmBuiltDependencies) == 0 {
		w.text(`; pnpm 10 runs the build scripts of a dependency only if the project approves
; it: pnpm approve-builds. true here turns that list off. So does
; ignore-scripts=true in ~/.npmrc, which outranks this file.
ignore-scripts=false
`)
	} else if len(s.PnpmBuiltDependencies) > 0 {
		w.text(`; Explicit build-script allowlist (pnpm 10; pnpm 11+ does not read this file
; and has no global allowlist). Listed packages may run build
; scripts; everything else is blocked. Override the ignore-scripts=true of
; npm's global npmrc explicitly — pnpm reads that file too where it is
; <node prefix>/etc/npmrc, merges config per-key, and an
; omitted key here would let the system-wide value win (silently disabling
; this allowlist). The allowlist below is what actually constrains scripts.
ignore-scripts=false
`)
		for _, p := range s.PnpmBuiltDependencies {
			w.line("only-built-dependencies[]=", p)
		}
	} else {
		w.text(`; No build scripts allowed for any package — equivalent default-deny via the
; older mechanism (works on pnpm 8-11+). To allow specific packages to run
; build scripts, set pnpm_built_dependencies in role vars.
ignore-scripts=true
`)
	}
}

// yarnrc is templates/yarnrc.yml.j2: ~/.yarnrc.yml.
func yarnrc(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Managed by ansible-supply-chain-security
#
# enableHardenedMode (Yarn 4.0+) is the highest-value setting here — it
# instructs Yarn to query remote registries to validate that lockfile
# content matches what upstream actually published. This catches
# lockfile-tampering attacks (an attacker modifies yarn.lock to point at
# a malicious version). Yarn >= 4.0 honors the key; older versions warn
# on unknown keys but don't error. The role omits it on detected <4.0
# to keep logs clean; when Yarn isn't detectable at apply time we assume
# modern and emit it (downside on 3.x is a single warning per install).
# npmMinimalAgeGate (Yarn 4.10+) is INTEGER MINUTES, unquoted. Yarn 4.10.x
# reads a duration string as its leading integer ("2d" = 2 minutes); 4.11+
# parses it. Integer minutes mean the same on both (MEASURED 2026-11-19).
# Emitted unconditionally for forward-compat: in ~/.yarnrc.yml, Yarn < 4.10
# ignores the key with no warning (MEASURED 4.1.0, 4.9.4), and it becomes
# active as soon as Yarn is upgraded. tasks/yarn.yml records the inert case.
`)
	if policy.YarnTakesAgeGate(f.Yarn) || f.Held.YarnAge {
		w.line("npmMinimalAgeGate: ", itoa(policy.YarnMinimalAgeGate(d.h)))
	} else {
		w.text(`# It is left out here: Yarn 2 refuses every command with a key it does not know.
`)
	}
	w.line("enableScripts: ", tf(s.YarnEnableScripts))
	w.text(`defaultSemverRangePrefix: ""
enableTelemetry: false
`)
	w.line("enableImmutableInstalls: ", tf(s.YarnEnableImmutableInstalls))
	w.line("enableImmutableCache: ", tf(s.YarnEnableImmutableCache))
	w.line("checksumBehavior: ", s.YarnChecksumBehavior)
	if len(s.YarnUnsafeHTTPWhitelist) > 0 {
		w.text(`unsafeHttpWhitelist:
`)
		for _, h := range s.YarnUnsafeHTTPWhitelist {
			w.line(`  - "`, h, `"`)
		}
	} else {
		w.text(`unsafeHttpWhitelist: []
`)
	}
	if (policy.YarnHasHardenedMode(f.Yarn) || f.Held.YarnHardened) && s.YarnEnableHardenedMode {
		w.text(`enableHardenedMode: true
`)
	}
	// The template ends with a blank line, then a comment on why
	// approvedGitRepositories is not written: yarn 4.10.3 rejects the key and
	// with it every command.
	w.text(`
`)
}

// pipConf is templates/pip.conf.j2: pip.conf, per user and /etc/pip.conf.
func pipConf(w *writer, s Settings, d derived, f Facts) {
	w.text(`; Managed by ansible-supply-chain-security
[global]
`)
	w.line("disable-pip-version-check = ", tf(s.PipDisableVersionCheck))
	if s.PipAgeGate {
		w.text(`; pip's native age gate (pip 26.0+; accepted and inert below that -- MEASURED on
; ten pre-26 pips). MUST live under [global]: under [install] it does not cover
; ` + "`" + `pip download` + "`" + `, ` + "`" + `pip wheel` + "`" + ` or ` + "`" + `pip index` + "`" + `. Index filtering depends on trustworthy
; upload times. Tested pip 26 releases refused an index without timestamps.
`)
		if d.pipRelative {
			w.text(`; The wait is in days, counted back from each run. Only pip 26.1 and later take
; that. pip 26.0 stops with an error, so sch writes a date instead where it
; finds that pip, or Python 3.9, which gets no later one. To have the date, run
; sch apply --fixed-cutoff. Check direct URL and local installs separately.
`)
			w.line("uploaded-prior-to = ", policy.PipWait(d.h))
		} else {
			w.text(`; A fixed date needs refreshing. Check direct URL and local installs separately.
`)
			w.line("uploaded-prior-to = ", d.cut.Pip)
		}
	}
	if s.PipOnlyBinary {
		w.text(`
[install]
; Refuses sdists (source distributions) that pip RESOLVES, from an index or
; --find-links. Blocks a package whose setup.py runs code at install time. NOT an sdist named
; by path or URL: ` + "`" + `pip install ./x.tar.gz` + "`" + ` still runs its setup.py (MEASURED on
; pip 22.0.2 to 26.0.1); uv's no-build refuses that one too. NOTE: this does NOT cover the LiteLLM
; compromises of March and October 2026, which shipped their payload inside the
; WHEEL (.pth and sitecustomize.py startup hooks, or code run at import). Trade-off:
; sdist-only packages (rare for popular libs, common for niche/old/pre-release)
; will fail to install. For one package: pip install --no-binary=NAME NAME.
; For all: sch apply without --block-source-builds.
only-binary = :all:
`)
	}
}

// uvToml is templates/uv.toml.j2: uv.toml, per user and /etc/uv/uv.toml.
func uvToml(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Managed by ansible-supply-chain-security
#
# index-strategy = "first-index" closes the dependency-confusion attack
# class: if a package exists on the primary index, uv refuses to fall
# through to a secondary index even when the name matches. Without this,
# extra-index-url configurations can be exploited by an attacker
# publishing a same-named package to a public index. Universal across
# all current uv versions.
`)
	w.line(`index-strategy = "`, s.UVIndexStrategy, `"`)
	w.text(`
# Empty allow-insecure-host explicitly documents intent that no host
# gets TLS verification bypass. Override via the uv_allow_insecure_host
# role var if you have a private registry behind a self-signed cert.
`)
	if len(s.UVAllowInsecureHost) > 0 {
		w.text(`allow-insecure-host = [
`)
		for _, h := range s.UVAllowInsecureHost {
			w.line(`  "`, h, `",`)
		}
		w.text(`]
`)
	} else {
		w.text(`allow-insecure-host = []
`)
	}
	if d.uvRelative {
		w.text(`
# Reject packages published less than this long before each run. uv reads such
# a span from 0.9.17. An older uv refuses it and with it this whole file, so
# sch writes a date instead unless every uv that it finds is 0.9.17 or later.
# To have the date, run sch apply --fixed-cutoff.
`)
		w.line(`exclude-newer = "`, policy.UVWait(d.h), `"`)
	} else {
		uvDate(w, d)
	}
	w.text(`
`)
	if s.UVNoBuild {
		w.text(`# Force wheels only — blocks setup.py execution from source distributions.
no-build = true
`)
	}
	w.text(`
[pip]
# Verify hashes when present (lockfiles), but don't require them for
# ad-hoc installs.
verify-hashes = true
`)
}

// uvDate is the template's cutoff: a date.
func uvDate(w *writer, d derived) {
	w.text(`
# Reject packages published after this instant
`)
	w.line("# (release_age_hours = ", itoa(d.h), " back from the clock, rounded down to midnight UTC).")
	w.text(`# An absolute RFC 3339 instant, not a relative span. uv reads a span (48 hours)
# only from 0.9.17; older uv rejects it and with it this whole file, which is
# also written to /etc/uv/uv.toml for every uv on the host. It is set at
# apply time; where systemd runs supply-chain-age-gate-refresh.timer it is
# advanced in place, otherwise re-apply the role to advance it.
`)
	w.line(`exclude-newer = "`, d.cut.UV, `"`)
}

// bunfig is templates/bunfig.toml.j2: bun's global bunfig.
func bunfig(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Managed by ansible-supply-chain-security
#
# WHERE THIS FILE LIVES IS NOT ~/.bunfig.toml UNCONDITIONALLY.
# bun's global bunfig is $XDG_CONFIG_HOME/.bunfig.toml — dot-prefixed — when
# XDG_CONFIG_HOME is set, and $HOME/.bunfig.toml only when it is unset. There
# is NO fallback between them. tasks/bun.yml resolves the path; do not
# hardcode $HOME here or anywhere else.
#
# VERSION TIERING — MEASURED across bun 1.1.38 / 1.2.0 / 1.2.10 / 1.2.20 /
# 1.2.22 / 1.2.23 / 1.3.0 / 1.4.0:
#
#   ignoreScripts      INERT below bun 1.2.0. The GLOBAL bunfig and a LOCAL
#                      bunfig are both ignored there; only the CLI
#                      --ignore-scripts blocks lifecycle scripts on 1.1.x.
#                      Honoured 1.2.0 -> 1.4.0.
#   minimumReleaseAge  DOES NOT EXIST below bun 1.3.0 (absent through 1.2.23).
#                      Present 1.3.0 -> 1.4.0.
#   saveTextLockfile   bun 1.2.0+; older bun defaults to binary bun.lockb.
#   exact / auto = "disable"
#                      universal across 1.1.38 -> 1.4.0. auto = "disable" is
#                      still a valid enum value on 1.4.0 — do not "fix" it.
#
# Below its threshold a key is OMITTED rather than emitted-and-ignored, and
# tasks/bun.yml records the gap in skipped_protections so the end-of-run
# summary says the protection is missing instead of reporting it as applied.
#
# Version UNDETECTED at apply time (bun not installed yet, or ` + "`" + `bun --version` + "`" + `
# failed): emit everything. bun accepts unknown [install] keys SILENTLY
# (MEASURED on all eight versions above), so an over-emitted key is inert on
# old bun, while an under-emitted one would silently leave a modern bun
# unhardened. This is the opposite direction from composer's tiering, where
# the emit direction is the one that can brick the tool.
#
# FAIL-WHOLE HAZARD — read before adding a key or widening a value.
# bun rejects the ENTIRE bunfig on ONE bad value ("Invalid Bunfig: failed to
# load bunfig", exit 1) — MEASURED with a QUOTED minimumReleaseAge
# (minimumReleaseAge = "2d") on bun 1.3.0 through 1.4.3, which want a number
# of seconds there. bun 1.4.4 accepts a duration string (MEASURED), but this
# file is read by whatever bun the host has. It does not skip the bad key:
# every other key in this file goes with it AND bun itself stops working. So
# minimumReleaseAge is rendered through ` + "`" + `| int` + "`" + ` (bare integer seconds, which
# every bun from 1.3.0 accepts, never quoted, never a duration string) and
# tasks/bun.yml asserts the variable is a non-negative integer before this
# file is written.
#
# auto = "disable" affects ` + "`" + `bun install` + "`" + `'s fallback auto-install
# behavior (controlled by this global bunfig). It does NOT block
# ` + "`" + `bun run` + "`" + `'s runtime auto-install because bun's docs are explicit:
# "Currently, bunfig.toml is only automatically loaded for ` + "`" + `bun run` + "`" + `
# in a local project (it doesn't check for a global .bunfig.toml)."
# The ` + "`" + `bun run` + "`" + ` gap is closed by the bun PATH wrapper this role deploys
# when bun_path_wrapper=true, which injects --no-install on every
# runtime invocation.
#
# ignoreScripts is bun's real key for blocking lifecycle scripts
# (preinstall/install/postinstall/prepare). Earlier versions of this
# template wrote ` + "`" + `lifecycleScripts = false` + "`" + ` — a made-up key that bun
# silently ignored, so install-time scripts ran despite the claim.
# Caught 2026-05-28 during a fresh taxonomy audit (Axis 3: made-up keys).
[install]
`)
	if policy.BunHasMinReleaseAge(f.Bun) {
		w.line("minimumReleaseAge = ", itoa(policy.BunMinReleaseAgeSeconds(d.h)))
	}
	w.line("exact = ", tf(s.BunExact))
	if policy.BunHasIgnoreScripts(f.Bun) {
		if s.Decisions.ToolApprovals {
			w.text(`# false: bun itself runs the scripts of a dependency only if it is in the
# project's trustedDependencies or in bun's own short list. true turns both off.
`)
		}
		w.line("ignoreScripts = ", tf(s.BunIgnoreScripts && !s.Decisions.ToolApprovals))
	}
	w.line(`auto = "`, s.BunAuto, `"`)
	if policy.BunHasTextLockfile(f.Bun) && s.BunSaveTextLockfile {
		w.text(`saveTextLockfile = true
`)
	}
	if s.BunSecurityScanner != "" {
		w.text(`
# Hook bun install into a third-party security scanner that implements
# Bun.Security.Scanner ({ version: '1', scan: async ({packages}) => Advisory[] }).
# Socket publishes @socketsecurity/bun-security-scanner on npm — install
# per-project with ` + "`" + `bun add -d <name>` + "`" + ` so bun's resolver finds it. If the
# scanner package isn't installed in the project being installed against,
# bun install will fail loudly — that's why this section is opt-in via
# the bun_security_scanner role variable (empty by default).
[install.security]
`)
		w.line(`scanner = "`, s.BunSecurityScanner, `"`)
	}
}

// cargoConfig is templates/cargo-config.toml.j2: $CARGO_HOME/config.toml.
func cargoConfig(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Managed by ansible-supply-chain-security
# Cargo supply-chain hardening — system defaults.
#
# Cargo's hardening surface is narrow. The biggest gaps cargo CANNOT close:
#   - build.rs always executes during ` + "`" + `cargo build` + "`" + ` / ` + "`" + `cargo install` + "`" + `
#   - proc-macro crates execute Rust code at compile time
#   - Cargo has no equivalent of npm's --ignore-scripts
#
# This config sets the cargo-level knobs that actually have meaning on
# Linux, then defers the bulk of defense to companion tools (cargo-audit,
# cargo-vet) available as optional detection tools (cargo_audit_tools).
#
# What previous versions of this file got wrong:
#   - [http] check-revoke is a Windows-only setting (CertGetCertificateChain
#     CRL/OCSP toggle). Linux cargo ignores it. Removed.
#   - [build] dep-info-basedir is a build-artifact path prefix, not a
#     locking/security knob. Removed.

[net]
# Use git CLI for fetches so SSH config, proxy settings, system CA bundles,
# and TLS material under /etc/ssl are respected. Cargo's internal libgit2
# path ignores ~/.ssh/config — fetches of git dependencies behind a
# corporate proxy or auth-required mirror silently fail or fall back to
# unauthenticated paths.
git-fetch-with-cli = true

# Retry transient network failures. Not security per se, but a missing
# retry on an interrupted crate fetch can cause CI to fall back to a
# cached older revision in ways that mask version-pin drift.
retry = 3
`)
	if s.Decisions.CargoWait {
		w.text(`
[registry]
# Cargo 1.100 and later take no release younger than this into a project's
# Cargo.lock. An older Cargo ignores it (1.99 says so in a warning).
`)
		w.line(`global-min-publish-age = "`, policy.CargoGlobalMinPublishAge(d.h), `"`)
	}
	if s.CargoInstallRoot != "" {
		w.text(`
[install]
# ` + "`" + `cargo install` + "`" + ` output location. Default ~/.cargo/bin is per-user and
# writable from any process running as that user. Setting this to a
# system-managed path lets you wrap the directory with stricter
# permissions, immutable-filesystem mounts, or AppArmor rules. Opt-in
# via the cargo_install_root role var.
`)
		w.line(`root = "`, s.CargoInstallRoot, `"`)
	}
}

// cargoCooldown is templates/cargo-cooldown.toml.j2: $CARGO_HOME/cooldown.toml.
func cargoCooldown(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Cargo publish-age gate — supply-chain-hardening.
# Managed by ansible-supply-chain-security. Local edits are overwritten.
#
# Cargo runs build.rs and proc-macro code at COMPILE time with the building
# user's full privileges, before any of your code is called, and has no
# --ignore-scripts equivalent (see cargo-config.toml.j2). Refusing to RESOLVE
# a too-new version is therefore the only control that prevents execution.
#
# Sizing the window: registry compromises of this class are caught and yanked
# within hours — the 2026-08-20 crates.io incident poisoned three crates for
# 86, 90 and 107 minutes respectively. A window of a day or more makes that
# class unresolvable.
#
# CONFIG PRECEDENCE (cargo-cooldown, strongest first)
#   1. environment variables (COOLDOWN_*)
#   2. active member cooldown.toml
#   3. workspace / crate root cooldown.toml
#   4. $CARGO_HOME/cooldown.toml   <-- this file
#
# We deploy at level 4 deliberately. It is the only level that applies to
# EVERY project on the host without per-repo opt-in. Note the corollary:
# a repo that ships its own cooldown.toml overrides this file. That is
# cargo-cooldown's design, not something the role can close — treat a
# committed cooldown.toml in an untrusted repo as a hardening bypass.
#
# NO LONGER TRUE as of the cargo wrapper's environment pinning: the wrapper
# exports COOLDOWN_MINUTES / _INCOMPATIBLE_PUBLISH_AGE / _LOCKFILE_BASELINE /
# _ENFORCEMENT before dispatching, and the environment outranks all three file
# levels, so this file's window wins over a repo-local one. Two residuals: the
# repo file still supplies [[allow.exact]] rules (pinning does not touch those),
# and a caller who reaches cargo WITHOUT the wrapper is back to file precedence.

[cooldown]
# "deny" = fail the command and restore the original Cargo.lock when a
# resolved version is younger than the window. The alternative,
# "fallback", downgrades to the newest acceptable version and only warns
# — which is a fail-open posture and is NOT what we want as a default.
`)
	w.line(`incompatible-publish-age = "`, s.CargoCooldownViolationAction, `"`)
	w.text(`
# "floor": versions already present in an existing Cargo.lock are accepted
# as a baseline even if they are younger than the window. Without this,
# every existing lockfile on the host would start failing builds the first
# time the gate is applied, which is how a security control gets disabled
# by an irritated developer within the hour.
#
# Scope: the gate therefore applies to NEW OR CHANGED resolutions, not to
# versions a lockfile already pins. A build reusing an existing Cargo.lock
# succeeds even under a window wide enough to reject every crate on the
# registry; the same build with the lockfile removed is refused. That split
# is deliberate — resolving a newly published version is the gate's job,
# and holding an already-pinned one is the wrapper's --locked half.
lockfile-baseline = "floor"

fallback-accept = "auto"

[registry]
# Derived from the role-wide ` + "`" + `release_age_hours` + "`" + ` knob (the same one that
# drives the npm/pnpm/bun age gates), so one setting moves every ecosystem
# together. Default 48h.
#
# Anything >= 24h defeats the incident class described above. Longer
# windows trade freshness for safety; 14 days is cargo-cooldown's own
# suggested default if you want to be conservative.
`)
	w.line(`global-min-publish-age = "`, policy.CargoGlobalMinPublishAge(d.h), `"`)
	if len(s.CargoCooldownAllowExact) > 0 {
		w.text(`
# Operator-supplied escape hatches: exact (crate, version) pairs admitted
# regardless of age. Use for a known-good release you need before the
# window elapses. Prefer this over lowering global-min-publish-age, which
# weakens the gate for every crate at once.
`)
		for _, a := range s.CargoCooldownAllowExact {
			w.text(`[[allow.exact]]
`)
			w.line(`crate = "`, a.Crate, `"`)
			w.line(`version = "`, a.Version, `"`)
		}
	}
}

// containersRegistries is templates/containers-registries.conf.j2: /etc/containers/registries.conf.
func containersRegistries(w *writer, s Settings, d derived, f Facts) {
	w.text(`# Managed by ansible-supply-chain-security
#
# Note: podman's search-registry list is host-only — entries here MUST be
# bare hosts (docker.io, ghcr.io), not paths (ghcr.io/myorg). The role's
# podman_allowed_registries var may include path-qualified entries to
# restrict policy.json at the sub-namespace level; this template strips
# anything after the first / so registries.conf gets valid host values.
# The path-level restriction is enforced by /etc/containers/policy.json,
# not this file. See defaults/main.yml for the asymmetry note.
#
# short-name-mode = "enforcing" forces every short-name pull (` + "`" + `podman
# pull alpine` + "`" + `) to resolve to a fully-qualified name interactively or
# fail in non-interactive contexts. The search list below is consulted
# to populate the interactive prompt.

`)
	// podman_allowed_registries | map('regex_replace', '/.*', '') | unique |
	// map('to_json') | join(', '): the hosts, each once, in order, as JSON
	// strings (registryRe leaves nothing to escape).
	var hosts []string
	for _, r := range s.PodmanAllowedRegistries {
		h, _, _ := strings.Cut(r, "/")
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	for i, h := range hosts {
		hosts[i] = `"` + h + `"`
	}
	w.line("unqualified-search-registries = [", strings.Join(hosts, ", "), "]")
	w.text(`
short-name-mode = "enforcing"
`)
}

// profileEnv is templates/supply-chain-env.sh.j2: /etc/profile.d/supply-chain-hardening.sh.
func profileEnv(w *writer, s Settings, d derived, f Facts) {
	w.text(`#!/bin/sh
# Managed by ansible-supply-chain-security
# System-wide supply chain hardening — loaded by /etc/profile.d/

# === npm / pnpm / yarn / bun ===
`)
	if d.npmEnvApproves {
		w.text(`# NPM_CONFIG_IGNORE_SCRIPTS is left out: each npm found at apply time is 12 or
# later and each pnpm 10 or later. These run only the install scripts that a
# project approves.
`)
	} else {
		w.line("export NPM_CONFIG_IGNORE_SCRIPTS=", tf(s.NpmIgnoreScripts))
	}
	w.line("export NPM_CONFIG_AUDIT=", tf(s.NpmAudit))
	w.line("export NPM_CONFIG_SAVE_EXACT=", tf(s.NpmSaveExact))
	w.line("export NPM_CONFIG_FUND=", tf(s.NpmFund))
	w.line("export NPM_CONFIG_UPDATE_NOTIFIER=", tf(s.NpmUpdateNotifier))
	if d.npmAge {
		w.text(`# Left out, here and in the npmrc files, where the npm found at apply time is
# 11.2.0 to 11.9.0, which warns about it on every command: defaults/main.yml.
`)
		w.line("export NPM_CONFIG_MIN_RELEASE_AGE=", itoa(policy.NpmMinReleaseAgeDays(d.h)))
	}
	if d.npmAllowGit {
		w.text(`# allow-git=none is in ~/.npmrc and npm's global config too, but a redirected
# user config (NPM_CONFIG_USERCONFIG, which actions/setup-node exports) skips
# ~/.npmrc, and this variable also outranks a project's own .npmrc
# allow-git=all (MEASURED on npm 11.9.0 to 12.2.3). Left out where the npm
# found at apply time is 11.2.0 to 11.8.x, which warn ` + "`" + `Unknown env config
# "allow-git"` + "`" + ` on every command when it is set (MEASURED). See
# sch_npm_writes_allow_git in defaults/main.yml.
export NPM_CONFIG_ALLOW_GIT=none
`)
	}
	if d.npmIgnoreExtension {
		w.text(`# npm 12 runs the .npm-extension.cjs of a project at each install. The variable
# outranks an ignore-extension=false in the .npmrc of the same project (MEASURED,
# 12.2.3). For one command of your own: --ignore-extension=false
export NPM_CONFIG_IGNORE_EXTENSION=true
`)
	}
	w.text(`# pnpm 11+ reads pnpm_config_* from the environment, and it outranks a
# project's pnpm-workspace.yaml (MEASURED on 11.0.0, 11.0.9, 11.28.13 and
# 12.21.0: a workspace minimumReleaseAge: 0 resolved the version the gate
# refuses only without it). Lowercase: the uppercase form is read only from
# 11.0.6. pnpm 10 reads neither, and npm never reads pnpm_config_*.
# The exclude list is the operator's own (pnpm_minimum_release_age_exclude),
# as a JSON array: a workspace minimumReleaseAgeExclude otherwise still exempts
# the packages it names from the age above. pnpm 12 ignores an empty value, so
# no exclusions is written as [].
# pnpm_config_ignore_scripts is deliberately NOT exported, either way: true
# also silently skips the builds a project approves with its own
# ` + "`" + `ignoreScripts: false` + "`" + ` + allowBuilds (the route defaults/main.yml documents
# for pnpm 11+), and false would override a project's own ignoreScripts: true.
`)
	w.line("export pnpm_config_minimum_release_age=", itoa(policy.PnpmMinReleaseAgeMinutes(d.h)))
	w.line("export pnpm_config_minimum_release_age_exclude=", shellQuote(d.pnpmExcludes))
	// Decision 50 (v3's, not v2's: rule 1.11; TestRenderMatchesV2 puts it
	// into v2's bytes as v3Additions).
	w.text(`# pnpm 11+ installs a release younger than minimumReleaseAge, where no older
# one fits the range, when minimumReleaseAgeStrict is off. 11.0.0 to 11.0.3 and
# 12.0.0 to 12.2.1 leave it off when nothing sets it, and a project's
# pnpm-workspace.yaml can turn it off; this outranks both, and only the word
# true turns it on (MEASURED, decision 50; not in v2). pnpm 10 is strict
# whatever it says.
export pnpm_config_minimum_release_age_strict=true
`)
	w.text(`
# === Python (pip / uv) ===
`)
	w.line("export PYTHONDONTWRITEBYTECODE=", b01(s.PythonDontWriteBytecode))
	if s.pythonSafePath() {
		w.text(`# Opt-in (python_safe_path). Blocks stdlib module shadowing from the working
# directory. Inert below python 3.11 — tasks/pip.yml records that gap.
export PYTHONSAFEPATH=1
`)
	}
	w.line("export PIP_DISABLE_PIP_VERSION_CHECK=", b01(s.PipDisableVersionCheck))
	if s.PipAgeGate {
		w.text(`# pip's native age gate. The env layer is what still reaches ` + "`" + `python3 -m pip` + "`" + `
# when a caller passes --isolated or repoints PIP_CONFIG_FILE. pip 26.0+;
# accepted and inert below that (MEASURED). Absolute Z-suffixed instant only --
# see defaults/main.yml and the preflight assert.
`)
		w.cutoff("PIP_UPLOADED_PRIOR_TO", d.cut.Pip, d.pipAtLogin, d.h)
	}
	if d.cut.UVEnv != "" {
		w.text(`# Opt-in (uv_exclude_newer_env). The same cutoff as exclude-newer in uv.toml,
# and it outranks a project's own exclude-newer, in a login shell. Off by
# default because it also outranks a project that pins an earlier cutoff so
# its uv.lock stays valid on hosts without the role: see defaults/main.yml.
# Never empty and never a span: defaults/main.yml sets sch_uv_env_cutoff only
# to an absolute RFC 3339 instant (an empty value is exit 2 on every uv).
`)
		w.line("export UV_EXCLUDE_NEWER=", d.cut.UVEnv)
	}
	w.text(`export UV_LINK_MODE=copy
# Note: we deliberately do NOT set UV_NO_SYSTEM_CONFIG=1 here, even though
# uv 0.11.16+ supports it as a "block /etc/uv/ overrides" defense. The
# role deploys /etc/uv/uv.toml as the system-wide hardening fallback for
# sudo / non-deploying-user invocations (see tasks/uv.yml). Setting the
# env var would make uv ignore that file in PAM-loaded shells — the
# exact case the fallback exists for. The "defends against malicious
# /etc/uv/" reasoning is hollow anyway: an attacker who can write
# root:root /etc/uv/uv.toml can also edit /etc/environment to unset the
# env var. Defense lives in file permissions and integrity monitoring,
# not in a self-disarming env var.

# === Go ===
# Sumdb + proxy stay active. GOPRIVATE / GONOPROXY / GOINSECURE are exported
# empty so no value inherited through the environment exempts a module from
# sumdb checks, proxy traffic, or HTTPS (a ` + "`" + `go env -w` + "`" + ` value survives an empty
# export: see GONOSUMDB below). GOTOOLCHAIN
# locks to the installed toolchain to prevent auto-download of alternatives.
`)
	w.line("export GOSUMDB='", s.GoSumDB, "'")
	w.line("export GOPROXY='", s.GoProxy, "'")
	if s.GoFlagsMod != "" {
		w.line("export GOFLAGS='-mod=", s.GoFlagsMod, "'")
	}
	w.text(`# GOFLAGS is not written by default (goflags_mod: ""). Go's own default already
# refuses to edit go.mod/go.sum during a build, and an explicit -mod=readonly makes
# Go ignore a project's vendor/ directory (MEASURED; see defaults/main.yml).
`)
	w.line("export GOPRIVATE='", s.GoPrivate, "'")
	w.line("export GONOPROXY='", s.GoNoProxy, "'")
	w.line("export GOINSECURE='", s.GoInsecure, "'")
	w.text(`# GONOSUMDB is REAL and is a sumdb bypass. MEASURED on go1.27.0:
#   go env -w GONOSUMDB=example.com   -> rc 0, accepted
#   go env -w GONOSUMCHECK=1          -> unknown go command variable
# ` + "`" + `go help environment` + "`" + ` documents GOPRIVATE, GONOPROXY, GONOSUMDB together
# as prefixes 'not compared against the checksum database', and the
# GOINSECURE entry names GONOSUMDB as a way to disable sumdb validation.
# It was omitted because 10-go-adversarial.bats asserted it was not a real
# variable - a wrong test comment was the documented reason a recommended
# sweep (SOURCES.md:16) got dropped. Exported empty, like the other three.
#
# WHAT AN EMPTY EXPORT DOES NOT DO. It replaces a value inherited through the
# environment. It does NOT clear one written with ` + "`" + `go env -w` + "`" + ` (the per-user
# file ` + "`" + `go env GOENV` + "`" + ` names): Go treats an empty variable as unset and falls
# back to that file. MEASURED on go1.24.2 and go1.27.4: after
# ` + "`" + `go env -w GONOSUMDB='*'` + "`" + `, with GONOSUMDB='' exported, ` + "`" + `go env GONOSUMDB` + "`" + `
# still printed '*' and a fetch skipped the checksum database. The same holds
# for GOPRIVATE (both versions) and for GONOPROXY and GOINSECURE (go1.24.2).
# supply-chain-verify reports a sumdb exemption as a GAP and names the file;
# ` + "`" + `go env -u <KEY>` + "`" + ` removes it.
`)
	w.line("export GONOSUMDB='", s.GoNoSumDB, "'")
	w.text(`export GOTOOLCHAIN=local

# === PHP (Composer) ===
# Belt-and-suspenders for ` + "`" + `php composer.phar` + "`" + ` callers that bypass our
# /usr/local/bin/composer wrapper but inherit the system env. Composer
# 2.8.6+ honors COMPOSER_SKIP_SCRIPTS=<event,list> by skipping dispatch
# of any user-defined script registered for the named events. MEASURED:
# silently ignored on 2.2.6 (Ubuntu 22.04), 2.7.1 (Ubuntu 24.04), 2.8.4 and
# 2.8.5; honoured on 2.8.6+ — earlier comments here said 2.9, then 2.8.0.
# Below 2.8.6 this export is inert and the composer PATH wrapper is the
# only script-blocking layer; tasks/composer.yml records that in
# skipped_protections so the end-of-run summary says so. Below is
# the full enumeration from composer's ScriptEvents + PackageEvents +
# PluginEvents at the time of writing. Composer silently ignores unknown
# names, so extra events here are harmless if composer drops one in the
# future — but a NEW event added by composer that we don't list here
# slips through. The /usr/local/bin/composer wrapper is the primary
# protection; this env var is the backup for shells that bypass it.
export COMPOSER_SKIP_SCRIPTS='` + ComposerSkipScripts + `'
# COMPOSER_ALLOW_SUPERUSER is deliberately NOT exported here: only the composer
# wrapper sets it, for its own invocation. Exported host-wide it switched off
# composer's root guard for every caller that bypasses the wrapper (composer-real,
# ` + "`" + `php composer.phar` + "`" + `, a user-local composer). MEASURED (2.7.1, 2.11.2, outside a
# container): a non-interactive root run without it disables plugins ("Composer
# plugins have been disabled for safety") and runs ` + "`" + `sudo -K` + "`" + `; with it, a plugin
# the checkout's own allow-plugins enables ran as root.
# Publish-age gate, composer >= 2.11.0 (ignored below that). The env form is here
# because it outranks a checked-out composer.json: MEASURED on 2.11.1, a repo's
# "period": null or "block": false turns off the config.json gate but not these.
# A repo's "ignore" list still wins; see docs/limitations.md.
`)
	w.line("export COMPOSER_POLICY_COOLDOWN_PERIOD=", itoa(policy.ComposerCooldownSeconds(d.h)))
	w.text(`export COMPOSER_POLICY_COOLDOWN_BLOCK=1

# === Poetry ===
# Publish-age gate, poetry >= 2.4.0 (ignored below that). Integer days. This is the
# load-bearing layer: MEASURED on 2.5.1 it outranks a repo's poetry.toml, which
# outranks ~/.config/pypoetry/config.toml. A repo's exclude list still wins.
`)
	w.line("export POETRY_SOLVER_MIN_RELEASE_AGE=", itoa(policy.PoetryMinReleaseAgeDays(d.h)))
	w.text(`
# === Ruby (Bundler) ===
# Publish-age gate, bundler >= 4.0.13 (ignored below that). Integer days. This
# reaches accounts other than the deploying user, whose ~/.bundle/config is the
# only file the role writes. MEASURED on 4.0.24: a repo's .bundle/config still
# outranks it, and nothing gates ` + "`" + `gem install` + "`" + `; see docs/limitations.md.
`)
	w.line("export BUNDLE_COOLDOWN=", itoa(policy.BundlerCooldownDays(d.h)))
	if s.Decisions.CargoWait {
		w.text(`
# === Rust (Cargo) ===
# Publish-age gate, cargo >= 1.100.0. It goes before a config.toml of the
# person or of a project. The value has a space, so it is not in
# /etc/environment, which some scripts read word by word.
`)
		w.line("export CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE=", shellQuote(policy.CargoGlobalMinPublishAge(d.h)))
	}
	w.text(`
# === .NET (NuGet) ===
# This env var OVERRIDES signatureValidationMode in NuGet.Config in BOTH
# directions, on every SDK. MEASURED on 6.0.428, 8.0.424, 9.0.317 and 10.0.400
# (linux-arm64): DOTNET_NUGET_SIGNATURE_VERIFICATION=false disables signature
# enforcement even when tasks/nuget.yml has deployed
# signatureValidationMode=require — so leaving it unset lets any inherited
# ` + "`" + `false` + "`" + ` silently disarm the file. Pinning it true fixes the safe side of that
# conflict and does more than the file can on the 6.x tier, where the config
# key is accepted-and-inert: MEASURED, 6.0.428 parses require and restores an
# unsigned package anyway, but refuses with NU3004 once this is true. 8.0.424+
# enforce the config key unaided, so true is a no-op there beyond denying a
# later ` + "`" + `false` + "`" + ` the last word.
export DOTNET_NUGET_SIGNATURE_VERIFICATION=true
`)
}
