package render

import (
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

// The files Render returns, by name. The /etc and profile.d files are the
// template's output as Ansible's template and copy modules write it; the
// per-user ones (User...) as files/user-config.sh writes them, signed.
const (
	EtcNpmrc             = "etc-npmrc"                         // /etc/npmrc
	EtcPipConf           = "etc-pip.conf"                      // /etc/pip.conf
	EtcUVToml            = "etc-uv.toml"                       // /etc/uv/uv.toml
	ProfileEnv           = "profile-supply-chain-hardening.sh" // /etc/profile.d/supply-chain-hardening.sh
	ContainersPolicy     = "containers-policy.json"            // /etc/containers/policy.json
	ContainersRegistries = "containers-registries.conf"        // /etc/containers/registries.conf
	CargoCooldown        = "cargo-cooldown.toml"               // $CARGO_HOME/cooldown.toml (and root's)
	GradleInit           = "gradle"                            // $GRADLE_USER_HOME/init.d/supply-chain-security.gradle
	PoetryConfig         = "poetry"                            // ~/.config/pypoetry/config.toml (v2 writes it only where there is none)
	DenoCooldown         = "deno-cooldown"                     // /etc/profile.d/deno-cooldown.sh (alias mode only)
	NpqAliases           = "npq-aliases"                       // /etc/profile.d/npq-aliases.sh
	EnvBlock             = "env-block"                         // the block package envfile puts in /etc/environment
	NpmrcSettings        = "npmrc-settings"                    // the settings package npmrc merges into ~/.npmrc
	ZshenvBlock          = "zshenv-block"                      // the block package envfile puts first in macOS's /etc/zshenv

	UserPrefix = "user-" // + a selfcheck.Kind: a per-user file
)

// userFiles maps each per-user kind to its renderer.
var userFiles = map[selfcheck.Kind]func(*writer, Settings, derived, Facts){
	selfcheck.PnpmYAML:  pnpmYAML,
	selfcheck.PnpmRC:    pnpmRC,
	selfcheck.Yarn:      yarnrc,
	selfcheck.Pip:       pipConf,
	selfcheck.UV:        uvToml,
	selfcheck.Bun:       bunfig,
	selfcheck.Bundler:   bundlerConfig,
	selfcheck.Cargo:     cargoConfig,
	selfcheck.Maven:     text(mavenBody),
	selfcheck.NuGet:     text(nugetBody),
	selfcheck.Composer:  composerConfig,
	selfcheck.NpmGlobal: npmGlobal,
}

var systemFiles = map[string]func(*writer, Settings, derived, Facts){
	EtcNpmrc:             etcNpmrc,
	EtcPipConf:           pipConf,
	EtcUVToml:            uvToml,
	ProfileEnv:           profileEnv,
	ContainersPolicy:     containersPolicy,
	ContainersRegistries: containersRegistries,
	CargoCooldown:        cargoCooldown,
	GradleInit:           text(gradleInit),
	PoetryConfig:         poetryConfig,
	DenoCooldown:         denoCooldownAlias,
	NpqAliases:           text(npqAliases),
	EnvBlock:             envBlock,
	NpmrcSettings:        npmrcSettings,
}

// File is one rendered file.
type File struct {
	Name string
	Data []byte
}

// Render renders every file, sorted by name. It refuses what the role's
// asserts refuse (tests/v2golden runs them: a window below 1 hour, a cutoff
// v2's preflight would refuse, a pnpm package name outside v2's characters, a
// package exempt from both pnpm gates unless PnpmAllowlistConflictAction is
// "warn"), and, as v3 only, a window above 8760 hours and a tunable outside
// the characters that keep each file's structure (see validate).
func Render(s Settings, f Facts) ([]File, error) {
	d, err := s.derive(f)
	if err != nil {
		return nil, err
	}
	var out []File
	for name, fn := range systemFiles {
		var w writer
		fn(&w, s, d, f)
		out = append(out, File{name, w.bytes()})
		if name == ProfileEnv {
			zb, err := zshenvBlock(w.bytes())
			if err != nil {
				return nil, err
			}
			out = append(out, File{ZshenvBlock, zb})
		}
	}
	for kind, fn := range userFiles {
		var w writer
		fn(&w, s, d, f)
		data, err := selfcheck.Written(kind, w.bytes())
		if err != nil {
			return nil, err
		}
		out = append(out, File{UserPrefix + string(kind), data})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type writer struct{ b strings.Builder }

func (w *writer) text(s string) { w.b.WriteString(s) }

func (w *writer) line(parts ...string) {
	for _, p := range parts {
		w.b.WriteString(p)
	}
	w.b.WriteByte('\n')
}

func (w *writer) bytes() []byte { return []byte(w.b.String()) }

// cutoff exports a date in the profile.d script, or with atLogin what works
// it out at each login. derive takes only hours that CutoffWord takes, and a
// rolling date has its form.
func (w *writer) cutoff(name, date string, atLogin bool, hours int) {
	word := date
	if atLogin {
		if c, err := envfile.CutoffWord(hours, date); err == nil {
			w.text(`# The date is counted back from each login. Without date(1) it is the one of the
# last sch apply.
`)
			word = c
		}
	}
	w.line("export ", name, "=", word)
}

// MatchesGradleInit compares the entire script without evaluating build code.
func MatchesGradleInit(data []byte) bool { return string(data) == gradleInit }

func text(s string) func(*writer, Settings, derived, Facts) {
	return func(w *writer, _ Settings, _ derived, _ Facts) { w.text(s) }
}

// tf is Jinja's `| bool | lower` (and `| lower` of a boolean).
func tf(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// b01 is `| int` of a boolean.
func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func itoa(n int) string { return strconv.Itoa(n) }

// zshenvHeader opens sch's block in /etc/zshenv. No line of it names the
// block's markers (envfile refuses a block that does), and none holds a
// quote, a backslash, a $ or a backquote (envfile.ZshenvLine).
const zshenvHeader = `# The env layer of sch on macOS (decision 33). Every zsh reads /etc/zshenv
# first, login or not, interactive or not; bash and sh never read it. These
# are the variables /etc/profile.d/supply-chain-hardening.sh exports on Linux,
# with the same values. Each line sets its variable only where the
# environment does not have it yet (decision 35): a value set before, by the
# session or for one command, even an empty one, is kept, and a zsh started
# with none of them gets them all. A cutoff date is counted back from that
# moment. The block is first in the file (decision 37): a line above it could
# keep zsh from it. sch apply replaces the lines
# between the markers, and sch remove takes them out.
`

// zshenvBlock is the block for /etc/zshenv: for each export line of profile
// (the profile.d script), a fill line (envfile.FillLine), which sets the
// variable only where the environment does not have it, with the value
// single-quoted, so zsh expands, globs and splits nothing in it. A cutoff
// that the script counts at login is counted here too (envfile.FillCutoff). A value
// profileEnv quoted in a way this does not read, or one FillLine refuses, is
// refused: the block is then not written at all.
func zshenvBlock(profile []byte) ([]byte, error) {
	var w writer
	w.text(zshenvHeader)
	for _, l := range strings.Split(string(profile), "\n") {
		rest, ok := strings.CutPrefix(l, "export ")
		if !ok {
			continue
		}
		name, raw, ok := strings.Cut(rest, "=")
		if !ok {
			return nil, errors.New("render: an export line of the env layer has no value")
		}
		if hours, fixed, ok := envfile.ParseCutoffWord(raw); ok {
			line, err := envfile.FillCutoff(name, hours, fixed)
			if err != nil {
				return nil, errors.New("render: " + err.Error())
			}
			w.line(line)
			continue
		}
		val, ok := ShellUnquote(raw)
		if !ok {
			return nil, errors.New("render: a value of the env layer cannot be written to /etc/zshenv")
		}
		line, err := envfile.FillLine(name, val)
		if err != nil {
			return nil, errors.New("render: " + err.Error())
		}
		w.line(line)
	}
	return w.bytes(), nil
}

// ShellUnquote reads a word as sh does, for the words shellQuote and the
// templates write (the profile.d script's values, which sch verify compares
// with the environment): unquoted characters of shellQuote's safe set, '...' and
// "..." with nothing in it that sh would expand or escape. Anything else is
// not read (ok false).
func ShellUnquote(word string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(word); {
		c := word[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(word[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			b.WriteString(word[i+1 : i+1+j])
			i += j + 2
		case c == '"':
			j := strings.IndexByte(word[i+1:], '"')
			if j < 0 {
				return "", false
			}
			in := word[i+1 : i+1+j]
			if strings.ContainsAny(in, "$`\\!") {
				return "", false
			}
			b.WriteString(in)
			i += j + 2
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_@%+=:,./-", c) >= 0:
			b.WriteByte(c)
			i++
		default:
			return "", false
		}
	}
	return b.String(), true
}

// shellQuote is Ansible's `quote` filter, Python's shlex.quote: the text as it
// is when it holds only [A-Za-z0-9_@%+=:,./-] (and is not empty), else in
// single quotes, each ' written '"'"'.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_@%+=:,./-", c) >= 0) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// bundlerConfig is the ~/.bundle/config body of tasks/bundler.yml, without its
// BUNDLE_FROZEN (Settings says why).
func bundlerConfig(w *writer, _ Settings, d derived, _ Facts) {
	w.text("---\n# Managed by ansible-supply-chain-security\n")
	w.line(`BUNDLE_COOLDOWN: "`, itoa(policy.BundlerCooldownDays(d.h)), `"`)
	w.text("BUNDLE_DISABLE_CHECKSUM_VALIDATION: \"false\"\n")
}

// poetryConfig is the ~/.config/pypoetry/config.toml content of tasks/pip.yml.
func poetryConfig(w *writer, _ Settings, d derived, _ Facts) {
	w.text("[solver]\n")
	w.line("min-release-age = ", itoa(policy.PoetryMinReleaseAgeDays(d.h)))
}

// denoCooldownAlias is /etc/profile.d/deno-cooldown.sh of tasks/deno.yml, which
// v2 writes only with deno_path_wrapper off.
func denoCooldownAlias(w *writer, _ Settings, d derived, _ Facts) {
	w.text("#!/bin/sh\n# Managed by ansible-supply-chain-security\n")
	w.line("alias deno='command deno --minimum-dependency-age=", policy.DenoMinimumDependencyAge(d.h), "'")
}

// composerConfig is templates/composer-config.json.j2, Composer's config.json
// (both COMPOSER_HOME's and ~/.composer's; the role's leading "x" is transport
// and not here). The template's inline tags are followed as they render:
// the line break after `{% endif %}` is eaten (trim_blocks), so the audit
// block's closing brace follows its last value on the same line.
// block-abandoned is left out (Settings says why). "abandoned" comes last in
// its place: a line of that shape, with the brace after it, is one v2 wrote for
// Composer 2.7, so v2 and earlier builds still take the file as theirs
// (selfcheck: Composer's JSON carries no checksum, only known lines).
func composerConfig(w *writer, s Settings, d derived, f Facts) {
	w.text("{\n  \"config\": {\n    \"secure-http\": true,\n    \"lock\": true,\n    \"preferred-install\": \"dist\",\n    \"allow-plugins\": ")
	if s.ComposerAllowPlugins {
		w.text("true")
	} else {
		w.text("{}")
	}
	if policy.ComposerHasAudit(f.Composer) {
		w.text(",\n    \"audit\": {\n")
		if policy.ComposerHasAuditBlock(f.Composer) {
			w.text("      \"block-insecure\": " + tf(s.ComposerAuditBlockInsecure) + ",\n")
		}
		w.text("      \"abandoned\": \"" + s.ComposerAuditAbandoned + "\"    }")
	}
	w.text(",\n    \"policy\": {\n      \"cooldown\": {\n        \"period\": " + itoa(policy.ComposerCooldownSeconds(d.h)) +
		",\n        \"block\": true\n      }\n    }\n  }\n}\n")
}

// containersPolicy is templates/containers-policy.json.j2: registry pulls only
// from the allowed registries (a path-qualified entry allows that path).
func containersPolicy(w *writer, s Settings, _ derived, _ Facts) {
	w.text("{\n  \"default\": [\n    { \"type\": \"insecureAcceptAnything\" }\n  ],\n  \"transports\": {\n    \"docker\": {\n      \"\": [{ \"type\": \"reject\" }]")
	if len(s.PodmanAllowedRegistries) > 0 {
		w.text(",")
	}
	w.text("\n")
	for i, r := range s.PodmanAllowedRegistries {
		w.text("      \"" + r + "\": [\n        { \"type\": \"insecureAcceptAnything\" }\n      ]")
		if i < len(s.PodmanAllowedRegistries)-1 {
			w.text(",")
		}
		w.text("\n")
	}
	w.text("    }\n  }\n}\n")
}

// ComposerSkipScripts is COMPOSER_SKIP_SCRIPTS (templates/supply-chain-env.sh.j2
// and tasks/shell_env.yml) plus the operations event for lockfile installs.
const ComposerSkipScripts = "pre-install-cmd,post-install-cmd,pre-update-cmd,post-update-cmd,pre-status-cmd,post-status-cmd,pre-autoload-dump,post-autoload-dump,post-root-package-install,post-create-project-cmd,pre-archive-cmd,post-archive-cmd,pre-package-install,post-package-install,pre-package-update,post-package-update,pre-package-uninstall,post-package-uninstall,init,command,pre-file-download,post-file-download,pre-command-run,pre-pool-create,pre-operations-exec"

// envBlock is tasks/shell_env.yml's block for /etc/environment:
// sch_environment_pairs without the pairs that end in "=" (reject('match',
// '.*=$')), joined by newlines, with no newline at the end. v3 adds
// pnpm_config_minimum_release_age_strict=true (decision 50).
func envBlock(w *writer, s Settings, d derived, _ Facts) {
	age, git := "", ""
	if d.npmAge {
		age = itoa(policy.NpmMinReleaseAgeDays(d.h))
	}
	if d.npmAllowGit {
		git = "none"
	}
	ignoreScripts := tf(s.NpmIgnoreScripts)
	if d.npmEnvApproves {
		ignoreScripts = ""
	}
	extension := ""
	if d.npmIgnoreExtension {
		extension = "true"
	}
	goflags := ""
	if s.GoFlagsMod != "" {
		goflags = "-mod=" + s.GoFlagsMod
	}
	pairs := []string{
		"NPM_CONFIG_IGNORE_SCRIPTS=" + ignoreScripts,
		"NPM_CONFIG_AUDIT=" + tf(s.NpmAudit),
		"NPM_CONFIG_SAVE_EXACT=" + tf(s.NpmSaveExact),
		"NPM_CONFIG_FUND=" + tf(s.NpmFund),
		"NPM_CONFIG_UPDATE_NOTIFIER=" + tf(s.NpmUpdateNotifier),
		"NPM_CONFIG_MIN_RELEASE_AGE=" + age,
		"NPM_CONFIG_ALLOW_GIT=" + git,
		"NPM_CONFIG_IGNORE_EXTENSION=" + extension, // not v2's
		"pnpm_config_minimum_release_age=" + itoa(policy.PnpmMinReleaseAgeMinutes(d.h)),
		"pnpm_config_minimum_release_age_exclude=" + d.pnpmExcludes,
		"pnpm_config_minimum_release_age_strict=true", // decision 50 (not v2's)
		"PYTHONDONTWRITEBYTECODE=" + b01(s.PythonDontWriteBytecode),
		"PIP_DISABLE_PIP_VERSION_CHECK=" + b01(s.PipDisableVersionCheck),
		"UV_LINK_MODE=copy",
		"GOSUMDB=" + s.GoSumDB,
		"GOPROXY=" + s.GoProxy,
		"GOFLAGS=" + goflags,
		"GOPRIVATE=" + s.GoPrivate,
		"GONOPROXY=" + s.GoNoProxy,
		"GOINSECURE=" + s.GoInsecure,
		"GOTOOLCHAIN=local",
		"COMPOSER_SKIP_SCRIPTS=" + ComposerSkipScripts,
		"COMPOSER_POLICY_COOLDOWN_PERIOD=" + itoa(policy.ComposerCooldownSeconds(d.h)),
		"COMPOSER_POLICY_COOLDOWN_BLOCK=1",
		"BUNDLE_COOLDOWN=" + itoa(policy.BundlerCooldownDays(d.h)),
		"POETRY_SOLVER_MIN_RELEASE_AGE=" + itoa(policy.PoetryMinReleaseAgeDays(d.h)),
		"DOTNET_NUGET_SIGNATURE_VERIFICATION=true",
	}
	var kept []string
	for _, p := range pairs {
		if !strings.HasSuffix(p, "=") {
			kept = append(kept, p)
		}
	}
	w.text(strings.Join(kept, "\n"))
}
