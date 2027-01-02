//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/sources"
)

var settingDetails = map[string]string{
	"tool-override":    "A project setting selects a program or a module for a tool. Inspect it before use.",
	"project-plugin":   "The project declares a plugin for its package manager. Inspect the plugin source before running the tool.",
	"policy-override":  "A project setting may allow install scripts or remove a release-age delay. Check the effective manager configuration.",
	"tls-disabled":     "A project setting appears to disable certificate checking. Review the effective tool configuration.",
	"source-transport": "A dependency or submodule setting uses a local, external-helper or plain HTTP source, or a proxy or certificate file of the project. Verify the transport and origin.",
}

// settingsKind names the reader of a settings file, and is empty for other files.
func settingsKind(name string) string {
	base, parent := matchBase(name), matchBase(path.Dir(name))
	switch base {
	case ".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", "bunfig.toml":
		return base
	case "rust-toolchain", "rust-toolchain.toml":
		return "rust-toolchain"
	case "mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml":
		return "mise"
	case "config", "config.toml", "config.local.toml":
		if parent == ".cargo" && base != "config.local.toml" {
			return ".cargo"
		}
		if (parent == "mise" || parent == ".mise") && base != "config" {
			return "mise"
		}
	}
	if parent == "conf.d" && matchBase(path.Dir(path.Dir(name))) == "mise" && strings.HasSuffix(base, ".toml") {
		return "mise"
	}
	return ""
}

// settings reports what a project file sets for a tool, by the names that the
// tool itself uses, and each setting once.
func (s *scanner) settings(name, kind string, data []byte) {
	type place struct{ rule, setting string }
	seen := make(map[place]bool)
	found := make(map[string]bool)
	err := sources.Settings(kind, data, func(v sources.Setting) {
		for _, rule := range settingRules(kind, v) {
			setting := strings.Join(v.Keys, ".")
			if rule == "project-plugin" {
				setting = v.Keys[0]
			}
			if p := (place{rule, setting}); !seen[p] {
				seen[p], found[rule] = true, true
				s.add(Review, rule, name, v.Line, settingDetails[rule])
			}
		}
	})
	if err != nil && (kind != "rust-toolchain" || sources.MayHide(data, "path")) {
		s.unread(name, "Cannot read all project settings exactly.")
	}
	if err == nil {
		return
	}
	if kind == "rust-toolchain" && toolchainPath.Match(data) { // an older form, with nothing but the name
		s.add(Review, "tool-override", name, 0, settingDetails["tool-override"])
	}
	// The line patterns also read a damaged file.
	s.configLines(name, data, func(rule string, line int) {
		if !found[rule] {
			s.add(Review, rule, name, line, settingDetails[rule])
		}
	})
}

var toolchainPath = regexp.MustCompile(`^\s*(?:/|[A-Za-z]:\\)\S*\s*$`)

// plainKey is a setting without the dashes and capitals in which npm, pnpm and
// Yarn spell the same name differently.
func plainKey(key string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key))
}

var (
	programSettings = map[string][]string{
		".npmrc": {"scriptshell", "shell", "nodeoptions", "git", "editor", "viewer", "browser", "init.module", "initmodule",
			"pnpmfile", "globalpnpmfile", "userconfig", "globalconfig", "npmrcauthfile",
			"nodegyp", "python", "extensionfile", "prefix", "npmpath", "nodepath", "hooksdir", "usenodeversion", "nodemirror"},
		".yarnrc":             {"yarnpath", "scriptshell"},
		".yarnrc.yml":         {"yarnpath", "injectenvironmentfiles"},
		"pnpm-workspace.yaml": {"scriptshell", "nodeoptions", "pnpmfile", "globalpnpmfile", "userconfig", "globalconfig", "npmrcauthfile"},
		"bunfig.toml":         {"preload", "test.preload", "install.security.scanner"},
	}
	pluginSettings = map[string][]string{
		".yarnrc.yml":         {"plugins"},
		"pnpm-workspace.yaml": {"configdependencies"},
		"bunfig.toml":         {"serve.static.plugins"},
	}
	// Lists of exceptions: a pattern for every package takes the protection away.
	exceptionSettings = []string{"minreleaseageexclude", "minimumreleaseageexclude", "install.minimumreleaseageexcludes", "npmpreapprovedpackages",
		"onlybuiltdependencies", "allowbuilds"}
	// Settings that lead downloads through another host.
	detours       = []string{"proxy", "httpproxy", "httpsproxy", "ca", "cafile", "cainfo", "httpscafilepath", "unsafehttpwhitelist"}
	cargoPrograms = []string{"rustc", "rustdoc", "rustc-wrapper", "rustc-workspace-wrapper", "runner", "linker", "credential-provider",
		"global-credential-providers", "credential-alias", "credential-process", "browser", "include"}
	loadingEnv = []string{"PATH", "NODE_OPTIONS", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "RUSTC", "RUSTC_WRAPPER", "BASH_ENV", "PYTHONSTARTUP", "BUN_OPTIONS"}
)

func settingRules(kind string, v sources.Setting) (rules []string) {
	if len(v.Keys) == 0 {
		return nil
	}
	first, last := v.Keys[0], v.Keys[len(v.Keys)-1]
	value := strings.TrimSpace(v.Value)
	low := strings.ToLower(value)
	unset := value == "" || low == "null" || low == "false" || v.Empty
	if kind == "mise" || kind == "rust-toolchain" {
		if miseProgram(kind, v.Keys, low) && !v.Empty {
			return []string{"tool-override"}
		}
		return nil
	}
	if !unset && slices.Contains(detours, plainKey(last)) && !ownValue.MatchString(value) {
		rules = append(rules, "source-transport")
	} else if open := strings.TrimPrefix(low, "sparse+"); strings.HasPrefix(open, "http://") || strings.HasPrefix(open, "git://") || strings.HasPrefix(open, "file:") || strings.HasPrefix(open, "ext::") {
		if k := plainKey(last); k == "registry" || strings.HasSuffix(k, ":registry") || k == "npmregistryserver" || k == "url" || k == "index" ||
			kind == "bunfig.toml" && len(v.Keys) > 1 && v.Keys[1] == "scopes" || kind == "pnpm-workspace.yaml" && plainKey(first) == "registries" {
			rules = append(rules, "source-transport")
		}
	}
	if kind == ".cargo" {
		flags := (last == "rustflags" || last == "rustdocflags") && cargoFlag.MatchString(linkerMode.ReplaceAllString(value, ""))
		if strings.Contains(last, "credential-provider") && cargoKeeper.MatchString(value) {
			return rules
		}
		env := first == "env" && len(v.Keys) > 1 && slices.Contains(loadingEnv, strings.ToUpper(v.Keys[1]))
		if !unset && (flags || env || slices.ContainsFunc(v.Keys, func(k string) bool { return slices.Contains(cargoPrograms, k) })) {
			rules = append(rules, "tool-override")
		}
		return rules
	}
	key := plainKey(first)
	if kind == "bunfig.toml" {
		key = plainKey(strings.Join(v.Keys, "."))
	}
	has := func(list []string) bool {
		return slices.ContainsFunc(list, func(k string) bool { return key == k || strings.HasPrefix(key, k+".") || strings.HasPrefix(key, k+":") })
	}
	if has(programSettings[kind]) && !unset {
		rules = append(rules, "tool-override")
	}
	if has(pluginSettings[kind]) && !unset {
		rules = append(rules, "project-plugin")
	}
	if loosens(key, last, low, v.Empty) {
		rules = append(rules, "policy-override")
	}
	if k := plainKey(last); (k == "strictssl" || k == "enablestrictssl") && low != "true" && low != "1" {
		rules = append(rules, "tls-disabled")
	}
	return rules
}

// ownValue is a proxy from the environment of the user, or this computer.
var ownValue = regexp.MustCompile(`^(?:\$\{[A-Za-z_]+(?::?-)?\}|localhost|127\.0\.0\.1)$`)

var (
	// cargoFlag finds compiler flags that select a linker, a compiler back end, a
	// plugin or a file with more flags.
	cargoFlag = regexp.MustCompile(`linker=|codegen-backend=|--ld-path|-fuse-ld=\S*[/\\]|(?:^|[ =,])-B|-specs|-wrapper|plugin|(?:^|[ =])@[\w./\\~-]`)
	// What the linker knows by these names is no folder of programs.
	linkerMode = regexp.MustCompile(`-B(?:static|dynamic|group|shareable|symbolic(?:-functions|-non-weak(?:-functions)?)?)\b`)
	// The places for a password that are part of Cargo.
	cargoKeeper = regexp.MustCompile(`^cargo:(?:token|libsecret|wincred|macos-keychain)$`)
	waiting     = regexp.MustCompile(`^([0-9][0-9_]*(?:\.[0-9]+)?)\s*(ms|s|m|h|d|w)?$`)
)

// waits tells whether a waiting time is one day or longer. Hardly any bad
// release is found within minutes.
func waits(value string, unit time.Duration) bool {
	part := waiting.FindStringSubmatch(value)
	if part == nil {
		return false
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(part[1], "_", ""), 64)
	switch part[2] {
	case "ms":
		unit = time.Millisecond
	case "s":
		unit = time.Second
	case "m":
		unit = time.Minute
	case "h":
		unit = time.Hour
	case "d":
		unit = 24 * time.Hour
	case "w":
		unit = 7 * 24 * time.Hour
	}
	return err == nil && n*float64(unit) >= float64(24*time.Hour)
}

// loosens judges the settings for install scripts and the release age. A tool can
// take a value that is neither true nor false for either of them.
func loosens(key, last, value string, empty bool) bool {
	on, off := value == "true" || value == "1", value == "false" || value == "0"
	switch key {
	case "ignorescripts", "install.ignorescripts", "strictdepbuilds", "minimumreleaseagestrict", "strictallowscripts", "ignoreextension",
		"enablehardenedmode", "blockexoticsubdeps":
		return !on
	case "noignorescripts", "enablescripts", "dangerouslyallowallscripts", "dangerouslyallowallbuilds":
		return !off
	case "minreleaseage": // npm counts days
		return !waits(value, 24*time.Hour)
	case "minimumreleaseage", "npmminimalagegate":
		return !waits(value, time.Minute)
	case "install.minimumreleaseage":
		return !waits(value, time.Second)
	case "allowgit", "allowremote", "allowfile":
		return value != "none" && value != "root"
	case "checksumbehavior":
		return value != "throw"
	case "before":
		return true
	case "neverbuiltdependencies":
		return empty // pnpm 10 then builds everything
	}
	if slices.Contains(exceptionSettings, key) {
		return everyPackage(value) || plainKey(last) != key && everyPackage(last) && value != "false"
	}
	return false
}

// everyPackage finds a pattern for all packages or nearly all, such as "*",
// "*e*" or "!x".
func everyPackage(pattern string) bool {
	wild := strings.IndexAny(pattern, "*?{[!")
	return wild >= 0 && wild < 3 && !(strings.HasPrefix(pattern, "@") && strings.Trim(pattern[:wild], "@/ ,") != "")
}

// miseProgram covers rustup and mise. Both can start a tool from the checkout.
func miseProgram(kind string, keys []string, value string) bool {
	last := keys[len(keys)-1]
	if kind == "rust-toolchain" {
		return keys[0] == "toolchain" && last == "path" && value != ""
	}
	switch {
	case strings.Contains(value, "exec("), keys[0] == "hooks", keys[0] == "plugins":
		return true
	case keys[0] == "tools":
		return strings.HasPrefix(value, "path:") || last == "path" || last == "postinstall"
	case keys[0] == "env" && len(keys) > 1:
		return keys[1] == "_" || slices.Contains(loadingEnv, strings.ToUpper(keys[1]))
	}
	return false
}

// toolVersions reads the .tool-versions of asdf and mise, in which a version can
// be a folder of the checkout.
func (s *scanner) toolVersions(name string, data []byte) {
	n := 0
	for raw := range bytes.Lines(data) {
		n++
		line, _, _ := strings.Cut(string(raw), "#")
		for i, field := range strings.Fields(line) {
			if i > 0 && strings.HasPrefix(field, "path:") {
				s.add(Review, "tool-override", name, n, settingDetails["tool-override"])
				return
			}
		}
	}
}

// Corepack takes these from a project file. They let it run a package manager
// from an address that the project names, or without a check of its signature.
var corepackSetting = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?COREPACK_(?:NPM_REGISTRY|ENABLE_UNSAFE_CUSTOM_URLS|INTEGRITY_KEYS)[ \t]*[=:]`)
