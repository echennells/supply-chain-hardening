//go:build linux || darwin

package verify

import (
	"slices"
	"strconv"
	"strings"
)

// Decision 69. These are additional names shared by tools. programWide
// covers the loader, shell, Git, SSH and TLS. A reviewed value or a more
// precise inventory match still takes precedence over this fallback.
func generalSetting(name string) bool {
	// Proxy spellings are the exception. POSIX names such as PATH and
	// HOME are exact, just as they are for the corresponding checks.
	if proxyEnvName(name) || asciiLower(name) == "no_proxy" {
		return true
	}
	switch name {
	case "TMPDIR", "TEMPDIR", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA",
		"CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "CA_BUNDLE",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "EDITOR", "VISUAL", "BROWSER",
		"SHELL", "HOME", "PATH", "PREFIX", "DESTDIR", "CC", "CXX", "PROMPT_COMMAND",
		"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH":
		return true
	}
	return strings.HasPrefix(name, "XDG_")
}

// goSettingName is a fallback after the exact inventory and manager
// selectors. Keep compact names (GOTOOLCHAIN), GO_ names and extensions
// of a known Go setting. A different namespace such as GOLDEN_BUILD_ID
// does not belong to Go just because its first two letters match.
func goSettingName(name string) bool {
	if !strings.HasPrefix(name, "GO") {
		return false
	}
	stem, _, split := strings.Cut(name, "_")
	if !split || stem == "GO" {
		return true
	}
	invIdxOnce.Do(invIndex)
	for _, r := range invIdxExact[envKey(stem)] {
		if r.tool == "go" {
			return true
		}
	}
	return false
}

// settingTools supplies readers when no inventory identifies one. Reuse
// the setting parsers so the spelling rules stay the same. The second
// result distinguishes an absent reader from an unrelated session name.
func (c *runCtx) settingTools(name string) ([]string, bool) {
	if i, _, ok := envFamilyOf(name); ok {
		f := envFamilies[i]
		if f.label == "Corepack" {
			var tools []string
			for _, tool := range []string{"npm", "pnpm", "yarn"} {
				if c.readerFound(tool) && corepackFound(c, tool+" age gate") {
					tools = append(tools, tool)
				}
			}
			return tools, true
		}
		var tools []string
		for _, tool := range f.tools {
			if c.readerFound(tool) {
				tools = append(tools, tool)
			}
		}
		slices.Sort(tools)
		return tools, true
	}
	for _, m := range versionManagers {
		if strings.HasPrefix(name, asciiUpper(m.name)+"_") {
			return c.shimTools(m, name), true
		}
	}
	if goSettingName(name) {
		if c.readerFound("go") {
			return []string{"go"}, true
		}
		return nil, true
	}
	for _, family := range []struct{ prefix, tool string }{
		{"RUSTUP_", "cargo"}, {"PNPM_", "pnpm"}, {nsPnpm, "pnpm"},
		{"DENO_", "deno"}, {"MAVEN_", "mvn"}, {"MVN_", "mvn"},
		{"GRADLE_", "gradle"}, {"DOTNET_", "dotnet"}, {"NUGET_", "dotnet"},
	} {
		if strings.HasPrefix(name, family.prefix) {
			if c.readerFound(family.tool) {
				return []string{family.tool}, true
			}
			return nil, true
		}
	}
	return nil, false
}

func gitConfigField(name string) bool {
	return name == "GIT_CONFIG_COUNT" || strings.HasPrefix(name, "GIT_CONFIG_KEY_") ||
		strings.HasPrefix(name, "GIT_CONFIG_VALUE_")
}

// Git's git-config(1), ENVIRONMENT: the count selects zero-based key/value
// pairs. Accept only complete, canonical groups of display settings.
// core.quotePath controls how Git quotes non-ASCII pathnames in text
// output (git-config(1), core.quotePath).
// Even one stray field leaves the whole group unvouched. The count is
// bounded by the fields actually present before any indexed lookups.
func gitDisplayOnly(env map[string]string) bool {
	raw, ok := env["GIT_CONFIG_COUNT"]
	if !ok {
		return false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > (len(env)-1)/2 || strconv.Itoa(n) != raw {
		return false
	}
	fields := 0
	for k := range env {
		if gitConfigField(k) {
			fields++
		}
	}
	if fields != 1+2*n {
		return false
	}
	for i := range n {
		index := strconv.Itoa(i)
		switch asciiUpper(env["GIT_CONFIG_KEY_"+index]) {
		case "ADVICE.DETACHEDHEAD", "ADVICE.STATUSHINTS", "CORE.QUOTEPATH":
		default:
			return false
		}
		switch env["GIT_CONFIG_VALUE_"+index] {
		case "true", "false":
		default:
			return false
		}
	}
	return true
}
