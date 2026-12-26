//go:build linux || darwin

package verify

import (
	"net/url"
	"regexp"
	"strings"
)

// Settings in the account's own files that take releases out of a waiting
// period without changing the period that the tool reports. The files are
// the person's own, so only ordinary spellings count here.

const (
	ownRegistry  = "releases without a date from your other registry do not wait"
	ownExemption = "your settings exempt packages or sources from the waiting period"
)

var (
	registryName = regexp.MustCompile(`(?i)^\s*["']?(?:@[^:=\s]+:)?registry["']?\s*[=:]`)
	registryMap  = regexp.MustCompile(`(?i)(?:^|[{,\s])["']?(?:registries|named-?registries)["']?\s*:`)
	webAddress   = regexp.MustCompile(`(?i)\bhttps?://[^\s"',}\]]+`)
	bundleMirror = regexp.MustCompile(`(?im)^\s*["']?BUNDLE_MIRROR__`)
)

// otherRegistry says whether an address is a registry other than npm's,
// which gives a date for every release. npm 11 and 12 and pnpm 11 and 12
// install a release without a date at once (MEASURED). pnpm 10 refuses it.
func otherRegistry(address string) bool {
	if strings.TrimSpace(address) == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(address))
	return err != nil || !strings.EqualFold(u.Hostname(), "registry.npmjs.org") && !strings.EqualFold(u.Hostname(), "registry.yarnpkg.com")
}

// npmOtherRegistry reads npm's own answer.
func npmOtherRegistry(cfg map[string]any) bool {
	for k, v := range cfg {
		if s, ok := v.(string); ok && (k == "registry" || strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry")) && otherRegistry(s) {
			return true
		}
	}
	return false
}

// fileOtherRegistry reads an .npmrc or a config.yaml of pnpm.
func fileOtherRegistry(data []byte) bool {
	inMap := false
	for line := range strings.Lines(strings.ReplaceAll(string(data), "\r", "\n")) {
		line = pnpmYAMLLine(strings.TrimRight(line, "\n"))
		if t := strings.TrimSpace(line); t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		if inMap && line[0] != ' ' && line[0] != '\t' && line[0] != '}' {
			inMap = false
		}
		if !inMap && registryMap.MatchString(line) {
			inMap = true
		} else if !inMap && !registryName.MatchString(line) {
			continue
		}
		if strings.Contains(line, "${") { // a variable can name any registry
			return true
		}
		for _, address := range webAddress.FindAllString(line, -1) {
			if otherRegistry(address) {
				return true
			}
		}
	}
	return false
}

// uvExempts finds exclude-newer-package anywhere, and exclude-newer in an
// index. An empty table exempts nothing.
func uvExempts(text string) bool {
	index := false
	for line := range strings.Lines(text) {
		line, _, _ = tomlLine(line, 0)
		if strings.HasPrefix(line, "[") {
			index = strings.HasPrefix(line, "[[index")
		}
		if strings.Contains(line, "exclude-newer-package") && !strings.HasSuffix(strings.ReplaceAll(line, " ", ""), "={}") ||
			(index || strings.HasPrefix(line, "index")) && strings.Contains(line, "exclude-newer") {
			return true
		}
	}
	return false
}

func poetryExempts(data []byte) bool {
	t := readTableSettings(string(data), true, "solver")
	for _, k := range []string{"solver.min-release-age-exclude", "solver.min-release-age-exclude-source"} {
		if v, set := t[k]; set && strings.Trim(v, "[] \"'") != "" {
			return true
		}
	}
	return false
}
