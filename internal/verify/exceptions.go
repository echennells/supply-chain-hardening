//go:build linux || darwin || windows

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

	// MEASURED: pip 26.3.1 with a folder, uv 0.13.10 with a folder and a page.
	pipFindLinksDoes = "pip adds the distributions found there, which uploaded-prior-to does not filter"
	uvFindLinksDoes  = "uv adds the distributions found there, which no exclude-newer filters"
)

var (
	registryName = regexp.MustCompile(`(?i)^\s*["']?(?:@[^:=\s]+:)?registry["']?\s*[=:]`)
	registryMap  = regexp.MustCompile(`(?i)(?:^|[{,\s])["']?(?:registries|named-?registries)["']?\s*:`)
	webAddress   = regexp.MustCompile(`(?i)\bhttps?://[^\s"',}\]]+`)
	uvFlat       = regexp.MustCompile(`(?:^|[{,\s])["']?format["']?\s*=\s*["']flat["']`)
	uvLinks      = regexp.MustCompile(`(?:^|[{,.\s])["']?find-links["']?\s*=\s*(.*)`)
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
	index, depth, open := false, 0, ""
	for line := range strings.Lines(text) {
		line, depth, _ = tomlLine(line, depth)
		if open += line; depth > 0 { // the value goes on in the next line
			open += " "
			continue
		}
		line, open = open, ""
		if strings.HasPrefix(line, "[") {
			index = strings.HasPrefix(strings.ReplaceAll(line, " ", ""), "[[index")
		}
		if strings.Contains(line, "exclude-newer-package") && !strings.HasSuffix(strings.ReplaceAll(line, " ", ""), "={}") ||
			(index || strings.HasPrefix(line, "index")) && strings.Contains(line, "exclude-newer") {
			return true
		}
	}
	return false
}

// uvFindLinks finds find-links with a value, at the top level or for uv pip, and
// an index with format = "flat", which is the same.
func uvFindLinks(text string) bool {
	for line := range strings.Lines(text) {
		line, _, _ = tomlLine(line, 0)
		if m := uvLinks.FindStringSubmatch(line); m != nil && strings.ReplaceAll(m[1], " ", "") != "[]" || uvFlat.MatchString(line) {
			return true
		}
	}
	return false
}

// pipFindLinks reads pip's own listing. pip refuses a web page in find-links,
// because its files have no date (MEASURED, 26.3.1). No value is printed.
func pipFindLinks(listing string) bool {
	for _, section := range []string{"global", ":env:", "install", "download", "wheel", "lock"} {
		for _, v := range pipValues(listing, section, "find-links") {
			for _, link := range strings.Fields(strings.ReplaceAll(v, `\n`, " ")) {
				if l := strings.ToLower(link); !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
					return true
				}
			}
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
