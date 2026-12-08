package npmrc

import (
	"sort"
	"strings"
)

// CredentialKeys returns sorted, deduplicated canonical credential key labels
// present in data, without ever returning a secret value, hostname, username,
// or password (engineering rule 1.9, decision 22 B+). It inspects both bare
// keys (_authToken, _auth, _password, keyfile) and registry-scoped keys
// (//host/path/:_authToken), plus embedded userinfo credentials in URL values
// (e.g. https://user:pass@registry.example/).
func CredentialKeys(data []byte) []string {
	found := map[string]bool{}
	for _, seg := range splitNpmLines(string(data)) {
		s := jsTrim(seg)
		if s == "" || s[0] == ';' || s[0] == '#' || s[0] == '[' {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(s, "=")
		if !hasEq || kRaw == "" {
			continue
		}
		k := decodeKeyForScan(kRaw)
		if k == "" {
			continue
		}
		if label := credKeyLabel(k); label != "" {
			if v, ok := unsafe(vRaw); !ok || v != "" {
				found[label] = true
			}
			continue
		}
		if isURLConfigKey(k) {
			if v, ok := unsafe(vRaw); ok && hasURLCredentials(v) {
				found[urlKeyLabel(k)+" (URL credentials)"] = true
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// WildcardExcludeLines returns sorted 1-based line numbers of kept lines in
// data that set min-release-age-exclude (or min-release-age-exclude[]) to a
// wildcard glob containing "*" (which weakens or disables npm's release-age
// gate; checkpoint 2 item 27). Never includes the pattern text (rule 1.9).
func WildcardExcludeLines(data []byte) []int {
	var out []int
	seen := map[int]bool{}
	inSection := false
	lineNo := 0
	rest := string(data)
	for rest != "" {
		lineNo++
		line, nlRest, hasNL := strings.Cut(rest, "\n")
		if hasNL {
			rest = nlRest
		} else {
			rest = ""
		}
		for _, seg := range strings.Split(line, "\r") {
			s := jsTrim(seg)
			if s == "" || s[0] == ';' || s[0] == '#' {
				continue
			}
			if s[0] == '[' && strings.IndexByte(s, ']') > 0 {
				inSection = true
				continue
			}
			if inSection {
				continue
			}
			kRaw, vRaw, hasEq := strings.Cut(s, "=")
			if !hasEq {
				continue
			}
			k := decodeKeyForScan(kRaw)
			k = strings.TrimSuffix(k, "[]")
			if k != "min-release-age-exclude" && k != "min_release_age_exclude" {
				continue
			}
			v, ok := unsafe(vRaw)
			if !ok {
				v = jsTrim(vRaw)
			}
			if strings.ContainsRune(v, '*') && !seen[lineNo] {
				seen[lineNo] = true
				out = append(out, lineNo)
			}
		}
	}
	return out
}

func splitNpmLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		out = append(out, strings.Split(line, "\r")...)
	}
	return out
}

func decodeKeyForScan(raw string) string {
	rv := iniUnsafe(raw)
	if rv.deep {
		return ""
	}
	k := jsTrim(jsString(rv))
	return k
}

func credKeyLabel(k string) string {
	base := k
	if i := strings.LastIndex(k, ":"); i >= 0 {
		base = k[i+1:]
	}
	base = strings.TrimSuffix(base, "[]")
	switch strings.ToLower(base) {
	case "_authtoken":
		return "_authToken"
	case "_auth":
		return "_auth"
	case "_password":
		return "_password"
	case "keyfile":
		return "keyfile"
	}
	return ""
}

func isURLConfigKey(k string) bool {
	lk := strings.ToLower(k)
	switch lk {
	case "registry", "proxy", "https-proxy", "http-proxy":
		return true
	}
	return strings.HasSuffix(lk, ":registry")
}

func urlKeyLabel(k string) string {
	lk := strings.ToLower(k)
	if strings.HasSuffix(lk, ":registry") {
		return "scoped registry"
	}
	return lk
}

func hasURLCredentials(v string) bool {
	i := strings.Index(v, "://")
	if i < 0 {
		return false
	}
	rest := v[i+3:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	return strings.IndexByte(rest, '@') >= 0
}
