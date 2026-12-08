package npmrc

import (
	"sort"
	"strings"
)

// isIniSectionHeader matches npm's ini 6.0.0 section syntax (^\[([^\]]*)\]\s*$
// on the raw, untrimmed segment, mirroring scanner.view in npmview.go; P1R1-3).
func isIniSectionHeader(seg string) bool {
	if !strings.HasPrefix(seg, "[") {
		return false
	}
	j := strings.IndexByte(seg, ']')
	return j > 0 && allJSSpace(seg[j+1:])
}

// decodeIniValue decodes an npmrc value using ini 6.0.0's iniUnsafe so escaped
// characters (\# \; \/ \uXXXX) match what npm reads (P1R1-3, P1R1-4).
// ok is false when the value exceeds maxJSONDepth.
func decodeIniValue(raw string) (string, bool) {
	vv := iniUnsafe(raw)
	if vv.deep {
		return "", false
	}
	return jsString(vv), true
}

// CredentialKeys returns sorted, deduplicated canonical credential key labels
// present in data, without ever returning a secret value, hostname, username,
// or password (engineering rule 1.9, decision 22 B+). It inspects both bare
// keys (_authToken, _auth, _password, keyfile) and registry-scoped keys
// (//host/path/:_authToken), plus embedded userinfo credentials in URL values
// (including [] array keys, scoped //host/:proxy, and escaped passwords).
func CredentialKeys(data []byte) []string {
	found := map[string]bool{}
	for _, rawSeg := range splitNpmLines(string(data)) {
		seg := decodeUTF8(rawSeg)
		t := jsTrim(seg)
		if t == "" || t[0] == ';' || t[0] == '#' || isIniSectionHeader(seg) {
			continue
		}
		i := strings.IndexByte(seg, '=')
		if i <= 0 {
			continue
		}
		kRaw, vRaw := seg[:i], seg[i+1:]
		if strings.Contains(vRaw, "\u2028") || strings.Contains(vRaw, "\u2029") {
			continue
		}
		k := decodeKeyForScan(kRaw)
		if k == "" {
			continue
		}
		if label := credKeyLabel(k); label != "" {
			if v, ok := decodeIniValue(vRaw); !ok || v != "" {
				found[label] = true
			}
			continue
		}
		if label := urlKeyLabel(k); label != "" {
			v, ok := decodeIniValue(vRaw)
			if !ok {
				// Deep value cannot be decoded; fall back to raw check fail-closed.
				v = jsTrim(vRaw)
			}
			if hasURLCredentials(v) {
				found[label+" (URL credentials)"] = true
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

// WildcardExcludeLines returns sorted 1-based line numbers of kept top-level
// lines in data that set min-release-age-exclude (or min-release-age-exclude[])
// to a wildcard glob containing "*" (which weakens or disables npm's
// release-age gate; checkpoint 2 item 27). Uses ini 6.0.0 section and value
// decoding matching npmview.go (P1R1-3). Never includes pattern text (rule 1.9).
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
		for _, rawSeg := range strings.Split(line, "\r") {
			seg := decodeUTF8(rawSeg)
			t := jsTrim(seg)
			if t == "" || t[0] == ';' || t[0] == '#' {
				continue
			}
			if isIniSectionHeader(seg) {
				inSection = true
				continue
			}
			if inSection {
				continue
			}
			i := strings.IndexByte(seg, '=')
			if i <= 0 {
				continue
			}
			kRaw, vRaw := seg[:i], seg[i+1:]
			if strings.Contains(vRaw, "\u2028") || strings.Contains(vRaw, "\u2029") {
				continue
			}
			k := decodeKeyForScan(kRaw)
			k = strings.TrimSuffix(k, "[]")
			if k != "min-release-age-exclude" && k != "min_release_age_exclude" {
				continue
			}
			v, ok := decodeIniValue(vRaw)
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
	return jsTrim(jsString(rv))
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

// urlKeyLabel returns a safe canonical key label when k configures an npm
// registry or proxy URL (including [] array suffix and scoped //host/:<key>
// or @scope:registry), never exposing hostnames or scope names (rule 1.9).
func urlKeyLabel(k string) string {
	lk := strings.ToLower(strings.TrimSuffix(k, "[]"))
	switch lk {
	case "registry", "proxy", "https-proxy", "http-proxy":
		return lk
	}
	if strings.HasSuffix(lk, ":registry") {
		return "scoped registry"
	}
	if strings.HasPrefix(lk, "//") {
		if i := strings.LastIndexByte(lk, ':'); i >= 0 {
			switch lk[i+1:] {
			case "proxy", "https-proxy", "http-proxy":
				return "scoped " + lk[i+1:]
			}
		}
	}
	return ""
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
	q := strings.IndexAny(rest, "?#")
	if q < 0 {
		return strings.LastIndexByte(rest, '@') > 0
	}
	before := rest[:q]
	// P1R2-1 / P1R3-1: catch passwordless token-as-username (and user:pass,
	// including leading-'@' usernames like @bot:TOK@host?foo=1) before ?/#,
	// even when the query or fragment contains another '@' (e.g.
	// https://ghp_SECRET@host?email=a@b or #a@b).
	if strings.LastIndexByte(before, '@') > 0 {
		return true
	}
	// Distinguish passwords containing literal '?' or '#' (decoded from \#,
	// e.g. https://u:p\#ss@host/) from host:port / [ipv6]:port followed by
	// ?email=a@b or #a@b.
	if strings.LastIndexByte(rest[q+1:], '@') < 0 {
		return false
	}
	return strings.IndexByte(before, ':') > 0 && !isPlainHostPort(before)
}

func isPlainHostPort(s string) bool {
	if strings.HasPrefix(s, "[") {
		rb := strings.IndexByte(s, ']')
		if rb <= 1 {
			return false
		}
		tail := s[rb+1:]
		if tail == "" {
			return true
		}
		return len(tail) > 1 && tail[0] == ':' && isPortDigits(tail[1:])
	}
	c := strings.IndexByte(s, ':')
	if c <= 0 || strings.IndexByte(s[c+1:], ':') >= 0 {
		return false
	}
	return isPortDigits(s[c+1:])
}

func isPortDigits(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n <= 65535
}
