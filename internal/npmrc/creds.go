package npmrc

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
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
	rest := strings.TrimPrefix(string(data), bom)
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

// topKey is the setting that npm files a name k under: ini splits a name at
// its dots and leaves __proto__ out, so [__proto__.before.x] sets before
// (MEASURED, npm 11.19.1). npm does not use __proto__.before itself, which
// comes out the same here.
func topKey(k string) string {
	top, _ := topOfSplit(k)
	return top
}

// projectScalar accepts one canonical top-level assignment. npm can
// keep differently spelled keys separate. Treat aliases, competing
// assignments and structured values as inconclusive, in either order.
func projectScalar(data []byte, key string) (string, bool) {
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	var result string
	found, section := false, false
	for _, line := range splitNpmLines(strings.TrimPrefix(string(data), bom)) {
		seg := decodeUTF8(line)
		t := jsTrim(seg)
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		name, value, assigned := strings.Cut(seg, "=")
		header := isIniSectionHeader(seg)
		if header {
			section = true
			name = seg[1:strings.IndexByte(seg, ']')]
		} else if section {
			continue
		}
		k := decodeKeyForScan(name)
		if projectSensitiveKeys[topKey(strings.TrimSuffix(strings.ToLower(k), "[]"))] != key {
			continue
		}
		// npm skips a line with one of these after the "=" (MEASURED, 11.19.1).
		if header || found || k != key || strings.ContainsAny(value, "\u2028\u2029") {
			return "", false
		}
		if !assigned {
			value = "true"
		}
		v := iniUnsafe(value)
		if v.deep || v.kind == jsObj || v.kind == jsArr {
			return "", false
		}
		result, found = jsString(v), true
	}
	return result, found
}

// UserWaitDays reads a single top-level wait. A managed block at
// the start can be followed by a stronger personal wait that Merge
// preserved. Require a single assignment outside that intact block
// and let the caller compare the result with npm's active settings.
func UserWaitDays(data []byte) (int, bool) {
	if n, ok := singleAgeDays(data); ok {
		return n, n > 0
	}
	if !strings.HasPrefix(strings.TrimPrefix(string(data), bom), BeginPrefix) {
		return 0, false
	}
	rest, removed, err := StripBlock(data)
	if err != nil || !removed {
		return 0, false
	}
	n, ok := singleAgeDays(rest)
	return n, ok && n > 0
}

func singleAgeDays(data []byte) (int, bool) {
	v, ok := projectScalar(data, "min-release-age")
	whole, fraction, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(whole)
	return n, ok && err == nil && strings.Trim(fraction, "0") == ""
}

// denoWaitLine is a wait as Deno reads it (MEASURED, 2.8.0 and 2.9.10): a whole
// number of days, in a line that ends at a newline alone, with a plain key. A
// byte order mark is a part of the first line's key.
var denoWaitLine = regexp.MustCompile(`(?m)^[ \t]*["']?min-release-age["']?[ \t]*=[ \t]*["']?([0-9]+)["']?[ \t]*(?:[;#][^\r\n]*)?\r?$`)

// DenoWaitDays is UserWaitDays for Deno, which has its own reader: the last of
// those lines must say what npm reads.
func DenoWaitDays(data []byte) (int, bool) {
	days, ok := UserWaitDays(data)
	lines := denoWaitLine.FindAllSubmatch(data, -1)
	if !ok || len(lines) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(string(lines[len(lines)-1][1]))
	return days, err == nil && n == days
}

// EffectiveIgnoreScripts returns the effective top-level boolean value of
// ignore-scripts in an npmrc file using npm's ini 6.0.0 line splitting (CRLF,
// LF, lone CR), UTF-8 BOM stripping, JSON-escaped key decoding, [section]
// scoping, and last-line-wins semantics (P2B1-13). Returns (false, false) when
// absent or when any dynamic ${VAR}, deep, NUL, or ambiguous construct is seen.
func EffectiveIgnoreScripts(data []byte) (val, ok bool) {
	if bytes.IndexByte(data, 0) >= 0 {
		return false, false
	}
	seen := false
	inSection := false
	for _, rawSeg := range splitNpmLines(strings.TrimPrefix(string(data), bom)) {
		seg := decodeUTF8(rawSeg)
		t := jsTrim(seg)
		if t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		if isIniSectionHeader(seg) {
			inSection = true
			rb := strings.IndexByte(seg, ']')
			sec := strings.ToLower(decodeKeyForScan(seg[1:rb]))
			if sec == "" || strings.Contains(sec, "ignore") || strings.Contains(sec, "${") {
				return false, false
			}
			continue
		}
		if inSection {
			continue
		}
		i := strings.IndexByte(seg, '=')
		if i < 0 {
			k := decodeKeyForScan(seg)
			if k == "" || strings.Contains(k, "${") {
				return false, false
			}
			isArr := strings.HasSuffix(k, "[]")
			lk := strings.ToLower(strings.TrimSuffix(k, "[]"))
			switch {
			case lk == "ignore-scripts" || lk == "ignore_scripts" || lk == "ignorescripts":
				if isArr {
					return false, false
				}
				seen, val = true, true
			case lk == "no-ignore-scripts":
				if isArr {
					return false, false
				}
				seen, val = true, false
			case topKey(lk) == scriptKey:
				return false, false
			}
			continue
		}
		kRaw, vRaw := seg[:i], seg[i+1:]
		if strings.Contains(vRaw, "\u2028") || strings.Contains(vRaw, "\u2029") {
			return false, false
		}
		k := decodeKeyForScan(kRaw)
		if k == "" || strings.Contains(k, "${") {
			return false, false
		}
		isArr := strings.HasSuffix(k, "[]")
		lk := strings.ToLower(strings.TrimSuffix(k, "[]"))
		if lk != scriptKey && topKey(lk) == scriptKey {
			return false, false
		}
		if lk == "ignore-scripts" || lk == "ignore_scripts" || lk == "ignorescripts" {
			if isArr {
				return false, false
			}
			v, decOK := decodeIniValue(vRaw)
			if !decOK || strings.Contains(v, "${") {
				return false, false
			}
			switch strings.ToLower(jsTrim(v)) {
			case "true":
				seen, val = true, true
			case "false", "null", "":
				seen, val = true, false
			default:
				seen, val = true, readsTrue(v) // such as 1 and yes
			}
		} else if lk == "no-ignore-scripts" {
			if isArr {
				return false, false
			}
			v, decOK := decodeIniValue(vRaw)
			if !decOK || strings.Contains(v, "${") {
				return false, false
			}
			switch strings.ToLower(jsTrim(v)) {
			case "true":
				seen, val = true, false
			case "false":
				seen, val = true, true
			default:
				return false, false
			}
		}
	}
	return val, seen
}

var projectOverrideProbeSettings = []byte("; Managed by sch verify\n" +
	"ignore-scripts=true\n" +
	"ignore_scripts=true\n" +
	"ignoreScripts=true\n" +
	"no-ignore-scripts=false\n" +
	"min-release-age=1\n" +
	"min_release_age=1\n" +
	"ignore-extension=true\n" +
	"allow-git=none\n" +
	"script-shell=true\n" +
	"logs-dir=true\n")

var projectSensitiveKeys = map[string]string{
	"ignore-scripts":          "ignore-scripts",
	"ignore_scripts":          "ignore-scripts",
	"ignorescripts":           "ignore-scripts",
	"no-ignore-scripts":       "no-ignore-scripts",
	"min-release-age":         "min-release-age",
	"min_release_age":         "min-release-age",
	"minreleaseage":           "min-release-age",
	"min-release-age-exclude": "min-release-age-exclude",
	"min_release_age_exclude": "min-release-age-exclude",
	"minreleaseageexclude":    "min-release-age-exclude",
	"before":                  "before",
	"ignore-extension":        "ignore-extension",
	"allow-git":               "allow-git",
	"script-shell":            "script-shell",
	"logs-dir":                "logs-dir",
	"foreground-scripts":      "foreground-scripts",
	"rebuild-bundle":          "rebuild-bundle",
	"strict-ssl":              "strict-ssl",
	"userconfig":              "userconfig",
	"globalconfig":            "globalconfig",
	"cafile":                  "cafile",
}

// ScanProjectOverrides inspects an .npmrc using ini 6.0.0
// decoding and MergeWithOptions (P2B1-5, P2B2-4). Returns sorted canonical key
// names (never values; rule 1.9) and uncertain=true whenever a line cannot be
// judged safely (NUL bytes, ${VAR} dynamic key, deep nesting, or unparsed section).
func ScanProjectOverrides(data []byte) (keys []string, uncertain bool) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, true
	}
	found := map[string]bool{}
	res, err := MergeWithOptions(data, true, projectOverrideProbeSettings, Options{
		RemoveBefore:        true,
		WarnWildcardExclude: true,
		readBlocks:          true,
	})
	if err != nil {
		uncertain = true
	} else {
		for _, rk := range res.Removed {
			if canon, ok := matchSensitiveKey(strings.ToLower(rk)); ok {
				found[canon] = true
			} else {
				found[rk] = true
			}
		}
		for _, note := range res.Notes {
			switch {
			case strings.HasPrefix(note, "unsure "):
				uncertain = true
			case strings.HasPrefix(note, "stricter "):
				found["min-release-age"] = true
			case strings.HasPrefix(note, "removed "):
				rk := strings.TrimPrefix(note, "removed ")
				if canon, ok := matchSensitiveKey(strings.ToLower(rk)); ok {
					found[canon] = true
				} else {
					found[rk] = true
				}
			case strings.Contains(note, "min-release-age-exclude"):
				found["min-release-age-exclude(*)"] = true
			}
		}
		if res.Copy && len(found) == 0 {
			uncertain = true
		}
	}
	if len(WildcardExcludeLines(data)) > 0 {
		found["min-release-age-exclude(*)"] = true
	}
	inSection := false
	for _, rawSeg := range splitNpmLines(strings.TrimPrefix(string(data), bom)) {
		seg := decodeUTF8(rawSeg)
		t := jsTrim(seg)
		if t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		if isIniSectionHeader(seg) {
			inSection = true
			rb := strings.IndexByte(seg, ']')
			sec := strings.ToLower(decodeKeyForScan(seg[1:rb]))
			if sec == "" || strings.Contains(sec, "${") {
				uncertain = true
				continue
			}
			if canon, ok := matchSensitiveKey(topKey(sec)); ok {
				found[canon] = true
			}
			continue
		}
		if inSection {
			continue
		}
		kRaw := seg
		if i := strings.IndexByte(seg, '='); i >= 0 {
			kRaw = seg[:i]
			if strings.Contains(seg[i+1:], "\u2028") || strings.Contains(seg[i+1:], "\u2029") {
				uncertain = true
			}
		}
		k := decodeKeyForScan(kRaw)
		if k == "" || strings.Contains(k, "${") {
			uncertain = true
			continue
		}
		lk := strings.ToLower(strings.TrimSuffix(k, "[]"))
		if canon, ok := matchSensitiveKey(lk); ok {
			found[canon] = true
			continue
		}
		if canon, ok := matchSensitiveKey(topKey(lk)); ok {
			found[canon] = true
		}
	}
	if len(found) == 0 {
		return nil, uncertain
	}
	keys = make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, uncertain
}

func matchSensitiveKey(k string) (string, bool) {
	if k == "registry" {
		return "registry", true
	}
	if strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry") {
		return "@<scope>:registry", true
	}
	if canon, ok := projectSensitiveKeys[k]; ok {
		return canon, true
	}
	return "", false
}
