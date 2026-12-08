package npmrc

import (
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// npm's own reading of a line, which v2's scanner does not model in full
// (S3C1-1, S3C1-6). npm (ini's decode, then @npmcli/config's #loadObject)
// sets a top-level key from a line in ways v2 keeps silently or with an
// "unsure" note:
//
//   - a dotted key whose value is null or an object (allow-git.x=null,
//     allow-git.x='{}'): ini's decode turns allow-git into an object;
//   - a [section] whose name's first dotted part is the key ([allow-git.x]),
//     with JavaScript's whitespace after the ] (U+2005 too), or a [key]
//     section where the block's value is false: the key becomes an object;
//   - a quoted key, which ini reads with JSON.parse ("ignore-scripts");
//   - a key holding ${VAR}, which npm expands from its environment when it
//     runs: what it becomes cannot be known here.
//
// npmTargets returns the block's keys a line sets as npm reads it, given the
// section the lines before it opened; dyn is true when a key depends on the
// environment. Every top-level line npm reads is judged; the scanner removes
// a line that targets a key (fail-closed for dyn), except where v2 keeps it on
// purpose (a stricter min-release-age).

// npmSection is the section state npm is in after the lines so far.
type npmSection struct {
	in      bool     // a section was opened: no line after it is top-level
	targets []string // the block's keys the open section sets, nil for none
	dyn     bool
	deep    bool // its header nests too deep to read: it goes, with its lines (S3C2R2-5)
}

// npmLine is what npm makes of one line (a part between \n and \r): its kind,
// and for a section header or a top-level key line, the block's keys it sets
// and whether it sets (or may expand to) top-level "before" (S3C1R2-1).
type npmLine struct {
	kind      int // lineNone, lineSection, lineKey
	targets   []string
	dyn       bool
	before    bool
	inSection bool // line is a key inside an active [section] (S3C1R5-1)
	deep      bool // its key, value or section name nests too deep to read (S3C1V6-1)
	underDeep bool // a line under a section header too deep to read (S3C2R2-5)
}

const (
	lineNone = iota
	lineSection
	lineKey
)

// jsSpace: the characters of ECMAScript's \s and String.prototype.trim().
func jsSpace(r rune) bool {
	switch {
	case r == ' ' || (r >= '\t' && r <= '\r'):
		return true
	case r == 0xa0 || r == 0x1680 || r == 0x2028 || r == 0x2029 || r == 0x202f || r == 0x205f || r == 0x3000 || r == 0xfeff:
		return true
	case r >= 0x2000 && r <= 0x200a:
		return true
	}
	return false
}

// allJSSpace: s is empty or only ECMAScript whitespace.
func allJSSpace(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || !jsSpace(r) {
			return false
		}
	}
	return true
}

// view reads one line as ini's decode does (the regular expressions of
// ini 6.0.0, lib/ini.js decode) and updates the section state.
func (s *scanner) view(seg string, sec *npmSection) npmLine {
	seg = decodeUTF8(seg)
	t := jsTrim(seg)
	if t == "" || t[0] == ';' || t[0] == '#' {
		return npmLine{}
	}
	// ^\[([^\]]*)\]\s*$
	if strings.HasPrefix(seg, "[") {
		if j := strings.IndexByte(seg, ']'); j > 0 && allJSSpace(seg[j+1:]) {
			secRaw := iniUnsafe(seg[1:j])
			if secRaw.deep {
				// Removed with the lines under it (S3C2R2-5): npm read them
				// as this section's, and alone they would move up to the
				// section before it, where npm would read them.
				*sec = npmSection{in: true, deep: true}
				return npmLine{kind: lineSection, deep: true}
			}
			name := jsString(secRaw)
			*sec = npmSection{in: true}
			secBefore := false
			if name != "__proto__" {
				top, single := topOfSplit(name)
				if single && top == name {
					// out[name] = out[name] || {}: only a falsy value of the
					// block's is replaced by an object; dynamic names expand in
					// #loadObject and overwrite any block key. "before" is never
					// in the block, so [before] always sets out["before"] = {}.
					if v := s.blockValue(name); s.ours(name) && (v == "false" || v == "null") {
						sec.targets = []string{name}
					} else {
						for _, npm10 := range []bool{false, true} {
							if p, d := envPattern(name, npm10); d {
								for _, k := range s.mayBe(p) {
									if !containsKey(sec.targets, k) {
										sec.targets = append(sec.targets, k)
									}
								}
								sec.dyn = true
							}
						}
					}
					_, _, secBefore = s.resolveTop(name)
				} else {
					sec.targets, sec.dyn, secBefore = s.resolveTop(top)
				}
			}
			if secBefore && s.removeBefore && s.ours("min-release-age") && !containsKey(sec.targets, "before") {
				sec.targets = append(sec.targets, "before")
				secTop, _ := topOfSplit(name)
				if secTop != "before" && strings.Contains(secTop, "${") {
					sec.dyn = true
				}
				secBefore = false
			}
			if sec.targets == nil {
				sec.dyn = false
			}
			return npmLine{kind: lineSection, targets: sec.targets, dyn: sec.dyn, before: secBefore}
		}
	}
	// ^([^=]+)(=(.*))?$, where . matches no U+2028 or U+2029
	keyText, valText, hasEq := seg, "", false
	if i := strings.IndexByte(seg, '='); i == 0 {
		return npmLine{}
	} else if i > 0 {
		keyText, valText, hasEq = seg[:i], seg[i+1:], true
		if strings.Contains(valText, "\u2028") || strings.Contains(valText, "\u2029") {
			return npmLine{}
		}
	}
	if sec.in {
		return npmLine{kind: lineKey, targets: sec.targets, dyn: sec.dyn, inSection: true, underDeep: sec.deep}
	}
	keyRaw := iniUnsafe(keyText)
	if keyRaw.deep {
		return npmLine{kind: lineKey, deep: true}
	}
	isArray := false
	if keyRaw.kind == jsStr && len(keyRaw.s) > 2 && strings.HasSuffix(keyRaw.s, "[]") {
		isArray, keyRaw = true, jsValue{kind: jsStr, s: keyRaw.s[:len(keyRaw.s)-2]}
	}
	key := jsString(keyRaw)
	if keyRaw.kind == jsStr && key == "__proto__" {
		return npmLine{}
	}
	val := jsValue{kind: jsBool, b: true}
	if hasEq {
		val = iniUnsafe(valText)
		if val.deep {
			// A value too deep to read decides nothing for a plain key: it
			// sets what its name says whatever the value is, so it is judged
			// by its name, as v2 judges every line (S3C2R2-5). Any other key
			// may file the value elsewhere when it is an object (a dotted
			// key) or is itself unreadable: the line goes, fail-closed.
			if !plainKey(jsTrim(keyText)) {
				return npmLine{kind: lineKey, deep: true}
			}
			val = jsValue{kind: jsStr}
		}
		if val.kind == jsStr && val.s == "null" {
			val = jsValue{kind: jsNull}
		}
	}
	top := key
	// ini's post-processing moves a top-level null or object (not an array)
	// whose name has a dot into a nested object.
	if !isArray && (val.kind == jsNull || val.kind == jsObj) {
		top, _ = topOfSplit(key)
	}
	ts, dyn, before := s.resolveTop(top)
	if before && s.removeBefore && s.ours("min-release-age") && !containsKey(ts, "before") {
		ts = append(ts, "before")
		if top != "before" && strings.Contains(top, "${") {
			dyn = true
		}
		before = false
	}
	return npmLine{kind: lineKey, targets: ts, dyn: dyn, before: before}
}

// plainKey: a key ini reads as itself and npm uses as it is, whatever its
// value: letters, digits, "_" and "-" only (no dot, escape, quote, ${...},
// [] or ; #), and not __proto__.
func plainKey(k string) bool {
	if k == "" || k == "__proto__" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// resolveTop: the block's keys a top-level name becomes (or may become) once
// #loadObject has expanded ${VAR} in it (under npm 11/12 or npm 10 rules),
// and whether it is or may become "before" (S3C1R2-1, S3C1R2-6).
func (s *scanner) resolveTop(top string) (targets []string, dyn bool, before bool) {
	for _, npm10 := range []bool{false, true} {
		p, d := envPattern(top, npm10)
		if d {
			if ms := s.mayBe(p); len(ms) > 0 {
				for _, k := range ms {
					if !containsKey(targets, k) {
						targets = append(targets, k)
					}
				}
				dyn = true
			}
			if wildMatch(p, "before") {
				before = true
			}
		} else {
			if s.ours(p[0]) && !containsKey(targets, p[0]) {
				targets = append(targets, p[0])
			}
			if p[0] == "before" {
				before = true
			}
		}
	}
	return targets, dyn, before
}

func containsKey(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// mayBe: the block's keys a name with wildcards (p, split at each ${VAR}) can
// be.
func (s *scanner) mayBe(p []string) []string {
	var out []string
	for _, k := range strings.Fields(s.keys) {
		if wildMatch(p, k) {
			out = append(out, k)
		}
	}
	return out
}

// wildMatch: k is p[0] + anything + p[1] + ... + anything + p[n-1].
func wildMatch(p []string, k string) bool {
	if !strings.HasPrefix(k, p[0]) {
		return false
	}
	rest := k[len(p[0]):]
	if len(p) == 1 {
		return rest == ""
	}
	for _, m := range p[1 : len(p)-1] {
		i := strings.Index(rest, m)
		if i < 0 {
			return false
		}
		rest = rest[i+len(m):]
	}
	return strings.HasSuffix(rest, p[len(p)-1])
}

// envPattern is @npmcli/config's envReplace (lib/env-replace.js) with every
// substitution left open: the literal parts around each ${NAME}, and whether
// there is any. For npm 11 and 12 (npm10=false), the pattern is
// /(?<!\\)(\\*)\$\{([^${}?]+)(\?)?\}/g; for npm 10 (npm10=true), "?" is part
// of the variable name (/(?<!\\)(\\*)\$\{([^${}]+)\}/g, S3C1R2-6). An odd run
// of backslashes keeps the expression, less (n+1)/2 of them; an even run
// keeps half of them and substitutes.
func envPattern(s string, npm10 bool) ([]string, bool) {
	var parts []string
	var cur strings.Builder
	dyn := false
	i := 0
	for i < len(s) {
		if s[i] != '\\' && s[i] != '$' || (i > 0 && s[i-1] == '\\') {
			cur.WriteByte(s[i])
			i++
			continue
		}
		b := 0
		for i+b < len(s) && s[i+b] == '\\' {
			b++
		}
		j := i + b
		end := -1
		if strings.HasPrefix(s[j:], "${") {
			k := j + 2
			for k < len(s) && s[k] != '$' && s[k] != '{' && s[k] != '}' && (npm10 || s[k] != '?') {
				k++
			}
			if k > j+2 && k < len(s) {
				if s[k] == '}' {
					end = k + 1
				} else if !npm10 && s[k] == '?' && k+1 < len(s) && s[k+1] == '}' {
					end = k + 2
				}
			}
		}
		if end < 0 {
			cur.WriteByte(s[i])
			i++
			continue
		}
		if b%2 == 1 {
			cur.WriteString(s[i+(b+1)/2 : end])
		} else {
			cur.WriteString(strings.Repeat(`\`, b/2))
			parts = append(parts, cur.String())
			cur.Reset()
			dyn = true
		}
		i = end
	}
	return append(parts, cur.String()), dyn
}

// splitSections is ini's: split at each "." not preceded by a backslash.
func splitSections(s string) []string {
	var out []string
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' && (i == 0 || s[i-1] != '\\') {
			out = append(out, s[last:i])
			last = i + 1
		}
	}
	return append(out, s[last:])
}

// topOfSplit: the top-level name ini's post-processing files an object under
// k at: the first part before the last that is not __proto__, or the last
// part with "\." made "." when there is none. single is true when no part is
// left before it.
func topOfSplit(k string) (top string, single bool) {
	parts := splitSections(k)
	for _, p := range parts[:len(parts)-1] {
		if p != "__proto__" {
			return p, false
		}
	}
	return strings.ReplaceAll(parts[len(parts)-1], `\.`, "."), true
}

// jsValue is a JavaScript value as far as a key or value read by ini can be
// one: a string, or what JSON.parse makes of a quoted text.
type jsValue struct {
	kind int
	s    string // jsStr; jsNum: its text
	b    bool
	arr  []jsValue
	deep bool // a quoted text nesting deeper than maxJSONDepth: not read
}

const (
	jsStr = iota
	jsNum
	jsBool
	jsNull
	jsArr
	jsObj
)

// jsString is ToString of a value used as a property name.
func jsString(v jsValue) string {
	switch v.kind {
	case jsStr:
		return v.s
	case jsNum:
		f, _ := strconv.ParseFloat(v.s, 64)
		return jsNumString(f)
	case jsBool:
		if v.b {
			return "true"
		}
		return "false"
	case jsNull:
		return "null"
	case jsObj:
		return "[object Object]"
	}
	var b strings.Builder
	for i, e := range v.arr {
		if i > 0 {
			b.WriteByte(',')
		}
		if e.kind != jsNull {
			b.WriteString(jsString(e))
		}
	}
	return b.String()
}

// iniUnsafe is ini's unsafe(): trimmed; a quoted text ("..." or '...') is read
// by JSON.parse (a single-quoted one without its quotes), and stays as it is
// when that fails; any other is cut at the first ; or # not escaped by a
// backslash, with \; \# and \\ unescaped, and trimmed again.
func iniUnsafe(x string) jsValue {
	v := jsTrim(x)
	if (strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`)) || (strings.HasPrefix(v, "'") && strings.HasSuffix(v, "'")) {
		if v[0] == '\'' {
			if len(v) >= 2 {
				v = v[1 : len(v)-1]
			} else {
				v = ""
			}
		}
		j, ok, deep := parseJSON(v)
		if ok {
			return j
		}
		return jsValue{kind: jsStr, s: v, deep: deep}
	}
	var b strings.Builder
	esc := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case esc:
			if c != '\\' && c != ';' && c != '#' {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
			esc = false
		case c == ';' || c == '#':
			return jsValue{kind: jsStr, s: jsTrim(b.String())}
		case c == '\\':
			esc = true
		default:
			b.WriteByte(c)
		}
	}
	if esc {
		b.WriteByte('\\')
	}
	return jsValue{kind: jsStr, s: jsTrim(b.String())}
}

// parseJSON is JSON.parse, as far as the kind of the result and the text of a
// string or array go (an object's members are not kept). deep: the text nests
// arrays or objects deeper than maxJSONDepth, so it was not read (ok is false).
func parseJSON(s string) (v jsValue, ok, deep bool) {
	p := &jsonParser{s: s}
	p.ws()
	v, ok = p.value()
	if !ok {
		return jsValue{}, false, p.deep
	}
	p.ws()
	return v, p.i == len(p.s), false
}

// maxJSONDepth bounds how deeply parseJSON (and jsString after it) follow
// nested arrays and objects. V8's JSON.parse has no such bound, so npm reads
// an object value of any depth; this parser recursed once per level and a
// ~10 MB ~/.npmrc nesting 2,000,000 levels overflowed Go's stack, which no
// recover() catches (S3C1V6-1). A line nesting deeper than this is not read:
// a plain key's value decides nothing and is let be; any other such line is
// removed after the 0600 copy (fail-closed), a [section] header with the
// lines under it (S3C2R2-5; scanner.drop). npm itself
// cannot stringify an array nested more than about 3,137 levels (MEASURED,
// node 22), so every array npm can use as a key or a value is still read.
const maxJSONDepth = 10000

type jsonParser struct {
	s     string
	i     int
	depth int
	deep  bool // maxJSONDepth was passed
}

func (p *jsonParser) ws() {
	for p.i < len(p.s) && strings.IndexByte(" \t\n\r", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *jsonParser) lit(w string) bool {
	if strings.HasPrefix(p.s[p.i:], w) {
		p.i += len(w)
		return true
	}
	return false
}

func (p *jsonParser) value() (jsValue, bool) {
	if p.i >= len(p.s) {
		return jsValue{}, false
	}
	if c := p.s[p.i]; c == '{' || c == '[' {
		if p.depth >= maxJSONDepth {
			p.deep = true
			return jsValue{}, false
		}
		p.depth++
		defer func() { p.depth-- }()
	}
	switch c := p.s[p.i]; {
	case c == '"':
		s, ok := p.str()
		return jsValue{kind: jsStr, s: s}, ok
	case c == '{':
		p.i++
		p.ws()
		if p.lit("}") {
			return jsValue{kind: jsObj}, true
		}
		for {
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != '"' {
				return jsValue{}, false
			}
			if _, ok := p.str(); !ok {
				return jsValue{}, false
			}
			p.ws()
			if !p.lit(":") {
				return jsValue{}, false
			}
			p.ws()
			if _, ok := p.value(); !ok {
				return jsValue{}, false
			}
			p.ws()
			if p.lit("}") {
				return jsValue{kind: jsObj}, true
			}
			if !p.lit(",") {
				return jsValue{}, false
			}
		}
	case c == '[':
		p.i++
		p.ws()
		v := jsValue{kind: jsArr}
		if p.lit("]") {
			return v, true
		}
		for {
			p.ws()
			e, ok := p.value()
			if !ok {
				return jsValue{}, false
			}
			v.arr = append(v.arr, e)
			p.ws()
			if p.lit("]") {
				return v, true
			}
			if !p.lit(",") {
				return jsValue{}, false
			}
		}
	case p.lit("true"):
		return jsValue{kind: jsBool, b: true}, true
	case p.lit("false"):
		return jsValue{kind: jsBool}, true
	case p.lit("null"):
		return jsValue{kind: jsNull}, true
	case c == '-' || (c >= '0' && c <= '9'):
		st := p.i
		p.lit("-")
		if p.lit("0") {
		} else if p.i < len(p.s) && p.s[p.i] >= '1' && p.s[p.i] <= '9' {
			p.digits()
		} else {
			return jsValue{}, false
		}
		if p.lit(".") && !p.digits() {
			return jsValue{}, false
		}
		if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
			p.i++
			if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
				p.i++
			}
			if !p.digits() {
				return jsValue{}, false
			}
		}
		return jsValue{kind: jsNum, s: p.s[st:p.i]}, true
	}
	return jsValue{}, false
}

func (p *jsonParser) digits() bool {
	st := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	return p.i > st
}

// str reads a JSON string. Lone UTF-16 surrogates (0xd800..0xdfff) are
// preserved as distinct WTF-8 3-byte sequences (matching V8 UTF-16 key
// identity; S3C1R4-1, S3C1R5-2).
func (p *jsonParser) str() (string, bool) {
	p.i++
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), true
		case c < 0x20:
			return "", false
		case c == '\\':
			if p.i+1 >= len(p.s) {
				return "", false
			}
			e := p.s[p.i+1]
			p.i += 2
			switch e {
			case '"', '\\', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", false
				}
				if r >= 0xd800 && r < 0xdc00 && strings.HasPrefix(p.s[p.i:], `\u`) {
					save := p.i
					p.i += 2
					if r2, ok := p.hex4(); ok && r2 >= 0xdc00 && r2 < 0xe000 {
						r = 0x10000 + (r-0xd800)<<10 + (r2 - 0xdc00)
					} else {
						p.i = save
					}
				}
				if r >= 0xd800 && r < 0xe000 {
					// WTF-8 for a lone UTF-16 surrogate: keep distinct from
					// other lone surrogates and from U+FFFD (S3C1R4-1).
					b.WriteByte(byte(0xe0 | r>>12))
					b.WriteByte(byte(0x80 | (r>>6)&0x3f))
					b.WriteByte(byte(0x80 | r&0x3f))
				} else {
					b.WriteRune(r)
				}
			default:
				return "", false
			}
		default:
			b.WriteByte(c)
			p.i++
		}
	}
	return "", false
}

func (p *jsonParser) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	var r rune
	for _, c := range p.s[p.i : p.i+4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | (c - '0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | (c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | (c - 'A' + 10)
		default:
			return 0, false
		}
	}
	p.i += 4
	return r, true
}

// keptSeg is one kept segment (between \n or \r) of the input file, with its
// 1-based line number and original line ending.
type keptSeg struct {
	line int
	text string
	end  string
}

// cascadeVal models a top-level value in ini.decode's `out` object as far as
// section-upgrade truthiness and post-processing eligibility go (S3C1R3-1).
type cascadeVal int

const (
	cvFalsy  cascadeVal = iota // false, "", 0 (not null)
	cvTruthy                   // true, non-empty string, non-zero number
	cvArray                    // array (skipped by ini post-processing)
	cvNull                     // null (falsy, typeof === 'object', post-processed)
	cvObj                      // object (truthy, typeof === 'object', post-processed)
)

func jsTruthyVal(v jsValue) cascadeVal {
	switch v.kind {
	case jsNull:
		return cvNull
	case jsObj:
		return cvObj
	case jsArr:
		return cvArray
	case jsBool:
		if v.b {
			return cvTruthy
		}
		return cvFalsy
	case jsStr:
		switch v.s {
		case "true":
			return cvTruthy
		case "false", "":
			return cvFalsy
		case "null":
			return cvNull
		}
		return cvTruthy
	case jsNum:
		f, _ := strconv.ParseFloat(v.s, 64)
		if f == 0 {
			return cvFalsy
		}
		return cvTruthy
	}
	return cvTruthy
}

func isCanonicalArrayIndex(k string) (uint64, bool) {
	if k == "" || len(k) > 10 || (len(k) > 1 && k[0] == '0') {
		return 0, false
	}
	n, err := strconv.ParseUint(k, 10, 64)
	return n, err == nil && n < 4294967295
}

// dropCascades closes multi-line escaped-dot cascades in ini.decode's
// post-processing loop (S3C1R3-1). In ini 5/6/7, post-processing mutates `out`
// in place while iterating Object.keys(out): an earlier escaped-dot key with
// null/object (or a falsy value upgraded by [section]) unescapes onto a later
// unescaped dotted key (e.g. `allow-git\.x=null` then `allow-git.x=1`), turning
// that later key into null/object before the loop reaches it and splits it onto
// `out["allow-git"] = { x: null }`.
//
// We replay ini.decode's top-level phase and post-processing over the kept
// segments (with the block's keys seeded first) to fixed point: any kept lines
// owning a cascading key that writes onto a block key are removed and reported;
// once no block-key cascade remains, any cascade onto "before" gets the
// "before" unsure note when the block sets min-release-age.
func (s *scanner) dropCascades(kept []keptSeg) []keptSeg {
	for {
		type cascadeHit struct {
			targets []string
			dyn     bool
		}
		// Seed `out` with the block's own keys (none contains "." or "\.").
		order := make([]string, 0, len(s.valLines)+len(kept))
		vals := make(map[string]cascadeVal, len(s.valLines)+len(kept))
		owners := make(map[string][]int)
		secChildren := make(map[int][]int)
		setKey := func(k string, v cascadeVal, segIdx int) {
			if _, exists := vals[k]; !exists {
				order = append(order, k)
			}
			vals[k] = v
			if segIdx >= 0 {
				owners[k] = append(owners[k], segIdx)
			}
		}
		for _, l := range s.valLines {
			if k, v, ok := strings.Cut(l, "="); ok {
				cv := cvTruthy
				if v == "false" {
					cv = cvFalsy
				} else if v == "null" {
					cv = cvNull
				}
				setKey(k, cv, -1)
			}
		}

		// Phase 1: replay kept user lines as ini.decode builds `out`.
		secIn := false
		curSec := -1
		for i, ks := range kept {
			seg := decodeUTF8(ks.text)
			t := jsTrim(seg)
			if t == "" || t[0] == ';' || t[0] == '#' {
				continue
			}
			if strings.HasPrefix(seg, "[") {
				if j := strings.IndexByte(seg, ']'); j > 0 && allJSSpace(seg[j+1:]) {
					secIn = true
					curSec = i
					secRaw := iniUnsafe(seg[1:j])
					name := jsString(secRaw)
					if !(secRaw.kind == jsStr && name == "__proto__") {
						cur, exists := vals[name]
						if !exists || cur == cvFalsy || cur == cvNull {
							setKey(name, cvObj, i)
						}
					}
					continue
				}
			}
			keyText, valText, hasEq := seg, "", false
			if eq := strings.IndexByte(seg, '='); eq == 0 {
				continue
			} else if eq > 0 {
				keyText, valText, hasEq = seg[:eq], seg[eq+1:], true
				if strings.Contains(valText, "\u2028") || strings.Contains(valText, "\u2029") {
					continue
				}
			}
			if secIn {
				secChildren[curSec] = append(secChildren[curSec], i)
				continue
			}
			keyRaw := iniUnsafe(keyText)
			if keyRaw.kind == jsNull {
				continue
			}
			isArray := false
			if keyRaw.kind == jsStr && len(keyRaw.s) > 2 && strings.HasSuffix(keyRaw.s, "[]") {
				isArray, keyRaw = true, jsValue{kind: jsStr, s: keyRaw.s[:len(keyRaw.s)-2]}
			}
			key := jsString(keyRaw)
			if keyRaw.kind == jsStr && key == "__proto__" {
				continue
			}
			cv := cvTruthy
			if hasEq {
				cv = jsTruthyVal(iniUnsafe(valText))
			}
			if isArray || vals[key] == cvArray {
				setKey(key, cvArray, i)
			} else {
				setKey(key, cv, i)
			}
		}

		// JavaScript's Object.keys(out) order: canonical array indices first
		// (ascending), then string keys in insertion order.
		var ints, strs []string
		for _, k := range order {
			if _, ok := isCanonicalArrayIndex(k); ok {
				ints = append(ints, k)
			} else {
				strs = append(strs, k)
			}
		}
		sort.Slice(ints, func(i, j int) bool {
			a, _ := isCanonicalArrayIndex(ints[i])
			b, _ := isCanonicalArrayIndex(ints[j])
			return a < b
		})
		keys := append(ints, strs...)

		// Phase 2: ini.decode's in-place post-processing loop.
		remove := map[int]cascadeHit{}
		beforeSegs := map[int]bool{}
		for _, k := range keys {
			v, ok := vals[k]
			if !ok || (v != cvNull && v != cvObj) {
				continue
			}
			parts := splitSections(k)
			l := parts[len(parts)-1]
			parts = parts[:len(parts)-1]
			nl := strings.ReplaceAll(l, `\.`, ".")
			topPart := ""
			hasPart := false
			for _, p := range parts {
				if p != "__proto__" {
					topPart = p
					hasPart = true
					break
				}
			}
			var dest string
			if hasPart {
				dest = topPart
			} else if nl != l {
				dest = nl
			} else {
				continue
			}
			ts, dyn, bef := s.resolveTop(dest)
			if bef && s.removeBefore && s.ours("min-release-age") && !containsKey(ts, "before") {
				ts = append(ts, "before")
				if dest != "before" && strings.Contains(dest, "${") {
					dyn = true
				}
				bef = false
			}
			if len(ts) > 0 {
				for _, idx := range owners[k] {
					h := remove[idx]
					for _, tk := range ts {
						if !containsKey(h.targets, tk) {
							h.targets = append(h.targets, tk)
						}
					}
					h.dyn = h.dyn || dyn
					remove[idx] = h
					for _, child := range secChildren[idx] {
						if _, exists := remove[child]; !exists {
							remove[child] = cascadeHit{}
						}
					}
				}
			} else if bef && s.ours("min-release-age") {
				for _, idx := range owners[k] {
					beforeSegs[idx] = true
				}
			}
			if hasPart {
				cur, exists := vals[dest]
				if !exists || (cur != cvNull && cur != cvObj && cur != cvArray) {
					vals[dest] = cvObj
				}
			} else {
				vals[dest] = v
			}
			delete(vals, k)
		}

		if len(remove) == 0 {
			if len(beforeSegs) > 0 {
				idxs := make([]int, 0, len(beforeSegs))
				for idx := range beforeSegs {
					idxs = append(idxs, idx)
				}
				sort.Ints(idxs)
				for _, idx := range idxs {
					s.unsureAt(kept[idx].line, "before, which npm uses instead of min-release-age")
				}
			}
			return kept
		}

		// Record removals in file order and re-run to fixed point.
		removedLines := map[int]bool{}
		idxs := make([]int, 0, len(remove))
		for idx := range remove {
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		for _, idx := range idxs {
			h := remove[idx]
			if len(h.targets) > 0 {
				removedLines[kept[idx].line] = true
				for _, tk := range h.targets {
					s.note("removed " + tk)
					if h.dyn {
						s.note("line " + strconv.Itoa(kept[idx].line) + " removed: npm expands its key from the environment when it runs, and it may be " + tk)
					}
				}
			}
		}
		next := make([]keptSeg, 0, len(kept)-len(remove))
		survivingLines := map[int]bool{}
		for i, ks := range kept {
			if _, drop := remove[i]; !drop {
				next = append(next, ks)
				survivingLines[ks.line] = true
			}
		}
		// Drop stale "unsure line N, ..." notes for lines removed completely by
		// cascade, in one pass over the notes (S3C2R2-3: a pass per removed
		// line was quadratic).
		stale := map[int]bool{}
		for ln := range removedLines {
			if !survivingLines[ln] {
				stale[ln] = true
			}
		}
		if len(stale) > 0 {
			filtered := s.notes[:0]
			for _, n := range s.notes {
				if ln, ok := unsureLineOf(n); ok && stale[ln] {
					delete(s.noted, n)
					continue
				}
				filtered = append(filtered, n)
			}
			s.notes = filtered
		}
		kept = next
	}
}

// unsureLineOf: the line number an "unsure line N, ..." note names.
func unsureLineOf(n string) (int, bool) {
	rest, ok := strings.CutPrefix(n, "unsure line ")
	if !ok {
		return 0, false
	}
	num, _, ok := strings.Cut(rest, ", ")
	if !ok {
		return 0, false
	}
	ln, err := strconv.Atoi(num)
	return ln, err == nil
}

// decodeUTF8 decodes raw bytes as Node's fs.readFileSync(..., 'utf8') does
// (WHATWG UTF-8): each maximal invalid subsequence becomes one U+FFFD (S3C1R4-1).
func decodeUTF8(s string) string {
	valid := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			valid = false
			break
		}
	}
	if valid {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			out.WriteByte(c)
			i++
			continue
		}
		need, lo, hi := 0, byte(0x80), byte(0xbf)
		switch {
		case c >= 0xc2 && c <= 0xdf:
			need = 1
		case c >= 0xe0 && c <= 0xef:
			need = 2
			if c == 0xe0 {
				lo = 0xa0
			} else if c == 0xed {
				hi = 0x9f
			}
		case c >= 0xf0 && c <= 0xf4:
			need = 3
			if c == 0xf0 {
				lo = 0x90
			} else if c == 0xf4 {
				hi = 0x8f
			}
		default:
			out.WriteString("\ufffd")
			i++
			continue
		}
		j := i + 1
		ok := true
		for k := 0; k < need; k++ {
			if j >= len(s) || s[j] < lo || s[j] > hi {
				ok = false
				break
			}
			lo, hi = 0x80, 0xbf
			j++
		}
		if !ok {
			out.WriteString("\ufffd")
			i = j
			continue
		}
		out.WriteString(s[i:j])
		i = j
	}
	return out.String()
}

// jsNumString is ECMAScript Number::toString (S3C1R4-1).
func jsNumString(x float64) string {
	if x == 0 {
		return "0"
	}
	if x != x {
		return "NaN"
	}
	if x > 0 && x == x*2 {
		return "Infinity"
	}
	if x < 0 && x == x*2 {
		return "-Infinity"
	}
	sign := ""
	if x < 0 {
		sign, x = "-", -x
	}
	e := strconv.FormatFloat(x, 'e', -1, 64) // d.ddde±XX
	mant, exp, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	ex, _ := strconv.Atoi(exp)
	n, k := ex+1, len(digits)
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	m := digits[:1]
	if k > 1 {
		m += "." + digits[1:]
	}
	es := "+"
	exVal := n - 1
	if exVal < 0 {
		es, exVal = "-", -exVal
	}
	return sign + m + "e" + es + strconv.Itoa(exVal)
}
