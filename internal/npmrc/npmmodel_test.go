package npmrc

// npmModel: an independent model of how npm reads a config file, for the tests
// only. It is a port of the code npm runs, written apart from Merge's own
// reader (npmview.go) and structured differently: ini 6.0.0's decode builds
// the object (lib/ini.js), @npmcli/config's #loadObject expands ${VAR} in each
// top-level key and parseField types each value (lib/index.js,
// lib/parse-field.js, lib/env-replace.js). TestNpmModelMatchesNpm pins it to
// what npm 10.9.9, 11.21.3 and 12.2.3 themselves read from every file of
// tests/npmini's corpus (testdata/npm), so FuzzMerge can use it where npm
// cannot run.

import (
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// npmKeys are the keys of npm settings v2 renders (templates/npmrc.j2).
var npmKeys = []string{"ignore-scripts", "audit", "save-exact", "fund", "update-notifier", "min-release-age", "allow-git"}

// jv is a JavaScript value. Strings are WTF-8 (a lone surrogate from a JSON
// escape is kept, as JavaScript keeps it).
type jv struct {
	kind int // jUndef, jNull, jBool, jNum, jStr, jArr, jObj
	b    bool
	n    float64
	s    string
	arr  []*jv
	obj  *jobj // jObj's properties; jArr's other than its elements and length
}

const (
	jUndef = iota
	jNull
	jBool
	jNum
	jStr
	jArr
	jObj
)

type jobj struct {
	keys []string
	m    map[string]*jv
}

func newObj() *jv      { return &jv{kind: jObj, obj: &jobj{m: map[string]*jv{}}} }
func str(s string) *jv { return &jv{kind: jStr, s: s} }

// arrayIndex: a canonical array index ("0".."4294967294").
func arrayIndex(k string) (uint64, bool) {
	if k == "" || len(k) > 10 || (len(k) > 1 && k[0] == '0') {
		return 0, false
	}
	n, err := strconv.ParseUint(k, 10, 64)
	return n, err == nil && n < 4294967295
}

// order: JavaScript's own-key order, integer indices first, ascending.
func (o *jobj) order() []string {
	var ints, strs []string
	for _, k := range o.keys {
		if _, ok := arrayIndex(k); ok {
			ints = append(ints, k)
		} else {
			strs = append(strs, k)
		}
	}
	sort.Slice(ints, func(i, j int) bool { a, _ := arrayIndex(ints[i]); b, _ := arrayIndex(ints[j]); return a < b })
	return append(ints, strs...)
}

func (v *jv) hasOwn(k string) bool {
	switch v.kind {
	case jObj:
		_, ok := v.obj.m[k]
		return ok
	case jArr:
		i, ok := arrayIndex(k)
		if ok {
			return i < uint64(len(v.arr)) && v.arr[i] != nil
		}
		if k == "length" {
			return true
		}
		_, has := v.props().m[k]
		return has
	case jStr:
		i, ok := arrayIndex(k)
		return (ok && i < uint64(utf16Len(v.s))) || k == "length"
	}
	return false
}

func (v *jv) get(k string) *jv {
	switch v.kind {
	case jObj:
		if x, ok := v.obj.m[k]; ok {
			return x
		}
	case jArr:
		if i, ok := arrayIndex(k); ok {
			if i < uint64(len(v.arr)) && v.arr[i] != nil {
				return v.arr[i]
			}
		} else if k == "length" {
			return &jv{kind: jNum, n: float64(len(v.arr))}
		} else if x, ok := v.props().m[k]; ok {
			return x
		}
	}
	return &jv{}
}

func (v *jv) props() *jobj {
	if v.obj == nil {
		v.obj = &jobj{m: map[string]*jv{}}
	}
	return v.obj
}

// set is an assignment in sloppy mode: on a primitive it does nothing.
func (v *jv) set(k string, x *jv) {
	switch v.kind {
	case jObj:
		if _, ok := v.obj.m[k]; !ok {
			v.obj.keys = append(v.obj.keys, k)
		}
		v.obj.m[k] = x
	case jArr:
		if i, ok := arrayIndex(k); ok {
			if i >= 1<<20 {
				panic("the model does not hold arrays this long")
			}
			for uint64(len(v.arr)) <= i {
				v.arr = append(v.arr, nil)
			}
			v.arr[i] = x
		} else if k == "length" {
			// only ever an object here: RangeError: Invalid array length
			panic(iniError{})
		} else {
			o := v.props()
			if _, ok := o.m[k]; !ok {
				o.keys = append(o.keys, k)
			}
			o.m[k] = x
		}
	}
}

func (v *jv) del(k string) {
	if v.kind != jObj {
		return
	}
	if _, ok := v.obj.m[k]; !ok {
		return
	}
	delete(v.obj.m, k)
	for i, x := range v.obj.keys {
		if x == k {
			v.obj.keys = append(v.obj.keys[:i:i], v.obj.keys[i+1:]...)
			break
		}
	}
}

func (v *jv) truthy() bool {
	switch v.kind {
	case jUndef, jNull:
		return false
	case jBool:
		return v.b
	case jNum:
		return v.n != 0 && !math.IsNaN(v.n)
	case jStr:
		return v.s != ""
	}
	return true
}

// typeofObject: typeof v === 'object' (null included).
func (v *jv) typeofObject() bool { return v.kind == jNull || v.kind == jArr || v.kind == jObj }

func utf16Len(s string) int {
	n := 0
	for len(s) > 0 {
		if len(s) >= 3 && s[0] == 0xed && s[1] >= 0xa0 {
			n, s = n+1, s[3:] // a lone surrogate (WTF-8)
			continue
		}
		r, w := utf8.DecodeRuneInString(s)
		if r >= 0x10000 {
			n++
		}
		n, s = n+1, s[w:]
	}
	return n
}

// whatwgUTF8 decodes bytes as Node's readFile(..., 'utf8') does: each maximal
// invalid subsequence becomes one U+FFFD.
func whatwgUTF8(b []byte) string {
	var out strings.Builder
	for i := 0; i < len(b); {
		c := b[i]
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
			out.WriteString("�")
			i++
			continue
		}
		j := i + 1
		ok := true
		for k := 0; k < need; k++ {
			if j >= len(b) || b[j] < lo || b[j] > hi {
				ok = false
				break
			}
			lo, hi = 0x80, 0xbf
			j++
		}
		if !ok {
			out.WriteString("�")
			i = j
			continue
		}
		out.Write(b[i:j])
		i = j
	}
	return out.String()
}

func isJSSpace(r rune) bool {
	return r == ' ' || (r >= '\t' && r <= '\r') || r == 0xa0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200a) ||
		r == 0x2028 || r == 0x2029 || r == 0x202f || r == 0x205f || r == 0x3000 || r == 0xfeff
}

func trimJS(s string) string {
	return strings.TrimFunc(s, isJSSpace)
}

// unsafeJS is ini's unsafe().
func unsafeJS(val string) *jv {
	val = trimJS(val)
	if (strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`)) || (strings.HasPrefix(val, "'") && strings.HasSuffix(val, "'")) {
		if strings.HasPrefix(val, "'") {
			if len(val) >= 2 {
				val = val[1 : len(val)-1]
			} else {
				val = ""
			}
		}
		if v, ok := jsonParse(val); ok {
			return v
		}
		return str(val)
	}
	esc := false
	var un strings.Builder
	for i := 0; i < len(val); i++ {
		c := val[i]
		if esc {
			if strings.IndexByte(`\;#`, c) >= 0 {
				un.WriteByte(c)
			} else {
				un.WriteByte('\\')
				un.WriteByte(c)
			}
			esc = false
		} else if c == ';' || c == '#' {
			break
		} else if c == '\\' {
			esc = true
		} else {
			un.WriteByte(c)
		}
	}
	if esc {
		un.WriteByte('\\')
	}
	return str(trimJS(un.String()))
}

// toKey is ToPropertyKey.
func toKey(v *jv) string {
	switch v.kind {
	case jStr:
		return v.s
	case jNum:
		return numString(v.n)
	case jBool:
		return strconv.FormatBool(v.b)
	case jNull:
		return "null"
	case jUndef:
		return "undefined"
	case jObj:
		return "[object Object]"
	}
	parts := make([]string, len(v.arr))
	for i, e := range v.arr {
		if e != nil && e.kind != jNull && e.kind != jUndef {
			parts[i] = toKey(e)
		}
	}
	return strings.Join(parts, ",")
}

// splitSecs is ini's splitSections(str, '.'): a "." preceded by a backslash
// does not split.
func splitSecs(s string) []string {
	out := []string{}
	start := 0
	for i := strings.IndexByte(s, '.'); i >= 0; {
		if i == 0 || s[i-1] != '\\' {
			out = append(out, s[start:i])
			start = i + 1
		}
		j := strings.IndexByte(s[i+1:], '.')
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return append(out, s[start:])
}

type iniError struct{}

// iniDecode is ini 6.0.0's decode(str) with bracketedArray on.
func iniDecode(text string) (out *jv, err bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(iniError); !ok {
				panic(r)
			}
			out, err = nil, true
		}
	}()
	out = newObj()
	p := out
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' })
	for _, line := range lines {
		if line == "" {
			continue
		}
		if t := strings.TrimLeftFunc(line, isJSSpace); t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if j := strings.IndexByte(line, ']'); j > 0 && strings.TrimFunc(line[j+1:], isJSSpace) == "" {
				section := unsafeJS(line[1:j])
				if section.kind == jStr && section.s == "__proto__" {
					p = newObj()
					continue
				}
				name := toKey(section)
				cur := out.get(name)
				if !cur.truthy() {
					cur = newObj()
				}
				out.set(name, cur)
				p = cur
				continue
			}
		}
		eq := strings.IndexByte(line, '=')
		if eq == 0 {
			continue
		}
		keyText, hasEq, valText := line, false, ""
		if eq > 0 {
			keyText, hasEq, valText = line[:eq], true, line[eq+1:]
			if strings.ContainsAny(valText, "  ") {
				continue
			}
		}
		keyRaw := unsafeJS(keyText)
		if keyRaw.kind == jNull {
			panic(iniError{}) // keyRaw.length: TypeError
		}
		isArray := keyRaw.kind == jStr && utf16Len(keyRaw.s) > 2 && strings.HasSuffix(keyRaw.s, "[]")
		key := keyRaw
		if isArray {
			key = str(keyRaw.s[:len(keyRaw.s)-2])
		}
		if key.kind == jStr && key.s == "__proto__" {
			continue
		}
		value := &jv{kind: jBool, b: true}
		if hasEq {
			value = unsafeJS(valText)
		}
		if value.kind == jStr {
			switch value.s {
			case "true":
				value = &jv{kind: jBool, b: true}
			case "false":
				value = &jv{kind: jBool}
			case "null":
				value = &jv{kind: jNull}
			}
		}
		k := toKey(key)
		if isArray {
			if !p.hasOwn(k) {
				p.set(k, &jv{kind: jArr})
			} else if p.get(k).kind != jArr {
				p.set(k, &jv{kind: jArr, arr: []*jv{p.get(k)}})
			}
		}
		if a := p.get(k); a.kind == jArr && p.hasOwn(k) {
			a.arr = append(a.arr, value)
		} else {
			p.set(k, value)
		}
	}
	var remove []string
	for _, k := range out.obj.order() {
		if !out.hasOwn(k) || !out.get(k).typeofObject() || out.get(k).kind == jArr {
			continue
		}
		parts := splitSecs(k)
		p = out
		l := parts[len(parts)-1]
		parts = parts[:len(parts)-1]
		nl := strings.ReplaceAll(l, `\.`, ".")
		for _, part := range parts {
			if part == "__proto__" {
				continue
			}
			if p.kind == jNull || p.kind == jUndef {
				panic(iniError{}) // hasOwnProperty.call(null, ...) throws
			}
			if !p.hasOwn(part) || !p.get(part).typeofObject() {
				p.set(part, newObj())
			}
			p = p.get(part)
		}
		if p == out && nl == l {
			continue
		}
		if p.kind == jNull || p.kind == jUndef {
			panic(iniError{})
		}
		p.set(nl, out.get(k))
		remove = append(remove, k)
	}
	for _, k := range remove {
		out.del(k)
	}
	return out, false
}

// envReplaceJS is @npmcli/config's lib/env-replace.js; lookup returns a
// variable's value and whether it is set. npm 11 and 12 (config 10, 11) have
// ${NAME?}, which is "" when NAME is not set; in npm 10 (config 9) "?" is part
// of the name.
func envReplaceJS(f string, lookup func(string) (string, bool), major int) string {
	var out strings.Builder
	i := 0
	for i < len(f) {
		if (f[i] == '\\' || f[i] == '$') && (i == 0 || f[i-1] != '\\') {
			b := 0
			for i+b < len(f) && f[i+b] == '\\' {
				b++
			}
			j := i + b
			if strings.HasPrefix(f[j:], "${") {
				k := j + 2
				for k < len(f) && f[k] != '$' && f[k] != '{' && f[k] != '}' && (f[k] != '?' || major < 11) {
					k++
				}
				opt, end := false, -1
				if k > j+2 && k < len(f) {
					if f[k] == '}' {
						end = k + 1
					} else if f[k] == '?' && k+1 < len(f) && f[k+1] == '}' {
						opt, end = true, k+2
					}
				}
				if end > 0 {
					name := f[j+2 : k]
					orig := f[i:end]
					if b%2 == 1 {
						out.WriteString(orig[(b+1)/2:])
					} else {
						val, ok := lookup(name)
						if !ok {
							val = "${" + name + "}"
							if opt {
								val = ""
							}
						}
						out.WriteString(strings.Repeat(`\`, b/2) + val)
					}
					i = end
					continue
				}
			}
		}
		out.WriteByte(f[i])
		i++
	}
	return out.String()
}

// npm's types of the block's keys, by npm major version.
func keyType(major int, k string) string {
	switch k {
	case "ignore-scripts", "audit", "save-exact", "fund", "update-notifier":
		return "bool"
	case "min-release-age":
		if major >= 11 {
			return "number"
		}
	}
	return "other"
}

// parseFieldJS is lib/parse-field.js for the block's keys' types.
func parseFieldJS(v *jv, typ string, lookup func(string) (string, bool), major int) *jv {
	if v.kind != jStr {
		return v
	}
	f := trimJS(v.s)
	if typ == "bool" && f == "" {
		return &jv{kind: jBool, b: true}
	}
	if typ != "number" {
		switch f {
		case "true":
			return &jv{kind: jBool, b: true}
		case "false":
			return &jv{kind: jBool}
		case "null":
			return &jv{kind: jNull}
		case "undefined":
			return &jv{kind: jUndef}
		}
	}
	f = envReplaceJS(f, lookup, major)
	if typ == "number" {
		if n, ok := stringToNumber(f); ok {
			return &jv{kind: jNum, n: n}
		}
	}
	return str(f)
}

// npmUser is the user layer npm loads from text: each block key it holds, as
// resolve.js prints it. ok is false when ini's decode throws.
func npmUser(text []byte, major int, lookup func(string) (string, bool)) (map[string]string, bool) {
	out, bad := iniDecode(whatwgUTF8(text))
	if bad {
		return nil, false
	}
	data := map[string]string{}
	for _, k := range out.obj.order() {
		key := envReplaceJS(k, lookup, major)
		if containsStr(npmKeys, key) {
			data[key] = showJS(parseFieldJS(out.get(k), keyType(major, key), lookup, major))
		}
	}
	return data, true
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// showJS is resolve.js's show(): JSON.stringify, "undefined" for undefined.
func showJS(v *jv) string {
	if v.kind == jUndef {
		return "undefined"
	}
	var b strings.Builder
	writeJSON(&b, v)
	return b.String()
}

func writeJSON(b *strings.Builder, v *jv) {
	switch v.kind {
	case jUndef, jNull:
		b.WriteString("null")
	case jBool:
		b.WriteString(strconv.FormatBool(v.b))
	case jNum:
		if math.IsNaN(v.n) || math.IsInf(v.n, 0) {
			b.WriteString("null")
		} else {
			b.WriteString(numString(v.n))
		}
	case jStr:
		quoteJS(b, v.s)
	case jArr:
		b.WriteByte('[')
		for i, e := range v.arr {
			if i > 0 {
				b.WriteByte(',')
			}
			if e == nil {
				b.WriteString("null")
			} else {
				writeJSON(b, e)
			}
		}
		b.WriteByte(']')
	case jObj:
		b.WriteByte('{')
		first := true
		for _, k := range v.obj.order() {
			e := v.obj.m[k]
			if e.kind == jUndef {
				continue
			}
			if !first {
				b.WriteByte(',')
			}
			first = false
			quoteJS(b, k)
			b.WriteByte(':')
			writeJSON(b, e)
		}
		b.WriteByte('}')
	}
}

// quoteJS is JSON.stringify of a string (WTF-8: a lone surrogate is escaped).
func quoteJS(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20:
			b.WriteString(`\u00`)
			b.WriteString(strconv.FormatInt(int64(c)>>4, 16))
			b.WriteString(strconv.FormatInt(int64(c)&15, 16))
		case c == 0xed && i+2 < len(s) && s[i+1] >= 0xa0:
			r := rune(c&0x0f)<<12 | rune(s[i+1]&0x3f)<<6 | rune(s[i+2]&0x3f)
			b.WriteString(`\u` + strconv.FormatInt(int64(r), 16))
			i += 3
			continue
		default:
			b.WriteByte(c)
		}
		i++
	}
	b.WriteByte('"')
}

// numString is Number::toString.
func numString(x float64) string {
	if x == 0 {
		return "0"
	}
	if math.IsNaN(x) {
		return "NaN"
	}
	if math.IsInf(x, 1) {
		return "Infinity"
	}
	if math.IsInf(x, -1) {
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
	if n-1 < 0 {
		es = "-"
	}
	return sign + m + "e" + es + strconv.Itoa(abs(n-1))
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// stringToNumber is Number(string); ok is false for NaN.
func stringToNumber(s string) (float64, bool) {
	s = trimJS(s)
	if s == "" {
		return 0, true
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1), true
	case "-Infinity":
		return math.Inf(-1), true
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			n, ok := new(big.Int).SetString(s[2:], base)
			if !ok || strings.ContainsAny(s[2:], "_+-") {
				return 0, false
			}
			f, _ := new(big.Float).SetInt(n).Float64()
			return f, true
		}
	}
	i := 0
	if s[0] == '+' || s[0] == '-' {
		i++
	}
	d1 := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
		d1++
	}
	d2 := 0
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
			d2++
		}
	}
	if d1+d2 == 0 {
		return 0, false
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		de := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
			de++
		}
		if de == 0 {
			return 0, false
		}
	}
	if i != len(s) {
		return 0, false
	}
	f, _ := strconv.ParseFloat(s, 64)
	return f, true
}

// jsonParse is JSON.parse, keeping member order and lone surrogates (WTF-8).
func jsonParse(s string) (*jv, bool) {
	p := &jp{s: s}
	p.ws()
	v, ok := p.val()
	p.ws()
	return v, ok && p.i == len(s)
}

type jp struct {
	s string
	i int
}

func (p *jp) ws() {
	for p.i < len(p.s) && strings.IndexByte(" \t\n\r", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *jp) val() (*jv, bool) {
	if p.i >= len(p.s) {
		return nil, false
	}
	rest := p.s[p.i:]
	switch c := rest[0]; {
	case c == '"':
		s, ok := p.str()
		return str(s), ok
	case c == '{':
		p.i++
		o := newObj()
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == '}' {
			p.i++
			return o, true
		}
		for {
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != '"' {
				return nil, false
			}
			k, ok := p.str()
			if !ok {
				return nil, false
			}
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != ':' {
				return nil, false
			}
			p.i++
			p.ws()
			v, ok := p.val()
			if !ok {
				return nil, false
			}
			o.set(k, v)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == '}' {
				p.i++
				return o, true
			}
			if p.i >= len(p.s) || p.s[p.i] != ',' {
				return nil, false
			}
			p.i++
		}
	case c == '[':
		p.i++
		a := &jv{kind: jArr}
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == ']' {
			p.i++
			return a, true
		}
		for {
			p.ws()
			v, ok := p.val()
			if !ok {
				return nil, false
			}
			a.arr = append(a.arr, v)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ']' {
				p.i++
				return a, true
			}
			if p.i >= len(p.s) || p.s[p.i] != ',' {
				return nil, false
			}
			p.i++
		}
	case strings.HasPrefix(rest, "true"):
		p.i += 4
		return &jv{kind: jBool, b: true}, true
	case strings.HasPrefix(rest, "false"):
		p.i += 5
		return &jv{kind: jBool}, true
	case strings.HasPrefix(rest, "null"):
		p.i += 4
		return &jv{kind: jNull}, true
	case c == '-' || (c >= '0' && c <= '9'):
		st := p.i
		if c == '-' {
			p.i++
		}
		if p.i < len(p.s) && p.s[p.i] == '0' {
			p.i++
		} else if p.i < len(p.s) && p.s[p.i] >= '1' && p.s[p.i] <= '9' {
			for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
				p.i++
			}
		} else {
			return nil, false
		}
		if p.i < len(p.s) && p.s[p.i] == '.' {
			p.i++
			d := p.i
			for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
				p.i++
			}
			if p.i == d {
				return nil, false
			}
		}
		if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
			p.i++
			if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
				p.i++
			}
			d := p.i
			for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
				p.i++
			}
			if p.i == d {
				return nil, false
			}
		}
		f, _ := strconv.ParseFloat(p.s[st:p.i], 64)
		return &jv{kind: jNum, n: f}, true
	}
	return nil, false
}

func (p *jp) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	n, err := strconv.ParseUint(p.s[p.i:p.i+4], 16, 32)
	if err != nil {
		return 0, false
	}
	p.i += 4
	return rune(n), true
}

func (p *jp) str() (string, bool) {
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
			if i := strings.IndexByte(`"\/bfnrt`, e); i >= 0 {
				b.WriteByte("\"\\/\b\f\n\r\t"[i])
				continue
			}
			if e != 'u' {
				return "", false
			}
			r, ok := p.hex4()
			if !ok {
				return "", false
			}
			if r >= 0xd800 && r < 0xdc00 && strings.HasPrefix(p.s[p.i:], `\u`) {
				save := p.i
				p.i += 2
				if r2, ok := p.hex4(); ok && r2 >= 0xdc00 && r2 < 0xe000 {
					b.WriteRune(0x10000 + (r-0xd800)<<10 + (r2 - 0xdc00))
					continue
				}
				p.i = save
			}
			if r >= 0xd800 && r < 0xe000 {
				// WTF-8 for a lone surrogate
				b.WriteByte(byte(0xe0 | r>>12))
				b.WriteByte(byte(0x80 | (r>>6)&0x3f))
				b.WriteByte(byte(0x80 | r&0x3f))
				continue
			}
			b.WriteRune(r)
		default:
			b.WriteByte(c)
			p.i++
		}
	}
	return "", false
}

// envNames: every name text references as ${NAME} (resolve.js's second
// environment sets each to ""). Matches both npm 10 (${A?B} -> "A?B",
// ${X?} -> "X?") and npm 11/12 (${X?} -> "X").
func envNames(text string) map[string]bool {
	names := map[string]bool{}
	for i := 0; ; {
		j := strings.Index(text[i:], "${")
		if j < 0 {
			return names
		}
		j += i + 2
		k := j
		for k < len(text) && strings.IndexByte("${}", text[k]) < 0 {
			k++
		}
		if k > j && k < len(text) && text[k] == '}' {
			raw := text[j:k]
			names[raw] = true
			if len(raw) > 1 && raw[len(raw)-1] == '?' && strings.IndexByte(raw[:len(raw)-1], '?') < 0 {
				names[raw[:len(raw)-1]] = true
			}
		}
		i = j
	}
}

// npmHasBefore reports whether npm's user layer has an own top-level "before"
// property (which disables min-release-age in npm 11 and 12).
func npmHasBefore(text []byte, major int, lookup func(string) (string, bool)) bool {
	out, bad := iniDecode(whatwgUTF8(text))
	if bad {
		return false
	}
	for _, k := range out.obj.order() {
		if envReplaceJS(k, lookup, major) == "before" {
			return true
		}
	}
	return false
}

// mayBecome: the block keys a top-level key of a file can be in some
// environment, for npm 10 or for npm 11 and 12 (each ${NAME} substitution
// matches any text).
func mayBecome(key string) []string {
	return mayBecomeTargets(key, npmKeys)
}

// mayBecomeBefore reports whether a top-level key can expand to "before" in
// some environment (npm 10, 11, or 12).
func mayBecomeBefore(key string) bool {
	return len(mayBecomeTargets(key, []string{"before"})) > 0
}

func mayBecomeTargets(key string, targets []string) []string {
	var out []string
	for _, major := range []int{10, 11} {
		for _, k := range mayBecomeIn(key, major, targets) {
			if !containsStr(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

func mayBecomeIn(key string, major int, targets []string) []string {
	const hole = "\xff" // no key holds it: text is decoded UTF-8 (WTF-8 for JSON escapes)
	r := envReplaceJS(key, func(string) (string, bool) { return hole, true }, major)
	if !strings.Contains(r, hole) {
		return nil
	}
	parts := strings.Split(r, hole)
	var out []string
	for _, k := range targets {
		if !strings.HasPrefix(k, parts[0]) || !strings.HasSuffix(k, parts[len(parts)-1]) || len(k) < len(parts[0])+len(parts[len(parts)-1]) {
			continue
		}
		rest := k[len(parts[0]) : len(k)-len(parts[len(parts)-1])]
		ok := true
		for _, m := range parts[1 : len(parts)-1] {
			i := strings.Index(rest, m)
			if i < 0 {
				ok = false
				break
			}
			rest = rest[i+len(m):]
		}
		if ok {
			out = append(out, k)
		}
	}
	return out
}

// topKeys: the top-level keys of a file as ini decodes it, before ${VAR}.
func topKeys(text []byte) []string {
	out, bad := iniDecode(whatwgUTF8(text))
	if bad {
		return nil
	}
	return out.obj.order()
}

// inModel is the invariant FuzzMerge and TestMergeOutputsInModel hold Merge's
// output to, by the model alone: for npm 10, 11 and 12, with no variables set
// and with every name the output references set to "", npm reads the block's
// value for each of the block's keys (a stricter min-release-age that Merge
// reports excepted), and loads the file unless it fails on the input as well;
// and no top-level key may become one of the block's keys in another
// environment. It returns what breaks it.
func inModel(in, settings []byte, r Result) []string {
	var why []string
	blk, _ := Merge(nil, false, settings)
	block := blk.Content[:blk.BlockLen]
	stricter := false
	beforeNoted := false
	for _, n := range r.Notes {
		stricter = stricter || n == "stricter min-release-age"
		beforeNoted = beforeNoted || (strings.HasPrefix(n, "unsure line ") && strings.Contains(n, "before"))
	}
	names := envNames(whatwgUTF8(r.Content))
	keys := map[string]bool{}
	for _, major := range []int{10, 11, 12} {
		want, _ := npmUser(block, major, envA)
		for k := range want {
			keys[k] = true
		}
		_, inOK := npmUser(in, major, envA)
		for _, env := range []func(string) (string, bool){envA, envB(names)} {
			got, ok := npmUser(r.Content, major, env)
			if !ok {
				if inOK {
					why = append(why, fmt.Sprintf("npm %d fails to load the output, and not the input", major))
				}
				continue
			}
			for _, k := range sortedKeys(want) {
				if got[k] == want[k] {
					continue
				}
				if k == "min-release-age" && stricter {
					g, _ := strconv.ParseFloat(got[k], 64)
					w, _ := strconv.ParseFloat(want[k], 64)
					if major < 11 || g > w {
						continue
					}
				}
				why = append(why, fmt.Sprintf("npm %d reads %s=%s, the block has %s", major, k, got[k], want[k]))
			}
			if _, hasMRA := want["min-release-age"]; hasMRA && npmHasBefore(r.Content, major, env) && !beforeNoted {
				why = append(why, fmt.Sprintf("npm %d has own before with no before note", major))
			}
		}
	}
	for _, k := range topKeys(r.Content) {
		for _, m := range mayBecome(k) {
			if keys[m] {
				why = append(why, fmt.Sprintf("the key %q may become %s", k, m))
			}
		}
		if keys["min-release-age"] && mayBecomeBefore(k) && !beforeNoted {
			why = append(why, fmt.Sprintf("the key %q may become before with no before note", k))
		}
	}
	return dedup(why)
}

// matters reports whether line i of segs, the user's lines, sets for npm (as
// the model reads it) one of the keys of block, or a key that may become one,
// or makes npm fail to load the file: the model's reading of the block, the
// section header the line is under and the line differs from that of the
// block and the header. A line Merge takes out of the user's file has to
// matter, or be one of the lines v2 takes out (mayGo).
//
// It is read twice: with the block as it is, and with each of the block's
// values a stand-in no line of the user's gives, so that a line setting a key
// to the block's own value matters too (v2 takes such a line out as well).
func matters(block []byte, segs []segment, i int, kept []byte) bool {
	hdr := ""
	for j := i - 1; j >= 0; j-- {
		if sectionLine(segs[j].text) {
			hdr = segs[j].text + "\n"
			break
		}
	}
	for _, b := range []string{string(block), standIns(block)} {
		if modelPrint([]byte(b+hdr)) != modelPrint([]byte(b+hdr+segs[i].text+"\n")) {
			return true
		}
	}
	// Multi-line cascades (S3C1R3-1): a removed line may only overwrite a
	// block key in combination with the surviving lines before it (e.g.
	// allow-git\.x=null followed by allow-git.x=1). Re-insert segs[i] at its
	// original position among kept and check whether that changes modelPrint.
	if len(kept) > 0 {
		var before, after strings.Builder
		tail := string(kept)
		for j, sg := range segs {
			if j == i {
				continue
			}
			if strings.HasPrefix(tail, sg.text+sg.end) {
				if j < i {
					before.WriteString(sg.text + sg.end)
				} else {
					after.WriteString(sg.text + sg.end)
				}
				tail = tail[len(sg.text+sg.end):]
			}
		}
		if tail == "" {
			with := before.String() + segs[i].text + segs[i].end + after.String()
			for _, b := range []string{string(block), standIns(block)} {
				if modelPrint([]byte(b+string(kept))) != modelPrint([]byte(b+with)) {
					return true
				}
			}
		}
	}
	return false
}

// standIns: the block with each key=value line's value a stand-in.
func standIns(block []byte) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(string(block), "\n") {
		if k, _, ok := strings.Cut(l, "="); ok && l[0] != ';' {
			l = k + "=stand-in-" + k + "\n"
		}
		b.WriteString(l)
	}
	return b.String()
}

// sectionLine: ini reads the line as a section header.
func sectionLine(text string) bool {
	j := strings.IndexByte(text, ']')
	return strings.HasPrefix(text, "[") && j > 0 && trimJS(text[j+1:]) == ""
}

// modelPrint: everything of the model's reading the block's keys depend on:
// for each npm version, whether it loads the file and the block's keys'
// values, and each top-level key that may become one of them, with its value.
func modelPrint(text []byte) string {
	var b strings.Builder
	for _, major := range []int{10, 11, 12} {
		vals, ok := npmUser(text, major, envA)
		fmt.Fprintf(&b, "%d %v %v;", major, ok, vals)
	}
	if out, bad := iniDecode(whatwgUTF8(text)); !bad {
		for _, k := range out.obj.order() {
			if len(mayBecome(k)) > 0 {
				b.WriteString(k + "=" + showJS(out.get(k)) + ";")
			}
		}
	}
	return b.String()
}
