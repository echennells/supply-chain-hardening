package sources

import (
	"strconv"
	"strings"
)

// readTOML reads TOML 1.0. What only later versions allow is an error, and so
// is a key or a table that is there twice. It does not look for every other
// mistake: the tools refuse a file that is not TOML.
func readTOML(data []byte) (*node, error) {
	if err := plainText(data); err != nil {
		return nil, err
	}
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.Contains(s, "\r") {
		return nil, bad(0, "it has line ends that sch does not read")
	}
	r := &tomlReader{s: s, line: 1, closed: map[*node]bool{}}
	root := &node{kind: object, line: 1}
	table := root
	for r.space(true); r.s != ""; r.space(true) {
		var err error
		if strings.HasPrefix(r.s, "[") {
			table, err = r.header(root)
		} else {
			err = r.pair(table, 0)
		}
		if err != nil {
			return nil, err
		}
		if r.space(false); r.s != "" && r.s[0] != '\n' {
			return nil, r.bad("more text where a line should end")
		}
	}
	return root, nil
}

type tomlReader struct {
	s      string // what is left
	line   int
	closed map[*node]bool // tables that nothing can be added to by a header or a dotted key
}

func (r *tomlReader) bad(what string) error { return bad(r.line, what) }

func (r *tomlReader) skip(n int) string {
	out := r.s[:n]
	r.line += strings.Count(out, "\n")
	r.s = r.s[n:]
	return out
}

// space skips blanks and a comment, and with lines all of them up to the next
// text.
func (r *tomlReader) space(lines bool) {
	for {
		r.skip(len(r.s) - len(strings.TrimLeft(r.s, " \t")))
		if strings.HasPrefix(r.s, "#") {
			n := strings.IndexByte(r.s, '\n')
			if n < 0 {
				n = len(r.s)
			}
			r.skip(n)
		}
		if !lines || !strings.HasPrefix(r.s, "\n") {
			return
		}
		r.skip(1)
	}
}

func (r *tomlReader) take(s string) bool {
	ok := strings.HasPrefix(r.s, s)
	if ok {
		r.skip(len(s))
	}
	return ok
}

var tomlBareKey = lazy(`^[A-Za-z0-9_-]+`)

// path reads a key with its dots.
func (r *tomlReader) path() (out []string, err error) {
	for {
		r.space(false)
		var k string
		switch {
		case strings.HasPrefix(r.s, `"""`), strings.HasPrefix(r.s, "'''"):
			return nil, r.bad("a key that sch does not read")
		case strings.HasPrefix(r.s, `"`), strings.HasPrefix(r.s, "'"):
			if k, err = r.quoted(); err != nil {
				return nil, err
			}
		default:
			if k = tomlBareKey().FindString(r.s); k == "" {
				return nil, r.bad("a line that sch does not read")
			}
			r.skip(len(k))
		}
		out = append(out, k)
		if r.space(false); !r.take(".") {
			return out, nil
		}
	}
}

// put adds a key. Names count as they are written, also when two differ only
// in capitals.
func (r *tomlReader) put(n *node, key string, v *node) error {
	if n.fold == nil {
		n.fold = map[string]int{}
	}
	if _, twice := n.fold[key]; twice {
		return bad(v.line, "the same key twice")
	}
	n.fold[key] = len(n.keys)
	n.keys, n.vals = append(n.keys, key), append(n.vals, v)
	return nil
}

func child(n *node, key string) *node {
	if n == nil {
		return nil
	}
	if i, ok := n.fold[key]; ok {
		return n.vals[i]
	}
	return nil
}

// enter goes down a path and makes the tables that are missing. In an array
// of tables it takes the last one.
func (r *tomlReader) enter(n *node, path []string) (*node, error) {
	for _, k := range path {
		next := child(n, k)
		if next == nil {
			next = &node{kind: object, line: r.line}
			if err := r.put(n, k, next); err != nil {
				return nil, err
			}
		}
		if next.kind == seq && !r.closed[next] && len(next.vals) > 0 {
			next = next.vals[len(next.vals)-1]
		}
		if next.kind != object || r.closed[next] {
			return nil, r.bad("a table where something else is already")
		}
		n = next
	}
	return n, nil
}

func (r *tomlReader) header(root *node) (*node, error) {
	line, many := r.line, strings.HasPrefix(r.s, "[[")
	end := "]"
	if many {
		end = "]]"
	}
	r.skip(len(end))
	path, err := r.path()
	if err != nil {
		return nil, err
	}
	if !r.take(end) {
		return nil, r.bad("a line that sch does not read")
	}
	last := path[len(path)-1]
	up, err := r.enter(root, path[:len(path)-1])
	if err != nil {
		return nil, err
	}
	table := &node{kind: object, line: line}
	old := child(up, last)
	switch {
	case many && old == nil:
		return table, r.put(up, last, &node{kind: seq, line: line, vals: []*node{table}})
	case many && old.kind == seq && !r.closed[old]:
		old.vals = append(old.vals, table)
		return table, nil
	case !many && old == nil:
		table.str = "header"
		return table, r.put(up, last, table)
	case !many && old.kind == object && !r.closed[old] && old.str == "": // so far only tables below it
		old.str, old.line = "header", line
		return old, nil
	}
	return nil, bad(line, "the same table twice")
}

func (r *tomlReader) pair(table *node, depth int) error {
	line := r.line
	path, err := r.path()
	if err != nil {
		return err
	}
	if !r.take("=") {
		return r.bad("a line that sch does not read")
	}
	r.space(false)
	v, err := r.value(depth)
	if err != nil {
		return err
	}
	v.line = line
	in, err := r.enter(table, path[:len(path)-1])
	if err != nil {
		return err
	}
	if len(path) > 1 && in.str == "" {
		in.str = "header" // no header may open it again
	}
	return r.put(in, path[len(path)-1], v)
}

// tomlWord is a number, a date, true or false. A date can have a blank before
// the time.
var tomlWord = lazy(`^(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9:.+-]+Z?|[A-Za-z0-9+._:-]+)`)

func (r *tomlReader) value(depth int) (*node, error) {
	if depth > maxDepth {
		return nil, r.bad("more than sch reads")
	}
	n := &node{line: r.line}
	switch {
	case strings.HasPrefix(r.s, `"`), strings.HasPrefix(r.s, "'"):
		str, err := r.quoted()
		n.kind, n.str = text, str
		return n, err
	case r.take("["):
		n.kind = seq
		for {
			if r.space(true); r.take("]") {
				break
			}
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			n.vals = append(n.vals, v)
			if r.space(true); !r.take(",") && !strings.HasPrefix(r.s, "]") {
				return nil, r.bad("a list that sch does not read")
			}
		}
	case r.take("{"):
		n.kind, n.str = object, "header"
		if r.space(false); r.take("}") {
			break
		}
		for {
			if err := r.pair(n, depth+1); err != nil {
				return nil, err
			}
			if r.space(false); r.take("}") {
				break
			}
			if !r.take(",") {
				return nil, r.bad("a table that sch does not read")
			}
		}
	default:
		w := tomlWord().FindString(r.s)
		if w == "" {
			return nil, r.bad("a value that sch does not read")
		}
		r.skip(len(w))
		n.kind, n.str, n.bare = text, w, true
		return n, nil
	}
	r.closed[n] = true
	return n, nil
}

var tomlEscape = lazy(`^\\(?:([btnfr"\\])|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))`)

// quoted reads any of the four kinds of text.
func (r *tomlReader) quoted() (string, error) {
	q := r.s[:1]
	long := strings.HasPrefix(r.s, q+q+q)
	if long {
		r.skip(3)
		r.take("\n")
	} else {
		r.skip(1)
	}
	var b strings.Builder
	for {
		n := strings.IndexAny(r.s, q+"\\\n")
		if n < 0 {
			return "", r.bad("a quote that does not end")
		}
		b.WriteString(r.skip(n))
		switch c := r.s[0]; {
		case c == q[0] && !long:
			r.skip(1)
			return b.String(), nil
		case c == q[0]:
			// Up to two quotes can stand before the three that end it.
			run := len(r.s) - len(strings.TrimLeft(r.s, q))
			if run >= 3 {
				if run > 5 {
					return "", r.bad("a quote that sch does not read")
				}
				b.WriteString(r.skip(run)[3:])
				return b.String(), nil
			}
			b.WriteString(r.skip(run))
		case c == '\n':
			if !long {
				return "", r.bad("a quote that does not end on its line")
			}
			b.WriteString(r.skip(1))
		case q == "'":
			b.WriteString(r.skip(1))
		default:
			if rest := strings.TrimLeft(r.s[1:], " \t"); long && strings.HasPrefix(rest, "\n") {
				r.skip(len(r.s) - len(strings.TrimLeft(r.s[1:], " \t\n")))
				continue
			}
			m := tomlEscape().FindStringSubmatch(r.s)
			if m == nil {
				return "", r.bad("a quoted text that sch does not read")
			}
			r.skip(len(m[0]))
			if m[1] != "" {
				b.WriteString(map[string]string{"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", `"`: `"`, `\`: `\`}[m[1]])
				continue
			}
			u, _ := strconv.ParseUint(m[2]+m[3], 16, 32)
			if u > 0x10ffff || u >= 0xd800 && u < 0xe000 {
				return "", r.bad("a quoted text that sch does not read")
			}
			b.WriteRune(rune(u))
		}
	}
}
