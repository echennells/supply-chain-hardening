package sources

import (
	"encoding/json"
	"strings"
)

// The part of YAML that pnpm writes and that people write in
// pnpm-workspace.yaml: indented groups and lists, {..} and [..], plain and
// quoted texts on one line, block texts, comments. Everything else
// (anchors, tags, merges, texts over several lines, several documents) is
// refused, because readers differ about it.

type yamlReader struct {
	lines []string
	at    int // the current line
	first int // the number of lines[0] in the file
	count int
}

var (
	blockHead  = lazy(`^[|>][+-]?$`)
	nullText   = lazy(`^(~|null|Null|NULL)$`)
	afterValue = lazy(`^( *| +#.*)$`)
	badPlain   = lazy("^([&*!|>%@`\"'#,\\[\\]{}]|[-?:]( |$)|---|\\.\\.\\.)|: |:$|\t")
	badFlow    = lazy("^([&*!|>%@`\"'#]|[-?:]( |$)|$)|: |:$| #|\t")
)

// readYAML reads one document whose first line is line number first.
func readYAML(doc string, first int) (*node, error) {
	r := &yamlReader{lines: strings.Split(doc, "\n"), first: first}
	ind, more := r.next()
	if !more {
		return &node{line: first}, nil
	}
	n, err := r.block(ind, 0)
	if err != nil {
		return nil, err
	}
	if _, more := r.next(); more {
		return nil, r.bad("an indentation that does not fit")
	}
	return n, nil
}

func (r *yamlReader) line() int { return r.first + min(r.at, len(r.lines)-1) }

func (r *yamlReader) bad(what string) error { return bad(r.line(), what) }

// next moves to the next line that is not empty and no comment, and returns
// its indentation.
func (r *yamlReader) next() (int, bool) {
	for ; r.at < len(r.lines); r.at++ {
		if l := r.lines[r.at]; !isComment(l) {
			return len(l) - len(strings.TrimLeft(l, " ")), true
		}
	}
	return 0, false
}

// isComment: also an empty line.
func isComment(l string) bool {
	l = strings.TrimLeft(l, " \t")
	return l == "" || l[0] == '#'
}

func isItem(s string) bool { return s == "-" || strings.HasPrefix(s, "- ") }

// block reads the group, list or value that starts on the current line, in
// column ind.
func (r *yamlReader) block(ind, depth int) (*node, error) {
	if depth > maxDepth {
		return nil, r.bad("more than sch reads")
	}
	rest := r.lines[r.at][ind:]
	if isItem(rest) {
		return r.list(ind, depth)
	}
	if _, _, isKey, err := cutKey(rest); err != nil {
		return nil, r.bad(err.Error())
	} else if !isKey {
		return r.value(rest, ind-1, depth)
	}
	n := &node{kind: object, line: r.line()}
	for {
		at, more := r.next()
		if !more || at < ind {
			return n, nil
		}
		if at > ind || isItem(r.lines[r.at][ind:]) {
			return nil, r.bad("an indentation that does not fit")
		}
		key, rest, isKey, err := cutKey(r.lines[r.at][ind:])
		if err != nil {
			return nil, r.bad(err.Error())
		}
		if !isKey {
			return nil, r.bad("a line that is neither a key nor a list item")
		}
		line := r.line()
		v, err := r.value(rest, ind, depth)
		if err != nil {
			return nil, err
		}
		v.line = line
		if err := n.add(key, v); err != nil {
			return nil, err
		}
	}
}

func (r *yamlReader) list(ind, depth int) (*node, error) {
	n := &node{kind: seq, line: r.line()}
	for {
		at, more := r.next()
		if !more || at < ind || at == ind && !isItem(r.lines[r.at][ind:]) {
			return n, nil
		}
		if at > ind {
			return nil, r.bad("an indentation that does not fit")
		}
		// "- a: 1" is a group that starts in the column of its first key.
		l := r.lines[r.at]
		l = l[:ind] + " " + l[ind+1:]
		if isComment(l) {
			return nil, r.bad("a list item that does not start on its own line")
		}
		r.lines[r.at] = l
		v, err := r.block(len(l)-len(strings.TrimLeft(l, " ")), depth+1)
		if err != nil {
			return nil, err
		}
		n.vals = append(n.vals, v)
	}
}

// value reads what follows a key or a dash: rest is the remainder of the
// current line, ind the column of the key or dash.
func (r *yamlReader) value(rest string, ind, depth int) (*node, error) {
	if r.count++; r.count > maxNodes {
		return nil, r.bad("more than sch reads")
	}
	n := &node{line: r.line()}
	rest = strings.TrimLeft(rest, " ")
	if isComment(rest) {
		r.at++
		at, more := r.next()
		if more && (at > ind || at == ind && ind >= 0 && isItem(r.lines[r.at][at:])) {
			return r.block(at, depth+1)
		}
		return n, nil
	}
	bare := rest
	if i := strings.Index(rest, " #"); i >= 0 {
		bare = rest[:i]
	}
	bare = strings.TrimRight(bare, " ")
	switch c := rest[0]; {
	case blockHead().MatchString(bare):
		n.kind = block
		for r.at++; r.at < len(r.lines); r.at++ {
			l := r.lines[r.at]
			if s := strings.TrimLeft(l, " "); s != "" && len(l)-len(s) <= max(ind, 0) {
				break
			}
		}
		return n, nil
	case c == '{' || c == '[' || c == '"' || c == '\'':
		v, tail, err := r.flow(rest, depth)
		if err != nil {
			return nil, err
		}
		if !afterValue().MatchString(tail) {
			return nil, r.bad("text after the end of a value")
		}
		n = v
	case badPlain().MatchString(bare):
		return nil, r.bad("YAML that sch does not read")
	default:
		n = plain(bare, n.line)
	}
	r.at++
	return n, nil
}

func plain(s string, line int) *node {
	if nullText().MatchString(s) {
		return &node{line: line}
	}
	return &node{kind: text, line: line, str: s, bare: true}
}

// flow reads the quoted text, {group} or [list] at the start of s, and
// returns what follows it.
func (r *yamlReader) flow(s string, depth int) (*node, string, error) {
	if r.count++; depth > maxDepth || r.count > maxNodes {
		return nil, "", r.bad("more than sch reads")
	}
	n := &node{line: r.line()}
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		str, tail, err := cutQuoted(s)
		if err != nil {
			return nil, "", r.bad(err.Error())
		}
		n.kind, n.str = text, str
		return n, tail, nil
	}
	if s == "" || s[0] != '{' && s[0] != '[' {
		i := strings.IndexAny(s, ",[]{}")
		if i < 0 {
			i = len(s)
		}
		p := strings.TrimRight(s[:i], " ")
		if badFlow().MatchString(p) {
			return nil, "", r.bad("YAML that sch does not read")
		}
		return plain(p, n.line), s[i:], nil
	}
	end := "]"
	n.kind = seq
	if s[0] == '{' {
		n.kind, end = object, "}"
	}
	for s = r.skip(s[1:]); !strings.HasPrefix(s, end); {
		var key string
		if n.kind == object {
			var isKey bool
			var err error
			if key, s, isKey, err = cutKey(s); err != nil {
				return nil, "", r.bad(err.Error())
			} else if !isKey {
				return nil, "", r.bad("a key without a value")
			}
			s = r.skip(s)
		}
		v, tail, err := r.flow(s, depth+1)
		if err != nil {
			return nil, "", err
		}
		if n.kind == seq {
			n.vals = append(n.vals, v)
		} else if err := n.add(key, v); err != nil {
			return nil, "", err
		}
		s = r.skip(tail)
		if rest, ok := strings.CutPrefix(s, ","); ok {
			s = r.skip(rest)
		} else if !strings.HasPrefix(s, end) {
			return nil, "", r.bad("a list or group without its end")
		}
	}
	return n, s[1:], nil
}

// skip moves to the next text inside {..} or [..], which may go on over
// several lines.
func (r *yamlReader) skip(s string) string {
	s = strings.TrimLeft(s, " ")
	for s == "" && r.at+1 < len(r.lines) {
		r.at++
		s = strings.TrimLeft(r.lines[r.at], " ")
	}
	return s
}

// cutKey splits "key: rest". isKey is false when s does not start with a key.
func cutKey(s string) (key, rest string, isKey bool, err error) {
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		key, rest, err = cutQuoted(s)
		if err != nil {
			return "", "", false, err
		}
		rest, isKey = strings.CutPrefix(rest, ":")
		if isKey && rest != "" && rest[0] != ' ' {
			return "", "", false, bad(0, "YAML that sch does not read")
		}
		return key, rest, isKey, nil
	}
	key, rest, isKey = strings.Cut(s, ": ")
	if !isKey {
		key, isKey = strings.CutSuffix(strings.TrimRight(s, " "), ":")
		rest = ""
	}
	if !isKey || s[0] == '{' || s[0] == '[' {
		return "", "", false, nil
	}
	if strings.Contains(key, " #") {
		return "", "", false, nil // a comment holds the colon
	}
	key = strings.TrimRight(key, " ")
	if key == "" || badPlain().MatchString(key) || nullText().MatchString(key) || strings.ContainsAny(key, ",[]{}") {
		return "", "", false, bad(0, "YAML that sch does not read")
	}
	return key, rest, true, nil
}

// cutQuoted reads the quoted text at the start of s. In double quotes only
// the escapes that JSON has too are understood.
func cutQuoted(s string) (str, rest string, err error) {
	if s[0] == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return strings.ReplaceAll(s[1:i], "''", "'"), s[i+1:], nil
			}
		}
		return "", "", bad(0, "a quote that does not end on its line")
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			if json.Unmarshal([]byte(s[:i+1]), &str) != nil {
				return "", "", bad(0, "a quoted text that sch does not read")
			}
			return str, s[i+1:], nil
		}
	}
	return "", "", bad(0, "a quote that does not end on its line")
}
