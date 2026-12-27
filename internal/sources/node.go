package sources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Limits on what is read. A file beyond one of them is not read at all.
const (
	maxDepth = 64
	maxNodes = 2_000_000
)

// readError is a file, or a place in one, that is not understood exactly. Its
// text never holds anything from the file.
type readError struct {
	Line int // 0: the file as a whole
	What string
}

func (e *readError) Error() string {
	if e.Line == 0 {
		return e.What
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.What)
}

func bad(line int, what string) error { return &readError{Line: line, What: what} }

type kind uint8

const (
	null  kind = iota
	text       // a string, number, true or false
	block      // a YAML block scalar, whose text is not kept
	seq
	object
)

// node is one value of a JSON, TOML or YAML file.
type node struct {
	kind kind
	line int
	str  string // text: the value
	bare bool   // text: written without quotes
	keys []string
	vals []*node        // object: by key; seq: the items
	fold map[string]int // object: a key in small letters, and its place in keys
	php  bool           // object: read by PHP, for which App and app are two keys
}

// add puts a key into an object. The same key twice is refused, because two
// readers may take different ones. So are two keys that differ only in case.
func (n *node) add(key string, val *node) error {
	low := n.low(key)
	if key == "__proto__" || key == "<<" {
		return bad(val.line, "a key with a special meaning")
	}
	if _, twice := n.fold[low]; twice {
		return bad(val.line, "the same key twice, or two that differ only in capitals")
	}
	if n.fold == nil {
		n.fold = map[string]int{}
	}
	n.fold[low] = len(n.keys)
	n.keys = append(n.keys, key)
	n.vals = append(n.vals, val)
	return nil
}

func (n *node) low(key string) string {
	if n.php {
		return key
	}
	return lower(key)
}

// get is the value under key; nil when n is nil, no object, or has no such key.
func (n *node) get(key string) *node {
	if n == nil {
		return nil
	}
	if i, ok := n.fold[n.low(key)]; ok && n.keys[i] == key {
		return n.vals[i]
	}
	return nil
}

// each calls visit for a node and for everything in it.
func (n *node) each(visit func(*node)) {
	if n == nil {
		return
	}
	visit(n)
	for _, v := range n.vals {
		v.each(visit)
	}
}

// lower is s with A to Z in small letters, and nothing else changed. Unicode has
// other signs with a small form in A to Z, and the tools do not agree on those.
func lower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

// plainText refuses bytes that readers may take for something else.
func plainText(data []byte) error {
	if !utf8.Valid(data) {
		return bad(0, "it is not UTF-8 text")
	}
	line := 1
	for _, r := range string(data) {
		switch {
		case r == '\n':
			line++
		case r < ' ' && r != '\t' && r != '\r', r >= 0x7f && r < 0xa0, r == 0x2028, r == 0x2029, r == 0xfeff:
			return bad(line, "a control character")
		}
	}
	return nil
}

// readJSON reads one JSON document as PHP does: App and app are two keys, and a
// byte order mark is a mistake.
func readJSON(data []byte) (*node, error) {
	if err := plainText(data); err != nil {
		return nil, err
	}
	r := &jsonReader{dec: json.NewDecoder(bytes.NewReader(data)), data: data, line: 1}
	r.dec.UseNumber()
	n, err := r.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := r.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, bad(r.line, "more text after the end")
	}
	return n, nil
}

type jsonReader struct {
	dec   *json.Decoder
	data  []byte
	at    int64
	line  int
	count int
}

func (r *jsonReader) token() (json.Token, error) {
	t, err := r.dec.Token()
	to := r.dec.InputOffset()
	r.line += bytes.Count(r.data[r.at:to], []byte("\n"))
	r.at = to
	if err != nil {
		return nil, bad(r.line, "it is not complete JSON")
	}
	return t, nil
}

func (r *jsonReader) value(depth int) (*node, error) {
	t, err := r.token()
	if err != nil {
		return nil, err
	}
	if r.count++; depth > maxDepth || r.count > maxNodes {
		return nil, bad(r.line, "more than sch reads")
	}
	n := &node{line: r.line, php: true}
	switch t := t.(type) {
	case nil:
	case string:
		n.kind, n.str = text, t
	case bool:
		n.kind, n.str, n.bare = text, fmt.Sprint(t), true
	case json.Number:
		n.kind, n.str, n.bare = text, t.String(), true
	case json.Delim:
		n.kind = seq
		if t == '{' {
			n.kind = object
		}
		for r.dec.More() {
			var key string
			if n.kind == object {
				k, err := r.token()
				if err != nil {
					return nil, err
				}
				key, _ = k.(string)
			}
			v, err := r.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if n.kind == seq {
				n.vals = append(n.vals, v)
			} else if err := n.add(key, v); err != nil {
				return nil, err
			}
		}
		if _, err := r.token(); err != nil {
			return nil, err
		}
	}
	return n, nil
}
