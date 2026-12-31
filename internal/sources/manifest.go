package sources

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// The parts of JSON5 that are read here. A text with an escape that JSON lacks, a name
// with one and a number in another base are no part, so that the file is not read.
var json5Part = lazy(`^(?:[ \t\n\r]+|//[^\n\r\x{2028}\x{2029}]*|/\*(?s:.*?)\*/|"(?:[^"\\\x00-\x1f]|\\["'\\/bfnrt]|\\u[0-9a-fA-F]{4})*"|` +
	`'(?:[^'\\\x00-\x1f]|\\["'\\/bfnrt]|\\u[0-9a-fA-F]{4})*'|[{}\[\]:,]|[\pL_$][\pL\pN_$]*|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?)`)

// What differs between a text of JSON5 and one of JSON: the quotes.
var json5Quote = lazy(`\\.|"`)

// MayHide says whether a file that AsJSON does not read can hold the name, as it
// stands or spelled with an escape. An escape for a quote, a backslash or a line break
// is no part of a name.
func MayHide(data []byte, name string) bool {
	return bytes.Contains(data, []byte(name)) || slices.ContainsFunc(anyEscape().FindAllString(string(data), -1), func(e string) bool {
		return !strings.ContainsAny(e[1:], "\"'\\/bfnrtv0123456789 .,;:!?()[]{}<>|*+-=^$&%#@~`")
	})
}

var anyEscape = lazy(`(?s:\\.)`)

// AsJSON is a package.yaml or a package.json5 as the JSON of a package.json. What
// it does not read exactly is an error. A YAML text over several lines becomes "?".
func AsJSON(file string, data []byte) ([]byte, error) {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if strings.HasSuffix(file, ".yaml") {
		root, err := yamlFile(data)
		if err != nil {
			return nil, err
		}
		return json.Marshal(root.plain())
	}
	if err := plainText(data); err != nil {
		return nil, err
	}
	out, comma := []byte{}, -1 // where a comma stands with nothing behind it so far
	for at := 0; at < len(data); {
		part := json5Part().Find(data[at:])
		if part == nil {
			return nil, bad(0, "JSON5 that sch does not read")
		}
		at += len(part)
		switch s := string(part); {
		case strings.ContainsRune(" \t\n\r/", rune(s[0])):
			out = append(out, ' ')
			continue
		case s[0] == '\'', s[0] == '"':
			s = json5Quote().ReplaceAllStringFunc(s[1:len(s)-1], func(q string) string {
				switch q {
				case `\'`:
					return "'"
				case `"`:
					return `\"`
				}
				return q
			})
			part = []byte(`"` + s + `"`)
		case strings.ContainsRune("+-.0123456789", rune(s[0])):
			if !json.Valid(part) {
				part = []byte("0")
			}
		case s == "}", s == "]":
			if comma >= 0 {
				out[comma] = ' '
			}
		case strings.ContainsRune("{[:,", rune(s[0])), s == "true", s == "false", s == "null":
		default:
			part, _ = json.Marshal(s)
		}
		comma = -1
		if part[0] == ',' {
			comma = len(out)
		}
		out = append(out, part...)
	}
	data = out
	if !json.Valid(data) {
		return nil, bad(0, "JSON5 that sch does not read")
	}
	return data, nil
}

func (n *node) plain() any {
	switch n.kind {
	case text:
		return n.str
	case block:
		return "?"
	case seq:
		all := []any{}
		for _, v := range n.vals {
			all = append(all, v.plain())
		}
		return all
	case object:
		all := map[string]any{}
		for i, key := range n.keys {
			all[key] = n.vals[i].plain()
		}
		return all
	}
	return nil
}
