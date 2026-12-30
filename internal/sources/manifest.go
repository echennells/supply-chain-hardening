package sources

import (
	"bytes"
	"encoding/json"
	"strings"
)

// The parts of JSON5 that JSON lacks, besides trailing commas: comments, 'texts' and
// names without quotes. A text with an escape in single quotes stays, and then the
// result is no JSON.
var (
	json5Part  = lazy(`"(?:\\.|[^"\\])*"|'[^'\\\n]*'|//[^\n]*|/\*(?s:.*?)\*/|[\pL_$][\pL\pN_$]*|[-+]?[0-9][0-9.eE+-]*`)
	json5Comma = lazy(`"(?:\\.|[^"\\])*"|,\s*[}\]]`)
)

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
	data = json5Part().ReplaceAllFunc(data, func(part []byte) []byte {
		switch s := string(part); {
		case s[0] == '/':
			return []byte(" ")
		case s[0] == '\'':
			part, _ = json.Marshal(s[1 : len(s)-1])
		case s[0] == '"', s == "true", s == "false", s == "null", strings.ContainsRune("+-0123456789", rune(s[0])):
		default:
			part, _ = json.Marshal(s)
		}
		return part
	})
	data = json5Comma().ReplaceAllFunc(data, func(part []byte) []byte { return bytes.TrimPrefix(part, []byte(",")) })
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
