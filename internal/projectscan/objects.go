//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// Security-relevant keys must use the consumer's exact spelling. Decoding
// straight into structs folds case, and straight into maps loses duplicates.
// Use the same reader at every object boundary we interpret, including JSONC
// after comment removal. Unknown values remain opaque.
type fields map[string]json.RawMessage

func object(data []byte) (fields, bool) { return objectFields(data) }

// objectFields keeps these fields only, if any are given. The others then need
// valid syntax but no unique names, and take no memory.
func objectFields(data []byte, only ...string) (fields, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return nil, false
	}
	out := make(fields)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return nil, false
		}
		if len(only) > 0 && !slices.Contains(only, key) {
			continue
		}
		// JavaScript readers can take __proto__ for inherited properties.
		// Nothing reads the "//" keys that people write as comments.
		if out[key] != nil && !strings.HasPrefix(key, "//") || key == "__proto__" {
			return nil, false
		}
		out[key] = raw
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, false
	}
	_, err := dec.Token()
	return out, err == io.EOF
}

func absent(raw []byte) bool { return len(raw) == 0 || bytes.Equal(raw, []byte("null")) }

func (m fields) child(key string) (fields, bool) {
	if absent(m[key]) {
		return nil, true
	}
	return object(m[key])
}

func (m fields) get(key string, v any) bool {
	return absent(m[key]) || json.Unmarshal(m[key], v) == nil
}

func commandPart(raw json.RawMessage) (string, bool) {
	if absent(raw) {
		return "", true
	}
	var value string
	if raw[0] == '{' {
		part, ok := object(raw)
		if !ok || !part.get("value", &value) {
			return "", false
		}
		return value, true
	}
	err := json.Unmarshal(raw, &value)
	return value, err == nil
}

// jsonValues hands over every text, number and truth value with the names that
// lead to it. Unlike object it goes on at a repeated name, where tools differ
// about the value that counts. It returns false if the text is no JSON.
func jsonValues(data []byte, visit func(keys []string, value json.Token)) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var keys []string // one for each open object or list
	var named []bool  // the same: this is an object, and its next word is a name
	var list []bool
	for {
		token, err := dec.Token()
		if err != nil {
			return err == io.EOF && len(keys) == 0
		}
		top := len(keys) - 1
		switch token {
		case json.Delim('{'), json.Delim('['):
			keys, named, list = append(keys, ""), append(named, token == json.Delim('{')), append(list, token == json.Delim('['))
			continue
		case json.Delim('}'), json.Delim(']'):
			keys, named, list = keys[:top], named[:top], list[:top]
			top--
		default:
			if top < 0 {
				continue
			}
			if named[top] {
				keys[top], named[top] = token.(string), false
				continue
			}
			visit(keys, token)
		}
		if top >= 0 {
			named[top] = !list[top]
		}
	}
}
