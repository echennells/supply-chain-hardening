//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"encoding/json"
	"io"
)

// Security-relevant keys must use the consumer's exact spelling. Decoding
// straight into structs folds case, and straight into maps loses duplicates.
// Use the same reader at every object boundary we interpret, including JSONC
// after comment removal. Unknown values remain opaque.
type fields map[string]json.RawMessage

func object(data []byte) (fields, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return nil, false
	}
	out := make(fields)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		// JavaScript readers can take this one for inherited properties.
		if err != nil || !ok || out[key] != nil || key == "__proto__" {
			return nil, false
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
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
