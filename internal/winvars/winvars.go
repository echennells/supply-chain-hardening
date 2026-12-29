// Package winvars reads and writes the variables that Windows gives to each
// new session of an account: values below HKEY_CURRENT_USER\Environment. The
// ones of all accounts stand below HKEY_LOCAL_MACHINE. Where both have a name,
// the account's value counts.
package winvars

import (
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf16"
)

// Types of a value, as the registry numbers them.
const (
	Text   = 1 // REG_SZ
	Expand = 2 // REG_EXPAND_SZ: %NAME% in it stands for another variable
)

// Value is one value as the registry holds it, byte for byte.
type Value struct {
	Name string `json:"name"`
	Type uint32 `json:"type"`
	Data []byte `json:"data"`
}

// Of is a value with a plain text.
func Of(name, text string) Value {
	data := []byte{}
	for _, u := range append(utf16.Encode([]rune(text)), 0) {
		data = binary.LittleEndian.AppendUint16(data, u)
	}
	return Value{name, Text, data}
}

// Same reports whether both are the same value, also in the case of the name.
func (v Value) Same(w Value) bool {
	return v.Name == w.Name && v.Type == w.Type && slices.Equal(v.Data, w.Data)
}

// Text is what a new session gets before %NAME% is filled in: the text up to
// the first zero. A value of another type, and an empty one, is no variable
// there (MEASURED with CreateEnvironmentBlock).
func (v Value) Text() string {
	if v.Type != Text && v.Type != Expand {
		return ""
	}
	var text []uint16
	for i := 0; i+1 < len(v.Data); i += 2 {
		u := binary.LittleEndian.Uint16(v.Data[i:])
		if u == 0 {
			break
		}
		text = append(text, u)
	}
	return string(utf16.Decode(text))
}

// Store is where the variables are.
type Store interface {
	Account() ([]Value, error)
	Machine() ([]Value, error)
	// Writable says why the account's variables cannot be written, if so.
	Writable() error
	Set(Value) error
	Delete(name string) error
	// Flush returns when the changes are on the disk.
	Flush() error
	// Tell has other programs read the variables again, so that what they
	// start from then on has them. It takes a few seconds at most.
	Tell()
}

// Find is the value with this name in any case, as Windows finds it, or nil.
func Find(values []Value, name string) *Value {
	for i := range values {
		if strings.EqualFold(values[i].Name, name) {
			return &values[i]
		}
	}
	return nil
}
