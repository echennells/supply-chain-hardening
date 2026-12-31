package sources

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A package.yaml and a package.json5 as pnpm reads them (MEASURED, pnpm 10.34.10 and
// 12.31.0, for the forms that are read). What is not read exactly is said.
func TestAsJSON(t *testing.T) {
	for _, tt := range []struct{ file, in, want string }{
		{"package.yaml", "name: a\npackageManager: pnpm@9.15.9\n", `{"name":"a","packageManager":"pnpm@9.15.9"}`},
		{"package.yaml", "\ufeff# packageManager: pnpm@9.15.9\r\nname: \"a # b\" # c\r\n", `{"name":"a # b"}`},
		{"package.yaml", "scripts:\n  x: pnpm run y\ndevEngines:\n  runtime:\n    name: node\n", `{"devEngines":{"runtime":{"name":"node"}},"scripts":{"x":"pnpm run y"}}`},
		{"package.yaml", "devEngines:\n  packageManager: {name: pnpm, version: 9.15.9}\nversion: 1.0.0\n", `{"devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9"}},"version":"1.0.0"}`},
		{"package.yaml", "a:\n- 1\n- b: ~\nc: |\n  pnpm\n", `{"a":["1",{"b":null}],"c":"?"}`},
		{"package.yaml", "packageManager: &x pnpm@9.15.9\n", ""},
		{"package.yaml", "packageManager:\n  pnpm@9.15.9\n", `{"packageManager":"pnpm@9.15.9"}`},
		{"package.json5", "// one\n{name: 'a', /* { */ packageManager: 'pnpm@9.15.9', files: [\"a, ]\", 1,],}\n", `{"name": "a",   "packageManager": "pnpm@9.15.9", "files": ["a, ]", 1]}`},
		{"package.json5", "{description: 'fix # 1 // x', \"packageManager\": \"pnpm@9.15.9\", private: true}", `{"description": "fix # 1 // x", "packageManager": "pnpm@9.15.9", "private": true}`},
		{"package.json5", `{a: 'it\'s "x"', b: +1, c: .5,}`, `{"a": "it's \"x\"", "b": 0, "c": 0 }`},
		{"package.json5", "{a: 1, // x\rpackageManager: 'pnpm@9.15.9'}", `{"a": 1,  "packageManager": "pnpm@9.15.9"}`},
		{"package.json5", "{a: 1, // x\u2028packageManager: 'pnpm@9.15.9'}", ""},
		{"package.json5", "{a: \"/* \\\n\", packageManager: 'pnpm@9.15.9', b: '*/'}", ""},
		{"package.json5", `{"packageManag\x65r": "pnpm@9.15.9"}`, ""},
		{"package.json5", `{a: 'x\n"y" \"z\" \\.js$ \u0041', "b": "it\'s \\"}`, `{"a": "x\n\"y\" \"z\" \\.js$ \u0041", "b": "it's \\"}`},
		{"package.json5", `{packageManag\u0065r: "pnpm@9.15.9"}`, ""},
		{"package.json5", "{a: 1 2}", ""},
		{"package.json5", "{a: 0x12}", ""},
		{"package.json5", "{a: 1", ""},
		{"package.json5", "", ""},
	} {
		got, err := AsJSON("/w/"+tt.file, []byte(tt.in))
		if (err != nil) != (tt.want == "") || err == nil && compact(got) != compact([]byte(tt.want)) {
			t.Errorf("%s %q: %s %v, want %s", tt.file, tt.in, got, err, tt.want)
		}
	}
}

// A file made to take long does not.
func TestAsJSONTakesNoTime(t *testing.T) {
	for _, text := range []string{"/*a", "//", "\"", "'", "{a:", "[", ", ", "/* */", "a ", "\\"} {
		began := time.Now()
		AsJSON("package.json5", []byte(strings.Repeat(text, 100000/len(text))))
		if took := time.Since(began); took > 10*time.Second {
			t.Errorf("%q took %v", text, took)
		}
	}
}

func compact(text []byte) string {
	var b bytes.Buffer
	if err := json.Compact(&b, text); err != nil {
		return err.Error()
	}
	return b.String()
}

func TestMayHide(t *testing.T) {
	for text, want := range map[string]bool{
		"{a: 1": false, "{a: 'x\\n\\\\d \\\"y\\\" \\.js'": false, "a: b\n  c \\t": false,
		"packageManager": true, "packageManag\\x65r": true, "packageManag\\u0065r": true, "p\\ackageManager": true, "package\\\nManager": true, "\\\\\\x70": true,
	} {
		if MayHide([]byte(text), "packageManager") != want {
			t.Errorf("%q: want %v", text, want)
		}
	}
}
