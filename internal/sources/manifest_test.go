package sources

import "testing"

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
		{"package.json5", `{a: 'it\'s', packageManager: 'pnpm@9.15.9'}`, ""},
		{"package.json5", "{a: 1", ""},
		{"package.json5", "", ""},
	} {
		got, err := AsJSON("/w/"+tt.file, []byte(tt.in))
		if (err != nil) != (tt.want == "") || err == nil && string(got) != tt.want && string(got) != "\n"+tt.want && string(got) != " \n"+tt.want+"\n" {
			t.Errorf("%s %q: %s %v, want %s", tt.file, tt.in, got, err, tt.want)
		}
	}
}
