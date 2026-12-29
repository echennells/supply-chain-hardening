package npmrc

import (
	"slices"
	"strings"
	"testing"
)

const unmarkedSettings = "; Managed by ansible-supply-chain-security\n; a comment of ours\nignore-scripts=true\naudit=true\nmin-release-age=2\nallow-git=none\n"

func TestUnmarked(t *testing.T) {
	all := "ignore-scripts=true\naudit=true\nmin-release-age=2\nallow-git=none\n"
	record := Lines([]byte(unmarkedSettings))
	if !slices.Equal(record, strings.Split(strings.TrimSpace(all), "\n")) {
		t.Fatalf("Lines: %q", record)
	}
	for _, c := range []struct {
		name, file string
		wrote      []string
		rest       string
		missing    string
	}{
		{"npm rewrote it", all + "//registry.example.invalid/:_authToken=T\n", record, "//registry.example.invalid/:_authToken=T\n", ""},
		{"among the person's lines, CRLF and a comment of ours", "registry=https://a.invalid/\r\naudit=true\r\n; a comment of ours\nallow-git=none\nmin-release-age=2\nignore-scripts=true", record, "registry=https://a.invalid/\r\n", ""},
		{"no record", all + "color=false\n", nil, "color=false\n", ""},
		{"no record, another release of npm", "ignore-scripts=true\naudit=true\nignore-extension=true\n", nil, "", ""},
		{"no record, a shorter wait of sch's", "ignore-scripts=true\naudit=true\nmin-release-age=1\n", nil, "", ""},
		{"no record, a longer wait stays", "ignore-scripts=true\naudit=true\nmin-release-age=9\n", nil, "min-release-age=9\n", ""},
		{"a line is gone", "ignore-scripts=true\nmin-release-age=2\nallow-git=none\n", record, "", "audit=true"},
		{"another value", strings.Replace(all, "audit=true", "audit=false", 1), record, "audit=false\n", "audit=true"},
		{"a shorter wait", strings.Replace(all, "age=2", "age=1", 1), record, "min-release-age=1\n", "min-release-age=2"},
		{"no wait", strings.Replace(all, "min-release-age=2\n", "", 1), record, "", "min-release-age=2"},
		{"the person's longer wait", strings.Replace(all, "age=2", "age=14", 1), record, "min-release-age=14\n", ""},
		{"below a section", "audit=true\nmin-release-age=2\nallow-git=none\n[x]\nignore-scripts=true\n", record, "[x]\nignore-scripts=true\n", "ignore-scripts=true"},
	} {
		rest, missing, none := Unmarked([]byte(c.file), []byte(unmarkedSettings), c.wrote)
		if string(rest) != c.rest || strings.Join(missing, ",") != c.missing || none {
			t.Errorf("%s: rest %q missing %q none %v", c.name, rest, missing, none)
		}
	}
	if _, _, none := Unmarked([]byte("registry=https://a.invalid/\n"), []byte(unmarkedSettings), record); !none {
		t.Error("a file with none of the lines")
	}
}
