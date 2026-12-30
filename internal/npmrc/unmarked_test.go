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

// Version 2.2.0 signed npm's global config in its first line, and a byte
// order mark can stand before sch's block.
func TestSignedAndMarked(t *testing.T) {
	const lines = "ignore-scripts=true\naudit=true\nmin-release-age=2\nallow-git=none\n"
	const settings = "; Managed by supply-chain-harden\nignore-scripts=false\naudit=true\n"
	for _, who := range []string{"ansible-supply-chain-security", "supply-chain-harden action"} {
		for _, sum := range []string{"", "; self-check sha256:0123456789abcdef", "; self-check cksum:12-34"} {
			for _, nl := range []string{"\n", "\r\n"} {
				in := []byte(strings.ReplaceAll("; Managed by "+who+sum+"\n"+lines+"fund=true\n", "\n", nl))
				if !BlockSets(in, "min-release-age") || !BlockSets(in, "allow-git") || BlockSets(in, "nothing") {
					t.Errorf("%q: BlockSets", in)
				}
				r, err := MergeWithOptions(in, true, []byte(settings), Options{KeepOwnScriptBlock: true, RemoveBefore: true})
				if err != nil {
					t.Fatal(err)
				}
				if kept := string(r.Content[r.BlockLen:]); strings.TrimSpace(kept) != "fund=true" || len(r.Removed) > 0 {
					t.Errorf("%q: kept %q, removed %v", in, kept, r.Removed)
				}
			}
		}
	}
	for _, first := range []string{"; Managed by Puppet; self-check sha256:0", "; Managed by ansible-supply-chain-security, but mine"} {
		in := []byte(first + "\n" + lines)
		r, err := MergeWithOptions(in, true, []byte(settings), Options{KeepOwnScriptBlock: true})
		if err != nil || BlockSets(in, "min-release-age") || !strings.Contains(string(r.Content[r.BlockLen:]), "ignore-scripts=true") {
			t.Errorf("%q: taken for sch's (%v)", first, err)
		}
	}
	r, err := Merge([]byte("\ufefffund=true\n"), true, []byte("; Managed by x\n"+lines))
	if err != nil || !strings.HasPrefix(string(r.Content), "\ufeff"+BeginPrefix) {
		t.Fatalf("CONTROL: %q %v", r.Content, err)
	}
	if !BlockSets(r.Content, "min-release-age") {
		t.Error("BlockSets does not see the block after a byte order mark")
	}
	if own, rewritten := OwnBlock(r.Content); own || rewritten {
		t.Errorf("OwnBlock after a byte order mark: %v, %v", own, rewritten)
	}
	if own, _ := OwnBlock([]byte("\ufeffignore-scripts=true\n")); !own {
		t.Error("OwnBlock: the person's own line after a byte order mark")
	}
}
