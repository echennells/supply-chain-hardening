package envfile

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// Decision 33: sch's block in macOS's /etc/zshenv goes first in the file,
// every host byte stays as it was, and remove gives the file back exactly.
const zblock = "# the env layer of sch\nexport NPM_CONFIG_IGNORE_SCRIPTS='true'\nexport GOPRIVATE=''\n"

var zbegin = strings.Replace(ZshenvMarker, "{mark}", "BEGIN", 1) + "\n"
var zend = strings.Replace(ZshenvMarker, "{mark}", "END", 1) + "\n"

func TestZshenvBlockGoesFirst(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		exists     bool
	}{
		{"absent", "", false},
		{"empty", "", true},
		{"host lines", "# nix\nexport PATH=/nix/bin:$PATH\n", true},
		{"no final newline", "export FOO=1", true},
		{"a return", "[[ -o interactive ]] || return\nexport LATE=1\n", true},
		{"only a comment, no newline", "# host", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Zshenv.Apply([]byte(tc.host), tc.exists, []byte(zblock))
			if err != nil {
				t.Fatal(err)
			}
			want := zbegin + zblock + zend + tc.host
			if string(got) != want {
				t.Fatalf("Apply:\n got %q\nwant %q", got, want)
			}
			// Again: the block is replaced where it is, nothing else moves.
			again, err := Zshenv.Apply(got, true, []byte("export X='2'\n"))
			if err != nil || string(again) != zbegin+"export X='2'\n"+zend+tc.host {
				t.Fatalf("second Apply: %v %q", err, again)
			}
			back, removed, err := Zshenv.Remove(again, false)
			if err != nil || !removed || string(back) != tc.host {
				t.Fatalf("Remove: %v %v %q, want %q", err, removed, back, tc.host)
			}
			if b, ok, err := Zshenv.Block(got); err != nil || !ok || string(b) != zblock {
				t.Fatalf("Block: %v %v %q", err, ok, b)
			}
		})
	}
}

// A block an admin moved stays where it is; Environment's format is unchanged
// (its block still goes last).
func TestZshenvBlockMovedStaysAndEnvironmentStillAppends(t *testing.T) {
	host := "export A=1\n" + zbegin + "export OLD='1'\n" + zend + "export B=2\n"
	got, err := Zshenv.Apply([]byte(host), true, []byte(zblock))
	if err != nil || string(got) != "export A=1\n"+zbegin+zblock+zend+"export B=2\n" {
		t.Fatalf("%v %q", err, got)
	}
	env, err := Apply([]byte("PATH=/bin\n"), true, []byte("A=1"))
	if err != nil || !strings.HasPrefix(string(env), "PATH=/bin\n# BEGIN") || Environment.Top() || !Zshenv.Top() {
		t.Fatalf("Environment: %v %q", err, env)
	}
}

// What zshenv refuses: each names no value, and changes nothing.
func TestZshenvRefuses(t *testing.T) {
	for _, tc := range []struct{ name, host, block, want string }{
		{"CRLF", "export A=1\r\n", zblock, "control character"},
		{"the other format's marker", strings.Replace(Marker, "{mark}", "BEGIN", 1) + "\n", zblock, "looks like a marker"},
		{"half a block", zbegin + "export A='1'\n", zblock, "one marker"},
		{"two blocks", zbegin + zend + zbegin + zend, zblock, "two begin"},
		{"end before begin", zend + zbegin, zblock, "before its begin"},
		{"not UTF-8", "export A=\xff\n", zblock, "not UTF-8"},
		{"a command in the block", "", "export A='1'\nexit 0\n", "not a comment"},
		{"an expansion in the block", "", "export A=$HOME\n", "not a comment"},
		{"a quote in a value", "", "export A='it'\"'\"'s'\n", "not a comment"},
		{"a continued line", "", "export A='1' \\\n", "not a comment"},
		{"a marker in the block", "", "# SUPPLY CHAIN HARDENING\n", "holds a marker"},
		{"an empty block", "", "\n", "empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Zshenv.Apply([]byte(tc.host), true, []byte(tc.block))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if m := regexp.MustCompile(`A=|\$HOME|exit 0|it'`).FindString(err.Error()); m != "" {
				t.Fatalf("the refusal quotes the file: %v", err)
			}
		})
	}
	// Environment's block is not held to the zsh grammar.
	if _, err := Apply(nil, false, []byte("A=$HOME")); err != nil {
		t.Fatalf("Environment refused a plain pair: %v", err)
	}
}

func TestPlainExport(t *testing.T) {
	for line, ok := range map[string]bool{
		"":                       true,
		"# a comment":            true,
		"#":                      true,
		"# sch's":                false,
		"# a \\":                 false,
		"# $HOME":                false,
		"export A='1'":           true,
		"export _a9=''":          true,
		"export A='x y $HOME *'": true,
		"export A=1":             false, // bare: a later = or ~ after : would expand
		"export 9A='1'":          false,
		"export A-B='1'":         false,
		"export A='1' # note":    false,
		"export A='1':x":         false,
		"export  A='1'":          false,
		" export A='1'":          false,
		"typeset -x A='1'":       false,
		"export A=\"1\"":         false,
		"export A='1'\\":         false,
		"export A='":             false,
		"alias export=:":         false,
		"export A='a'b'":         false,
		"export A='1'; exit":     false,
	} {
		if PlainExport(line) != ok {
			t.Errorf("PlainExport(%q) = %v, want %v", line, !ok, ok)
		}
	}
}

// Every round trip through Apply and Remove gives back the host's bytes,
// whatever they are (FuzzZshenv's seeds run as a test).
func FuzzZshenv(f *testing.F) {
	for _, s := range []string{"", "export A=1\n", "a", "\n\n", "# x\n" + zbegin + "export B='1'\n" + zend} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, host []byte) {
		got, err := Zshenv.Apply(host, true, []byte(zblock))
		if err != nil {
			return
		}
		_, had, _ := Zshenv.Block(host)
		back, removed, err := Zshenv.Remove(got, false)
		if err != nil || !removed {
			t.Fatalf("Remove after Apply: %v %v", err, removed)
		}
		if !had && !bytes.Equal(back, host) {
			t.Fatalf("round trip: %q -> %q", host, back)
		}
		if !had && !bytes.HasPrefix(got, []byte(zbegin)) {
			t.Fatalf("the block is not first: %q", got)
		}
	})
}
