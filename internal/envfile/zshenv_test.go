package envfile

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"
)

// Decision 33: sch's block in macOS's /etc/zshenv goes first in the file
// (decision 37), every host byte stays as it was, and remove gives the file
// back exactly. Its lines fill in only what the environment lacks (decision
// 35, FillLine).
const zblock = "# the env layer of sch\n[ -n \"${NPM_CONFIG_IGNORE_SCRIPTS+x}\" ] || export NPM_CONFIG_IGNORE_SCRIPTS='true'\n[ -n \"${GOPRIVATE+x}\" ] || export GOPRIVATE=''\n"

// fill is FillLine's line for name and value, and a line break.
func fill(name, value string) string {
	l, err := FillLine(name, value)
	if err != nil {
		panic(err)
	}
	return l + "\n"
}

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
			again, err := Zshenv.Apply(got, true, []byte(fill("X", "2")))
			if err != nil || string(again) != zbegin+fill("X", "2")+zend+tc.host {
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
	host := "export A=1\n" + zbegin + fill("OLD", "1") + zend + "export B=2\n"
	got, err := Zshenv.Apply([]byte(host), true, []byte(zblock))
	if err != nil || string(got) != "export A=1\n"+zbegin+zblock+zend+"export B=2\n" {
		t.Fatalf("%v %q", err, got)
	}
	env, err := Apply([]byte("PATH=/bin\n"), true, []byte("A=1"))
	if err != nil || !strings.HasPrefix(string(env), "PATH=/bin\n# BEGIN") || Environment.Top() || !Zshenv.Top() {
		t.Fatalf("Environment: %v %q", err, env)
	}
}

// What zshenv refuses: each names no value, and changes nothing. A refusal
// of the host's file is a *FileError (decision 36), one of the block is not.
func TestZshenvRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, host, block, want string
		file                    bool
	}{
		{"CRLF", "export A=1\r\n", zblock, "control character", true},
		{"NUL", "export A=1\x00\n", zblock, "control character", true},
		{"the other format's marker", strings.Replace(Marker, "{mark}", "BEGIN", 1) + "\n", zblock, "looks like a marker", true},
		{"half a block", zbegin + fill("A", "1"), zblock, "one marker", true},
		{"two blocks", zbegin + zend + zbegin + zend, zblock, "two begin", true},
		{"end before begin", zend + zbegin, zblock, "before its begin", true},
		{"not UTF-8", "export A=\xff\n", zblock, "not UTF-8", true},
		{"a command in the block", "", fill("A", "1") + "exit 0\n", "not a comment", false},
		{"an expansion in the block", "", "export A=$HOME\n", "not a comment", false},
		{"a plain export (it would override the session's value)", "", "export A='1'\n", "not a comment", false},
		{"a quote in a value", "", "[ -n \"${A+x}\" ] || export A='it'\"'\"'s'\n", "not a comment", false},
		{"a continued line", "", "[ -n \"${A+x}\" ] || export A='1' \\\n", "not a comment", false},
		{"a test of one name, a fill of another", "", "[ -n \"${A+x}\" ] || export B='1'\n", "not a comment", false},
		{"a variable twice", "", fill("A", "1") + fill("A", "2"), "twice", false},
		{"a marker in the block", "", "# SUPPLY CHAIN HARDENING\n", "holds a marker", false},
		{"an empty block", "", "\n", "empty", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Zshenv.Apply([]byte(tc.host), true, []byte(tc.block))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			var fe *FileError
			if errors.As(err, &fe) != tc.file {
				t.Fatalf("%v: a refusal of the host's file %v, want %v", err, !tc.file, tc.file)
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

// ZSH1-1 (decision 35): the block's grammar is exactly comments, blank lines
// and fill lines, and nothing looser. CONTROL: d3dd6ec's grammar took
// export A='1', which sets A in every zsh whatever the session had.
func TestZshenvLine(t *testing.T) {
	for line, ok := range map[string]bool{
		"":                                   true,
		"# a comment":                        true,
		"#":                                  true,
		"# sch's":                            false,
		"# a \\":                             false,
		"# $HOME":                            false,
		`[ -n "${A+x}" ] || export A='1'`:    true,
		`[ -n "${_a9+x}" ] || export _a9=''`: true,
		`[ -n "${A+x}" ] || export A='x y $HOME * ; ) \'`: true,
		`[ -n "${A+x}" ] || export A='1' # note`:          false,
		`[ -n "${A+x}" ] || export A='1';exit`:            false,
		`[ -n "${A+x}" ] || export A=1`:                   false,
		`[ -n "${A+x}" ] || export A="1"`:                 false,
		`[ -n "${A+x}" ] || export A='a'b'`:               false,
		`[ -n "${A+x}" ] || export A='`:                   false,
		`[ -n "${A+x}" ] || export B='1'`:                 false,
		`[ -n "${A+x}" ]  || export A='1'`:                false,
		` [ -n "${A+x}" ] || export A='1'`:                false,
		`[ -n "${A-x}" ] || export A='1'`:                 false,
		`[ -n "${A:+x}" ] || export A='1'`:                false,
		`[ -z "${A+x}" ] || export A='1'`:                 false,
		`[ -n "${A+x}" ] && export A='1'`:                 false,
		`[ -n "${9A+x}" ] || export 9A='1'`:               false,
		`[ -n "${A-B+x}" ] || export A-B='1'`:             false,
		`[[ -v A ]] || export A='1'`:                      false,
		`: ${A='1'}`:                                      false,
		`if [ -z "${A+x}" ]; then export A='1'; fi`:       false,
		"export A='1'":                                    false,
		"export A=1":                                      false,
		"typeset -x A='1'":                                false,
		"alias export=:":                                  false,
		`[ -n "${A+x}" ] || export A='1'` + "\\":          false,
		// A value FillLine would not write: not UTF-8, a control
		// character, a line break.
		"[ -n \"${A+x}\" ] || export A='\xaa'":     false,
		"[ -n \"${A+x}\" ] || export A='a\x1bb'":   false,
		"[ -n \"${A+x}\" ] || export A='a\nb'":     false,
		"[ -n \"${A+x}\" ] || export A='a\u2028b'": false,
		"[ -n \"${A+x}\" ] || export A='a\tb'":     true,
	} {
		if ZshenvLine(line) != ok {
			t.Errorf("ZshenvLine(%q) = %v, want %v", line, !ok, ok)
		}
	}
}

// FillLine writes what ZshenvLine takes, and reads back as itself; it
// refuses what it could not write so.
func TestFillLine(t *testing.T) {
	for _, tc := range []struct{ name, value string }{{"A", "1"}, {"GOPRIVATE", ""}, {"pnpm_config_x", "[]"}, {"GOPROXY", "https://proxy.golang.org,direct"}} {
		l, err := FillLine(tc.name, tc.value)
		if err != nil || !ZshenvLine(l) {
			t.Fatalf("FillLine(%q, %q) = %q, %v", tc.name, tc.value, l, err)
		}
		vars, err := ZshenvVars([]byte(l + "\n"))
		if err != nil || len(vars) != 1 || vars[0] != (Var{Name: tc.name, Value: tc.value}) {
			t.Fatalf("ZshenvVars(%q) = %v, %v", l, vars, err)
		}
	}
	for _, tc := range []struct{ name, value string }{{"A", "it's"}, {"A", "a\nb"}, {"A", "a\rb"}, {"9A", "1"}, {"A-B", "1"}, {"", "1"}, {"A", "\xff"}} {
		if l, err := FillLine(tc.name, tc.value); err == nil {
			t.Errorf("FillLine(%q, %q) = %q, want refused", tc.name, tc.value, l)
		}
	}
}

// ZSH1-7: the lines above a block are counted: none for a block sch put in,
// the host's own once it adds some above it.
func TestZshenvAbove(t *testing.T) {
	got, err := Zshenv.Apply([]byte("export LATE=1\n"), true, []byte(zblock))
	if err != nil || Zshenv.Above(got) != 0 {
		t.Fatalf("a new block: %v, %d above", err, Zshenv.Above(got))
	}
	edited := append([]byte("# host\n\n[[ -o interactive ]] || return\nexport X=1\n"), got...)
	if n := Zshenv.Above(edited); n != 2 {
		t.Fatalf("lines above: %d, want 2", n)
	}
	if n := Zshenv.Above([]byte("export X=1\n")); n != 0 {
		t.Fatalf("no block: %d", n)
	}
}

// Every round trip through Apply and Remove gives back the host's bytes,
// whatever they are (FuzzZshenv's seeds run as a test).
func FuzzZshenv(f *testing.F) {
	for _, s := range []string{"", "export A=1\n", "a", "\n\n", "# x\n" + zbegin + "export B='1'\n" + zend} {
		f.Add([]byte(s))
	}
	f.Add([]byte(`[ -n "${A+x}" ] || export A='1'`))
	f.Add([]byte(`[ -n "${A+x}" ] || export A="$(/usr/bin/env LC_ALL=C /bin/date -u -v-48H +%Y-%m-%dT00:00:00Z 2>/dev/null || echo 2026-12-25T00:00:00Z)"`))
	f.Fuzz(func(t *testing.T, host []byte) {
		// Nothing looser than FillLine: a fill line ZshenvLine takes is
		// exactly the one FillLine writes for its variable and value.
		if l := string(host); ZshenvLine(l) {
			if v, ok := parseFill(l); ok {
				w, err := FillLine(v.Name, v.Value)
				if v.Hours != 0 {
					w, err = FillCutoff(v.Name, v.Hours, v.Value)
				}
				if err != nil || w != l {
					t.Fatalf("ZshenvLine took %q; sch writes %q (%v)", l, w, err)
				}
			} else if l != "" && !strings.HasPrefix(l, "#") {
				t.Fatalf("ZshenvLine took %q, which is no comment, blank or fill line", l)
			}
		}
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
