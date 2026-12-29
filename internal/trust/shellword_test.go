//go:build linux || darwin || windows

package trust_test

// MAC2-4: the commands a refusal prints are pasted into a shell, and the
// line they are on must stay printable ASCII, or report.Quote escapes all of
// it into one Go string no shell reads. ShellWord is judged by the mechanism:
// bash (and zsh where it is installed) must read each word back as exactly
// the bytes it was made from, for crafted and random paths; Quote must give
// printable ASCII that unquotes to the same bytes.

import (
	"math/rand"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func shellWordCases() []string {
	cases := []string{
		"/home/u", "/home/u/.config", "/Users/a b", "/tmp/it's", `/x\y`, "/a!b", "/~x", "~/x", "/a;b", "/a$b",
		"/a`b`", "/a\"b", "/home/j\xc3\xb6s\xc3\xa9", "/a\nb", "/a\tb", "/a\x7fb", "/\xff\xfe", "/a'\xc3\xa9'b",
		"/Library/Application Support/go", "-n", "/e‮", "*", "/a?b", "/a[b]",
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		b := make([]byte, 1+rng.Intn(12))
		for j := range b {
			b[j] = byte(1 + rng.Intn(255)) // a shell argument holds no NUL
		}
		cases = append(cases, "/"+string(b))
	}
	return cases
}

func TestShellWordReadsBack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sch prints no line for a shell of Unix on Windows")
	}
	cases := shellWordCases()
	var script strings.Builder
	for _, s := range cases {
		w := trust.ShellWord(s)
		if !report.Printable(w) {
			t.Errorf("ShellWord(%q) = %q is not printable ASCII", s, w)
		}
		script.WriteString("printf '%s\\0' " + w + "\n")
	}
	for _, sh := range []string{"bash", "zsh"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			if sh == "bash" {
				t.Fatalf("no bash: %v", err)
			}
			t.Logf("no %s here: skipped", sh)
			continue
		}
		out, err := exec.Command(path, "-c", script.String()).Output()
		if err != nil {
			t.Fatalf("%s: %v", sh, err)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
		if len(got) != len(cases) {
			t.Fatalf("%s read %d words back for %d", sh, len(got), len(cases))
		}
		for i, s := range cases {
			if got[i] != s {
				t.Errorf("%s reads ShellWord(%q) = %s back as %q", sh, s, trust.ShellWord(s), got[i])
			}
		}
	}
}

func TestQuoteIsPrintableASCII(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows writes paths in another way: TestQuoteOnWindows")
	}
	for _, s := range shellWordCases() {
		q := trust.Quote(s)
		if !report.Printable(q) {
			t.Errorf("Quote(%q) = %q is not printable ASCII", s, q)
		}
		if q != s {
			if u, err := strconv.Unquote(q); err != nil || u != s {
				t.Errorf("Quote(%q) = %q unquotes to %q (%v)", s, q, u, err)
			}
		}
	}
}
