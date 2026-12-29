package npmrc

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

// globRecursive is glob as it was before 2026-12-10: the reference for its
// meaning. It takes time exponential in the number of *s.
func globRecursive(p, s string) bool {
	if p == "" {
		return s == ""
	}
	switch p[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if globRecursive(p[1:], s[i:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && globRecursive(p[1:], s[1:])
	case '[':
		if j := strings.IndexByte(p[1:], ']'); j > 0 {
			set, neg := p[1:1+j], false
			if set[0] == '!' {
				set, neg = set[1:], true
			}
			if s == "" {
				return false
			}
			in := false
			for i := 0; i < len(set); i++ {
				if i+2 < len(set) && set[i+1] == '-' {
					if s[0] >= set[i] && s[0] <= set[i+2] {
						in = true
					}
					i += 2
				} else if s[0] == set[i] {
					in = true
				}
			}
			return in != neg && globRecursive(p[2+j:], s[1:])
		}
	}
	return s != "" && s[0] == p[0] && globRecursive(p[1:], s[1:])
}

// The patterns sch matches with glob: matchFirst's shell-case arms and the
// shapes varKey makes of a user's key.
var globPatterns = []string{
	":*", "*:0:min-release-age=", "*:0:min-release-age=*[!0-9]*", "*:0:min-release-age=*", "*:0:allow-git=none",
	"*:min-release-age=", "*:min-release-age=*[!0-9]*", "*:min-release-age=*", "*:allow-git=none", "*:allow-git=*",
	"role:*=true", "role:*=false", "action:ignore-scripts=true", "action:audit=true", "action:save-exact=true",
	"action:fund=false", "action:update-notifier=false",
	"0*", "*[!0-9:]*", "*:", "?????????*:*",
	"*before*", "be*re", "b*", "*-*", "min-*-age", "*", "**", "",
	"[a-c]x", "[!a-c]x", "[]x", "[!]x", "[a-]x", "[-a]x", "[z-a]x", "x[", "x[a", "[[]", "[]]", "a]b",
}

var globSubjects = []string{
	"", ":", "role::min-release-age=", "role:0:min-release-age=", "role:0:min-release-age=2", "role:0:min-release-age=2d",
	"action:0:allow-git=none", ":0:allow-git=none", "role:allow-git=all", "role:ignore-scripts=true",
	"action:ignore-scripts=true", "action:fund=false", "2:2", "02:2", "2:", ":2", "1234567890:2", "2x:2",
	"before", "beforeX", "before-x", "min-release-age", "ignore-scripts", "b", "bx", "-",
	"ax", "bx", "dx", "-x", "x", "[x", "x[", "x[a", "[", "]", "a]b", "!x", "\xffx",
}

// The new glob means what the old one did: every pattern sch uses on every
// subject above; every pattern up to 4 bytes over the bytes that mean
// something in a pattern (and two that do not) on every subject up to 4 bytes
// over a, b, - and [; and 100,000 random longer pairs.
func TestGlobSameAsRecursive(t *testing.T) {
	n := 0
	check := func(p, s string) {
		n++
		if got, want := glob(p, s), globRecursive(p, s); got != want {
			t.Fatalf("glob(%q, %q) = %v, the recursive glob says %v", p, s, got, want)
		}
	}
	for _, p := range globPatterns {
		for _, s := range globSubjects {
			check(p, s)
		}
	}
	const alpha = "ab*?[]!-"
	var all func(alpha, prefix string, depth int, f func(string))
	all = func(alpha, prefix string, depth int, f func(string)) {
		f(prefix)
		if depth == 0 {
			return
		}
		for i := 0; i < len(alpha); i++ {
			all(alpha, prefix+alpha[i:i+1], depth-1, f)
		}
	}
	var subjects []string
	all("ab-[", "", 4, func(s string) { subjects = append(subjects, s) })
	all(alpha, "", 4, func(p string) {
		for _, s := range subjects {
			check(p, s)
		}
	})
	// Longer random ones, with a fixed seed.
	r := rand.New(rand.NewSource(1))
	word := func(max int) string {
		b := make([]byte, r.Intn(max+1))
		for i := range b {
			b[i] = alpha[r.Intn(len(alpha))]
		}
		return string(b)
	}
	for i := 0; i < 100000; i++ {
		check(word(8), word(12))
	}
	t.Logf("%d pattern and subject pairs agree", n)
}

// globWithin fails the test if glob(p, s) does not return within d. On
// f12dc00 (and 2aae22e) each case below does not: the recursive glob tries
// every split of the subject for every *.
func globWithin(t *testing.T, d time.Duration, p, s string, want bool) {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- glob(p, s) }()
	select {
	case got := <-done:
		if got != want {
			t.Fatalf("glob(%d bytes, %q) = %v, want %v", len(p), s, got, want)
		}
	case <-time.After(d):
		t.Fatalf("glob of a %d-byte pattern against %q did not return within %v", len(p), s, d)
	}
}

func TestGlobManyStarsIsFast(t *testing.T) {
	stars := strings.Repeat("*", 10000)
	globWithin(t, 5*time.Second, stars+"b*", "ignore-scripts", false)
	globWithin(t, 5*time.Second, stars+"b*", "before", true)
	globWithin(t, 5*time.Second, stars+"x", strings.Repeat("a", 10000), false)
	globWithin(t, 5*time.Second, strings.Repeat("*a", 2000)+"b", strings.Repeat("a", 4000), false)
}

// The fuzz finding itself (FuzzMergeRemoveBefore, 2026-12-10): a key of many
// *s and a ${...} in a user's npmrc. varKey turns ${...} into * and globs the
// key against every setting name. 13 *s took 0.8 s, and each more doubled it;
// here there are 10,000.
func TestMergeKeyOfManyStarsIsFast(t *testing.T) {
	settings := []byte("; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\nallow-git=none\n")
	for _, in := range []string{
		strings.Repeat("*", 13) + "b*${}",
		strings.Repeat("*", 10000) + "b*${}",
		strings.Repeat("*", 10000) + "${X}=1\n",
	} {
		done := make(chan error, 1)
		go func() {
			_, err := MergeWithOptions([]byte(in), true, settings, Options{RemoveBefore: true, WarnWildcardExclude: true})
			done <- err
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("MergeWithOptions of a line of %d bytes did not return within 10s", len(in))
		}
	}
}

// wildMatch (npmview.go) matches a key against the literal parts between *s,
// each at its leftmost place: linear in the key for each part, whatever the
// number of *s.
func TestWildMatchManyStarsIsFast(t *testing.T) {
	p := strings.Split(strings.Repeat("*", 10000)+"b*e", "*")
	done := make(chan bool, 1)
	go func() { done <- wildMatch(p, "before") && !wildMatch(p, strings.Repeat("a", 10000)) }()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("wildMatch: wrong answer")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wildMatch of a 10,000-star pattern did not return within 5s")
	}
}

// CLN1-4: each visit to a '[' looked for its ']' again, so a run of '[' with
// no ']' after a * was cubic: 16000 of them took 19 s on 50e5a8c (review
// glob.out). Where each '[' ends is now found once. Only sch's own patterns
// reach glob, so this was never reachable from input; the bound is what the
// comment claims.
func TestCLN1_4UnclosedBracketRunIsNotCubic(t *testing.T) {
	brackets := strings.Repeat("[", 16000)
	globWithin(t, 5*time.Second, "*"+brackets+"b", brackets, false)
	globWithin(t, 5*time.Second, "*"+brackets, "x"+brackets, true)
	globWithin(t, 5*time.Second, "*[a]"+brackets+"]", "xa"+brackets+"]", false)
}
