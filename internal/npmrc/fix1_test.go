package npmrc

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const fix1Settings = "; Managed by ansible-supply-chain-security\nignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\nmin-release-age=2\nallow-git=none\n"

func nest(open, leaf, close string, n int) string {
	return strings.Repeat(open, n) + leaf + strings.Repeat(close, n)
}

func hasNoteWith(r Result, part string) bool {
	for _, n := range r.Notes {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// S3C1V6-1: a ~/.npmrc holding allow-git=all and then a quoted object value
// nested 2,000,000 levels deep (10 MB, under the 16 MiB read cap; npm 11 and
// 12 load it and obey allow-git=all) killed Merge with "fatal error: stack
// overflow". It must merge: allow-git=all removed, and the deep line, which
// Merge cannot read, removed too as one that may set any of the block's keys
// (fail-closed), with a 0600 copy (Removed is not empty). The same for a deep
// key and a deep section name. Fast: the parser stops at maxJSONDepth.
func TestMergeDeepNestingFailsClosed(t *testing.T) {
	const levels = 2000000
	deep := map[string]string{
		"object value": "allow-git=all\nfoo='" + nest(`{"":`, "1", "}", levels) + "'\nkeep=1\n",
		"array key":    "allow-git=all\n'" + nest("[", `"x"`, "]", levels) + "'=1\nkeep=1\n",
		"section name": "allow-git=all\n['" + nest(`{"":`, "1", "}", levels) + "']\nfund=true\nkeep=1\n",
	}
	for name, in := range deep {
		start := time.Now()
		r, err := Merge([]byte(in), true, []byte(fix1Settings))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 30*time.Second {
			t.Fatalf("%s: %v", name, d)
		}
		out := string(r.Content[r.BlockLen:])
		if strings.Contains(out, "allow-git") || strings.Contains(out, `{"":`) || strings.Contains(out, "[[") {
			t.Fatalf("%s: kept %q", name, out[:min(len(out), 200)])
		}
		if !hasNote(r, "removed allow-git") || !hasNoteWith(r, "line 2 removed: it nests arrays or objects more than 10000 levels deep") || len(r.Removed) == 0 {
			t.Fatalf("%s: notes %q removed %q", name, r.Notes, r.Removed)
		}
		// The section's own line goes, so the lines after it are read as
		// top-level ones, as npm reads the file Merge leaves.
		if name == "section name" && (strings.Contains(out, "fund=true") || !hasNote(r, "removed fund")) {
			t.Fatalf("%s: %q %q", name, out, r.Notes)
		}
		if !strings.Contains(out, "keep=1\n") {
			t.Fatalf("%s: a line of the user's after it was lost: %q", name, out)
		}
		again, err := Merge(r.Content, true, []byte(fix1Settings))
		if err != nil || !again.Unchanged {
			t.Fatalf("%s: second merge %v %v", name, err, again.Unchanged)
		}
	}
}

// CONTROL for TestMergeDeepNestingFailsClosed: nesting up to maxJSONDepth is
// read as before. A value maxJSONDepth deep stays with no note (allow-git=all
// before it is removed as always); one level deeper goes. An array key 3,000
// deep (npm stringifies arrays up to about 3,137) is read as the string npm
// makes of it.
func TestMergeDeepNestingControl(t *testing.T) {
	for _, c := range []struct {
		levels int
		gone   bool
	}{{maxJSONDepth, false}, {maxJSONDepth + 1, true}} {
		in := "allow-git=all\nfoo='" + nest(`{"":`, "1", "}", c.levels) + "'\n"
		r, err := Merge([]byte(in), true, []byte(fix1Settings))
		if err != nil {
			t.Fatal(err)
		}
		out := string(r.Content[r.BlockLen:])
		if strings.Contains(out, "foo=") == c.gone || hasNoteWith(r, "levels deep") != c.gone || !hasNote(r, "removed allow-git") {
			t.Fatalf("%d levels: kept %v, notes %q", c.levels, strings.Contains(out, "foo="), r.Notes)
		}
	}
	in := "'" + nest("[", `"x"`, "]", 3000) + "'=1\n"
	r, err := Merge([]byte(in), true, []byte(fix1Settings))
	if err != nil || len(r.Notes) != 0 || !strings.Contains(string(r.Content), in) {
		t.Fatalf("a 3,000-deep array key: %v %q", err, r.Notes)
	}
}

// S3C1V6-2: notes are de-duplicated with a set, not a scan of every note so
// far. Notes naming a line are all distinct, so 100,000 "before" lines (0.9
// MB) took 91 s for two Merges, and 1.8 million (16.2 MB) did not finish. A
// generous bound: this takes well under a second without -race.
func TestMergeManyNotesIsLinear(t *testing.T) {
	const lines = 100000
	in := strings.Repeat("before=1\n", lines)
	start := time.Now()
	r, err := Merge([]byte(in), true, []byte(fix1Settings))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(r.Content, true, []byte(fix1Settings)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 60*time.Second {
		t.Fatalf("two merges of %d before lines took %v", lines, d)
	}
	if len(r.Notes) != lines || r.Notes[lines-1] != "unsure line "+strconv.Itoa(lines)+", before, which npm uses instead of min-release-age" {
		t.Fatalf("%d notes; last %q", len(r.Notes), r.Notes[len(r.Notes)-1])
	}
}

// The notes, each once and in the order they were first made, as the scan
// gave them (pinned from a502255's Merge): lines that repeat a note, a v2
// "unsure" note taken back when the line is removed, keys npm may expand from
// the environment, a stricter min-release-age.
func TestMergeNoteOrderUnchanged(t *testing.T) {
	in := "before=1\nbefore=1\n\"a\\\"b\"=1\nallow-git=all\nignore-scripts=false\n${X}before=1\nallow-git\\.x=null\nallow-git.x=1\nbefore=2\n\"ign\\u006fre-scripts\"=false\r'x'=1\rbefore=3\nmin-release-age=99999\nmin-release-age=0\n${X}=1\n\"a\\\"b\"=2\nbefore=1\nfund=true\naudit=false\n[allow-git.x]\nfund=true\n[npm]\nbefore=9\n"
	r, err := Merge([]byte(in), true, []byte(fix1Settings))
	if err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		return "line 13 removed: npm expands its key from the environment when it runs, and it may be " + k
	}
	before := func(n int) string {
		return "unsure line " + strconv.Itoa(n) + ", before, which npm uses instead of min-release-age"
	}
	want := []string{before(1), before(2), "unsure line 3, a quoted key with an escape in it", "removed allow-git", "removed ignore-scripts",
		before(6), before(9), before(10), "stricter min-release-age", "removed min-release-age", env("ignore-scripts"),
		"removed audit", env("audit"), "removed save-exact", env("save-exact"), "removed fund", env("fund"),
		"removed update-notifier", env("update-notifier"), env("min-release-age"), env("allow-git"),
		"unsure line 14, a quoted key with an escape in it", before(15)}
	if !reflect.DeepEqual(r.Notes, want) {
		t.Fatalf("notes\n%q\nwant\n%q", r.Notes, want)
	}
}
