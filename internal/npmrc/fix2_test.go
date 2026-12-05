package npmrc

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// S3C2R2-3: dropCascades took back the "unsure line N" notes of the lines a
// cascade removed by scanning every note for every removed line, quadratic in
// escaped-key or "before" lines (one note each) mixed with cascade pairs: a
// 16.7 MB ~/.npmrc took 1,466 s and printed 49 MB of notes. It must be
// linear: four times the lines may take at most eight times as long (MEASURED
// on 9f2fc73: 150,000 of each took 141 s; here 2.6 s). The best of two runs
// is timed, and a merge under 5 s is never judged, so a slow or -race run
// does not fail it. The notes it gives back are bounded, and no line's text
// is in one (rule 1.9).
func TestMergeCascadeNoteFilterIsLinear(t *testing.T) {
	file := func(n int) []byte {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "\"a\\\"b%d\"=SEKRET-%d\n", i, i)
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "allow-git\\.x%d=null\nallow-git.x%d=1\n", i, i)
		}
		return []byte(b.String())
	}
	merge := func(n int) (Result, time.Duration) {
		in := file(n)
		var r Result
		best := time.Duration(1<<63 - 1)
		for range 2 {
			start := time.Now()
			var err error
			if r, err = Merge(in, true, []byte(fix1Settings)); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return r, best
	}
	const n = 100000
	_, d1 := merge(n / 4)
	r, d4 := merge(n)
	t.Logf("%d of each: %v; %d of each: %v", n/4, d1, n, d4)
	if d4 > 5*time.Second && d4 > 8*d1 {
		t.Fatalf("four times the lines took %.1f times as long (%v, %v): not linear", float64(d4)/float64(d1), d1, d4)
	}
	// Each pair's second line is what turns allow-git into an object (npm reads
	// allow-git\.xN=null as the key "allow-git.xN"); it goes, the rest stay.
	out := string(r.Content[r.BlockLen:])
	if strings.Contains(out, "allow-git.x0=1") || strings.Count(out, "\n") != 2*n || !r.Copy {
		t.Fatalf("the cascade lines were not removed, or a line of the user's went: %d lines kept", strings.Count(out, "\n"))
	}
	all := strings.Join(r.Notes, "\n")
	if len(r.Notes) > maxLineNotes+10 || len(all) > 16<<10 || strings.Contains(all, "SEKRET") {
		t.Fatalf("%d notes, %d bytes", len(r.Notes), len(all))
	}
	want := "and " + strconv.Itoa(n-maxLineNotes) + " more lines with notes like these, not listed"
	if r.Notes[len(r.Notes)-1] != want || !hasNote(r, "unsure line 1, a quoted key with an escape in it") || !hasNote(r, "removed allow-git") {
		t.Fatalf("notes %q", r.Notes)
	}
}

// CONTROL for the bound: up to maxLineNotes notes that name a line are all
// given, with no summary.
func TestMergeLineNotesUnderTheBoundAllGiven(t *testing.T) {
	r, err := Merge([]byte(strings.Repeat("before=1\n", maxLineNotes)), true, []byte(fix1Settings))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Notes) != maxLineNotes || r.Notes[maxLineNotes-1] != "unsure line "+strconv.Itoa(maxLineNotes)+", before, which npm uses instead of min-release-age" {
		t.Fatalf("%d notes; last %q", len(r.Notes), r.Notes[len(r.Notes)-1])
	}
}

// S3C2R2-5(a): a value too deep to read decides nothing for a plain key (no
// dot, escape, quote, ${ or []): the line sets what its name says, so it
// stays when that is none of the block's keys, as v2 keeps it, with no note;
// round 1 removed foo='<deep>' and noted "removed" for all seven block keys
// the file never set. One that is the block's key goes as v2 takes it out.
// A key that may become another key on its value (dotted) or that cannot be
// read (deep) goes, after the copy, with one note naming the line and none
// naming a key.
func TestMergeDeepValueOfAPlainKey(t *testing.T) {
	deep := "'" + nest(`{"a":`, "{}", "}", maxJSONDepth) + "'"
	for _, c := range []struct {
		name, in   string
		kept, copy bool
		notes      []string
	}{
		{"plain key", "allow-git=all\nfoo=" + deep + "\n", true, true, []string{"removed allow-git"}},
		{"plain key, registry", "registry=" + deep + "\n", true, false, nil},
		{"before", "before=" + deep + "\n", true, false, []string{"unsure line 1, before, which npm uses instead of min-release-age"}},
		{"the block's key", "allow-git=" + deep + "\n", false, true, []string{"removed allow-git"}},
		{"dotted key", "allow-git.x=" + deep + "\n", false, true, []string{"line 1 removed: it nests arrays or objects more than 10000 levels deep, which sch does not read"}},
		{"deep key", deep + "=1\n", false, true, []string{"line 1 removed: it nests arrays or objects more than 10000 levels deep, which sch does not read"}},
	} {
		r, err := Merge([]byte(c.in), true, []byte(fix1Settings))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		out := string(r.Content[r.BlockLen:])
		if strings.Contains(out, `{"a":`) != c.kept || !reflect.DeepEqual(r.Notes, c.notes) || r.Copy != c.copy {
			t.Fatalf("%s: kept %v, notes %q, copy %v", c.name, strings.Contains(out, `{"a":`), r.Notes, r.Copy)
		}
		again, err := Merge(r.Content, true, []byte(fix1Settings))
		if err != nil || !again.Unchanged {
			t.Fatalf("%s: second merge %v %v", c.name, err, again.Unchanged)
		}
	}
}

// S3C2R2-5(b): a [section] header too deep to read went alone, so the lines
// under it moved up to the section before it and npm read them where it had
// ignored them (registry=http://127.0.0.1:9/ and strict-ssl=false under
// ['<10,001 deep>'], MEASURED by review 2 on npm 11.21.3 and 12.2.3). The
// header goes with its lines, up to the next header, after the copy; npm
// never reads a line it ignored. CONTROL: 100 levels deep, it is read as a
// section and stays with its lines, no note.
func TestMergeDeepSectionTakesItsLines(t *testing.T) {
	for _, levels := range []int{maxJSONDepth + 1, 100} {
		sec := "['" + nest(`{"a":`, "{}", "}", levels-1) + "']"
		in := "a=1\n" + sec + "\nregistry=http://127.0.0.1:9/\nstrict-ssl=false\n; a comment\n[other]\nx=1\n"
		r, err := Merge([]byte(in), true, []byte(fix1Settings))
		if err != nil {
			t.Fatal(err)
		}
		out := string(r.Content[r.BlockLen:])
		if levels == 100 {
			if out != in || r.Notes != nil || r.Copy {
				t.Fatalf("CONTROL: %q %q", out, r.Notes)
			}
			continue
		}
		want := []string{"line 2 removed: it nests arrays or objects more than 10000 levels deep, which sch does not read; the lines under it, to the next [section], went with it"}
		if out != "a=1\n; a comment\n[other]\nx=1\n" || !reflect.DeepEqual(r.Notes, want) || !r.Copy || r.Removed != nil {
			t.Fatalf("%q %q %v", out, r.Notes, r.Copy)
		}
		again, err := Merge(r.Content, true, []byte(fix1Settings))
		if err != nil || !again.Unchanged {
			t.Fatalf("second merge %v %v", err, again.Unchanged)
		}
	}
}
