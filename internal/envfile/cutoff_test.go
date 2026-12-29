package envfile

import (
	"strings"
	"testing"
)

const fixedDate = "2026-12-25T00:00:00Z"

// Only the exact form that sch writes is read back, whatever it is changed
// into: a block or a script that anybody changed is not taken as sch's.
func TestCutoffWordsAreReadExactly(t *testing.T) {
	for _, h := range []int{1, 48, 72, 8760} {
		w, err := CutoffWord(h, fixedDate)
		if err != nil {
			t.Fatal(err)
		}
		if got, fixed, ok := ParseCutoffWord(w); !ok || got != h || fixed != fixedDate {
			t.Fatalf("%q reads as %d, %q, %v", w, got, fixed, ok)
		}
		l, err := FillCutoff("PIP_UPLOADED_PRIOR_TO", h, fixedDate)
		if err != nil {
			t.Fatal(err)
		}
		vars, err := ZshenvVars([]byte("# a comment\n" + l + "\n"))
		if err != nil || len(vars) != 1 || vars[0] != (Var{Name: "PIP_UPLOADED_PRIOR_TO", Value: fixedDate, Hours: h}) {
			t.Fatalf("%q reads as %v, %v", l, vars, err)
		}
	}
	word, _ := CutoffWord(48, fixedDate)
	line, _ := FillCutoff("A", 48, fixedDate)
	for _, c := range [][2]string{
		{"/bin/date", "date"}, {"/bin/date", "/tmp/date"}, {"LC_ALL=C ", ""}, {"/usr/bin/env ", ""}, {"/usr/bin/env ", "env "}, {"LC_ALL=C ", "LC_ALL=th "}, {fixedDate, "2026-12-25"}, {fixedDate, "$(id)"}, {fixedDate, fixedDate + "; id"},
		{"|| echo", "|| id; echo"}, {"T00:00:00Z 2>", "T00:00:00Z;id 2>"}, {"2>/dev/null", "2>/tmp/x"}, {`)"`, `)" `}, {`)"`, `)"; id`}, {"%Y-%m-%d", "%Y"},
	} {
		if bad := strings.Replace(word, c[0], c[1], 1); bad == word {
			t.Fatalf("CONTROL: %q is not in %q", c[0], word)
		} else if _, _, ok := ParseCutoffWord(bad); ok {
			t.Errorf("takes %q", bad)
		}
		if bad := strings.Replace(line, c[0], c[1], 1); ZshenvLine(bad) {
			t.Errorf("takes %q", bad)
		}
	}
	for _, bad := range []string{strings.Replace(word, "172800", "172801", 1), strings.Replace(word, "172800", "0", 1), strings.Replace(word, "172800", "0172800", 1), word + "\n", ""} {
		if _, _, ok := ParseCutoffWord(bad); ok {
			t.Errorf("takes %q", bad)
		}
	}
	for _, bad := range []string{strings.Replace(line, "-48H", "-0H", 1), strings.Replace(line, "-48H", "+48H", 1), strings.Replace(line, "-v-48H", "-v-48H -v+9d", 1), line + "\n"} {
		if ZshenvLine(bad) {
			t.Errorf("takes %q", bad)
		}
	}
	for _, c := range []struct {
		name  string
		hours int
		fixed string
	}{{"A", 0, fixedDate}, {"A", -1, fixedDate}, {"A", 48, "today"}, {"A", 48, ""}, {"A", 48, "2026-12-25T00:00:00Z'"}, {"A B", 48, fixedDate}} {
		if l, err := FillCutoff(c.name, c.hours, c.fixed); err == nil {
			t.Errorf("FillCutoff writes %q", l)
		}
		if w, err := CutoffWord(c.hours, c.fixed); err == nil && c.name == "A" {
			t.Errorf("CutoffWord writes %q", w)
		}
	}
}
