package testfs

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var settingsDate = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z|"\$\(/usr/bin/env .*`)

// SameSettings compares the settings in files (name to content) with the list
// in golden, one "name<TAB>line" each, without comments and with <date> for a
// date. tests/ci/host-differences.py compares that list with what the Action
// writes, so a change here may need a reason there. SCH_UPDATE=1 writes the list.
func SameSettings(t *testing.T, golden string, files map[string]string) {
	t.Helper()
	var got []string
	for name, content := range files {
		for _, l := range strings.Split(content, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
				continue
			}
			got = append(got, name+"\t"+settingsDate.ReplaceAllString(l, "<date>"))
		}
	}
	// By name only: the order of the lines in a file has a meaning ([sections]).
	slices.SortStableFunc(got, func(a, b string) int {
		x, _, _ := strings.Cut(a, "\t")
		y, _, _ := strings.Cut(b, "\t")
		return strings.Compare(x, y)
	})
	text := strings.Join(got, "\n") + "\n"
	if os.Getenv("SCH_UPDATE") == "1" {
		if err := os.WriteFile(golden, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != text {
		t.Errorf("the settings differ from %s. If that is meant, run this test with SCH_UPDATE=1, and then tests/ci/17-host-differences.bats, which asks for a reason where the Action now differs.\ngot:\n%s", golden, text)
	}
}
