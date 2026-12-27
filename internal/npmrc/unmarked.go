package npmrc

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// npm writes ~/.npmrc again from its values on every `npm config set` and
// `npm config delete`: each setting stays, each comment goes, and with the
// comments the marks around sch's block (MEASURED with npm 10.9.9, 11.19.1
// and 12.2.3). Unmarked then knows the block by its lines.

// Lines are the settings in the text Merge takes: its key=value lines, in
// order. They are sch's own, never the person's.
func Lines(settings []byte) []string {
	var out []string
	for _, l := range strings.Split(string(settings), "\n") {
		if l != "" && l[0] != ';' && l[0] != '#' && strings.Contains(l, "=") {
			out = append(out, l)
		}
	}
	return out
}

// Marked reports whether the file still has both marks of sch's block.
func Marked(existing []byte) bool {
	return strings.Contains(string(existing), BeginPrefix) && strings.Contains(string(existing), End)
}

// byVersion are the settings sch leaves out for some releases of npm, in
// every form sch writes them: a file from another computer, or from before
// npm changed, can have them or not.
var byVersion = regexp.MustCompile(`^(allow-git=none|ignore-extension=true|min-release-age=[1-9][0-9]{0,4})$`)

const ageKey = "min-release-age"

func age(line string) int {
	v, _ := strings.CutPrefix(line, ageKey+"=")
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

// Unmarked takes sch's settings out of a file whose marks are gone. wrote are
// the lines the record says sch wrote into it; nil when no record says so,
// and settings (what sch would write now) stands in for them, with the lines
// of byVersion taken in any form, or missing.
//
// rest is the file without sch's lines, everything else byte for byte. missing
// are the lines that are not there with their value: only when there are none
// may the caller take the file as sch's block and the person's other lines;
// none says that not one of sch's lines is there. A
// min-release-age longer than sch's is the person's own, which Merge keeps
// beside the block and npm folds into one line: it stays in rest, and sch's is
// not missing. Lines after a [section] nest under it and are never sch's.
func Unmarked(existing, settings []byte, wrote []string) (rest []byte, missing []string, none bool) {
	known := wrote != nil
	if !known {
		wrote = Lines(settings)
	}
	comments := map[string]bool{header: true}
	for _, l := range strings.Split(string(settings), "\n") {
		if strings.HasPrefix(l, ";") {
			comments[l] = true
		}
	}
	ours := 0
	for _, l := range wrote {
		if strings.HasPrefix(l, ageKey+"=") {
			ours = age(l)
		}
	}
	cur, out := string(existing), strings.Builder{}
	if strings.HasPrefix(cur, bom) {
		out.WriteString(bom)
		cur = cur[len(bom):]
	}
	found, longer, section := map[string]bool{}, false, false
	for line := range strings.Lines(cur) {
		l := strings.TrimRight(line, "\r\n")
		t := strings.TrimSpace(l)
		section = section || strings.HasPrefix(t, "[")
		switch {
		case section:
		case strings.HasPrefix(l, BeginPrefix), l == End, comments[l]:
			continue
		case strings.HasPrefix(t, ageKey+"=") && age(t) > ours && ours > 0:
			longer = true
		case slices.Contains(wrote, t), !known && byVersion.MatchString(t):
			found[t] = true
			continue
		}
		out.WriteString(line)
	}
	for _, l := range wrote {
		if found[l] || !known && byVersion.MatchString(l) || longer && strings.HasPrefix(l, ageKey+"=") {
			continue
		}
		missing = append(missing, l)
	}
	return []byte(out.String()), missing, len(found) == 0
}
