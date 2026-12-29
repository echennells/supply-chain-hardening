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

// Wrote are the lines of sch in content, which Merge made from settings, for
// the record. Where the person has an own line that blocks every install script
// too, sch's is left out: npm folds the two into one, and that one must stay
// (decision 83).
func Wrote(settings, content []byte, blockLen int) []string {
	lines := Lines(settings)
	if own, _ := EffectiveIgnoreScripts(content[blockLen:]); own {
		lines = slices.DeleteFunc(lines, func(l string) bool { return l == scriptKey+"=true" })
	}
	return lines
}

// StopsBlocking reports whether npm ran no install script with the text before
// and leaves them to the project's approvals with the text after.
func StopsBlocking(before, after []byte) bool {
	was, _ := EffectiveIgnoreScripts(before)
	now, known := EffectiveIgnoreScripts(after)
	return was && known && !now
}

// blockOrder are the keys at the top of sch's block. npm keeps their order, also
// where somebody gave one another value.
var blockOrder = regexp.MustCompile(`\nignore-scripts=true\naudit=\w+\nsave-exact=\w+\nfund=\w+\nupdate-notifier=\w+\n`)

// scriptLine is a line for the setting, in a form that sch may not understand.
var scriptLine = regexp.MustCompile(`(?im)^[ \t]*["']?ignore[-_]?scripts\b`)

// BlockSets reports whether sch's block in an npmrc, or a file that an earlier
// version wrote whole, has a line for key as sch writes it.
func BlockSets(data []byte, key string) bool {
	text := "\n" + strings.ReplaceAll(string(data), "\r\n", "\n") + "\n"
	if i := strings.Index(text, "\n"+BeginPrefix); i >= 0 {
		text = text[i:]
		if j := strings.Index(text, "\n"+End); j >= 0 {
			text = text[:j]
		}
	} else if !strings.Contains(text, "\n"+roleHeader+"\n") && !strings.Contains(text, "\n"+actionHeader+"\n") {
		return false
	}
	return strings.Contains(text, "\n"+key+"=")
}

// OwnBlock reports whether an npmrc, or the rc of pnpm 10, has them run no
// install script, apart from what sch wrote. rewritten: npm or pnpm wrote the
// file again without comments, and the line is taken for sch's, because its other
// settings are there too: with sch's values, or in sch's order.
func OwnBlock(data []byte) (own, rewritten bool) {
	text := "\n" + strings.ReplaceAll(string(data), "\r\n", "\n") + "\n"
	has := func(lines ...string) bool {
		return !slices.ContainsFunc(lines, func(l string) bool { return !strings.Contains(text, "\n"+l) })
	}
	i := strings.Index(text, "\n"+BeginPrefix)
	switch {
	case i >= 0:
		if j := strings.Index(text[i:], "\n"+End); j >= 0 {
			text = text[:i] + text[i+j:] // End is a comment
		}
	case has(roleHeader), has(actionHeader):
		return false, false // the whole file is sch's
	}
	own, known := EffectiveIgnoreScripts([]byte(text))
	if !known && scriptLine.MatchString(text) {
		return true, false // such as ${VAR}: npm may read true
	}
	if !own || i >= 0 {
		return own, false
	}
	rewritten = blockOrder.MatchString(text) ||
		has(scriptKey+"=true\n", "audit=true\n", "save-exact=true\n", "fund=false\n", "update-notifier=false\n") ||
		has(scriptKey+"=true\n", "minimum-release-age=", "minimum-release-age-strict=", "verify-store-integrity=")
	return !rewritten, rewritten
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
// not missing. The same goes for the person's own ignore-scripts=true where
// sch wrote false. Lines after a [section] nest under it and are never sch's.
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
	found, longer, block, section := map[string]bool{}, false, false, false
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
		case strings.HasPrefix(t, scriptKey+"=") && readsTrue(t[len(scriptKey)+1:]) && slices.Contains(wrote, noScriptBlock):
			block = true
		case slices.Contains(wrote, t), !known && byVersion.MatchString(t):
			found[t] = true
			continue
		}
		out.WriteString(line)
	}
	for _, l := range wrote {
		if found[l] || !known && byVersion.MatchString(l) || longer && strings.HasPrefix(l, ageKey+"=") || block && l == noScriptBlock {
			continue
		}
		missing = append(missing, l)
	}
	return []byte(out.String()), missing, len(found) == 0
}
