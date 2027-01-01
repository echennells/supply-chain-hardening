//go:build linux || darwin

package projectscan

import (
	"bytes"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

func attributesFile(name string) bool { return matchBase(name) == ".gitattributes" }

// attributes looks for files that a checkout writes with other bytes than the
// blob has. Where a pattern is not followed exactly, a name that could match counts.
func (s *scanner) attributes(name string, data []byte, files []blob) {
	folder := ""
	if dir := path.Dir(name); dir != "." {
		folder = dir + "/"
	}
	const (
		many = 100  // patterns to compare, beyond which any file could be meant
		long = 2048 // bytes in a line, of which Git reads no more
	)
	patterns := make(map[string]bool)
	converted := make(map[string]bool)
	names := make([]string, len(files)) // folded, and empty for a file elsewhere
	for i, f := range files {
		if rest, ok := strings.CutPrefix(f.name, folder); ok && !attributesFile(f.name) {
			names[i] = foldName(rest)
		}
	}
	for raw := range bytes.Lines(data) {
		// Git separates the words with these characters only.
		words := strings.FieldsFunc(string(raw), func(r rune) bool { return strings.ContainsRune(" \t\r\n", r) })
		if len(words) == 0 || words[0][0] == '#' || !encodes(words) || patterns[words[0]] {
			continue
		}
		patterns[words[0]] = true
		match, every := attributePattern(words[0]), len(patterns) > many || len(raw) > long
		for i, f := range files {
			if s.done() {
				return
			}
			if names[i] != "" && !converted[f.name] && (every || match == nil || match(names[i])) {
				converted[f.name] = true
				s.unread(f.name, "Git writes this file in another encoding than the one stored here. Scan the checked out files.")
			}
		}
		if every {
			return
		}
	}
}

func encodes(words []string) bool {
	for _, word := range words {
		if _, value, ok := strings.Cut(word, "working-tree-encoding="); ok && value != "" && !strings.EqualFold(value, "utf-8") && !strings.EqualFold(value, "utf8") {
			return true
		}
	}
	return false
}

// letterSets are the brackets that mean the same here, whatever the case.
var letterSets = regexp.MustCompile(`\[[A-Za-z0-9]+\]`)

// attributePattern prepares the comparison with a path below the folder of the
// file. A pattern with a slash means the whole path, and another one the last
// part. The result is nil for a form that is not followed here, such as a macro.
func attributePattern(pattern string) func(name string) bool {
	if !utf8.ValidString(pattern) || strings.HasPrefix(pattern, "[attr]") || strings.ContainsAny(letterSets.ReplaceAllString(pattern, ""), `"\[]`) {
		return nil
	}
	// Git compares bytes, and a character can have more than one.
	pattern = strings.ReplaceAll(foldName(pattern), "?", "*")
	if !strings.Contains(pattern, "/") {
		return func(name string) bool { return partMatch(pattern, path.Base(name)) }
	}
	start := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	var end []string
	folders := 0
	for i, part := range start {
		if part == "**" {
			folders++
			end = start[i+1:]
		} else if strings.Contains(part, "**") {
			return nil
		}
	}
	if folders > 1 {
		return nil
	}
	if folders == 1 {
		start = start[:len(start)-len(end)-1]
	}
	return func(name string) bool {
		parts := strings.Split(name, "/")
		middle := len(parts) - len(start) - len(end)
		if middle < 0 || folders == 0 && middle > 0 || folders == 1 && len(end) == 0 && middle == 0 {
			return false
		}
		for i, part := range start {
			if !partMatch(part, parts[i]) {
				return false
			}
		}
		for i, part := range end {
			if !partMatch(part, parts[len(start)+middle+i]) {
				return false
			}
		}
		return true
	}
}

func partMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	return ok || err != nil
}

// pointer recognizes the text that Git LFS commits in place of a large file.
func pointer(data []byte) bool {
	return len(data) < 1024 && bytes.HasPrefix(data, []byte("version http")) && bytes.Contains(data, []byte("\noid sha256:"))
}
