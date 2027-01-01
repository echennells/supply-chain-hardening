//go:build linux || darwin

package projectscan

import (
	"bytes"
	"path"
	"strings"
)

func attributesFile(name string) bool { return matchBase(name) == ".gitattributes" }

// attributes looks for files that a checkout writes with other bytes than the
// blob has. Where a pattern is not followed exactly, a name that could match counts.
func (s *scanner) attributes(name string, data []byte, files []blob) {
	folder := ""
	if dir := path.Dir(name); dir != "." {
		folder = dir + "/"
	}
	const many = 100 // patterns to compare, beyond which any file could be meant
	patterns := make(map[string]bool)
	converted := make(map[string]bool)
	for raw := range bytes.Lines(data) {
		// Git separates the words with these characters only.
		words := strings.FieldsFunc(string(raw), func(r rune) bool { return strings.ContainsRune(" \t\r\n", r) })
		if len(words) == 0 || words[0][0] == '#' || !encodes(words) || patterns[words[0]] {
			continue
		}
		patterns[words[0]] = true
		every := strings.ContainsAny(words[0], `"\[`) || len(patterns) > many
		for _, f := range files {
			rest, inside := strings.CutPrefix(f.name, folder)
			if inside && !attributesFile(f.name) && !converted[f.name] && (every || attributeMatch(words[0], rest)) {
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
		if _, value, ok := strings.Cut(word, "working-tree-encoding="); ok && !strings.EqualFold(value, "utf-8") && !strings.EqualFold(value, "utf8") {
			return true
		}
	}
	return false
}

// attributeMatch compares a pattern with a path below its folder. A pattern with
// a slash means the whole path, and another one the last part.
func attributeMatch(pattern, name string) bool {
	pattern, name = foldName(pattern), foldName(name)
	if !strings.Contains(pattern, "/") {
		return partMatch(pattern, path.Base(name))
	}
	parts := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	if strings.Count(pattern, "**") > 3 {
		return partMatch(parts[len(parts)-1], path.Base(name))
	}
	return partsMatch(parts, strings.Split(name, "/"))
}

func partsMatch(pattern, name []string) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}
	if pattern[0] == "**" {
		if len(pattern) == 1 {
			return len(name) > 0
		}
		for i := range name {
			if partsMatch(pattern[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	return len(name) > 0 && partMatch(pattern[0], name[0]) && partsMatch(pattern[1:], name[1:])
}

func partMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	return ok || err != nil
}

// pointer recognizes the text that Git LFS commits in place of a large file.
func pointer(data []byte) bool {
	return len(data) < 1024 && bytes.HasPrefix(data, []byte("version http")) && bytes.Contains(data, []byte("\noid sha256:"))
}
