//go:build linux || darwin

package projectscan

import (
	"bytes"
	"path"
	"strings"
)

func attributesFile(name string) bool { return matchBase(name) == ".gitattributes" }

// attributes looks for files that a checkout writes with other bytes than the
// blob has. It names the .gitattributes file, and reads patterns generously: a
// name that could match counts.
func (s *scanner) attributes(name string, data []byte, files []blob) {
	folder := ""
	if dir := path.Dir(name); dir != "." {
		folder = dir + "/"
	}
	const many = 100 // patterns to compare, beyond which any file could be meant
	patterns := make(map[string]bool)
	for line := range bytes.Lines(data) {
		text := strings.TrimSpace(string(line))
		if strings.HasPrefix(text, "#") || !encodes(text) {
			continue
		}
		pattern := foldName(path.Base(strings.Fields(text)[0]))
		if patterns[pattern] {
			continue
		}
		patterns[pattern] = true
		every := strings.ContainsAny(text, "\"\\[") || pattern == "**" || len(patterns) > many
		for _, f := range files {
			if attributesFile(f.name) || !strings.HasPrefix(f.name, folder) {
				continue
			}
			if match, err := path.Match(pattern, matchBase(f.name)); every || match || err != nil {
				s.unread(name, "Git writes a selected file in another encoding than the one stored here. Scan the checked out files.")
				return
			}
		}
	}
}

func encodes(line string) bool {
	for _, field := range strings.Fields(line) {
		if _, value, ok := strings.Cut(field, "working-tree-encoding="); ok && !strings.EqualFold(value, "utf-8") && !strings.EqualFold(value, "utf8") {
			return true
		}
	}
	return false
}

// pointer recognizes the text that Git LFS commits in place of a large file.
func pointer(data []byte) bool {
	return len(data) < 1024 && bytes.HasPrefix(data, []byte("version http")) && bytes.Contains(data, []byte("\noid sha256:"))
}
