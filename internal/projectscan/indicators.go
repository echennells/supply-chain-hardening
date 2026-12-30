//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Font analysis is confined to a small prefix. Missing a file signature is
// insufficient by itself. Look for affirmative evidence of script text.
const fontPrefix = 4096

func fontFile(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".ttf", ".otf", ".woff", ".woff2":
		return true
	}
	return false
}

var scriptText = regexp.MustCompile(`(?m)(?:^|[;{}(])[ \t]*(?:const[ \t]+[A-Za-z_$]|(?:var|let)[ \t]+[A-Za-z_$]|(?:async[ \t]+)?function[ \t]*(?:[A-Za-z_$]|\()|(?:require|console\.log|import|eval)[ \t]*\(|module\.exports[ \t]*=)`)

func (s *scanner) font(name string, data []byte) {
	prefix := data[:min(len(data), fontPrefix)]
	if len(prefix) >= 4 {
		switch string(prefix[:4]) {
		case "wOFF", "wOF2", "OTTO", "\x00\x01\x00\x00", "true", "ttcf":
			return
		}
	}
	prefix = bytes.TrimPrefix(prefix, []byte{0xef, 0xbb, 0xbf})
	if bytes.IndexByte(prefix, 0) < 0 && utf8.Valid(prefix) && scriptText.Match(prefix) {
		s.add(Review, "script-font", name, 0, "A font file starts with script-like text and lacks a recognized font signature. Check its origin and references.")
	}
}

func editorHelper(name string) bool {
	if path.Base(path.Dir(name)) != ".vscode" || strings.HasPrefix(path.Base(name), ".") {
		return false
	}
	switch strings.ToLower(path.Ext(name)) {
	case "", ".sh", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".ts":
		return true
	}
	return false
}

var editorDelegate = regexp.MustCompile(`(?im)(?:^|[;&|\s])(?:node|nodejs|bun|deno)(?:\.exe)?[ \t]+["']?(?:\.[/\\])?\.vscode[/\\][a-z0-9_-]+(?:["' \t\r\n;&|]|$)`)

// Keep only flags for a handful of simple patterns. Never open .env or
// expose the contents of a project's ignore file. A missing rule can be
// intentional, and other ignore patterns may still cover the same files.
type envRules uint8

const (
	envFile envRules = 1 << iota
	envProduction
	envLocal
	envVariants
)

func ignoreIndicators(data []byte) (envRules, int) {
	var rules envRules
	seen := map[string]bool{}
	for line := range bytes.Lines(data) {
		text := strings.TrimPrefix(strings.TrimRight(string(line), " \r\n"), "/")
		switch text {
		case ".env":
			rules |= envFile
		case ".env.production":
			rules |= envProduction
		case ".env.local":
			rules |= envLocal
		case ".env.*":
			rules |= envVariants | envProduction | envLocal
		case ".env*":
			rules |= envVariants | envProduction | envLocal | envFile
		case "temp_auto_push.bat", "temp_interactive_push.bat", "branch_structure.json", "config.bat":
			seen[text] = true
		}
	}
	return rules, len(seen)
}

func (s *scanner) ignore(name string, data []byte) {
	rules, markers := ignoreIndicators(data)
	s.ignores[name] = rules
	if markers >= 2 {
		s.add(Review, "ignore-markers", name, 0, "Several ignore entries match names reported with repository rewriting tools. Check the change and account activity.")
	}
}

func (s *scanner) compareBaseline() {
	for key, digest := range s.newTails {
		if before, ok := s.priorScripts[key]; ok && before == digest {
			s.add(Review, "new-script-prefix", key.file, 0, "A new Node command runs before the previous "+key.event+" script. Review the new entry point.")
		}
	}
	// Avoid reporting a deletion when discovery or input was incomplete.
	if s.treeIncomplete || s.baseIncomplete {
		return
	}
	s.reviewChanges()
	for name, prior := range s.previous {
		if prior&^s.ignores[name] != 0 {
			s.add(Review, "env-ignore-removed", name, 0, "A previously listed .env ignore pattern is absent. Check the change and whether a different rule still covers those files.")
		}
	}
}

// Compare literal script tails with the prior command. Keep only digests,
// since project scripts may contain tokens or other private arguments.
type scriptKey struct{ file, event string }
type manifest struct {
	Scripts map[string]json.RawMessage `json:"scripts"`
}

func readManifest(data []byte) (manifest, bool) {
	var pkg manifest
	data = bytes.TrimSpace(data)
	ok := len(data) > 0 && data[0] == '{' && json.Unmarshal(data, &pkg) == nil
	return pkg, ok
}

var nodePrefix = regexp.MustCompile(`^node[ \t]+(?:"[^"]+"|'[^']+'|[^;&| \t]+)[ \t]*&&[ \t]*(.+)$`)

func (s *scanner) recordScripts(name string, pkg manifest, base bool) {
	if s.priorScripts == nil {
		return
	}
	s.hooks(name, pkg, base)
	for _, event := range []string{"dev", "build", "start", "test"} {
		var command string
		raw, ok := pkg.Scripts[event]
		if !ok || json.Unmarshal(raw, &command) != nil {
			continue
		}
		command = strings.TrimSpace(command)
		key := scriptKey{name, event}
		if base {
			s.priorScripts[key] = sha256.Sum256([]byte(command))
		} else if tail := nodePrefix.FindStringSubmatch(command); tail != nil {
			s.newTails[key] = sha256.Sum256([]byte(strings.TrimSpace(tail[1])))
		}
	}
}

func (s *scanner) readBase(name string, data []byte) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		s.unread(name, "Cannot compare a non-text baseline file.")
		return
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if sourceFile(name) {
		s.sources(name, data, true)
		return
	}
	if path.Base(name) == ".gitignore" {
		s.previous[name], _ = ignoreIndicators(data)
		return
	}
	pkg, ok := readManifest(data)
	if !ok {
		s.unread(name, "Cannot compare an invalid baseline manifest.")
		return
	}
	s.recordScripts(name, pkg, true)
}
