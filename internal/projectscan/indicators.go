//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/sources"
)

// A missing font signature is insufficient by itself: a project can hold an
// empty placeholder or a pointer of Git LFS. Look for evidence of a script.

// Only this much of a font is read.
const fontPrefix = 4096

func fontFile(name string) bool {
	switch path.Ext(matchBase(name)) {
	case ".ttf", ".otf", ".woff", ".woff2":
		return true
	}
	return false
}

func (s *scanner) font(name string, data []byte) {
	// A binary byte ends a script unless it stands in a comment or a text. A real
	// font has one within its first bytes, before any sign of those.
	text := data
	at := binaryByte(data)
	if at >= 0 {
		text = data[:at]
	}
	text = bytes.TrimSpace(bytes.TrimPrefix(text, []byte{0xef, 0xbb, 0xbf}))
	comment := false
	for _, mark := range []string{"#!", "<!--", "/*", "//"} {
		comment = comment || bytes.HasPrefix(text, []byte(mark))
	}
	hidden := comment || bytes.ContainsAny(text, "/\"'`")
	if at < 0 {
		// Text without any binary byte is a script, a pointer of Git LFS or the
		// page of a server that did not find the font. A placeholder calls nothing.
		hidden = comment || bytes.ContainsAny(text, "(=`") && !bytes.HasPrefix(text, []byte("<")) && !bytes.HasPrefix(text, []byte("version https://git-lfs."))
	}
	if hidden {
		s.add(Review, "script-font", name, 0, "A font file starts with script-like text instead of a binary font header. Check its origin and references.")
	}
}

// binaryByte finds the first byte that no text file has, or -1.
func binaryByte(data []byte) int {
	for at := 0; at < len(data); {
		r, n := utf8.DecodeRune(data[at:])
		if r == utf8.RuneError && n == 1 && at+utf8.UTFMax <= len(data) || r < ' ' && !strings.ContainsRune("\t\n\v\f\r", r) {
			return at
		}
		at += n
	}
	return -1
}

func editorHelper(name string) bool {
	if matchBase(path.Dir(name)) != ".vscode" || strings.HasPrefix(path.Base(name), ".") {
		return false
	}
	switch path.Ext(matchBase(name)) {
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
		var bits envRules
		pattern, negated := strings.CutPrefix(text, "!")
		if negated {
			pattern = strings.TrimPrefix(pattern, "/")
		}
		switch pattern {
		case ".env":
			bits = envFile
		case ".env.production":
			bits = envProduction
		case ".env.local":
			bits = envLocal
		case ".env.*":
			bits = envVariants | envProduction | envLocal
		case ".env*":
			bits = envVariants | envProduction | envLocal | envFile
		case "temp_auto_push.bat", "temp_interactive_push.bat", "branch_structure.json", "config.bat":
			if !negated {
				seen[text] = true
			}
		}
		if negated {
			rules &^= bits
		} else {
			rules |= bits
		}
	}
	return rules, len(seen)
}

func (s *scanner) ignore(name string, data []byte) {
	rules, markers := ignoreIndicators(data)
	if s.priorScripts != nil && s.keep(name) { // only a comparison reads them
		s.ignores[name] = rules
	}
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
	// An unreadable sibling does not invalidate a known addition or edit.
	if !s.baseIncomplete {
		s.reviewChanges()
	}
	// Absence is only evidence of a deletion when both trees are complete.
	if s.treeIncomplete || s.baseIncomplete {
		return
	}
	for name, prior := range s.previous {
		if prior&^s.ignores[name] != 0 {
			s.add(Review, "env-ignore-removed", name, 0, "A previous .env ignore pattern is missing or negated. Check the change and whether a different rule still covers those files.")
		}
	}
}

// Compare literal script tails with the prior command. Keep only digests,
// since project scripts may contain tokens or other private arguments.
type scriptKey struct{ file, event string }
type manifest struct{ Scripts fields }

// readManifest returns the scripts of a package.json or composer.json. Bun also
// accepts comments and trailing commas. Bun and node --run even run scripts from
// some damaged files, so such a file counts as read only if it cannot name any.
func readManifest(data []byte) (manifest, bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		return manifest{}, true
	}
	doc, ok := objectFields(data, "scripts")
	if !ok {
		doc, ok = objectFields(jsonc(data), "scripts")
	}
	if !ok {
		// An escape can spell the name in another way.
		return manifest{}, !bytes.Contains(data, []byte("scripts")) && bytes.IndexByte(data, '\\') < 0
	}
	scripts, valid := doc.child("scripts")
	return manifest{Scripts: scripts}, valid
}

// manifestFile says whether a name is that of a package manifest. pnpm also reads
// the last two, in a folder without a package.json.
func manifestFile(name string) bool {
	switch matchBase(name) {
	case "package.json", "package.json5", "package.yaml":
		return true
	}
	return false
}

// packageManifest is readManifest for every kind of package manifest.
func packageManifest(name string, data []byte) (manifest, bool) {
	base := matchBase(name)
	if base == "package.json" {
		return readManifest(data)
	}
	body, err := sources.AsJSON(base, data)
	if err != nil {
		return manifest{}, !sources.MayHide(data, "scripts")
	}
	pkg, ok := readManifest(body)
	for _, raw := range pkg.Scripts {
		ok = ok && string(raw) != `"?"` // a text over several lines, which AsJSON leaves out
	}
	return pkg, ok
}

// mainAsset says whether a package.json names a font or an image as its program.
func mainAsset(data []byte) bool {
	var doc map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil && json.Unmarshal(jsonc(data), &doc) != nil {
		return false
	}
	var name string
	return json.Unmarshal(doc["main"], &name) == nil && assetName.MatchString(path.Clean(name))
}

// manifestText replaces invalid UTF-8 in a package.json, as its readers do.
func manifestText(name string, data []byte) []byte {
	if matchBase(name) != "package.json" {
		return data
	}
	return bytes.ToValidUTF8(data, []byte("\ufffd"))
}

// scriptCommand returns the command that a package script runs. pnpm 10, pnpm 11
// and Yarn 1 also run a list, whose entries JavaScript joins with commas.
func scriptCommand(raw json.RawMessage) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) != nil {
		return ""
	}
	var text strings.Builder
	joinScript(&text, value)
	return text.String()
}

func joinScript(text *strings.Builder, value any) {
	switch v := value.(type) {
	case string:
		text.WriteString(v)
	case json.Number:
		text.WriteString(v.String())
	case bool:
		text.WriteString(strconv.FormatBool(v))
	case []any:
		for i, entry := range v {
			if i > 0 {
				text.WriteByte(',')
			}
			joinScript(text, entry)
		}
	}
}

var nodePrefix = regexp.MustCompile(`^node[ \t]+(?:"[^"]+"|'[^']+'|[^;&| \t]+)[ \t]*&&[ \t]*(.+)$`)

func (s *scanner) recordScripts(name string, pkg manifest, base bool) {
	if s.priorScripts == nil {
		return
	}
	s.hooks(name, pkg, base)
	for _, event := range []string{"dev", "build", "start", "test"} {
		command := strings.TrimSpace(scriptCommand(pkg.Scripts[event]))
		if command == "" {
			continue
		}
		key := scriptKey{name, event}
		if base {
			s.priorScripts[key] = sha256.Sum256([]byte(command))
		} else if tail := nodePrefix.FindStringSubmatch(command); tail != nil {
			s.newTails[key] = sha256.Sum256([]byte(strings.TrimSpace(tail[1])))
		}
	}
}

func (s *scanner) readBase(name string, data []byte) {
	data = manifestText(name, data)
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		s.unread(name, "Cannot compare a non-text baseline file.")
		return
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if sourceFile(name) {
		s.sources(name, data, true)
		return
	}
	if matchBase(name) == ".gitignore" {
		s.previous[name], _ = ignoreIndicators(data)
		return
	}
	pkg, ok := packageManifest(name, data)
	if !ok {
		s.unread(name, "Cannot compare an invalid baseline manifest.")
		return
	}
	s.recordScripts(name, pkg, true)
}
