//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Compare hashes of selected source declarations and lifecycle hooks. No URL,
// command, credential, token or other raw configuration leaves the scanner.
var sourceSetting = regexp.MustCompile(`(?i)^(?:(?:@[^: ]+:)?registry|npmRegistryServer|url|index|replace-with|git)[ \t]*[:=]|^replace[ \t]+.*=>|^(?:--(?:extra-)?index-url|--find-links|--requirement|-i|-f|-r|index-url)[ =]|^toolchain[ \t]+|^git\+https?://|^[^#\s]+\s+@\s+(?:git\+)?https?://`)

func requirements(base string) bool {
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

func sourceFile(name string) bool {
	switch matchBase(name) {
	case ".npmrc", ".yarnrc.yml", ".gitmodules", "go.mod", "pyproject.toml":
		return true
	case "config", "config.toml":
		return matchBase(path.Dir(name)) == ".cargo"
	}
	return requirements(matchBase(name))
}

func (s *scanner) change(name, event string, digest [32]byte, base bool) {
	key := scriptKey{name, event}
	if base {
		s.priorScripts[key] = digest
		return
	}
	s.changes[key] = digest
}

func (s *scanner) sources(name string, data []byte, base bool) {
	if !s.Extended || s.priorScripts == nil || !sourceFile(name) {
		return
	}
	h := sha256.New()
	found := false
	inReplace := false
	for raw := range bytes.Lines(data) {
		line := bytes.TrimSpace(raw)
		if matchBase(name) == "go.mod" {
			if strings.Join(strings.Fields(string(line)), "") == "replace(" {
				inReplace = true
				continue
			}
			if string(line) == ")" {
				inReplace = false
				continue
			}
		}
		if sourceSetting.Match(line) || inReplace && bytes.Contains(line, []byte("=>")) && !bytes.HasPrefix(line, []byte("//")) {
			h.Write(line)
			h.Write([]byte{'\n'})
			found = true
		}
	}
	if found {
		s.change(name, "sources", [32]byte(h.Sum(nil)), base)
	}
}

func (s *scanner) hooks(name string, pkg manifest, base bool) {
	if !s.Extended || s.priorScripts == nil {
		return
	}
	for _, event := range []string{"preinstall", "install", "postinstall", "prepare", "predev", "prestart", "prebuild", "pretest", "preprepare", "postprepare", "prepublishOnly", "prepack", "postpack", "dependencies", "postdev", "poststart", "postbuild", "posttest"} {
		raw, ok := pkg.Scripts[event]
		if !ok {
			continue
		}
		var command string
		if json.Unmarshal(raw, &command) == nil && strings.TrimSpace(command) != "" {
			s.change(name, event, sha256.Sum256([]byte(strings.TrimSpace(command))), base)
		}
	}
}

func (s *scanner) reviewChanges() {
	for key, hash := range s.changes {
		if old, ok := s.priorScripts[key]; ok && old == hash {
			continue
		}
		if key.event == "sources" {
			s.add(Review, "source-change", key.file, 0, "Dependency source settings were added or edited relative to the baseline. Confirm the intended origin.")
		} else {
			s.add(Review, "hook-change", key.file, 0, "The npm "+key.event+" hook is new or edited relative to the baseline. Inspect the command before use.")
		}
	}
}
