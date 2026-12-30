//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Extended rules report review items only. They identify execution surfaces,
// not intent. No project's parser, interpreter or package manager is invoked.
func binaryCandidate(name string) bool {
	switch path.Base(path.Dir(name)) {
	case ".vscode", ".cursor", ".claude", ".devcontainer", ".cargo", ".husky", "scripts", "hooks", "bin":
	default:
		return false
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".dll", ".exe", ".dylib", ".so", ".node":
		return true
	}
	return false
}

func extraCandidate(name string) bool {
	b, parent := path.Base(name), path.Base(path.Dir(name))
	switch b {
	case "Makefile", "GNUmakefile", "Dockerfile", "setup.py", "sitecustomize.py", "usercustomize.py", "conftest.py",
		"Gemfile", "Rakefile", "composer.json", "build.rs", "generate.go", "main.go", ".envrc", ".npmrc", ".yarnrc.yml",
		".gitmodules", ".mcp.json", ".devcontainer.json", "pnpmfile.cjs", ".pnpmfile.cjs":
		return true
	case "mcp.json":
		return parent == ".cursor" || parent == ".vscode"
	case "settings.json", "settings.local.json":
		return parent == ".claude"
	case "config", "config.toml":
		return parent == ".cargo"
	case "devcontainer.json":
		return strings.Contains("/"+name, "/.devcontainer/")
	}
	return binaryCandidate(name) || strings.HasSuffix(b, ".gemspec")
}

func (s *scanner) binary(name string, data []byte) {
	// Limit the noisy binary signal to tool and workspace directories.
	if len(data) < 4 {
		return
	}
	if string(data[:2]) == "MZ" || string(data[:4]) == "\x7fELF" || string(data[:4]) == "\xcf\xfa\xed\xfe" || string(data[:4]) == "\xfe\xed\xfa\xcf" {
		s.add(Review, "native-helper", name, 0, "A native binary is present in a tool or automation directory. Verify its provenance.")
	}
}

var (
	pipeInterpreter = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\r\n]+\|[ \t]*(?:/bin/)?(?:sh|bash|zsh|python3?|node)\b`)
	networkRead     = regexp.MustCompile(`(?i)\b(?:fetch\s*\(|requests\.(?:get|post)\s*\(|urlopen\s*\(|curl\b|wget\b|open-uri\b|net/http\b|reqwest::)`)
	processLaunch   = regexp.MustCompile(`(?i)\b(?:child_process|eval\s*\(|exec\s*\(|subprocess\.|os\.system\s*\(|system\s*\(|command::new\s*\(|exec\.command\s*\(|shell_exec\s*\(|io\.popen\s*\()`)
	runnerSetting   = regexp.MustCompile(`(?i)^(?:script-shell|yarn-path|yarnPath|rustc-wrapper|rustc-workspace-wrapper|runner)\s*[:=]\s*[^#\s]`)
	authDisabled    = regexp.MustCompile(`(?i)^(?:strict-ssl|enableStrictSsl)\s*[:=]\s*false\b`)
	insecureSource  = regexp.MustCompile(`(?i)^(?:(?:@[^: ]+:)?registry|npmRegistryServer|url|index)\s*[:=]\s*["']?(?:http://|file:|ext::)`)
	remoteGenerator = regexp.MustCompile(`^//go:generate\s+.*(?:https?://|\bgo\s+run\s+[^\s]+@[^\s]+)`)
)

func (s *scanner) extraRules(name string, data []byte) {
	b := path.Base(name)
	switch b {
	case "devcontainer.json", ".devcontainer.json", "settings.json", "settings.local.json", "mcp.json", ".mcp.json":
		if extraCandidate(name) {
			s.workspace(name, data)
		}
		return
	case ".npmrc", ".yarnrc.yml", "config.toml", "config", ".gitmodules":
		s.configLines(name, data)
		return
	case "package.json", "composer.json":
		var doc struct{ Scripts map[string]json.RawMessage }
		if json.Unmarshal(data, &doc) != nil {
			if b == "composer.json" {
				s.unread(name, "Cannot inspect Composer scripts.")
			}
			return
		}
		for _, entry := range doc.Scripts {
			var lines []string
			var single string
			if json.Unmarshal(entry, &single) == nil {
				lines = []string{single}
			} else if json.Unmarshal(entry, &lines) != nil {
				continue
			}
			for _, line := range lines {
				if pipeInterpreter.MatchString(line) {
					s.pipe(name, 0)
					return
				}
			}
		}
		return
	case "sitecustomize.py", "usercustomize.py":
		if len(bytes.TrimSpace(data)) > 0 {
			s.add(Review, "python-startup", name, 0, "Python can import this module during startup if its directory is on the import path. Review it before using that environment.")
		}
	case "main.go", "generate.go":
		for i, raw := range bytes.Split(data, []byte{'\n'}) {
			if remoteGenerator.Match(bytes.TrimSpace(raw)) {
				s.add(Review, "external-generator", name, i+1, "A Go generation directive references an external source. Inspect it before running generation.")
				break
			}
		}
		return
	case "go.mod", "pyproject.toml", ".gitignore", "tasks.json":
		return
	}
	if requirements(b) {
		return
	}
	if loc := pipeInterpreter.FindIndex(data); loc != nil {
		s.pipe(name, 1+bytes.Count(data[:loc[0]], []byte{'\n'}))
		return
	}
	// Co-occurrence is intentionally lower confidence. It does not establish
	// data flow and is excluded from ordinary verification and exec.
	if near := nearbyCalls(data); near > 0 {
		s.add(Review, "network-and-process", name, near, "A selected build or startup file contains nearby network and process indicators. Review their relationship.")
	}
}

func (s *scanner) pipe(name string, line int) {
	s.add(Review, "download-pipeline", name, line, "A download appears to feed an interpreter. Check the source and content verification.")
}

func (s *scanner) configLines(name string, data []byte) {
	n := 0
	for raw := range bytes.Lines(data) {
		n++
		line := bytes.TrimSpace(raw)
		switch {
		case runnerSetting.Match(line):
			s.add(Review, "tool-override", name, n, "A project setting selects an executable for a tool. Inspect the path before use.")
		case authDisabled.Match(line):
			s.add(Review, "tls-disabled", name, n, "A project setting appears to disable certificate checking. Review the effective tool configuration.")
		case insecureSource.Match(line):
			s.add(Review, "source-transport", name, n, "A dependency or submodule setting uses a local, external-helper or plain HTTP source. Verify the transport and origin.")
		}
	}
}

func (s *scanner) workspace(name string, data []byte) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(jsonc(data), &obj) != nil || obj == nil {
		s.unread(name, "Cannot parse selected workspace settings.")
		return
	}
	switch path.Base(name) {
	case "devcontainer.json", ".devcontainer.json":
		if raw, ok := obj["initializeCommand"]; ok && populated(raw) {
			s.add(Review, "container-host-init", name, 0, "A development container requests initialization on the host. Review the command outside the workspace.")
		}
	case "settings.json", "settings.local.json":
		if raw, ok := obj["hooks"]; ok && populated(raw) {
			s.add(Review, "agent-hooks", name, 0, "Project settings specify agent hooks. Inspect the triggers and actions before granting trust.")
		}
	default:
		for _, key := range []string{"servers", "mcpServers"} {
			raw, ok := obj[key]
			if !ok {
				continue
			}
			var servers map[string]struct{ Command string }
			if json.Unmarshal(raw, &servers) != nil {
				s.unread(name, "Cannot parse local tool server definitions.")
				continue
			}
			for _, entry := range servers {
				if strings.TrimSpace(entry.Command) != "" {
					s.add(Review, "workspace-server", name, 0, "The project defines a local tool server command. Review the executable and arguments before enabling it.")
					return
				}
			}
		}
	}
}

func populated(raw []byte) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return false
}

func nearbyCalls(data []byte) int {
	if !networkRead.Match(data) || !processLaunch.Match(data) {
		return 0
	}
	line, net, launch := 0, -10, -10
	for raw := range bytes.Lines(data) {
		line++
		trim := bytes.TrimSpace(raw)
		if bytes.HasPrefix(trim, []byte("#")) || bytes.HasPrefix(trim, []byte("//")) {
			continue
		}
		if networkRead.Match(trim) {
			net = line
		}
		if processLaunch.Match(trim) {
			launch = line
		}
		if line-net <= 4 && line-launch <= 4 {
			return line
		}
	}
	return 0
}
