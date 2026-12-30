//go:build linux || darwin || windows

// Package projectscan examines selected project files as data. Rules receive
// the same bytes and relative paths for disk files and committed blobs.
package projectscan

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	configName = regexp.MustCompile(`(?i)^(?:postcss|tailwind|vite|next|nuxt|svelte|eslint|webpack|rollup|astro|babel|prisma|prettier|vitest|jest)\.config\.[cm]?[jt]s$`)
	// A shell command boundary keeps documentation and echo arguments out.
	// This intentionally does not try to interpret an arbitrary shell.
	initCommand  = regexp.MustCompile(`(?:^|[;&|\n])[ \t]*(?:[A-Za-z_][A-Za-z_0-9]*=[^ \t;&|]+[ \t]+)*node[ \t]+["']?(?:\.[/\\])?init["']?(?:$|[ \t;&|\n\r])`)
	assetCommand = regexp.MustCompile(`(?i)(?:^|[;&|\n])[ \t]*(?:node|nodejs|bun|deno)(?:\.exe)?[ \t]+(?:run[ \t]+)?["']?[^\s"';&|]+\.(?:woff2?|ttf|otf|png|jpg|ico)(?:["' \t]|$)`)
	padding      = regexp.MustCompile(`[ \t]{32,}`)
)

func candidate(name string) bool {
	switch path.Base(name) {
	case "package.json", "init", ".gitignore":
		return true
	case "tasks.json":
		return path.Base(path.Dir(name)) == ".vscode"
	}
	return configName.MatchString(path.Base(name)) || fontFile(name) || editorHelper(name)
}

func (s *scanner) inspect(name string, data []byte) {
	s.Files++
	if s.Extended && binaryCandidate(name) {
		s.binary(name, data)
		return
	}
	if fontFile(name) {
		s.font(name, data)
		return
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		s.unread(name, "Expected a UTF-8 text file.")
		return
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	s.sources(name, data, false)
	if s.Extended {
		s.extraRules(name, data)
	}
	if !candidate(name) {
		return
	}
	switch path.Base(name) {
	case ".gitignore":
		s.ignore(name, data)
	case "package.json":
		pkg, ok := readManifest(data)
		if !ok {
			s.unread(name, "Cannot read the package manifest.")
			return
		}
		s.recordScripts(name, pkg, false)
		init, asset := false, false
		for _, raw := range pkg.Scripts {
			var command string
			if json.Unmarshal(raw, &command) != nil {
				continue
			}
			init = init || initCommand.MatchString(command)
			asset = asset || assetCommand.MatchString(command)
		}
		if init {
			s.add(Review, "npm-init", name, 0, "A package script invokes node init. Inspect the local entry point before running scripts.")
		}
		if asset {
			s.add(High, "runtime-asset", name, 0, "A package script invokes a runtime with a font or image path. Inspect the target.")
		}
	case "tasks.json":
		s.tasks(name, data)
	default:
		if editorHelper(name) && editorDelegate.Match(data) {
			s.add(Review, "editor-delegate", name, 0, "An editor helper invokes an extensionless program inside .vscode. Review the caller and target before trusting the workspace.")
		}
		number := 0
		for line := range bytes.Lines(data) {
			number++
			rest := line
			for {
				loc := padding.FindIndex(rest)
				if loc == nil {
					break
				}
				gap := rest[loc[0]:loc[1]]
				tail := bytes.TrimSpace(rest[loc[1]:])
				// Score the visual gap, not total line length or trailing spaces.
				if len(gap)+bytes.Count(gap, []byte{'\t'})*3 >= 160 && len(tail) > 0 &&
					!bytes.HasPrefix(tail, []byte("//")) && !bytes.HasPrefix(tail, []byte("/*")) {
					if path.Base(name) == "init" || editorHelper(name) {
						s.add(Review, "padded-helper", name, number, "Text follows an unusually wide gap in a startup or editor helper. Inspect the full line.")
					} else {
						s.add(High, "padded-config", name, number, "Text follows an unusually wide gap in a build configuration. Inspect the full line.")
					}
					return
				}
				rest = rest[loc[1]:]
			}
		}
	}
}

// VS Code accepts comments and trailing commas. Replace them outside strings
// only, retaining the original byte offsets. No task or variable is evaluated.
func jsonc(src []byte) []byte {
	out := bytes.Clone(src)
	quoted := false
	for i := 0; i < len(out); i++ {
		if quoted && out[i] == '\\' {
			i++
			continue
		}
		if out[i] == '"' {
			quoted = !quoted
			continue
		}
		if quoted || out[i] != '/' || i+1 == len(out) {
			continue
		}
		var end int
		switch out[i+1] {
		case '/':
			n := bytes.IndexByte(out[i:], '\n')
			if n < 0 {
				end = len(out)
			} else {
				end = i + n
			}
		case '*':
			n := bytes.Index(out[i+2:], []byte("*/"))
			if n < 0 {
				return nil
			}
			end = i + 4 + n
		default:
			continue
		}
		for j := i; j < end; j++ {
			out[j] = ' '
		}
		i = end - 1
	}
	quoted = false
	for i := 0; i < len(out); i++ {
		if quoted && out[i] == '\\' {
			i++
			continue
		}
		if out[i] == '"' {
			quoted = !quoted
			continue
		}
		if quoted || out[i] != ',' {
			continue
		}
		after := bytes.TrimLeft(out[i+1:], " \r\n\t")
		if len(after) > 0 && (after[0] == '}' || after[0] == ']') {
			out[i] = ' '
		}
	}
	return out
}

type taskCommand struct {
	Command string            `json:"command"`
	Args    []json.RawMessage `json:"args"`
}

func (c taskCommand) runsAsset() bool {
	parts := []string{c.Command}
	for _, arg := range c.Args {
		var value string
		if json.Unmarshal(arg, &value) != nil {
			var quoted struct {
				Value string `json:"value"`
			}
			if json.Unmarshal(arg, &quoted) != nil {
				return false
			}
			value = quoted.Value
		}
		parts = append(parts, value)
	}
	return assetCommand.MatchString(strings.Join(parts, " "))
}

type task struct {
	taskCommand
	Windows, Linux, OSX taskCommand
	RunOptions          struct {
		RunOn string `json:"runOn"`
	} `json:"runOptions"`
	Hide         bool `json:"hide"`
	Presentation struct {
		Reveal string `json:"reveal"`
	} `json:"presentation"`
}

func (s *scanner) tasks(name string, data []byte) {
	var workspace struct {
		Tasks []task `json:"tasks"`
	}
	raw := bytes.TrimSpace(jsonc(data))
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &workspace) != nil {
		s.unread(name, "Cannot read the VS Code task definitions.")
		return
	}
	auto, hidden, asset := false, false, false
	for _, t := range workspace.Tasks {
		if t.RunOptions.RunOn == "folderOpen" {
			auto = true
			hidden = hidden || t.Hide || t.Presentation.Reveal == "never"
		}
		asset = asset || t.runsAsset()
		for _, override := range []taskCommand{t.Windows, t.Linux, t.OSX} {
			if override.Command == "" && override.Args == nil {
				continue
			}
			if override.Command == "" {
				override.Command = t.Command
			}
			if override.Args == nil {
				override.Args = t.Args
			}
			asset = asset || override.runsAsset()
		}
	}
	if asset {
		s.add(High, "runtime-asset", name, 0, "A task invokes a runtime with a font or image path. Inspect the target.")
	}
	if hidden {
		s.add(Review, "hidden-startup", name, 0, "A hidden or silent task starts on folder open. Review the task and its dependencies.")
	} else if auto {
		s.add(Review, "folder-open", name, 0, "A task starts on folder open. Review it before trusting this workspace.")
	}
}
