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
	configName = regexp.MustCompile(`(?i)^(?:(?:postcss|tailwind|vite|next|nuxt|svelte|eslint|webpack|rollup|astro|babel|prisma|prettier|vitest|jest|tsup|rspack|playwright|cypress|vue)\.config|\.(?:eslint|prettier|babel|postcss)rc|gulpfile)\.[cm]?[jt]s$`)
	// A shell command boundary keeps documentation and echo arguments out.
	// This intentionally does not try to interpret an arbitrary shell.
	commandStart   = `(?i)(?:^|[;&|(\n])[ \t]*(?:[A-Za-z_][A-Za-z_0-9]*=(?:"[^"]*"|'[^']*'|[^ \t;&|]+)[ \t]+)*(?:(?:/usr/bin/)?env[ \t]+)?(?:sh[ \t]+-c[ \t]+["'])?(?:/[^ \t;&|]+/)?`
	runtimeOptions = `(?:\.exe)?[ \t]+(?:--?[a-z0-9_-]*(?:=[^ \t;&|]+)?[ \t]+)*`
	initCommand    = regexp.MustCompile(commandStart + `node(?:js)?` + runtimeOptions + `["']?(?:\.[/\\])?init["']?(?:$|[ \t;&|)\n\r])`)
	assetCommand   = regexp.MustCompile(commandStart + `(?:node|nodejs|bun|deno)` + runtimeOptions + `(?:run[ \t]+)?["']?[^\s"';&|]+\.(?:woff2?|[to]tf|eot|png|jpe?g|ico|gif|webp|svg|bmp|pdf|mp[34])(?:["' \t;&|)\n\r]|$)`)
)

// Match the selection rules portably, including in Git trees. Keep exact
// path identities for reporting and for grouping packages and branches.
func matchBase(name string) string { return strings.ToLower(path.Base(name)) }

func initEntry(name string) bool {
	if matchBase(path.Dir(name)) != "init" {
		return false
	}
	switch matchBase(name) {
	case "index.js", "index.cjs", "index.mjs", "index.json", "index.node", "package.json":
		return true
	}
	return false
}

func startupHelper(name string) bool {
	return matchBase(name) == "init" || (initEntry(name) && strings.HasSuffix(matchBase(name), "js"))
}

// Count display gaps in a single pass, including split runs. A block
// comment can end before the rest of the line. Don't exempt the whole tail.
func wideGap(line []byte) bool {
	columns := 0
	for len(line) > 0 {
		r, n := utf8.DecodeRune(line)
		switch {
		case r == '\t':
			columns += 4
		case r == ' ' || r == '\v' || r == '\f' || r == '\r' || r == '\n' || r == 0xa0 || r == 0x1680 ||
			(r >= 0x2000 && r <= 0x200a) || r == 0x202f || r == 0x205f || r == 0x3000 || r == 0xfeff:
			columns++
		case columns > 0 && bytes.HasPrefix(line, []byte("/*")):
			end := bytes.Index(line[2:], []byte("*/"))
			if end < 0 {
				return false
			}
			n = end + 4
			if len(bytes.TrimSpace(line[2:end+2])) != 0 && columns < 160 {
				columns = 0
			}
		case columns >= 160:
			return !bytes.HasPrefix(line, []byte("//"))
		default:
			columns = 0
		}
		line = line[n:]
	}
	return false
}

func candidate(name string) bool {
	if startupHelper(name) {
		return true
	}
	switch matchBase(name) {
	case "package.json", ".gitignore":
		return true
	case "tasks.json":
		return matchBase(path.Dir(name)) == ".vscode"
	}
	return configName.MatchString(matchBase(name)) || fontFile(name) || editorHelper(name)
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
	if s.Extended && matchBase(name) != "package.json" {
		s.extraRules(name, data)
	}
	if !candidate(name) {
		return
	}
	switch matchBase(name) {
	case ".gitignore":
		s.ignore(name, data)
	case "package.json":
		pkg, ok := readManifest(data)
		if !ok {
			s.unread(name, "Cannot read the package manifest.")
			return
		}
		s.recordScripts(name, pkg, false)
		if s.Extended {
			s.scriptPipelines(name, pkg)
		}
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
			if wideGap(line) {
				if startupHelper(name) || editorHelper(name) {
					s.add(Review, "padded-helper", name, number, "Text follows an unusually wide gap in a startup or editor helper. Inspect the full line.")
				} else {
					s.add(High, "padded-config", name, number, "Text follows an unusually wide gap in a build configuration. Inspect the full line.")
				}
				return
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
	command string
	args    []string
}

func taskParts(obj fields, defaults taskCommand) (taskCommand, bool) {
	c := defaults
	if raw, ok := obj["command"]; ok {
		c.command, ok = commandPart(raw)
		if !ok {
			return c, false
		}
	}
	if raw, ok := obj["args"]; ok {
		var args []json.RawMessage
		if json.Unmarshal(raw, &args) != nil {
			return c, false
		}
		c.args = make([]string, 0, len(args))
		for _, arg := range args {
			v, ok := commandPart(arg)
			if !ok {
				return c, false
			}
			c.args = append(c.args, v)
		}
	}
	return c, true
}

func (s *scanner) tasks(name string, data []byte) {
	doc, ok := object(jsonc(data))
	var tasks []json.RawMessage
	invalid := func() { s.unread(name, "Cannot unambiguously read the VS Code task definitions.") }
	if !ok || !doc.get("tasks", &tasks) {
		invalid()
		return
	}
	var auto, hidden, asset, pipe, shell, near bool
	for _, raw := range tasks {
		t, ok := object(raw)
		run, rok := t.child("runOptions")
		presentation, pok := t.child("presentation")
		var runOn, reveal string
		var hide bool
		base, bok := taskParts(t, taskCommand{})
		if !ok || !rok || !pok || !bok || !run.get("runOn", &runOn) || !presentation.get("reveal", &reveal) || !t.get("hide", &hide) {
			invalid()
			return
		}
		if runOn == "folderOpen" {
			auto = true
			hidden = hidden || hide || reveal == "never"
		}
		for _, platform := range []string{"", "windows", "linux", "osx"} {
			section, c := t, base
			if platform != "" {
				section, ok = t.child(platform)
				if !ok {
					invalid()
					return
				}
				if section == nil {
					continue
				}
				c, ok = taskParts(section, base)
				if !ok {
					invalid()
					return
				}
			}
			line := strings.TrimSpace(c.command + " " + strings.Join(c.args, " "))
			asset = asset || assetCommand.MatchString(line)
			if s.Extended {
				pipe = pipe || pipeInterpreter.MatchString(line)
				near = near || nearbyCalls([]byte(line)) != 0
				options, ok := section.child("options")
				override, sok := options.child("shell")
				if !ok || !sok {
					invalid()
					return
				}
				shell = shell || populated(override["executable"])
			}
		}
	}
	if shell {
		s.add(Review, "tool-override", name, 0, "A workspace task selects its own shell. Review the executable.")
	}
	if pipe {
		s.pipe(name, 0)
	} else if near {
		s.add(Review, "network-and-process", name, 0, "An editor task includes both network and process operations. Review the task.")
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
