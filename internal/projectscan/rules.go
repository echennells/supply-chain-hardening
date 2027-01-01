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
	"unicode"
	"unicode/utf8"
)

var (
	configName = regexp.MustCompile(`(?i)^(?:(?:postcss|tailwind|vite|next|nuxt|svelte|eslint|webpack|rollup|astro|babel|prisma|prettier|vitest|jest|tsup|rspack|playwright|cypress|vue)\.config|\.(?:eslint|prettier|babel|postcss)rc|gulpfile)\.[cm]?[jt]s$`)
	// A shell command boundary keeps documentation and echo arguments out.
	// This intentionally does not try to interpret an arbitrary shell.
	// Node drops slashes and dots after a file name.
	commandStart   = `(?i)(?:^|[;&|(\n])[ \t]*(?:[A-Za-z_][A-Za-z_0-9]*=(?:"[^"]*"|'[^']*'|[^ \t;&|]+)[ \t]+)*(?:(?:/usr/bin/)?env[ \t]+)?(?:sh[ \t]+-c[ \t]+["']?)?(?:/[^ \t;&|]+/)?`
	runtimeOptions = `(?:\.exe)?[ \t]+(?:--?[a-z0-9_-]*(?:=[^ \t;&|]+)?[ \t]+)*`
	initCommand    = regexp.MustCompile(commandStart + `node(?:js)?` + runtimeOptions + `["']?(?:\.[/\\])?init[/.]*["']?(?:$|[ \t;&|)\n\r])`)
	assetCommand   = regexp.MustCompile(commandStart + `(?:node|nodejs|bun|deno)` + runtimeOptions + `(?:run[ \t]+)?["']?[^\s"';&|]+\.(?:woff2?|[to]tf|eot|png|jpe?g|ico|gif|webp|svg|bmp|pdf|mp[34])[/.]*(?:["' \t;&|)\n\r]|$)`)
)

// Match the selection rules portably, including in Git trees. Keep exact
// path identities for reporting and for grouping packages and branches.
// A Mac volume also opens a name in which one character stands for two or three
// letters, and a few letters such as U+017F only fold by way of upper case. An
// HFS+ volume ignores the invisible characters that Git guards ".git" against.
func matchBase(name string) string { return foldName(path.Base(name)) }

func foldName(name string) string {
	return joinedLetters.Replace(strings.Map(func(r rune) rune {
		switch {
		case r >= 0x200c && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x206a && r <= 0x206f, r == 0xfeff:
			return -1
		}
		return unicode.ToLower(unicode.ToUpper(r))
	}, name))
}

var joinedLetters = strings.NewReplacer("\u00df", "ss", "\ufb00", "ff", "\ufb01", "fi", "\ufb02", "fl",
	"\ufb03", "ffi", "\ufb04", "ffl", "\ufb05", "st", "\ufb06", "st")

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

// Plain words after a wide gap can be a trailing comment. Quotes, brackets and
// other line ends cannot be told from code without parsing the language.
var plainComment = regexp.MustCompile(`^(?://[\w \t.,:/-]*|(?:/\*[\w \t.,:-]*\*/[ \t]*)+)\r?\n?$`)

// blank returns the columns of a character that an editor shows as nothing.
func blank(r rune) int {
	switch {
	case r == '\t':
		return 4
	case r == 0x2800, unicode.IsSpace(r), unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point):
		return 1
	}
	return 0
}

// Gaps of a full tab stop or more add up along the line, so that a mark in
// between does not hide the rest. Shorter ones count only when nothing but
// empty block comments joins them, and the inside of such a comment counts too. A comment never ends the check: its marker
// can stand inside a string.
func wideGap(line []byte, comments bool) bool {
	const wide, stop = 160, 8
	total, run := 0, 0
	for len(line) > 0 {
		r, n := utf8.DecodeRune(line)
		if w := blank(r); w > 0 {
			run += w
			line = line[n:]
			continue
		}
		sum := total
		if run >= stop {
			sum += run
		}
		if sum >= wide {
			return !comments || !plainComment.Match(line)
		}
		if skip, columns := emptyComment(line); skip > 0 {
			n = skip
			run += columns
		} else {
			total, run = sum, 0
		}
		line = line[n:]
	}
	return false
}

// emptyComment measures a block comment that shows nothing: its bytes and the
// columns between its marks.
func emptyComment(line []byte) (n, columns int) {
	if !bytes.HasPrefix(line, []byte("/*")) {
		return 0, 0
	}
	for n = 2; n < len(line); {
		if bytes.HasPrefix(line[n:], []byte("*/")) {
			return n + 2, columns
		}
		r, size := utf8.DecodeRune(line[n:])
		w := blank(r)
		if w == 0 {
			break
		}
		columns += w
		n += size
	}
	return 0, 0
}

func candidate(name string) bool {
	if startupHelper(name) {
		return true
	}
	switch matchBase(name) {
	case "package.json", ".gitignore":
		return true
	case "tasks.json", "settings.json":
		return matchBase(path.Dir(name)) == ".vscode"
	}
	return workspaceFile(name) || configName.MatchString(matchBase(name)) || fontFile(name) || editorHelper(name)
}

func workspaceFile(name string) bool { return strings.HasSuffix(matchBase(name), ".code-workspace") }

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
	data = manifestText(name, data)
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
	if workspaceFile(name) {
		s.editorSettings(name, data)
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
			command := scriptCommand(raw)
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
		doc, ok := object(jsonc(data))
		if !ok || !s.tasks(name, doc) {
			s.unread(name, unclearTasks)
		}
	case "settings.json":
		s.editorSettings(name, data)
	default:
		if editorHelper(name) && editorDelegate.Match(data) {
			s.add(Review, "editor-delegate", name, 0, "An editor helper invokes an extensionless program inside .vscode. Review the caller and target before trusting the workspace.")
		}
		number := 0
		for line := range bytes.Lines(data) {
			number++
			if wideGap(line, configName.MatchString(matchBase(name))) {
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
// A line comment ends at CR or LF. VS Code also ends it at U+2028 and U+2029,
// and other readers of the same files do not, so refuse those two.
func jsonc(src []byte) []byte {
	out := bytes.Clone(src)
	if mark := []byte("\ufeff"); bytes.HasPrefix(out, mark) {
		copy(out, bytes.Repeat([]byte(" "), len(mark)))
	}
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
			n := bytes.IndexAny(out[i:], "\r\n")
			if n < 0 {
				end = len(out)
			} else {
				end = i + n
			}
			if bytes.ContainsAny(out[i:end], "\u2028\u2029") {
				return nil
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
	// Version 0.1.0 adds the arguments of a platform to the general ones.
	// Later versions replace them.
	adds bool
	// An empty command stands where another one could be inherited.
	cleared bool
}

func taskParts(obj fields, defaults taskCommand) (taskCommand, bool) {
	c := defaults
	if raw, ok := obj["command"]; ok {
		command, ok := commandPart(raw)
		if !ok {
			return c, false
		}
		c.cleared = command == ""
		if !c.cleared {
			c.command = command
		}
	}
	if raw, ok := obj["args"]; ok {
		var args []json.RawMessage
		if absent(raw) || json.Unmarshal(raw, &args) != nil {
			return c, false
		}
		c.args = make([]string, 0, len(args))
		if c.adds {
			c.args = append(c.args, defaults.args...)
		}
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

func (c taskCommand) line() string {
	return strings.TrimSpace(c.command + " " + strings.Join(c.args, " "))
}

// lines returns every command line that VS Code could build from a task. The
// version, suppressTaskName and empty values decide which one it runs.
func (c taskCommand) lines(shared []string, names ...string) []string {
	out := []string{c.line()}
	args := strings.Join(c.args, " ")
	if c.cleared {
		out = append(out, args)
	}
	if c.command != "" {
		return out
	}
	for _, line := range shared {
		out = append(out, line+" "+args)
		for _, name := range names {
			if name != "" {
				out = append(out, line+" "+name+" "+args)
			}
		}
	}
	return out
}

const unclearTasks = "Cannot unambiguously read the VS Code task definitions."

// The keys that VS Code reads below "tasks". Others belong to extensions.
const taskKeys = `(?:_?runner|args|command|declares|echoCommand|group|inputs|isBackground|isShellCommand|isWatching|linux|options|osx|` +
	`presentation|problemMatcher|promptOnClose|showOutput|suppressTaskName|taskSelector|tasks|terminal|type|version|windows|__proto__)`

// VS Code splits a key at its dots. Copying "__proto__" sets inherited values.
var dottedTasks = regexp.MustCompile(`^(?:tasks\.` + taskKeys + `(?:\.|$)|__proto__\.)`)

// VS Code also takes tasks from its settings and from a workspace file. It
// keeps what it can read of a damaged file, so such a file is always unread.
func (s *scanner) editorSettings(name string, data []byte) {
	text := jsonc(data)
	if text != nil && len(bytes.TrimSpace(text)) == 0 {
		return
	}
	settings, ok := object(text)
	certain := true
	if ok && workspaceFile(name) {
		if raw := settings["tasks"]; populated(raw) {
			tasks, valid := object(raw)
			certain = valid && s.tasks(name, tasks)
		}
		settings, ok = settings.child("settings")
	}
	certain = certain && ok
	// It merges task settings with tasks.json, so one file does not show what
	// runs. Report what is here and never call it complete.
	if raw := settings["tasks"]; populated(raw) {
		if tasks, valid := object(raw); valid {
			s.tasks(name, tasks)
		}
		certain = false
	}
	for key := range settings {
		certain = certain && !dottedTasks.MatchString(key)
	}
	if !certain {
		s.unread(name, unclearTasks)
	}
}

// taskScope holds what a task file sets for one platform beside its tasks.
type taskScope struct {
	taskCommand
	reveal string
	shell  bool
}

var taskPlatforms = []string{"", "windows", "linux", "osx"}

// platformTasks returns the shared values and all tasks. It also tells whether
// a selector changes the names in a way that is not followed here.
func (s *scanner) platformTasks(doc fields) (scopes map[string]taskScope, tasks []json.RawMessage, selector, ok bool) {
	var version string
	_ = json.Unmarshal(doc["version"], &version)
	scopes = map[string]taskScope{"": {taskCommand: taskCommand{adds: version == "0.1.0"}}}
	for _, platform := range taskPlatforms {
		section, ok := doc, true
		if platform != "" {
			section, ok = doc.child(platform)
		}
		var list []json.RawMessage
		scope := scopes[""]
		command, cok := taskParts(section, scope.taskCommand)
		shell, sok := s.ownShell(section)
		presentation, pok := section.child("presentation")
		if !ok || !cok || !sok || !pok || !section.get("tasks", &list) || !presentation.get("reveal", &scope.reveal) {
			return nil, nil, false, false
		}
		selector = selector || !absent(section["taskSelector"])
		scope.taskCommand, scope.shell = command, scope.shell || shell
		scopes[platform] = scope
		tasks = append(tasks, list...)
		if command.command != "" || command.cleared {
			// Without any task VS Code offers this command itself.
			tasks = append(tasks, json.RawMessage("{}"))
		}
	}
	return scopes, tasks, selector, true
}

func (s *scanner) ownShell(section fields) (bool, bool) {
	if !s.Extended {
		return false, true
	}
	options, ok := section.child("options")
	shell, sok := options.child("shell")
	return populated(shell["executable"]), ok && sok
}

// Every task repeats a shared command. Bound the text built from one file.
const maxTaskText = 1 << 20

// tasks reads one set of definitions. It returns false when VS Code could read
// them in another way than this does.
func (s *scanner) tasks(name string, doc fields) bool {
	scopes, tasks, selector, ok := s.platformTasks(doc)
	if !ok {
		return false
	}
	certain := !selector
	for key := range doc {
		certain = certain && !strings.Contains(key, ".")
	}
	shared := make(map[string][]string)
	for platform, scope := range scopes {
		if scope.command != "" || scope.cleared {
			shared[platform] = scope.lines(nil)
		}
	}
	text := 0
	seen := make(map[string]bool)
	var auto, hidden, asset, pipe, shell, near bool
	for _, raw := range tasks {
		if text > maxTaskText {
			break
		}
		t, ok := object(raw)
		run, rok := t.child("runOptions")
		presentation, pok := t.child("presentation")
		var runOn, reveal, label, taskName string
		var hide bool
		base, bok := taskParts(t, taskCommand{adds: scopes[""].adds})
		if !ok || !rok || !pok || !bok || !run.get("runOn", &runOn) || !presentation.get("reveal", &reveal) || !t.get("hide", &hide) ||
			!t.get("taskName", &taskName) || !t.get("label", &label) {
			return false
		}
		// VS Code ignores case and has more than one automatic trigger.
		starts := runOn != "" && !strings.EqualFold(runOn, "default")
		auto = auto || starts
		for _, platform := range taskPlatforms {
			section, c, scope := t, base, scopes[platform]
			if platform != "" {
				section, ok = t.child(platform)
				if !ok {
					return false
				}
				c, ok = taskParts(section, base)
				if !ok {
					return false
				}
			}
			own, ok := s.ownShell(section)
			if !ok {
				return false
			}
			shell = shell || own || scope.shell
			if starts {
				quiet := strings.EqualFold(reveal, "never") || reveal == "" && strings.EqualFold(scope.reveal, "never")
				hidden = hidden || hide || quiet
			}
			for _, line := range c.lines(shared[platform], label, taskName) {
				if text += len(line); text > maxTaskText {
					break
				}
				if seen[line] {
					continue
				}
				seen[line] = true
				asset = asset || assetCommand.MatchString(line)
				if s.Extended {
					pipe = pipe || pipeInterpreter.MatchString(line)
					near = near || nearbyCalls([]byte(line)) != 0
				}
			}
		}
	}
	if text > maxTaskText {
		s.unread(name, "The task commands are too long to check.")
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
	return certain
}
