//go:build linux || darwin || windows

// Package projectscan examines selected project files as data. Rules receive
// the same bytes and relative paths for disk files and committed blobs.
package projectscan

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	configName = regexp.MustCompile(`(?i)^(?:(?:postcss|tailwind|vite|next|nuxt|svelte|eslint|webpack|rollup|astro|babel|prisma|prettier|vitest|jest|tsup|rspack|playwright|cypress|vue)\.config|\.(?:eslint|prettier|babel|postcss)rc|gulpfile)\.[cm]?[jt]s$`)
)

// Match the selection rules portably, including in Git trees. Keep exact
// path identities for reporting and for grouping packages and branches.
func matchBase(name string) string { return fold(path.Base(name)) }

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
	case r == 0x2800, unicode.IsSpace(r), ignorable(r), unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point):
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
	case "package.json", "package.json5", "package.yaml", ".gitignore":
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
	if s.Extended {
		s.sourceRules(name, data)
	}
	if s.Extended && !manifestFile(name) {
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
	case "package.json", "package.json5", "package.yaml":
		pkg, ok := packageManifest(name, data)
		if !ok {
			s.unread(name, "Cannot read the package manifest.")
			return
		}
		s.recordScripts(name, pkg, false)
		if s.Extended {
			s.scriptPipelines(name, pkg)
			if matchBase(name) == "package.json" {
				s.addresses(name, data)
			}
		}
		init, asset, folder, foreign, far := false, false, false, false, false
		for _, raw := range pkg.Scripts {
			command := scriptCommand(raw)
			t := startsHidden(command)
			init, asset, folder = init || t.init, asset || t.asset || t.opens, folder || t.folder
			foreign = foreign || s.Extended && t.foreign
			far = far || s.Extended && strings.Contains(command, "\t") && hasFarText(command)
		}
		asset = asset || folder && mainAsset(data)
		if init {
			s.add(Review, "npm-init", name, 0, "A package script invokes node init. Inspect the local entry point before running scripts.")
		}
		if asset {
			s.add(High, "runtime-asset", name, 0, "A package script invokes a runtime with a font or image path. Inspect the target.")
		} else if foreign {
			s.add(Review, "runtime-asset", name, 0, "A package script starts a file with an ending that is not one of a script. Inspect the target.")
		}
		if far {
			s.add(High, "padded-source", name, 0, farDetail)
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

// quoted keeps every argument together, as a task without a shell passes it on.
func (c taskCommand) quoted() (string, bool) {
	if !slices.ContainsFunc(c.args, func(a string) bool { return strings.ContainsAny(a, " \t\n;&|<>()") }) {
		return "", false
	}
	line := c.command
	for _, a := range c.args {
		line += " '" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return line, true
}

// lines returns every command line that VS Code could build from a task. The
// version, suppressTaskName and empty values decide which one it runs.
func (c taskCommand) lines(shared []string, names ...string) []string {
	out := []string{c.line()}
	if line, ok := c.quoted(); ok {
		out = append(out, line)
	}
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
	if !ok && !bytes.Contains(data, []byte("task")) && !bytes.Contains(data, []byte("terminal")) && bytes.IndexByte(data, '\\') < 0 {
		return // nothing here can name a task or a terminal
	}
	certain := true
	defer func() { s.terminal(name, settings) }()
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
	if s.Extended {
		tasks, trust := string(settings["task.allowAutomaticTasks"]), string(settings["security.workspace.trust.enabled"])
		if tasks != "" && tasks != `"off"` && tasks != "false" || trust == "false" {
			s.add(Review, "editor-trust", name, 0, "The project asks the editor to start tasks by itself or to trust every folder. VS Code takes neither from a project today, other editors may.")
		}
	}
	if !certain {
		s.unread(name, unclearTasks)
	}
}

// taskScope holds what a task file sets for one platform beside its tasks.
type taskScope struct {
	taskCommand
	reveal string
	shells []taskCommand
	env    []string
}

// shellLines returns what starts when a task runs in a shell of its own. VS Code
// takes a missing program or missing arguments from the more general setting, and
// arguments alone go to the shell of the user. It stops when the lines need more
// than the given number of bytes.
func shellLines(shells []taskCommand, lines []string, room int) (out []string, complete bool) {
	var programs []string
	options := [][]string{nil}
	for _, c := range shells {
		if c.command != "" && !slices.Contains(programs, c.command) {
			programs = append(programs, c.command)
		}
		if len(c.args) > 0 {
			options = append(options, c.args)
		}
	}
	if len(programs) == 0 && len(options) > 1 {
		programs = []string{"sh", "cmd", "pwsh"}
	}
	for _, program := range programs {
		for _, args := range options {
			c := taskCommand{command: program, args: args}
			size := len(program)
			for _, a := range args {
				size += len(a) + 3
			}
			room -= 2 * size
			for _, line := range lines {
				room -= size + len(line)
			}
			if room < 0 {
				return out, false
			}
			for _, line := range lines {
				out = append(out, c.line()+" "+line)
			}
			if line, ok := c.quoted(); ok {
				out = append(out, line)
			}
		}
	}
	return out, true
}

// loadingLines returns the variables of a task or a terminal that make a program
// load a file, written as a shell does.
func loadingLines(env fields) (out []string) {
	for key, raw := range env {
		var value string
		if (slices.Contains(loadingEnv, strings.ToUpper(key)) || key == "ENV") && json.Unmarshal(raw, &value) == nil && value != "" {
			out = append(out, strings.ToUpper(key)+"='"+strings.ReplaceAll(value, "'", `'\''`)+"'")
		}
	}
	return out
}

var taskPlatforms = []string{"", "windows", "linux", "osx"}

// platformTasks returns the shared values and all tasks. It also tells whether
// something changes them in a way that is not followed here, such as a selector.
func (s *scanner) platformTasks(doc fields) (scopes map[string]taskScope, tasks []json.RawMessage, unclear, ok bool) {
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
		shell, env, clear := taskOptions(section)
		presentation, pok := section.child("presentation")
		if !ok || !cok || !pok || !section.get("tasks", &list) || !presentation.get("reveal", &scope.reveal) {
			return nil, nil, false, false
		}
		unclear = unclear || !clear || !absent(section["taskSelector"])
		scope.taskCommand, scope.shells = command, append(slices.Clone(scope.shells), shell...)
		scope.env = append(slices.Clone(scope.env), env...)
		scopes[platform] = scope
		tasks = append(tasks, list...)
		if command.command != "" || command.cleared {
			// Without any task VS Code offers this command itself.
			tasks = append(tasks, json.RawMessage("{}"))
		}
	}
	return scopes, tasks, unclear, true
}

// dependsOn gives the labels of the tasks that VS Code starts before this one.
func dependsOn(raw json.RawMessage) (labels []string) {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		list = []json.RawMessage{raw}
	}
	for _, one := range list {
		var label string
		if json.Unmarshal(one, &label) != nil {
			if of, ok := object(one); ok {
				_ = json.Unmarshal(of["task"], &label)
			}
		}
		if label != "" {
			labels = append(labels, label)
		}
	}
	return labels
}

type step struct {
	label, id     string
	starts, loads bool // by itself when the folder opens; something from another machine
	needs         []string
}

// loadsByItself looks for a task that downloads among those that start by
// themselves and those that they need.
func loadsByItself(steps []step) bool {
	named := make(map[string][]step)
	var next []step
	for _, one := range steps {
		if one.starts {
			next = append(next, one)
		}
		named[one.label] = append(named[one.label], one)
		if one.id != "" && one.id != one.label {
			named[one.id] = append(named[one.id], one)
		}
	}
	for len(next) > 0 {
		one := next[len(next)-1]
		next = next[:len(next)-1]
		if one.loads {
			return true
		}
		for _, label := range one.needs {
			next = append(next, named[label]...)
			delete(named, label) // each one once
		}
	}
	return false
}

// taskOptions returns the shell that a section sets, if any, and its variables
// that make a program load a file. VS Code ignores a value of another type, so
// that is no reason to stop. It is not clear which of two equal keys counts.
func taskOptions(section fields) (shells []taskCommand, env []string, clear bool) {
	nested := func(m fields, key string) fields {
		if absent(m[key]) || m[key][0] != '{' {
			return nil
		}
		v, ok := object(m[key])
		clear = clear && ok
		return v
	}
	clear = true
	options := nested(section, "options")
	env = loadingLines(nested(options, "env"))
	shell := nested(options, "shell")
	c := taskCommand{args: texts(shell["args"])}
	if program := texts(shell["executable"]); len(program) > 0 {
		c.command = program[0]
	}
	if c.command != "" || len(c.args) > 0 {
		shells = []taskCommand{c}
	}
	return shells, env, clear
}

// texts reads a text or the texts in a list, and nothing from other values.
func texts(raw json.RawMessage) (out []string) {
	var one string
	if absent(raw) {
		return nil
	}
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	for _, v := range list {
		if text, ok := commandPart(v); ok {
			out = append(out, text)
		}
	}
	return out
}

// Every task repeats a shared command, and every shell all of them. Bound the
// text built from one file, and the different lines to check in it.
const (
	maxTaskText  = 1 << 20
	maxBuiltText = 16 << 20
)

// documentPath is a command that consists of the path of a PDF file.
var documentPath = regexp.MustCompile(`(?i)^["']?(?:\$\{[a-z]+\})?[^ \t\r\n;&|()<>$"'\x60]+\.pdf["']?$`)

// tasks reads one set of definitions. It returns false when VS Code could read
// them in another way than this does.
func (s *scanner) tasks(name string, doc fields) bool {
	scopes, tasks, unclear, ok := s.platformTasks(doc)
	if !ok {
		return false
	}
	certain := !unclear
	for key := range doc {
		certain = certain && !strings.Contains(key, ".")
	}
	shared := make(map[string][]string)
	for platform, scope := range scopes {
		if scope.command != "" || scope.cleared {
			shared[platform] = scope.lines(nil)
		}
	}
	text, built := 0, 0
	long := func() bool { return text > maxTaskText || built > maxBuiltText }
	type facts struct{ opens, loads bool } // a hidden file; something from another machine, or a program from a text
	seen := make(map[string]facts)
	var steps []step
	var auto, hidden, asset, foreign, pipe, shell, near, far, document bool
	check := func(line string) (opens, loads bool) {
		built += len(line)
		if f, known := seen[line]; known || long() {
			return f.opens, f.loads
		}
		if text += len(line); long() {
			return false, false
		}
		t := startsHidden(line)
		feeds := s.Extended && (pipeInterpreter.MatchString(line) || decodePipe.MatchString(line))
		pipe = pipe || feeds
		f := facts{t.opens, feeds || s.Extended && downloads(line)}
		seen[line] = f
		asset = asset || t.asset
		if s.Extended {
			foreign = foreign || t.foreign
			far = far || strings.Contains(line, "\t") && hasFarText(line)
			near = near || nearbyCalls([]byte(line), "") != 0
		}
		return f.opens, f.loads
	}
	for _, raw := range tasks {
		if long() {
			break
		}
		t, ok := object(raw)
		run, rok := t.child("runOptions")
		presentation, pok := t.child("presentation")
		var runOn, reveal, label, taskName, id string
		var hide bool
		base, bok := taskParts(t, taskCommand{adds: scopes[""].adds})
		if !ok || !rok || !pok || !bok || !run.get("runOn", &runOn) || !presentation.get("reveal", &reveal) || !t.get("hide", &hide) ||
			!t.get("taskName", &taskName) || !t.get("label", &label) {
			return false
		}
		general, variables, clear := taskOptions(t)
		certain = certain && clear
		// VS Code ignores case and has more than one automatic trigger.
		starts := runOn != "" && !strings.EqualFold(runOn, "default")
		auto = auto || starts
		_ = json.Unmarshal(t["identifier"], &id)
		this := step{label: label, id: id, starts: starts, needs: dependsOn(t["dependsOn"])}
		if label == "" {
			this.label = taskName
		}
		for _, platform := range taskPlatforms {
			if long() {
				break
			}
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
			own, env, clear := taskOptions(section)
			certain = certain && clear
			shells := append(slices.Clone(scope.shells), general...)
			if platform != "" {
				shells = append(shells, own...)
			}
			shell = shell || slices.ContainsFunc(shells, func(c taskCommand) bool { return c.command != "" })
			if starts {
				quiet := strings.EqualFold(reveal, "never") || reveal == "" && strings.EqualFold(scope.reveal, "never")
				hidden = hidden || hide || quiet
			}
			lines := c.lines(shared[platform], label, taskName)
			more, complete := shellLines(shells, lines, maxBuiltText-built)
			if !complete {
				built = maxBuiltText + 1
			}
			for _, program := range shells {
				opens, loads := check(program.command)
				asset, this.loads = asset || opens, this.loads || loads
			}
			path := !slices.ContainsFunc(lines, func(line string) bool { return !documentPath.MatchString(line) })
			for _, line := range slices.Concat(lines, more, scope.env, variables, env) {
				opens, loads := check(line)
				this.loads = this.loads || loads
				if opens && path {
					document = true
				} else {
					asset = asset || opens
				}
			}
		}
		steps = append(steps, this)
	}
	// Run by hand, the path of a PDF file shows it on Windows. A task that starts
	// by itself can depend on any other.
	asset = asset || document && auto
	if long() {
		s.unread(name, "The task commands are too long to check.")
	}
	if shell && s.Extended {
		s.add(Review, "tool-override", name, 0, "A workspace task selects its own shell. Review the executable.")
	}
	if far {
		s.add(High, "padded-source", name, 0, farDetail)
	}
	if loadsByItself(steps) {
		s.add(High, "download-pipeline", name, 0, "Opening this folder can start a task that downloads something, or decodes a program and runs it. Do not open the folder in an editor before you have read the task.")
	} else if pipe {
		s.pipe(name, 0)
	} else if near {
		s.add(Review, "network-and-process", name, 0, "An editor task includes both network and process operations. Review the task.")
	}
	if asset {
		s.add(High, "runtime-asset", name, 0, "A task invokes a runtime with a font or image path. Inspect the target.")
	} else if foreign {
		s.add(Review, "runtime-asset", name, 0, "A task starts a file with an ending that is not one of a script. Inspect the target.")
	}
	if hidden {
		s.add(Review, "hidden-startup", name, 0, "A hidden or silent task starts on folder open. Review the task and its dependencies.")
	} else if auto {
		s.add(Review, "folder-open", name, 0, "A task starts on folder open. Review it before trusting this workspace.")
	}
	return certain
}
