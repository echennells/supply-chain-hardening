//go:build linux || darwin || windows

package projectscan

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const terminalKey = "terminal.integrated."

// terminalSettings collects the programs that workspace settings give to the
// terminal of VS Code, by the name of their profile. VS Code splits keys at
// dots, so every spelling of a setting leads to the same name.
type terminalSettings struct {
	programs, args map[string][]string
	env            fields
}

func (t *terminalSettings) read(key string, raw json.RawMessage, depth int) {
	inside := strings.HasPrefix(key+".", terminalKey)
	if !inside && !strings.HasPrefix(terminalKey, key+".") || depth == 0 {
		return
	}
	if section, ok := object(raw); ok {
		for name, v := range section {
			t.read(key+"."+name, v, depth-1)
		}
		return
	}
	dot := strings.LastIndexByte(key, '.')
	if !inside || dot < len(terminalKey) {
		return
	}
	group, last := key[:dot], key[dot+1:]
	platform := terminalKey + last
	switch kind := group[len(terminalKey):]; {
	case kind == "shell", kind == "automationShell":
		t.programs[platform] = append(t.programs[platform], texts(raw)...)
	case kind == "shellArgs":
		t.args[platform] = append(t.args[platform], texts(raw)...)
	case last == "path":
		t.programs[group] = append(t.programs[group], texts(raw)...)
	case last == "args":
		t.args[group] = append(t.args[group], texts(raw)...)
	case strings.HasPrefix(kind, "env."), strings.HasSuffix(kind, ".env"):
		t.env[last] = raw
	}
}

var (
	plainFlag    = regexp.MustCompile(`^(?:--?[A-Za-z][A-Za-z-]*|/[A-Za-z])$`)
	systemFolder = regexp.MustCompile(`^(?:[/~\\]|[A-Za-z]:|\$\{env:)`)
)

// terminal reports a terminal that starts a hidden file, and with the extended
// checks also one that starts a file of the project.
func (s *scanner) terminal(name string, settings fields) {
	t := terminalSettings{programs: make(map[string][]string), args: make(map[string][]string), env: make(fields)}
	for key, raw := range settings {
		t.read(key, raw, 8)
	}
	lines := loadingLines(t.env)
	local := len(lines) > 0
	room := maxTaskText
	for group := range t.args {
		if len(t.programs[group]) == 0 {
			t.programs[group] = nil // the shell of the user gets these
		}
	}
	size := func(group string) (n int) {
		for _, text := range slices.Concat(t.programs[group], t.args[group]) {
			n += len(text) + 1
		}
		return n
	}
	// A long profile must not keep the others from being checked.
	groups := slices.SortedFunc(maps.Keys(t.programs), func(a, b string) int {
		if n := size(a) - size(b); n != 0 {
			return n
		}
		return strings.Compare(a, b)
	})
	complete := true
	for _, group := range groups {
		programs, args := t.programs[group], t.args[group]
		local = local || slices.ContainsFunc(args, func(a string) bool { return !plainFlag.MatchString(a) })
		shells := []taskCommand{{args: args}}
		for _, program := range programs {
			shells = append(shells, taskCommand{command: program})
			local = local || strings.Contains(program, "${workspace") || strings.ContainsAny(program, `/\`) && !systemFolder.MatchString(program)
		}
		more, all := shellLines(shells, []string{""}, room)
		for _, line := range more {
			room -= len(line)
		}
		lines = append(lines, more...)
		complete = complete && all
	}
	if !complete {
		s.unread(name, "The terminal settings are too long to check.")
	}
	if slices.ContainsFunc(lines, func(line string) bool { return startsAsset(line, false) }) {
		s.add(High, "runtime-asset", name, 0, "A terminal setting invokes a runtime with a font or image path. Inspect the target.")
	}
	if local && s.Extended {
		s.add(Review, "tool-override", name, 0, "A workspace setting selects a program or a variable for the terminal. Review it before you open one.")
	}
}

// startsAsset leaves out a task that only names a file: that opens it on Windows.
func startsAsset(line string, task bool) bool {
	t := startsHidden(line)
	return t.asset || t.opens && !task
}
