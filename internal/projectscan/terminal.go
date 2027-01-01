//go:build linux || darwin || windows

package projectscan

import (
	"encoding/json"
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

// texts reads a text or a list of texts.
func texts(raw json.RawMessage) (out []string) {
	if json.Unmarshal(listed(raw), &out) != nil {
		return nil
	}
	return out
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
	for group, programs := range t.programs {
		for _, program := range programs {
			c := taskCommand{command: program, args: t.args[group]}
			lines = append(lines, c.line())
			if line, ok := c.quoted(); ok {
				lines = append(lines, line)
			}
			local = local || strings.Contains(program, "${workspace") || strings.ContainsAny(program, `/\`) && !systemFolder.MatchString(program) ||
				slices.ContainsFunc(c.args, func(a string) bool { return !plainFlag.MatchString(a) })
		}
	}
	for _, args := range t.args {
		lines = append(lines, shellLines([]taskCommand{{args: args}}, []string{""})...)
	}
	if slices.ContainsFunc(lines, startsAsset) {
		s.add(High, "runtime-asset", name, 0, "A terminal setting invokes a runtime with a font or image path. Inspect the target.")
	}
	if local && s.Extended {
		s.add(Review, "tool-override", name, 0, "A workspace setting selects a program or a variable for the terminal. Review it before you open one.")
	}
}

func startsAsset(line string) bool {
	_, asset := startsHidden(line)
	return asset
}
