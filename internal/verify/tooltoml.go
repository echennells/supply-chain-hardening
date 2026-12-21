//go:build linux || darwin

package verify

import (
	"regexp"
	"strings"
)

// Look only for simple scalar settings in the table the tool reads.
// These are presence checks. They cannot confirm that a tool loaded
// the entire file or that a project didn't replace a setting.
type toolTOML map[string]string

var simpleName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func tomlName(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	if simpleName.MatchString(s) {
		return s
	}
	return ""
}

func (t toolTOML) text(key string) string {
	s := t[key]
	if len(s) < 2 || (s[0] != '"' && s[0] != '\'') || s[len(s)-1] != s[0] {
		return ""
	}
	v := s[1 : len(s)-1]
	if strings.IndexByte(v, s[0]) >= 0 || strings.Contains(v, "\\") {
		return ""
	}
	return v
}

func (t toolTOML) put(key, value string) {
	if _, exists := t[key]; exists {
		value = "" // duplicate keys do not establish a setting
	}
	t[key] = value
}

// Support flat inline tables of bare booleans and numbers. Splitting
// arbitrary strings on commas would treat their contents as settings.
func (t toolTOML) inline(table, value string) {
	if !strings.HasSuffix(value, "}") || strings.ContainsAny(value, "\"'[]") {
		return
	}
	for field := range strings.SplitSeq(value[1:len(value)-1], ",") {
		k, v, ok := strings.Cut(field, "=")
		if ok && tomlName(k) != "" {
			t.put(table+"."+tomlName(k), strings.TrimSpace(v))
		}
	}
}

func readToolTOML(body string) toolTOML {
	t := toolTOML{}
	table := ""
	for line := range strings.Lines(body) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		// Don't mistake content in multiline strings for a new table
		// or a setting. Unsupported files cannot establish protection.
		if strings.Contains(line, `"""`) || strings.Contains(line, "'''") {
			return nil
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line[0] == '[' {
			table = "?" // nested, array or unrecognized table
			if strings.HasSuffix(line, "]") {
				if name := tomlName(line[1 : len(line)-1]); name != "" {
					table = name
				}
			}
			continue
		}
		if table != "" && table != "install" && table != "pip" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		scope := table
		if prefix, rest, dotted := strings.Cut(k, "."); dotted {
			if table != "" || tomlName(prefix) == "" {
				continue
			}
			scope, k = tomlName(prefix), rest
		}
		name := tomlName(k)
		if name == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if scope != "" {
			name = scope + "." + name
		} else if name == "install" && strings.HasPrefix(v, "{") {
			t.inline(name, v)
			continue
		}
		t.put(name, v)
	}
	return t
}
