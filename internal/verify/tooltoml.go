//go:build linux || darwin || windows

package verify

import (
	"regexp"
	"strings"
	"unicode/utf8"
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

// Consume one complete field at a time. A comma in a quoted value
// or a nested table must never start another top-level assignment.
const inlineString = `(?:"[^"\\]*"|'[^']*')`
const inlineList = `\[\s*(?:` + inlineString + `\s*(?:,\s*` + inlineString + `\s*)*,?)?\s*\]`

var inlineField = regexp.MustCompile(`^\s*([a-zA-Z0-9_-]+|"[a-zA-Z0-9_-]+"|'[a-zA-Z0-9_-]+')\s*=\s*(` +
	inlineString + `|` + inlineList + `|[a-zA-Z0-9_-]+)\s*(?:,|$)`)

func (t toolTOML) inline(table, value string) bool {
	if !strings.HasSuffix(value, "}") {
		return false
	}
	fields := toolTOML{}
	rest := strings.TrimSpace(value[1 : len(value)-1])
	for rest != "" {
		m := inlineField.FindStringSubmatch(rest)
		if m == nil {
			return false
		}
		fields.put(table+"."+tomlName(m[1]), m[2])
		rest = strings.TrimSpace(rest[len(m[0]):])
	}
	for k, v := range fields {
		t.put(k, v)
	}
	return true
}

// Ignore comments outside strings. Refuse multiline strings instead of
// interpreting lines inside their values as settings or table headers.
func tomlLine(line string, depth int) (string, int, bool) {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else if ch == '\\' && quote == '"' {
				i++
			}
		} else if ch == '#' {
			return strings.TrimSpace(line[:i]), depth, true
		} else if ch == '{' || ch == '[' {
			depth++
		} else if ch == '}' || ch == ']' {
			depth--
			if depth < 0 {
				return "", 0, false
			}
		} else if ch == '"' || ch == '\'' {
			if i+2 < len(line) && line[i+1] == ch && line[i+2] == ch {
				return "", 0, false
			}
			quote = ch
		}
	}
	return strings.TrimSpace(line), depth, quote == 0
}

func readToolTOML(body string) toolTOML {
	return readTOMLSettings(body, false)
}

// When missing keys inherit, an unrecognized escaped name cannot be
// skipped. The tool can decode it into a key or table we check.
func readTOMLSettings(body string, inherit bool) toolTOML {
	return readTableSettings(body, inherit, "")
}

// For an age policy, require a single source for the requested table.
// Mixed dotted keys, inline definitions and explicit tables are ambiguous.
// Keep the existing install/pip readers independent of these extra checks.
func readTableSettings(body string, inherit bool, focus string) toolTOML {
	var dotted, defined bool
	if focus != "" && (!utf8.ValidString(body) || strings.ContainsRune(body, 0)) {
		return nil
	}
	t := toolTOML{}
	table := ""
	// Keep a multiline array or inline table together. Its fields
	// cannot be treated as settings in the surrounding table.
	var pending strings.Builder
	depth := 0
	for line := range strings.Lines(body) {
		line, next, ok := tomlLine(line, depth)
		depth = next
		if !ok {
			return nil
		}
		if line == "" {
			continue
		}
		if depth > 0 {
			pending.WriteString(line)
			pending.WriteByte(' ')
			continue
		}
		if pending.Len() > 0 {
			pending.WriteString(line)
			line = pending.String()
			pending.Reset()
		}
		if line[0] == '[' {
			if inherit && strings.ContainsRune(line, '\\') {
				return nil
			}
			if focus != "" && !strings.HasSuffix(line, "]") {
				return nil
			}
			table = "?" // nested, array or unrecognized table
			if strings.HasSuffix(line, "]") {
				if name := tomlName(line[1 : len(line)-1]); name != "" {
					if name == focus {
						if defined || dotted {
							return nil
						}
						defined = true
					}
					table = name
				}
			}
			continue
		}
		if table != "" && table != focus && table != "install" && table != "pip" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(v) == "" {
			if focus != "" {
				return nil
			}
			if !ok {
				continue
			}
		}
		if inherit && strings.ContainsRune(k, '\\') {
			return nil
		}
		scope := table
		if prefix, rest, dot := strings.Cut(k, "."); dot {
			if table != "" || tomlName(prefix) == "" {
				continue
			}
			scope, k = tomlName(prefix), rest
			if scope == focus {
				if defined {
					return nil
				}
				dotted = true
			}
		}
		name := tomlName(k)
		if name == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if scope != "" {
			name = scope + "." + name
		} else if name == focus {
			if defined || dotted || !strings.HasPrefix(v, "{") || !t.inline(name, v) {
				return nil
			}
			defined = true
			continue
		} else if (name == "install" || name == "pip") && strings.HasPrefix(v, "{") {
			if !t.inline(name, v) && name == "pip" {
				// An unreadable command table may replace the default.
				t.put("pip.exclude-newer", "")
				t.put("pip.index-strategy", "")
			}
			continue
		}
		t.put(name, v)
	}
	if depth != 0 {
		return nil
	}
	return t
}
