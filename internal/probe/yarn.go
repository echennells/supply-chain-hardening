//go:build linux || darwin

package probe

import (
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// YarnProbeEnv checks the startup files of both Yarn families before even
// asking which one is installed. The child runs in / with a filtered
// environment. xdg is the configuration base passed to that child, and
// ignore is the session override of ignorePath, if any. A nil result withholds the probe.
func YarnProbeEnv(r *trust.Resolver, pol trust.Policy, home, xdg string, child []string, ignore *bool) ([]string, *YarnStartup) {
	if !isCleanAbsPath(home) {
		return nil, nil
	}
	paths := []string{
		"/.yarnrc.yml", "/.yarnrc", "/etc/yarn/config", "/etc/yarnrc",
		filepath.Join(home, ".yarnrc.yml"), filepath.Join(home, ".yarnrc"),
		filepath.Join(home, ".yarn/config"),
	}
	// Classic also tries the configuration directory itself as a file.
	base := filepath.Join(home, ".config/yarn")
	if isTrustedDir(r, pol, base) {
		paths = append(paths, filepath.Join(base, "config"))
	} else {
		paths = append(paths, base)
	}
	if xdg != "" {
		if p := filepath.Join(xdg, "yarn"); p != base && !isTrustedDir(r, pol, p) {
			paths = append(paths, p)
		}
	}
	// Modern Yarn may read this default injection file from the probe cwd.
	if _, err := readSmallFile(r, pol, "/.env.yarn", 0); !errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var settings YarnStartup
	for _, path := range paths {
		data, err := readSmallFile(r, pol, path, maxOutput)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !settings.read(data, filepath.Base(path) == ".yarnrc.yml") {
			return nil, nil
		}
	}
	if ignore != nil {
		settings.ignored = *ignore
		settings.fixedIgnore = *ignore
	}
	if settings.selected && !settings.ignored {
		return nil, nil
	}
	// Also disable delegation in the child, including Classic, which doesn't
	// honor the modern file's ignorePath setting. Never alter another tool's env.
	// Classic bundles its own cache, independent of Node's cache.
	return append(slices.Clone(child), "YARN_IGNORE_PATH=1", "DISABLE_V8_COMPILE_CACHE=1"), &settings
}

// Accept a block mapping with ordinary unescaped top-level keys. Nested
// values are checked only for possible expansion, never collected.
// A complex key, merge, or document we cannot classify withholds the query.
var yarnField = regexp.MustCompile(`^([A-Za-z0-9_.-]+|"[A-Za-z0-9_.-]+"|'[A-Za-z0-9_.-]+')[ \t]*:(.*)$`)

// Single quotes escape by doubling. Backslash escapes only in double quotes.
var yarnQuotedScalar = regexp.MustCompile(`^('([^']|'')*'|"([^"\\]|\\.)*")`)

// A credential can expand independently of the waiting period. Skip only
// a simple scalar, keeping any following fields in a flow mapping visible.
func yarnScopeSuffix(line string) string {
	m := yarnField.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	switch strings.Trim(m[1], "'\"") {
	case "npmAuthToken", "npmAuthIdent":
	default:
		return line
	}
	v := strings.TrimLeft(m[2], " \t")
	if v == "" || v[0] == '#' {
		return ""
	}
	var rest string
	switch v[0] {
	case '{', '[', '&', '*', '!', '|', '>':
		// This can be a scope named like an auth key, or a complex value.
		return line
	case '"', '\'':
		scalar := yarnQuotedScalar.FindString(v)
		if scalar == "" {
			return line
		}
		rest = strings.TrimLeft(v[len(scalar):], " \t")
		if strings.HasPrefix(rest, ",") {
			rest = rest[1:]
		}
	default:
		// A closing brace may end a placeholder within a plain scalar.
		// The next field, if present, must be separated by a comma.
		body, tail, _ := strings.Cut(v, ",")
		if strings.Contains(body, " #") || strings.Contains(body, "\t#") {
			return ""
		}
		rest = tail
	}
	rest = strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(rest, "#") {
		return ""
	}
	return rest
}

// YarnStartup records only whether the neutral query can differ from
// the user's session. It retains no file contents, names or values.
type YarnStartup struct {
	selected, ignored, seenIgnore, fixedIgnore bool
	DynamicAge, DynamicScripts                 bool
}

// ProjectMayDelegate reports whether a project could reactivate a path
// that was ignored in the neutral directory.
func (y *YarnStartup) ProjectMayDelegate(data []byte) bool {
	if !y.selected || y.fixedIgnore {
		return false
	}
	var project YarnStartup
	return !project.read(data, true) || (project.seenIgnore && !project.ignored)
}

// A setting expanded from the environment can give a different answer
// under the filtered child. Do not pass arbitrary variables to Yarn.
// Treat an escaped value or alias as uncertain as well.
func (y *YarnStartup) expansion(field, value string) {
	if !strings.Contains(value, "${") && !strings.ContainsAny(value, "\\*") {
		return
	}
	switch field {
	case "npmMinimalAgeGate", "npmPreapprovedPackages", "npmScopes":
		y.DynamicAge = true
	case "enableScripts":
		y.DynamicScripts = true
	}
}

func (y *YarnStartup) read(data []byte, modernFile bool) bool {
	if !utf8.Valid(data) {
		return false
	}
	raw := strings.TrimPrefix(string(data), "\ufeff")
	if strings.ContainsAny(raw, "\x00\u0085\u2028\u2029") {
		return false
	}
	if modernFile && strings.Contains(raw, "# yarn lockfile v1") {
		return false
	}
	var field string
	for line := range strings.Lines(strings.ReplaceAll(raw, "\r", "\n")) {
		line = strings.TrimSuffix(line, "\n")
		s := strings.TrimLeft(line, " \t")
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if !modernFile {
			// Classic also accepts quoted and dash-separated option names.
			if strings.Contains(s, "yarn-path") || strings.Contains(s, "yarnPath") || strings.Contains(s, "\\") {
				return false
			}
			continue
		}
		// YAML permits an unindented sequence below a mapping key.
		if field != "" && (line[0] == ' ' || strings.HasPrefix(line, "- ")) {
			// Other fields can follow a credential in a flow mapping.
			if field == "npmScopes" {
				s = yarnScopeSuffix(s)
			}
			y.expansion(field, s)
			continue
		}
		if line == "---" && field == "" {
			continue
		}
		m := yarnField.FindStringSubmatch(line)
		if m == nil {
			return false
		}
		field = strings.Trim(m[1], "'\"")
		value := strings.TrimSpace(m[2])
		y.expansion(field, value)
		// Only compare simple unquoted literals below. A comment after
		// whitespace does not change their value.
		if i := strings.IndexByte(value, '#'); i > 0 && (value[i-1] == ' ' || value[i-1] == '\t') {
			value = strings.TrimRight(value[:i], " \t")
		}
		switch field {
		case "plugins", "injectEnvironmentFiles":
			if value != "[]" {
				return false
			}
		case "yarnPath", "yarn-path":
			y.selected = true
		case "ignorePath":
			if y.seenIgnore {
				return false
			}
			y.seenIgnore = true
			y.ignored = value == "true" || value == "1"
		}
	}
	return true
}
