package sources

import (
	"bytes"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
)

// Setting is one value of a settings file. Keys lead to it from the top of the
// file and are valid during the call only. An item of a list has the keys of the list.
type Setting struct {
	Keys  []string
	Value string
	Line  int
	// Empty: a list or a group with nothing in it.
	Empty bool
}

// Settings calls visit for every value of an .npmrc, a .yarnrc, a YAML or a TOML
// file. An error is a file that it cannot read exactly, so that there may be more in it.
// A YAML text over several lines has the value "?".
func Settings(file string, data []byte, visit func(Setting)) error {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if bytes.IndexByte(data, 0) >= 0 {
		return bad(0, "an encoding that sch does not read")
	}
	switch {
	case strings.HasSuffix(file, ".npmrc"):
		return npmSettings(data, visit)
	case strings.HasSuffix(file, ".yarnrc"):
		return classicSettings(data, visit)
	case strings.HasSuffix(file, ".yml"), strings.HasSuffix(file, ".yaml"):
		root, err := yamlFile(data)
		if err == nil {
			root.settings(nil, visit)
		}
		return err
	}
	root, err := readTOML(data)
	if err == nil {
		root.settings(nil, visit)
	}
	return err
}

func (n *node) settings(keys []string, visit func(Setting)) {
	switch {
	case n.kind == object && len(n.keys) > 0:
		for i, key := range n.keys {
			n.vals[i].settings(append(keys, key), visit)
		}
	case n.kind == seq && len(n.vals) > 0:
		for _, v := range n.vals {
			v.settings(keys, visit)
		}
	default:
		value := n.str
		if n.kind == block {
			value = "?"
		}
		visit(Setting{Keys: keys, Value: value, Line: n.line, Empty: n.kind == object || n.kind == seq})
	}
}

func npmSettings(data []byte, visit func(Setting)) (err error) {
	for _, s := range npmrc.Settings(iniSection().ReplaceAll(data, nil)) {
		// A key that starts with an address only holds a credential.
		if strings.Contains(s.Key, "$") && !strings.HasPrefix(s.Key, "//") {
			err = bad(s.Line, "a name that a variable fills in")
		}
		visit(Setting{Keys: []string{s.Key}, Value: s.Value, Line: s.Line})
	}
	return err
}

// classicSettings reads the lines of Yarn 1. An option for one command, such as
// --install.ignore-scripts, is returned by the last part of its name.
func classicSettings(data []byte, visit func(Setting)) (err error) {
	if err := plainText(data); err != nil {
		return err
	}
	for i, l := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(l); t == "" || t[0] == '#' {
			continue
		}
		m := classicSetting().FindStringSubmatch(strings.TrimRight(l, " "))
		if m == nil {
			err = bad(i+1, "a line that sch does not read")
			continue
		}
		key := strings.TrimLeft(strings.Trim(m[1], `"`), "-")
		if !strings.HasSuffix(key, ":registry") {
			key = key[strings.LastIndexByte(key, '.')+1:]
		}
		visit(Setting{Keys: []string{key}, Value: strings.Trim(m[2], `"`), Line: i + 1})
	}
	return err
}
