//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// All queried settings are strings. A missing value (including JSON null)
// cannot establish that an exemption or an alternate input is absent.
// Keep independently reported values even in a partial answer.
func goSettings(raw string) (map[string]string, bool) {
	// Validate the entire document before using any part. Decode the
	// top-level object in order so a duplicate cannot overwrite a field.
	if !json.Valid([]byte(raw)) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	seen := make(map[string]bool)
	values := make(map[string]string)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		var rawValue json.RawMessage
		if err != nil || !ok || dec.Decode(&rawValue) != nil {
			return nil, false
		}
		if seen[name] {
			delete(values, name)
			continue
		}
		seen[name] = true
		var v *string
		if json.Unmarshal(rawValue, &v) == nil && v != nil {
			values[name] = *v
		}
	}
	for _, name := range []string{"GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GO111MODULE", "GOFLAGS", "GOWORK"} {
		if _, ok := values[name]; !ok {
			return values, false
		}
	}
	return values, true
}

func goPredatesSwitching(v string) bool {
	// Require a canonical numeric Go 1 release, without suffixes.
	raw, ok := strings.CutPrefix(v, "go")
	ver, err := policy.ParseVersion(raw)
	return ok && err == nil && (len(ver) == 2 || len(ver) == 3) &&
		ver[0] == 1 && ver[1] < 21 && ver.String() == raw
}

type goFlagChoices struct {
	module, build, redirect bool
}

// Go sets these string flags in order. The last assignment to each
// flag wins, and an explicit empty value clears that choice. A malformed
// word cannot be cleared by a later assignment.
func goFlags(v string) goFlagChoices {
	words, ok := goFlagsWords(v)
	if !ok {
		return goFlagChoices{module: true, redirect: true}
	}
	var module, overlay, exec, other bool
	for _, word := range words {
		flag, dash := strings.CutPrefix(word, "-")
		key, value, assigned := strings.Cut(strings.TrimPrefix(flag, "-"), "=")
		switch key {
		case "modfile", "overlay", "toolexec":
			if !dash || !assigned {
				return goFlagChoices{module: true, redirect: true}
			}
			switch key {
			case "modfile":
				module = value != ""
			case "overlay":
				overlay = value != ""
			case "toolexec":
				exec = value != ""
			}
		case "mod":
			other = other || !dash || !assigned
		default:
			// Retain the wider session notice for unrelated flags.
			other = true
		}
	}
	return goFlagChoices{module: module, build: overlay || exec, redirect: module || overlay || exec || other}
}

func goWorkspace(v string) bool { return v != "" && v != "off" && v != "auto" }

// The controlled query starts in / without session GOFLAGS or GOWORK.
// Go uses a nonempty caller value in preference to its saved default,
// independently per key. gradeCodeSwitches handles active session GAPs.
// Keep the saved choice visible even when the session masks it.
func (c *runCtx) goSelections(values map[string]string) (gaps []string, warning, note string) {
	var masked []string
	flags := goFlags(values["GOFLAGS"])
	if v := c.env["GOFLAGS"]; v != "" {
		if flags.module || flags.build {
			masked = append(masked, "GOFLAGS")
		}
		flags = goFlags(v)
	} else if flags.module {
		gaps = append(gaps, "Go reports GOFLAGS selecting another module file or invalid flags. Check go/env")
	}
	if flags.build {
		warning = "GOFLAGS can replace build tools or sources outside checksum coverage"
	}
	if goWorkspace(values["GOWORK"]) {
		if c.env["GOWORK"] == "" {
			gaps = append(gaps, "Go reports a GOWORK file. Check its modules and replacements")
		} else {
			masked = append(masked, "GOWORK")
		}
	}
	if len(masked) != 0 {
		note = "Session overrides the saved " + strings.Join(masked, " and ") + " selection"
	}
	return gaps, warning, note
}
