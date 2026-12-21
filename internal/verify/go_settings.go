//go:build linux || darwin

package verify

import (
	"encoding/json"
	"go/version"
	"strings"
)

// All queried settings are strings. A missing value (including JSON null)
// cannot establish that an exemption or an alternate input is absent.
// Keep independently reported values even in a partial answer.
func goSettings(raw string) (map[string]string, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil {
		return nil, false
	}
	values := make(map[string]string, len(fields))
	for k, rawValue := range fields {
		var v *string
		if json.Unmarshal(rawValue, &v) == nil && v != nil {
			values[k] = *v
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
	// The standard version grammar also accepts arbitrary prerelease
	// suffixes. Only count a numeric release as positive evidence.
	rest, ok := strings.CutPrefix(v, "go1.")
	return ok && strings.Trim(rest, "0123456789.") == "" && version.IsValid(v) && version.Compare(v, "go1.21") < 0
}

type goFlagChoices struct {
	module, build, redirect bool
}

// Both sources use Go's flag words. Keep the wider session notice for
// flags other than -mod, even when they do not select another input.
func goFlags(v string) goFlagChoices {
	words, ok := goFlagsWords(v)
	if !ok {
		return goFlagChoices{module: true, redirect: true}
	}
	var choices goFlagChoices
	for _, word := range words {
		flag := strings.TrimPrefix(strings.TrimPrefix(word, "-"), "-")
		if !strings.HasPrefix(flag, "mod=") {
			choices.redirect = true
		}
		key, _, _ := strings.Cut(flag, "=")
		switch key {
		case "modfile":
			choices.module = true
		case "toolexec", "overlay":
			choices.build = true
		}
	}
	return choices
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
