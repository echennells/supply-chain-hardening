//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

type npmQueryWindow struct{ start, end time.Time }

// uniqueNpmFields checks a successfully decoded listing before relying on
// its source information. Unmarshal silently merges duplicate keys. A
// repeated top-level setting could hide a conflicting wait or exemption.
func uniqueNpmFields(raw string, cfg map[string]any) bool {
	dec := json.NewDecoder(strings.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	count := 0
	var discard json.RawMessage
	for dec.More() {
		if _, err := dec.Token(); err != nil {
			return false
		}
		if err := dec.Decode(&discard); err != nil {
			return false
		}
		count++
	}
	return count == len(cfg)
}

// npmUserWait returns zero unless the two listings and the user's file
// corroborate a rolling wait. Names from npm are labels to compare, never
// instructions to open files. Keep exceptions from any of the three reads.
func npmUserWait(ver policy.Version, cfg map[string]any, plain, path string, file []byte, jsonQuery, plainQuery npmQueryWindow) (days int, exemptions bool) {
	if len(plain) >= probe.ToolOutputLimit || cfg["userconfig"] != path || path == "" || len(ver) != 3 || ver[0] > 12 {
		return 0, false
	}
	days, ok := npmrc.UserWaitDays(file)
	if !ok || days > int((1<<63-1)/(24*time.Hour)) {
		return 0, false
	}
	keys, uncertain := npmrc.ScanProjectOverrides(file)
	if uncertain || slices.Contains(keys, "before") {
		return 0, false
	}
	global, _ := cfg["globalconfig"].(string)
	listed, ok := npmListedWait(plain, path, global)
	value, hasAge := cfg["min-release-age"]
	date, hasBefore := cfg["before"]
	if !ok || !hasAge || !hasBefore {
		return 0, false
	}
	exemptions = slices.Contains(keys, "min-release-age-exclude") || listed.exemptions
	sameDays := listed.age == strconv.Itoa(days) && value == float64(days)
	shown := strings.Trim(listed.before, `"`)
	plainDate, dateOK := npmDate(shown)
	dateOK = dateOK && listed.before == `"`+shown+`"`
	// MEASURED on Linux, 2026-12-20. npm 11.15.0, 11.20.0, 11.21.3, 12.0.0 and
	// 12.2.3. The user wait wins over a global before, including null.
	// Within one source before wins in either order.
	if !ver.Less(policy.MustVersion("11.15.0")) {
		sameDate := (date == nil && listed.before == "null") || (dateOK && date == shown)
		if listed.source == "global" && sameDays && sameDate {
			return days, exemptions
		}
		return 0, false
	}
	// MEASURED on Linux, 2026-12-20. npm 11.10.0 replaces the day count with a
	// computed before. 11.14.0 prints both. Require two distinct cutoffs
	// consistent with the user wait and the time of the two queries.
	if ver.Less(policy.MustVersion("11.14.0")) {
		sameDays = value == nil && listed.age == ""
	}
	if listed.source != "user" || !dateOK || !sameDays {
		return 0, false
	}
	first, _ := date.(string)
	jsonDate, ok := npmDate(first)
	// npm emits UTC timestamps at millisecond precision. Reconstruct
	// each query instant at the same precision before comparing bounds.
	waitMS := int64(days) * 86_400_000
	jsonMS, plainMS := jsonDate.UnixMilli()+waitMS, plainDate.UnixMilli()+waitMS
	if !ok || jsonMS >= plainMS || jsonQuery.end.UnixMilli() > plainQuery.start.UnixMilli() ||
		jsonMS < jsonQuery.start.UnixMilli() || jsonMS > jsonQuery.end.UnixMilli() ||
		plainMS < plainQuery.start.UnixMilli() || plainMS > plainQuery.end.UnixMilli() {
		return 0, false
	}
	return days, exemptions
}

const npmTime = "2006-01-02T15:04:05.000Z"

func npmDate(s string) (time.Time, bool) {
	if len(s) != len(npmTime) || s[10] != 'T' || s[19] != '.' || s[23] != 'Z' {
		return time.Time{}, false
	}
	return parseCutoffTime(s)
}

type npmWaitListing struct {
	before, age, source string
	exemptions          bool
}

// Only accept one active assignment per cutoff or day count. Match the whole source
// heading against the companion JSON. Never rely on a heading alone.
func npmListedWait(text, user, global string) (out npmWaitListing, ok bool) {
	section := ""
	globalPath := unix.FromNative(global)
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `; "`) {
			switch line {
			case `; "global" config from ` + global:
				if section != "" || global == "" || probe.CleanAbsEnv(globalPath) != globalPath || global == user {
					return
				}
				section = "global"
			case `; "user" config from ` + user:
				if section != "" && section != "global" {
					return
				}
				section = "user"
			case `; "env" config from environment`:
				if section != "user" {
					return
				}
				section = "env"
			case `; "cli" config from command line options`:
				if section != "env" {
					return
				}
				section = "cli"
			default:
				if !strings.HasPrefix(line, `; "builtin" config from `) || section != "" {
					return
				}
			}
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(k) {
		case "min-release-age-exclude":
			// Even a single exception limits the claim. Never let a later
			// empty list erase an earlier nonempty entry.
			out.exemptions = out.exemptions || strings.TrimSpace(v) != "[]"
		case "before":
			if out.before != "" || (section != "global" && section != "user") || strings.TrimSpace(v) == "" {
				return
			}
			out.before, out.source = strings.TrimSpace(v), section
		case "min-release-age":
			if out.age != "" || section != "user" || strings.TrimSpace(v) == "" {
				return
			}
			out.age = strings.TrimSpace(v)
		}
	}
	return out, out.before != "" && section == "cli"
}
