package verify

import (
	"strings"
	"time"
)

// PipWait gives the wait for new releases, in hours, that the text of a
// pip.conf sets for every command. named says that the file names a wait at
// all. hours is 0 when it is a date, is for one command, or is not clear.
func PipWait(text string, now time.Time) (hours int, named bool) {
	clear := scanPipFile(text, func(section, key, value string, continuation bool) {
		if key != "uploaded-prior-to" {
			return
		}
		days, ok := parsePipDurationDays(value, now)
		if named || section != "global" || continuation || !ok {
			days = 0
		}
		hours, named = days*24, true
	})
	if !clear {
		return 0, true
	}
	return hours, named
}

// UVWait is PipWait for the text of a uv.toml.
func UVWait(text string, _ time.Time) (hours int, named bool) {
	t := readTOMLSettings(strings.TrimPrefix(text, "\ufeff"), true)
	if _, named = t["exclude-newer"]; t != nil && !named {
		return 0, false
	}
	hours, _ = uvSpanHours(t.text("exclude-newer"))
	return hours, true
}
