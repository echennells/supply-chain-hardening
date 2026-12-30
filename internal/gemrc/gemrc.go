// Package gemrc adds the waiting period of RubyGems 4.1 and later to a gemrc
// that sch did not write: everything in the file stays as it is, and a waiting
// period that it sets itself stays too.
package gemrc

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Header comes before the line that sch adds.
const Header = "# Added by supply-chain-hardening: days that a release must be old (RubyGems 4.1 and later)"

// File is a gemrc with the waiting period alone.
func File(days int) []byte {
	return []byte(Header + "\n:cooldown: " + strconv.Itoa(days) + "\n")
}

// NotAdded says why Merge added nothing to a file that has no waiting period.
const NotAdded = "sch cannot tell where to add :cooldown: in this file, so it stays as it is"

// key is a line of a mapping as gem writes one: its name, and its value if
// that is on the same line.
var key = regexp.MustCompile(`^(?:(:?[A-Za-z0-9_][A-Za-z0-9_./-]*)|"([^"\\]*)"|'([^']*)')[ \t]*:(?:[ \t]+(.*))?$`)

// read finds the last waiting period of a file, as RubyGems does: it has a
// reader of its own, which is not Ruby's YAML (MEASURED, 4.1.4). plain: the file is one mapping
// in block form, so a line at its end adds a key.
func read(data []byte) (value string, set, plain bool) {
	if !utf8.Valid(data) || bytes.ContainsRune(data, 0) || bytes.HasPrefix(data, []byte("\ufeff")) {
		return "", false, false
	}
	plain = true
	started, keys := false, false
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimRight(l, " \t\r")
		if l == "" || l[0] == '#' {
			continue
		}
		if l == "---" && !started {
			started = true
			continue
		}
		started = true
		if keys && (l[0] == ' ' || l == "-" || strings.HasPrefix(l, "- ")) {
			continue // a part of the value above
		}
		m := key.FindStringSubmatch(l)
		if m == nil {
			plain = false
			continue
		}
		keys = true
		if strings.TrimPrefix(m[1]+m[2]+m[3], ":") == "cooldown" {
			value, set = m[4], true
		}
	}
	return value, set, plain
}

// Days is the waiting period of a gemrc in days, 0 for none that sch can read.
func Days(data []byte) int {
	value, set, plain := read(data)
	if !set || !plain {
		return 0
	}
	value, _, _ = strings.Cut(value, " #")
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// added is what an earlier Merge wrote. An editor can have changed the line ends.
var added = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(Header) + `\r?\n:cooldown: [^\n]*\n?`)

// Merge returns existing with the waiting period of ours (File) at its end, and
// why it added nothing, if so. A line that sch added earlier is replaced.
func Merge(existing, ours []byte) (merged []byte, why string) {
	rest := existing
	if at := added.FindIndex(existing); at != nil {
		rest = append(append([]byte{}, existing[:at[0]]...), existing[at[1]:]...)
	}
	_, set, plain := read(rest)
	switch {
	case set:
		return existing, "sets :cooldown: itself; kept as it is"
	case !plain:
		return existing, NotAdded
	}
	merged = append([]byte{}, rest...)
	if len(merged) > 0 && merged[len(merged)-1] != '\n' {
		merged = append(merged, '\n')
	}
	return append(merged, ours...), ""
}
