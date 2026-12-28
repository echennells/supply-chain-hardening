package envfile

import (
	"errors"
	"regexp"
	"strconv"
)

// A cutoff counted at login (decision 82). pip and uv take a date in their
// variable, and a date written by an apply stays where it is. So the shell
// that reads the env layer works it out: the start of the day (UTC) that was
// HOURS ago. If date cannot say it, the word is the date of the last apply.
// Both words are read back only in exactly the form that sch writes.
//
// env and date are named by their paths, so no directory of PATH and no alias
// can stand in for them, and the word never fails: a shell with errexit goes
// on. Without LC_ALL=C a recent date gives the year of the person's calendar,
// 2569 for 2026 in Thai, and a date in the future is no wait at all. env sets
// it, since bash warns if it has to go back to a language that is not
// installed.
const (
	cutoffOpen  = `"$(/usr/bin/env LC_ALL=C /bin/date -u -d @$(($(/usr/bin/env LC_ALL=C /bin/date +%s 2>/dev/null) - `
	cutoffMid   = `)) +%Y-%m-%dT00:00:00Z 2>/dev/null || echo `
	cutoffClose = `)"`

	fillCutoffOpen = `"$(/usr/bin/env LC_ALL=C /bin/date -u -v-`
	fillCutoffMid  = `H +%Y-%m-%dT00:00:00Z 2>/dev/null || echo `
)

const instant = `([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)`

var (
	cutoffRe     = regexp.MustCompile(`^` + regexp.QuoteMeta(cutoffOpen) + `([1-9][0-9]{0,8})` + regexp.QuoteMeta(cutoffMid) + instant + regexp.QuoteMeta(cutoffClose) + `$`)
	fillCutoffRe = regexp.MustCompile(`^` + regexp.QuoteMeta(fillCutoffOpen) + `([1-9][0-9]{0,4})` + regexp.QuoteMeta(fillCutoffMid) + instant + regexp.QuoteMeta(cutoffClose) + `$`)
)

var errCutoff = errors.New("not a cutoff that a login can count")

// CutoffWord is the shell word for a cutoff of hours in the profile.d script
// (Linux: GNU, busybox and uutils date). fixed is the date of the apply.
func CutoffWord(hours int, fixed string) (string, error) {
	w := cutoffOpen + strconv.Itoa(hours*3600) + cutoffMid + fixed + cutoffClose
	if h, f, ok := ParseCutoffWord(w); !ok || h != hours || f != fixed {
		return "", errCutoff
	}
	return w, nil
}

// ParseCutoffWord reads what CutoffWord writes, and nothing else.
func ParseCutoffWord(word string) (hours int, fixed string, ok bool) {
	m := cutoffRe.FindStringSubmatch(word)
	if m == nil {
		return 0, "", false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n%3600 != 0 {
		return 0, "", false
	}
	return n / 3600, m[2], true
}

// FillCutoff is the fill line of a cutoff in /etc/zshenv (macOS: BSD date).
func FillCutoff(name string, hours int, fixed string) (string, error) {
	line := fillOpen + name + fillMid + name + "=" + fillCutoffOpen + strconv.Itoa(hours) + fillCutoffMid + fixed + cutoffClose
	if v, ok := parseFill(line); !ok || v != (Var{Name: name, Value: fixed, Hours: hours}) {
		return "", errCutoff
	}
	return line, nil
}
