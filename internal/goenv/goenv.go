// Package goenv merges sch's keys into a Go env file (go/env) that sch did not
// write (decision 39): every key the file sets stays as it is, and the keys
// sch writes that it does not set are added after it.
package goenv

import "bytes"

// AddedHeader comes before the keys sch adds to a go/env it did not write.
const AddedHeader = "# Added by supply-chain-hardening: the keys below were not set in this file"

// Key is the key a line of a go/env file sets as go reads it, or "": the text
// before the line's first "=", when the line starts with an upper-case ASCII
// letter. MEASURED with go 1.25.14 on Linux, 2026-12-11: go
// ignores a comment, a blank line, a lower-case key, a line that starts with a
// space and a line with no "=", and reads "GOPROXY =x" as another key than
// GOPROXY. A later line for the same key wins, and a CRLF line's value keeps
// its "\r".
func Key(line []byte) string {
	i := bytes.IndexByte(line, '=')
	if i <= 0 || line[0] < 'A' || line[0] > 'Z' {
		return ""
	}
	return string(line[:i])
}

// HasValue reports whether the last assignment to name is nonempty.
// A CR before the newline is part of the value, just as it is for Go.
func HasValue(data []byte, name string) bool {
	var set bool
	for _, line := range bytes.Split(data, []byte("\n")) {
		if k := Key(line); k != "" && k == name {
			set = len(line) > len(name)+1
		}
	}
	return set
}

// Keys are the keys data sets, in the order they first appear.
func Keys(data []byte) []string {
	var keys []string
	seen := map[string]bool{}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if k := Key(line); k != "" && !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	return keys
}

// Merge returns existing with each key ours sets that existing does not set
// appended, in ours' order, after AddedHeader; and the keys it added. When
// existing sets every one, it is returned as it is and added is empty.
// Nothing in existing is changed, removed or moved.
func Merge(existing, ours []byte) (merged []byte, added []string) {
	have := map[string]bool{}
	for _, k := range Keys(existing) {
		have[k] = true
	}
	var tail []byte
	for _, line := range bytes.Split(ours, []byte("\n")) {
		k := Key(line)
		if k == "" || have[k] {
			continue
		}
		have[k] = true
		added = append(added, k)
		tail = append(append(tail, line...), '\n')
	}
	if len(added) == 0 {
		return existing, nil
	}
	merged = append([]byte{}, existing...)
	if len(merged) > 0 && merged[len(merged)-1] != '\n' {
		merged = append(merged, '\n')
	}
	merged = append(append(merged, AddedHeader...), '\n')
	return append(merged, tail...), added
}
