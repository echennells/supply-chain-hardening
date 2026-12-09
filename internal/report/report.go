// Package report is the one-line-per-step output both executors print.
// Nothing here prints file content (rule 1.9), and every line stays one line
// of printable ASCII whatever a name or a child's answer holds (I7 in the
// step 2 review: bidi and zero-width code points are quoted too).
package report

import (
	"fmt"
	"io"
	"strconv"
)

// Outcomes that change nothing.
const (
	// Refused: the step was not applied, and the run fails.
	Refused = "refused"
	// Skipped: the step was not applied because another step was refused
	// (check before write: a run that refuses anything writes nothing).
	Skipped = "skipped"
	// Kept: a file that is not ours was left alone by design, and the run
	// does not fail for it (D3: root's own yarn and composer config, as v2).
	Kept = "kept"
)

// Changes reports whether an outcome changed (or, in a dry run, would
// change) something.
func Changes(outcome string) bool {
	switch outcome {
	case Refused, Skipped, Kept, "unchanged":
		return false
	}
	return true
}

// Result is what happened to one step.
type Result struct {
	Index   int    `json:"index"` // 1-based position
	Op      string `json:"op"`
	Dest    string `json:"dest"`
	Outcome string `json:"outcome"` // created, replaced, unchanged, moved, refused, skipped, kept; "would ..." under a dry run
	Detail  string `json:"detail,omitempty"`
	Reason  string `json:"reason"`
}

// Printable reports whether s is non-empty printable ASCII (space to tilde).
func Printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}

// Quote returns s bare when it is printable ASCII, Go-quoted (ASCII escapes)
// otherwise.
func Quote(s string) string {
	if Printable(s) {
		return s
	}
	return strconv.QuoteToASCII(s)
}

// AnyRefused reports whether a step was refused.
func AnyRefused(rs []Result) bool {
	for _, r := range rs {
		if r.Outcome == Refused {
			return true
		}
	}
	return false
}

// Summary counts file steps checked, changed, and refused (excluding ensure_dir
// and record bookkeeping steps).
func Summary(rs []Result) (checked, changed, refused int) {
	for _, r := range rs {
		if r.Op == "ensure_dir" || r.Op == "remove_dir" || r.Op == "record" {
			continue
		}
		checked++
		if r.Outcome == Refused {
			refused++
		} else if Changes(r.Outcome) {
			changed++
		}
	}
	return checked, changed, refused
}

// Print writes one line per result.
func Print(w io.Writer, rs []Result) {
	for _, r := range rs {
		line := fmt.Sprintf("%-13s %-15s %s", Quote(r.Outcome), Quote(r.Op), Quote(r.Dest))
		if r.Detail != "" {
			line += ": " + Quote(r.Detail)
		} else if r.Reason != "" {
			line += " (" + Quote(r.Reason) + ")"
		}
		fmt.Fprintln(w, line)
	}
}
