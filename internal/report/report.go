// Package report is the one-line-per-step output both executors print.
// Nothing here prints file content (rule 1.9), and every line stays one line
// of printable ASCII whatever a name or a child's answer holds (I7 in the
// step 2 review: bidi and zero-width code points are quoted too).
package report

import (
	"fmt"
	"io"
	"strconv"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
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
	// Unchecked: a preview run as another account may not read the file,
	// so only root's run can check it; the detail says what that run does
	// in each case (ZSH2-1: a /etc/zshenv the person may not read). Not a
	// refusal, not a change, and not counted as a file checked.
	Unchecked = "unchecked"
)

// Interrupted is the detail of a step a stop signal kept from starting
// (review 2d-polish-1, POL1-1 to POL1-3): it is refused, and changes nothing.
const Interrupted = "interrupted before this step; nothing was changed for it"

// Changes reports whether an outcome changed (or, in a dry run, would
// change) something.
func Changes(outcome string) bool {
	switch outcome {
	case Refused, Skipped, Kept, Unchecked, "unchanged":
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

// Summary counts file steps checked, changed, and refused, excluding
// directories (ensure_dir, remove_dir), a record that was written, removed or
// kept as bookkeeping, and the variables of a Windows account, which have
// numbers of their own. A refused record is a file sch did not write, so it
// counts as checked and refused, as a refused file does (END1-7: it was
// counted as refused only). So does a refused variable.
func Summary(rs []Result) (checked, changed, refused int) {
	for _, r := range rs {
		if !CountsAsFile(r.Op, r.Outcome) {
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

// CountsAsFile reports whether a result of op with outcome counts in a
// summary's files checked (Summary).
func CountsAsFile(op, outcome string) bool {
	switch op {
	case "ensure_dir", "remove_dir":
		return false
	case "record", "variable":
		return outcome == Refused
	}
	return outcome != Unchecked
}

// quotePath quotes a path as the system writes it. The backslashes of one on
// Windows stay as they are.
func quotePath(p string) string {
	return Quote(unix.Native(p))
}

// Print writes one line per result.
func Print(w io.Writer, rs []Result) {
	for _, r := range rs {
		line := fmt.Sprintf("%-13s %-15s %s", Quote(r.Outcome), Quote(r.Op), quotePath(r.Dest))
		if r.Detail != "" {
			line += ": " + Quote(r.Detail)
		}
		// What a changed file is for, also beside a copy that was made of it.
		if r.Reason != "" && (r.Detail == "" || Changes(r.Outcome)) {
			line += " (" + Quote(r.Reason) + ")"
		}
		fmt.Fprintln(w, line)
	}
}
