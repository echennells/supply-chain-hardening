//go:build linux || darwin

// Package verify implements `sch verify`, grading what package-manager
// supply-chain protections are actually enforcing on the host.
//
// Security invariants (rules 1.1, 1.4, 1.8, 1.9, decision 1):
//   - Every path is opened through the ONE fd-based trust walk (internal/trust).
//   - When euid == 0, verify runs strictly read-only with ZERO environment reads,
//     ZERO working-directory reads, and ZERO subprocess executions.
//   - When euid != 0, subprocesses run solely via internal/probe.RunTool in "/"
//     with a hardened offline minimal environment and fixed trusted binaries
//     (never selected from redirect env vars like POETRY_HOME or CARGO_HOME).
//   - Secret values, tokens, passwords, hostnames in credentials, and raw env
//     var values are never printed (rule 1.9).
package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Status values matching docs/verify.md.
const (
	StatusOK   = "OK"
	StatusGAP  = "GAP"
	StatusWEAK = "WEAK"
	StatusNA   = "N/A"
)

// Evidence levels matching docs/verify.md.
const (
	EvidenceFunctional = "FUNCTIONAL"
	EvidenceParsed     = "PARSED"
	EvidencePresent    = "PRESENT"
	EvidenceByDesign   = "BYDESIGN"
	EvidenceAbsentRole = "-"
	EvidenceAbsentCI   = "ABSENT"
)

// Gap classes for --fail-on=config (omitted from the 4-key JSON row).
const (
	ClassConfig    = "config"
	ClassToolchain = "toolchain"
)

// Row is one row of the verifier table and one element of JSON rows[].
// The 4 keys of docs/verify.md and docs/verify-json-example.json, and one
// more on a row sch could not confirm (decisions 41, 56): explained_in, the
// section of NotConfirmedDoc that explains its reason. DECISION FOR ERIC
// (rule 1.11): v2's rows have exactly the 4 keys.
type Row struct {
	Status     string `json:"status"`
	Evidence   string `json:"evidence"`
	Protection string `json:"protection"`
	Detail     string `json:"detail"`
	// ExplainedIn is NotConfirmedDoc#<section>, and the detail ends with it
	// too; "" (and left out of the JSON) on every other row.
	ExplainedIn string `json:"explained_in,omitempty"`
}

// NotConfirmedDoc is the repo's explainer of every reason sch verify gives
// for not confirming a protection (decision 56): what it means, what is
// still in force, what sch can't know, and what would settle it.
const NotConfirmedDoc = "docs/v3/not-confirmed.md"

type rowMeta struct {
	class     string
	skipTools bool
}

// Result holds the tallied row counts and deduplicated tools_seen list.
type Result struct {
	Gaps      int      `json:"gaps"`
	Weaks     int      `json:"weaks"`
	NADesign  int      `json:"na_design"`
	OK        int      `json:"ok"`
	NAAbsent  int      `json:"na_absent"`
	ToolsSeen []string `json:"tools_seen"`
}

// Report is the top-level machine-readable verifier output matching
// docs/verify.md and docs/verify-json-example.json.
type Report struct {
	Surface                string  `json:"surface"`
	Scope                  string  `json:"scope"`
	Generated              string  `json:"generated"`
	DeclaredIntentRecorded *string `json:"declared_intent_recorded"`
	MinAgeHours            *int    `json:"min_age_hours"`
	Result                 Result  `json:"result"`
	Rows                   []Row   `json:"rows"`

	meta []rowMeta // unexported parallel slice for --fail-on=config & tools_seen
}

// FormatOptions configures human-readable table formatting.
type FormatOptions struct {
	Verbose bool
}

var ansiRe = regexp.MustCompile(
	`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?` +
		`|\x1b[PX^_][^\x1b]*(?:\x1b\\)?` +
		`|\x1b\[[0-?]*[ -/]*[@-~]` +
		`|\x1b[@-Z\\-_]` +
		`|\x{009d}[^\x07\x1b\x{009c}]*(?:\x07|\x{009c}|\x1b\\)?` +
		`|[\x{0090}\x{0098}\x{009e}\x{009f}][^\x1b\x{009c}]*(?:\x{009c}|\x1b\\)?` +
		`|\x{009b}[0-?]*[ -/]*[@-~]`,
)

func isUnsafeControlRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch r {
	case '\u2028', '\u2029', '\u061c', '\u200e', '\u200f':
		return true
	}
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// sanitizeText removes ANSI CSI/OSC/DCS/APC/PM/SOS escapes (7-bit and 8-bit C1)
// and flattens C0, DEL, C1, Unicode line separators, and bidi override runes to
// spaces so hostile filenames, hostnames, or tool text never inject terminal
// controls or forge table rows (P2B1-11).
func sanitizeText(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isUnsafeControlRune(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func condenseDetail(s string) string {
	s = sanitizeText(s)
	if idx := strings.Index(s, ". "); idx >= 0 {
		s = s[:idx]
	}
	const maxLen = 66
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen-3]) + "..."
	}
	return s
}

func (r *Report) add(status, evidence, protection, detail string, m rowMeta) {
	r.addExplained(status, evidence, protection, detail, "", m)
}

// addExplained is add for a row sch could not confirm: section is the
// section of NotConfirmedDoc that explains why ("" for none), named at the
// end of the detail and in explained_in.
func (r *Report) addExplained(status, evidence, protection, detail, section string, m rowMeta) {
	row := Row{
		Status:     status,
		Evidence:   evidence,
		Protection: sanitizeText(protection),
		Detail:     sanitizeText(detail),
	}
	if section != "" {
		row.ExplainedIn = NotConfirmedDoc + "#" + section
		row.Detail += " (explained in " + row.ExplainedIn + ")"
	}
	r.Rows = append(r.Rows, row)
	r.meta = append(r.meta, m)
}

// Explained counts the rows that name NotConfirmedDoc.
func (r Report) Explained() int {
	n := 0
	for _, row := range r.Rows {
		if row.ExplainedIn != "" {
			n++
		}
	}
	return n
}

func (r *Report) absentEvidence() string {
	if r.Surface == "ci" {
		return EvidenceAbsentCI
	}
	return EvidenceAbsentRole
}

// ComputeResult tallies counts and tools_seen strictly from r.Rows so the
// count invariant (gaps + weaks + ok + na_design + na_absent == len(rows))
// always holds.
func ComputeResult(rows []Row, meta []rowMeta) Result {
	res := Result{ToolsSeen: []string{}}
	seen := map[string]bool{}
	for i, row := range rows {
		switch row.Status {
		case StatusGAP:
			res.Gaps++
		case StatusWEAK:
			res.Weaks++
		case StatusOK:
			res.OK++
		case StatusNA:
			if row.Evidence == EvidenceByDesign {
				res.NADesign++
			} else {
				res.NAAbsent++
			}
		default:
			res.NAAbsent++
		}
		if row.Status != StatusOK && row.Status != StatusWEAK && row.Status != StatusGAP {
			continue
		}
		if i < len(meta) && meta[i].skipTools {
			continue
		}
		if tok := toolToken(row.Protection); tok != "" && !seen[tok] {
			seen[tok] = true
			res.ToolsSeen = append(res.ToolsSeen, tok)
		}
	}
	return res
}

func toolToken(protection string) string {
	p := strings.TrimSpace(protection)
	if p == "" || p == "python startup hooks" || strings.HasSuffix(p, " coverage") {
		return ""
	}
	first, _, _ := strings.Cut(p, " ")
	switch first {
	case "", "env", "hardening", "ci", "system", "root", "outside-idmap":
		return ""
	case "Socket":
		return "sfw"
	}
	return first
}

// GapCounts splits GAP rows into (config, toolchain) counts for --fail-on=config.
func (r Report) GapCounts() (cfgGaps, tcGaps int) {
	for i, row := range r.Rows {
		if row.Status != StatusGAP {
			continue
		}
		if i < len(r.meta) && r.meta[i].class == ClassToolchain {
			tcGaps++
		} else {
			cfgGaps++
		}
	}
	return cfgGaps, tcGaps
}

// WeakPresentCount returns how many WEAK rows carry PRESENT evidence.
func (r Report) WeakPresentCount() int {
	n := 0
	for _, row := range r.Rows {
		if row.Status == StatusWEAK && row.Evidence == EvidencePresent {
			n++
		}
	}
	return n
}

// ExitCode returns 0 when passing or 1 when failing under strict and failOn
// ("any", "config", or "never").
func (r Report) ExitCode(strict bool, failOn string) int {
	if failOn == "never" {
		return 0
	}
	cfgGaps, tcGaps := r.GapCounts()
	if failOn == "config" {
		if cfgGaps > 0 {
			return 1
		}
	} else if cfgGaps+tcGaps > 0 {
		return 1
	}
	if strict && r.Result.Weaks > 0 {
		return 1
	}
	return 0
}

// FormatJSON writes the report as one JSON document ending in a newline.
func FormatJSON(w io.Writer, r Report) error {
	if r.Result.ToolsSeen == nil {
		r.Result.ToolsSeen = []string{}
	}
	if r.Rows == nil {
		r.Rows = []Row{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// FormatTable prints the scannable table and footer matching docs/verify.md.
func FormatTable(w io.Writer, r Report, opts FormatOptions) {
	fmt.Fprintf(w, "supply-chain-hardening — what is ACTUALLY enforcing %s\n", r.Scope)
	fmt.Fprintf(w, "%s\n", r.Generated)
	if r.DeclaredIntentRecorded != nil {
		age := ""
		if r.MinAgeHours != nil {
			age = fmt.Sprintf(" · age window %dh", *r.MinAgeHours)
		}
		fmt.Fprintf(w, "declared intent recorded %s%s — re-run sch apply to refresh it\n", sanitizeText(*r.DeclaredIntentRecorded), age)
	} else {
		age := ""
		if r.MinAgeHours != nil {
			age = fmt.Sprintf(" (checking %dh window)", *r.MinAgeHours)
		}
		fmt.Fprintf(w, "declared intent: not recorded%s — checking every installed tool\n", age)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%-6s %-11s %-32s %s\n", "STATUS", "EVIDENCE", "PROTECTION", "DETAIL")
	fmt.Fprintf(w, "%-6s %-11s %-32s %s\n", "------", "-----------", "--------------------------------", "------")
	for _, row := range r.Rows {
		det := row.Detail
		if !opts.Verbose {
			det = condenseDetail(det)
		}
		fmt.Fprintf(w, "%-6s %-11s %-32s %s\n", row.Status, row.Evidence, row.Protection, det)
	}
	fmt.Fprintln(w)
	if !opts.Verbose {
		fmt.Fprintln(w, "(one-line summaries — run with --verbose for the full rationale, or --json for machine output)")
	}
	fmt.Fprintln(w, "EVIDENCE: FUNCTIONAL = observed behavior · PARSED = the tool reported the setting back · PRESENT = a file exists and nothing more (unverified).")
	fmt.Fprintf(w, "N/A rows say %s (nothing here to check) or BYDESIGN (not requested here).\n\n", r.absentEvidence())

	if r.Result.Gaps > 0 {
		fmt.Fprintf(w, "RESULT: %d gap(s) — protections NOT in effect %s.\n", r.Result.Gaps, r.Scope)
		cfgGaps, tcGaps := r.GapCounts()
		fmt.Fprintf(w, "        %d fixable by re-running sch apply, %d no configuration can close (tool too old, does not run, or needs wrapper).\n", cfgGaps, tcGaps)
	} else {
		fmt.Fprintln(w, "RESULT: no gaps.")
	}
	if r.Result.Weaks > 0 {
		wp := r.WeakPresentCount()
		if wp == r.Result.Weaks {
			fmt.Fprintf(w, "        %d row(s) WEAK, all verified only as PRESENT — not evidence of enforcement.\n", r.Result.Weaks)
		} else {
			fmt.Fprintf(w, "        %d row(s) WEAK — not counted as coverage: %d verified only as PRESENT, the rest parsed or observed with a caveat the row states.\n", r.Result.Weaks, wp)
		}
	}
	if r.Result.NADesign > 0 {
		fmt.Fprintf(w, "        %d row(s) N/A — not requested by this host's configuration.\n", r.Result.NADesign)
	}
	if r.Result.NAAbsent > 0 {
		fmt.Fprintf(w, "        %d row(s) N/A — tool or project config absent.\n", r.Result.NAAbsent)
	}
	if n := r.Explained(); n > 0 {
		fmt.Fprintf(w, "        %d row(s) not confirmed: why, what is still in force, and what would settle it: %s (--verbose names the section for each).\n", n, NotConfirmedDoc)
	}
}
