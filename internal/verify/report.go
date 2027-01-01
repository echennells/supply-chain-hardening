//go:build linux || darwin || windows

// Package verify implements `sch verify`, grading what package-manager
// supply-chain protections are actually enforcing on the host.
//
// Security invariants (rules 1.1, 1.4, 1.8, 1.9, decision 1):
//   - Every path is opened through the ONE fd-based trust walk (internal/trust).
//   - Root runs no subprocesses and never uses the working directory. Ordinary
//     root verification ignores the environment. Only an explicit home check
//     uses the caller home chosen by the CLI.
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
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/projectscan"
	"github.com/echennells/supply-chain-hardening/internal/sources"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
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
	EvidenceStatic     = "STATIC"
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
// Exact 4 keys match docs/verify.md and docs/verify-json-example.json.
type Row struct {
	Status     string `json:"status"`
	Evidence   string `json:"evidence"`
	Protection string `json:"protection"`
	Detail     string `json:"detail"`
}

type rowMeta struct {
	class     string
	skipTools bool
	limits    []string // Whole reasons can themselves contain punctuation.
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
	ExplainedIn            string  `json:"explained_in,omitempty"`
	Generated              string  `json:"generated"`
	DeclaredIntentRecorded *string `json:"declared_intent_recorded"`
	MinAgeHours            *int    `json:"min_age_hours"`
	Result                 Result  `json:"result"`
	Rows                   []Row   `json:"rows"`

	// ProjectFiles names files that no row and no exit code depends on.
	// Null: not looked for (root, or no known working directory).
	ProjectFiles []probe.ProjectFile `json:"project_files"`
	// ProjectSources is what in the project's files, and in those that say what
	// to install, takes packages from elsewhere than the person's own settings.
	ProjectSources []ProjectSource `json:"project_sources"`

	// The opt-in scan is independent of the host row counts.
	ProjectScan *projectscan.Report `json:"project_scan,omitempty"`
	meta        []rowMeta           // unexported parallel slice for --fail-on=config & tools_seen

	options, sysOptions string // those of the recorded apply, for again and againSystem
}

// FormatOptions configures human-readable table formatting.
type FormatOptions struct {
	Verbose bool
	Strict  bool
	FailOn  string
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
	const maxLen = 66
	runes := []rune(s)
	if len(runes) > maxLen {
		const end = maxLen - 3
		prefix := string(runes[:end])
		if runes[end] != ' ' {
			if i := strings.LastIndexByte(prefix, ' '); i > 0 {
				prefix = prefix[:i]
			}
		}
		return strings.TrimRight(prefix, " .") + "..."
	}
	return s
}

func (r *Report) add(status, evidence, protection, detail string, m rowMeta) {
	r.Rows = append(r.Rows, Row{
		Status:     status,
		Evidence:   evidence,
		Protection: sanitizeText(protection),
		Detail:     sanitizeText(detail),
	})
	r.meta = append(r.meta, m)
}

// moveRows moves the rows added from index from on to index at (at <= from),
// keeping their order and the order of the rows between.
func (r *Report) moveRows(from, at int) {
	if at >= from || from >= len(r.Rows) {
		return
	}
	rows := slices.Clone(r.Rows[from:])
	meta := slices.Clone(r.meta[from:])
	copy(r.Rows[at+len(rows):], r.Rows[at:from])
	copy(r.meta[at+len(meta):], r.meta[at:from])
	copy(r.Rows[at:], rows)
	copy(r.meta[at:], meta)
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

// Use the same classification for the table and the exit decision.
func (r Report) gapClass(i int) string {
	if i < len(r.meta) && r.meta[i].class == ClassToolchain {
		return ClassToolchain
	}
	return ClassConfig
}

// GapCounts splits GAP rows into (config, toolchain) counts for --fail-on=config.
func (r Report) GapCounts() (cfgGaps, tcGaps int) {
	for i, row := range r.Rows {
		if row.Status != StatusGAP {
			continue
		}
		if r.gapClass(i) == ClassToolchain {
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

// ExitCode applies the host policy and the optional project check.
// An incomplete requested scan is an operational error, even in report-only mode.
func (r Report) ExitCode(strict bool, failOn string) int {
	if r.ProjectScan != nil {
		if code := r.ProjectScan.ExitCode(strict); code == 2 || (code == 1 && failOn != "never") {
			return code
		}
	}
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
	// A path of its own may have spaces, which JSONText takes for its end.
	r.ProjectFiles, r.ProjectSources = slices.Clone(r.ProjectFiles), slices.Clone(r.ProjectSources)
	for i := range r.ProjectFiles {
		r.ProjectFiles[i].Path = unix.Native(r.ProjectFiles[i].Path)
	}
	for i := range r.ProjectSources {
		r.ProjectSources[i].Path = unix.Native(r.ProjectSources[i].Path)
	}
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return err
	}
	_, err := io.WriteString(w, unix.JSONText(out.String()))
	return err
}

// again is the command that repeats the recorded apply, againSystem that of the
// whole machine. That one writes the person's own files too, so where these have a
// record of their own, theirs comes after it.
func (r Report) again() string { return "sch apply" + r.options }
func (r Report) againSystem() string {
	if r.sysOptions == r.options {
		return r.again()
	}
	return "sch apply" + r.sysOptions + ", and then " + r.again()
}

// FormatTable prints the scannable table and footer matching docs/verify.md.
func FormatTable(w io.Writer, r Report, opts FormatOptions) {
	if r.Scope == rootHomeScope {
		fmt.Fprintln(w, "supply-chain-hardening — root home files only")
		fmt.Fprintln(w, "File matches show recorded content. No package tools were run.")
	} else {
		fmt.Fprintln(w, strings.TrimSpace("supply-chain-hardening — verification "+r.Scope))
	}
	fmt.Fprintf(w, "%s\n", r.Generated)
	if r.DeclaredIntentRecorded != nil {
		age := ""
		if r.MinAgeHours != nil {
			age = fmt.Sprintf(" · age window %dh", *r.MinAgeHours)
		}
		if r.Scope == rootHomeScope {
			fmt.Fprintf(w, "home record from %s%s\n", sanitizeText(*r.DeclaredIntentRecorded), age)
		} else {
			fmt.Fprintf(w, "declared intent recorded %s%s — re-run %s to refresh it\n", sanitizeText(*r.DeclaredIntentRecorded), age, r.again())
		}
	} else if r.Scope == rootHomeScope {
		fmt.Fprintln(w, "No dated home record available.")
	} else {
		age := ""
		if r.MinAgeHours != nil {
			age = fmt.Sprintf(" (checking %dh window)", *r.MinAgeHours)
		}
		fmt.Fprintf(w, "No dated installation record available%s.\n", age)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%-6s %-11s %-32s %s\n", "STATUS", "EVIDENCE", "PROTECTION", "DETAIL")
	fmt.Fprintf(w, "%-6s %-11s %-32s %s\n", "------", "-----------", "--------------------------------", "------")
	for i, row := range r.Rows {
		det := row.Detail
		if !opts.Verbose {
			det = condenseDetail(det)
		}
		if row.Status == StatusGAP {
			det = "[" + r.gapClass(i) + "] " + det
		}
		fmt.Fprintf(w, "%-6s %-11s %-32s %s\n", row.Status, row.Evidence, row.Protection, det)
	}
	fmt.Fprintln(w)
	if !opts.Verbose {
		fmt.Fprintln(w, "(one-line summaries — run with --verbose for the full rationale, or --json for machine output)")
	}
	fmt.Fprintln(w, "EVIDENCE: FUNCTIONAL = observed behavior or session state · PARSED = the tool reported a version or setting · STATIC = setting checked directly by sch · PRESENT = file, tool or settings check (enforcement unverified).")
	failOn := opts.FailOn
	if failOn != "config" && failOn != "never" {
		failOn = "any"
	}
	flags := "--fail-on=" + failOn
	if r.ProjectScan != nil {
		flags += " --project"
		if r.ProjectScan.Extended {
			flags += " --extended"
		}
	}
	if opts.Strict {
		flags += " --strict"
	}
	fmt.Fprintf(w, "Exit %d (%s)\n", r.ExitCode(opts.Strict, failOn), flags)
	if r.Scope == rootHomeScope {
		cfg, tools := r.GapCounts()
		fmt.Fprintf(w, "RESULT: %d file gap(s), %d runtime check(s) unconfirmed. See %s\n", cfg, tools, r.ExplainedIn)
		return
	}
	fmt.Fprintf(w, "N/A rows say %s (nothing here to check) or BYDESIGN (not requested here).\n\n", r.absentEvidence())

	if r.Result.Gaps > 0 {
		fmt.Fprintf(w, "RESULT: %d gap(s) — protections missing or unconfirmed %s.\n", r.Result.Gaps, r.Scope)
		cfgGaps, tcGaps := r.GapCounts()
		fmt.Fprintf(w, "        %d configuration gap(s), %d toolchain gap(s). See the affected rows for details.\n", cfgGaps, tcGaps)
	} else {
		if r.ProjectScan != nil {
			fmt.Fprintln(w, "HOST RESULT: no host gaps. Project findings follow separately.")
		} else {
			fmt.Fprintln(w, "RESULT: no gaps.")
		}
	}
	if r.Result.Weaks > 0 {
		fmt.Fprintf(w, "        %d row(s) WEAK with limited evidence or caveats, including %d PRESENT. See --verbose.\n", r.Result.Weaks, r.WeakPresentCount())
	}
	if r.Result.NADesign > 0 {
		fmt.Fprintf(w, "        %d row(s) N/A — not requested by this host's configuration.\n", r.Result.NADesign)
	}
	if r.Result.NAAbsent > 0 {
		fmt.Fprintf(w, "        %d row(s) N/A — tool absent.\n", r.Result.NAAbsent)
	}
	fmt.Fprintln(w)
	r.formatProject(w)
	if r.ProjectScan != nil {
		fmt.Fprintln(w)
		r.ProjectScan.Print(w)
	}
}

// formatProject says what the rows leave out. Nothing in it is a verdict on the
// project.
func (r Report) formatProject(w io.Writer) {
	const most = 20
	fmt.Fprint(w, "These are your own defaults. A project can change them")
	switch {
	case r.ProjectFiles == nil:
		fmt.Fprintln(w, ", and sch verify did not look for one.")
		return
	case len(r.ProjectFiles) == 0 && len(r.ProjectSources) > 0: // in a file that is no settings file
		fmt.Fprintln(w, ".")
	case len(r.ProjectFiles) == 0:
		fmt.Fprintln(w, ". sch verify found none of the files\nit knows for that, in this folder or above it.")
	default:
		fmt.Fprintln(w, ". These files here can hold such\nsettings. sch verify looks in them only for where packages come from, and for an\nolder version of a tool that the project asks for:")
		names, notes := []string{}, []string{}
		for _, f := range r.ProjectFiles {
			note := strings.Join(f.Tools, ", ")
			if filepath.Base(f.Path) == "package.json" {
				note += " (only for the version)"
			} else if !sources.Knows(f.Path) {
				note += " (not opened)"
			}
			names, notes = append(names, unix.Native(f.Name)), append(notes, note)
		}
		formatPairs(w, names, notes, most)
	}
	if len(r.ProjectSources) == 0 {
		return
	}
	fmt.Fprintln(w, "\nThese lines bring in package sources that your own settings do not name, or change how\nyour tools reach a source. That changes no result above. If you do not know them, find\nout before you install:")
	names, notes := []string{}, []string{}
	for _, s := range r.ProjectSources {
		name := unix.Native(s.name)
		if s.Line > 0 {
			name = fmt.Sprintf("%s line %d", name, s.Line)
		}
		names, notes = append(names, name), append(notes, s.what)
	}
	formatPairs(w, names, notes, most)
}

func formatPairs(w io.Writer, names, notes []string, most int) {
	width := 0
	for i := range names {
		names[i] = sanitizeText(names[i])
		if i < most {
			width = max(width, min(60, utf8.RuneCountInString(names[i])))
		}
	}
	for i := range names[:min(most, len(names))] {
		fmt.Fprintf(w, "  %-*s  %s\n", width, names[i], notes[i])
	}
	if n := len(names) - most; n > 0 {
		fmt.Fprintf(w, "  and %d more, all of them in --json\n", n)
	}
}
