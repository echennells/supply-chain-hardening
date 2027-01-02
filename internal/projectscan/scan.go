//go:build linux || darwin || windows

package projectscan

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

const (
	High        = "high"
	Review      = "review"
	Incomplete  = "incomplete"
	Accepted    = "accepted" // unread, and the caller said so in advance
	maxFile     = 512 << 10
	maxTotal    = 32 << 20
	maxEntries  = 200000
	maxFindings = 200
	maxDepth    = 48
	maxKept     = 16 << 20 // names that stay in memory for one tree
)

type Finding struct {
	Severity string `json:"severity"`
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	Line     int    `json:"line,omitempty"`
	Ref      string `json:"ref"`
	Commit   string `json:"commit,omitempty"`
	Detail   string `json:"detail"`
}

// Tip ties the coverage count to the exact revision that was read.
type Tip struct {
	Files    int    `json:"files_examined"`
	Complete bool   `json:"complete"`
	Ref      string `json:"ref"`
	Commit   string `json:"commit"`
}

type Report struct {
	SkippedLinks int       `json:"skipped_links,omitempty"`
	LinkExamples []string  `json:"link_examples,omitempty"`
	Tips         []Tip     `json:"tips,omitempty"`
	Extended     bool      `json:"extended,omitempty"`
	Remote       bool      `json:"remote,omitempty"`
	Files        int       `json:"files_examined"`
	SourceFiles  int       `json:"source_files_examined,omitempty"`
	Baseline     string    `json:"baseline,omitempty"`
	Branches     int       `json:"branch_tips_examined"`
	Complete     bool      `json:"complete"`
	Findings     []Finding `json:"findings"`
	Excluded     []string  `json:"excluded,omitempty"`
	BranchesLeft int       `json:"branch_tips_left_out,omitempty"`
	Programs     int       `json:"programs_not_read,omitempty"`
	Modules      int       `json:"module_folders_not_read,omitempty"`
	Notes        []Note    `json:"notes,omitempty"`
}

func (r Report) ExitCode(strict bool) int {
	if !r.Complete {
		return 2
	}
	for _, f := range r.Findings {
		if f.Severity == High || strict && f.Severity != Accepted {
			return 1
		}
	}
	return 0
}

func (r Report) Print(w io.Writer) {
	if r.Baseline != "" {
		fmt.Fprintf(w, "Comparing selected project settings and scripts with commit %s.\n", r.Baseline)
	}
	fmt.Fprintf(w, "Project scan examined %d file(s) and %d branch tip(s).\n", r.Files, r.Branches)
	if r.SkippedLinks > 0 {
		fmt.Fprintf(w, "Skipped %d link(s) or submodule(s). Review them separately.\n", r.SkippedLinks)
	}
	if r.SourceFiles > 0 {
		fmt.Fprintf(w, "Looked for hidden code in %d source file(s).\n", r.SourceFiles)
	}
	if r.Programs > 0 {
		fmt.Fprintf(w, "Did not read %d file(s) that look like a program or a model.\n", r.Programs)
	}
	if r.Modules > 0 {
		fmt.Fprintf(w, "Did not read %d folder(s) with installed packages (node_modules).\n", r.Modules)
	}
	for _, name := range r.Excluded {
		fmt.Fprintf(w, "Left out as you asked: %s\n", strconv.QuoteToASCII(name))
	}
	if r.BranchesLeft > 0 {
		fmt.Fprintf(w, "%d branch tip(s) were not examined.\n", r.BranchesLeft)
	}
	if r.Remote && len(r.Tips) == 1 {
		fmt.Fprintf(w, "Scanned remote tip %s@%s.\n", strconv.QuoteToASCII(r.Tips[0].Ref), r.Tips[0].Commit)
	}
	for _, f := range r.Findings {
		where := strconv.QuoteToASCII(f.Path)
		if f.Line > 0 {
			where += fmt.Sprintf(" line %d", f.Line)
		}
		ref := strconv.QuoteToASCII(f.Ref)
		if f.Commit != "" {
			ref += "@" + f.Commit
		}
		fmt.Fprintf(w, "%s [%s] %s %s — %s\n", strings.ToUpper(f.Severity), f.Rule, ref, where, f.Detail)
	}
	if !r.Complete {
		fmt.Fprintln(w, "INCOMPLETE — coverage is partial.")
	} else if r.Files == 0 && r.SourceFiles == 0 && len(r.Findings) == 0 {
		fmt.Fprintln(w, "No selected files found. This scan provides no evidence about the project.")
	} else if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No selected indicators found. Other project code remains unassessed.")
	}
	if len(r.Notes) > 0 {
		fmt.Fprintln(w, "\nWhat sch can stop in this project. These are no findings:")
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "  %s: %s", strconv.QuoteToASCII(n.Path), n.Detail)
		names := n.Packages
		if n.More > 0 {
			names = append(slices.Clone(names), strconv.Itoa(n.More)+" more")
		}
		if len(names) > 0 {
			fmt.Fprintf(w, " Packages: %s.", strings.Join(names, ", "))
		}
		fmt.Fprintln(w)
	}
}

// Options selects independent read-only checks. The zero value reads local files only.
type Options struct {
	Branches, Extended bool
	Baseline, Remote   string
	Exclude            []string // Files and folders to leave out, relative to the project. The report names them.
	// AcceptUnread names files that may stay unread, by the path in the report.
	AcceptUnread []string
	RemoteAuth   io.Reader // Explicit HTTPS Basic credentials, read once. Never inferred from the environment.
}

// Inspect reads project files as data. Only explicit revision or remote checks use Git.
func Inspect(dir string, opt Options) Report {
	return InspectContext(context.Background(), dir, opt)
}

// InspectContext cancels Git and remote requests when the caller stops. The
// scan looks at its budget between files and inside of the slower rules. If it
// still does not come to its end, such as on a file system that hangs, this
// gives up and says so.
func InspectContext(parent context.Context, dir string, opt Options) Report {
	budget := 45 * time.Second
	if opt.Remote != "" {
		budget = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	return within(ctx, func() Report { return inspectProject(ctx, dir, opt) }, 10*time.Second)
}

func within(ctx context.Context, scan func() Report, grace time.Duration) Report {
	done := make(chan Report, 1)
	go func() {
		defer func() {
			// A mistake in a rule must not look like a scan that found nothing.
			if recover() != nil {
				done <- Report{Findings: []Finding{{Severity: Incomplete, Rule: "limit", Path: ".", Ref: "worktree", Detail: "The scan failed on a file of this project, and what it had found is lost. Scan its folders one by one, and report this fault of sch."}}}
			}
		}()
		done <- scan()
	}()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
	}
	select {
	case r := <-done:
		return r
	case <-time.After(grace):
		return Report{Findings: []Finding{{Severity: Incomplete, Rule: "limit", Path: ".", Ref: "worktree", Detail: "The scan did not end in time, and what it had found is lost. Scan smaller folders."}}}
	}
}

func inspectProject(ctx context.Context, dir string, opt Options) Report {
	s := scanner{Report: Report{Complete: true, Findings: []Finding{}}, ctx: ctx, left: maxTotal, ref: "worktree", exclude: make(map[string]bool), ownNpmrc: make(map[string]bool)}
	if !UserAllowed() {
		s.unread(".", "Project scans require an ordinary account.")
		return s.Report
	}
	s.Extended = opt.Extended
	s.accepted = opt.AcceptUnread
	s.Remote = opt.Remote != ""
	for _, name := range opt.Exclude {
		s.exclude[name] = false
	}
	if opt.RemoteAuth != nil && !s.Remote {
		s.unread(".", "Remote authentication requires a remote URL.")
		return s.Report
	}
	if s.Remote {
		s.remote(opt)
		return s.finish()
	}
	if opt.Baseline != "" {
		s.priorScripts = make(map[scriptKey][32]byte)
	}
	s.begin()
	root, err := openRoot(dir)
	if err != nil {
		s.unread(".", "Cannot open the scan directory.")
		return s.Report
	}
	defer root.Close()
	s.parents(dir)
	s.walk(root, "", 0)
	s.correlate()
	if (opt.Branches || opt.Baseline != "") && !s.done() {
		s.gitScan(root, dir, opt.Branches, opt.Baseline)
	}
	return s.finish()
}

func (s *scanner) finish() Report {
	s.done()
	s.noteMembers()
	s.Notes = slices.DeleteFunc(s.Notes, func(n Note) bool { return n.Rule == "install-scripts" && s.ownNpmrc[path.Dir(n.Path)] })
	for i, n := range s.Notes {
		if (n.Rule == "own-scripts" || n.Rule == "workspace-scripts") && s.ownNpmrc["."] {
			// MEASURED: pnpm 11 and 12, Yarn 1 and Yarn 4 do not read it there.
			s.Notes[i].Detail += " The project's .npmrc switches them off, but only for npm, Bun and pnpm 10."
		}
	}
	for name, met := range s.exclude {
		if met {
			s.Excluded = append(s.Excluded, label(name))
		} else {
			// Also if there are too many other notes.
			s.Notes = append(s.Notes, Note{Rule: "exclude", Path: label(name), Detail: "The scan met no file or folder of this name to leave out."})
		}
	}
	sort.Strings(s.Excluded)
	sort.Slice(s.Notes, func(i, j int) bool {
		a, b := s.Notes[i], s.Notes[j]
		return a.Rule != "limit" && (b.Rule == "limit" || a.Path < b.Path || a.Path == b.Path && a.Rule < b.Rule)
	})
	// Retain the actual path until sibling matching is finished.
	for i := range s.Findings {
		s.Findings[i].Path = label(s.Findings[i].Path)
	}
	sort.Slice(s.Findings, func(i, j int) bool {
		a, b := s.Findings[i], s.Findings[j]
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line && a.Rule == b.Rule {
			return a.Line < b.Line
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Detail < b.Detail
	})
	return s.Report
}

type scanner struct {
	priorScripts, newTails, changes map[scriptKey][32]byte
	Report
	ctx                                     context.Context
	ref, commit                             string
	left, entries, start, gitBytes          int
	noteBytes, memberBytes, kept, envWork   int
	members                                 []string
	sourceBytes                             int64
	sourceOver, membersOver, notesOver      bool
	initFiles, exclude, ownNpmrc            map[string]bool
	python                                  shadows
	accepted                                []string
	ignores, previous                       map[string]envRules
	stopped, treeIncomplete, baseIncomplete bool
}

func (s *scanner) begin() {
	s.start = len(s.Findings)
	s.treeIncomplete = false
	if s.priorScripts != nil {
		s.newTails = make(map[scriptKey][32]byte)
		s.changes = make(map[scriptKey][32]byte)
	}
	s.kept = 0
	s.initFiles = make(map[string]bool)
	s.ignores = make(map[string]envRules)
	s.python = shadows{files: make(map[string]*shadow), project: make(map[string]bool), inside: make(map[string]bool)}
}

// Correlate only within one tree and one package directory. A branch cannot
// lend a file to an unrelated branch or another package in a monorepo.
func (s *scanner) correlate() {
	for i := s.start; i < len(s.Findings); i++ {
		f := &s.Findings[i]
		if f.Rule == "npm-init" && s.initFiles[path.Dir(f.Path)] {
			f.Severity = High
			f.Detail = "A package script invokes node init and an init entry point is present beside the manifest. Review both."
		}
	}
	s.shadowed()
}

func label(v string) string {
	return strings.Map(func(r rune) rune {
		if !strconv.IsPrint(r) {
			return '\uFFFD'
		}
		return r
	}, v)
}

func (s *scanner) add(severity, rule, name string, line int, detail string) {
	if s.stopped {
		return
	}
	if len(s.Findings) >= maxFindings {
		severity, rule, name, line, detail = Incomplete, "limit", ".", 0, "Too many findings."
		s.stopped = true
	}
	if severity == Incomplete {
		s.Complete = false
		s.treeIncomplete = true
	}
	s.Findings = append(s.Findings, Finding{
		Severity: severity, Rule: rule, Path: name, Line: line, Ref: label(s.ref), Commit: s.commit, Detail: detail,
	})
}

// unread makes the check incomplete, unless the caller accepted this file. Its
// other findings stay, and so does a line in the report.
func (s *scanner) unread(name, detail string) {
	severity := Incomplete
	if name != "." && slices.Contains(s.accepted, name) {
		severity = Accepted
	}
	s.add(severity, "unread", name, 0, detail)
}

// unreadFolder is for more than one file, which a caller cannot accept.
func (s *scanner) unreadFolder(name, detail string) { s.add(Incomplete, "unread", name, 0, detail) }

func (s *scanner) done() bool {
	if !s.stopped && (s.ctx.Err() != nil || s.entries > maxEntries || s.left < 0) {
		s.add(Incomplete, "limit", ".", 0, "Time, entry or byte budget reached.")
		s.stopped = true
	}
	return s.stopped
}

// Descend one component at a time, keeping the parent descriptor open.
// Never follow a candidate link, block on a FIFO or read special files.
func openAt(dirfd int, name string, dir bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
	if dir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(dirfd, name, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (s *scanner) linkedSettings(base string) bool {
	switch fold(base) {
	case ".vscode", "init":
		return true
	case ".claude", ".cursor", ".devcontainer", ".cargo", ".husky", "scripts", "hooks", "bin":
		return s.Extended
	}
	return false
}

func (s *scanner) selected(name string) bool {
	return candidate(name) || (s.Extended && (extraCandidate(name) || (s.priorScripts != nil && sourceFile(name))))
}

// Exact names only. On a file system that tells case apart, NODE_MODULES is an
// ordinary folder of the project. Elsewhere the tools write these spellings.
func skipDir(base string) bool { return base == ".git" || base == "node_modules" }

func (s *scanner) skipLink(name string) {
	s.SkippedLinks++
	if len(s.LinkExamples) < 8 {
		s.LinkExamples = append(s.LinkExamples, label(s.ref+":"+name))
	}
	if s.linkedSettings(matchBase(name)) {
		s.unreadFolder(name, "Skipped a linked automation directory.")
	} else if s.selected(name) || s.Extended && sourceText(name) && path.Ext(name) == ".pth" {
		s.unread(name, "Skipped a linked project file.")
	}
	s.linkedPython(name)
}

// keep charges a name that stays in memory until the end of the tree.
func (s *scanner) keep(name string) bool {
	if s.kept += len(name) + 64; s.kept > maxKept {
		s.left = -1
	}
	return s.kept <= maxKept
}

func (s *scanner) recordEntry(name string) {
	if matchBase(name) == "init" && s.keep(name) {
		s.initFiles[path.Dir(name)] = true
	}
	if initEntry(name) && s.keep(name) {
		s.initFiles[path.Dir(path.Dir(name))] = true
	}
	s.recordPython(name)
}

// leftOut reports a path that the person excluded, or one below it.
func (s *scanner) leftOut(name string) bool {
	if len(s.exclude) == 0 {
		return false
	}
	for ; name != "." && name != "/"; name = path.Dir(name) {
		if _, ok := s.exclude[name]; ok {
			s.exclude[name] = true
			return true
		}
	}
	return false
}

func (s *scanner) walk(d *os.File, prefix string, depth int) {
	if depth > maxDepth {
		s.unreadFolder(prefix, "Directory depth limit reached.")
		return
	}
	for !s.done() {
		entries, err := d.ReadDir(128)
		for _, entry := range entries {
			s.entries++
			if s.done() {
				return
			}
			base := entry.Name()
			name := path.Join(prefix, base)
			if s.leftOut(name) {
				continue
			}
			if skipDir(base) {
				if entry.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
					s.skipLink(name)
				} else if base == "node_modules" {
					s.Modules++
				}
				if s.Extended && base == "node_modules" && strings.Contains("/"+fold(prefix)+"/", "/skills/") {
					s.add(Review, "skill-modules", name, 0, "A skill for an AI agent brings its own packages, which this scan does not read. Inspect them before an agent uses the skill.")
				}
				continue
			}
			if entry.IsDir() {
				sub, e := openAt(int(d.Fd()), base, true)
				if e != nil {
					s.unreadFolder(name, "Cannot open directory.")
					continue
				}
				s.walk(sub, name, depth+1)
				sub.Close()
				continue
			}
			if entry.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				s.skipLink(name)
				continue
			}
			s.recordEntry(name)
			if entry.Type().IsRegular() {
				s.notes(int(d.Fd()), base, name)
			}
			if !s.selected(name) {
				if s.Extended && entry.Type().IsRegular() && sourceText(name) {
					if file, e := openAt(int(d.Fd()), base, false); e == nil {
						s.readSource(name, file)
						file.Close()
					} else {
						s.unread(name, "Cannot open file.")
					}
				}
				continue
			}
			if !entry.Type().IsRegular() {
				s.unread(name, "Skipped a link or special file.")
				continue
			}
			file, e := openAt(int(d.Fd()), base, false)
			if e != nil {
				s.unread(name, "Cannot open file.")
				continue
			}
			s.read(name, file)
			file.Close()
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			s.unreadFolder(prefix, "Cannot enumerate directory.")
			return
		}
	}
}

func (s *scanner) read(name string, file *os.File) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || (!fontFile(name) && !(s.Extended && binaryCandidate(name)) && info.Size() > maxFile) {
		s.unread(name, "File is not regular or exceeds the scan limit.")
		return
	}
	size, limit := info.Size(), int64(maxFile+1)
	if fontFile(name) || (s.Extended && binaryCandidate(name)) {
		limit = fontPrefix
		size = min(size, limit)
	}
	data, err := io.ReadAll(io.LimitReader(file, min(limit, int64(s.left)+1)))
	s.left -= len(data)
	if err != nil || int64(len(data)) != size || s.left < 0 {
		s.unread(name, "Read failed, file changed, or size limit reached.")
		return
	}
	s.inspect(name, data)
}
