//go:build linux || darwin || windows

package projectscan

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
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
	maxFile     = 512 << 10
	maxTotal    = 32 << 20
	maxEntries  = 200000
	maxFindings = 200
	maxDepth    = 48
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
	Baseline     string    `json:"baseline,omitempty"`
	Branches     int       `json:"branch_tips_examined"`
	Complete     bool      `json:"complete"`
	Findings     []Finding `json:"findings"`
}

func (r Report) ExitCode(strict bool) int {
	if !r.Complete {
		return 2
	}
	for _, f := range r.Findings {
		if f.Severity == High || strict {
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
		fmt.Fprintf(w, "Skipped %d link(s) or submodule(s). Review coverage before launch.\n", r.SkippedLinks)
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
	} else if r.Files == 0 {
		fmt.Fprintln(w, "No selected files found. This scan provides no evidence about the project.")
	} else if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No selected indicators found. Other project code remains unassessed.")
	}
}

// Options selects independent read-only checks. The zero value reads local files only.
type Options struct {
	Branches, Extended bool
	Baseline, Remote   string
	RemoteAuth         io.Reader // Explicit HTTPS Basic credentials, read once. Never inferred from the environment.
}

// Inspect reads project files as data. Only explicit revision or remote checks use Git.
func Inspect(dir string, opt Options) Report {
	return InspectContext(context.Background(), dir, opt)
}

// InspectContext cancels Git and remote requests when the caller stops.
func InspectContext(parent context.Context, dir string, opt Options) Report {
	return inspect(parent, dir, opt, nil)
}

func inspect(parent context.Context, dir string, opt Options, launch *launchView) Report {
	budget := 15 * time.Second
	if opt.Remote != "" {
		budget = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	s := scanner{Report: Report{Complete: true, Findings: []Finding{}}, ctx: ctx, left: maxTotal, ref: "worktree", launch: launch}
	if !UserAllowed() {
		s.unread(".", "Project scans require an ordinary account.")
		return s.Report
	}
	s.Extended = opt.Extended
	s.Remote = opt.Remote != ""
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
	s.walk(root, "", 0)
	if launch != nil {
		launch.initFiles = s.initFiles
	}
	s.correlate()
	if (opt.Branches || opt.Baseline != "") && !s.done() {
		s.gitScan(root, dir, opt.Branches, opt.Baseline)
	}
	return s.finish()
}

func (s *scanner) finish() Report {
	s.done()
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
	launch                          *launchView
	priorScripts, newTails, changes map[scriptKey][32]byte
	Report
	ctx                                     context.Context
	ref, commit                             string
	left, entries, start, gitBytes          int
	initFiles                               map[string]bool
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
	s.initFiles = make(map[string]bool)
	s.ignores = make(map[string]envRules)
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

func (s *scanner) unread(name, detail string) { s.add(Incomplete, "unread", name, 0, detail) }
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
	switch strings.ToLower(base) {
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

func skipDir(base string) bool {
	return strings.EqualFold(base, ".git") || strings.EqualFold(base, "node_modules")
}

func (s *scanner) skipLink(name string) {
	s.SkippedLinks++
	if len(s.LinkExamples) < 8 {
		s.LinkExamples = append(s.LinkExamples, label(s.ref+":"+name))
	}
	if s.linkedSettings(matchBase(name)) || s.selected(name) {
		s.unread(name, "Skipped a linked project file or automation directory.")
	}
}

func (s *scanner) recordEntry(name string) {
	if matchBase(name) == "init" {
		s.initFiles[path.Dir(name)] = true
	}
	if initEntry(name) {
		s.initFiles[path.Dir(path.Dir(name))] = true
	}
}

func (s *scanner) walk(d *os.File, prefix string, depth int) {
	if depth > maxDepth {
		s.unread(prefix, "Directory depth limit reached.")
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
			if skipDir(base) {
				continue
			}
			name := path.Join(prefix, base)
			if entry.IsDir() {
				sub, e := openAt(int(d.Fd()), base, true)
				if e != nil {
					s.unread(name, "Cannot open directory.")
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
			if !s.selected(name) {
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
			s.unread(prefix, "Cannot enumerate directory.")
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
	if s.launch != nil {
		if !s.launch.observe(name, info, data) {
			s.unread(name, "Selected file changed before launch.")
			s.stopped = true
			return
		}
		if s.launch.checking {
			return // The first pass already interpreted these exact bytes.
		}
	}
	s.inspect(name, data)
}
