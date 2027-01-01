//go:build linux || darwin

package projectscan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const maxBranches = 128

var objectID = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)

type gitReader struct {
	ctx      context.Context
	bin, dir string
}
type cappedOutput struct {
	data  bytes.Buffer
	limit int
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	if w.data.Len()+len(p) > w.limit {
		return 0, errors.New("Git output limit reached")
	}
	return w.data.Write(p)
}

// Branch mode requires trusted local Git metadata. Use plumbing only, never
// checkout, filters, diffs, the session PATH or caller-provided Git variables.
func (g gitReader) capture(input string, limit int, args ...string) ([]byte, bool) {
	out := cappedOutput{limit: limit}
	if !g.run(input, &out, args...) {
		return nil, false
	}
	return out.data.Bytes(), true
}

func (g gitReader) run(input string, out io.Writer, args ...string) bool {
	flags := []string{"--no-pager", "--no-replace-objects", "--git-dir=" + g.dir,
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never"}
	cmd := exec.CommandContext(g.ctx, g.bin, append(flags, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "PATH=/usr/bin:/bin", "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "GIT_OPTIONAL_LOCKS=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killFetch(cmd) }
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(input)
	cmd.Stdout = out
	// Git can warn and skip broken refs even when it exits successfully.
	diagnostics := cappedOutput{limit: 4096}
	cmd.Stderr = &diagnostics
	return cmd.Run() == nil && diagnostics.data.Len() == 0
}

func (s *scanner) gitScan(root *os.File, dir string, branches bool, baseline string) {
	s.ref = "branches"
	abs, err := filepath.Abs(dir)
	if err != nil {
		s.unread(".", "Cannot locate repository.")
		return
	}
	opened, openErr := root.Stat()
	current, statErr := os.Lstat(abs)
	if openErr != nil || statErr != nil || !os.SameFile(opened, current) {
		s.unread(".", "Scan directory changed before Git inspection.")
		return
	}
	meta := path.Join(abs, ".git")
	info, err := os.Lstat(meta)
	if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
		s.unread(".", "Use the root of a locally cloned repository with trusted Git metadata.")
		return
	}
	resolver, err := trust.System()
	if err != nil {
		s.unread(".", "Cannot establish trust in Git.")
		return
	}
	defer resolver.Close()
	bin, err := resolver.ResolveExec("/usr/bin/git", trust.Root())
	if err != nil {
		s.unread(".", "Trusted /usr/bin/git unavailable.")
		return
	}
	g := gitReader{s.ctx, bin, meta}
	if baseline != "" {
		s.ref = "baseline"
		if !objectID.MatchString(baseline) {
			s.unread(".", "Expected a full lowercase commit ID for the baseline.")
			return
		}
		kind, ok := g.capture("", 32, "cat-file", "-t", baseline)
		if !ok || string(kind) != "commit\n" {
			s.unread(".", "Cannot read the local baseline commit.")
			return
		}
		s.Baseline = baseline
		s.previous = make(map[string]envRules)
		workIncomplete := s.treeIncomplete
		s.treeIncomplete = false
		s.tree(g, baseline, true)
		s.baseIncomplete = s.treeIncomplete
		s.treeIncomplete = workIncomplete
		s.ref = "worktree"
		s.compareBaseline()
		if !branches || s.done() {
			return
		}
		s.ref = "branches"
	}
	s.readRefs(g)
}

func (s *scanner) readRefs(g gitReader) {
	refs, ok := g.capture("", 256<<10, "for-each-ref", "--format=%(objectname) %(refname) %(symref)", "refs/heads/", "refs/remotes/")
	if !ok || len(refs) == 0 {
		s.unread(".", "No readable local or remote-tracking branch tips.")
		return
	}
	// Preserve every ref in the report but charge file and directory budgets
	// only once per distinct commit. Re-attribute findings for aliases.
	type snapshot struct {
		tip      Tip
		findings []Finding
	}
	seen := make(map[string]snapshot)
	left := 0
	for line := range bytes.Lines(refs) {
		if bytes.HasSuffix(line, []byte(" \n")) {
			left++
		}
	}
	defer func() { s.BranchesLeft = left - s.Branches }()
	for line := range bytes.Lines(refs) {
		if s.done() {
			return
		}
		fields := strings.Split(strings.TrimSuffix(string(line), "\n"), " ")
		if len(fields) != 3 || !objectID.MatchString(fields[0]) {
			s.unread(".", "Unexpected Git ref record.")
			return
		}
		// origin/HEAD typically points at an already listed branch.
		if fields[2] != "" {
			continue
		}
		s.ref, s.commit = fields[1], fields[0]
		if s.Branches >= maxBranches {
			s.unread(".", "Branch limit reached.")
			return
		}
		snap, exists := seen[s.commit]
		if !exists {
			before := s.Files
			s.begin()
			s.tree(g, s.commit, false)
			s.compareBaseline()
			s.correlate()
			snap.tip = Tip{Commit: s.commit, Files: s.Files - before, Complete: !s.treeIncomplete}
			snap.findings = s.Findings[s.start:len(s.Findings):len(s.Findings)]
			seen[s.commit] = snap
		} else {
			for _, f := range snap.findings {
				s.add(f.Severity, f.Rule, f.Path, f.Line, f.Detail)
			}
		}
		snap.tip.Ref = label(s.ref)
		snap.tip.Complete = snap.tip.Complete && !s.stopped
		s.Tips = append(s.Tips, snap.tip)
		s.Branches++
	}
	if s.Branches == 0 {
		s.unread(".", "No direct branch tips found.")
	}
}

type blob struct {
	name, oid  string
	size, keep int
}

func (s *scanner) tree(g gitReader, oid string, baseline bool) {
	listing, ok := g.capture("", 16<<20, "ls-tree", "-rlz", "--full-tree", oid)
	if !ok {
		s.unread(".", "Could not list the tree within limits.")
		return
	}
	var files []blob
	var request strings.Builder

	for record := range bytes.SplitSeq(listing, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		s.entries++
		if s.done() {
			return
		}
		header, raw, found := bytes.Cut(record, []byte{'\t'})
		fields := strings.Fields(string(header))
		if !found || len(fields) != 4 || !objectID.MatchString(fields[2]) || len(raw) > 4096 {
			s.unread(".", "Unexpected Git tree record.")
			return
		}
		name := string(raw)
		if s.leftOut(name) {
			continue
		}
		// Tracked dependencies are project content. Apply normal selection limits.
		if baseline && matchBase(name) != ".gitignore" && !manifestFile(name) && !(s.Extended && sourceFile(name)) {
			continue
		}
		if fields[0] == "120000" || fields[0] == "160000" {
			s.skipLink(name)
			continue
		}
		s.recordEntry(name)
		if !s.selected(name) && (baseline || !attributesFile(name)) {
			continue
		}
		size, err := strconv.Atoi(fields[3])
		if fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") || err != nil || size < 0 {
			s.unread(name, "Skipped a link, special entry or oversized Git blob.")
			continue
		}
		keep := size
		if fontFile(name) || s.Extended && binaryCandidate(name) {
			keep = min(size, fontPrefix)
		}
		if keep > maxFile {
			s.unread(name, "Selected Git blob exceeds the file limit.")
			continue
		}
		if size > (128<<20)-s.gitBytes {
			s.add(Incomplete, "limit", ".", 0, "Git blob transport limit reached.")
			return
		}
		s.gitBytes += size
		s.left -= keep
		if s.done() {
			return
		}

		files = append(files, blob{name, fields[2], size, keep})
		request.WriteString(fields[2] + "\n")
	}
	if len(files) == 0 {
		return
	}
	consume := func(name string, data []byte) {
		switch {
		case attributesFile(name):
			s.attributes(name, data, files)
		case s.Extended && binaryCandidate(name) && pointer(data):
			s.add(Review, "native-helper", name, 0, "Git LFS keeps the content of this file in a tool directory elsewhere. Check the checked out file.")
		case !fontFile(name) && pointer(data):
			s.unread(name, "Git LFS keeps the content of this file elsewhere. Scan the checked out files.")
		default:
			s.inspect(name, data)
		}
	}
	if baseline {
		consume = s.readBase
	}
	dst := batchWriter{files: files, consume: consume, contextDone: s.ctx.Done()}
	if !g.run(request.String(), &dst, "cat-file", "--batch") || dst.done != len(files) {
		s.unread(".", "Cannot read complete Git object responses within limits.")
	}
}
