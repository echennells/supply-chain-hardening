//go:build linux || darwin

package projectscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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
func (g gitReader) run(input string, limit int, args ...string) ([]byte, bool) {
	flags := []string{"--no-pager", "--no-replace-objects", "--git-dir=" + g.dir,
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never"}
	cmd := exec.CommandContext(g.ctx, g.bin, append(flags, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "GIT_OPTIONAL_LOCKS=0"}
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(input)
	out := cappedOutput{limit: limit}
	cmd.Stdout = &out
	// Git can warn and skip broken refs even when it exits successfully.
	diagnostics := cappedOutput{limit: 4096}
	cmd.Stderr = &diagnostics
	if cmd.Run() != nil || diagnostics.data.Len() != 0 {
		return nil, false
	}
	return out.data.Bytes(), true
}

func (s *scanner) gitScan(dir string, branches bool, baseline string) {
	s.ref = "branches"
	abs, err := filepath.Abs(dir)
	if err != nil {
		s.unread(".", "Cannot locate repository.")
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
		kind, ok := g.run("", 32, "cat-file", "-t", baseline)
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
	refs, ok := g.run("", 256<<10, "for-each-ref", "--format=%(objectname) %(refname) %(symref)", "refs/heads/", "refs/remotes/")
	if !ok || len(refs) == 0 {
		s.unread(".", "No readable local or remote-tracking branch tips.")
		return
	}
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
		before := s.Files
		s.begin()
		s.tree(g, fields[0], false)
		s.compareBaseline()
		s.correlate()
		s.Tips = append(s.Tips, Tip{Ref: label(s.ref), Commit: s.commit, Files: s.Files - before, Complete: !s.treeIncomplete})
		s.Branches++
	}
	if s.Branches == 0 {
		s.unread(".", "No direct branch tips found.")
	}
}

type blob struct {
	name, oid string
	size      int
}

func (s *scanner) tree(g gitReader, oid string, baseline bool) {
	listing, ok := g.run("", 16<<20, "ls-tree", "-rlz", "--full-tree", oid)
	if !ok {
		s.unread(".", "Could not list the tree within limits.")
		return
	}
	var files []blob
	var request strings.Builder
	total := 0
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
		if strings.Contains("/"+name+"/", "/node_modules/") {
			continue
		}
		if baseline && path.Base(name) != ".gitignore" && path.Base(name) != "package.json" && !(s.Extended && sourceFile(name)) {
			continue
		}
		if path.Base(name) == "init" {
			s.initFiles[path.Dir(name)] = true
		}
		if !s.selected(name) {
			if s.linkedSettings(path.Base(name)) && fields[0] == "120000" {
				s.unread(name, "Skipped linked workspace settings.")
			}
			continue
		}
		size, err := strconv.Atoi(fields[3])
		if fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") || err != nil || size < 0 || size > maxFile {
			s.unread(name, "Skipped a link, special entry or oversized Git blob.")
			continue
		}
		s.left -= size
		if s.done() {
			return
		}
		total += size
		files = append(files, blob{name, fields[2], size})
		request.WriteString(fields[2] + "\n")
	}
	if len(files) == 0 {
		return
	}
	data, ok := g.run(request.String(), total+len(files)*96, "cat-file", "--batch")
	if !ok {
		s.unread(".", "Cannot read selected blobs within limits.")
		return
	}
	for _, f := range files {
		if s.done() {
			return
		}
		header, rest, found := bytes.Cut(data, []byte{'\n'})
		if !found || string(header) != fmt.Sprintf("%s blob %d", f.oid, f.size) || len(rest) <= f.size || rest[f.size] != '\n' {
			s.unread(f.name, "Incomplete Git object response.")
			return
		}
		if baseline {
			s.readBase(f.name, rest[:f.size])
		} else {
			s.inspect(f.name, rest[:f.size])
		}
		data = rest[f.size+1:]
	}
}
