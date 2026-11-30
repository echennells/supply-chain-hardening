//go:build linux || darwin

package plan

import (
	"fmt"
	"io"
	"path/filepath"
	"strconv"

	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// maxWrapperBytes caps the binary install_wrapper copies.
const maxWrapperBytes = 512 << 20

// Refused is the outcome of a step that was not applied.
const Refused = "refused"

// Result is what happened to one step.
type Result struct {
	Index   int    `json:"index"` // 1-based position in the plan
	Op      Op     `json:"op"`
	Dest    string `json:"dest"`
	Outcome string `json:"outcome"` // created, replaced, unchanged, moved, refused; "would ..." under dry-run
	Detail  string `json:"detail,omitempty"`
	Reason  string `json:"reason"`
}

// Executor applies a plan.
//
// As root (EUID 0): steps owned by uid 0 are root steps, applied in this
// process only if they are on Allow and resolve there; steps owned by any
// other uid go to RunUser, which runs them in a process running as that uid.
// As a user: only that user's own steps are applied, under the user trust
// policy; the rest are refused.
type Executor struct {
	Resolver *trust.Resolver
	Allow    Allowlist
	DryRun   bool
	EUID     int
	EGID     int
	// RunUser applies steps owned by uid as that uid (root only). nil: refused.
	RunUser func(uid int, steps []Step) ([]Result, error)

	// pending holds the directories a dry run has said it would create, so a
	// later step inside one is reported as it would go, not refused for a
	// directory that does not exist yet. A real apply checks it for real.
	pending map[string]bool
}

// Apply runs every step in order and reports each. A refused step does not stop
// the rest: each later step is checked again on its own, so a step that
// depended on a refused one is refused too.
func (e *Executor) Apply(p *Plan) []Result {
	e.pending = nil
	results := make([]Result, 0, len(p.Steps))
	for i := 0; i < len(p.Steps); {
		s := p.Steps[i]
		uid := s.Owner.UID
		if e.EUID != 0 || uid == 0 {
			r := e.step(s)
			r.Index = i + 1
			results = append(results, r)
			i++
			continue
		}
		// A run of consecutive steps for one user goes to one child.
		j := i
		for j < len(p.Steps) && p.Steps[j].Owner.UID == uid {
			j++
		}
		results = append(results, e.delegate(uid, p.Steps[i:j], i)...)
		i = j
	}
	return results
}

func (e *Executor) delegate(uid int, steps []Step, offset int) []Result {
	var got []Result
	var err error
	if e.RunUser == nil {
		err = fmt.Errorf("no way to run steps as uid %d", uid)
	} else if got, err = e.RunUser(uid, steps); err == nil && len(got) != len(steps) {
		err = fmt.Errorf("the uid %d step runner answered %d results for %d steps", uid, len(got), len(steps))
	}
	out := make([]Result, len(steps))
	for k, s := range steps {
		if err != nil {
			out[k] = refused(s, err.Error())
		} else {
			// The child reports outcomes; what the step was comes from our copy,
			// and its text is kept to one printable line.
			out[k] = Result{Op: s.Op, Dest: s.Dest, Reason: s.Reason, Outcome: oneLine(got[k].Outcome), Detail: oneLine(got[k].Detail)}
		}
		out[k].Index = offset + k + 1
	}
	return out
}

func oneLine(s string) string {
	if printable(s) {
		return s
	}
	return strconv.Quote(s)
}

func refused(s Step, detail string) Result {
	return Result{Op: s.Op, Dest: s.Dest, Outcome: Refused, Detail: detail, Reason: s.Reason}
}

// step applies one step in this process: the root step as root, or a user's
// own step as that user.
func (e *Executor) step(s Step) Result {
	if err := s.Validate(); err != nil {
		return refused(s, err.Error())
	}
	if e.Resolver == nil {
		return refused(s, "no resolver")
	}
	dir, name := filepath.Dir(s.Dest), filepath.Base(s.Dest)
	pol := e.policy()
	opts := safefs.Options{UID: -1, GID: -1, DryRun: e.DryRun}
	if e.EUID == 0 {
		if _, ok := e.Allow.Match(s.Op, s.Dest); !ok {
			return refused(s, fmt.Sprintf("%s on %s is not on the root allowlist", s.Op, trust.Quote(s.Dest)))
		}
		if s.Owner.UID != 0 || s.Owner.GID != 0 {
			return refused(s, "a root step must be owned by 0:0")
		}
		opts.UID, opts.GID = 0, 0
	} else {
		if s.Owner.UID != e.EUID {
			if s.Owner.UID == 0 {
				return refused(s, "a root step: run sch apply as root to apply it")
			}
			return refused(s, "belongs to uid "+strconv.Itoa(s.Owner.UID)+"; this process is uid "+strconv.Itoa(e.EUID))
		}
		if s.Owner.GID != e.EGID {
			opts.GID = s.Owner.GID // the kernel allows only a group the user is in
		}
	}
	if s.Op == MergeNpmrc {
		return refused(s, "merge_npmrc is not implemented in this milestone")
	}
	if e.DryRun && e.pending[dir] {
		return e.inPendingDir(s)
	}
	h, err := e.Resolver.OpenDir(dir, pol)
	if err != nil {
		return refused(s, "untrusted directory: "+err.Error())
	}
	defer h.Close()
	if e.EUID == 0 && !e.Allow.Resolves(dir, h.Path()) {
		return refused(s, fmt.Sprintf("%s resolves to %s, not to the allowlisted directory", trust.Quote(dir), trust.Quote(h.Path())))
	}
	if s.Mode != "" {
		m, _ := ParseMode(s.Mode) // Validate checked it
		opts.Mode = m
	}
	opts.Prev, _ = s.prev()
	var out safefs.Outcome
	switch s.Op {
	case WriteFile:
		out, err = safefs.CreateOrReplace(h, name, []byte(*s.Content), opts)
	case EnsureDir:
		out, err = safefs.EnsureDir(h, name, opts)
	case MoveAside:
		out, err = safefs.MoveAside(h, name, opts)
	case InstallWrapper:
		out, err = e.installWrapper(h, name, s, pol, opts)
	default:
		return refused(s, "unknown op")
	}
	if err != nil {
		return refused(s, err.Error())
	}
	if e.DryRun && s.Op == EnsureDir && out == safefs.Created {
		e.markPending(s.Dest)
	}
	return Result{Op: s.Op, Dest: s.Dest, Outcome: e.outcome(out), Reason: s.Reason}
}

func (e *Executor) markPending(dir string) {
	if e.pending == nil {
		e.pending = map[string]bool{}
	}
	e.pending[dir] = true
}

// inPendingDir is a dry run's answer for a step inside a directory an earlier
// step would create: a new file or directory there would be created; nothing
// can be moved aside or installed over in a directory that is not there yet.
func (e *Executor) inPendingDir(s Step) Result {
	switch s.Op {
	case EnsureDir:
		e.markPending(s.Dest)
		fallthrough
	case WriteFile:
		return Result{Op: s.Op, Dest: s.Dest, Outcome: e.outcome(safefs.Created), Reason: s.Reason}
	case InstallWrapper:
		t, err := e.Resolver.OpenFile(s.Target, e.policy())
		if err != nil {
			return refused(s, "untrusted target: "+err.Error())
		}
		t.Close()
		return Result{Op: s.Op, Dest: s.Dest, Outcome: e.outcome(safefs.Created), Reason: s.Reason}
	}
	return refused(s, "its directory does not exist yet")
}

func (e *Executor) policy() trust.Policy {
	if e.EUID == 0 {
		return trust.Root()
	}
	return trust.User(e.EUID)
}

// installWrapper copies the target binary into place. The target is judged by
// the same trust rule and read through its handle: root never promotes bytes
// another account controls into a root-run location (rule 1.7).
func (e *Executor) installWrapper(dir *trust.Handle, name string, s Step, pol trust.Policy, opts safefs.Options) (safefs.Outcome, error) {
	t, err := e.Resolver.OpenFile(s.Target, pol)
	if err != nil {
		return "", fmt.Errorf("untrusted target: %v", err)
	}
	defer t.Close()
	if t.Info().Size > maxWrapperBytes {
		return "", fmt.Errorf("target %s is larger than %d bytes", trust.Quote(t.Path()), maxWrapperBytes)
	}
	data, err := io.ReadAll(io.LimitReader(t.File(), maxWrapperBytes+1))
	if err != nil || len(data) > maxWrapperBytes {
		return "", fmt.Errorf("target %s cannot be read", trust.Quote(t.Path()))
	}
	return safefs.CreateOrReplace(dir, name, data, opts)
}

func (e *Executor) outcome(o safefs.Outcome) string {
	if !e.DryRun || o == safefs.Unchanged {
		return string(o)
	}
	switch o {
	case safefs.Created:
		return "would create"
	case safefs.Replaced:
		return "would replace"
	case safefs.Moved:
		return "would move"
	}
	return "would " + string(o)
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

// Print writes one line per result. Content is never printed (rule 9).
func Print(w io.Writer, rs []Result) {
	for _, r := range rs {
		line := fmt.Sprintf("%-13s %-15s %s", r.Outcome, r.Op, trust.Quote(r.Dest))
		if r.Detail != "" {
			line += ": " + r.Detail
		} else {
			line += " (" + r.Reason + ")"
		}
		fmt.Fprintln(w, line)
	}
}
