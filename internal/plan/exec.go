//go:build linux || darwin

package plan

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// Executor applies a user's plan, in the user's own process.
type Executor struct {
	Resolver *trust.Resolver
	// Policy is the user's (trust.PrivateGroup or trust.User), or trust.Root()
	// when root itself is the invoker (a container or CI as root).
	Policy trust.Policy
	UID    int // the uid applying the plan; every step must be owned by it
	GID    int
	// Home, when set, confines every dest's directory to this directory as the
	// trust walk finds it (root as invoker: root's passwd home, decision 1).
	Home   string
	DryRun bool
	// Self returns the running sch binary's bytes for install_wrapper.
	Self func() ([]byte, error)

	pending  map[string]bool
	homePath string
}

// Apply runs every step in order and reports each. A refused step does not stop
// the rest: each later step is checked again on its own.
func (e *Executor) Apply(p *Plan) []report.Result {
	e.pending, e.homePath = nil, ""
	if e.Home != "" {
		h, err := e.Resolver.OpenDir(e.Home, e.Policy)
		if err != nil {
			rs := make([]report.Result, len(p.Steps))
			for i, s := range p.Steps {
				rs[i] = refused(s, "home "+err.Error())
				rs[i].Index = i + 1
			}
			return rs
		}
		e.homePath = h.Path()
		h.Close()
	}
	results := make([]report.Result, 0, len(p.Steps))
	for i, s := range p.Steps {
		r := e.step(s)
		r.Index = i + 1
		results = append(results, r)
	}
	return results
}

func refused(s Step, detail string) report.Result {
	return report.Result{Op: string(s.Op), Dest: s.Dest, Outcome: report.Refused, Detail: detail, Reason: s.Reason}
}

func (e *Executor) step(s Step) report.Result {
	if err := s.Validate(); err != nil {
		return refused(s, err.Error())
	}
	if e.Resolver == nil {
		return refused(s, "no resolver")
	}
	if s.Owner.UID != e.UID {
		return refused(s, "belongs to uid "+strconv.Itoa(s.Owner.UID)+"; this process applies uid "+strconv.Itoa(e.UID)+"'s files only")
	}
	if s.Op == MergeNpmrc {
		return refused(s, "merge_npmrc is not implemented in this milestone")
	}
	dir, name := filepath.Dir(s.Dest), filepath.Base(s.Dest)
	if e.DryRun && e.pending[dir] {
		return e.inPendingDir(s)
	}
	h, err := e.Resolver.OpenDir(dir, e.Policy)
	if err != nil {
		return refused(s, "untrusted directory: "+err.Error())
	}
	defer h.Close()
	if e.homePath != "" && h.Path() != e.homePath && !strings.HasPrefix(h.Path(), e.homePath+"/") {
		return refused(s, fmt.Sprintf("%s is outside the home directory %s", trust.Quote(h.Path()), trust.Quote(e.homePath)))
	}
	// I4: a dry run promises nothing this process could not write.
	if e.DryRun {
		if err := unix.Faccessat(h.Fd(), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS); err != nil {
			return refused(s, fmt.Sprintf("%s cannot be written by this account: %v", trust.Quote(h.Path()), err))
		}
	}
	// Decision 5: only a process without privilege may fall back to writing a
	// file in place; root (the invoker itself, in a container or CI) refuses
	// with the reason, whatever it is writing (F2 in the second review).
	opts := safefs.Options{UID: -1, GID: -1, DryRun: e.DryRun, InPlace: os.Geteuid() != 0}
	if s.Owner.GID != e.GID {
		opts.GID = s.Owner.GID // the kernel allows only a group the user is in
	}
	if s.Mode != "" {
		opts.Mode, _ = ParseMode(s.Mode) // Validate checked it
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
		var self []byte
		if e.Self == nil {
			err = fmt.Errorf("no sch binary to copy")
		} else if self, err = e.Self(); err == nil {
			out, err = safefs.CreateOrReplace(h, name, self, opts)
		}
	default:
		return refused(s, "unknown op")
	}
	if err != nil {
		return refused(s, err.Error())
	}
	if e.DryRun && s.Op == EnsureDir && out == safefs.Created {
		e.markPending(s.Dest)
	}
	return report.Result{Op: string(s.Op), Dest: s.Dest, Outcome: e.outcome(out), Reason: s.Reason}
}

func (e *Executor) markPending(dir string) {
	if e.pending == nil {
		e.pending = map[string]bool{}
	}
	e.pending[dir] = true
}

// inPendingDir is a dry run's answer for a step inside a directory an earlier
// step would create.
func (e *Executor) inPendingDir(s Step) report.Result {
	switch s.Op {
	case EnsureDir:
		e.markPending(s.Dest)
		fallthrough
	case WriteFile, InstallWrapper:
		return report.Result{Op: string(s.Op), Dest: s.Dest, Outcome: e.outcome(safefs.Created), Reason: s.Reason}
	}
	return refused(s, "its directory does not exist yet")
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
