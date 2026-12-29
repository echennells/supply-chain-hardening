//go:build linux || darwin || windows

package root

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/composer"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

var errNotExist = fs.ErrNotExist

// maxSelf caps the sch binary read as a wrapper's bytes.
const maxSelf = 256 << 20

// Tool is a wrapped tool found in an allowlisted, root-owned bin directory.
// Root runs none of them: nothing it writes needs their output (F3 in the
// second review), so it learns only that they are there.
type Tool struct {
	Name    string // one of wrapper.Names
	Path    string // allowlisted directory + name
	Wrapped bool   // already the sch wrapper
}

// Facts is what root learns by itself; steps depend on nothing else besides
// Options.
type Facts struct {
	Now                   time.Time // UTC instant for rolling cutoffs (never reads $TZ)
	Self                  []byte    // the running sch binary (OpenExec-trusted); nil if not trusted
	SelfErr               error
	Tools                 []Tool
	SystemComposer        composer.Build
	SystemUsesDotComposer bool
	ComposerLayoutError   error
	HasRootHome           bool // RootHome exists and is root-trusted
	RootHasDotComposer    bool // RootHome/.composer exists as a directory
	RootHasConfigComposer bool // RootHome/.config/composer exists as a directory
	held                  render.Held
}

// Gather finds the wrapped tools in the allowlisted bin directories (judged by
// the trust walk under the root policy; inspected, never run), inspects root's
// home layout for sudo-coverage configs, records the UTC clock, and reads the
// running sch binary through self.
func Gather(r *trust.Resolver, allow Allowlist, self func() (*trust.Handle, error)) Facts {
	f := Facts{Now: time.Now().UTC()}
	if h, err := self(); err != nil {
		f.SelfErr = err
	} else {
		f.Self, f.SelfErr = readHandle(h, maxSelf)
		h.Close()
	}
	selfSum := sha256.Sum256(f.Self)
	for _, rule := range allow.Rules {
		if !rule.Dir || !slices.Contains(rule.Ops, OpWrap) {
			continue
		}
		d, err := r.OpenDir(rule.Path, trust.Root())
		if err != nil {
			continue
		}
		if !allow.Resolves(rule.Path, d.Path()) {
			d.Close()
			continue
		}
		for _, name := range rule.Names {
			meta, err := safefs.Stat(d, name)
			if err != nil || (meta.Kind != safefs.Regular && meta.Kind != safefs.Symlink) {
				continue
			}
			t := Tool{Name: name, Path: rule.Path + "/" + name}
			// P1R3-5: never open/hash non-root or group/world-writable binaries
			// (R1b), or root files whose size cannot match sch itself.
			if meta.Kind == safefs.Regular && meta.Info.UID == 0 && meta.Info.Mode&0o022 == 0 &&
				f.Self != nil && meta.Info.Size == int64(len(f.Self)) {
				if e, err := safefs.Inspect(d, name); err == nil &&
					e.Kind == safefs.Regular && e.Info.UID == 0 && e.Info.Mode&0o022 == 0 &&
					e.Info.SameFile(meta.Info) && e.SHA256 == selfSum {
					t.Wrapped = true
				}
			}
			f.Tools = append(f.Tools, t)
		}
		d.Close()
	}
	if rh, err := r.OpenDir(RootHome, trust.Root()); err == nil {
		if allow.Resolves(RootHome, rh.Path()) {
			f.HasRootHome = true
			// The system launcher can be different from the one on a user's
			// search path. Never use a caller-supplied location for root.
			f.SystemComposer = composer.System(r)
			if f.SystemComposer.Version != nil {
				f.SystemUsesDotComposer, f.ComposerLayoutError = f.SystemComposer.RootDotHome(r, RootHome)
			}
			if e, err := safefs.Stat(rh, ".composer"); err == nil && e.Kind == safefs.Directory {
				f.RootHasDotComposer = true
			}
			if e, err := safefs.Stat(rh, ".config"); err == nil && e.Kind == safefs.Directory {
				if cfg, err := r.OpenDir(RootHome+"/.config", trust.Root()); err == nil {
					if allow.Resolves(RootHome+"/.config", cfg.Path()) {
						if ce, err := safefs.Stat(cfg, "composer"); err == nil && ce.Kind == safefs.Directory {
							f.RootHasConfigComposer = true
						}
					}
					cfg.Close()
				}
			}
		}
		rh.Close()
	}
	return f
}

func readHandle(h *trust.Handle, max int64) ([]byte, error) {
	if h.Info().Size > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", trust.Quote(h.Path()), max)
	}
	b, err := io.ReadAll(io.LimitReader(io.NewSectionReader(h.File(), 0, max+1), max+1))
	if err != nil || int64(len(b)) > max {
		return nil, fmt.Errorf("%s cannot be read", trust.Quote(h.Path()))
	}
	return b, nil
}

// SelfExe opens the running sch for use as a wrapper's bytes: through the
// trust walk from "/", as an executable root may copy (OpenExec: root-owned
// all the way, executable, not on a user mount), and on Linux checked to be
// the very inode running (/proc/self/exe). Root never copies an sch it
// cannot trust into a root-run place (rule 1.7).
func SelfExe() (*trust.Handle, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	r, err := trust.System()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return selfExe(r, path, runningExe)
}

func selfExe(r *trust.Resolver, path string, running func() (trust.Info, error)) (*trust.Handle, error) {
	h, err := r.OpenExec(path, trust.Root())
	if err != nil {
		return nil, fmt.Errorf("the running sch is not trusted for root: %v", err)
	}
	if running != nil {
		info, err := running()
		if err != nil || !info.SameFile(h.Info()) {
			h.Close()
			return nil, fmt.Errorf("the running sch is not the file at %s", trust.Quote(h.Path()))
		}
	}
	return h, nil
}
