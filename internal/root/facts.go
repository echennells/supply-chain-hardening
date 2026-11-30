//go:build linux || darwin

package root

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"

	"github.com/echennells/supply-chain-hardening/internal/proc"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

var errNotExist = fs.ErrNotExist

// maxSelf caps the sch binary read as a wrapper's bytes.
const maxSelf = 256 << 20

// Tool is a wrapped tool found in an allowlisted, root-owned bin directory.
type Tool struct {
	Name    string // one of wrapper.Names
	Path    string // allowlisted directory + name
	Version string // digits and dots from its --version, or "" (scripts are not run)
	Wrapped bool   // already the sch wrapper
}

// Facts is what root learns by itself; steps depend on nothing else besides
// Options.
type Facts struct {
	Self    []byte // the running sch binary (OpenExec-trusted); nil if not trusted
	SelfErr error
	Tools   []Tool
}

var versionRE = regexp.MustCompile(`[0-9]+(\.[0-9]+){1,3}`)

// Gather finds the wrapped tools in the allowlisted bin directories (judged by
// the trust walk; versions only from native binaries, run through proc), and
// reads the running sch binary through self.
func Gather(ctx context.Context, r *trust.Resolver, allow Allowlist, self func() (*trust.Handle, error)) Facts {
	var f Facts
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
			e, err := safefs.Inspect(d, name)
			if err != nil || (e.Kind != safefs.Regular && e.Kind != safefs.Symlink) {
				continue
			}
			t := Tool{Name: name, Path: rule.Path + "/" + name}
			if e.Kind == safefs.Regular && f.Self != nil && e.SHA256 == selfSum {
				t.Wrapped = true
			} else if h, err := d.OpenFileAt(name); err == nil {
				if out, err := proc.RunTrusted(ctx, h, "--version"); err == nil {
					t.Version = versionRE.FindString(string(out))
				}
				h.Close()
			}
			f.Tools = append(f.Tools, t)
		}
		d.Close()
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
