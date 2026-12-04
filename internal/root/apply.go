//go:build linux || darwin

package root

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// step is one change root computed. It has no JSON form: nothing outside
// this package can make one, and nothing decodes one.
type step struct {
	op      Op
	dest    string
	mode    fs.FileMode
	content []byte
	reason  string
}

// compute is the whole of root's plan: templates, Options, Facts.
func compute(o Options, f Facts) []step {
	var steps []step
	if o.EnvLayer {
		steps = append(steps, step{op: OpWriteFile, dest: envLayerPath, mode: envLayerMode,
			content: renderEnvLayer(o, f), reason: "the env layer for login shells"})
	}
	if o.Wrappers {
		for _, t := range f.Tools {
			steps = append(steps, step{op: OpWrap, dest: t.Path, mode: wrapperMode, content: f.Self,
				reason: "the sch wrapper for " + t.Name})
		}
	}
	return steps
}

// Executor applies root's steps.
type Executor struct {
	Resolver *trust.Resolver
	Allow    Allowlist
	DryRun   bool
}

// installWrapper puts the wrapper in place; a variable so a test can make it
// fail after the tool has moved (I8: the move is then undone).
var installWrapper = safefs.CreateOrReplace

// Apply computes root's steps and applies each in order, then writes the
// record. A context cancelled (a signal) stops it between steps.
func (e *Executor) Apply(ctx context.Context, o Options, f Facts) []report.Result {
	steps := compute(o, f)
	// A run with no step changes nothing, so it takes no lock and makes
	// neither the record directory nor the lock file (I3-b); a damaged record
	// is left for the next run that writes.
	if !e.DryRun && len(steps) > 0 {
		// One root run at a time (I-g): another run's sweep must not remove
		// this run's temporary files. The lock is the record directory's.
		unlock, err := e.lock()
		if err != nil {
			rs := make([]report.Result, 0, len(steps)+1)
			for i, s := range steps {
				r := refused(s, err.Error())
				r.Index = i + 1
				rs = append(rs, r)
			}
			// The record step is reported too: it was not written either.
			rs = append(rs, report.Result{
				Index:   len(rs) + 1,
				Op:      string(OpWriteFile),
				Dest:    RecordDir + "/" + RecordName,
				Outcome: report.Refused,
				Detail:  err.Error(),
				Reason:  "root's record of what it wrote",
			})
			return rs
		}
		defer unlock()
	}
	rec, prev, recProblem := loadRecord(e)
	results := make([]report.Result, 0, len(steps)+1)
	swept := map[string]bool{}
	changed := recProblem != nil && len(steps) > 0
	for i, s := range steps {
		var r report.Result
		if ctx.Err() != nil {
			r = refused(s, "interrupted before this step; nothing was changed for it")
		} else {
			r = e.step(s, o, f, &rec, swept)
		}
		r.Index = i + 1
		if r.Outcome != report.Refused && r.Outcome != string(safefs.Unchanged) {
			changed = true
		}
		results = append(results, r)
	}
	rr := report.Result{Index: len(results) + 1, Op: string(OpWriteFile), Dest: RecordDir + "/" + RecordName, Reason: "root's record of what it wrote"}
	switch {
	case !changed:
		rr.Outcome = string(safefs.Unchanged)
	case e.DryRun:
		rr.Outcome = "would update"
	default:
		if err := saveRecord(e, rec, prev); err != nil {
			rr.Outcome, rr.Detail = report.Refused, err.Error()
		} else {
			rr.Outcome = "updated"
		}
	}
	if recProblem != nil && rr.Detail == "" {
		rr.Detail = recProblem.Error()
	}
	return append(results, rr)
}

// lock makes the record directory if it is missing and takes an exclusive,
// non-blocking flock on a root-only 0600 lock file inside it for the rest of
// the run. Locking a 0600 file rather than the 0755 directory prevents an
// unprivileged local user from blocking root-apply with O_RDONLY LOCK_SH (R3-2).
//
// The lock file's link count is not checked (R4-1): root never writes,
// truncates, chmods or chowns an existing .lock, it only flocks it, so a hard
// link to it gives nothing; and any account on the same filesystem can add
// one (macOS has no protected_hardlinks), which would block every run.
func (e *Executor) lock() (func(), error) {
	pd, err := e.openAllowedDir(OpEnsureDir, RecordDir)
	if err != nil {
		return nil, fmt.Errorf("the record directory: %v", err)
	}
	_, err = safefs.EnsureDir(pd, filepath.Base(RecordDir), safefs.Options{UID: rootUID, GID: rootGID, Mode: recordDirMode})
	pd.Close()
	if err != nil {
		return nil, fmt.Errorf("the record directory: %v", err)
	}
	d, err := e.openAllowedDir(OpWriteFile, RecordDir+"/"+RecordName)
	if err != nil {
		return nil, fmt.Errorf("the record directory: %v", err)
	}
	defer d.Close()
	fd, err := openLock(d.Fd())
	if err != nil {
		return nil, fmt.Errorf("the lock file: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("the lock file cannot be examined: %v", err)
	}
	info := trust.StatInfo(&st)
	if !info.IsRegular() {
		unix.Close(fd)
		return nil, fmt.Errorf("the lock file %s/%s is not a regular file (mode %06o)", RecordDir, LockName, info.Mode)
	}
	if info.UID != rootUID || info.GID != rootGID || info.Perm()&0o077 != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("the lock file %s/%s has an unexpected owner or mode (uid %d, gid %d, mode %04o)",
			RecordDir, LockName, info.UID, info.GID, info.Perm())
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("another sch root-apply is running; nothing was changed")
		}
		return nil, fmt.Errorf("the lock file cannot be locked: %v", err)
	}
	return func() { unix.Close(fd) }, nil
}

// lockOpen: never a link, never a terminal, never a blocking open. O_RDWR,
// not O_RDONLY: where flock is emulated with byte-range locks (NFS), an
// exclusive lock needs a descriptor open for writing. Nothing is written
// through it, and there is no O_TRUNC.
const lockOpen = unix.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC

// lockFchown and lockFchmod are hooks so unit tests can exercise openLock's
// error-cleanup path (closing fd and unlinking .lock on failure; I6-a).
var (
	lockFchown = defaultLockFchown
	lockFchmod = defaultLockFchmod
)

func defaultLockFchown(fd, uid, gid int) error {
	return unix.Fchown(fd, uid, gid)
}

func defaultLockFchmod(fd int, mode uint32) error {
	return unix.Fchmod(fd, mode)
}

// openLock opens the lock file in the record directory dirfd. A lock file
// this run creates (O_EXCL) gets owner 0:0 and mode 0600 on its descriptor
// before use, so neither the umask nor the process's group decides them
// (I4-c); an existing one is only opened, and lock() judges it.
func openLock(dirfd int) (int, error) {
	fd, err := unix.Openat(dirfd, LockName, lockOpen|unix.O_CREAT|unix.O_EXCL, uint32(lockMode))
	if errors.Is(err, unix.EEXIST) {
		return unix.Openat(dirfd, LockName, lockOpen, 0)
	}
	if err != nil {
		return -1, err
	}
	if err := lockFchown(fd, rootUID, rootGID); err != nil {
		unix.Close(fd)
		unix.Unlinkat(dirfd, LockName, 0)
		return -1, fmt.Errorf("its owner cannot be set: %v", err)
	}
	if err := lockFchmod(fd, uint32(lockMode)); err != nil {
		unix.Close(fd)
		unix.Unlinkat(dirfd, LockName, 0)
		return -1, fmt.Errorf("its mode cannot be set: %v", err)
	}
	return fd, nil
}

func refused(s step, detail string) report.Result {
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Refused, Detail: detail, Reason: s.reason}
}

// openAllowedDir opens dest's directory for op: on the allowlist, through the
// trust walk under the root policy, and found where the allowlist says (or
// its platform alias), not somewhere a link led.
func (e *Executor) openAllowedDir(op Op, dest string) (*trust.Handle, error) {
	dir, ok := e.Allow.Match(op, dest)
	if !ok {
		return nil, fmt.Errorf("%s on %s is not on the root allowlist", op, trust.Quote(dest))
	}
	h, err := e.Resolver.OpenDir(dir, trust.Root())
	if err != nil {
		return nil, fmt.Errorf("untrusted directory: %v", err)
	}
	if !e.Allow.Resolves(dir, h.Path()) {
		h.Close()
		return nil, fmt.Errorf("%s resolves to %s, not to the allowlisted directory", trust.Quote(dir), trust.Quote(h.Path()))
	}
	return h, nil
}

func (e *Executor) step(s step, o Options, f Facts, rec *Record, swept map[string]bool) report.Result {
	h, err := e.openAllowedDir(s.op, s.dest)
	if err != nil {
		return refused(s, err.Error())
	}
	defer h.Close()
	if !e.DryRun && !swept[h.Path()] {
		swept[h.Path()] = true
		safefs.SweepTemps(h) // leftovers of a run that was killed (I5)
	}
	name := filepath.Base(s.dest)
	switch s.op {
	case OpWriteFile:
		return e.writeFile(h, name, s, o, rec)
	case OpWrap:
		if f.Self == nil {
			return refused(s, "no wrapper bytes: "+fmt.Sprint(f.SelfErr))
		}
		return e.wrap(h, name, s, rec)
	}
	return refused(s, "unknown op")
}

// writeFile replaces an existing file only when the record says root wrote
// it, it already holds the new content, or the person passed
// --accept-overwrite for it (then a 0600 copy is made first).
func (e *Executor) writeFile(h *trust.Handle, name string, s step, o Options, rec *Record) report.Result {
	ent, err := safefs.Inspect(h, name)
	if err != nil {
		return refused(s, err.Error())
	}
	opts := safefs.Options{UID: rootUID, GID: rootGID, Mode: s.mode, DryRun: e.DryRun, Prev: rec.sum(s.dest)}
	sum := sha256.Sum256(s.content)
	detail := ""
	if ent.Kind == safefs.Regular && ent.SHA256 != sum && !rec.ours(s.dest, ent.SHA256) {
		if !o.accepts(s.dest) {
			return refused(s, "exists and is not in root's record; pass --accept-overwrite="+s.dest+" to replace it after a 0600 copy")
		}
		if e.DryRun {
			detail = "after a 0600 copy (--accept-overwrite)"
		} else {
			cp, err := safefs.CopyBeside(h, name)
			if err != nil {
				return refused(s, err.Error())
			}
			detail = "the old file was copied to " + cp + " (0600)"
		}
		opts.Prev = &ent.SHA256
	}
	out, err := safefs.CreateOrReplace(h, name, s.content, opts)
	if err != nil {
		return refused(s, err.Error())
	}
	rec.set(s.dest, sum)
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(out), Detail: detail, Reason: s.reason}
}

// wrap puts the sch wrapper at a tool's name, as one unit (I8): an existing
// wrapper of ours is refreshed; otherwise the tool moves to name-real and the
// wrapper is installed, and if the install fails the tool moves back.
func (e *Executor) wrap(h *trust.Handle, name string, s step, rec *Record) report.Result {
	ent, err := safefs.Inspect(h, name)
	if err != nil {
		return refused(s, err.Error())
	}
	sum := sha256.Sum256(s.content)
	opts := safefs.Options{UID: rootUID, GID: rootGID, Mode: s.mode, DryRun: e.DryRun}
	if ent.Kind == safefs.Regular && (ent.SHA256 == sum || rec.ours(s.dest, ent.SHA256)) {
		opts.Prev = &ent.SHA256
		out, err := safefs.CreateOrReplace(h, name, s.content, opts)
		if err != nil {
			return refused(s, err.Error())
		}
		rec.set(s.dest, sum)
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(out), Reason: s.reason}
	}
	if ent.Kind != safefs.Regular && ent.Kind != safefs.Symlink {
		return refused(s, "there is no tool here to wrap (it is "+ent.Kind.String()+")")
	}
	real := s.dest + "-real"
	if _, err := safefs.MoveAside(h, name, safefs.Options{DryRun: e.DryRun, Prev: rec.sum(real)}); err != nil {
		return refused(s, err.Error())
	}
	if e.DryRun {
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: "would wrap", Reason: s.reason}
	}
	if _, err := installWrapper(h, name, s.content, opts); err != nil {
		if berr := safefs.MoveBack(h, name); berr != nil {
			return refused(s, fmt.Sprintf("the wrapper could not be installed (%v) and the tool could not be moved back (%v): it is at %s", err, berr, real))
		}
		return refused(s, fmt.Sprintf("the wrapper could not be installed, so the tool was moved back: %v", err))
	}
	rec.set(s.dest, sum)
	if ent.Kind == safefs.Symlink {
		rec.setLink(real, ent.Target)
	} else {
		rec.set(real, ent.SHA256)
	}
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: "wrapped", Detail: "the tool is at " + real, Reason: s.reason}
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
	}
	return "would " + string(o)
}
