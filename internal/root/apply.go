//go:build linux || darwin || windows

package root

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// maxConfigFile caps existing config files root reads for merging/self-check.
const maxConfigFile = 16 << 20

// Recovery records accept only ordinary permissions. Refuse the write
// before saving a copy or producing a record that remove cannot read.
const unrecordableMode = "special permission bits on this configuration cannot be recorded for removal"

// step is one change root computed. It has no JSON form: nothing outside
// this package can make one, and nothing decodes one.
type step struct {
	op        Op
	dest      string
	mode      fs.FileMode
	content   []byte
	selfCheck selfcheck.Kind // non-empty for root home sudo-coverage files (refuse foreign)
	reason    string
	note      string // for the line of a step that is not refused
}

// compute is the whole of root's plan: templates, Options, Facts.
func compute(o Options, f Facts) ([]step, error) {
	if !o.Configs && !o.EnvLayer && !o.Podman && !o.Wrappers {
		return nil, nil
	}
	var files map[string][]byte
	if o.Configs || o.EnvLayer || o.Podman {
		var err error
		files, err = renderAll(o, f)
		if err != nil {
			return nil, err
		}
	}
	var steps []step
	if o.Configs {
		steps = append(steps, step{
			op: OpMergeNpmrc, dest: "/etc/npmrc", mode: configFileMode,
			content: files[render.EtcNpmrc], reason: "system-wide npm hardening (merged)",
		})
		if o.NpmGlobalPath != "" {
			dir := filepath.Dir(o.NpmGlobalPath)
			steps = append(steps,
				step{op: OpEnsureDir, dest: dir, mode: configDirMode, reason: "npm global config directory"},
				step{op: OpMergeNpmrc, dest: o.NpmGlobalPath, mode: configFileMode, content: files[render.NpmrcSettings], reason: "npm resolved global config (merged)"},
			)
		}
		if PipConfigDir != "/etc" {
			steps = append(steps, step{op: OpEnsureDir, dest: PipConfigDir, mode: configDirMode, reason: "system-wide pip config directory"})
		}
		steps = append(steps,
			step{op: OpWriteFile, dest: PipConfigDir + "/pip.conf", mode: configFileMode, content: files[render.EtcPipConf], reason: "system-wide pip hardening"},
			step{op: OpEnsureDir, dest: "/etc/uv", mode: configDirMode, reason: "system-wide uv config directory"},
			step{op: OpWriteFile, dest: "/etc/uv/uv.toml", mode: configFileMode, content: files[render.EtcUVToml], reason: "system-wide uv hardening"},
		)
		if f.HasRootHome {
			steps = append(steps,
				step{
					op: OpWriteFile, dest: RootHome + "/.yarnrc.yml", mode: configFileMode,
					content: files[render.UserPrefix+string(selfcheck.Yarn)], selfCheck: selfcheck.Yarn,
					reason: "root's yarn config (sudo coverage)",
				},
				step{op: OpEnsureDir, dest: RootHome + "/.cargo", mode: configDirMode, reason: "root's cargo config directory (sudo coverage)"},
				// DECISION FOR ERIC (D4): v2 renders root's cooldown.toml as a
				// template every run (tasks/cargo.yml:44-57), whatever the file
				// held. Here it is replaced only if root's record says root
				// wrote it (or --accept-overwrite, after a 0600 copy), as every
				// other file root writes; a foreign one is refused. Parity
				// would overwrite a file root did not write with no copy.
				step{
					op: OpWriteFile, dest: RootHome + "/.cargo/cooldown.toml", mode: configFileMode,
					content: files[render.CargoCooldown], reason: "root's cargo cooldown config (sudo coverage)",
				},
			)
			if f.ComposerLayoutError != nil {
				return nil, fmt.Errorf("cannot select root's Composer home: %w", f.ComposerLayoutError)
			}
			if f.SystemUsesDotComposer || (f.SystemComposer.Version == nil && f.RootHasDotComposer && !f.RootHasConfigComposer) {
				if !f.RootHasDotComposer {
					steps = append(steps, step{op: OpEnsureDir, dest: RootHome + "/.composer", mode: configDirMode, reason: "system Composer uses the legacy home directory"})
				}
				steps = append(steps, step{
					op: OpWriteFile, dest: RootHome + "/.composer/config.json", mode: configFileMode,
					content: files[render.UserPrefix+string(selfcheck.Composer)], selfCheck: selfcheck.Composer,
					reason: "root's composer config (sudo coverage)",
				})
			} else {
				steps = append(steps,
					step{op: OpEnsureDir, dest: RootHome + "/.config", mode: xdgConfigDirMode, reason: "root's config directory (sudo coverage)"},
					step{op: OpEnsureDir, dest: RootHome + "/.config/composer", mode: configDirMode, reason: "root's composer config directory (sudo coverage)"},
					step{
						op: OpWriteFile, dest: RootHome + "/.config/composer/config.json", mode: configFileMode,
						content: files[render.UserPrefix+string(selfcheck.Composer)], selfCheck: selfcheck.Composer,
						reason: "root's composer config (sudo coverage)",
					},
				)
			}
		}
	}
	if o.EnvLayer {
		steps = append(steps, envLayerSteps(files)...)
	}
	if o.Podman {
		steps = append(steps,
			step{op: OpEnsureDir, dest: "/etc/containers", mode: configDirMode, reason: "containers policy directory"},
			step{op: OpWriteFile, dest: "/etc/containers/policy.json", mode: configFileMode, content: files[render.ContainersPolicy], reason: "container image registry policy"},
			step{op: OpWriteFile, dest: "/etc/containers/registries.conf", mode: configFileMode, content: files[render.ContainersRegistries], reason: "container registries restriction"},
		)
	}
	if o.Wrappers {
		for _, t := range f.Tools {
			steps = append(steps, step{op: OpWrap, dest: t.Path, mode: wrapperMode, content: f.Self,
				reason: "the sch wrapper for " + t.Name})
		}
	}
	return withHeldNotes(steps, o, f.held), nil
}

// Executor applies root's steps.
type Executor struct {
	Resolver *trust.Resolver
	Allow    Allowlist
	DryRun   bool
	// RecheckPersonal can veto a system write if root's personal
	// installation started or completed since the initial check.
	RecheckPersonal func() error
	// Forget (remove only): paths whose entries remove drops from the record
	// without touching the file or any copy (sch remove --forget), the way
	// out of every refusal. Only an entry remove refuses is dropped (P2D2-2);
	// --forget of one remove would handle is refused and changes nothing. A
	// path not in the record is passed over: sch remove refuses one neither
	// half has.
	Forget []string
}

// installWrapper puts the wrapper in place; a variable so a test can make it
// fail after the tool has moved (I8: the move is then undone).
var installWrapper = safefs.CreateOrReplace

// afterCheck runs between the check of every step and the first write; a
// test makes a racing account change a file there (S3C2-2).
var afterCheck = func() {}

// Apply computes root's steps and applies each in order, then writes the
// record. A context cancelled (a signal) stops it between steps.
//
// Check before write (S3C2-2, v2 parity): every step is checked, as a dry run, before
// anything is written, the record directory and lock file included; if any is
// refused, nothing is written and every other step is reported skipped. Each
// step then checks again as it writes, so a file another account changes in
// between is refused, not written; the run stops there, and the steps after
// it are skipped (those before it stay written, and are recorded).
func (e *Executor) Apply(ctx context.Context, o Options, f Facts) []report.Result {
	f.held = e.held()
	steps, err := compute(o, f)
	if err != nil {
		return []report.Result{{
			Index:   1,
			Op:      string(OpWriteFile),
			Dest:    RecordDir + "/" + RecordName,
			Outcome: report.Refused,
			Detail:  err.Error(),
			Reason:  "root options/templates cannot be rendered",
		}}
	}
	if e.DryRun && len(steps) > 0 && e.lockHeld() {
		// S3C2R2-8: the check sch apply runs before the user half writes
		// (sudo sch root-apply --dry-run). Passing it while another run
		// holds the lock would let the user half write and root then refuse
		// every step.
		return allRefused(steps, "another sch root-apply is running; nothing was changed")
	}
	if !e.DryRun && len(steps) > 0 {
		check := &Executor{Resolver: e.Resolver, Allow: e.Allow, DryRun: true}
		if rs := check.run(ctx, steps, o, f); report.AnyRefused(rs) {
			if !o.SkipRefused || !anyStepSucceeded(rs) {
				return notApplied(rs, "not applied: another step was refused, so nothing was changed")
			}
		}
		afterCheck()
	}
	// A run with no step changes nothing, so it takes no lock and makes
	// neither the record directory nor the lock file (I3-b); a damaged record
	// cannot be replaced by a subsequent apply.
	if !e.DryRun && len(steps) > 0 {
		// One root run at a time (I-g): another run's sweep must not remove
		// this run's temporary files. The lock is the record directory's.
		unlock, err := e.lock()
		if err != nil {
			return allRefused(steps, err.Error())
		}
		defer unlock()
		// A run that had the lock until now can have written more settings.
		if now := e.held(); now != f.held {
			f.held = now
			if steps, err = compute(o, f); err != nil {
				return allRefused(steps, err.Error())
			}
		}
	}
	return e.run(ctx, steps, o, f)
}

// allRefused reports every step refused for one reason, and the record step
// too: it was not written either.
func allRefused(steps []step, why string) []report.Result {
	rs := make([]report.Result, 0, len(steps)+1)
	for i, s := range steps {
		r := refused(s, why)
		r.Index = i + 1
		rs = append(rs, r)
	}
	return append(rs, report.Result{
		Index:   len(rs) + 1,
		Op:      string(OpWriteFile),
		Dest:    RecordDir + "/" + RecordName,
		Outcome: report.Refused,
		Detail:  why,
		Reason:  "root's record of what it wrote",
	})
}

// lockHeld: does another run hold root's lock now? Asked by a dry run, which
// writes nothing: it opens an existing lock file read-only (making neither it
// nor the record directory) and tries a shared lock without waiting, released
// at once. A missing record directory or lock file says no (a run holding the
// lock made both), and so does one this process may not open (a preview as a
// user): the real run's lock() decides. The shared lock is held for a moment
// only; a real run starting in that moment refuses as if a run held it.
func (e *Executor) lockHeld() bool {
	d, err := e.openAllowedDir(OpWriteFile, RecordDir+"/"+RecordName)
	if err != nil {
		return false
	}
	defer d.Close()
	fd, err := unix.Openat(d.Fd(), LockName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !trust.StatInfo(&st).IsRegular() {
		return false
	}
	return errors.Is(unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB), unix.EWOULDBLOCK)
}

// run applies (or, as a dry run, checks) every step, then the record. A real
// run stops at the first refusal; a dry run checks every step.
func (e *Executor) run(ctx context.Context, steps []step, o Options, f Facts) []report.Result {
	rec, prev, recProblem := loadRecord(e)
	results := make([]report.Result, 0, len(steps)+1)
	swept := map[string]bool{}
	pending := map[string]bool{}
	// A missing history is normal on first install. Never replace an
	// unreadable history or discard recovery hashes on a retry.
	if len(steps) > 0 && recProblem != nil && !errors.Is(recProblem, errPrivateNotRoot) {
		if errors.Is(recProblem, ErrDamaged) {
			rs := allRefused(steps, recProblem.Error()+" ("+RecordDir+"/"+RecordName+")")
			rs[0].Detail += DamagedWayOut
			return rs
		}
		return allRefused(steps, recProblem.Error()+"; preserve and check root's records and copies before retrying")
	}
	// A directory change can select the other Composer home. Do not
	// bypass recovery by treating the new destination as a first install.
	for _, s := range steps {
		if s.selfCheck != selfcheck.Composer {
			continue
		}
		for path, old := range rec.Files {
			if path != s.dest && composerNeedsOriginal(path, old) {
				return allRefused(steps, "a pre-existing Composer configuration is still tracked in the other directory; resolve that installation before switching directories")
			}
		}
	}
	var complete func() error
	if !e.DryRun && len(steps) > 0 {
		d, err := e.openAllowedDir(OpWriteFile, RecordDir+"/"+safefs.ApplyPending)
		if err != nil {
			return allRefused(steps, err.Error())
		}
		defer d.Close()
		complete, err = safefs.BeginApply(d, rootUID)
		if err != nil {
			return allRefused(steps, err.Error())
		}
		if e.RecheckPersonal != nil {
			if err := e.RecheckPersonal(); err != nil {
				return allRefused(steps, errors.Join(err, complete()).Error())
			}
		}
	}
	changed := false
	// P2D1-6: every step of a real run judges its file's privacy again
	// (hashPrivate), so a directory closed since the last apply moves the
	// hash out of the 0644 record even when no file changes: any entry that
	// differs is saved. (A dry run does not look, so it does not say so.)
	before := maps.Clone(rec.Files)
	stopped := 0
	for i, s := range steps {
		var r report.Result
		switch {
		case stopped > 0:
			r = report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Skipped, Reason: s.reason,
				Detail: fmt.Sprintf("not applied: step %d was refused", stopped)}
		case ctx.Err() != nil:
			r = refused(s, report.Interrupted)
		default:
			r = e.step(s, o, f, &rec, swept, pending)
			if s.note != "" && r.Outcome != report.Refused {
				r.Detail = strings.TrimPrefix(r.Detail+"; "+s.note, "; ")
			}
		}
		r.Index = i + 1
		if report.Changes(r.Outcome) {
			changed = true
		}
		if r.Outcome == report.Refused && !e.DryRun && !o.SkipRefused && stopped == 0 {
			stopped = i + 1
		}
		results = append(results, r)
	}
	if !e.DryRun && !RecordFilesEqual(before, rec.Files) {
		changed = true
	}
	canStamp := len(steps) > 0 && stopped == 0 && (!report.AnyRefused(results) || (o.SkipRefused && anyStepSucceeded(results)))
	if canStamp {
		wantIntent := intentFromOptions(o, f.Now)
		if changed || !rec.Intent.SamePolicy(&wantIntent) {
			rec.Intent = &wantIntent
			changed = true
		}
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
	if complete != nil && rr.Outcome != report.Refused {
		if err := complete(); err != nil {
			rr.Outcome, rr.Detail = report.Refused, err.Error()
		}
	}
	if recProblem != nil && rr.Detail == "" {
		rr.Detail = recProblem.Error()
	}
	return append(results, rr)
}

// notApplied turns a check's results into a run's that wrote nothing: each
// refusal stays, and each step that would have changed something is skipped.
func notApplied(rs []report.Result, why string) []report.Result {
	out := make([]report.Result, len(rs))
	for i, r := range rs {
		if report.Changes(r.Outcome) {
			r.Outcome, r.Detail = report.Skipped, strings.TrimSuffix(why+"; "+r.Detail, "; ")
		}
		out[i] = r
	}
	return out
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
//
// The lock must still be on the file at the lock's name (XR1-6). A remove
// that finishes unlinks .lock while it holds the lock; a run that opened the
// old file just before could then lock that unlinked inode while a third run
// makes and locks a new .lock, and both would run. So once locked, the name
// is looked at again: it must be the very file locked (same device and
// inode), and that file must still have a link. If not, the run lets go and
// tries again, a few times, then refuses.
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
	for try := 0; try < lockTries; try++ {
		fd, err := lockOnce(d.Fd())
		if err != nil {
			return nil, err
		}
		if fd >= 0 {
			return func() { unix.Close(fd) }, nil
		}
	}
	return nil, fmt.Errorf("the lock file %s/%s was replaced each time it was locked; nothing was changed", RecordDir, LockName)
}

// lockTries is how many times lock takes the lock before it gives up on a
// lock file that keeps being replaced.
const lockTries = 3

// lockOnce opens, judges and locks the lock file once. It returns the locked
// descriptor, or -1 and no error when what it locked is no longer the file at
// the lock's name (lock tries again).
func lockOnce(dirfd int) (int, error) {
	fd, err := openLock(dirfd)
	if err != nil {
		return -1, fmt.Errorf("the lock file: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("the lock file cannot be examined: %v", err)
	}
	info := trust.StatInfo(&st)
	if !info.IsRegular() {
		unix.Close(fd)
		return -1, fmt.Errorf("the lock file %s/%s is not a regular file (mode %06o)", RecordDir, LockName, info.Mode)
	}
	if info.UID != rootUID || info.GID != rootGID || info.Perm()&0o077 != 0 {
		unix.Close(fd)
		return -1, fmt.Errorf("the lock file %s/%s has an unexpected owner or mode (uid %d, gid %d, mode %04o)",
			RecordDir, LockName, info.UID, info.GID, info.Perm())
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return -1, errors.New("another sch root-apply is running; nothing was changed")
		}
		return -1, fmt.Errorf("the lock file cannot be locked: %v", err)
	}
	// XR1-6: what is locked must still be the file at the lock's name.
	var held, named unix.Stat_t
	if err := unix.Fstat(fd, &held); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("the lock file cannot be examined: %v", err)
	}
	if err := unix.Fstatat(dirfd, LockName, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.ENOENT) {
			return -1, nil
		}
		return -1, fmt.Errorf("the lock file cannot be examined: %v", err)
	}
	if !trust.StatInfo(&held).SameFile(trust.StatInfo(&named)) || held.Nlink < 1 {
		unix.Close(fd)
		return -1, nil
	}
	return fd, nil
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

// copyRefused is the refusal of a write that came after the step copied the
// file (cpName, in dest's directory; "" when it made none). The refusal
// names the copy: it may hold a token, and the step's record entry, which
// would have named it, is not written (ZSH1-3; PL2-5 in the caller's half,
// plan.Executor.step). A copy an earlier apply made and the record names is
// said to be named there.
func copyRefused(s step, why, cpName string, rec *Record) report.Result {
	if cpName == "" {
		return refused(s, why)
	}
	named := "which no record names"
	if prev, ok := rec.Files[s.dest]; ok && (prev.Backup == cpName || slices.Contains(prev.EditedBackups, cpName)) {
		named = "which root's record names"
	}
	return refused(s, why+"; the file as it was is in the 0600 copy "+filepath.Join(filepath.Dir(s.dest), cpName)+", "+named)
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

// belowPending (macOS, a dry run): a file in a directory the run would make
// inherits, through the new directories, from the nearest directory that
// exists; it is judged there as the real run's new file will be (decision
// 31), so the check before write sees what the write would refuse.
func (e *Executor) belowPending(s step, pending map[string]bool) error {
	if !safefs.NewFilesInherit() && s.selfCheck != selfcheck.Composer {
		return nil
	}
	top, levels := filepath.Dir(s.dest), 1
	for pending[filepath.Dir(top)] {
		top, levels = filepath.Dir(top), levels+1
	}
	h, err := e.openAllowedDir(OpEnsureDir, top)
	if err != nil {
		return nil // the real run meets it
	}
	defer h.Close()
	if s.selfCheck == selfcheck.Composer {
		if err := safefs.CheckNoDefaultACL(h); err != nil {
			return err
		}
	}
	if s.op == OpEnsureDir {
		return safefs.CheckNewDirBelow(h, levels)
	}
	return safefs.CheckNewBelow(h, levels, uint32(s.mode))
}

func (e *Executor) step(s step, o Options, f Facts, rec *Record, swept, pending map[string]bool) report.Result {
	dir := filepath.Dir(s.dest)
	if e.DryRun && pending[dir] {
		if needsWholeOriginal(s.dest, rec.Files[s.dest]) {
			return refused(s, whatMissing)
		}
		if _, ok := e.Allow.Match(s.op, s.dest); !ok {
			return refused(s, fmt.Sprintf("%s on %s is not on the root allowlist", s.op, trust.Quote(s.dest)))
		}
		if err := e.belowPending(s, pending); err != nil {
			return refused(s, err.Error())
		}
		if s.op == OpEnsureDir {
			pending[s.dest] = true
		}
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(safefs.Created), Reason: s.reason}
	}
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
	case OpEnsureDir:
		out, err := safefs.EnsureDir(h, name, safefs.Options{UID: rootUID, GID: rootGID, Mode: s.mode, DryRun: e.DryRun})
		if err != nil {
			return refused(s, err.Error())
		}
		if out == safefs.Created {
			if e.DryRun {
				pending[s.dest] = true
			} else {
				rec.AddCreatedDir(s.dest)
			}
		}
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(out), Reason: s.reason}
	case OpWriteFile:
		return e.writeFile(h, name, s, o, rec)
	case OpMergeNpmrc:
		return e.mergeNpmrc(h, name, s, rec)
	case OpMergeEnv:
		return e.mergeEnv(h, name, s, o, rec)
	case OpWrap:
		if f.Self == nil {
			return refused(s, "no wrapper bytes: "+fmt.Sprint(f.SelfErr))
		}
		return e.wrap(h, name, s, rec)
	}
	return refused(s, "unknown op")
}

// A previously recorded original is not a new installation when its
// directory, live file or required copy has gone missing.
func needsWholeOriginal(dest string, entry RecordEntry) bool {
	return composerNeedsOriginal(dest, entry) || dest == PipConfigDir+"/pip.conf" && (entry.Prior == PriorBackup || entry.Prior == PriorPreexisting)
}

func composerNeedsOriginal(dest string, entry RecordEntry) bool {
	return (dest == RootHome+"/.composer/config.json" || dest == RootHome+"/.config/composer/config.json") &&
		(entry.Prior == PriorBackup || entry.Prior == PriorPreexisting)
}

// writeFile replaces an existing file only when the record says root wrote
// it, it already holds the new content, selfcheck classifies it as ours (for
// root home sudo-coverage files), or the person passed --accept-overwrite for
// it (then a 0600 copy is made first). Root's own yarn or composer config that
// is not ours is kept, whatever is passed (D3).
func (e *Executor) writeFile(h *trust.Handle, name string, s step, o Options, rec *Record) report.Result {
	if s.selfCheck == selfcheck.Composer {
		meta, err := safefs.Stat(h, name)
		if err != nil {
			return refused(s, err.Error())
		}
		if meta.Kind == safefs.Regular {
			if err := trust.Root().Judge(s.dest, meta.Info); err != nil {
				return refused(s, err.Error())
			}
		} else if meta.Kind == safefs.Missing {
			if err := safefs.CheckNoDefaultACL(h); err != nil {
				return refused(s, err.Error())
			}
		}
	}
	ent, existing, err := safefs.ReadFile(h, name, maxConfigFile)
	if err != nil {
		return refused(s, err.Error())
	}
	opts := safefs.Options{UID: rootUID, GID: rootGID, Mode: s.mode, DryRun: e.DryRun, Prev: rec.sum(s.dest)}
	sum := sha256.Sum256(s.content)
	detail := ""
	cpName := ""
	v2Ours := false
	prevEnt, tracked := rec.Files[s.dest]
	pip := s.dest == PipConfigDir+"/pip.conf"
	if ent.Kind != safefs.Regular && needsWholeOriginal(s.dest, prevEnt) {
		return refused(s, whatMissing)
	}
	if ent.Kind == safefs.Symlink && (pip || s.dest == "/etc/uv/uv.toml" || s.selfCheck != "") {
		return refused(s, safefs.NotRegular(ent.Kind))
	}
	// An edit can happen to match the next policy exactly. Advancing the
	// digest would let a later remove delete that administrator's edit.
	if tracked && ent.Kind == safefs.Regular && ent.SHA256 == sum && !rec.ours(s.dest, ent.SHA256) {
		return refused(s, "changed since the last apply"+ApplyWayOut(s.dest, false))
	}
	if ours := rec.ours(s.dest, ent.SHA256); (ours || !tracked && selfcheck.Classify(s.selfCheck, existing) == selfcheck.Ours) &&
		selfcheck.DropsComposerAudit(s.selfCheck, existing, s.content) {
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Kept, Reason: s.reason, Detail: selfcheck.ComposerAuditKept}
	}
	changed := ent.Kind == safefs.Regular && ent.SHA256 != sum
	if ent.Kind == safefs.Regular && ent.Info.Perm() > 0o777 &&
		(s.selfCheck == "" || !changed || rec.ours(s.dest, ent.SHA256)) {
		return refused(s, unrecordableMode)
	}
	// Composer itself creates files that pass the content check. Without
	// a record the shape permits replacement, but cannot prove ownership.
	unrecordedComposer := changed && !tracked && s.selfCheck == selfcheck.Composer &&
		selfcheck.Classify(s.selfCheck, existing) == selfcheck.Ours
	acceptedPip := pip && changed && !rec.ours(s.dest, ent.SHA256) && o.accepts(s.dest)
	guardComposer := s.selfCheck == selfcheck.Composer && (tracked || unrecordedComposer || !changed)
	if ent.Kind == safefs.Regular && (guardComposer || pip && (tracked || acceptedPip || !changed)) {
		// Only adopt a root-trusted original that the record and restore
		// path can represent. Apply this to metadata-only changes too.
		// An already identical pip file can have another owner. No
		// original contents are copied in this metadata-only case.
		if !pip || changed || tracked {
			if err := trust.Root().Judge(s.dest, ent.Info); err != nil {
				return refused(s, err.Error())
			}
		}
		if ent.Info.Perm() == 0 || ent.Info.Perm()&^0644 != 0 || trust.GroupMayBeOutsideIDMap(ent.Info.GID) {
			return refused(s, "cannot safely restore the original mode or group")
		}
		mode, group, reason := keptModeAndGroup(s.mode, ent)
		if reason != "" {
			return refused(s, reason)
		}
		// System pip replaces the entire file with public policy. The
		// private original stays in its own copy until removal.
		opts.GID = group
		if !pip {
			opts.Mode = mode
		}
		// Public previews receive a redacted record and report that
		// private hashes could not be checked. Root still verifies them.
		if prevEnt.Prior == PriorBackup && !(e.DryRun && unix.Geteuid() != 0) {
			// Validate with the very same checks that removal will use.
			digest, ok := ParseSHA256(prevEnt.BackupSHA256)
			if !ok {
				return refused(s, "missing digest for the original settings")
			}
			check := opts
			check.DryRun = true
			if acceptedPip {
				// Explicit consent covers the edit just read. Verify the
				// original copy against that same live file before saving
				// the edit separately.
				check.Prev = &ent.SHA256
			}
			if _, err := safefs.RestoreBackup(h, name, prevEnt.Backup, digest, maxConfigFile, check); err != nil {
				return refused(s, err.Error())
			}
		}
	}
	if ent.Kind == safefs.Regular && s.selfCheck == "" && !pip {
		// The group stays on the public file too, so sch remove can give the
		// original back to it (priorModeAndGroup).
		_, group, reason := keptModeAndGroup(s.mode, ent)
		ours := rec.ours(s.dest, ent.SHA256)
		if reason == "" {
			opts.GID = group
			if !ours {
				reason = losesReaders(ent)
			}
		}
		// A file that nobody let sch replace gets its own refusal below. The
		// others go only where they are written: an ACL on a file that stays as
		// it is does no harm.
		mine := ours || !changed || o.accepts(s.dest)
		written := changed || ent.Info.UID != rootUID || int(ent.Info.GID) != opts.GID || ent.Info.Perm() != uint32(s.mode)
		if reason != "" && mine && written {
			return refused(s, reason)
		}
	}
	if acceptedPip || unrecordedComposer || (changed && tracked && prevEnt.Prior == PriorPreexisting && rec.ours(s.dest, ent.SHA256)) {
		// Preserve the original before the first content change, including
		// when its bytes initially matched the requested settings.
		opts.Prev = &ent.SHA256
		independent := pip || s.selfCheck == selfcheck.Composer
		if independent {
			if err := checkIndependentCopy(h, name); err != nil {
				return refused(s, err.Error())
			}
		}
		if e.DryRun {
			if !independent {
				if err := safefs.CheckCopy(h, name); err != nil {
					return refused(s, err.Error())
				}
			}
			detail = "after a 0600 copy (pre-existing file)"
		} else if independent {
			// Removal consumes our copy. Never adopt a bystander's copy.
			cp, err := safefs.CopyBeside(h, name)
			if err != nil {
				return refused(s, err.Error())
			}
			cpName = filepath.Base(cp)
			detail = "the old file was copied to " + cp + " (0600)"
		} else {
			cp, reused, err := safefs.CopyBesideDedup(h, name)
			if err != nil {
				return refused(s, err.Error())
			}
			cpName = filepath.Base(cp)
			if reused {
				detail = "an identical 0600 copy already exists at " + cp
			} else {
				detail = "the old file was copied to " + cp + " (0600)"
			}
		}
	} else if ent.Kind == safefs.Regular && ent.SHA256 != sum && !rec.ours(s.dest, ent.SHA256) {
		if s.selfCheck != "" && selfcheck.Classify(s.selfCheck, existing) == selfcheck.Ours {
			if tracked {
				return refused(s, "changed since the last apply"+ApplyWayOut(s.dest, false))
			}
			opts.Prev = &ent.SHA256
			v2Ours = true
		} else if s.selfCheck != "" {
			// D3, v2 parity (tasks/yarn.yml:100-138, tasks/composer.yml:159-224,
			// SCH_UCF_FOREIGN=refuse): root's own config is what `sudo yarn` or
			// `sudo composer` reads, and may hold a registry and its token. One
			// that is not ours is left alone, the run does not fail for it, and
			// there is no override (--accept-overwrite does not reach it).
			return report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Kept, Reason: s.reason,
				Detail: "exists and is not ours, so it was left alone (it may hold a registry and its token); root's own " +
					string(s.selfCheck) + " reads it, not these settings: move it aside, or add them to it, and re-apply"}
		} else if !o.accepts(s.dest) {
			return refused(s, "exists and is not in root's record; pass --accept-overwrite="+s.dest+" to replace it after a 0600 copy")
		} else {
			if e.DryRun {
				if err := safefs.CheckCopy(h, name); err != nil {
					return refused(s, err.Error())
				}
				detail = "after a 0600 copy (--accept-overwrite)"
			} else {
				cp, reused, err := safefs.CopyBesideDedup(h, name)
				if err != nil {
					return refused(s, err.Error())
				}
				cpName = filepath.Base(cp)
				if reused {
					detail = "an identical 0600 copy already exists at " + cp
				} else {
					detail = "the old file was copied to " + cp + " (0600)"
				}
			}
			opts.Prev = &ent.SHA256
		}
	}
	out, err := safefs.CreateOrReplace(h, name, s.content, opts)
	if err != nil {
		return copyRefused(s, err.Error(), cpName, rec)
	}
	if !e.DryRun {
		existHex := ""
		if ent.Kind == safefs.Regular {
			existHex = hex.EncodeToString(ent.SHA256[:])
		}
		entry := RecordEntry{SHA256: hex.EncodeToString(sum[:]), SHA256Private: e.hashPrivate(h, name)}
		switch {
		case ent.Kind == safefs.Missing || v2Ours:
			entry.Prior = PriorAbsent
		case cpName != "":
			gid := ent.Info.GID
			entry.Prior = PriorBackup
			entry.Backup = cpName
			entry.BackupSHA256 = existHex
			entry.PriorMode = ent.Info.Perm()
			entry.PriorGID = &gid
		case ent.Kind == safefs.Regular && ent.SHA256 == sum && !tracked:
			// It already held exactly this content (XR1-3). Where its
			// owner, group or mode differed, apply has just set ours; they
			// are recorded so remove puts back what it safely can, and it
			// is never removed as if sch had made it.
			entry.Prior = PriorPreexisting
			if out != safefs.Unchanged {
				uid, gid := ent.Info.UID, ent.Info.GID
				entry.PriorMode = ent.Info.Perm()
				entry.PriorUID = &uid
				entry.PriorGID = &gid
			}
		}
		rec.SetRewritten(s.dest, entry, existHex)
	}
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(out), Detail: detail, Reason: s.reason}
}

// keptModeAndGroup is how root rewrites an existing file whose other lines it
// keeps (a merged npmrc, /etc/environment): its group stays, and its mode is
// ours less anything the old file did not grant (v2's ucf_mode rule, which v2
// applies to the files whose content it keeps). Nobody can then read the new
// file who could not read the old one (S3C2-1, rule 1.9): its owner becomes
// root, who reads everything anyway, and our modes grant no group or other
// write. A new file is ours: root:root and the step's mode.
//
// One group does not stay: a number that may stand for a group outside the
// id map of the user namespace root runs in (trust.GroupMayBeOutsideIDMap).
// Handing that number back to the kernel would give the file the namespace's
// own group of that number, and its members the old group's access. The file
// becomes root:root instead, and the group and other bits each keep only
// what both had: the old group's members are others now, and root's group
// was among the others before. DECISION FOR ERIC (narrower, never wider): a
// file that really belongs to the namespace's own group of that number loses
// its group access too. Root does not ask the kernel which of the two it is.
// It could: a chown of the old file to the number it shows is refused for a
// group outside the map and granted for the namespace's own (MEASURED by
// review 1 of v3/kept-group-userns, KG1-2, as root of a user namespace). That
// question is a write to a file root has not yet decided to change, so root
// drops the group in both cases instead.
//
// Three files the mode bits alone do not keep safe on rewrite are refused,
// with the reason (S3C2R2-4, S3C2R3-2, asked of the kernel per account in
// readers_linux_test.go):
//   - one with an access ACL, which the rewrite would drop (a group the ACL
//     denied could then read it);
//   - one in a directory with a default POSIX ACL, which the new temp file
//     would inherit and fchmod would unmask (exposing a 0640/0440 file to
//     named ACL entries, S3C2R3-2);
//   - one whose owner may not read it while its group or others may (0044 of
//     uid 1000): made root's, its old owner would read it as group or other.
//
// On macOS (safefs.ReadFile, ACLRefusal) the first is a file whose ACL the
// rewrite would not carry again, or that already reaches past its mode; the
// second does not arise there: the entries a new file inherits are judged
// with its mode when it is made (decision 31).
//
// DECISION FOR ERIC (S3C2R3-3): v2 does not inspect ACLs or owner-denied modes
// before rewriting merged files. Here any of these three stops the apply
// cleanly before writing (rule 1.8, rule 1.9, D2).
func keptModeAndGroup(want fs.FileMode, ent safefs.Entry) (fs.FileMode, int, string) {
	if ent.Kind != safefs.Regular {
		return want, rootGID, ""
	}
	perm := ent.Info.Perm()
	mode := want & fs.FileMode(perm)
	switch {
	case perm > 0o777:
		return 0, 0, unrecordableMode
	case ent.ACLRefusal != "":
		return 0, 0, ent.ACLRefusal + "; left as it is"
	case ent.ACL:
		return 0, 0, "has an ACL, which a rewrite would not keep, so who may read it could change; left as it is"
	case ent.DirDefaultACL:
		return 0, 0, "parent directory has a default ACL, which a rewrite would inherit, so who may read it could change; left as it is"
	case int(ent.Info.UID) != rootUID && perm&0o400 == 0 && mode&0o044 != 0:
		return 0, 0, fmt.Sprintf("its owner (uid %d) may not read it but others may (mode %04o): made root's, uid %d could read it; left as it is",
			ent.Info.UID, perm&0o777, ent.Info.UID)
	}
	if trust.GroupMayBeOutsideIDMap(ent.Info.GID) {
		both := (mode >> 3) & mode & 0o007
		return mode&^0o077 | both<<3 | both, rootGID, ""
	}
	return mode, int(ent.Info.GID), ""
}

// losesReaders says why sch remove could not give a file that is replaced whole
// back to the accounts that read it now, or "". It makes the file root's, and
// keptModeAndGroup keeps every group but one that may be outside the id map.
func losesReaders(ent safefs.Entry) string {
	perm := ent.Info.Perm()
	switch {
	case perm&0o044 == 0o044:
		return ""
	case int(ent.Info.UID) != rootUID && perm&0o400 != 0: // the group bits alone count for an owner in the group
		return fmt.Sprintf("its owner (uid %d) may read it and its group or others may not (mode %04o): sch remove gives a file back as root's, so uid %d could no longer read it; left as it is",
			ent.Info.UID, perm, ent.Info.UID)
	case perm&0o040 != 0 && trust.GroupMayBeOutsideIDMap(ent.Info.GID):
		return fmt.Sprintf("its group (gid %d) may read it and others may not (mode %04o), and that group may be outside this user namespace: sch remove could not give it back; left as it is",
			ent.Info.GID, perm)
	}
	return ""
}

// mergeNpmrc merges our npm block into a root-owned global npmrc (/etc/npmrc,
// /usr/etc/npmrc, /usr/local/etc/npmrc), preserving corporate registries and
// tokens, never widening who can read the file (keptModeAndGroup), and making
// a 0600 copy beside the file whenever any conflicting line is removed.
//
// DECISION FOR ERIC (D1): v2 never merges these files. /etc/npmrc is replaced
// whole from its template (root:root 0644), and a foreign one stops the play
// unless accept_etc_overwrite=true, which copies it 0600 first
// (tasks/preflight.yml:237-298, tasks/npm.yml:35-54); npm's resolved global
// config is replaced whole the same way (ucf_replace npm-global, mode =644,
// owner and group kept; tasks/npm.yml:138-169). v3 merges both, as design.md
// says for "npm's global config": a corporate registry and its token stay in
// place and nothing is refused. Because the token stays, v3 also keeps the old
// file's group and narrower mode where v2 writes 0644 (root:root for
// /etc/npmrc). Replacing whole instead (v2 parity) is Eric's call.
func (e *Executor) mergeNpmrc(h *trust.Handle, name string, s step, rec *Record) report.Result {
	ent, existing, err := safefs.ReadFile(h, name, maxConfigFile)
	if err != nil {
		return refused(s, err.Error())
	}
	if ent.Kind != safefs.Missing && ent.Kind != safefs.Regular {
		return refused(s, safefs.NotRegular(ent.Kind))
	}
	// npm config set --location=global writes the file again without comments,
	// and sch's marks go with them. base is the file without sch's settings.
	base, unmarked := existing, false
	prevEnt, tracked := rec.Files[s.dest]
	if ent.Kind == safefs.Regular && !npmrc.Marked(existing) {
		rest, missing, _ := npmrc.Unmarked(existing, s.content, nil)
		if _, rewritten := npmrc.OwnBlock(existing); rewritten || tracked && len(missing) == 0 {
			base, unmarked = rest, true
		}
	}
	res, err := npmrc.MergeWithOptions(base, ent.Kind == safefs.Regular, s.content, npmrc.Options{
		RemoveBefore:        true,
		KeepOwnScriptBlock:  true,
		WarnWildcardExclude: true,
	})
	if err != nil {
		return refused(s, err.Error())
	}
	mode, gid, why := keptModeAndGroup(s.mode, ent)
	if why != "" {
		return refused(s, why)
	}
	var notes []string
	if unmarked {
		notes = append(notes, "the marks around sch's settings were gone (npm rewrites the file without comments); put back")
	}
	notes = append(notes, res.Notes...)
	// DECISION FOR ERIC (decision 22, B+): keep merging system npmrc files
	// (preserving RHEL prefix=/usr/local, corporate registries/proxies/CAs,
	// and narrower 0600/0640 modes), and warn loudly — key names only, never
	// printing secret values (rule 1.9) — when a world-readable file carries
	// credential keys or auth-bearing URLs.
	if mode&0o004 != 0 {
		if creds := npmrc.CredentialKeys(res.Content); len(creds) > 0 {
			notes = append(notes, fmt.Sprintf("warning: world-readable (%04o) file contains credential key(s) [%s]; move tokens to per-user ~/.npmrc (0600) or restrict file mode",
				mode, strings.Join(creds, ", ")))
		}
	}
	sum := sha256.Sum256(res.Content)
	opts := safefs.Options{UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun}
	cpName := ""
	preexisting := tracked && prevEnt.Prior == PriorPreexisting
	if ent.Kind == safefs.Regular {
		opts.Prev = &ent.SHA256
		if res.Unchanged && ent.Info.Perm() == uint32(mode) && ent.Info.UID == rootUID {
			if !e.DryRun {
				entry := RecordEntry{SHA256: hex.EncodeToString(sum[:]), SHA256Private: e.hashPrivate(h, name)}
				if !tracked {
					entry.Prior = PriorPreexisting
				}
				rec.SetEntryWithPrev(s.dest, entry, hex.EncodeToString(ent.SHA256[:]))
			}
			return report.Result{Op: string(s.op), Dest: s.dest, Outcome: string(safefs.Unchanged), Detail: strings.Join(notes, "; "), Reason: s.reason}
		}
		// P2C1-5 / P2C2-2: back up when MergeWithOptions drops any user line
		// (including matching ignore-scripts=true where res.Copy is false), OR
		// when overwriting a PriorPreexisting file for a new policy window. On
		// already-tracked non-preexisting repeat applies, replacing only an
		// intact managed block preserves every user byte without extra 0600 copies.
		preserves := npmrc.AddedOnlyBlock(base, res.Content, res.BlockLen)
		if unmarked && !tracked {
			preserves = false // the record does not say that these lines are sch's
		}
		if !preserves && tracked && !preexisting {
			preserves = npmrc.PreservesAllUserBytes(existing, res.Content, res.BlockLen)
		}
		if preexisting || res.Copy || !preserves {
			if e.DryRun {
				if err := safefs.CheckCopy(h, name); err != nil {
					return refused(s, err.Error())
				}
				notes = append(notes, "after a 0600 copy")
			} else {
				cp, reused, err := safefs.CopyBesideDedup(h, name)
				if err != nil {
					return refused(s, err.Error())
				}
				cpName = filepath.Base(cp)
				if reused {
					notes = append(notes, "an identical 0600 copy already exists at "+cp)
				} else {
					notes = append(notes, "the old file was copied to "+cp+" (0600)")
				}
			}
		}
	}
	out, err := safefs.CreateOrReplace(h, name, res.Content, opts)
	if err != nil {
		return copyRefused(s, err.Error(), cpName, rec)
	}
	if !e.DryRun {
		existHex := ""
		if ent.Kind == safefs.Regular {
			existHex = hex.EncodeToString(ent.SHA256[:])
		}
		entry := RecordEntry{SHA256: hex.EncodeToString(sum[:]), SHA256Private: e.hashPrivate(h, name)}
		switch {
		case ent.Kind == safefs.Missing:
			entry.Prior = PriorAbsent
		case cpName != "":
			pg := ent.Info.GID
			entry.Prior = PriorBackup
			entry.Backup = cpName
			entry.BackupSHA256 = existHex
			entry.PriorMode = ent.Info.Perm()
			entry.PriorGID = &pg
			// P2C3-1: a file sch made or merged into holds sch's block from
			// that apply; remove puts the copy back without it.
			entry.BackupHasBlock = tracked && (prevEnt.Prior == PriorAbsent || prevEnt.Prior == PriorMergedNpmrc)
		default:
			pg := ent.Info.GID
			entry.Prior = PriorMergedNpmrc
			entry.PriorMode = ent.Info.Perm()
			entry.PriorGID = &pg
		}
		rec.SetEntryWithPrev(s.dest, entry, existHex)
	}
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(out), Detail: strings.Join(notes, "; "), Reason: s.reason}
}

// mergeEnv merges our block into /etc/environment via envfile.Apply, preserving
// every host line outside the markers and refusing malformed markers/control
// chars. Those host lines may hold a secret, so an existing file keeps its
// group (as v2's blockinfile does, D9) and is never made readable by anyone
// who could not read it before (keptModeAndGroup, S3C2-1's rule).
//
// DECISION FOR ERIC: v2's blockinfile sets mode 0644 whatever the file had
// (tasks/shell_env.yml:84-89), so a 0600 or 0640 /etc/environment becomes
// world-readable with its other lines in it. v3 keeps the narrower mode.
// pam_env reads the file as root, so the env layer still applies.
//
// DECISION FOR ERIC (D9, the owner): blockinfile keeps the file's owner; v3
// writes a new file, which root owns. Root reads it anyway; the old owner
// keeps only what the group or other bits give it (a file whose owner was
// denied while its group or others were not is refused, keptModeAndGroup).
// Keeping the owner would mean handing a file root wrote to another account.
//
// /etc/zshenv (macOS, decision 33) is merged the same way, with envfile's
// Zshenv format: the block goes first in the file (decision 37), and each of
// its lines sets a variable only where the environment does not have it
// (decision 35). A host file root does not take as it is is refused, or, for
// the default env layer (EnvLayerDefault, decision 36), left alone with the
// reason: the env layer is then not written, and the rest of the run goes
// on. Every refusal of it names --env-layer=false (zshenvRefusal).
// Where the kept mode lets other accounts not read the file, their zsh skips
// it without a word (MEASURED on macos-15: a 0600 /etc/zshenv), and the
// result says so; and so it does when lines of the host's stand above the
// block, which zsh runs before it.
func (e *Executor) mergeEnv(h *trust.Handle, name string, s step, o Options, rec *Record) report.Result {
	ef := envFormat(s.dest)
	// envRefused: the step's refusal; host says it is the host's file that
	// is not taken (decision 36), not an error of reading or writing it.
	// With it goes what a block an earlier apply wrote leaves in force
	// (zshenvEarlier: ZSH2-4, ZFU1-3), from seen, the file as root read it
	// (nil until then), and zwc, a /etc/zshenv.zwc beside it.
	var seen []byte
	zwc := false
	envRefused := func(why string, host bool) report.Result {
		earlier := ""
		if s.dest == ZshenvPath {
			earlier = zshenvEarlier(rec, seen, zwc, host)
		}
		return zshenvRefusal(s, o, e.DryRun, earlier, why, host)
	}
	const zwcWhy = "/etc/zshenv.zwc is there, and zsh reads it instead of /etc/zshenv when it is not older, so the block might never be read; take /etc/zshenv.zwc away"
	ent, existing, err := safefs.ReadFile(h, name, maxConfigFile)
	if err != nil {
		if s.dest == ZshenvPath && e.DryRun && unix.Geteuid() != 0 && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) {
			// ZSH2-1: a preview as the person (sch preflight) of a file
			// only root may read. ZFU1-1: what root's apply judges from the
			// file's stat and the entries beside it, in the order it does,
			// the preview judges too; only what is in the file is unchecked.
			if st, serr := safefs.Stat(h, name); serr == nil && st.Kind == safefs.Regular {
				if st.Info.Size > maxConfigFile {
					return envRefused(safefs.TooLarge(h, name).Error(), true)
				}
				if m, zerr := safefs.Stat(h, zshenvShadow); zerr == nil && m.Kind != safefs.Missing {
					zwc = true
					return envRefused(zwcWhy, true)
				}
				if _, _, why := keptModeAndGroup(s.mode, st); why != "" {
					return envRefused(why, true)
				}
			}
			return zshenvUnchecked(s, o, err.Error())
		}
		return envRefused(err.Error(), safefs.IsTooLarge(err))
	}
	if ent.Kind == safefs.Regular {
		seen = existing
	}
	if ent.Kind != safefs.Missing && ent.Kind != safefs.Regular {
		return envRefused("exists and is "+ent.Kind.String()+", not a regular file", true)
	}
	if s.dest == ZshenvPath {
		m, err := safefs.Stat(h, zshenvShadow)
		if err != nil {
			return envRefused(err.Error(), false)
		}
		if m.Kind != safefs.Missing {
			zwc = true
			return envRefused(zwcWhy, true)
		}
	}
	merged, err := ef.Apply(existing, ent.Kind == safefs.Regular, s.content)
	if err != nil {
		var fe *envfile.FileError
		return envRefused(err.Error(), errors.As(err, &fe))
	}
	if int64(len(merged)) > maxConfigFile {
		// ZFU1-4: root does not write a file larger than it reads again.
		return envRefused(fmt.Sprintf("with sch's block it would be larger than root reads (%d MiB), so a later apply, sch verify and sch remove could not read it", maxConfigFile>>20), true)
	}
	sum := sha256.Sum256(merged)
	mode, gid, why := keptModeAndGroup(s.mode, ent)
	if why != "" {
		return envRefused(why, true)
	}
	var notes []string
	if s.dest == ZshenvPath && mode&0o004 == 0 {
		notes = append(notes, fmt.Sprintf("its mode %04o is kept, "+ZshenvOwnerGroupOnly+": the zsh of every other account skips it", mode))
	}
	if n := ef.Above(merged); s.dest == ZshenvPath && n > 0 {
		// ZSH1-7: decision 37 puts a new block first; one the host has since
		// put lines above stays where it is, and those lines run first.
		notes = append(notes, fmt.Sprintf("%d line(s) of the host's stand above sch's block and run before it: a return, an exit, an open quote or a line ending in a backslash among them keeps zsh from the block", n))
	}
	opts := safefs.Options{UID: rootUID, GID: gid, Mode: mode, DryRun: e.DryRun}
	if ent.Kind == safefs.Regular {
		opts.Prev = &ent.SHA256
	}
	prevEnt, tracked := rec.Files[s.dest]
	preexisting := tracked && prevEnt.Prior == PriorPreexisting
	cpName := ""
	if preexisting && ent.Kind == safefs.Regular && ent.SHA256 != sum {
		// P2C2-2 (P2C1-8): file existed identically before sch first ran; save
		// a 0600 copy before overwriting for a new policy window so sch remove
		// restores the original pre-existing bytes verbatim.
		if e.DryRun {
			if err := safefs.CheckCopy(h, name); err != nil {
				return envRefused(err.Error(), false)
			}
			notes = append(notes, "after a 0600 copy")
		} else {
			cp, reused, err := safefs.CopyBesideDedup(h, name)
			if err != nil {
				return envRefused(err.Error(), false)
			}
			cpName = filepath.Base(cp)
			if reused {
				notes = append(notes, "an identical 0600 copy already exists at "+cp)
			} else {
				notes = append(notes, "the old file was copied to "+cp+" (0600)")
			}
		}
	}
	out, err := safefs.CreateOrReplace(h, name, merged, opts)
	if err != nil {
		r := copyRefused(s, err.Error(), cpName, rec)
		return envRefused(r.Detail, false)
	}
	if !e.DryRun {
		existHex := ""
		if ent.Kind == safefs.Regular {
			existHex = hex.EncodeToString(ent.SHA256[:])
		}
		entry := RecordEntry{SHA256: hex.EncodeToString(sum[:]), SHA256Private: e.hashPrivate(h, name)}
		switch {
		case ent.Kind == safefs.Missing:
			entry.Prior = PriorAbsent
		case cpName != "":
			pg := ent.Info.GID
			entry.Prior = PriorBackup
			entry.Backup = cpName
			entry.BackupSHA256 = existHex
			entry.PriorMode = ent.Info.Perm()
			entry.PriorGID = &pg
		case out == safefs.Unchanged && !tracked:
			entry.Prior = PriorPreexisting
		case !tracked && ent.SHA256 == sum:
			// XF1-6 (as XR1-3 for writeFile): the file already held exactly
			// the merged content, sch's block included, and only its owner,
			// group or mode changed. Its block was there before sch, so it
			// stays; remove puts back what it safely can of the rest.
			pu, pg := ent.Info.UID, ent.Info.GID
			entry.Prior = PriorPreexisting
			entry.PriorMode = ent.Info.Perm()
			entry.PriorUID = &pu
			entry.PriorGID = &pg
		case out != safefs.Unchanged:
			pg := ent.Info.GID
			entry.Prior = PriorMergedEnv
			entry.PriorMode = ent.Info.Perm()
			entry.PriorGID = &pg
			// A block that goes first adds no line break to the host's bytes.
			entry.PriorTrimNL = !ef.Top() && len(existing) > 0 && existing[len(existing)-1] != '\n'
		}
		rec.SetEntryWithPrev(s.dest, entry, existHex)
	}
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: e.outcome(out), Detail: strings.Join(notes, "; "), Reason: s.reason}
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
		rec.set(s.dest, sum, e.hashPrivate(h, name))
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
	rec.set(s.dest, sum, e.hashPrivate(h, name))
	if ent.Kind == safefs.Symlink {
		rec.setLink(real, ent.Target)
	} else {
		// The tool keeps its inode, so its mode and ACL: a tool others may
		// not read keeps its hash private (decision 28, hashPrivate).
		rec.set(real, ent.SHA256, e.hashPrivate(h, filepath.Base(real)))
	}
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: "wrapped", Detail: "the tool is at " + real, Reason: s.reason}
}

func (e *Executor) outcome(o safefs.Outcome) string {
	if !e.DryRun {
		return string(o)
	}
	return DryRunOutcome(o)
}

// DryRunOutcome is what a dry run reports for a step whose real run would
// end in o: "would restore" for restored, and so on (unchanged stays
// unchanged). The caller's half of remove uses it too, so both halves say
// the same (it said "would restored").
func DryRunOutcome(o safefs.Outcome) string {
	if o == safefs.Unchanged {
		return string(o)
	}
	switch o {
	case safefs.Created:
		return "would create"
	case safefs.Replaced:
		return "would replace"
	case safefs.Removed:
		return "would remove"
	case safefs.Restored:
		return "would restore"
	}
	return "would " + string(o)
}

func anyStepSucceeded(rs []report.Result) bool {
	recPath := RecordDir + "/" + RecordName
	for _, r := range rs {
		if r.Dest == recPath || r.Op == string(OpEnsureDir) {
			continue
		}
		if r.Outcome != report.Refused && r.Outcome != report.Skipped && r.Outcome != report.Kept && r.Outcome != report.Unchecked {
			return true
		}
	}
	return false
}
