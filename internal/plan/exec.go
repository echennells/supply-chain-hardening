//go:build linux || darwin || windows

package plan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	filepath "path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/gemrc"
	"github.com/echennells/supply-chain-hardening/internal/goenv"
	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Executor applies a user's plan, in the user's own process.
type Executor struct {
	Resolver *trust.Resolver
	// Policy is the user's (trust.PrivateGroup or trust.User), or
	// trust.RootCaller() when root itself is the invoker (a container or CI
	// as root).
	Policy trust.Policy
	UID    int // the uid applying the plan; every step must be owned by it
	GID    int
	// Home, when set, confines every dest's directory to this directory as the
	// trust walk finds it (root as invoker: its home, decisions 1 and 16).
	Home   string
	DryRun bool
	// AcceptForeign allows replacing a foreign self_check user file after
	// making a 0600 copy beside it (--accept-user-overwrite).
	AcceptForeign bool
	// Self returns the running sch binary's bytes for install_wrapper.
	Self func() ([]byte, error)
	// Stop, when set, ends a run between steps (review 2d-polish-1,
	// POL1-3): once it is done, each step not started is refused as
	// interrupted and changes nothing, and the step in progress finishes,
	// so the record the caller writes after Apply names every file the run
	// changed. cmd/sch sets it to the context its stop signals cancel.
	Stop context.Context

	// KnownSHA optionally maps destination paths already present in the user's
	// record.json to their recorded sha256 hex digest. When set:
	//   - writeManagedMarker skips redundant 0600 copies when existing bytes
	//     exactly match KnownSHA[dest] (unmodified sch output),
	//   - mergeNpmrc distinguishes already-tracked repeat block refreshes from
	//     first-time merges where user lines (e.g. ignore-scripts=true) dropped,
	//   - unchanged pre-existing files absent from KnownSHA are marked "preexisting".
	KnownSHA map[string]string

	// CheckShared checks a destination used by two installation records.
	// It runs inside the normal trusted directory walk, before each write.
	CheckShared     func(*trust.Handle, Step, safefs.Entry) error
	IndependentCopy map[string]bool
	// A later policy can displace a setting preserved through several
	// applies. Avoid copying credentials again if the original is intact.
	NpmrcOriginal func(*trust.Handle, string) (bool, error)
	// NpmrcLines are the settings an earlier apply wrote into a tracked
	// npmrc, from the record: npm drops the marks around them (npmrc.Unmarked).
	NpmrcLines map[string][]string
	// Kept, when set, is what to add to the line of a CreateOnly file that
	// stays as the person has it, from its content.
	Kept func(s Step, content []byte) string
	// WayOut, when set, is the end of the refusal of a file the record names:
	// what the person can do about it (cmd/sch knows the record's scope).
	// keep: the file can stay as it is, only the record has to let go of it.
	WayOut func(dest string, keep bool) string

	// Records and CreatedDirs hold per-step pre-sch metadata gathered during
	// the most recent real Apply call so cmd/sch can write record.json without
	// claiming ownership of refused or untouched CreateOnly files. After a dry
	// run Records holds only the CreateOnly files the run would keep
	// (KeptCreate), so the dry run's record check counts the steps the real
	// run's record holds (END1-8).
	Records         map[string]StepRecord
	CreatedDirs     []string
	IncompleteWrite bool // leave the pending marker for manual recovery

	pending  map[string]bool
	homePath string
	// aclRefused: the dests a real run refused for the ACL a new file would
	// inherit (safefs.ErrInheritedACL, macOS); see dropEmptyDirs.
	aclRefused []string
}

// StepRecord summarizes what happened to one WriteFile or MergeNpmrc step on a
// real Apply run so the caller's record.json preserves original pre-sch state.
type StepRecord struct {
	SHA256         string
	ExistingSHA256 string // sha256 of regular file right before this apply (not stored in record.json)
	Prior          string // "absent", "backup", "merged-npmrc", "preexisting", or ""
	Backup         string // basename only
	BackupSHA256   string
	PriorMode      uint32
	PriorUID       *uint32 // with Prior "preexisting": the owner it had (XR1-3)
	PriorGID       *uint32
	KeptCreate     bool // existing CreateOnly file left untouched
	// BackupHasBlock (P2C3-1): the copy is of an npmrc sch made or merged
	// into, sch's block included; remove puts it back without the block.
	BackupHasBlock bool
	// NpmrcUserBytes distinguishes a displaced block alone from a file
	// containing personal settings added since sch created it.
	NpmrcUserBytes bool
	// NpmLines are the settings now in sch's block of an npmrc.
	NpmLines []string
	// PriorUnknown: sch's settings were in this npmrc without their marks and
	// no record named the file, so whether one of them was the person's own
	// before sch is not known. Remove says so.
	PriorUnknown bool
}

// preexisting is the record of a file that already held exactly the content
// a step writes and is not in the record (XR1-3): it is never removed as if
// sch had made it. Where its owner, group or mode differed from the step's,
// the write sets the step's, so what it had is recorded for remove.
func preexisting(wantHex, existHex string, ent safefs.Entry, metaMatched bool) StepRecord {
	sr := StepRecord{SHA256: wantHex, ExistingSHA256: existHex, Prior: "preexisting"}
	if !metaMatched {
		sr.PriorMode = ent.Info.Perm()
		sr.PriorUID = uint32Ptr(ent.Info.UID)
		sr.PriorGID = uint32Ptr(ent.Info.GID)
	}
	return sr
}

func uint32Ptr(v uint32) *uint32 { return &v }

// Apply runs every step in order and reports each. A refused step does not stop
// the rest: each later step is checked again on its own. A done Stop stops it
// between steps.
func (e *Executor) Apply(p *Plan) []report.Result {
	e.IncompleteWrite = false
	e.pending, e.homePath, e.aclRefused = nil, "", nil
	e.Records, e.CreatedDirs = map[string]StepRecord{}, nil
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
		var r report.Result
		if e.Stop != nil && e.Stop.Err() != nil {
			r = refused(s, report.Interrupted)
		} else {
			r = e.step(s)
		}
		r.Index = i + 1
		results = append(results, r)
	}
	e.dropEmptyDirs(results)
	e.listMadeDirs(results)
	return results
}

// listMadeDirs (macOS, a real run; MAC2-1): with the first refusal for the
// ACL entries a new file would inherit, it lists each directory this run made
// and kept that passes such an entry on (safefs.PassesOn), with the command
// that removes it. Removing the entry where it came from is the refusal's way
// out, but a directory made under it keeps its copy, and would hand it to a
// secret another tool writes there later. Nothing changes on Linux.
func (e *Executor) listMadeDirs(results []report.Result) {
	if e.DryRun || len(e.aclRefused) == 0 {
		return
	}
	dirs := e.MadeDirsPassingOn()
	if len(dirs) == 0 {
		return
	}
	for k := range results {
		if results[k].Outcome == report.Refused && results[k].Dest == e.aclRefused[0] {
			results[k].Detail += "; " + safefs.MadeDirsWayOut(dirs)
			return
		}
	}
}

// InheritedRefusals is how many steps the last real Apply refused for the ACL
// entries a new file would inherit (macOS); the first of them lists the
// directories the run made that pass such an entry on (listMadeDirs).
func (e *Executor) InheritedRefusals() int { return len(e.aclRefused) }

// MadeDirsPassingOn lists, in the order they were made, the directories the
// last real Apply made and kept that would pass an allow entry on to a 0600
// file made in them later (safefs.PassesOn; MAC2-1). One that can no longer
// be opened as trusted is listed too: removing its entries is harmless.
func (e *Executor) MadeDirsPassingOn() []string {
	if !safefs.NewFilesInherit() {
		return nil
	}
	var out []string
	for _, d := range e.CreatedDirs {
		h, err := e.Resolver.OpenDir(d, e.Policy)
		if err != nil {
			out = append(out, d)
			continue
		}
		if safefs.PassesOn(h) {
			out = append(out, d)
		}
		h.Close()
	}
	return out
}

// inheritedFrom (macOS, a real run): a file refused for the ACL entries it
// would inherit, in a directory this run made, took them through the new
// directories from the nearest directory that was there before. Removing the
// entry there is the way out, so the refusal names that directory (MAC1-4).
func (e *Executor) inheritedFrom(op Op, dir string, perm uint32) error {
	levels := 0
	for slices.Contains(e.CreatedDirs, dir) {
		levels++
		dir = filepath.Dir(dir)
	}
	if levels == 0 {
		return nil
	}
	h, err := e.Resolver.OpenDir(dir, e.Policy)
	if err != nil {
		return nil
	}
	defer h.Close()
	if op == EnsureDir {
		return safefs.CheckNewDirBelow(h, levels)
	}
	return safefs.CheckNewBelow(h, levels, perm)
}

func (e *Executor) rootComposer(s Step) bool {
	kind := selfcheck.Kind(s.SelfCheck)
	return e.UID == 0 && (kind == selfcheck.Composer || kind == selfcheck.ComposerHome)
}

// belowPending (a dry run): a file in a directory the run would make
// inherits, through the new directories, from the nearest directory that
// exists. It is judged there as the real run's new file will be (decision
// 31), so the check before write sees what the write would refuse.
func (e *Executor) belowPending(s Step) error {
	if !safefs.NewFilesInherit() && !e.rootComposer(s) {
		return nil
	}
	var mode fs.FileMode
	if s.Mode != "" {
		mode, _ = ParseMode(s.Mode)
	}
	dir, levels := filepath.Dir(s.Dest), 0
	for e.pending[dir] {
		levels++
		dir = filepath.Dir(dir)
	}
	h, err := e.Resolver.OpenDir(dir, e.Policy)
	if err != nil {
		return nil // the step itself meets it
	}
	defer h.Close()
	if e.rootComposer(s) {
		if err := safefs.CheckNoDefaultACL(h); err != nil {
			return err
		}
	}
	if s.Op == EnsureDir {
		return safefs.CheckNewDirBelow(h, levels)
	}
	return safefs.CheckNewBelow(h, levels, uint32(mode))
}

// dropEmptyDirs takes back, newest first, each directory this real run made
// that is still empty and under which a file was refused for the ACL entries
// it would inherit (macOS, decision 31): the directory was made for nothing
// (MAC1-5). Its line says so, and it leaves CreatedDirs, so the record does
// not claim it. On Linux no refusal is of that kind, so nothing changes.
func (e *Executor) dropEmptyDirs(results []report.Result) {
	if e.DryRun || len(e.aclRefused) == 0 {
		return
	}
	for i := len(e.CreatedDirs) - 1; i >= 0; i-- {
		d := e.CreatedDirs[i]
		if !slices.ContainsFunc(e.aclRefused, func(dest string) bool { return strings.HasPrefix(dest, d+"/") }) {
			continue
		}
		h, err := e.Resolver.OpenDir(filepath.Dir(d), e.Policy)
		if err != nil {
			continue
		}
		out, err := safefs.RemoveEmptyDir(h, filepath.Base(d), safefs.Options{UID: e.UID})
		h.Close()
		if err != nil || out != safefs.Removed {
			continue
		}
		e.CreatedDirs = slices.Delete(e.CreatedDirs, i, i+1)
		for k := range results {
			if results[k].Op == string(EnsureDir) && results[k].Dest == d {
				results[k].Outcome = string(safefs.Unchanged)
				results[k].Detail = "made, then removed again: no file in it could be written, for the ACL entries it took from " + trust.Quote(filepath.Dir(d)) + " (see the refused lines)"
			}
		}
	}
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
	dir, name := filepath.Dir(s.Dest), filepath.Base(s.Dest)
	if e.DryRun && e.pending[dir] {
		if e.CheckShared != nil && (s.Op == WriteFile || s.Op == MergeNpmrc) {
			if err := e.CheckShared(nil, s, safefs.Entry{Kind: safefs.Missing}); err != nil {
				return refused(s, err.Error())
			}
		}
		return e.inPendingDir(s)
	}
	if dir == "/" && unix.Native(s.Dest) != s.Dest { // a drive of Windows
		return refused(s, trust.Quote(s.Dest)+" is not there now")
	}
	h, err := e.Resolver.OpenDir(dir, e.Policy)
	if err != nil {
		return refused(s, "untrusted directory: "+err.Error())
	}
	defer h.Close()
	// Home-only removal checks the resolved path as well as the name in
	// the record. Reject an unusable directory before changing its files.
	if e.homePath != "" {
		if err := CheckPath(h.Path()); err != nil {
			return refused(s, "cannot record the resolved directory for removal: "+err.Error())
		}
	}
	if !e.WithinHome(h) {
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
	opts := safefs.Options{UID: -1, GID: -1, DryRun: e.DryRun, InPlace: unix.Geteuid() != 0}
	if s.Owner.GID != e.GID {
		opts.GID = s.Owner.GID // the kernel allows only a group the user is in
	}
	if s.Mode != "" {
		opts.Mode, _ = ParseMode(s.Mode) // Validate checked it
	}
	opts.Prev, _ = s.prev()
	var out safefs.Outcome
	var sr StepRecord
	detail := ""
	switch s.Op {
	case WriteFile:
		out, detail, sr, err = e.writeFile(h, name, s, opts)
	case MergeNpmrc:
		out, detail, sr, err = e.mergeNpmrc(h, name, s, opts)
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
		if errors.Is(err, safefs.ErrIncompleteWrite) {
			e.IncompleteWrite = true
		}
		if !e.DryRun && errors.Is(err, safefs.ErrInheritedACL) {
			e.aclRefused = append(e.aclRefused, s.Dest)
			if below := e.inheritedFrom(s.Op, dir, uint32(opts.Mode)); below != nil {
				err = below
			}
		}
		if sr.Backup != "" && !e.DryRun {
			// PL2-5: the step copied the file before its write was refused,
			// and no record names that copy (it may hold a token).
			return refused(s, err.Error()+"; the file as it was is in the 0600 copy "+filepath.Join(filepath.Dir(s.Dest), sr.Backup)+", which no record names")
		}
		return refused(s, err.Error())
	}
	if s.Op == EnsureDir && out == safefs.Created {
		if e.DryRun {
			e.markPending(s.Dest)
		} else {
			e.CreatedDirs = append(e.CreatedDirs, s.Dest)
		}
	}
	if (s.Op == WriteFile || s.Op == MergeNpmrc) && (!e.DryRun || sr.KeptCreate) {
		e.Records[s.Dest] = sr
	}
	return report.Result{Op: string(s.Op), Dest: s.Dest, Outcome: e.outcome(out), Detail: detail, Reason: s.Reason}
}

// Use the actual merge input for scope ownership, even on unchanged
// steps. A separate earlier read could miss a concurrent user edit.
func (e *Executor) readConfig(h *trust.Handle, name string, s Step) (safefs.Entry, []byte, error) {
	// UID 0 still uses the personal planner in home-only mode. Do
	// not read another account's Composer settings into a root-owned copy.
	if e.UID == 0 && (s.SelfCheck == string(selfcheck.Composer) || s.SelfCheck == string(selfcheck.ComposerHome)) {
		meta, err := safefs.Stat(h, name)
		if err != nil {
			return meta, nil, err
		}
		if meta.Kind == safefs.Regular {
			if err := trust.Root().Judge(s.Dest, meta.Info); err != nil {
				return meta, nil, err
			}
		}
	}
	ent, data, err := safefs.ReadFile(h, name, MaxPlanBytes)
	// A user record can only represent ordinary permission bits.
	if err == nil && ent.Kind == safefs.Regular && ent.Info.Perm()&07000 != 0 {
		return ent, nil, errors.New("special permission bits on this configuration cannot be recorded for removal")
	}
	if err == nil && e.CheckShared != nil {
		err = e.CheckShared(h, s, ent)
	}
	return ent, data, err
}

// Restoring a copy consumes it. A displaced scope needs an independent
// copy even when its contents match an earlier backup.
func (e *Executor) checkCopy(h *trust.Handle, name, dest string) error {
	if e.IndependentCopy[dest] {
		return safefs.CheckNewBelow(h, 0, 0o600)
	}
	return safefs.CheckCopy(h, name)
}

func (e *Executor) copyBeside(h *trust.Handle, name, dest string) (string, bool, error) {
	if e.IndependentCopy[dest] {
		cp, err := safefs.CopyBeside(h, name)
		return cp, false, err
	}
	return safefs.CopyBesideDedup(h, name)
}

func (e *Executor) writeFile(h *trust.Handle, name string, s Step, opts safefs.Options) (safefs.Outcome, string, StepRecord, error) {
	want := []byte(*s.Content)
	wantSum := sha256.Sum256(want)
	wantHex := hex.EncodeToString(wantSum[:])
	if s.CreateOnly {
		ent, existing, err := e.readConfig(h, name, s)
		if err != nil {
			return "", "", StepRecord{}, err
		}
		if ent.Kind == safefs.Regular {
			// Personal files remain create-only. A file we created and
			// can still identify follows policy changes on reapply, and one
			// that says nothing (empty, blank lines) is written like a
			// missing one.
			liveHex, known := hex.EncodeToString(ent.SHA256[:]), e.KnownSHA[s.Dest]
			blank := len(bytes.TrimSpace(existing)) == 0
			if known != liveHex && !blank {
				detail := "your own file; kept as it is"
				if known != "" {
					detail = "changed since sch made it; kept as it is"
				}
				if e.Kept != nil {
					detail += e.Kept(s, existing)
				}
				return safefs.Unchanged, detail, StepRecord{KeptCreate: true}, nil
			}
			sr := StepRecord{SHA256: wantHex, ExistingSHA256: liveHex}
			if liveHex == wantHex {
				return safefs.Unchanged, "", sr, nil
			}
			if err := keepAccess(&opts, ent); err != nil {
				return "", "", StepRecord{}, err
			}
			detail := ""
			switch {
			case !blank:
			case known != "":
				// sch made this file and the person emptied it: there is
				// nothing to keep a copy of, and remove deletes the file.
				sr.Prior = "absent"
			case e.DryRun:
				if err := e.checkCopy(h, name, s.Dest); err != nil {
					return "", "", StepRecord{}, err
				}
			default:
				// The copy is what remove puts back.
				cp, _, err := e.copyBeside(h, name, s.Dest)
				if err != nil {
					return "", "", StepRecord{}, err
				}
				sr.Prior, sr.Backup, sr.BackupSHA256 = "backup", filepath.Base(cp), liveHex
				sr.PriorMode, sr.PriorGID = ent.Info.Perm(), uint32Ptr(ent.Info.GID)
				detail = "the empty file was copied to " + cp + " (0600)"
			}
			opts.Prev = &ent.SHA256
			out, err := safefs.CreateOrReplace(h, name, want, opts)
			return out, detail, sr, err
		}
		if ent.Kind != safefs.Missing {
			return "", "", StepRecord{}, errors.New(safefs.NotRegular(ent.Kind))
		}
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		return out, "", StepRecord{SHA256: wantHex, Prior: "absent"}, err
	}
	if s.ManagedMarker != "" {
		return e.writeManagedMarker(h, name, s, want, wantHex, opts)
	}
	if s.Merge != "" {
		return e.mergeKeys(h, name, s, want, wantHex, opts)
	}
	if s.SelfCheck == "" {
		meta, inspectErr := safefs.Inspect(h, name)
		if s.WrapperFile {
			opts.InPlace = false
			if inspectErr != nil {
				return "", "", StepRecord{}, inspectErr
			}
			if meta.Kind != safefs.Missing {
				// The same bytes without a record are from a run that was cut off.
				if meta.Kind != safefs.Regular || meta.Info.UID != uint32(e.UID) ||
					e.KnownSHA[s.Dest] != hex.EncodeToString(meta.SHA256[:]) && meta.SHA256 != wantSum {
					return "", "", StepRecord{}, errors.New("not a file that sch wrote, or changed since; left alone. Look at it, and delete it to have it written again")
				}
				opts.Prev = &meta.SHA256
			}
		}
		if e.CheckShared != nil {
			if err := e.CheckShared(h, s, meta); err != nil {
				return "", "", StepRecord{}, err
			}
		}
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		sr := StepRecord{SHA256: wantHex}
		if _, tracked := e.KnownSHA[s.Dest]; meta.Kind == safefs.Missing || s.WrapperFile && !tracked {
			sr.Prior = "absent"
		} else if meta.Kind == safefs.Regular && meta.SHA256 == wantSum {
			if _, tracked := e.KnownSHA[s.Dest]; !tracked {
				sr = preexisting(wantHex, hex.EncodeToString(meta.SHA256[:]), meta, out == safefs.Unchanged)
			}
		}
		return out, "", sr, err
	}
	ent, existing, err := e.readConfig(h, name, s)
	if err != nil {
		return "", "", StepRecord{}, err
	}
	if ent.Kind == safefs.Missing {
		if e.rootComposer(s) {
			if err := safefs.CheckNoDefaultACL(h); err != nil {
				return "", "", StepRecord{}, err
			}
		}
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		return out, "", StepRecord{SHA256: wantHex, Prior: "absent"}, err
	}
	if ent.Kind != safefs.Regular {
		return "", "", StepRecord{}, errors.New(safefs.NotRegular(ent.Kind))
	}
	if e.rootComposer(s) {
		// These modes cannot be given back, and a file that its owner may not
		// read would end as one that nobody can. A group from outside the id
		// map cannot be given back either, but that is no reason to refuse: as
		// with every other file, keepAccess leaves out what that group and
		// others did not both have.
		if perm := ent.Info.Perm(); perm&0o400 == 0 || perm&^0644 != 0 {
			return "", "", StepRecord{}, errors.New("cannot safely restore the original mode or group")
		}
	}
	accessErr := keepAccess(&opts, ent)
	if accessErr != nil && e.rootComposer(s) {
		return "", "", StepRecord{}, accessErr
	}
	existHex := hex.EncodeToString(ent.SHA256[:])
	cls := selfcheck.Classify(selfcheck.Kind(s.SelfCheck), existing)
	// Recognizing the generated format does not establish that the file
	// is unedited. CheckShared already identified any verified peer copy.
	if known := e.KnownSHA[s.Dest]; cls == selfcheck.Ours && known != "" && known != existHex {
		return "", "", StepRecord{}, errors.New("changed since the last apply" + e.wayOut(s.Dest, false))
	}
	if cls == selfcheck.Ours && selfcheck.DropsComposerAudit(selfcheck.Kind(s.SelfCheck), existing, want) {
		// Not a refusal: that would stop the whole apply after each Composer
		// update which sch does not know. The record keeps its entry.
		return outKept, selfcheck.ComposerAuditKept, StepRecord{}, nil
	}
	if bytes.Equal(existing, want) && safefs.ModeOK(ent.Info, opts.Mode) &&
		(opts.GID < 0 || uint64(ent.Info.GID) == uint64(opts.GID)) {
		sr := StepRecord{SHA256: wantHex, ExistingSHA256: existHex}
		if _, tracked := e.KnownSHA[s.Dest]; !tracked {
			sr.Prior = "preexisting"
		}
		return safefs.Unchanged, "", sr, nil
	}
	if accessErr != nil {
		return "", "", StepRecord{}, accessErr
	}
	if _, tracked := e.KnownSHA[s.Dest]; !tracked && bytes.Equal(existing, want) {
		// XR1-3: exactly our content, but another owner, group or mode.
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		return out, "", preexisting(wantHex, existHex, ent, false), err
	}
	detail := ""
	sr := StepRecord{SHA256: wantHex, ExistingSHA256: existHex}
	switch cls {
	case selfcheck.Ours:
		opts.Prev = &ent.SHA256
		// An intact self-check can belong to another installation record,
		// for example after switching to --home-only with an external XDG
		// directory. Preserve an untracked file just like a file recorded
		// as preexisting. Both lookups return the empty string.
		if e.KnownSHA[s.Dest] == "" {
			// Removal consumes the backup. An identical copy may still be
			// needed by a different record, so check and create a fresh one.
			if e.DryRun {
				if err := safefs.CheckNewBelow(h, 0, 0o600); err != nil {
					return "", "", StepRecord{}, err
				}
				detail = "after a 0600 copy"
			} else {
				cp, err := safefs.CopyBeside(h, name)
				if err != nil {
					return "", "", StepRecord{}, err
				}
				sr.Prior = "backup"
				sr.Backup = filepath.Base(cp)
				sr.BackupSHA256 = existHex
				sr.PriorMode = ent.Info.Perm()
				sr.PriorGID = uint32Ptr(ent.Info.GID)
				detail = "the old file was copied to " + cp + " (0600)"
			}
		} else {
			sr.Prior = "absent"
		}
	case selfcheck.Stock:
		opts.Prev = &ent.SHA256
		if e.DryRun {
			if err := e.checkCopy(h, name, s.Dest); err != nil {
				return "", "", StepRecord{}, err
			}
			detail = "stock config; after a 0600 copy"
		} else {
			cp, reused, err := e.copyBeside(h, name, s.Dest)
			if err != nil {
				return "", "", StepRecord{}, err
			}
			sr.Prior = "backup"
			sr.Backup = filepath.Base(cp)
			sr.BackupSHA256 = existHex
			sr.PriorMode = ent.Info.Perm()
			sr.PriorGID = uint32Ptr(ent.Info.GID)
			if reused {
				detail = "stock config; an identical 0600 copy already exists at " + cp
			} else {
				detail = "stock config copied to " + cp + " (0600)"
			}
		}
	default:
		if !e.AcceptForeign {
			return "", "", StepRecord{}, errors.New(e.foreign(s.Dest, "is not ours (foreign)") + choosesYarn(s, existing))
		}
		opts.Prev = &ent.SHA256
		if e.DryRun {
			if err := e.checkCopy(h, name, s.Dest); err != nil {
				return "", "", StepRecord{}, err
			}
			detail = "after a 0600 copy (--accept-user-overwrite)"
		} else {
			cp, reused, err := e.copyBeside(h, name, s.Dest)
			if err != nil {
				return "", "", StepRecord{}, err
			}
			sr.Prior = "backup"
			sr.Backup = filepath.Base(cp)
			sr.BackupSHA256 = existHex
			sr.PriorMode = ent.Info.Perm()
			sr.PriorGID = uint32Ptr(ent.Info.GID)
			if reused {
				detail = "an identical 0600 copy already exists at " + cp
			} else {
				detail = "the old file was copied to " + cp + " (0600)"
			}
		}
		detail += choosesYarn(s, existing)
	}
	out, err := safefs.CreateOrReplace(h, name, want, opts)
	return out, detail, sr, err
}

func (e *Executor) writeManagedMarker(h *trust.Handle, name string, s Step, want []byte, wantHex string, opts safefs.Options) (safefs.Outcome, string, StepRecord, error) {
	ent, existing, err := e.readConfig(h, name, s)
	if err != nil {
		return "", "", StepRecord{}, err
	}
	if ent.Kind == safefs.Missing {
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		return out, "", StepRecord{SHA256: wantHex, Prior: "absent"}, err
	}
	if ent.Kind != safefs.Regular {
		return "", "", StepRecord{}, errors.New(safefs.NotRegular(ent.Kind))
	}
	accessErr := keepAccess(&opts, ent)
	existHex := hex.EncodeToString(ent.SHA256[:])
	if bytes.Equal(existing, want) && safefs.ModeOK(ent.Info, opts.Mode) &&
		(opts.GID < 0 || uint64(ent.Info.GID) == uint64(opts.GID)) {
		sr := StepRecord{SHA256: wantHex, ExistingSHA256: existHex}
		if _, tracked := e.KnownSHA[s.Dest]; !tracked {
			sr.Prior = "preexisting"
		}
		return safefs.Unchanged, "", sr, nil
	}
	if accessErr != nil {
		return "", "", StepRecord{}, accessErr
	}
	if _, tracked := e.KnownSHA[s.Dest]; !tracked && bytes.Equal(existing, want) {
		// XR1-3: exactly our content, but another owner, group or mode.
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		return out, "", preexisting(wantHex, existHex, ent, false), err
	}
	detail := ""
	sr := StepRecord{SHA256: wantHex, ExistingSHA256: existHex}
	if hasManagedHeader(existing, s.ManagedMarker) {
		opts.Prev = &ent.SHA256
		// Save a deduplicated 0600 copy when content differs AND does not match
		// our own unmodified recorded sha256, so local edits added under an
		// unsigned managed header (e.g. [[allow.exact]] in cooldown.toml or
		// custom Gradle rules) are never silently lost while unmodified policy
		// window updates do not create orphan backups (P2C1-1).
		unmodifiedOurs := e.KnownSHA != nil && e.KnownSHA[s.Dest] != "" && e.KnownSHA[s.Dest] == existHex
		if !bytes.Equal(existing, want) && !unmodifiedOurs {
			if e.DryRun {
				if err := e.checkCopy(h, name, s.Dest); err != nil {
					return "", "", StepRecord{}, err
				}
				detail = "after a 0600 copy"
			} else {
				cp, reused, err := e.copyBeside(h, name, s.Dest)
				if err != nil {
					return "", "", StepRecord{}, err
				}
				sr.Prior = "backup"
				sr.Backup = filepath.Base(cp)
				sr.BackupSHA256 = existHex
				sr.PriorMode = ent.Info.Perm()
				sr.PriorGID = uint32Ptr(ent.Info.GID)
				if reused {
					detail = "an identical 0600 copy already exists at " + cp
				} else {
					detail = "the old file was copied to " + cp + " (0600)"
				}
			}
		}
	} else {
		if !e.AcceptForeign {
			return "", "", StepRecord{}, errors.New(e.foreign(s.Dest, "does not carry our managed header"))
		}
		opts.Prev = &ent.SHA256
		if e.DryRun {
			if err := e.checkCopy(h, name, s.Dest); err != nil {
				return "", "", StepRecord{}, err
			}
			detail = "after a 0600 copy (--accept-user-overwrite)"
		} else {
			cp, reused, err := e.copyBeside(h, name, s.Dest)
			if err != nil {
				return "", "", StepRecord{}, err
			}
			sr.Prior = "backup"
			sr.Backup = filepath.Base(cp)
			sr.BackupSHA256 = existHex
			sr.PriorMode = ent.Info.Perm()
			sr.PriorGID = uint32Ptr(ent.Info.GID)
			if reused {
				detail = "an identical 0600 copy already exists at " + cp
			} else {
				detail = "the old file was copied to " + cp + " (0600)"
			}
		}
	}
	out, err := safefs.CreateOrReplace(h, name, want, opts)
	return out, detail, sr, err
}

// mergeKeys writes a Go env file (decision 39) or a gemrc. A missing one gets
// want whole. An existing one keeps every key it sets, whatever its value (a
// weaker one is sch verify's to report), and gets the keys of want it does
// not set, after a 0600 copy of it so sch remove can put it back; one that
// sets them all is left as it is. The file keeps its narrower mode and its
// group, as a merged npmrc does.
func (e *Executor) mergeKeys(h *trust.Handle, name string, s Step, want []byte, wantHex string, opts safefs.Options) (safefs.Outcome, string, StepRecord, error) {
	ent, existing, err := e.readConfig(h, name, s)
	if err != nil {
		return "", "", StepRecord{}, err
	}
	if ent.Kind == safefs.Missing {
		out, err := safefs.CreateOrReplace(h, name, want, opts)
		return out, "", StepRecord{SHA256: wantHex, Prior: "absent"}, err
	}
	if ent.Kind != safefs.Regular {
		return "", "", StepRecord{}, errors.New(safefs.NotRegular(ent.Kind))
	}
	existHex := hex.EncodeToString(ent.SHA256[:])
	merged, added := goenv.Merge(existing, want)
	kept, kind := "sets every key sch writes; kept as it is", "Go env file"
	if s.Merge == MergeGemrc {
		added, kind = nil, "gemrc"
		if merged, kept = gemrc.Merge(existing, want); !bytes.Equal(merged, existing) {
			added = []string{":cooldown:"}
		}
	}
	// Both repeat apply and remove must be able to read the result.
	if len(merged) > MaxPlanBytes {
		return "", "", StepRecord{}, fmt.Errorf("%s: merged %s exceeds %d bytes", trust.Quote(s.Dest), kind, MaxPlanBytes)
	}
	if len(added) == 0 {
		known, tracked := e.KnownSHA[s.Dest]
		if !tracked {
			return safefs.Unchanged, kept, StepRecord{KeptCreate: true}, nil // the person's own
		}
		sr := StepRecord{SHA256: existHex, ExistingSHA256: existHex}
		if known != "" {
			// Nothing was written. Preserve the last sch digest so remove
			// still detects edits to a file originally created by sch.
			sr.SHA256 = known
		}
		return safefs.Unchanged, kept, sr, nil
	}
	if opts.Mode, opts.GID, err = keptModeAndGroup(opts.Mode, opts.GID, opts.UID, ent); err != nil {
		return "", "", StepRecord{}, fmt.Errorf("%s: %w", trust.Quote(s.Dest), err)
	}
	mergedSum := sha256.Sum256(merged)
	sr := StepRecord{SHA256: hex.EncodeToString(mergedSum[:]), ExistingSHA256: existHex}
	opts.Prev = &ent.SHA256
	detail := "kept the keys it sets; added " + strings.Join(added, ", ")
	// sch's own earlier file, unchanged since (a key added to sch's set
	// later): no copy, as for a file under sch's managed header.
	if e.KnownSHA == nil || e.KnownSHA[s.Dest] == "" || e.KnownSHA[s.Dest] != existHex {
		if e.DryRun {
			if err := e.checkCopy(h, name, s.Dest); err != nil {
				return "", "", StepRecord{}, err
			}
			detail += ", after a 0600 copy"
		} else {
			cp, reused, err := e.copyBeside(h, name, s.Dest)
			if err != nil {
				return "", "", StepRecord{}, err
			}
			sr.Prior = "backup"
			sr.Backup = filepath.Base(cp)
			sr.BackupSHA256 = existHex
			sr.PriorMode = ent.Info.Perm()
			sr.PriorGID = uint32Ptr(ent.Info.GID)
			if reused {
				detail += "; an identical 0600 copy already exists at " + cp
			} else {
				detail += "; the old file was copied to " + cp + " (0600)"
			}
		}
	}
	out, err := safefs.CreateOrReplace(h, name, merged, opts)
	return out, detail, sr, err
}

// hasManagedHeader: line 1 or 2 is marker, or the header v2's other writer
// put on the same file (selfcheck.ManagedHeaders).
func hasManagedHeader(data []byte, marker string) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	headers := selfcheck.ManagedHeaders(marker)
	rest := string(data)
	for i := 0; i < 2; i++ {
		line, after, hasNL := strings.Cut(rest, "\n")
		if slices.Contains(headers, strings.TrimSuffix(line, "\r")) {
			return true
		}
		if !hasNL {
			break
		}
		rest = after
	}
	return false
}

func (e *Executor) mergeNpmrc(h *trust.Handle, name string, s Step, opts safefs.Options) (safefs.Outcome, string, StepRecord, error) {
	ent, existing, err := e.readConfig(h, name, s)
	if err != nil {
		return "", "", StepRecord{}, err
	}
	if ent.Kind != safefs.Missing && ent.Kind != safefs.Regular {
		return "", "", StepRecord{}, errors.New(safefs.NotRegular(ent.Kind))
	}
	settings := []byte(*s.Content)
	// known: an earlier apply wrote this file and the record has its hash.
	known, inKnown := e.KnownSHA[s.Dest]
	tracked := inKnown && known != ""
	// npm writes the file again without comments (npm config set), and sch's
	// marks go with them. base is the file without sch's settings then, and
	// the merge puts them back with their marks.
	base, unmarked := existing, false
	if ent.Kind == safefs.Regular && !npmrc.Marked(existing) {
		rest, missing, none := npmrc.Unmarked(existing, settings, e.NpmrcLines[s.Dest])
		switch {
		case len(missing) == 0:
			base, unmarked = rest, true
		case tracked && known != hex.EncodeToString(ent.SHA256[:]):
			return "", "", StepRecord{}, errors.New(e.settingsGone(s.Dest, missing, none))
		}
	}
	res, err := npmrc.MergeWithOptions(base, ent.Kind == safefs.Regular, settings, npmrc.Options{
		RemoveBefore:        true,
		KeepOwnScriptBlock:  true,
		WarnWildcardExclude: true,
	})
	if err != nil {
		return "", "", StepRecord{}, err
	}
	if ent.Kind == safefs.Regular {
		if opts.Mode, opts.GID, err = keptModeAndGroup(opts.Mode, opts.GID, opts.UID, ent); err != nil {
			return "", "", StepRecord{}, fmt.Errorf("%s: %w", trust.Quote(s.Dest), err)
		}
	}
	sum := sha256.Sum256(res.Content)
	sr := StepRecord{SHA256: hex.EncodeToString(sum[:]), NpmLines: npmrc.Wrote(settings, res.Content, res.BlockLen)}
	var notes []string
	if unmarked {
		notes = append(notes, "the marks around sch's settings were gone (npm rewrites the file without comments); put back")
	}
	notes = append(notes, res.Notes...)
	if npmrc.StopsBlocking(existing, res.Content) && !slices.Contains(notes, npmrc.NowApproves) {
		notes = append(notes, npmrc.NowApproves) // the line in a file without marks can be the person's
	}
	if res.Unchanged && ent.Kind == safefs.Regular && safefs.ModeOK(ent.Info, opts.Mode) &&
		(opts.GID < 0 || uint64(ent.Info.GID) == uint64(opts.GID)) {
		sr.ExistingSHA256 = hex.EncodeToString(ent.SHA256[:])
		if _, tracked := e.KnownSHA[s.Dest]; !tracked {
			sr.Prior = "preexisting"
		}
		return safefs.Unchanged, strings.Join(notes, "; "), sr, nil
	}
	if ent.Kind == safefs.Missing {
		sr.Prior = "absent"
	} else {
		existHex := hex.EncodeToString(ent.SHA256[:])
		sr.ExistingSHA256 = existHex
		opts.Prev = &ent.SHA256
		sr.PriorMode = ent.Info.Perm()
		sr.PriorGID = uint32Ptr(ent.Info.GID)
		// P2C1-5 / P2C2-2: back up any existing npmrc when MergeWithOptions
		// drops user lines (including identical keys like ignore-scripts=true
		// where res.Copy is false), OR when overwriting a PriorPreexisting file
		// (KnownSHA[dest] == "") for a new policy window. For already-tracked
		// non-preexisting files, replacing only an intact managed block
		// preserves every user byte without duplicating secrets on disk.
		preexisting := inKnown && known == ""
		preserves := npmrc.AddedOnlyBlock(base, res.Content, res.BlockLen)
		if !preserves && tracked && !unmarked {
			preserves = npmrc.PreservesAllUserBytes(existing, res.Content, res.BlockLen)
		}
		needCopy := preexisting && !unmarked || res.Copy || !preserves
		if needCopy && tracked && known == existHex && e.NpmrcOriginal != nil {
			saved, err := e.NpmrcOriginal(h, s.Dest)
			if err != nil {
				return "", "", StepRecord{}, err
			}
			if saved {
				needCopy = false
				notes = append(notes, "original settings already backed up")
			}
		}
		if needCopy {
			if e.DryRun {
				if err := e.checkCopy(h, name, s.Dest); err != nil {
					return "", "", StepRecord{}, err
				}
				notes = append(notes, "after a 0600 copy")
			} else {
				cp, reused, err := e.copyBeside(h, name, s.Dest)
				if err != nil {
					return "", "", StepRecord{}, err
				}
				sr.Prior = "backup"
				sr.Backup = filepath.Base(cp)
				sr.BackupSHA256 = existHex
				// P2C3-1: a tracked npmrc that is not preexisting holds
				// sch's block from an earlier apply. (Where the record
				// already names a copy from before sch, the record keeps that
				// one, and this flag is not used.)
				// A copy without marks holds sch's settings too: remove
				// cannot tell them from the person's, and refuses.
				sr.BackupHasBlock = tracked || unmarked
				if preexisting && e.IndependentCopy[s.Dest] {
					personal, intact, err := npmrc.StripBlock(existing)
					sr.NpmrcUserBytes = err != nil || !intact || len(personal) > 0
				}
				if reused {
					notes = append(notes, "an identical 0600 copy already exists at "+cp)
				} else {
					notes = append(notes, "the old file was copied to "+cp+" (0600)")
				}
			}
		} else {
			sr.Prior = "merged-npmrc"
			if unmarked && !inKnown {
				sr.PriorUnknown = true
				if len(bytes.TrimSpace(base)) == 0 {
					sr.Prior = "absent"
				}
			}
		}
	}
	out, err := safefs.CreateOrReplace(h, name, res.Content, opts)
	return out, strings.Join(notes, "; "), sr, err
}

// yarnPath is the line of a .yarnrc.yml that names the Yarn to run.
var yarnPath = regexp.MustCompile(`(?m)^[ \t]*["']?yarnPath["']?[ \t]*:`)

// choosesYarn is what to add where a .yarnrc.yml with a yarnPath is, or would
// be, replaced: without that line the person gets another Yarn.
func choosesYarn(s Step, existing []byte) string {
	if s.SelfCheck != string(selfcheck.Yarn) || !yarnPath.Match(existing) {
		return ""
	}
	return "; this file chooses your Yarn version: put the yarnPath line back afterwards"
}

// SkipChanged ends the refusal of a file that the person changed.
const SkipChanged = ", or --skip-refused to leave it and apply the rest"

// foreign is the refusal of a person's file that a step would replace. One
// that sch wrote and the person changed cannot just be moved aside: its record
// may hold the copy of an earlier file, and a missing file is refused then.
func (e *Executor) foreign(dest, what string) string {
	if e.KnownSHA[dest] != "" {
		return "was changed after sch wrote it; pass --accept-user-overwrite to replace it after a 0600 copy" + SkipChanged
	}
	return "exists and " + what + "; move it aside or pass --accept-user-overwrite to replace it after a 0600 copy"
}

func (e *Executor) wayOut(dest string, keep bool) string {
	if e.WayOut == nil {
		return ""
	}
	return e.WayOut(dest, keep)
}

// settingsGone is the refusal of an npmrc that holds sch's settings without
// their marks and not all of them, or not with their values. The lines it
// names are sch's own.
func (e *Executor) settingsGone(dest string, missing []string, none bool) string {
	d := trust.Quote(dest)
	if none {
		return "none of sch's settings are in this file any more, so it is yours" + e.wayOut(dest, true)
	}
	return "sch's marks are gone (npm rewrites the file without comments), and of its settings these are missing or have another value: " +
		strings.Join(missing, ", ") + ". Give them this value again in " + d + " (change a line that has another value, do not add a second one) and apply again: sch then puts its marks back, and sch remove can take its settings out"
}

// KeptModeAndGroup exposes keptModeAndGroup so sch remove enforces the exact
// same ACL, default-ACL, owner-denied mode, supplementary group, overflowgid,
// and S3C2R2-4 narrowing rules when restoring or unmerging user files (P2C1-2,
// P2C1-3).
func KeptModeAndGroup(mode fs.FileMode, gid, uid int, ent safefs.Entry) (fs.FileMode, int, error) {
	return keptModeAndGroup(mode, gid, uid, ent)
}

// A private byte copy cannot restore access restrictions recorded in
// an ACL. Check before replacement, including whole-file policy updates.
func rewriteACL(ent safefs.Entry) error {
	switch {
	case ent.ACLRefusal != "":
		return errors.New(ent.ACLRefusal + "; left as it is")
	case ent.ACL:
		return errors.New("has an ACL, which a rewrite would not keep, so who may read it could change; left as it is")
	case ent.DirDefaultACL:
		return errors.New("parent directory has a default ACL, which a rewrite would inherit, so who may read it could change; left as it is")
	}
	return nil
}

// keepAccess is keptModeAndGroup for a person's file that a step replaces
// whole: a file they had kept to themselves (0600, a token in it) must not
// become readable to others when sch writes it, nor for the token they put
// back afterwards. The error, a file whose access a rewrite cannot keep, is
// for the caller to give once it has to write; opts then stays as it was.
// v2 kept the narrower mode of these files too (ucf_mode).
func keepAccess(opts *safefs.Options, ent safefs.Entry) error {
	mode, gid, err := keptModeAndGroup(opts.Mode, opts.GID, opts.UID, ent)
	if err == nil {
		opts.Mode, opts.GID = mode, gid
	}
	return err
}

// keptModeAndGroup is how an npmrc whose other lines (tokens) stay is
// rewritten: nobody may read the new file who could not read the old one
// (S3C2-1, rule 1.9). The mode is the step's less anything the old file did
// not grant (v2's ucf_mode), and the old group stays where this process may
// keep it (canKeepGroup: not a group it is not in, and not a number that may
// stand for a group outside the id map of its user namespace, which the
// kernel would turn into another group). Where it may not, the file takes
// gid (the group the step asked
// for; -1: this process's), so the old group's members fall to the other
// bits and the new group's to the group bits: each keeps only what both the
// old group and others had (S3C2R2-4: a 0604 file of a group the user is not
// in became 0604 of the user's group, and the old group's members, denied
// before, read it as others). v2's ucf_put clears only the group bits, and
// only when others could not read the file; this also clears the other bits
// when the old group could not: DECISION FOR ERIC (narrower than v2, never
// wider).
//
// Refused, as the mode bits alone do not keep them safe on rewrite: a file
// with an access ACL, which the rewrite would drop; a file in a directory with
// a default POSIX ACL, which the new temp file would inherit and fchmod would
// unmask (S3C2R3-2); and someone else's file whose owner may not read it while
// its group or others may, which becomes uid's (its old owner would then read
// it as group or other). On macOS (safefs.ReadFile, ACLRefusal) the first is
// a file whose ACL the rewrite would not carry again, or that already reaches
// past its mode; the second does not arise there: the entries a new file
// inherits are judged with its mode when it is made (decision 31).
//
// DECISION FOR ERIC (S3C2R3-3): v2 does not inspect ACLs or owner-denied modes
// before rewriting merged files. Here any of these stops the apply cleanly
// before writing (rule 1.8, rule 1.9, D2).
func keptModeAndGroup(mode fs.FileMode, gid, uid int, ent safefs.Entry) (fs.FileMode, int, error) {
	old := ent.Info
	if uid < 0 {
		uid = unix.Geteuid()
	}
	mode &= fs.FileMode(old.Perm())
	if err := rewriteACL(ent); err != nil {
		return 0, 0, err
	}
	if int(old.UID) != uid && old.Perm()&0o400 == 0 && mode&0o044 != 0 {
		return 0, 0, fmt.Errorf("its owner (uid %d) may not read it but others may (mode %04o): made uid %d's, uid %d could read it; left as it is",
			old.UID, old.Perm()&0o777, uid, old.UID)
	}
	if canKeepGroup(int(old.GID)) {
		return mode, int(old.GID), nil
	}
	both := (mode >> 3) & mode & 0o007
	return mode&^0o077 | both<<3 | both, gid, nil
}

// canKeepGroup: may this process give a file group gid? Root may give any
// group; anyone else only its own groups. Nobody may give back a number that
// may stand for a group outside the id map of the user namespace the process
// runs in (trust.GroupMayBeOutsideIDMap): the kernel would set the
// namespace's own group of that number, which is another group. The file
// then gets the group a new file gets: the step's, or the one the kernel
// hands it (its directory's, where that is setgid).
func canKeepGroup(gid int) bool {
	if gid < 0 || trust.GroupMayBeOutsideIDMap(uint32(gid)) {
		return false
	}
	if unix.Geteuid() == 0 || gid == unix.Getegid() {
		return true
	}
	groups, err := unix.Getgroups()
	return err == nil && slices.Contains(groups, gid)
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
	case WriteFile, InstallWrapper, MergeNpmrc, EnsureDir:
		if err := e.belowPending(s); err != nil {
			return refused(s, err.Error())
		}
	}
	switch s.Op {
	case EnsureDir:
		e.markPending(s.Dest)
		fallthrough
	case WriteFile, InstallWrapper:
		return report.Result{Op: string(s.Op), Dest: s.Dest, Outcome: e.outcome(safefs.Created), Reason: s.Reason}
	case MergeNpmrc:
		if _, err := npmrc.Merge(nil, false, []byte(*s.Content)); err != nil {
			return refused(s, err.Error())
		}
		return report.Result{Op: string(s.Op), Dest: s.Dest, Outcome: e.outcome(safefs.Created), Reason: s.Reason}
	}
	return refused(s, "its directory does not exist yet")
}

// outKept is the outcome of a step that leaves its file as it is by design.
const outKept safefs.Outcome = report.Kept

func (e *Executor) outcome(o safefs.Outcome) string {
	if !e.DryRun || o == safefs.Unchanged || o == outKept {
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

// WithinHome applies the same resolved home boundary to writes and
// subsequent cleanup of obsolete backups. Full plans have no such limit.
func (e *Executor) WithinHome(h *trust.Handle) bool {
	return e.homePath == "" || h.Path() == e.homePath || strings.HasPrefix(h.Path(), e.homePath+"/")
}
