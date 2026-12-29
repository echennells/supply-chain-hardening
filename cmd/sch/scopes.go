//go:build linux || darwin || windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

// With an external XDG directory there are two user records. Each keeps
// the original restoration metadata. If a write displaces the other
// scope's output, the writer also saves that version. The first removal
// leaves the other installation intact. Only the last consumes the original.
type sharedFiles struct {
	home, external string
	homeOnly       bool
	own, other     root.Record
	recordDir      string
	record         safefs.Entry
	variables      map[string]root.VariableEntry // for the record of this run, nil to keep the ones in it
	unread         map[string]bool               // as in flags
	err            error
	steps          map[string]sharedStep
	aliases        map[string]string
	previousNames  map[string]string
	stableNames    map[string]string
	resolver       *trust.Resolver
	policy         trust.Policy
}

type sharedStep struct {
	base    root.RecordEntry
	peerSHA string
}

func scopeRecord(r *trust.Resolver, pol trust.Policy, uid int, dir, current string) (root.Record, error) {
	var empty root.Record
	h, err := r.OpenDir(filepath.Join(dir, verify.UserRecordSubdir), pol)
	if errors.Is(err, unix.ENOENT) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	defer h.Close()
	m, err := safefs.Stat(h, root.RecordName)
	if err != nil || m.Kind == safefs.Missing {
		return empty, err
	}
	// An outside symlink or a bind mount can refer to our own record.
	// Compare opened directories before treating the file as another
	// installation, even if a previous partial removal cleared Intent.
	local, err := r.OpenDir(filepath.Join(current, verify.UserRecordSubdir), pol)
	if err == nil {
		defer local.Close()
		if local.Info().SameFile(h.Info()) {
			return empty, nil
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return empty, err
	}
	rec, meta, err := readUserRecord(h, uid, true)
	if err == nil && (meta.Kind != safefs.Regular || !meta.Info.SameFile(m.Info)) {
		err = errors.New("record changed during read")
	}
	return rec, err
}

func otherFiles(r *trust.Resolver, pol trust.Policy, uid int, home, xdg string, homeOnly bool, own root.Record) *sharedFiles {
	a := &sharedFiles{home: home, homeOnly: homeOnly, own: own, steps: make(map[string]sharedStep), aliases: map[string]string{}, previousNames: map[string]string{}, stableNames: map[string]string{}, resolver: r, policy: pol}
	if uid == 0 || xdg == "" || underHome(home, xdg) {
		return a
	}
	a.external = xdg
	dir, current := filepath.Join(home, ".config"), xdg
	if homeOnly {
		dir, current = current, dir
	}
	a.other, a.err = scopeRecord(r, pol, uid, dir, current)
	// A first writer may have no link to an installation added later.
	// Ignore an unusable external path only if we can establish that
	// there is no peer record directory and have no recorded pair.
	if a.err != nil && homeOnly && r.DirectoryAbsent(filepath.Join(dir, verify.UserRecordSubdir)) {
		for _, entry := range own.Files {
			if entry.OtherScope != nil {
				return a
			}
		}
		a.err = nil
	}
	if a.err == nil && a.other.Intent != nil && a.other.Intent.HomeOnly == homeOnly {
		a.err = errors.New("the second record describes a different installation")
	}
	return a
}

// A bind of the same home can have a different mount below it. Only
// suppress a second write when both names expose the same directories.
func sameRootConfigDirs(r *trust.Resolver, home string) bool {
	for _, rel := range []string{".config", ".config/composer", ".composer", ".cargo", filepath.Join(".config", verify.UserRecordSubdir)} {
		a, err := r.OpenDir(filepath.Join(home, rel), trust.Root())
		b, other := r.OpenDir(filepath.Join(root.RootHome, rel), trust.Root())
		if errors.Is(err, fs.ErrNotExist) && errors.Is(other, fs.ErrNotExist) {
			continue
		}
		same := err == nil && other == nil && a.Info().SameFile(b.Info())
		if err == nil {
			a.Close()
		}
		if other == nil {
			b.Close()
		}
		if !same {
			return false
		}
	}
	return true
}

// Use the same root-home destinations as the full apply. A personal
// record may use an alias for the root home. Compare its suffix only to
// refuse a conflict, never to authorize an operation or name a new path.
func sharedRootConfig(allow root.Allowlist, record root.Record, personal bool) string {
	for _, rule := range allow.Rules {
		if !strings.HasPrefix(rule.Path, root.RootHome+"/") {
			continue
		}
		if _, ok := allow.Match(root.OpWriteFile, rule.Path); !ok {
			continue
		}
		if _, ok := record.Files[rule.Path]; ok {
			return rule.Path
		}
		if personal {
			suffix := strings.TrimPrefix(rule.Path, root.RootHome)
			for path := range record.Files {
				if strings.HasSuffix(path, suffix) {
					return rule.Path
				}
			}
		}
	}
	return ""
}

// Root's personal and system records cannot transfer ownership to each
// other. Refuse a second installation before either overwrites an original
// or records another installation's output as pre-existing.
func rootConfigOverlap(r *trust.Resolver, homeOnly bool) error {
	allow := root.DefaultAllowlist()
	if homeOnly {
		rec, found, err := root.ReadRecord(r, allow)
		if err != nil {
			return errors.New("cannot check the system record for root's tool settings")
		}
		if found {
			if err := root.ReadPrivate(r, allow, &rec); err != nil {
				return errors.New("cannot confirm the system record for root's tool settings")
			}
		}
		if path := sharedRootConfig(allow, rec, false); path != "" {
			return fmt.Errorf("system installation tracks %s. Review sch remove --dry-run before switching to --home-only", path)
		}
		return nil
	}
	h0, err := root.OpenAllowedDirReadOnly(r, allow, root.RootHome)
	if err != nil {
		return err
	}
	defer h0.Close()
	if err := safefs.CheckPending(h0); err != nil {
		return err
	}
	dir := filepath.Join(root.RootHome, ".config", verify.UserRecordSubdir)
	h, err := root.OpenAllowedDirReadOnly(r, allow, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("cannot check root's personal record")
	}
	defer h.Close()

	rec, _, err := readUserRecord(h, 0, true)
	if err != nil {
		return errors.New("cannot read root's personal record")
	}
	if path := sharedRootConfig(allow, rec, true); path != "" {
		return fmt.Errorf("root's personal installation tracks %s. Review sch remove --home-only --dry-run as root before switching to a system installation", path)
	}
	return nil
}

func loadUserFiles(r *trust.Resolver, ex *plan.Executor, uid int, pr probe.Result, f flags, marked *trust.Handle) (*sharedFiles, *report.Result) {
	ex.CheckShared = nil
	ex.NpmrcOriginal = nil
	ex.IndependentCopy = nil
	ex.NpmrcLines = map[string][]string{}
	ex.WayOut = func(dest string, keep bool) string {
		if keep {
			return root.KeepWayOut(dest, f.homeOnly)
		}
		return root.ApplyWayOut(dest, f.homeOnly)
	}
	hs, err := homeOf(uid)
	if err != nil || hs.dir == "" {
		return nil, &report.Result{Index: 1, Op: "record", Outcome: report.Refused, Detail: "cannot determine home for the user record"}
	}
	xdg := filepath.Join(hs.dir, ".config")
	if pr.XDGConfigHome != "" && (!f.homeOnly || underHome(hs.dir, pr.XDGConfigHome)) {
		xdg = pr.XDGConfigHome
	}
	dir := filepath.Join(xdg, verify.UserRecordSubdir)
	refuse := func(reason string) (*sharedFiles, *report.Result) {
		return nil, &report.Result{Index: 1, Op: "record", Dest: filepath.Join(dir, root.RecordName), Outcome: report.Refused,
			Detail: reason + "; user files left alone. Check the record and its directory before retrying"}
	}
	damaged := func(reason string) (*sharedFiles, *report.Result) {
		_, res := refuse("")
		res.Detail = reason + "; user files left alone" + root.DamagedWayOut
		return nil, res
	}
	if err := checkHistoryLocation(r, ex.Policy, hs.dir, pr.XDGConfigHome, uid, f.homeOnly, marked); err != nil {
		return refuse(err.Error())
	}
	own, meta, err := userHistory(r, ex, dir)
	if errors.Is(err, root.ErrDamaged) {
		return damaged(err.Error())
	}
	if err != nil {
		return refuse(err.Error())
	}
	if prev := f.scopes; prev != nil && (prev.recordDir != dir || !prev.sameRecord(meta)) {
		return refuse("user record changed after preview")
	}
	ex.KnownSHA = make(map[string]string, len(own.Files))
	for path, entry := range own.Files {
		if entry.SHA256 == "" {
			return damaged("missing checksum for " + trust.Quote(path))
		}
		if entry.Prior == "" {
			return damaged("record does not say what existed before installation for " + trust.Quote(path))
		}
		ex.KnownSHA[path] = entry.SHA256
		ex.NpmrcLines[path] = entry.NpmLines
		if entry.Prior == root.PriorPreexisting {
			ex.KnownSHA[path] = ""
		}
	}
	a := otherFiles(r, ex.Policy, uid, hs.dir, pr.XDGConfigHome, f.homeOnly, own)
	a.recordDir, a.record, a.unread = dir, meta, f.unread
	// A missing Composer directory can select the other location.
	// Check both fixed paths before allowing that switch. Only root
	// is restricted to one original. A user can also have COMPOSER_HOME.
	var originalPath string
	checkComposer := func() error {
		for _, rel := range []string{".composer/config.json", ".config/composer/config.json"} {
			path := filepath.Join(hs.dir, rel)
			if f.unread[path] {
				continue // the step for it checks it, and stops nothing else
			}
			entry := own.Files[path]
			if !needsRecovery(entry) {
				entry = a.other.Files[path]
				if !needsRecovery(entry) {
					continue
				}
			}
			if uid == 0 && originalPath != "" {
				return errors.New("multiple original Composer directories need review")
			}
			originalPath = path
			h, err := r.OpenDir(filepath.Dir(path), ex.Policy)
			if err != nil {
				return errors.New("cannot verify the prior Composer directory for " + trust.Quote(path) + ". Restore the directory before retrying")
			}
			if ex.Home != "" {
				home, err := r.OpenDir(ex.Home, ex.Policy)
				if err != nil {
					h.Close()
					return err
				}
				inside := underHome(home.Path(), h.Path())
				home.Close()
				if !inside {
					h.Close()
					return errors.New("prior Composer directory resolves outside home for " + trust.Quote(path))
				}
			}
			meta, readErr := safefs.Stat(h, "config.json")
			backupErr := checkOriginal(h, entry, uid)
			h.Close()
			if backupErr != nil {
				return errors.New(trust.Quote(path) + ": " + backupErr.Error() + ex.WayOut(path, false))
			}
			if readErr != nil || meta.Kind != safefs.Regular {
				return errors.New("cannot verify the prior Composer configuration at " + trust.Quote(path))
			}
		}
		return nil
	}
	if uid == 0 {
		if err := checkComposer(); err != nil {
			return refuse(err.Error())
		}
		if rootHalfHandlesRootHome(r, root.DefaultAllowlist(), hs.dir) {
			if hs.dir != root.RootHome && !sameRootConfigDirs(r, hs.dir) {
				return refuse("root home aliases expose different configuration directories")
			}
			if f.homeOnly {
				if err := rootConfigOverlap(r, true); err != nil {
					return refuse(err.Error())
				}
			}
		}
		ex.CheckShared = func(h *trust.Handle, s plan.Step, ent safefs.Entry) error {
			kind := selfcheck.Kind(s.SelfCheck)
			if kind != selfcheck.Composer && kind != selfcheck.ComposerHome {
				return checkPersonalOriginal(ex, f.homeOnly, h, s.Dest, ent, own.Files[s.Dest])
			}
			if originalPath != "" && originalPath != s.Dest {
				return errors.New("resolve the existing Composer installation before switching directories")
			}
			if ent.Kind == safefs.Regular {
				if err := trust.Root().Judge(s.Dest, ent.Info); err != nil {
					return err
				}
				if ent.Info.Perm() == 0 {
					return errors.New("cannot restore an unreadable original Composer configuration")
				}
			}
			return nil
		}
		return a, nil
	}
	ex.IndependentCopy = map[string]bool{}
	ex.NpmrcOriginal = func(h *trust.Handle, dest string) (bool, error) {
		prev := a.own.Files[dest]
		if prev.Prior != root.PriorBackup {
			return false, nil
		}
		return true, checkOriginal(h, prev, uid)
	}
	ex.CheckShared = func(h *trust.Handle, s plan.Step, ent safefs.Entry) error {
		if kind := selfcheck.Kind(s.SelfCheck); kind == selfcheck.Composer || kind == selfcheck.ComposerHome {
			if err := checkComposer(); err != nil {
				return err
			}
		}
		return a.prepare(ex, h, s, ent)
	}
	return a, nil
}

// A displaced policy can still contain personal settings. Check the
// original before relying on it or discarding a different saved version.
func checkOriginal(h *trust.Handle, entry root.RecordEntry, uid int) error {
	if entry.Prior != root.PriorBackup {
		return nil
	}
	bad := func(what string) error {
		return fmt.Errorf("sch's copy of the file from before sch, %s, %s", trust.Quote(filepath.Join(h.Path(), entry.Backup)), what)
	}
	// Reject a substituted leaf before reading it. The descriptor
	// checks below still verify the copy at the point of use.
	if uid == 0 {
		meta, err := safefs.Stat(h, entry.Backup)
		if err == nil && meta.Kind == safefs.Missing {
			return bad("is gone")
		}
		if err != nil || meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Perm() != 0600 || meta.Info.Nlink != 1 {
			return bad("cannot be verified: it is not a private file of root's")
		}
	}
	m, _, err := safefs.ReadFile(h, entry.Backup, plan.MaxPlanBytes)
	if err != nil {
		return err
	}
	if m.Kind == safefs.Missing {
		return bad("is gone")
	}
	sum, err := liveDigest(m, uid)
	if err != nil || sum != entry.BackupSHA256 || m.Info.Perm() != 0600 || m.Info.Nlink != 1 || m.ACL || m.DirDefaultACL {
		return bad("cannot be verified: it is not as sch wrote it")
	}
	return nil
}

func (a *sharedFiles) sameRecord(m safefs.Entry) bool {
	return m.Kind == a.record.Kind && m.SHA256 == a.record.SHA256
}

// A trusted alias (including a tool-specific home or bind mount) can
// give a shared file two names. Compare the directory handles and the
// basename. A peer path is never used for writing or as a backup source.
func (a *sharedFiles) match(h *trust.Handle, dest string, history root.Record, aliases map[string]string, peer bool) (root.RecordEntry, error) {
	if other, ok := history.Files[dest]; ok {
		if other.SHA256 == "" {
			return other, errors.New("recorded file has no checksum")
		}
		return other, nil
	}
	var match root.RecordEntry
	var missing string
	// A pending directory in a dry run cannot already alias another one.
	if h == nil || a.external == "" {
		return match, nil
	}
	for path, other := range history.Files {
		if filepath.Base(path) != filepath.Base(dest) {
			continue
		}
		parent, err := a.resolver.OpenDir(filepath.Dir(path), a.policy)
		if err != nil {
			// A missing peer alias cannot establish that this is the
			// last installation. Its displaced settings may still be here.
			if peer && errors.Is(err, unix.ENOENT) && (other.OtherScope != nil || a.own.Files[dest].OtherScope != nil) {
				missing = filepath.Dir(path)
				continue
			}
			if errors.Is(err, unix.ENOENT) || ((!peer || a.unread[path]) && a.resolver.DistinctDirectory(filepath.Dir(path), h.Info(), a.policy)) {
				continue
			}
			return root.RecordEntry{}, err
		}
		same := parent.Info().SameFile(h.Info())
		parent.Close()
		if same {
			if other.SHA256 == "" {
				return other, errors.New("recorded file has no checksum")
			}
			if match.SHA256 != "" && !match.Equal(other) {
				return root.RecordEntry{}, errors.New("conflicting records for the same file")
			}
			match = other
			aliases[dest] = path
		}
	}
	// An intact peer match resolves the ambiguity. Another tool may
	// have the same basename in a different, now missing directory.
	if missing != "" && match.SHA256 == "" {
		return root.RecordEntry{}, fmt.Errorf("restore the recorded directory %s before retrying", trust.Quote(missing))
	}
	return match, nil
}

// errSharedEdits: which copy goes back is the person's choice, in both records.
var errSharedEdits = errors.New("edited after an apply, and two installations (with and without --home-only) name this file")

func (a *sharedFiles) pair(h *trust.Handle, dest string) (root.RecordEntry, root.RecordEntry, error) {
	own, present := a.own.Files[dest]
	if present && own.SHA256 == "" {
		return own, root.RecordEntry{}, errors.New("recorded file has no checksum")
	}
	// Even a destination spelled outside HOME can be an alias of a
	// home file. An invalid peer record cannot establish independence.
	if a.err != nil {
		return own, root.RecordEntry{}, fmt.Errorf("cannot check the other user record: %w", a.err)
	}
	other, err := a.match(h, dest, a.other, a.aliases, true)
	if err != nil {
		return own, other, fmt.Errorf("cannot compare configuration directories: %w", err)
	}
	for _, v := range []root.RecordEntry{own, other} {
		if c := v.OtherScope; c != nil && c.XDG != a.external {
			return own, other, errors.New("use the same XDG_CONFIG_HOME as the two recorded installations")
		}
	}
	if other.SHA256 == "" {
		return own, other, nil
	}
	if len(other.EditedBackups) > 0 || len(own.EditedBackups) > 0 || other.Prior == "" {
		return own, other, errSharedEdits
	}
	// Matching current bytes cannot establish what preceded either install.
	if own.SHA256 != "" {
		x, y := own, other
		x.OtherScope, y.OtherScope = nil, nil
		x.SHA256, y.SHA256 = "", ""
		x.NpmLines, y.NpmLines = nil, nil
		if !x.Equal(y) && !savedOriginal(own, other) && !savedOriginal(other, own) {
			return own, other, errors.New("the two user records disagree on the original file; left alone")
		}
	}
	return own, other, nil
}

// A file which was already identical before either install first needs
// an original backup when a later policy actually changes it.
func savedOriginal(x, y root.RecordEntry) bool {
	return (x.Prior == root.PriorPreexisting && !y.BackupHasBlock || (x.Prior == root.PriorMergedNpmrc || x.Prior == root.PriorAbsent) && y.BackupHasBlock) && y.Prior == root.PriorBackup && x.SHA256 == y.BackupSHA256
}

func liveDigest(ent safefs.Entry, uid int) (string, error) {
	if ent.Kind != safefs.Regular || uint64(ent.Info.UID) != uint64(uid) || ent.Info.Perm()&07000 != 0 {
		return "", errors.New("expected a regular shared file with ordinary permissions owned by this user")
	}
	return hex.EncodeToString(ent.SHA256[:]), nil
}

// A single installation can also reach an earlier file through another
// directory name. Use the opened directory for the restoration key so
// neither alias needs to survive. Preserve the user's HOME spelling.
func (a *sharedFiles) transfer(ex *plan.Executor, h *trust.Handle, dest string) error {
	old, err := a.match(h, dest, a.own, a.previousNames, false)
	oldName := a.previousNames[dest]
	if err != nil || oldName == "" {
		return err
	}
	dir := h.Path()
	if underHome(a.home, dest) {
		home, err := a.resolver.OpenDir(a.home, a.policy)
		if err != nil {
			return err
		}
		rootPath := home.Path()
		home.Close()
		if underHome(rootPath, dir) {
			dir = a.home + strings.TrimPrefix(dir, rootPath)
		} else if a.homeOnly {
			return errors.New("resolved configuration directory outside home")
		}
	}
	key := filepath.Join(dir, filepath.Base(dest))
	// Both requested names may be short, printable links to a path
	// that JSON cannot represent or a later removal cannot accept.
	if err := plan.CheckPath(key); err != nil {
		return fmt.Errorf("cannot record the resolved configuration path: %w", err)
	}
	if existing, ok := a.own.Files[key]; ok && key != oldName && !existing.Equal(old) {
		return errors.New("conflicting installation histories for a resolved file")
	}
	delete(a.previousNames, dest)
	if key != oldName {
		a.previousNames[key] = oldName
	}
	a.stableNames[dest] = key
	a.own.Files[key] = old
	a.own.Files[dest] = old
	ex.KnownSHA[dest] = ex.KnownSHA[oldName]
	ex.NpmrcLines[dest] = ex.NpmrcLines[oldName]
	return nil
}

func needsRecovery(entry root.RecordEntry) bool {
	return entry.Prior == root.PriorBackup || entry.Prior == root.PriorPreexisting ||
		entry.Prior == root.PriorMergedNpmrc || len(entry.EditedBackups) > 0 ||
		entry.OtherScope != nil && entry.OtherScope.Backup != ""
}

func checkPersonalOriginal(ex *plan.Executor, homeOnly bool, h *trust.Handle, dest string, ent safefs.Entry, own root.RecordEntry) error {
	// A remaining installation may still need its original or a
	// saved policy. Never recreate a missing file over that history.
	if !needsRecovery(own) {
		return nil
	}
	if h != nil && ent.Kind != safefs.Missing && ent.Kind != safefs.Regular {
		return errors.New(safefs.NotRegular(ent.Kind))
	}
	if h == nil || ent.Kind == safefs.Missing {
		what := "sch's record names this file, and it is gone"
		if own.Backup != "" && h != nil && checkOriginal(h, own, ex.UID) == nil {
			what += "; your file from before sch is in the copy " + trust.Quote(filepath.Join(filepath.Dir(dest), own.Backup))
		}
		return errors.New(what + root.MissingWayOut(dest, homeOnly))
	}
	if err := checkOriginal(h, own, ex.UID); err != nil {
		return errors.New(err.Error() + ex.WayOut(dest, false))
	}
	return checkSnapshot(h, dest, own, ex.UID, true)
}

func (a *sharedFiles) prepare(ex *plan.Executor, h *trust.Handle, s plan.Step, ent safefs.Entry) error {
	dest := s.Dest
	// No previous file to match in a pending or freshly created directory.
	if a.external != "" && h != nil && ent.Kind == safefs.Regular && a.own.Files[dest].SHA256 == "" {
		if err := a.transfer(ex, h, dest); err != nil {
			return err
		}
	}
	own, other, err := a.pair(h, dest)
	if own.OtherScope != nil && own.OtherScope.Backup != "" {
		ex.IndependentCopy[dest] = true
	}
	// The two installations are given up one after the other: the refusal
	// names the command for this one while its record has the file, then the
	// other's.
	wayOut := func() string { return root.ApplyWayOut(dest, a.homeOnly == (own.SHA256 != "")) }
	if errors.Is(err, errSharedEdits) {
		return errors.New(err.Error() + wayOut())
	}
	if err != nil {
		return err
	}
	if other.SHA256 == "" {
		return checkPersonalOriginal(ex, a.homeOnly, h, dest, ent, own)
	}
	live, err := liveDigest(ent, ex.UID)
	if err != nil {
		return err
	}
	if s.CreateOnly && live != other.SHA256 && live != own.SHA256 {
		// Changed since both applies: the executor keeps it as it is, and
		// each record keeps what its own apply wrote.
		return nil
	}
	if live != other.SHA256 && live != own.SHA256 {
		return errors.New("shared file changed since both applies; left alone" + wayOut())
	}
	if err := checkSnapshot(h, dest, own, ex.UID, true); err != nil {
		return err
	}
	base := own
	if own.SHA256 == "" || savedOriginal(own, other) {
		base = other
		base.OtherScope = nil
	}
	if err := checkOriginal(h, base, ex.UID); err != nil {
		return err
	}
	if s.CreateOnly {
		// An existing personal file remains unclaimed. A file the other
		// installation actually created stays until both are removed.
		if s.Content != nil && sha256.Sum256([]byte(*s.Content)) != ent.SHA256 {
			return errors.New("shared create-only file has a different policy; left alone")
		}
		ex.KnownSHA[dest] = live
	} else if live == other.SHA256 {
		// An empty known digest requests an independent 0600 backup
		// only if this write actually changes the other scope's file.
		ex.KnownSHA[dest] = ""
		ex.IndependentCopy[dest] = true
	} else if !savedOriginal(other, own) && (own.OtherScope == nil || own.OtherScope.Backup == "" || own.OtherScope.SHA256 != other.SHA256) {
		return errors.New("no matching copy of the other installation; left alone")
	}
	key := a.recordName(dest)
	if key != dest {
		a.aliases[key] = a.aliases[dest]
	}
	a.steps[key] = sharedStep{base: base, peerSHA: other.SHA256}
	return nil
}

// recordName changes only where a successful step is recorded. All
// filesystem operations still use the selected tool configuration path.
func (a *sharedFiles) recordName(dest string) string {
	if a != nil && a.stableNames[dest] != "" {
		return a.stableNames[dest]
	}
	return dest
}

// save runs only for steps that actually succeeded. Never replace the
// original backup with an intermediate policy or discard copies of edits.
func (a *sharedFiles) save(rec *root.Record, dest string, entry root.RecordEntry, sr plan.StepRecord) bool {
	existing := sr.ExistingSHA256
	if a == nil {
		return false
	}
	// Move the record key only after this file's step succeeded.
	if name := a.previousNames[dest]; name != "" {
		rec.Files[dest] = rec.Files[name]
		delete(rec.Files, name)
		for i, k := range rec.Order {
			if k == name {
				rec.Order[i] = dest
			}
		}
	}
	step, ok := a.steps[dest]
	if !ok {
		return false
	}
	// Another installation may have returned to this exact policy.
	// Keep our history on a no-op, including when the other scope has
	// since made a backup. Importing it would change the policy time.
	if entry.Backup == "" && existing != "" && existing == entry.SHA256 && existing == a.own.Files[dest].SHA256 {
		return true
	}
	base := step.base
	if existing == step.peerSHA {
		if entry.Backup != "" && sr.NpmrcUserBytes && (base.Prior == root.PriorMergedNpmrc || base.Prior == root.PriorAbsent) {
			// A stronger policy can drop a previously preserved personal
			// setting. The first displaced block is then also the only
			// copy of those settings. Keep it as the original until last
			// removal, when only sch's intact block may be stripped.
			entry.BackupHasBlock = true
			entry.OtherScope = &root.ScopeCopy{XDG: a.external, SHA256: existing}
			base = entry
		} else if entry.Backup != "" && base.Prior == root.PriorPreexisting {
			tmp := root.Record{Files: map[string]root.RecordEntry{dest: base}}
			tmp.SetEntryWithPrev(dest, entry, existing)
			base = tmp.Files[dest]
			base.OtherScope = &root.ScopeCopy{XDG: a.external, SHA256: existing}
		} else if entry.Backup != "" || base.OtherScope == nil || base.OtherScope.SHA256 != existing {
			c := &root.ScopeCopy{XDG: a.external, SHA256: existing, Backup: entry.Backup, Mode: entry.PriorMode}
			if entry.PriorGID != nil {
				c.GID = *entry.PriorGID
			}
			base.OtherScope = c
		}
	}
	base.SHA256, base.NpmLines = entry.SHA256, entry.NpmLines
	if _, exists := rec.Files[dest]; !exists {
		rec.Order = append(rec.Order, dest)
	}
	rec.Files[dest] = base
	// Whichever scope leaves last also gets a chance to remove the
	// empty shared directories. Never import an unrelated path.
	for _, d := range a.other.CreatedDirs {
		if d != a.home && underHome(a.home, d) && (strings.HasPrefix(dest, d+"/") || strings.HasPrefix(a.aliases[dest], d+"/")) {
			rec.AddCreatedDir(d)
		}
	}
	return true
}

func checkSnapshot(h *trust.Handle, dest string, entry root.RecordEntry, uid int, dry bool) error {
	c := entry.OtherScope
	if c == nil || c.Backup == "" {
		return nil
	}
	want, ok := root.ParseSHA256(c.SHA256)
	m, err := safefs.Stat(h, c.Backup)
	if err != nil {
		return err
	}
	if !ok || m.Kind != safefs.Regular || uint64(m.Info.UID) != uint64(uid) || m.Info.Perm() != 0600 || m.Info.Nlink != 1 {
		return fmt.Errorf("invalid copy of the other installation for %s", trust.Quote(dest))
	}
	_, err = safefs.RemoveFile(h, c.Backup, safefs.Options{UID: uid, DryRun: dry, Prev: &want})
	return err
}

func (a *sharedFiles) cleanup(ex *plan.Executor, rec root.Record) error {
	if a == nil {
		return nil
	}
	for dest := range a.steps {
		old := a.own.Files[dest]
		c := old.OtherScope
		next := rec.Files[dest].OtherScope
		if c == nil || c.Backup == "" || next == nil || c.Backup == next.Backup {
			continue
		}
		h, err := ex.Resolver.OpenDir(filepath.Dir(dest), ex.Policy)
		if err != nil {
			return err
		}
		if !ex.WithinHome(h) {
			h.Close()
			return errors.New("copy directory resolves outside home")
		}
		if err = checkOriginal(h, rec.Files[dest], ex.UID); err == nil {
			err = checkSnapshot(h, dest, old, ex.UID, false)
		}
		h.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// remove either leaves the other scope's version in place, restores it
// through the normal guarded backup path, or runs the last removal.
func (a *sharedFiles) remove(h *trust.Handle, base, dest string, uid int, inPlace, dry bool, label func(safefs.Outcome) string) (report.Result, bool) {
	own, other, err := a.pair(h, dest)
	info := root.RemovalContext{Entry: own, Peer: other, HomeOnly: a.homeOnly}
	refuse := func(msg string) (report.Result, bool) {
		return report.Result{Op: "remove_file", Dest: dest, Outcome: report.Refused, Detail: info.Refusal(dest, msg, func(n string) bool { m, err := safefs.Stat(h, n); return err != nil || m.Kind != safefs.Missing })}, false
	}
	if err != nil {
		return refuse(err.Error())
	}
	if err := checkSnapshot(h, dest, own, uid, true); err != nil {
		return refuse(err.Error())
	}
	var res report.Result
	var done bool
	if other.SHA256 == "" {
		res, done = restoreUserEntry(h, base, dest, own, info, uid, inPlace, dry, label)
	} else {
		ent, _, err := safefs.ReadFile(h, base, plan.MaxPlanBytes)
		if err != nil {
			return refuse(err.Error())
		}
		live, err := liveDigest(ent, uid)
		if err != nil {
			return refuse(err.Error())
		}
		switch {
		case live == own.SHA256 && savedOriginal(other, own):
			// The other installation expects the entire saved file,
			// including any managed npm block. Consume this copy even
			// when returning to the earlier window made the bytes equal.
			prior := own
			prior.BackupHasBlock = false
			res, done = restoreUserEntry(h, base, dest, prior, info, uid, inPlace, dry, label)
		case live == other.SHA256:
			if err := checkOriginal(h, other, uid); err != nil {
				return refuse(err.Error())
			}
			res = report.Result{Op: "remove_file", Dest: dest, Outcome: string(safefs.Unchanged), Detail: stillShared}
			done = true
		case live != own.SHA256:
			return refuse(root.WhatChanged)
		default:
			c := own.OtherScope
			if c == nil || c.Backup == "" || c.SHA256 != other.SHA256 {
				return refuse("no matching copy of the other installation; left alone")
			}
			restore := root.RecordEntry{SHA256: own.SHA256, Prior: root.PriorBackup, Backup: c.Backup,
				BackupSHA256: c.SHA256, PriorMode: c.Mode, PriorGID: &c.GID}
			return restoreUserEntry(h, base, dest, restore, info, uid, inPlace, dry, label)
		}
	}
	if done && !dry {
		if err := checkSnapshot(h, dest, own, uid, false); err != nil {
			res.Outcome = report.Refused
			res.Detail += "; obsolete copy retained: " + err.Error()
		}
	}
	return res, done
}

// A separate spelling of the default XDG directory still has just one
// record. Use one set of destination names across full and home-only runs.
func sameUserDirectory(r *trust.Resolver, pol trust.Policy, left, right string) bool {
	x, err := r.OpenDir(left, pol)
	if err != nil {
		return false
	}
	defer x.Close()
	y, err := r.OpenDir(right, pol)
	if err != nil {
		return false
	}
	defer y.Close()
	return x.Info().SameFile(y.Info())
}
