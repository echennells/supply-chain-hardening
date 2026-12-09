//go:build linux || darwin

package root

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// The record: root's own list of what it wrote (decision 2), root-owned 0644,
// in RecordDir (recorddir_*.go). PrivateName is its root-only 0600 sidecar
// (decision 2 as amended by Eric 2026-12-09, XR1-2): every backup's sha256,
// and the sha256 of every recorded file other accounts cannot read (decision
// 28, hashPrivate), go there and not into the 0644 record, so no other
// account gets a hash it could test password guesses against offline.
// LockName is the root-only 0600 lock file inside RecordDir (R3-2).
const (
	RecordName       = "record.json"
	PrivateName      = "record-private.json"
	LockName         = ".lock"
	rootRecordSchema = "sch.root-record/v1"
	privateSchema    = "sch.root-record-private/v1"
	maxRecord        = 1 << 20
	userRecordSchema = "sch.record/v1"
)

// UserRecordSchema is the schema tag of the per-user record.json, which is
// the caller's own 0600 file and keeps every hash in itself. Root's record has
// its own tag (rootRecordSchema): an earlier root record, which held hashes
// in the 0644 file, is refused as unreadable.
const UserRecordSchema = userRecordSchema

// Record maps each path sch wrote to its content's sha256, or to a link's
// target (a tool moved aside that was a link), plus optional declared policy
// intent for sch verify and original pre-sch state for sch remove.
type Record struct {
	Schema      string                 `json:"schema"`
	Intent      *Intent                `json:"intent,omitempty"`
	Files       map[string]RecordEntry `json:"files"`
	Order       []string               `json:"order,omitempty"`
	CreatedDirs []string               `json:"created_dirs,omitempty"`

	// rawSum is the sha256 of root's record.json as ReadRecord read it, so
	// ReadPrivate can check that the private record belongs with it (XF1-4).
	rawSum *[32]byte
}

// Prior values describing what existed at a path before sch first touched it.
const (
	PriorAbsent      = "absent"
	PriorBackup      = "backup"
	PriorMergedNpmrc = "merged-npmrc"
	PriorMergedEnv   = "merged-env"
	PriorPreexisting = "preexisting"
)

// Intent records the policy options passed to sch apply so sch verify can
// distinguish declared choices (BYDESIGN) from missing protections (GAP).
type Intent struct {
	AppliedAt              string `json:"applied_at,omitempty"`
	ReleaseAgeHours        int    `json:"release_age_hours,omitempty"`
	Configs                bool   `json:"configs,omitempty"`
	EnvLayer               bool   `json:"env_layer,omitempty"`
	Podman                 bool   `json:"podman,omitempty"`
	AgentHost              bool   `json:"agent_host,omitempty"`
	PythonSafePath         *bool  `json:"python_safe_path,omitempty"`
	UVExcludeNewerEnv      *bool  `json:"uv_exclude_newer_env,omitempty"`
	Wrappers               bool   `json:"wrappers,omitempty"`
	HomeOnly               bool   `json:"home_only,omitempty"`
	PnpmBlockExoticSubdeps bool   `json:"pnpm_block_exotic_subdeps,omitempty"`
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// SamePolicy reports whether a and b describe the same declared policy options,
// ignoring AppliedAt so repeat identical applies stay unchanged.
func (a *Intent) SamePolicy(b *Intent) bool {
	if a == nil || b == nil {
		return false
	}
	return a.ReleaseAgeHours == b.ReleaseAgeHours &&
		a.Configs == b.Configs &&
		a.EnvLayer == b.EnvLayer &&
		a.Podman == b.Podman &&
		a.AgentHost == b.AgentHost &&
		boolPtrEqual(a.PythonSafePath, b.PythonSafePath) &&
		boolPtrEqual(a.UVExcludeNewerEnv, b.UVExcludeNewerEnv) &&
		a.Wrappers == b.Wrappers &&
		a.HomeOnly == b.HomeOnly &&
		a.PnpmBlockExoticSubdeps == b.PnpmBlockExoticSubdeps
}

func intentFromOptions(o Options, now time.Time) Intent {
	it := Intent{
		ReleaseAgeHours:   o.ReleaseAgeHours,
		Configs:           o.Configs,
		EnvLayer:          o.EnvLayer,
		Podman:            o.Podman,
		AgentHost:         o.AgentHost,
		PythonSafePath:    cloneBoolPtr(o.PythonSafePath),
		UVExcludeNewerEnv: cloneBoolPtr(o.UVExcludeNewerEnv),
		Wrappers:          o.Wrappers,
	}
	if !now.IsZero() {
		it.AppliedAt = now.UTC().Format(time.RFC3339)
	}
	return it
}

// ParseRecord strictly parses a per-user sch.record/v1 JSON document,
// refusing unknown fields, wrong schemas, nil file maps, trailing tokens,
// malformed AppliedAt timestamps, and out-of-range ReleaseAgeHours.
func ParseRecord(raw []byte) (Record, error) {
	return parseRecord(raw, false)
}

// parseRootRecord parses root's 0644 record (sch.root-record/v1). It is
// ParseRecord's rules plus one: no hash that belongs in the private record
// (PrivateName) may be in it. An entry marked sha256_private carries no
// sha256, and a backup entry carries no backup_sha256.
func parseRootRecord(raw []byte) (Record, error) {
	return parseRecord(raw, true)
}

func parseRecord(raw []byte, rootRec bool) (Record, error) {
	var got Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	schema := userRecordSchema
	if rootRec {
		schema = rootRecordSchema
	}
	if err := dec.Decode(&got); err != nil || got.Schema != schema || got.Files == nil {
		return Record{}, errors.New("the record cannot be parsed; nothing in it counts as ours")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Record{}, errors.New("the record cannot be parsed; nothing in it counts as ours")
	}
	if got.Intent != nil {
		if got.Intent.AppliedAt != "" && !validAppliedAt(got.Intent.AppliedAt) {
			return Record{}, errors.New("the record has an invalid applied_at timestamp")
		}
		if got.Intent.ReleaseAgeHours != 0 {
			if err := policy.CheckHours(got.Intent.ReleaseAgeHours); err != nil {
				return Record{}, errors.New("the record has an out-of-range release_age_hours")
			}
		}
	}
	for p, ent := range got.Files {
		if checkPath(p) != nil {
			return Record{}, errors.New("the record contains an invalid file path")
		}
		if ent.SHA256 != "" {
			if _, ok := ParseSHA256(ent.SHA256); !ok {
				return Record{}, errors.New("the record contains an invalid sha256")
			}
		}
		if ent.SHA256Private && (!rootRec || ent.SHA256 != "") {
			return Record{}, errors.New("the record contains a hash that belongs in root's private record")
		}
		if ent.PriorMode > 0o777 {
			return Record{}, errors.New("the record contains an invalid prior_mode")
		}
		if ent.PriorUID != nil && ent.Prior != PriorPreexisting && ent.Prior != PriorBackup {
			return Record{}, errors.New("the record contains an unexpected prior_uid")
		}
		if len(ent.EditedBackups) > 0 && ent.Prior != PriorBackup {
			return Record{}, errors.New("the record contains unexpected edited_backups")
		}
		for _, b := range ent.EditedBackups {
			if !safefs.IsBackupName(filepath.Base(p), b) || b == ent.Backup {
				return Record{}, errors.New("the record contains an invalid edited_backups filename")
			}
		}
		if len(ent.EditedSHA256) > 0 {
			if rootRec {
				return Record{}, errors.New("the record contains a hash that belongs in root's private record")
			}
			if !editedSumsValid(ent.EditedBackups, ent.EditedSHA256) {
				return Record{}, errors.New("the record contains an invalid edited_backups_sha256")
			}
		}
		if ent.BackupHasBlock && ent.Prior != PriorBackup {
			return Record{}, errors.New("the record contains an unexpected backup_has_block")
		}
		switch ent.Prior {
		case "", PriorAbsent, PriorMergedNpmrc, PriorMergedEnv, PriorPreexisting:
			if ent.Backup != "" || ent.BackupSHA256 != "" {
				return Record{}, errors.New("the record contains unexpected backup metadata")
			}
		case PriorBackup:
			if !safefs.IsBackupName(filepath.Base(p), ent.Backup) {
				return Record{}, errors.New("the record contains an invalid backup filename")
			}
			if rootRec {
				if ent.BackupSHA256 != "" {
					return Record{}, errors.New("the record contains a hash that belongs in root's private record")
				}
			} else if _, ok := ParseSHA256(ent.BackupSHA256); !ok {
				return Record{}, errors.New("the record contains an invalid backup_sha256")
			}
		default:
			return Record{}, errors.New("the record contains an unknown prior kind")
		}
	}
	for _, p := range got.Order {
		if checkPath(p) != nil {
			return Record{}, errors.New("the record contains an invalid order path")
		}
	}
	for _, d := range got.CreatedDirs {
		if checkPath(d) != nil {
			return Record{}, errors.New("the record contains an invalid created_dirs path")
		}
	}
	return got, nil
}

// editedSumsValid: every edited copy a hash is recorded for is one the entry
// names, and every hash is a sha256 (XF1-1).
func editedSumsValid(names []string, sums map[string]string) bool {
	for n, h := range sums {
		if !slices.Contains(names, n) {
			return false
		}
		if _, ok := ParseSHA256(h); !ok {
			return false
		}
	}
	return true
}

func validAppliedAt(s string) bool {
	if _, err := time.Parse(time.RFC3339, s); err == nil {
		return true
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// OpenAllowedDirReadOnly walks dir strictly component-by-component from "/"
// using safefs.Stat (fstatat AT_SYMLINK_NOFOLLOW + readlinkat) BEFORE opening
// each component. A symlink at ANY intermediate or final component that does
// not exactly match a root-owned platform alias in allow.Aliases is rejected
// without issuing openat against its target (P1R2-3, P2B1-9). Returns
// fs.ErrNotExist when any component is absent.
func OpenAllowedDirReadOnly(r *trust.Resolver, allow Allowlist, dir string) (*trust.Handle, error) {
	return openAllowedDirReadOnly(r, allow, dir, 0)
}

func openAllowedDirReadOnly(r *trust.Resolver, allow Allowlist, dir string, depth int) (*trust.Handle, error) {
	if r == nil {
		return nil, errors.New("nil resolver")
	}
	if depth > 2 {
		return nil, fmt.Errorf("%s exceeds alias symlink depth", trust.Quote(dir))
	}
	if dir == "" || dir[0] != '/' || strings.IndexByte(dir, 0) >= 0 {
		return nil, fmt.Errorf("%s is not a valid absolute path", trust.Quote(dir))
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return nil, fmt.Errorf("%s contains '..'", trust.Quote(dir))
		}
	}
	clean := filepath.Clean(dir)
	cur, err := r.OpenDir("/", trust.Root())
	if err != nil {
		return nil, err
	}
	if clean == "/" {
		return cur, nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	lexical := ""
	for _, part := range parts {
		lexical += "/" + part
		meta, err := safefs.Stat(cur, part)
		if err != nil {
			cur.Close()
			return nil, err
		}
		switch meta.Kind {
		case safefs.Missing:
			cur.Close()
			return nil, errNotExist
		case safefs.Symlink:
			cur.Close()
			if meta.Info.UID != 0 {
				return nil, fmt.Errorf("%s is a non-root symlink", trust.Quote(lexical))
			}
			aliasTarget, isAlias := allow.Aliases[lexical]
			if !isAlias {
				return nil, fmt.Errorf("%s is a symlink outside platform aliases", trust.Quote(lexical))
			}
			target := meta.Target
			if target == "" {
				return nil, fmt.Errorf("%s is an empty symlink", trust.Quote(lexical))
			}
			if target[0] != '/' {
				target = filepath.Clean(filepath.Dir(lexical) + "/" + target)
			} else {
				target = filepath.Clean(target)
			}
			if target != aliasTarget {
				return nil, fmt.Errorf("%s symlink target is outside platform aliases", trust.Quote(lexical))
			}
			next, err := openAllowedDirReadOnly(r, allow, aliasTarget, depth+1)
			if err != nil {
				return nil, err
			}
			cur = next
		case safefs.Directory:
			if meta.Info.UID != 0 || meta.Info.Mode&0o022 != 0 {
				cur.Close()
				return nil, fmt.Errorf("%s is untrusted (uid=%d mode=%04o)", trust.Quote(lexical), meta.Info.UID, meta.Info.Mode&0o777)
			}
			next, err := cur.OpenDirAt(part)
			cur.Close()
			if err != nil {
				return nil, err
			}
			ni := next.Info()
			if !ni.IsDir() || ni.UID != 0 || ni.Mode&0o022 != 0 || !ni.SameFile(meta.Info) {
				next.Close()
				return nil, fmt.Errorf("%s changed or failed root trust check", trust.Quote(lexical))
			}
			cur = next
		default:
			cur.Close()
			return nil, fmt.Errorf("%s is not a directory", trust.Quote(lexical))
		}
	}
	if !allow.Resolves(clean, cur.Path()) {
		cur.Close()
		return nil, fmt.Errorf("%s resolves to %s, not to the allowlisted directory", trust.Quote(clean), trust.Quote(cur.Path()))
	}
	return cur, nil
}

// ReadRecord reads root's record.json strictly read-only through r under
// trust.Root() + allow.Resolves, pre-statting every directory component and
// the file so non-root files and non-alias symlinks are never opened.
// found is false with err == nil when the record dir or file is absent.
func ReadRecord(r *trust.Resolver, allow Allowlist) (rec Record, found bool, err error) {
	if r == nil {
		return newRecord(), false, errors.New("nil resolver")
	}
	d, err := OpenAllowedDirReadOnly(r, allow, RecordDir)
	if err != nil {
		if errors.Is(err, errNotExist) {
			return newRecord(), false, nil
		}
		return newRecord(), false, err
	}
	defer d.Close()
	meta, err := safefs.Stat(d, RecordName)
	if err != nil {
		return newRecord(), false, err
	}
	if meta.Kind == safefs.Missing {
		return newRecord(), false, nil
	}
	if meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Mode&0o022 != 0 || meta.Info.Size > maxRecord {
		return newRecord(), false, errors.New("the record is not a trusted root-owned regular file")
	}
	f, err := d.OpenFileAt(RecordName)
	if err != nil {
		return newRecord(), false, err
	}
	defer f.Close()
	fi := f.Info()
	if !fi.IsRegular() || fi.UID != 0 || fi.Mode&0o022 != 0 || !fi.SameFile(meta.Info) || fi.Size > maxRecord {
		return newRecord(), false, errors.New("the record changed or is not a trusted root-owned regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f.File(), maxRecord+1))
	if err != nil || len(raw) > maxRecord {
		return newRecord(), false, errors.New("the record cannot be read")
	}
	got, err := parseRootRecord(raw)
	if err != nil {
		return newRecord(), false, err
	}
	sum := sha256.Sum256(raw)
	got.rawSum = &sum
	return got, true, nil
}

// ReadPrivate reads root's private record (PrivateName) through the same
// read-only walk as ReadRecord and puts its hashes into rec, which ReadRecord
// returned. Only root can read it: for any other account it fails, and rec
// keeps the entries whose hashes are private without them. A missing private
// record leaves rec as it is. A private record written for another record.json
// than the one ReadRecord read (XF1-4) is not used either.
func ReadPrivate(r *trust.Resolver, allow Allowlist, rec *Record) error {
	if r == nil || rec == nil {
		return errors.New("nil resolver or record")
	}
	d, err := OpenAllowedDirReadOnly(r, allow, RecordDir)
	if err != nil {
		if errors.Is(err, errNotExist) {
			return nil
		}
		return err
	}
	defer d.Close()
	priv, sum, err := readPrivateAt(d)
	if err != nil || sum == nil {
		return err
	}
	if rec.rawSum == nil {
		return errors.New("root's record was not read, so its private record is not used")
	}
	if err := priv.belongsWith(*rec.rawSum); err != nil {
		return err
	}
	mergePrivate(rec, priv)
	return nil
}

// readPrivateAt reads PrivateName in root's record directory d: a root-owned
// regular file nobody else may read or write, no larger than the record's
// limit, parsed strictly. sum is the hash of what was read, nil when nothing
// was (missing, or not a root-owned regular file), so a damaged private record
// root wrote can still be replaced. Its link count is not judged, as for the
// record and the lock (R4-1): root only reads it and replaces it by rename, so
// a hard link another account made elsewhere reads nothing (the inode stays
// root's 0600) and must not stop root.
func readPrivateAt(d *trust.Handle) (priv privateRecord, sum *[32]byte, err error) {
	meta, err := safefs.Stat(d, PrivateName)
	if err != nil {
		return privateRecord{}, nil, err
	}
	if meta.Kind == safefs.Missing {
		return privateRecord{}, nil, nil
	}
	bad := errors.New("root's private record is not a root-owned 0600 regular file; the hashes it held are not used")
	if meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Size > maxRecord {
		return privateRecord{}, nil, bad
	}
	f, err := d.OpenFileAt(PrivateName)
	if err != nil {
		return privateRecord{}, nil, err
	}
	defer f.Close()
	fi := f.Info()
	if !fi.IsRegular() || fi.UID != 0 || !fi.SameFile(meta.Info) || fi.Size > maxRecord {
		return privateRecord{}, nil, bad
	}
	raw, err := io.ReadAll(io.LimitReader(f.File(), maxRecord+1))
	if err != nil || len(raw) > maxRecord {
		return privateRecord{}, nil, errors.New("root's private record cannot be read; the hashes it held are not used")
	}
	s := sha256.Sum256(raw)
	if fi.Perm()&0o077 != 0 {
		return privateRecord{}, &s, bad
	}
	priv, err = parsePrivate(raw)
	if err != nil {
		return privateRecord{}, &s, err
	}
	return priv, &s, nil
}

// privateRecord is root's private record (decision 2 as amended, XR1-2): per
// path, the hashes that may not be in the 0644 record. An entry's sha256 is
// here when the record marks it sha256_private (other accounts cannot read
// the file, hashPrivate); a backup's sha256 is here, bound to the backup's
// name, for every backup.
//
// Record (XF1-4) is the sha256 of the record.json written with it. The two
// are written one after the other, so a crash or a full disk between them
// can leave a private record beside a record.json it was not written for; its
// hashes are then not used, and the entries that need them are refused.
type privateRecord struct {
	Schema string                  `json:"schema"`
	Record string                  `json:"record_sha256"`
	Files  map[string]privateEntry `json:"files"`
}

// privateEntry holds one path's private hashes. EditedSHA256 (XF1-1) is the
// sha256 of each edited copy the record names (edited_backups), by name.
type privateEntry struct {
	SHA256       string            `json:"sha256,omitempty"`
	Backup       string            `json:"backup,omitempty"`
	BackupSHA256 string            `json:"backup_sha256,omitempty"`
	EditedSHA256 map[string]string `json:"edited_backups_sha256,omitempty"`
}

func (e privateEntry) empty() bool {
	return e.SHA256 == "" && e.Backup == "" && e.BackupSHA256 == "" && len(e.EditedSHA256) == 0
}

// errPrivateMismatch: the private record was written with another record.json
// (XF1-4).
var errPrivateMismatch = errors.New("root's private record was not written with this record.json (an interrupted write?); the hashes it held are not used")

// belongsWith checks the private record was written with the record.json
// whose sha256 is pub (XF1-4).
func (priv privateRecord) belongsWith(pub [32]byte) error {
	want, ok := ParseSHA256(priv.Record)
	if !ok || want != pub {
		return errPrivateMismatch
	}
	return nil
}

func parsePrivate(raw []byte) (privateRecord, error) {
	var got privateRecord
	bad := errors.New("root's private record cannot be parsed; the hashes it held are not used")
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil || got.Schema != privateSchema || got.Files == nil {
		return privateRecord{}, bad
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return privateRecord{}, bad
	}
	// record_sha256 is judged against record.json by belongsWith: one
	// missing or wrong is a private record written for another record.json.
	for p, e := range got.Files {
		if checkPath(p) != nil || e.empty() {
			return privateRecord{}, bad
		}
		for n, h := range e.EditedSHA256 {
			if _, ok := ParseSHA256(h); !ok || !safefs.IsBackupName(filepath.Base(p), n) {
				return privateRecord{}, bad
			}
		}
		if e.SHA256 != "" {
			if _, ok := ParseSHA256(e.SHA256); !ok {
				return privateRecord{}, bad
			}
		}
		if e.Backup != "" || e.BackupSHA256 != "" {
			if !safefs.IsBackupName(filepath.Base(p), e.Backup) {
				return privateRecord{}, bad
			}
			if _, ok := ParseSHA256(e.BackupSHA256); !ok {
				return privateRecord{}, bad
			}
		}
	}
	return got, nil
}

// splitPrivate is how a record is written: the 0644 record without the hashes
// that belong in the private one, and the private record with them.
func splitPrivate(rec Record) (Record, privateRecord) {
	pub := rec
	pub.Schema = rootRecordSchema
	pub.Files = make(map[string]RecordEntry, len(rec.Files))
	priv := privateRecord{Schema: privateSchema, Files: map[string]privateEntry{}}
	for p, e := range rec.Files {
		var pe privateEntry
		if e.SHA256Private {
			pe.SHA256 = e.SHA256
			e.SHA256 = ""
		}
		if e.Prior == PriorBackup && e.BackupSHA256 != "" {
			pe.Backup, pe.BackupSHA256 = e.Backup, e.BackupSHA256
		}
		if e.Prior == PriorBackup && len(e.EditedSHA256) > 0 {
			pe.EditedSHA256 = maps.Clone(e.EditedSHA256)
		}
		e.BackupSHA256 = ""
		e.EditedSHA256 = nil
		if !pe.empty() {
			priv.Files[p] = pe
		}
		pub.Files[p] = e
	}
	return pub, priv
}

// mergePrivate puts the private record's hashes back into the entries that
// want them: a private entry's sha256, a backup's sha256 only when the
// private record names the same backup, and an edited copy's sha256 only for
// a copy the entry names. Anything else in it is ignored, and an entry it has
// nothing for keeps an empty hash, so nothing counts as ours for it and
// remove refuses it.
func mergePrivate(rec *Record, priv privateRecord) {
	for p, e := range rec.Files {
		pe, ok := priv.Files[p]
		if !ok {
			continue
		}
		if e.SHA256Private {
			e.SHA256 = pe.SHA256
		}
		if e.Prior == PriorBackup && pe.Backup != "" && pe.Backup == e.Backup {
			e.BackupSHA256 = pe.BackupSHA256
		}
		if e.Prior == PriorBackup {
			for n, h := range pe.EditedSHA256 {
				if slices.Contains(e.EditedBackups, n) {
					if e.EditedSHA256 == nil {
						e.EditedSHA256 = map[string]string{}
					}
					e.EditedSHA256[n] = h
				}
			}
		}
		rec.Files[p] = e
	}
}

// RecordEntry is one file sch wrote, together with the original pre-sch state
// preserved across repeat applies so sch remove can restore or unlink cleanly.
//
//   - SHA256Private (root's record only): other accounts cannot read the
//     file (hashPrivate), so its sha256 is in root's private record, not in
//     the 0644 one (decision 2 as amended, XR1-2; decision 28). In memory,
//     after root read both, SHA256 holds it.
//   - BackupSHA256: in root's record it is only ever in the private record;
//     the per-user record (the caller's own 0600 file) keeps it here.
//   - EditedBackups (XR1-4): later 0600 copies of versions someone edited
//     after sch applied, which a re-apply then replaced. Backup stays the
//     pre-sch copy; remove restores neither until the person has chosen
//     (ResolveEdited, XF1-1), and names them all.
//   - EditedSHA256 (XF1-1): each edited copy's sha256, by name, so remove can
//     tell that the person put one back by hand. Like BackupSHA256, only in
//     root's private record for root's files.
//   - BackupHasBlock (P2C3-1): the copy is of a merged npmrc as an earlier
//     apply left it, sch's block included (the file was absent or merged
//     before sch, and edited after). Remove puts the copy back without that
//     block.
//   - PriorUID, PriorMode, PriorGID on a PriorPreexisting entry (XR1-3): the
//     file already held sch's content with this owner, group and mode, which
//     apply changed; remove puts back what it safely can.
type RecordEntry struct {
	SHA256         string            `json:"sha256,omitempty"`
	SHA256Private  bool              `json:"sha256_private,omitempty"`
	Link           string            `json:"link,omitempty"`
	Prior          string            `json:"prior,omitempty"`
	Backup         string            `json:"backup,omitempty"`
	BackupSHA256   string            `json:"backup_sha256,omitempty"`
	BackupHasBlock bool              `json:"backup_has_block,omitempty"`
	EditedBackups  []string          `json:"edited_backups,omitempty"`
	EditedSHA256   map[string]string `json:"edited_backups_sha256,omitempty"`
	PriorMode      uint32            `json:"prior_mode,omitempty"`
	PriorUID       *uint32           `json:"prior_uid,omitempty"`
	PriorGID       *uint32           `json:"prior_gid,omitempty"`
	PriorTrimNL    bool              `json:"prior_trim_nl,omitempty"`
}

// HasPriorMeta reports whether a PriorPreexisting entry recorded an owner,
// group or mode the file had before apply changed them (XR1-3).
func (a RecordEntry) HasPriorMeta() bool {
	return a.PriorGID != nil || a.PriorUID != nil || a.PriorMode != 0
}

func cloneUint32Ptr(p *uint32) *uint32 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func uint32PtrEqual(a, b *uint32) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// Equal compares two RecordEntry values by value (including *PriorGID).
func (a RecordEntry) Equal(b RecordEntry) bool {
	return a.SHA256 == b.SHA256 &&
		a.SHA256Private == b.SHA256Private &&
		a.Link == b.Link &&
		a.Prior == b.Prior &&
		a.Backup == b.Backup &&
		a.BackupSHA256 == b.BackupSHA256 &&
		a.BackupHasBlock == b.BackupHasBlock &&
		slices.Equal(a.EditedBackups, b.EditedBackups) &&
		maps.Equal(a.EditedSHA256, b.EditedSHA256) &&
		a.PriorMode == b.PriorMode &&
		uint32PtrEqual(a.PriorUID, b.PriorUID) &&
		uint32PtrEqual(a.PriorGID, b.PriorGID) &&
		a.PriorTrimNL == b.PriorTrimNL
}

// RecordFilesEqual reports whether two record file maps are equal by value.
func RecordFilesEqual(a, b map[string]RecordEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !va.Equal(vb) {
			return false
		}
	}
	return true
}

// ParseSHA256 decodes a 64-char hex sha256 string.
func ParseSHA256(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != 64 {
		return out, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

func newRecord() Record { return Record{Schema: rootRecordSchema, Files: map[string]RecordEntry{}} }

// recordPrev is what root's two record files held when they were read: the
// hash of each one's raw content, nil when it was absent, so each can be
// replaced (never a file root did not read).
type recordPrev struct {
	record  *[32]byte
	private *[32]byte
}

// privateProblem is why root's private record cannot be used while
// record.json can (XR1-2, XF1-4): only the entries whose hashes it held are
// affected, and remove refuses those one by one.
type privateProblem struct{ error }

func (p privateProblem) Unwrap() error { return p.error }

// errPrivateNotRoot (XF1-3): only root reads its private record (decision
// 28). A preview as another account (sch preflight) does not try, and says so
// once instead of reporting the record as damaged.
var errPrivateNotRoot = errors.New("root's private record is read only as root, so the hashes it holds were not checked in this preview")

// loadRecord reads the record and its private half through the trust walk. A
// missing record is empty. A record that cannot be read or parsed counts as
// empty, so nothing is "ours", and the reason comes back for the report. A
// private record that cannot be used (missing while needed, damaged, not
// root's 0600, or written with another record.json, XF1-4) keeps the record's
// entries without the hashes it held, so nothing whose hash was there counts
// as ours either, and the reason comes back as a privateProblem.
func loadRecord(e *Executor) (rec Record, prev recordPrev, problem error) {
	rec = newRecord()
	d, err := e.Resolver.OpenDir(RecordDir, trust.Root())
	if err != nil {
		if errors.Is(err, errNotExist) {
			return rec, prev, nil
		}
		return rec, prev, err
	}
	defer d.Close()
	if !e.Allow.Resolves(RecordDir, d.Path()) {
		return rec, prev, fmt.Errorf("%s resolves to %s, not to the allowlisted directory", trust.Quote(RecordDir), trust.Quote(d.Path()))
	}
	// XF1-3: a preview as another account does not try to read it. A run
	// that may write still does, and fails, so it never writes a record
	// without the private hashes.
	preview := e.DryRun && os.Geteuid() != 0
	var priv privateRecord
	var privErr error
	if !preview {
		priv, prev.private, privErr = readPrivateAt(d)
	}
	ent, err := safefs.Inspect(d, RecordName)
	if err != nil {
		return rec, prev, err
	}
	if ent.Kind == safefs.Missing {
		return rec, prev, nil
	}
	f, err := d.OpenFileAt(RecordName)
	if err != nil {
		return rec, prev, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f.File(), maxRecord+1))
	if err != nil || len(raw) > maxRecord {
		return rec, prev, errors.New("the record cannot be read")
	}
	sum := sha256.Sum256(raw)
	prev.record = &sum
	got, err := parseRootRecord(raw)
	if err != nil {
		return rec, prev, err
	}
	got.rawSum = &sum
	switch {
	case preview:
		if needsPrivate(got) {
			return got, prev, privateProblem{errPrivateNotRoot}
		}
		return got, prev, nil
	case privErr != nil:
		return got, prev, privateProblem{privErr}
	case prev.private == nil && needsPrivate(got):
		return got, prev, privateProblem{errors.New("root's private record is missing; the hashes it held are not used")}
	case prev.private != nil:
		if err := priv.belongsWith(sum); err != nil {
			return got, prev, privateProblem{err}
		}
	}
	mergePrivate(&got, priv)
	return got, prev, nil
}

// needsPrivate reports whether rec has an entry whose hash only the private
// record holds.
func needsPrivate(rec Record) bool {
	for _, e := range rec.Files {
		if e.SHA256Private || e.Prior == PriorBackup {
			return true
		}
	}
	return false
}

func (rec Record) sum(path string) *[32]byte {
	e, ok := rec.Files[path]
	if !ok || e.SHA256 == "" {
		return nil
	}
	b, err := hex.DecodeString(e.SHA256)
	if err != nil || len(b) != 32 {
		return nil
	}
	var s [32]byte
	copy(s[:], b)
	return &s
}

func (rec Record) ours(path string, s [32]byte) bool {
	p := rec.sum(path)
	return p != nil && *p == s
}

// set records s for path; private says other accounts cannot read the file,
// so its hash goes in the private record (decision 28, hashPrivate).
func (rec *Record) set(path string, s [32]byte, private bool) {
	rec.SetEntry(path, RecordEntry{SHA256: hex.EncodeToString(s[:]), SHA256Private: private})
}

// hashPrivate is decision 28's test for a hash that may not be in the 0644
// record: other accounts cannot read the file. They can only when its mode
// gives others read and every directory from / down to it gives others search
// (XF1-2: a 0644 npmrc in a 0700 directory is private). dir is the file's
// directory as the trust walk opened it. Anything this cannot tell counts as
// private.
func (e *Executor) hashPrivate(dir *trust.Handle, mode uint32) bool {
	return mode&0o004 == 0 || !e.othersCanSearch(dir)
}

// othersCanSearch reports whether every directory from / down to dir, which
// the trust walk opened, gives others search (o+x). It walks dir's resolved
// path again from the resolver's root, under the root policy: each of those
// directories is root's and writable by root alone, so none of them can
// change between the two walks except by root.
func (e *Executor) othersCanSearch(dir *trust.Handle) bool {
	if dir == nil || !dir.IsDir() || dir.Info().Perm()&0o001 == 0 {
		return false
	}
	cur, err := e.Resolver.OpenDir("/", trust.Root())
	if err != nil {
		return false
	}
	defer func() { cur.Close() }()
	if cur.Info().Perm()&0o001 == 0 {
		return false
	}
	clean := filepath.Clean(dir.Path())
	if clean == "/" {
		return true
	}
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		next, err := cur.OpenDirAt(part)
		if err != nil {
			return false
		}
		cur.Close()
		cur = next
		if cur.Info().Perm()&0o001 == 0 {
			return false
		}
	}
	return cur.Info().SameFile(dir.Info())
}

func (rec *Record) setLink(path, target string) {
	rec.SetEntry(path, RecordEntry{Link: target})
}

// SetEntry records entry for path while preserving the original pre-sch Prior
// metadata from any earlier apply on the same path, and appends path to Order
// once in first-seen order.
func (rec *Record) SetEntry(path string, entry RecordEntry) {
	rec.SetEntryWithPrev(path, entry, "")
}

// SetEntryWithPrev records entry for path. When path already has Prior metadata:
//   - If this apply created a new 0600 backup (entry.Prior == PriorBackup) for a
//     file the user edited after the prior apply (existingSHA != prev.SHA256)
//     or for a previously untouched PriorPreexisting file, keep the new backup
//     metadata so post-apply edits are never silently lost or orphaned (P2C1-1,
//     P2C1-8).
//   - Otherwise preserve the original pre-sch Prior/Backup/PriorMode/PriorGID/
//     PriorUID/PriorTrimNL metadata across pure policy updates (e.g. 48h ->
//     72h).
func (rec *Record) SetEntryWithPrev(path string, entry RecordEntry, existingSHA string) {
	if rec.Files == nil {
		rec.Files = map[string]RecordEntry{}
	}
	entry.PriorGID = cloneUint32Ptr(entry.PriorGID)
	entry.PriorUID = cloneUint32Ptr(entry.PriorUID)
	entry.EditedBackups = slices.Clone(entry.EditedBackups)
	entry.EditedSHA256 = maps.Clone(entry.EditedSHA256)
	if prev, ok := rec.Files[path]; ok && prev.Prior != "" {
		editedAfterApply := existingSHA != "" && prev.SHA256 != "" && existingSHA != prev.SHA256
		if prev.Prior == PriorBackup && editedAfterApply {
			// P2C1-1 / P2C2-1: user edited a file whose pre-sch state is in
			// prev.Backup. Never overwrite prev with a newer hash or a second
			// post-apply backup (which would contain Apply #1's managed block
			// and orphan the original 0600 secret backup). Keep prev, so the
			// pre-sch copy stays the one recorded.
			//
			// XR1-4: but the copy this apply just made of the edited version
			// is recorded too (EditedBackups). Where the re-apply wrote the
			// same content as before, the live file still matches prev's
			// hash, and remove would otherwise restore the pre-sch copy,
			// report success and never name the edited one. With it recorded,
			// remove refuses and names both.
			//
			// XF1-1: with its sha256, so remove can tell when the person has
			// put that version back by hand.
			edited := slices.Clone(prev.EditedBackups)
			editedSums := maps.Clone(prev.EditedSHA256)
			if entry.Prior == PriorBackup && entry.Backup != "" && entry.Backup != prev.Backup && !slices.Contains(edited, entry.Backup) {
				edited = append(edited, entry.Backup)
				if _, ok := ParseSHA256(entry.BackupSHA256); ok {
					if editedSums == nil {
						editedSums = map[string]string{}
					}
					editedSums[entry.Backup] = entry.BackupSHA256
				}
			}
			private := entry.SHA256Private
			entry = prev
			entry.PriorGID = cloneUint32Ptr(prev.PriorGID)
			entry.PriorUID = cloneUint32Ptr(prev.PriorUID)
			entry.EditedBackups = edited
			entry.EditedSHA256 = editedSums
			// A hash kept from before stays private if other accounts could
			// not read either file (decision 28).
			entry.SHA256Private = prev.SHA256Private || private
		} else {
			postApplyBackup := entry.Prior == PriorBackup && (editedAfterApply || prev.Prior == PriorPreexisting)
			if postApplyBackup && prev.Prior == PriorPreexisting && prev.HasPriorMeta() {
				// XR1-3: the copy is of the file as the first apply left it;
				// the owner, group and mode it had before sch are the ones
				// recorded then.
				entry.PriorMode = prev.PriorMode
				entry.PriorGID = cloneUint32Ptr(prev.PriorGID)
				entry.PriorUID = cloneUint32Ptr(prev.PriorUID)
			}
			if !postApplyBackup {
				entry.Prior = prev.Prior
				entry.Backup = prev.Backup
				entry.BackupSHA256 = prev.BackupSHA256
				entry.BackupHasBlock = prev.BackupHasBlock
				entry.EditedBackups = slices.Clone(prev.EditedBackups)
				entry.EditedSHA256 = maps.Clone(prev.EditedSHA256)
				entry.PriorMode = prev.PriorMode
				entry.PriorGID = cloneUint32Ptr(prev.PriorGID)
				entry.PriorUID = cloneUint32Ptr(prev.PriorUID)
				entry.PriorTrimNL = prev.PriorTrimNL
			}
		}
	}
	rec.Files[path] = entry
	for _, p := range rec.Order {
		if p == path {
			return
		}
	}
	rec.Order = append(rec.Order, path)
}

// AddCreatedDir appends dir to CreatedDirs once in creation order.
func (rec *Record) AddCreatedDir(dir string) {
	for _, d := range rec.CreatedDirs {
		if d == dir {
			return
		}
	}
	rec.CreatedDirs = append(rec.CreatedDirs, dir)
}

// saveRecord writes the record: RecordDir (made 0755 if missing; its parent
// never is), then the root-only 0600 private record and the 0644 record.json,
// each replacing what was read (prev). The private record is written first
// and always, even empty, so a record never lists a hash as private without
// one beside it (decision 2 as amended, XR1-2). It names the sha256 of the
// record.json written after it (XF1-4): if that write does not happen, the
// pair no longer matches, and the private hashes are not used.
func saveRecord(e *Executor, rec Record, prev recordPrev) error {
	pub, priv := splitPrivate(rec)
	data, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	pubSum := sha256.Sum256(data)
	priv.Record = hex.EncodeToString(pubSum[:])
	privData, err := json.MarshalIndent(priv, "", "  ")
	if err != nil {
		return err
	}
	privData = append(privData, '\n')
	parent := filepath.Dir(RecordDir)
	pd, err := e.openAllowedDir(OpEnsureDir, RecordDir)
	if err != nil {
		return err
	}
	_, err = safefs.EnsureDir(pd, filepath.Base(RecordDir), safefs.Options{UID: rootUID, GID: rootGID, Mode: recordDirMode})
	pd.Close()
	if err != nil {
		return fmt.Errorf("%s: %v", parent, err)
	}
	d, err := e.openAllowedDir(OpWriteFile, RecordDir+"/"+RecordName)
	if err != nil {
		return err
	}
	defer d.Close()
	// The same directory: its allowlist entry is checked, not walked again.
	if dir, ok := e.Allow.Match(OpWriteFile, RecordDir+"/"+PrivateName); !ok || dir != RecordDir {
		return fmt.Errorf("%s on %s is not on the root allowlist", OpWriteFile, trust.Quote(RecordDir+"/"+PrivateName))
	}
	if _, err := safefs.CreateOrReplace(d, PrivateName, privData, safefs.Options{UID: rootUID, GID: rootGID, Mode: privateMode, Prev: prev.private}); err != nil {
		return err
	}
	_, err = safefs.CreateOrReplace(d, RecordName, data, safefs.Options{UID: rootUID, GID: rootGID, Mode: recordMode, Prev: prev.record})
	return err
}
