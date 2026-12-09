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
	"path/filepath"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// The record: root's own list of what it wrote (decision 2), root-owned 0644,
// in RecordDir (recorddir_*.go). LockName is the root-only 0600 lock file
// inside RecordDir (R3-2).
const (
	RecordName   = "record.json"
	LockName     = ".lock"
	recordSchema = "sch.record/v1"
	maxRecord    = 1 << 20
)

// RecordSchema is the schema tag for sch record.json files.
const RecordSchema = recordSchema

// Record maps each path sch wrote to its content's sha256, or to a link's
// target (a tool moved aside that was a link), plus optional declared policy
// intent for sch verify and original pre-sch state for sch remove.
type Record struct {
	Schema      string                 `json:"schema"`
	Intent      *Intent                `json:"intent,omitempty"`
	Files       map[string]RecordEntry `json:"files"`
	Order       []string               `json:"order,omitempty"`
	CreatedDirs []string               `json:"created_dirs,omitempty"`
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

// ParseRecord strictly parses a sch.record/v1 JSON document, refusing unknown
// fields, wrong schemas, nil file maps, trailing tokens, malformed AppliedAt
// timestamps, and out-of-range ReleaseAgeHours.
func ParseRecord(raw []byte) (Record, error) {
	var got Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil || got.Schema != recordSchema || got.Files == nil {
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
		if ent.PriorMode > 0o777 {
			return Record{}, errors.New("the record contains an invalid prior_mode")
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
			if _, ok := ParseSHA256(ent.BackupSHA256); !ok {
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
	got, err := ParseRecord(raw)
	if err != nil {
		return newRecord(), false, err
	}
	return got, true, nil
}

// RecordEntry is one file sch wrote, together with the original pre-sch state
// preserved across repeat applies so sch remove can restore or unlink cleanly.
type RecordEntry struct {
	SHA256       string  `json:"sha256,omitempty"`
	Link         string  `json:"link,omitempty"`
	Prior        string  `json:"prior,omitempty"`
	Backup       string  `json:"backup,omitempty"`
	BackupSHA256 string  `json:"backup_sha256,omitempty"`
	PriorMode    uint32  `json:"prior_mode,omitempty"`
	PriorGID     *uint32 `json:"prior_gid,omitempty"`
	PriorTrimNL  bool    `json:"prior_trim_nl,omitempty"`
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
		a.Link == b.Link &&
		a.Prior == b.Prior &&
		a.Backup == b.Backup &&
		a.BackupSHA256 == b.BackupSHA256 &&
		a.PriorMode == b.PriorMode &&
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

func newRecord() Record { return Record{Schema: recordSchema, Files: map[string]RecordEntry{}} }

// loadRecord reads the record through the trust walk. A missing record is
// empty. A record that cannot be read or parsed counts as empty, so nothing is
// "ours", and the reason comes back for the report; prev is its raw content's
// hash, so it can be replaced.
func loadRecord(e *Executor) (rec Record, prev *[32]byte, problem error) {
	rec = newRecord()
	d, err := e.Resolver.OpenDir(RecordDir, trust.Root())
	if err != nil {
		if errors.Is(err, errNotExist) {
			return rec, nil, nil
		}
		return rec, nil, err
	}
	defer d.Close()
	if !e.Allow.Resolves(RecordDir, d.Path()) {
		return rec, nil, fmt.Errorf("%s resolves to %s, not to the allowlisted directory", trust.Quote(RecordDir), trust.Quote(d.Path()))
	}
	ent, err := safefs.Inspect(d, RecordName)
	if err != nil {
		return rec, nil, err
	}
	if ent.Kind == safefs.Missing {
		return rec, nil, nil
	}
	f, err := d.OpenFileAt(RecordName)
	if err != nil {
		return rec, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f.File(), maxRecord+1))
	if err != nil || len(raw) > maxRecord {
		return rec, nil, errors.New("the record cannot be read")
	}
	sum := sha256.Sum256(raw)
	got, err := ParseRecord(raw)
	if err != nil {
		return rec, &sum, err
	}
	return got, &sum, nil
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

func (rec *Record) set(path string, s [32]byte) {
	rec.SetEntry(path, RecordEntry{SHA256: hex.EncodeToString(s[:])})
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
//     PriorTrimNL metadata across pure policy updates (e.g. 48h -> 72h).
func (rec *Record) SetEntryWithPrev(path string, entry RecordEntry, existingSHA string) {
	if rec.Files == nil {
		rec.Files = map[string]RecordEntry{}
	}
	entry.PriorGID = cloneUint32Ptr(entry.PriorGID)
	if prev, ok := rec.Files[path]; ok && prev.Prior != "" {
		editedAfterApply := existingSHA != "" && prev.SHA256 != "" && existingSHA != prev.SHA256
		postApplyBackup := entry.Prior == PriorBackup && (editedAfterApply || prev.Prior == PriorPreexisting)
		if !postApplyBackup {
			if prev.Prior == PriorBackup && editedAfterApply {
				// User edited a file whose pre-sch state is in prev.Backup
				// (e.g. npm login after an initial merge that backed up dropped
				// keys). Never advance prev.SHA256 while still pointing at
				// stale prev.Backup, or `sch remove` would restore the older
				// backup and erase the post-apply edit. Keep prev intact so
				// `sch remove` sees the hash mismatch and leaves both alone.
				entry = prev
				entry.PriorGID = cloneUint32Ptr(prev.PriorGID)
			} else {
				entry.Prior = prev.Prior
				entry.Backup = prev.Backup
				entry.BackupSHA256 = prev.BackupSHA256
				entry.PriorMode = prev.PriorMode
				entry.PriorGID = cloneUint32Ptr(prev.PriorGID)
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
// never is) and record.json 0644, replacing the previous record (prev).
func saveRecord(e *Executor, rec Record, prev *[32]byte) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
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
	_, err = safefs.CreateOrReplace(d, RecordName, data, safefs.Options{UID: rootUID, GID: rootGID, Mode: recordMode, Prev: prev})
	return err
}
