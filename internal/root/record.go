//go:build linux || darwin || windows

package root

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

// The record: root's own list of what it wrote (decision 2), in RecordDir
// (recorddir_*.go), as two files. PrivateName, root-only 0600, is the record
// itself, every hash included. RecordName, root-owned 0644, is the copy other
// accounts may read (sch preflight, sch verify): the same entries without the
// sha256 of any copy, or of any file other accounts cannot read (decision 2 as
// amended by Eric 2026-12-09, XR1-2; decision 28, hashPrivate), so no other
// account gets a hash it could test password guesses against offline.
// LockName is the root-only 0600 lock file inside RecordDir (R3-2).
const (
	RecordName       = "record.json"
	PrivateName      = "record-private.json"
	LockName         = ".lock"
	rootRecordSchema = "sch.root-record/v1"
	privateSchema    = "sch.root-record-private/v2"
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
	// The variables of a Windows account that an apply wanted, in a person's
	// record only.
	Variables map[string]VariableEntry `json:"variables,omitempty"`
}

// VariableEntry is what sch knows of a variable that it set, or would have set.
type VariableEntry struct {
	Value string `json:"value"`
	// Left: a value was there that is at least as strict as this one, and sch
	// left it alone. verify looks whether that still holds; remove does not
	// touch the variable.
	Left bool `json:"left,omitempty"`
	// Earlier is the value of the apply before. The variable still has it if
	// this apply was cut short.
	Earlier string         `json:"earlier,omitempty"`
	Prior   *winvars.Value `json:"prior,omitempty"` // what was there before sch, nil for nothing
}

func (a VariableEntry) Equal(b VariableEntry) bool {
	return a.Value == b.Value && a.Left == b.Left && a.Earlier == b.Earlier && (a.Prior == nil) == (b.Prior == nil) && (a.Prior == nil || a.Prior.Same(*b.Prior))
}

var variableName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,99}$`)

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
	WrappersDeclined       bool   `json:"wrappers_declined,omitempty"` // --wrappers=false; a person's record only
	HomeOnly               bool   `json:"home_only,omitempty"`
	PnpmBlockExoticSubdeps bool   `json:"pnpm_block_exotic_subdeps,omitempty"`
	BlockSourceBuilds      bool   `json:"block_source_builds,omitempty"`
	FixedCutoff            bool   `json:"fixed_cutoff,omitempty"` // a person's record only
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
		a.WrappersDeclined == b.WrappersDeclined &&
		a.HomeOnly == b.HomeOnly &&
		a.PnpmBlockExoticSubdeps == b.PnpmBlockExoticSubdeps &&
		a.BlockSourceBuilds == b.BlockSourceBuilds &&
		a.FixedCutoff == b.FixedCutoff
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
		BlockSourceBuilds: o.BlockSourceBuilds,
		Wrappers:          o.Wrappers,
	}
	if !now.IsZero() {
		it.AppliedAt = now.UTC().Format(time.RFC3339)
	}
	return it
}

// ErrDamaged is a record that is not the JSON sch writes.
var ErrDamaged = errors.New("the record cannot be parsed; nothing in it counts as ours")

// ParseRecord strictly parses a per-user sch.record/v1 JSON document,
// refusing unknown fields, wrong schemas, nil file maps, trailing tokens,
// malformed AppliedAt timestamps, and out-of-range ReleaseAgeHours.
func ParseRecord(raw []byte) (Record, error) {
	return parseRecord(raw, userRecord)
}

// parseRootRecord parses root's 0644 record.json (sch.root-record/v1).
func parseRootRecord(raw []byte) (Record, error) { return parseRecord(raw, rootPublic) }

// recordKind is which of the three record files is parsed.
type recordKind int

const (
	userRecord  recordKind = iota // the caller's own 0600 record.json: every hash
	rootPublic                    // root's 0644 record.json: no private hash
	rootPrivate                   // root's 0600 record-private.json: every hash
)

// parseRecord parses one record file. Root's 0644 record.json is
// ParseRecord's rules plus one: no hash that belongs only in the private
// record may be in it. An entry marked sha256_private carries no sha256, and
// a backup entry carries no backup_sha256. Root's private record is the whole
// record, and marks the entries whose sha256 is left out of the 0644 one.
func parseRecord(raw []byte, kind recordKind) (Record, error) {
	var got Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	schema := map[recordKind]string{userRecord: userRecordSchema, rootPublic: rootRecordSchema, rootPrivate: privateSchema}[kind]
	if err := dec.Decode(&got); err != nil || got.Schema != schema || got.Files == nil {
		return Record{}, ErrDamaged
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Record{}, ErrDamaged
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
		if c := ent.OtherScope; c != nil {
			_, valid := ParseSHA256(c.SHA256)
			if kind != userRecord || !valid || checkPath(c.XDG) != nil || c.Mode > 0o777 ||
				(c.Backup != "" && (!safefs.IsBackupName(filepath.Base(p), c.Backup) || c.Backup == ent.Backup || slices.Contains(ent.EditedBackups, c.Backup))) {
				return Record{}, errors.New("invalid copy for another user scope")
			}
		}
		if ent.SHA256Private && (kind == userRecord || kind == rootPublic && ent.SHA256 != "") {
			return Record{}, errors.New("the record contains a hash that belongs in root's private record")
		}
		if ent.PriorMode > 0o777 {
			return Record{}, errors.New("the record contains an invalid prior_mode")
		}
		if ent.PriorUID != nil && ent.Prior != PriorPreexisting && ent.Prior != PriorBackup {
			return Record{}, errors.New("the record contains an unexpected prior_uid")
		}
		if len(ent.EditedBackups) > 0 && ent.Prior != PriorBackup && ent.Prior != PriorAbsent {
			return Record{}, errors.New("the record contains unexpected edited_backups")
		}
		for _, b := range ent.EditedBackups {
			if !safefs.IsBackupName(filepath.Base(p), b) || b == ent.Backup {
				return Record{}, errors.New("the record contains an invalid edited_backups filename")
			}
		}
		if (len(ent.NpmLines) > 0 || ent.PriorUnknown) && (kind != userRecord || !strings.HasSuffix(p, "npmrc")) {
			return Record{}, errors.New("the record contains npm settings for another file")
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
			switch _, ok := ParseSHA256(ent.BackupSHA256); {
			case kind == rootPublic && ent.BackupSHA256 != "":
				return Record{}, errors.New("the record contains a hash that belongs in root's private record")
			case kind == rootPrivate && ent.BackupSHA256 == "":
				// Not known: written from record.json while the private
				// record could not be used. Remove refuses the entry.
			case kind != rootPublic && !ok:
				return Record{}, errors.New("the record contains an invalid backup_sha256")
			}
		default:
			return Record{}, errors.New("the record contains an unknown prior kind")
		}
	}
	for name, v := range got.Variables {
		if kind != userRecord || !variableName.MatchString(name) || v.Value == "" || v.Prior != nil && !strings.EqualFold(v.Prior.Name, name) {
			return Record{}, errors.New("the record contains an invalid variable")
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
// the file so non-root files and non-alias symlinks are never opened. It is
// the copy of root's record any account may read, without the private
// hashes. found is false with err == nil when the record dir is absent, or
// holds neither record file. Where only the private record is there (the
// write of record.json after it failed), found is true and rec is empty: only
// root can read what it lists.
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
	if err := safefs.CheckPending(d); err != nil {
		return newRecord(), true, err
	}
	meta, err := safefs.Stat(d, RecordName)
	if err != nil {
		return newRecord(), false, err
	}
	if meta.Kind == safefs.Missing {
		pm, err := safefs.Stat(d, PrivateName)
		if err != nil {
			return newRecord(), false, err
		}
		return newRecord(), pm.Kind != safefs.Missing, nil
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
	return got, true, nil
}

// ReadPrivate reads root's private record (PrivateName), which is the whole
// record, through the same read-only walk as ReadRecord, and puts it in rec
// in place of what ReadRecord read. Only root can read it: for any other
// account it fails, and rec stays the copy without the private hashes. A
// missing private record leaves rec as it is.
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
	*rec = priv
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
func readPrivateAt(d *trust.Handle) (priv Record, sum *[32]byte, err error) {
	meta, err := safefs.Stat(d, PrivateName)
	if err != nil {
		return Record{}, nil, err
	}
	if meta.Kind == safefs.Missing {
		return Record{}, nil, nil
	}
	bad := errors.New("root's private record is not a root-owned 0600 regular file, so it is not used")
	if meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Size > maxRecord {
		return Record{}, nil, bad
	}
	f, err := d.OpenFileAt(PrivateName)
	if err != nil {
		return Record{}, nil, err
	}
	defer f.Close()
	fi := f.Info()
	if !fi.IsRegular() || fi.UID != 0 || !fi.SameFile(meta.Info) || fi.Size > maxRecord {
		return Record{}, nil, bad
	}
	raw, err := io.ReadAll(io.LimitReader(f.File(), maxRecord+1))
	if err != nil || len(raw) > maxRecord {
		return Record{}, nil, errors.New("root's private record cannot be read, so it is not used")
	}
	s := sha256.Sum256(raw)
	if fi.Perm()&0o077 != 0 {
		return Record{}, &s, bad
	}
	priv, err = parseRecord(raw, rootPrivate)
	if err != nil {
		return Record{}, &s, errors.New("root's private record cannot be parsed, so it is not used")
	}
	return priv, &s, nil
}

// publicView is the copy of rec others may read (record.json): the same
// entries, without the sha256 of a file others cannot read (hashPrivate) or
// of any copy.
func publicView(rec Record) Record {
	pub := rec
	pub.Schema = rootRecordSchema
	pub.Files = make(map[string]RecordEntry, len(rec.Files))
	for p, e := range rec.Files {
		if e.SHA256Private {
			e.SHA256 = ""
		}
		e.BackupSHA256 = ""
		pub.Files[p] = e
	}
	return pub
}

// RecordEntry is one file sch wrote, together with the original pre-sch state
// preserved across repeat applies so sch remove can restore or unlink cleanly.
//
//   - SHA256Private (root's record only): other accounts cannot read the
//     file (hashPrivate), so its sha256 is left out of the 0644 record.json
//     and kept only in root's private record (decision 2 as amended, XR1-2;
//     decision 28).
//   - BackupSHA256: in root's record it is only ever in the private record;
//     the per-user record (the caller's own 0600 file) keeps it here.
//   - EditedBackups (XR1-4): later 0600 copies of versions someone edited
//     after sch applied, which a re-apply then replaced. Backup stays the
//     pre-sch copy, empty for a file that began absent. Remove
//     refuses the file and names every copy so the person can restore
//     the desired version by hand.
//   - BackupHasBlock (P2C3-1): the copy is of a merged npmrc as an earlier
//     apply left it, sch's block included (the file was absent or merged
//     before sch, and edited after). Remove puts the copy back without that
//     block, and refuses when the block in it is not intact.
//   - PriorUID, PriorMode, PriorGID on a PriorPreexisting entry (XR1-3): the
//     file already held sch's content with this owner, group and mode, which
//     apply changed; remove puts back what it safely can.
//   - NpmLines (a user's npmrc only): sch's own settings in its block, so
//     that apply knows them when npm has dropped the marks around them.
//   - PriorUnknown (a user's npmrc only): sch found its settings without their
//     marks in a file no record named. Whether one of them was the person's
//     own before sch is not known, and remove says so.
type RecordEntry struct {
	OtherScope     *ScopeCopy `json:"other_scope,omitempty"`
	SHA256         string     `json:"sha256,omitempty"`
	SHA256Private  bool       `json:"sha256_private,omitempty"`
	Link           string     `json:"link,omitempty"`
	Prior          string     `json:"prior,omitempty"`
	Backup         string     `json:"backup,omitempty"`
	BackupSHA256   string     `json:"backup_sha256,omitempty"`
	BackupHasBlock bool       `json:"backup_has_block,omitempty"`
	EditedBackups  []string   `json:"edited_backups,omitempty"`
	PriorMode      uint32     `json:"prior_mode,omitempty"`
	PriorUID       *uint32    `json:"prior_uid,omitempty"`
	PriorGID       *uint32    `json:"prior_gid,omitempty"`
	PriorTrimNL    bool       `json:"prior_trim_nl,omitempty"`
	NpmLines       []string   `json:"npm_lines,omitempty"`
	PriorUnknown   bool       `json:"prior_unknown,omitempty"`
}

// ScopeCopy belongs only to a non-root user record. The ordinary Prior
// fields describe the state before BOTH installs. This copy is the other
// install's output displaced by this one. The directory identifies the
// pair, never a path to open from the record.
type ScopeCopy struct {
	XDG    string `json:"xdg"`
	SHA256 string `json:"sha256"`
	Backup string `json:"backup,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	GID    uint32 `json:"gid,omitempty"`
}

func sameScopeCopy(a, b *ScopeCopy) bool {
	return a == b || a != nil && b != nil && *a == *b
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
	return sameScopeCopy(a.OtherScope, b.OtherScope) && a.SHA256 == b.SHA256 &&
		a.SHA256Private == b.SHA256Private &&
		a.Link == b.Link &&
		a.Prior == b.Prior &&
		a.Backup == b.Backup &&
		a.BackupSHA256 == b.BackupSHA256 &&
		a.BackupHasBlock == b.BackupHasBlock &&
		slices.Equal(a.EditedBackups, b.EditedBackups) &&
		a.PriorMode == b.PriorMode &&
		uint32PtrEqual(a.PriorUID, b.PriorUID) &&
		uint32PtrEqual(a.PriorGID, b.PriorGID) &&
		a.PriorTrimNL == b.PriorTrimNL &&
		slices.Equal(a.NpmLines, b.NpmLines) &&
		a.PriorUnknown == b.PriorUnknown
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
// record.json can (XR1-2): only the entries whose hashes record.json leaves
// out are affected, and remove refuses those one by one.
type privateProblem struct{ error }

func (p privateProblem) Unwrap() error { return p.error }

// errPrivateNotRoot (XF1-3): only root reads its private record (decision
// 28). A preview as another account (sch preflight) does not try, and says so
// once instead of reporting the record as damaged.
var errPrivateNotRoot = errors.New("root's private record is read only as root, so the hashes it holds were not checked in this preview")

// loadRecord reads root's record through the trust walk. The private record
// is the record: when it can be used, it is, whatever record.json holds
// (P2D1-1: it is written first, so a crash or a failed write between the two
// leaves it the newer one). record.json is read for its hash only, so it can
// be replaced. When the private record cannot be used (missing, damaged, or
// not root's 0600), record.json is: its entries without the private hashes,
// so nothing whose hash only the private record held counts as ours, and the
// reason comes back as a privateProblem. Neither file: an empty record. A
// record.json that cannot be read or parsed then counts as empty too, and the
// reason comes back for the report.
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
	if err := safefs.CheckPending(d); err != nil {
		return rec, prev, err
	}
	// XF1-3: a preview as another account does not try to read it. A run
	// that may write still does, and fails, so it never writes a record
	// without the private hashes.
	preview := e.DryRun && unix.Geteuid() != 0
	var priv Record
	var privErr error
	if !preview {
		priv, prev.private, privErr = readPrivateAt(d)
	}
	ent, err := safefs.Inspect(d, RecordName)
	if err != nil {
		return rec, prev, err
	}
	var raw []byte
	if ent.Kind != safefs.Missing {
		f, err := d.OpenFileAt(RecordName)
		if err != nil {
			return rec, prev, err
		}
		raw, err = io.ReadAll(io.LimitReader(f.File(), maxRecord+1))
		f.Close()
		if err != nil || len(raw) > maxRecord {
			return rec, prev, errors.New("the record cannot be read")
		}
		sum := sha256.Sum256(raw)
		prev.record = &sum
	}
	switch {
	case prev.private != nil && privErr == nil:
		return priv, prev, nil
	case prev.record == nil:
		// No record.json, and no private record that can be used: what
		// root wrote is not known, so nothing is replaced as root's.
		return rec, prev, privErr
	}
	got, err := parseRootRecord(raw)
	if err != nil {
		return rec, prev, err
	}
	switch {
	case preview:
		if needsPrivate(got) {
			return got, prev, privateProblem{errPrivateNotRoot}
		}
	case privErr != nil:
		return got, prev, privateProblem{privErr}
	case needsPrivate(got):
		return got, prev, privateProblem{errors.New("root's private record is missing, so the hashes only it held are not known")}
	}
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
// record: some account other than root may not be able to read the file name
// in dir, which the trust walk opened. Every one can only when its mode gives
// read to every class such an account can fall in (others, the group, and the
// owner when that is not root: P2D2-5, a 0604 file shuts its group out), it
// has no POSIX ACL, and every directory from / down to it gives search to
// others and its group and has no POSIX ACL, access or default (XF1-2: a 0644
// npmrc in a 0700 directory is private; P2D1-4: so is one under a directory
// whose ACL denies one account, as the mode bits do not say who an ACL lets
// in). Anything this cannot tell counts as private. A dry run records
// nothing, so it does not look.
func (e *Executor) hashPrivate(dir *trust.Handle, name string) bool {
	if e.DryRun {
		return true
	}
	f, err := dir.OpenFileAt(name)
	if err != nil {
		return true
	}
	defer f.Close()
	if !allMayUse(f.Info(), 0o4) {
		return true
	}
	if acl, err := trust.HasACL(f.Fd()); err != nil || acl {
		return true
	}
	return !e.othersCanSearch(dir)
}

// allMayUse: the mode gives bit (4 read, 1 search) to others and to the
// group, and to the owner too when the owner is not root (root needs no
// bit). An account in the group, or the owner, is judged by that class's bits
// alone, so a class without it shuts its accounts out (P2D2-5).
func allMayUse(info trust.Info, bit uint32) bool {
	perm := info.Perm()
	if perm&bit == 0 || perm&(bit<<3) == 0 {
		return false
	}
	return info.UID == 0 || perm&(bit<<6) != 0
}

// othersCanSearch reports whether every directory from / down to dir, which
// the trust walk opened, gives every account search (allMayUse) and has no
// POSIX ACL. It
// walks dir's resolved path again from the resolver's root, under the root
// policy: each of those directories is root's and writable by root alone, so
// none of them can change between the two walks except by root, and the end
// must be dir itself (P2D1-8).
func (e *Executor) othersCanSearch(dir *trust.Handle) bool {
	if dir == nil || !dir.IsDir() {
		return false
	}
	cur, err := e.Resolver.OpenDir("/", trust.Root())
	if err != nil {
		return false
	}
	defer func() { cur.Close() }()
	if !othersSearch(cur) {
		return false
	}
	clean := filepath.Clean(dir.Path())
	if clean != "/" {
		for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
			next, err := cur.OpenDirAt(part)
			if err != nil {
				return false
			}
			cur.Close()
			cur = next
			if !othersSearch(cur) {
				return false
			}
		}
	}
	return cur.Info().SameFile(dir.Info())
}

// othersSearch: the directory gives every account search (allMayUse), and
// has no POSIX ACL that could deny one of them.
func othersSearch(d *trust.Handle) bool {
	if !allMayUse(d.Info(), 0o1) {
		return false
	}
	acl, err := trust.DirHasACL(d.Fd())
	return err == nil && !acl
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
	if prev, ok := rec.Files[path]; ok && prev.Prior != "" {
		// A remaining installation still owns the displaced copy after
		// its peer is removed. Repeated applies must keep that reference.
		entry.OtherScope = prev.OtherScope
		entry.PriorUnknown = prev.PriorUnknown
		editedAfterApply := existingSHA != "" && prev.SHA256 != "" && existingSHA != prev.SHA256
		if prev.Prior == PriorBackup && editedAfterApply {
			// P2C1-1 / P2C2-1: user edited a file whose pre-sch state is in
			// prev.Backup. Never replace prev's backup with a second
			// post-apply one (which would contain Apply #1's managed block
			// and orphan the original 0600 secret backup). Keep prev's, so
			// the pre-sch copy stays the one recorded.
			//
			// prev's sha256 is kept too: where this apply kept the edit and
			// made no copy (a merged file), the file then never matches it,
			// so remove refuses rather than put back the copy from before
			// sch and lose the edit (P2C1-1b).
			//
			// XR1-4: the copy this apply made of the edited version, if any,
			// is recorded too (EditedBackups), so remove refuses the file and
			// names both copies even where this apply wrote what the last one
			// did.
			edited := slices.Clone(prev.EditedBackups)
			if entry.Prior == PriorBackup && entry.Backup != "" && entry.Backup != prev.Backup && !slices.Contains(edited, entry.Backup) {
				edited = append(edited, entry.Backup)
			}
			private, lines := entry.SHA256Private, entry.NpmLines
			entry = prev
			entry.NpmLines = lines
			entry.PriorGID = cloneUint32Ptr(prev.PriorGID)
			entry.PriorUID = cloneUint32Ptr(prev.PriorUID)
			entry.EditedBackups = edited
			// The kept sha256 is of what an earlier apply wrote here, so it
			// stays private once it was (decision 28: fail toward private).
			entry.SHA256Private = prev.SHA256Private || private
		} else {
			// A repeat can record a personal npm setting without displacing
			// it. Preserve the first backup even when a later policy drops
			// that setting from a file whose recorded hash still matches.
			firstNpmCopy := entry.BackupHasBlock && (prev.Prior == PriorAbsent || prev.Prior == PriorMergedNpmrc)
			postApplyBackup := entry.Prior == PriorBackup && (editedAfterApply || prev.Prior == PriorPreexisting || firstNpmCopy)
			// An edit belongs to its own copy. Applying older permissions
			// to those bytes could disclose previously private settings.
			if postApplyBackup && !editedAfterApply && prev.Prior == PriorPreexisting && prev.HasPriorMeta() {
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

// SetRewritten records a whole file this apply wrote. Where the file had
// been edited after an earlier apply, and the edit was copied aside, the entry
// keeps what was there before sch, names the copy (EditedBackups), and holds
// the sha256 of what was written now. So the next apply knows its own file
// again, and remove refuses it and names every copy: the file from before sch
// would lose the edit, and the edited copy still holds sch's settings. A copy
// that is the one from before sch (its owner had put that file back) is no
// edit. A merged file goes through SetEntryWithPrev: its other lines are the
// person's, so its sha256 may not vouch for them.
func (rec *Record) SetRewritten(path string, entry RecordEntry, existingSHA string) {
	prev := rec.Files[path]
	edited := existingSHA != "" && prev.SHA256 != "" && existingSHA != prev.SHA256
	if !edited || prev.Prior != PriorAbsent && prev.Prior != PriorBackup ||
		entry.Prior == "" && entry.SHA256 != existingSHA {
		rec.SetEntryWithPrev(path, entry, existingSHA)
		return
	}
	if entry.Prior == PriorBackup && entry.Backup != prev.Backup && !slices.Contains(prev.EditedBackups, entry.Backup) {
		prev.EditedBackups = append(slices.Clone(prev.EditedBackups), entry.Backup)
	}
	prev.SHA256, prev.SHA256Private = entry.SHA256, entry.SHA256Private
	rec.Files[path] = prev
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
// never is), then the root-only 0600 private record, which is the whole
// record, and then the 0644 record.json, its copy without the private hashes
// (decision 2 as amended, XR1-2). Each replaces what was read (prev). The
// private record goes first (P2D1-1): if the write of record.json fails or
// never happens, root still goes by the private record, which is right for
// every entry; if the private record's write fails, record.json is not
// written either, and both stay as the last run left them.
func saveRecord(e *Executor, rec Record, prev recordPrev) error {
	priv := rec
	priv.Schema = privateSchema
	privData, err := json.MarshalIndent(priv, "", "  ")
	if err != nil {
		return err
	}
	privData = append(privData, '\n')
	data, err := json.MarshalIndent(publicView(rec), "", "  ")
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
