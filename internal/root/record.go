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
	"time"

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
// intent for sch verify.
type Record struct {
	Schema string                 `json:"schema"`
	Intent *Intent                `json:"intent,omitempty"`
	Files  map[string]RecordEntry `json:"files"`
}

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
// fields, wrong schemas, nil file maps, and trailing tokens.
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
	return got, nil
}

// ReadRecord reads root's record.json strictly read-only through r under
// trust.Root() + allow.Resolves, pre-statting so non-root files are never
// opened. found is false with err == nil when the record dir or file is absent.
func ReadRecord(r *trust.Resolver, allow Allowlist) (rec Record, found bool, err error) {
	if r == nil {
		return newRecord(), false, errors.New("nil resolver")
	}
	d, err := r.OpenDir(RecordDir, trust.Root())
	if err != nil {
		if errors.Is(err, errNotExist) {
			return newRecord(), false, nil
		}
		return newRecord(), false, err
	}
	defer d.Close()
	if !allow.Resolves(RecordDir, d.Path()) {
		return newRecord(), false, fmt.Errorf("%s resolves to %s, not to the allowlisted directory", trust.Quote(RecordDir), trust.Quote(d.Path()))
	}
	meta, err := safefs.Stat(d, RecordName)
	if err != nil {
		return newRecord(), false, err
	}
	if meta.Kind == safefs.Missing {
		return newRecord(), false, nil
	}
	if meta.Kind != safefs.Regular || meta.Info.UID != 0 || meta.Info.Size > maxRecord {
		return newRecord(), false, errors.New("the record is not a trusted root-owned regular file")
	}
	f, err := d.OpenFileAt(RecordName)
	if err != nil {
		return newRecord(), false, err
	}
	defer f.Close()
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

// RecordEntry is one file root wrote.
type RecordEntry struct {
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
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
	rec.Files[path] = RecordEntry{SHA256: hex.EncodeToString(s[:])}
}

func (rec *Record) setLink(path, target string) { rec.Files[path] = RecordEntry{Link: target} }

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
