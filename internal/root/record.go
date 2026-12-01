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

	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// The record: root's own list of what it wrote (decision 2), root-owned 0644.
// LockName is the root-only 0600 lock file inside RecordDir (R3-2).
const (
	RecordDir    = "/var/lib/supply-chain-hardening"
	RecordName   = "record.json"
	LockName     = ".lock"
	recordSchema = "sch.record/v1"
	maxRecord    = 1 << 20
)

// Record maps each path root wrote to its content's sha256, or to a link's
// target (a tool moved aside that was a link).
type Record struct {
	Schema string                 `json:"schema"`
	Files  map[string]RecordEntry `json:"files"`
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
	var got Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil || got.Schema != recordSchema || got.Files == nil {
		return rec, &sum, errors.New("the record cannot be parsed; nothing in it counts as ours")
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

// saveRecord writes the record: /var/lib/supply-chain-hardening (made 0755 if
// missing) and record.json 0644, replacing the previous record (prev).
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
