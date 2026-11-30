// Package plan is the plan/apply split: the schema a planner (running as the
// invoking user) writes, and the executors that apply it. The root executor
// applies only steps on the root allowlist, through safefs, in directories the
// trust package opened; anything else is refused, however the planner was led
// to ask for it. Steps that belong to a user run in a child process running as
// that user (package runas), never as root.
package plan

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Schema names this plan format.
const Schema = "sch.plan/v1"

// MaxPlanBytes caps a plan on input.
const MaxPlanBytes = 16 << 20

// Op is a step's operation.
type Op string

const (
	// WriteFile puts Content at Dest: created, or replacing our earlier version.
	WriteFile Op = "write_file"
	// EnsureDir makes the directory Dest if it is missing.
	EnsureDir Op = "ensure_dir"
	// MoveAside renames the tool at Dest to Dest-real, for its wrapper.
	MoveAside Op = "move_aside"
	// InstallWrapper puts a copy of Target (the sch binary, trusted at apply
	// time) at Dest, where it runs as the wrapper for Dest's name.
	InstallWrapper Op = "install_wrapper"
	// MergeNpmrc merges our block into an npmrc. Not implemented in this
	// milestone: every executor refuses it.
	MergeNpmrc Op = "merge_npmrc"
)

var knownOps = map[Op]bool{WriteFile: true, EnsureDir: true, MoveAside: true, InstallWrapper: true, MergeNpmrc: true}

// Owner is the numeric owner a step's result gets, and who applies it: uid 0
// is the root step; any other uid is applied by a process running as that uid.
type Owner struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

// Step is one change.
type Step struct {
	Op      Op      `json:"op"`
	Dest    string  `json:"dest"`
	Content *string `json:"content,omitempty"`
	Target  string  `json:"target,omitempty"`
	Owner   *Owner  `json:"owner"`
	Mode    string  `json:"mode,omitempty"`           // "0644": four octal digits, leading 0
	Replace string  `json:"replace_sha256,omitempty"` // our earlier version, which may be replaced
	Reason  string  `json:"reason"`
}

// Plan is what preflight prints and apply takes.
type Plan struct {
	Schema string `json:"schema"`
	Steps  []Step `json:"steps"`
}

// Parse reads and checks a plan. Its errors never quote the input: root may be
// reading a file the caller cannot (engineering rule 9), so only offsets, field
// names and step numbers are reported.
func Parse(r io.Reader) (*Plan, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxPlanBytes+1))
	if err != nil {
		return nil, errors.New("plan: cannot be read")
	}
	if len(data) > MaxPlanBytes {
		return nil, fmt.Errorf("plan: larger than %d bytes", MaxPlanBytes)
	}
	return ParseBytes(data)
}

// ParseBytes is Parse on bytes in memory.
func ParseBytes(data []byte) (*Plan, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, jsonError(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("plan: more data after the plan")
	}
	if p.Schema != Schema {
		return nil, fmt.Errorf("plan: not an %s plan", Schema)
	}
	for i := range p.Steps {
		if err := p.Steps[i].Validate(); err != nil {
			return nil, fmt.Errorf("plan: step %d: %v", i+1, err)
		}
	}
	return &p, nil
}

func jsonError(err error) error {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Errorf("plan: not valid JSON (at byte %d)", syn.Offset)
	case errors.As(err, &typ):
		return fmt.Errorf("plan: field %s has the wrong type (at byte %d)", strconv.Quote(typ.Field), typ.Offset)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("plan: empty or cut short")
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		// A key name only, as rule 9 allows.
		return fmt.Errorf("plan: unknown field %s", strings.TrimPrefix(err.Error(), "json: unknown field "))
	default:
		return errors.New("plan: not a valid plan")
	}
}

// Validate checks a step's shape. It decides nothing about privilege: that is
// the executors' job.
func (s *Step) Validate() error {
	if !knownOps[s.Op] {
		return errors.New("unknown op") // the value is not repeated: see Parse
	}
	if err := CheckPath(s.Dest); err != nil {
		return fmt.Errorf("dest: %v", err)
	}
	if s.Owner == nil {
		return errors.New("owner is required")
	}
	if s.Owner.UID < 0 || s.Owner.GID < 0 || s.Owner.UID > 1<<31-1 || s.Owner.GID > 1<<31-1 {
		return errors.New("owner uid and gid must be between 0 and 2^31-1")
	}
	if s.Reason == "" || !printable(s.Reason) || len(s.Reason) > 500 {
		return errors.New("reason must be one printable line of at most 500 bytes")
	}
	needContent := s.Op == WriteFile || s.Op == MergeNpmrc
	if needContent != (s.Content != nil) {
		if needContent {
			return fmt.Errorf("%s needs content", s.Op)
		}
		return fmt.Errorf("%s takes no content", s.Op)
	}
	if (s.Op == InstallWrapper) != (s.Target != "") {
		if s.Op == InstallWrapper {
			return errors.New("install_wrapper needs target")
		}
		return fmt.Errorf("%s takes no target", s.Op)
	}
	if s.Target != "" {
		if err := CheckPath(s.Target); err != nil {
			return fmt.Errorf("target: %v", err)
		}
	}
	if s.Op == MoveAside {
		if s.Mode != "" {
			return errors.New("move_aside takes no mode")
		}
	} else if _, err := ParseMode(s.Mode); err != nil {
		return err
	}
	if s.Replace != "" {
		if s.Op == EnsureDir || s.Op == MergeNpmrc {
			return fmt.Errorf("%s takes no replace_sha256", s.Op)
		}
		if _, err := s.prev(); err != nil {
			return err
		}
	}
	return nil
}

// ParseMode reads a mode: "0" and three octal digits, not writable by group or
// others. No set-id or sticky bits can be written in this form. Its errors do
// not repeat the value (see Parse).
func ParseMode(m string) (fs.FileMode, error) {
	if len(m) != 4 || m[0] != '0' {
		return 0, errors.New("mode: want four octal digits with a leading 0, such as \"0644\"")
	}
	v, err := strconv.ParseUint(m[1:], 8, 32)
	if err != nil {
		return 0, errors.New("mode: not octal")
	}
	if v&0o022 != 0 {
		return 0, errors.New("mode: writable by group or others")
	}
	return fs.FileMode(v), nil
}

func (s *Step) prev() (*[32]byte, error) {
	if s.Replace == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(s.Replace)
	if err != nil || len(b) != 32 || strings.ToLower(s.Replace) != s.Replace {
		return nil, errors.New("replace_sha256 must be 64 lowercase hex digits")
	}
	var sum [32]byte
	copy(sum[:], b)
	return &sum, nil
}

// CheckPath accepts a clean absolute path with a usable last element.
func CheckPath(p string) error {
	switch {
	case p == "" || p[0] != '/':
		return errors.New("not an absolute path")
	case p == "/":
		return errors.New("the root itself")
	case strings.IndexByte(p, 0) >= 0:
		return errors.New("contains a NUL byte")
	case len(p) > 4096:
		return errors.New("longer than 4096 bytes")
	case filepath.Clean(p) != p:
		return errors.New("not a clean path (it has \".\", \"..\", \"//\" or a trailing \"/\")")
	case !utf8.ValidString(p):
		return errors.New("not valid UTF-8")
	case len(filepath.Base(p)) > 255:
		return errors.New("last element longer than 255 bytes")
	}
	return nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}
