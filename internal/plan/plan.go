// Package plan is the user half of sch: the plan of a user's own files (the
// planner runs as that user) and the executor that applies it, as that user,
// under the user trust policy. Root takes no plan (decision 1, H1): its half
// is package root, which computes its own steps.
package plan

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	filepath "path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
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
	// InstallWrapper puts a copy of the running sch binary (trusted under the
	// user policy at apply time) at Dest, where it runs as Dest's wrapper.
	InstallWrapper Op = "install_wrapper"
	// MergeNpmrc merges our block into an npmrc (npmrc.Merge), making a 0600
	// copy beside the file whenever a conflicting user line is removed.
	MergeNpmrc Op = "merge_npmrc"
)

// The kinds of Step.Merge: a Go env file (go/env) and a RubyGems gemrc. An
// existing one keeps every key it sets, and gets the keys of the step's content
// it does not set (goenv.Merge, decision 39; gemrc.Merge), after a 0600 copy.
const (
	MergeGoEnv = "go-env"
	MergeGemrc = "gemrc"
)

var knownOps = map[Op]bool{WriteFile: true, EnsureDir: true, MoveAside: true, InstallWrapper: true, MergeNpmrc: true}

// Owner is the numeric owner a step's result gets. It must be the uid that
// applies the plan.
type Owner struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

// Step is one change.
type Step struct {
	WrapperFile   bool    `json:"-"` // built-in plan only, never displace a foreign executable
	Op            Op      `json:"op"`
	Dest          string  `json:"dest"`
	Content       *string `json:"content,omitempty"`
	Owner         *Owner  `json:"owner"`
	Mode          string  `json:"mode,omitempty"`           // "0644": four octal digits, leading 0
	Replace       string  `json:"replace_sha256,omitempty"` // our earlier version, which may be replaced
	SelfCheck     string  `json:"self_check,omitempty"`     // selfcheck.Kind: judge an existing file before replacing
	ManagedMarker string  `json:"managed_marker,omitempty"` // exact line 1 or 2 header proving an unsigned managed file is ours
	CreateOnly    bool    `json:"create_only,omitempty"`    // keep an existing regular file untouched (Poetry)
	Merge         string  `json:"merge,omitempty"`          // MergeGoEnv, MergeGemrc: add only the keys an existing file does not set (decision 39)
	Reason        string  `json:"reason"`
	// Unread says who reads a file that no tool reads in this session. The
	// caller leaves out such a step when it is refused, and says so.
	Unread string `json:"-"`
	// Extra says what the person goes without when this file is refused. The
	// caller then leaves out the step, and says so.
	Extra string `json:"-"`
}

// Plan is what preflight prints and apply takes.
type Plan struct {
	Schema string `json:"schema"`
	Steps  []Step `json:"steps"`
}

// Parse reads and checks a plan. Its errors never quote the input (only
// offsets, field names and step numbers).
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
	if !report.Printable(s.Reason) || len(s.Reason) > 500 {
		return errors.New("reason must be one line of printable ASCII, at most 500 bytes")
	}
	needContent := s.Op == WriteFile || s.Op == MergeNpmrc
	if needContent != (s.Content != nil) {
		if needContent {
			return fmt.Errorf("%s needs content", s.Op)
		}
		return fmt.Errorf("%s takes no content", s.Op)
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
	if s.SelfCheck != "" {
		if s.Op != WriteFile {
			return fmt.Errorf("%s takes no self_check", s.Op)
		}
		if s.CreateOnly || s.Replace != "" || s.ManagedMarker != "" {
			return errors.New("self_check cannot be combined with create_only, managed_marker, or replace_sha256")
		}
		if !slices.Contains(selfcheck.Kinds, selfcheck.Kind(s.SelfCheck)) {
			return errors.New("unknown self_check kind")
		}
	}
	if s.Merge != "" {
		if s.Op != WriteFile {
			return fmt.Errorf("%s takes no merge", s.Op)
		}
		if s.Merge != MergeGoEnv && s.Merge != MergeGemrc {
			return errors.New("unknown merge kind")
		}
		if s.SelfCheck != "" || s.ManagedMarker != "" || s.CreateOnly || s.Replace != "" {
			return errors.New("merge cannot be combined with self_check, managed_marker, create_only or replace_sha256")
		}
	}
	if s.ManagedMarker != "" {
		if s.Op != WriteFile {
			return fmt.Errorf("%s takes no managed_marker", s.Op)
		}
		if s.CreateOnly || s.Replace != "" {
			return errors.New("managed_marker cannot be combined with create_only or replace_sha256")
		}
		if !report.Printable(s.ManagedMarker) || len(s.ManagedMarker) > 200 {
			return errors.New("managed_marker must be one line of printable ASCII, at most 200 bytes")
		}
	}
	if s.CreateOnly {
		if s.Op != WriteFile {
			return fmt.Errorf("%s takes no create_only", s.Op)
		}
		if s.Replace != "" {
			return errors.New("create_only cannot be combined with replace_sha256")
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
