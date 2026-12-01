// Package root is the root half of sch (H1 in the step 2 review). Root takes
// no content from anyone: its only input is Options, a few typed values read
// from stdin, and it computes every step itself from templates compiled into
// this binary, those values, and facts it gathers itself (the tools in
// root-owned bin directories, judged by the trust walk; its own executable,
// the only source of a wrapper's bytes). Whether an existing file is "ours"
// comes from its own root-owned record, never from the caller (decision 2).
package root

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// MaxOptionsBytes caps what root-apply reads from stdin.
const MaxOptionsBytes = 64 << 10

// The release window v3 accepts, in hours. v2 accepts any integer >= 1; v3
// adds an upper bound of a year.
const (
	MinReleaseAgeHours = 1
	MaxReleaseAgeHours = 8760
)

// Options is everything root takes from whoever starts it. Each field has one
// reviewed purpose and range (TestOptionsFieldsAreReviewed fails on any other
// field): the window (an int, 1..8760, decision 10), two switches, and
// AcceptOverwrite, whose entries must each be a file on the root allowlist; it
// only lets root replace a file root was going to write anyway, after a 0600
// copy (decision 2). No option reaches a path, a mode or an owner: those are
// constants (modes.go), and the root fuzzers check every one root sets.
type Options struct {
	ReleaseAgeHours int      `json:"release_age_hours"`
	EnvLayer        bool     `json:"env_layer"`
	Wrappers        bool     `json:"wrappers"`
	AcceptOverwrite []string `json:"accept_overwrite,omitempty"`
}

// ParseOptions reads Options as JSON. Unknown fields, a missing window, a
// value out of range and trailing data are refused; errors never quote the
// input.
func ParseOptions(r io.Reader) (Options, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxOptionsBytes+1))
	if err != nil {
		return Options{}, errors.New("options: cannot be read")
	}
	if len(data) > MaxOptionsBytes {
		return Options{}, fmt.Errorf("options: larger than %d bytes", MaxOptionsBytes)
	}
	var raw struct {
		ReleaseAgeHours *int     `json:"release_age_hours"`
		EnvLayer        bool     `json:"env_layer"`
		Wrappers        bool     `json:"wrappers"`
		AcceptOverwrite []string `json:"accept_overwrite"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		var typ *json.UnmarshalTypeError
		if errors.As(err, &typ) {
			return Options{}, fmt.Errorf("options: field %q has the wrong type", typ.Field)
		}
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return Options{}, errors.New("options: unknown field (root-apply takes only release_age_hours, env_layer, wrappers and accept_overwrite)")
		}
		return Options{}, errors.New("options: not a JSON object of options")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Options{}, errors.New("options: more data after the options")
	}
	if raw.ReleaseAgeHours == nil {
		return Options{}, errors.New("options: release_age_hours is required")
	}
	o := Options{ReleaseAgeHours: *raw.ReleaseAgeHours, EnvLayer: raw.EnvLayer, Wrappers: raw.Wrappers, AcceptOverwrite: raw.AcceptOverwrite}
	if err := o.Validate(); err != nil {
		return Options{}, err
	}
	return o, nil
}

// Validate checks the values.
func (o Options) Validate() error {
	if o.ReleaseAgeHours < MinReleaseAgeHours || o.ReleaseAgeHours > MaxReleaseAgeHours {
		return fmt.Errorf("options: release_age_hours must be between %d and %d", MinReleaseAgeHours, MaxReleaseAgeHours)
	}
	if len(o.AcceptOverwrite) > 64 {
		return errors.New("options: too many accept_overwrite entries")
	}
	for _, p := range o.AcceptOverwrite {
		if _, ok := DefaultAllowlist().Match(OpWriteFile, p); !ok {
			return errors.New("options: an accept_overwrite entry is not a file root writes")
		}
	}
	return nil
}

func (o Options) accepts(path string) bool { return slices.Contains(o.AcceptOverwrite, path) }

// checkPath accepts a clean absolute path with a usable last element.
func checkPath(p string) error {
	switch {
	case p == "" || p[0] != '/' || p == "/":
		return errors.New("not an absolute path below /")
	case strings.IndexByte(p, 0) >= 0 || len(p) > 4096:
		return errors.New("not a usable path")
	case filepath.Clean(p) != p:
		return errors.New("not a clean path")
	case len(filepath.Base(p)) > 255:
		return errors.New("last element longer than 255 bytes")
	}
	return nil
}
