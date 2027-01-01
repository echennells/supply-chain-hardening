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
	filepath "path"
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// MaxOptionsBytes caps what root-apply reads from stdin.
const MaxOptionsBytes = 64 << 10

// The release window v3 accepts, in hours. v2 accepts any integer >= 1; v3
// adds an upper bound of a year.
const (
	MinReleaseAgeHours = 1
	MaxReleaseAgeHours = 8760
)

var npmVerLineRe = regexp.MustCompile(`^(?:-|[0-9]+\.[0-9]+\.[0-9]+)$`)

// Options is everything root takes from whoever starts it. Each field has one
// reviewed purpose and range (TestOptionsFieldsAreReviewed fails on any other
// field): the window (an int, 1..8760, decision 10), typed feature/policy
// switches, strictly validated probed tool versions (which reach boolean
// version-tier predicates only, never interpolated as text), an optional
// allowlisted global npmrc path (/usr/etc/npmrc or /usr/local/etc/npmrc), and
// AcceptOverwrite, whose entries must each be a file on the root allowlist; it
// only lets root replace a file root was going to write anyway, after a 0600
// copy (decision 2). No option reaches a mode or an owner: those are constants
// (modes.go), and the root fuzzers check every one root sets.
//
// EnvLayerDefault says env_layer is on as the default of a macOS apply, not
// because the person passed --env-layer (decision 36): a host /etc/zshenv
// root does not take as it is is then left alone and the env layer is not
// written (outcome kept, saying why, zshenvRefusal); without it, that file
// refuses the run, as any refused step does. It is refused on Linux, without
// env_layer, and with a variable only the env layer exports.
type Options struct {
	ReleaseAgeHours   int      `json:"release_age_hours"`
	Configs           bool     `json:"configs,omitempty"`
	EnvLayer          bool     `json:"env_layer"`
	EnvLayerDefault   bool     `json:"env_layer_default,omitempty"`
	Podman            bool     `json:"podman,omitempty"`
	Wrappers          bool     `json:"wrappers"`
	AgentHost         bool     `json:"agent_host,omitempty"`
	PythonSafePath    *bool    `json:"python_safe_path,omitempty"`
	UVExcludeNewerEnv *bool    `json:"uv_exclude_newer_env,omitempty"`
	BlockSourceBuilds bool     `json:"block_source_builds,omitempty"`
	KeepScriptBlock   bool     `json:"keep_script_block,omitempty"`
	NpmVersions       []string `json:"npm_versions,omitempty"`
	NpmGlobalPath     string   `json:"npm_global_path,omitempty"`
	YarnVersion       string   `json:"yarn_version,omitempty"`
	ComposerVersion   string   `json:"composer_version,omitempty"`
	AcceptOverwrite   []string `json:"accept_overwrite,omitempty"`
	SkipRefused       bool     `json:"skip_refused,omitempty"`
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
		ReleaseAgeHours   *int     `json:"release_age_hours"`
		Configs           bool     `json:"configs"`
		EnvLayer          bool     `json:"env_layer"`
		EnvLayerDefault   bool     `json:"env_layer_default"`
		Podman            bool     `json:"podman"`
		Wrappers          bool     `json:"wrappers"`
		AgentHost         bool     `json:"agent_host"`
		PythonSafePath    *bool    `json:"python_safe_path"`
		UVExcludeNewerEnv *bool    `json:"uv_exclude_newer_env"`
		BlockSourceBuilds bool     `json:"block_source_builds"`
		KeepScriptBlock   bool     `json:"keep_script_block"`
		NpmVersions       []string `json:"npm_versions"`
		NpmGlobalPath     string   `json:"npm_global_path"`
		YarnVersion       string   `json:"yarn_version"`
		ComposerVersion   string   `json:"composer_version"`
		AcceptOverwrite   []string `json:"accept_overwrite"`
		SkipRefused       bool     `json:"skip_refused"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		var typ *json.UnmarshalTypeError
		if errors.As(err, &typ) {
			return Options{}, fmt.Errorf("options: field %q has the wrong type", typ.Field)
		}
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return Options{}, errors.New("options: unknown field")
		}
		return Options{}, errors.New("options: not a JSON object of options")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Options{}, errors.New("options: more data after the options")
	}
	if raw.ReleaseAgeHours == nil {
		return Options{}, errors.New("options: release_age_hours is required")
	}
	o := Options{
		ReleaseAgeHours:   *raw.ReleaseAgeHours,
		Configs:           raw.Configs,
		EnvLayer:          raw.EnvLayer,
		EnvLayerDefault:   raw.EnvLayerDefault,
		Podman:            raw.Podman,
		Wrappers:          raw.Wrappers,
		AgentHost:         raw.AgentHost,
		PythonSafePath:    raw.PythonSafePath,
		UVExcludeNewerEnv: raw.UVExcludeNewerEnv,
		BlockSourceBuilds: raw.BlockSourceBuilds,
		KeepScriptBlock:   raw.KeepScriptBlock,
		NpmVersions:       raw.NpmVersions,
		NpmGlobalPath:     raw.NpmGlobalPath,
		YarnVersion:       raw.YarnVersion,
		ComposerVersion:   raw.ComposerVersion,
		AcceptOverwrite:   raw.AcceptOverwrite,
		SkipRefused:       raw.SkipRefused,
	}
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
	allow := DefaultAllowlist()
	for _, p := range o.AcceptOverwrite {
		if _, ok := allow.Match(OpWriteFile, p); !ok {
			return errors.New("options: an accept_overwrite entry is not a file root writes")
		}
	}
	if len(o.NpmVersions) > 32 {
		return errors.New("options: too many npm_versions entries")
	}
	for _, v := range o.NpmVersions {
		if len(v) > 32 || !npmVerLineRe.MatchString(v) {
			return errors.New("options: npm_versions entry must be X.Y.Z or -")
		}
	}
	if o.NpmGlobalPath != "" {
		if o.NpmGlobalPath == "/etc/npmrc" {
			return errors.New("options: npm_global_path must not duplicate /etc/npmrc")
		}
		if _, ok := allow.Match(OpMergeNpmrc, o.NpmGlobalPath); !ok {
			return errors.New("options: npm_global_path is not an allowlisted global npmrc path")
		}
	}
	if o.YarnVersion != "" {
		if len(o.YarnVersion) > 32 {
			return errors.New("options: yarn_version is invalid")
		}
		if _, err := policy.ParseVersion(o.YarnVersion); err != nil {
			return errors.New("options: yarn_version is invalid")
		}
	}
	if o.ComposerVersion != "" {
		if len(o.ComposerVersion) > 32 {
			return errors.New("options: composer_version is invalid")
		}
		if _, err := policy.ParseVersion(o.ComposerVersion); err != nil {
			return errors.New("options: composer_version is invalid")
		}
	}
	// POL1-7: these options only add variables to the env layer, so with no
	// env layer they would do nothing, though asked for.
	if v := o.EnvOnlyVars(); len(v) > 0 && !o.EnvLayer {
		return fmt.Errorf("options: %s would be exported only by the env layer, and env_layer is false", strings.Join(v, " and "))
	}
	// Decision 36: only the default macOS env layer may be left out for a
	// host /etc/zshenv. One the person asked for (an env-only variable needs
	// it too) refuses.
	if o.EnvLayerDefault {
		switch {
		case !zshenvLayer:
			return errors.New("options: env_layer_default is for the env layer in /etc/zshenv (macOS) only")
		case !o.EnvLayer:
			return errors.New("options: env_layer_default needs env_layer")
		case len(o.EnvOnlyVars()) > 0:
			return fmt.Errorf("options: env_layer_default with %s, which only the env layer exports", strings.Join(o.EnvOnlyVars(), " and "))
		}
	}
	return nil
}

// EnvOnlyVars names the variables that agent_host, python_safe_path and
// uv_exclude_newer_env turn on (uv_exclude_newer_env defaults to agent_host,
// and false turns it off; python_safe_path is off unless it is asked for).
// Only the env layer exports them: no file sch writes holds them.
func (o Options) EnvOnlyVars() []string {
	var v []string
	if on(o.PythonSafePath, false) {
		v = append(v, "PYTHONSAFEPATH")
	}
	if on(o.UVExcludeNewerEnv, o.AgentHost) {
		v = append(v, "UV_EXCLUDE_NEWER")
	}
	return v
}

func on(b *bool, dflt bool) bool {
	if b != nil {
		return *b
	}
	return dflt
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
