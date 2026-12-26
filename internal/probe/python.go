//go:build linux || darwin

package probe

import (
	"errors"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// PythonConfigDirs returns the normal user directories, independent of
// sch's record location. Tool-specific redirects are checked separately.
func PythonConfigDirs(r *trust.Resolver, pol trust.Policy, home, xdg string) (pip, poetry string) {
	return pythonDirs(home, xdg, runtime.GOOS == "darwin", func(path string) bool {
		h, err := r.OpenDir(path, pol)
		if err == nil {
			h.Close()
		}
		// An inaccessible directory must not silently select another path.
		return !errors.Is(err, unix.ENOENT)
	})
}

func pythonDirs(home, xdg string, mac bool, exists func(string) bool) (pip, poetry string) {
	base := xdg
	app := filepath.Join(home, "Library", "Application Support")
	if base == "" {
		base = filepath.Join(home, ".config")
		if mac {
			base = app
		}
	}
	poetry = filepath.Join(base, "pypoetry")
	pip = filepath.Join(base, "pip")
	if mac {
		// pip's _macos_user_config_dir uses Application Support only
		// when that directory already exists, otherwise ~/.config/pip.
		pip = filepath.Join(app, "pip")
		if !exists(pip) {
			pip = filepath.Join(home, ".config", "pip")
		}
	}
	return pip, poetry
}

// WithPythonUserSite preserves a session's opt-out in the filtered
// environment, including for tools that start Python indirectly. Forward
// only a constant flag. Never copy arbitrary text or user search paths.
//
// Measured on Linux, CPython 3.10–3.14 (2026-12-21): unset, empty and
// decimal zero allow the user site. Leading ASCII whitespace and a sign
// are accepted. Trailing whitespace, nonnumbers and nonzero values disable it.
func WithPythonUserSite(child []string, value string) []string {
	if value == "" {
		return child
	}
	if n, err := strconv.ParseInt(strings.TrimLeft(value, " \t\n\r\f\v"), 10, 64); err == nil && n == 0 {
		return child
	}
	return append(child[:len(child):len(child)], "PYTHONNOUSERSITE=1")
}

// PipChildEnv also suppresses pip's own interpreter re-dispatch during
// read-only queries. Pip 24–26 use this flag to prevent recursion. It is
// defense in depth behind the verifier's file checks, not a public API.
func PipChildEnv(env []string) []string {
	return append(env[:len(env):len(env)], "_PIP_RUNNING_IN_SUBPROCESS=1")
}
