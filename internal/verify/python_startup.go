//go:build linux || darwin

package verify

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Ask the already selected interpreter only about its layout. No pip
// imports, user-supplied code strings or site initialization. On Linux
// Python 3.10-3.13 with -S, sys.prefix can be the base prefix in a venv.
// Debian builds can also omit venv site-packages from getsitepackages.
// Use sys.executable for the environment, including when it is a symlink.
const pythonLayoutQuery = `import json, os, site, sys
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
base = os.path.dirname(os.path.dirname(sys.executable))
lib = "python%d.%d" % sys.version_info[:2] + ("t" if "t" in getattr(sys, "abiflags", "") else "")
venv = [os.path.join(base, d, lib, "site-packages") for d in {getattr(sys, "platlibdir", "lib"), "lib"}]
print(json.dumps(dict(exe=sys.executable, stdlib=sys.path, venv=venv,
    sites=site.getsitepackages([sys.base_prefix, sys.base_exec_prefix]),
    user=site.getusersitepackages())))`

type pythonLayout struct {
	Exe, User           string
	Stdlib, Sites, Venv []string
}

func (c *runCtx) pipStartupAllowed(bin string, env []string) bool {
	if c.isRoot {
		return false
	}
	out, ok := c.runTool(bin, env, "-I", "-S", "-B", "-c", pythonLayoutQuery)
	var l pythonLayout
	if !ok || len(out) >= probe.ToolOutputLimit || json.Unmarshal([]byte(out), &l) != nil ||
		len(l.Stdlib) == 0 || len(l.Sites) == 0 || len(l.Venv) == 0 || !pythonPath(l.Exe) {
		return false
	}
	binDir := filepath.Dir(l.Exe)
	base := filepath.Dir(binDir)
	if c.projectDir(binDir) || c.pipStartupBlocked(l.Exe) {
		return false
	}
	// Do not guess when an interpreter-local config takes precedence.
	if _, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(binDir, "pyvenv.cfg"), 16384); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	cfg, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, filepath.Join(base, "pyvenv.cfg"), 16384)
	shared := errors.Is(err, fs.ErrNotExist)
	var sites []string
	if !shared {
		if err != nil || !utf8.Valid(cfg) {
			return false
		}
		sites = append(sites, l.Venv...)
		// Older CPython and current venv creation tools may use either
		// case for this boolean. Unknown and duplicate values fail closed.
		found := false
		for _, line := range strings.Split(strings.ReplaceAll(string(cfg), "\r", "\n"), "\n") {
			key, v, _ := strings.Cut(line, "=")
			if !strings.EqualFold(strings.TrimSpace(key), "include-system-site-packages") {
				continue
			}
			if found {
				return false
			}
			found = true
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "true":
				shared = true
			case "false":
			default:
				return false
			}
		}
		if !found {
			return false
		}
	}
	user := shared && !slices.Contains(env, "PYTHONNOUSERSITE=1")
	if user {
		sites = append(sites, l.User)
	}
	if shared {
		sites = append(sites, l.Sites...)
	}
	check := pythonStartup{c: c, user: user, dirs: 128, remaining: 16384, bytes: 1 << 20}
	for _, set := range [][]string{l.Stdlib, sites} {
		if len(set) > 32 {
			return false
		}
	}
	for _, path := range sites {
		if !check.dir(path, true) {
			return false
		}
	}
	for _, path := range l.Stdlib {
		if !check.dir(path, false) {
			return false
		}
	}
	return !(check.apport && check.shadowApport || check.distutils && check.shadowDistutils)
}

type pythonStartup struct {
	c                             *runCtx
	user                          bool
	dirs, remaining, bytes        int
	apport, distutils             bool
	shadowApport, shadowDistutils bool
}

func pythonPath(p string) bool {
	return strings.HasPrefix(p, "/") && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n\uFFFD")
}

// Stock files measured on Ubuntu 22.04/24.04/26.04 and Debian 12/13
// (2026-12-22). Trust the exact content only on a root-trusted path.
// Installed Python and imported packages still have to be trusted.
func (s *pythonStartup) stock(path string) bool {
	var digest string
	switch {
	case path == "/usr/lib/python3/dist-packages/distutils-precedence.pth":
		digest = "2638ce9e2500e572a5e0de7faed6661eb569d1b696fcba07b0dd223da5f5d224"
	case strings.HasPrefix(path, "/usr/lib/python3.") && filepath.Base(path) == "sitecustomize.py" && filepath.Dir(filepath.Dir(path)) == "/usr/lib":
		digest = "43d81125d92376b1a69d53a71126a041cc9a18d8080e92dea0a2ae23be138b1e"
	default:
		return false
	}
	b, err := probe.ReadSmallFile(s.c.opts.Resolver, trust.Root(), path, 4096)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
		return false
	}
	if strings.HasSuffix(path, ".pth") {
		s.distutils = true
	} else {
		s.apport = true
	}
	return true
}

func (s *pythonStartup) dir(p string, site bool) bool {
	if !pythonPath(p) || s.remaining <= 0 || s.dirs <= 0 {
		return false
	}
	s.dirs--
	h, err := s.c.opts.Resolver.OpenDir(p, s.c.opts.Policy)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || h == nil {
		return false
	}
	defer h.Close()
	if s.c.projectDir(p) || s.c.projectDir(h.Path()) {
		return false
	}
	names, err := h.File().Readdirnames(s.remaining + 1)
	if err != nil && err != io.EOF || len(names) > s.remaining {
		return false
	}
	s.remaining -= len(names)
	for _, name := range names {
		path := filepath.Join(p, name)
		mod, _, _ := strings.Cut(name, ".")
		switch {
		case site && strings.HasSuffix(name, ".pth") && !strings.HasPrefix(name, "."):
			if !s.pth(path) {
				return false
			}
		case mod == "sitecustomize" || s.user && mod == "usercustomize":
			if !s.stock(path) {
				return false
			}
		// Only relevant if a corresponding distribution hook runs.
		// The module must be on a trusted path, including its parents.
		case mod == "apport_python_hook":
			s.shadowApport = s.shadowApport || !s.systemModule(path)
		case mod == "_distutils_hack":
			s.shadowDistutils = s.shadowDistutils || !s.systemModule(path)
		}
	}
	return true
}

func (s *pythonStartup) systemModule(path string) bool {
	if !strings.Contains(filepath.Base(path), ".") {
		path = filepath.Join(path, "__init__.py")
	}
	h, err := s.c.opts.Resolver.OpenFile(path, trust.Root())
	if err != nil {
		return false
	}
	h.Close()
	return true
}

func (s *pythonStartup) pth(path string) bool {
	b, err := probe.ReadSmallFile(s.c.opts.Resolver, s.c.opts.Policy, path, 65536)
	if err != nil || !utf8.Valid(b) || len(b) > s.bytes {
		return false
	}
	s.bytes -= len(b)
	// CPython releases differ on BOMs and splitlines versus universal
	// newlines. Withhold ambiguous syntax, even in a comment.
	text := strings.ReplaceAll(string(b), "\r", "\n")
	if strings.ContainsAny(text, "\ufeff\v\f\x1c\x1d\x1e\x1f\u0085\u2028\u2029") {
		return false
	}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, " \t\n")
		if strings.TrimSpace(line) != strings.TrimLeft(line, " \t") {
			return false
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t") {
			return s.stock(path)
		}
		if !strings.HasPrefix(line, "/") {
			line = filepath.Dir(path) + "/" + line
		}
		// A plain path can supply a customization module. Python does
		// not recursively process .pth files in the added directory.
		if !s.dir(line, false) {
			return false
		}
	}
	return true
}
