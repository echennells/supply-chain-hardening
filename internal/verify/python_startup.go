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
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Ask the already selected interpreter only about its layout. No pip
// imports, user-supplied code strings or site initialization. On Linux
// Python 3.10-3.13 with -S, sys.prefix can be the base prefix in a venv.
// Ask the installed site module for the two layouts before and after
// setting the venv prefix, as CPython does during site initialization.
// This changes only two fields in the isolated process. It never adds a
// search path. On Ubuntu 22.04–26.04 and Debian 12–13 the venv can add
// sites under both prefixes (MEASURED with startup markers, 2026-12-22).
const pythonLayoutQuery = `import json, os, site, sys
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
prefixes = [sys.base_prefix, sys.base_exec_prefix]
layout = dict(exe=sys.executable, stdlib=sys.path,
              sites=site.getsitepackages(prefixes), user=site.getusersitepackages())
sys.prefix = sys.exec_prefix = os.path.dirname(os.path.dirname(sys.executable))
layout.update(venv=site.getsitepackages([sys.prefix]), shared=site.getsitepackages(prefixes))
print(json.dumps(layout))`

type pythonLayout struct {
	Exe, User                   string
	Stdlib, Sites, Venv, Shared []string
}

// Both pip and Poetry need an unambiguous site policy. CPython reads
// universal newlines and strips additional separators next to '='.
// Treat unusual selectors as unknown. Values such as paths can be Unicode.
func pythonVenvConfig(cfg []byte) (shared bool, version string, ok bool) {
	if !utf8.Valid(cfg) || strings.ContainsAny(string(cfg), "\x00\x1c\x1d\x1e\x1f") {
		return false, "", false
	}
	// Version evidence is only for Poetry. An ambiguous version must
	// not hide a site or prevent querying pip on an otherwise clear layout.
	var seenVersion, seenInfo, conflict bool
	for _, line := range strings.Split(strings.ReplaceAll(string(cfg), "\r", "\n"), "\n") {
		key, val, has := strings.Cut(line, "=")
		if !has {
			continue
		}
		for _, r := range key {
			if r >= utf8.RuneSelf {
				return false, "", false
			}
		}
		key = asciiLower(pyStrip(key))
		switch key {
		case "include-system-site-packages":
			if ok {
				return false, "", false
			}
			switch asciiLower(pyStrip(val)) {
			case "true":
				shared = true
			case "false":
			default:
				return false, "", false
			}
			ok = true
		case "version", "version_info":
			// virtualenv 21.17.5 emits both 3.12.3 and 3.12.3.final.0
			// (MEASURED on Ubuntu 24.04, 2026-12-22).
			v := pyStrip(val)
			if key == "version_info" {
				conflict = conflict || seenInfo
				seenInfo = true
				v = strings.TrimSuffix(v, ".final.0")
			} else {
				conflict = conflict || seenVersion
				seenVersion = true
			}
			if v == "" || len(v) > 32 || version != "" && version != v {
				conflict = true
			}
			version = v
		}
	}
	if conflict {
		version = ""
	}
	return shared, version, ok
}

// A dangling link is an entry. The child's working directory can make
// its target resolve differently. Only a missing entry proves absence.
func (c *runCtx) pythonEntry(dir, name string) safefs.Kind {
	h, err := c.opts.Resolver.OpenDir(dir, c.opts.Policy.WithoutProcessPaths())
	if err != nil {
		return safefs.Other
	}
	defer h.Close()
	m, err := safefs.Stat(h, name)
	if err != nil {
		return safefs.Other
	}
	return m.Kind
}

// Static links in the parent are common for installed virtual
// environments. Read only a regular leaf, without following a final link.
// A nil result with missing=false means the layout is unconfirmed.
func (c *runCtx) pythonSiteFile(path string, limit int64) (data []byte, missing bool) {
	pol := c.opts.Policy.WithoutProcessPaths()
	h, err := c.opts.Resolver.OpenDir(filepath.Dir(path), pol)
	if err != nil {
		return nil, false
	}
	defer h.Close()
	name := filepath.Base(path)
	entry, err := safefs.Stat(h, name)
	if err != nil || entry.Kind != safefs.Regular {
		return nil, err == nil && entry.Kind == safefs.Missing
	}
	// Use the trust walk on the leaf too. In particular, macOS write
	// grants cannot be inferred from the file mode alone.
	f, err := h.OpenFileAt(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if !entry.Info.SameFile(f.Info()) {
		return nil, false
	}
	return pythonRecordBytes(f, filepath.Join(h.Path(), name), limit), false
}

// The expected physical path is only a comparison. Read from the same
// descriptor on which the trust checks were performed.
func pythonRecordBytes(f *trust.Handle, expected string, limit int64) []byte {
	if f.Path() != expected || f.Info().Size > limit {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f.File(), limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}

// An executable-adjacent ._pth file can re-enable automatic site
// processing before the isolated query begins (MEASURED, Linux CPython
// 3.11–3.14, 2026-12-22). Check the selected and resolved paths first.
func (c *runCtx) pythonPathOverride(exe string) bool {
	f, err := c.opts.Resolver.LookForChild(exe)
	if err != nil || !f.Exec || !pythonPath(exe) || !pythonPath(f.Path) {
		return true
	}
	if filepath.Dir(f.Path) != filepath.Dir(exe) {
		// An alternate prefix cannot establish the active policy, but
		// its initialization files must also be safe to consult.
		if _, _, ok := c.pythonSitePolicy(f.Path); !ok {
			return true
		}
	}
	return c.pythonEntry(filepath.Dir(exe), filepath.Base(exe)+"._pth") != safefs.Missing ||
		f.Path != exe && c.pythonEntry(filepath.Dir(f.Path), filepath.Base(f.Path)+"._pth") != safefs.Missing
}

// CPython can read the environment's home setting while initializing
// its search path even with -S. Check the selected installation before
// discovery and any different interpreter reported by a trusted launcher.
func (c *runCtx) pythonSitePolicy(exe string) (venv, shared, ok bool) {
	bin := filepath.Dir(exe)
	if c.pythonEntry(bin, "pyvenv.cfg") != safefs.Missing {
		return false, false, false
	}
	cfg, missing := c.pythonSiteFile(filepath.Join(filepath.Dir(bin), "pyvenv.cfg"), 16384)
	if missing {
		return false, true, true
	}
	shared, _, ok = pythonVenvConfig(cfg)
	return true, shared, ok
}

func (c *runCtx) pipStartupAllowed(py, bin string, env []string) bool {
	if c.isRoot || c.pythonPathOverride(py) {
		return false
	}
	venv, shared, ok := c.pythonSitePolicy(py)
	if !ok {
		return false
	}
	out, ok := c.runTool(bin, env, "-I", "-S", "-B", "-c", pythonLayoutQuery)
	var l pythonLayout
	if !ok || len(out) >= probe.ToolOutputLimit || json.Unmarshal([]byte(out), &l) != nil ||
		len(l.Stdlib) == 0 || len(l.Sites) == 0 || len(l.Venv) == 0 || !pythonPath(l.Exe) {
		return false
	}
	if c.projectDir(filepath.Dir(l.Exe)) {
		return false
	}
	if l.Exe != py {
		if c.pythonPathOverride(l.Exe) || c.pipStartupBlocked(l.Exe) {
			return false
		}
		venv, shared, ok = c.pythonSitePolicy(l.Exe)
		if !ok {
			return false
		}
	}
	var sites []string
	if venv {
		sites = append(sites, l.Venv...)
		if len(l.Shared) == 0 {
			return false
		}
		l.Sites = l.Shared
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
		if !check.dir(path, pythonSiteDir) {
			return false
		}
	}
	for _, path := range l.Stdlib {
		if !check.dir(path, pythonLibraryDir) {
			return false
		}
	}
	return !(check.apport && check.shadowApport || check.distutils && check.shadowDistutils)
}

type pythonStartup struct {
	// Optional file-only evidence collection, including path-only .pth entries.
	inspect                       func(string, []string) bool
	c                             *runCtx
	user                          bool
	dirs, remaining, bytes        int
	apport, distutils             bool
	shadowApport, shadowDistutils bool
}

func pythonPath(p string) bool {
	// Project checks walk ancestors, so limit both logical and resolved paths.
	return strings.HasPrefix(p, "/") && strings.Count(p, "/") <= 48 && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n\uFFFD")
}

// Stock files measured on Ubuntu 22.04/24.04/26.04 and Debian 12/13
// (2026-12-22). Trust the exact content only on a root-trusted path.
// Installed Python and imported packages still have to be trusted.
func (s *pythonStartup) stock(path string) bool {
	var digest string
	switch {
	// The Fedora path is evidence for file-only inspection. Do not
	// authorize Python execution on the strength of this extra match.
	case path == "/usr/lib/python3/dist-packages/distutils-precedence.pth",
		s.inspect != nil && path == "/usr/lib/python3.14/site-packages/distutils-precedence.pth":
		digest = "2638ce9e2500e572a5e0de7faed6661eb569d1b696fcba07b0dd223da5f5d224"
	case strings.HasPrefix(path, "/usr/lib/python3.") && filepath.Base(path) == "sitecustomize.py" && filepath.Dir(filepath.Dir(path)) == "/usr/lib":
		digest = "43d81125d92376b1a69d53a71126a041cc9a18d8080e92dea0a2ae23be138b1e"
	default:
		return false
	}
	b, err := probe.ReadSmallFile(s.c.opts.Resolver, trust.Root().WithoutProcessPaths(), path, 4096)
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

type pythonDirKind int

const (
	pythonSiteDir pythonDirKind = iota
	pythonLibraryDir
	pythonAddedDir
)

func (s *pythonStartup) dir(p string, kind pythonDirKind) bool {
	if !pythonPath(p) || s.remaining <= 0 || s.dirs <= 0 {
		return false
	}
	s.dirs--
	h, err := s.c.opts.Resolver.OpenDir(p, s.c.opts.Policy.WithoutProcessPaths())
	if errors.Is(err, fs.ErrNotExist) {
		return kind != pythonAddedDir
	}
	if err != nil || h == nil {
		return false
	}
	defer h.Close()
	// sch and Python can have different working directories. An
	// added path must exist and resolve without indirection here.
	if kind == pythonAddedDir && h.Path() != p {
		return false
	}
	if !pythonPath(h.Path()) || s.c.projectDir(p) || s.c.projectDir(h.Path()) {
		return false
	}
	names, err := h.File().Readdirnames(s.remaining + 1)
	if err != nil && err != io.EOF || len(names) > s.remaining {
		return false
	}
	s.remaining -= len(names)
	if s.inspect != nil && (h.Path() != p || !s.inspect(p, names)) {
		return false
	}
	for _, name := range names {
		path := filepath.Join(p, name)
		mod, _, _ := strings.Cut(name, ".")
		switch {
		case kind == pythonSiteDir && strings.HasSuffix(name, ".pth") && !strings.HasPrefix(name, "."):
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
	h, err := s.c.opts.Resolver.OpenFile(path, trust.Root().WithoutProcessPaths())
	if err != nil {
		return false
	}
	h.Close()
	return true
}

func (s *pythonStartup) pth(path string) bool {
	b, _ := s.c.pythonSiteFile(path, 65536)
	if b == nil || !utf8.Valid(b) || len(b) > s.bytes {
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
		line = strings.TrimRightFunc(line, pySpace)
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
		if !s.dir(line, pythonAddedDir) {
			return false
		}
	}
	return true
}
