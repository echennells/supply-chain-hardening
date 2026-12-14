//go:build linux || darwin

package verify

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Decision 64 (ZFU2g-1, MEASURED by review 7: with nodenv, NODENV_VERSION
// ran npm 11.9.0, and with pyenv, PYENV_VERSION ran pip 24.3.1, each
// without the age gate, while verify said OK): a version manager's shim runs
// the release the session's selector picks. verify asks the shim in its own
// environment, without the selector, so the rows describe the release the
// manager picks by default. Following the selectors, so that verify asks the
// release that runs, is decision 63.1; until then each selector set while a
// tool verify found is that manager's shim is named on a WEAK row of its
// own, value omitted. A project's own version file (.python-version,
// .node-version, .tool-versions) is decision 63.3.

// versionManager is one manager's shim layout and selectors, CHECKED in its
// source at the version given (envinventory.go).
type versionManager struct {
	name string
	// root is the variable a session that moved the manager's home sets
	// (its shims are then under it), and home its default under HOME.
	root, home string
	shims      string   // the shim directory's name under the home
	selectors  []string // read whenever set, not empty
	// homeOnly are read where they name other than their default under
	// HOME (homeOnly[name]); "" for XDG_DATA_HOME's own default.
	homeOnly map[string]string
	pattern  *regexp.Regexp // selectors by name rule (<TOOL> for any tool)
	quiet    []string       // names pattern matches that pick nothing
}

var versionManagers = []versionManager{
	// pyenv 2.9.0, nodenv 1.6.2, rbenv 1.3.2: libexec/<m>-version-name reads
	// <M>_VERSION, else the version file found from <M>_DIR (libexec/<m>),
	// and <m>-exec runs the exec hooks found on <M>_HOOK_PATH (libexec/<m>,
	// <m>-hooks); the shim exports its own <M>_ROOT (libexec/<m>-rehash),
	// so the session's is not read.
	{name: "pyenv", root: "PYENV_ROOT", home: ".pyenv", shims: "shims", selectors: []string{"PYENV_VERSION", "PYENV_DIR", "PYENV_HOOK_PATH"}},
	{name: "nodenv", root: "NODENV_ROOT", home: ".nodenv", shims: "shims", selectors: []string{"NODENV_VERSION", "NODENV_DIR", "NODENV_HOOK_PATH"}},
	{name: "rbenv", root: "RBENV_ROOT", home: ".rbenv", shims: "shims", selectors: []string{"RBENV_VERSION", "RBENV_DIR", "RBENV_HOOK_PATH"}},
	// asdf 0.20.2: internal/resolve/resolve.go:87,136 (ASDF_<TOOL>_VERSION),
	// internal/config/config.go:100,105 (ASDF_CONFIG_FILE, ~/.asdfrc;
	// ASDF_DATA_DIR, ~/.asdf, which holds the installs), 110,116
	// (ASDF_TOOL_VERSIONS_FILENAME, else ASDF_DEFAULT_TOOL_VERSIONS_FILENAME:
	// the version file's name).
	{name: "asdf", root: "ASDF_DATA_DIR", home: ".asdf", shims: "shims", selectors: []string{"ASDF_TOOL_VERSIONS_FILENAME", "ASDF_DEFAULT_TOOL_VERSIONS_FILENAME"},
		homeOnly: map[string]string{"ASDF_DATA_DIR": ".asdf", "ASDF_CONFIG_FILE": ".asdfrc"},
		pattern:  regexp.MustCompile(`^ASDF_[A-Z0-9_]+_VERSION$`)},
	// mise 2026.12.7: src/toolset/tool_request_set.rs:413
	// (MISE_<TOOL>_VERSION), crates/mise-util/src/env.rs:149,212,253
	// (XDG_DATA_HOME, MISE_DATA_DIR, MISE_INSTALLS_DIR), 199 (MISE_CONFIG_DIR
	// under XDG_CONFIG_HOME); mise's settings and config-file names are all
	// MISE_ ones (MISE_ENV, MISE_GLOBAL_CONFIG_FILE, ...), so each is named
	// but MISE_SHELL, which `mise activate` sets for its hook.
	{name: "mise", root: "MISE_DATA_DIR", home: ".local/share/mise", shims: "shims",
		homeOnly: map[string]string{"MISE_DATA_DIR": ".local/share/mise", "MISE_INSTALLS_DIR": ".local/share/mise/installs", "XDG_DATA_HOME": "", "XDG_CONFIG_HOME": ""},
		pattern:  regexp.MustCompile(`^MISE_[A-Z0-9_]+$`), quiet: []string{"MISE_SHELL"}},
	// volta 2.0.2: crates/volta-core/src/layout/mod.rs:25 (VOLTA_HOME,
	// ~/.volta, which holds the toolchain its shims pick), VOLTA_INSTALL_DIR
	// (volta's own binaries), VOLTA_BYPASS (the shim runs the tool next on
	// PATH), VOLTA_FEATURE_PNPM and VOLTA_UNSAFE_GLOBAL (how pnpm and global
	// installs run).
	{name: "volta", root: "VOLTA_HOME", home: ".volta", shims: "bin",
		selectors: []string{"VOLTA_INSTALL_DIR", "VOLTA_BYPASS", "VOLTA_FEATURE_PNPM", "VOLTA_UNSAFE_GLOBAL"},
		homeOnly:  map[string]string{"VOLTA_HOME": ".volta"}},
}

// shimOf reports whether path, a tool verify found, is in m's shim
// directory: under the session's m.root, or under a directory named as
// m.home's last element (any home).
func (m versionManager) shimOf(env map[string]string, home, path string) bool {
	dir := filepath.Dir(path)
	if filepath.Base(dir) != m.shims {
		return false
	}
	parent := filepath.Dir(dir)
	if r := env[m.root]; r != "" && sameLocDir(r, parent) {
		return true
	}
	if home != "" && sameLocDir(parent, filepath.Join(home, m.home)) {
		return true
	}
	return filepath.Base(parent) == filepath.Base(m.home)
}

// selectorsSet returns the selectors of m the session sets.
func (m versionManager) selectorsSet(c *runCtx) []string {
	var names []string
	for _, n := range m.selectors {
		if c.env[n] != "" {
			names = append(names, n)
		}
	}
	for n, def := range m.homeOnly {
		v := c.env[n]
		if v == "" {
			continue
		}
		if def == "" {
			def = c.xdgDefault(n)
		} else if c.opts.Home != "" {
			def = filepath.Join(c.opts.Home, def)
		}
		if !sameLocDir(v, def) {
			names = append(names, n)
		}
	}
	if m.pattern != nil {
		for k, v := range c.env {
			if _, ok := m.homeOnly[k]; ok || slices.Contains(m.quiet, k) {
				continue
			}
			if v != "" && m.pattern.MatchString(k) {
				names = append(names, k)
			}
		}
	}
	sort.Strings(names)
	return names
}

// checkVersionSelectors names, on a WEAK row, each version manager's
// selectors the session sets while a tool verify found is that manager's
// shim, by the path found on PATH or the file it resolves to.
func (c *runCtx) checkVersionSelectors() {
	var parts []string
	for _, m := range versionManagers {
		var tools []string
		for t, p := range c.checkedTools {
			if p == "" {
				continue
			}
			in := m.shimOf(c.env, c.opts.Home, p)
			if !in {
				if h, err := c.opts.Resolver.OpenFile(p, c.opts.Policy); err == nil {
					in = m.shimOf(c.env, c.opts.Home, h.Path())
					h.Close()
				}
			}
			if in {
				tools = append(tools, t)
			}
		}
		if len(tools) == 0 {
			continue
		}
		names := m.selectorsSet(c)
		if len(names) == 0 {
			continue
		}
		sort.Strings(tools)
		parts = append(parts, fmt.Sprintf("%s (%s shim: %s)", envNameList(names), m.name, strings.Join(tools, ", ")))
	}
	if len(parts) == 0 {
		return
	}
	sort.Strings(parts)
	c.report.add(StatusWEAK, EvidenceFunctional, "env version-manager selectors",
		"caller environment sets variable(s) that pick the release a version manager's shim runs (names only, values omitted): "+strings.Join(parts, "; ")+
			"; verify asked each shim without them, so that tool's rows describe the release the manager picks by default (decisions 63 and 64)",
		rowMeta{skipTools: true})
}
