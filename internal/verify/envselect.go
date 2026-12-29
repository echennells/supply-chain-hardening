//go:build linux || darwin || windows

package verify

import (
	"fmt"
	filepath "path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 64 (ZFU2g-1, MEASURED by review 7: with nodenv, NODENV_VERSION
// ran npm 11.9.0, and with pyenv, PYENV_VERSION ran pip 24.3.1, each
// without the age gate, while verify said OK): a version manager's shim runs
// the release the session's selector picks. Decision 63.1: verify follows
// the selectors that only pick an installed release, passing them into its
// own clean run of that shim (runCtx.follow), so it asks the release that
// runs in the session. It follows a release selector only where its value
// is plain release names (no path, no "..", no "path:" or "ref:" spec) and
// each names a release installed under the shim's own root, so following
// one runs only a release the user installed, never downloads one. It never
// passes a selector that loads code or names a file to read (a hook path, a
// version file's directory or name, an rc file, a config file): each of
// those set while a tool verify found is that manager's shim is named on the
// WEAK selectors row, value omitted. A project's own version file
// (.python-version, .node-version, .tool-versions) is decision 63.3.

// versionManager is one manager's shim layout and selectors, CHECKED in its
// source at the version given (envinventory.go).
type versionManager struct {
	name string
	// root is the variable that moves the manager's home (its shims are then
	// under it), home its default under HOME, and xdgHome, where set, its
	// default under a set XDG_DATA_HOME.
	root, home, xdgHome string
	shims               string // the shim directory's name under the home
	// release: the selector naming the release by itself (<M>_VERSION),
	// releaseSep what separates several, and releases the directory under
	// the root that holds one directory per installed release.
	release, releaseSep, releases string
	// toolRelease: selectors naming one tool's release by rule (group 1 is
	// the tool), each under releases/<tool>/.
	toolRelease *regexp.Regexp
	selectors   []string // read whenever set, not empty, never followed
	// homeOnly are read where they name other than their default under
	// HOME (homeOnly[name]); "" for XDG_DATA_HOME's own default. The root
	// variable is followed where it names the shim's own root.
	homeOnly map[string]string
	pattern  *regexp.Regexp // selectors by name rule (<TOOL> for any tool)
	quiet    []string       // names pattern matches that pick nothing
	passOn   []string       // selectors passed on as they are (pick no code)
	// How a shim is told by what it is (ZFU2h-1), wherever it is: its body
	// exports the root (exports), or runs "<m> exec" (runs), or the shim
	// is a link to the manager's program (link).
	exports, runs, link string
}

var versionManagers = []versionManager{
	// pyenv 2.9.0, nodenv 1.6.2, rbenv 1.3.2, goenv 2.2.50:
	// libexec/<m>-version-name reads <M>_VERSION (pyenv and goenv: several,
	// ":"-separated), else the version file found from <M>_DIR
	// (libexec/<m>), and <m>-exec runs the exec hooks found on
	// <M>_HOOK_PATH (libexec/<m>, <m>-hooks); a release is
	// <root>/versions/<name>. The shim exports its own <M>_ROOT
	// (libexec/<m>-rehash), so the session's is not read. goenv also
	// sources GOENV_RC_FILE (else ~/.goenvrc) and reads its other GOENV_
	// settings; GOENV_SHELL is goenv init's own.
	{name: "pyenv", root: "PYENV_ROOT", home: ".pyenv", shims: "shims", release: "PYENV_VERSION", releaseSep: ":", releases: "versions",
		selectors: []string{"PYENV_DIR", "PYENV_HOOK_PATH"}, exports: "PYENV_ROOT"},
	{name: "nodenv", root: "NODENV_ROOT", home: ".nodenv", shims: "shims", release: "NODENV_VERSION", releases: "versions",
		selectors: []string{"NODENV_DIR", "NODENV_HOOK_PATH"}, exports: "NODENV_ROOT"},
	{name: "rbenv", root: "RBENV_ROOT", home: ".rbenv", shims: "shims", release: "RBENV_VERSION", releases: "versions",
		selectors: []string{"RBENV_DIR", "RBENV_HOOK_PATH"}, exports: "RBENV_ROOT"},
	{name: "goenv", root: "GOENV_ROOT", home: ".goenv", shims: "shims", release: "GOENV_VERSION", releaseSep: ":", releases: "versions",
		pattern: regexp.MustCompile(`^GOENV_[A-Z0-9_]+$`), quiet: []string{"GOENV_ROOT", "GOENV_SHELL", "GOENV_DEBUG"}, exports: "GOENV_ROOT"},
	// asdf 0.20.2: internal/resolve/resolve.go:87,136 (ASDF_<TOOL>_VERSION,
	// several, space-separated; <data>/installs/<tool>/<release>),
	// internal/config/config.go:100,105 (ASDF_CONFIG_FILE, ~/.asdfrc;
	// ASDF_DATA_DIR, ~/.asdf, which holds the installs), 110,116
	// (ASDF_TOOL_VERSIONS_FILENAME, else ASDF_DEFAULT_TOOL_VERSIONS_FILENAME:
	// the version file's name); internal/shims/shims.go:459 (the shim runs
	// "asdf exec"). asdf 0.15 and earlier ran its bash libraries from ASDF_DIR.
	{name: "asdf", root: "ASDF_DATA_DIR", home: ".asdf", shims: "shims", releaseSep: " ", releases: "installs",
		toolRelease: regexp.MustCompile(`^ASDF_([A-Z0-9_]+)_VERSION$`),
		selectors:   []string{"ASDF_TOOL_VERSIONS_FILENAME", "ASDF_DEFAULT_TOOL_VERSIONS_FILENAME", "ASDF_DIR"},
		homeOnly:    map[string]string{"ASDF_DATA_DIR": ".asdf", "ASDF_CONFIG_FILE": ".asdfrc"},
		pattern:     regexp.MustCompile(`^ASDF_[A-Z0-9_]+_VERSION$`), runs: "asdf"},
	// mise 2026.12.7: src/toolset/tool_request_set.rs:413
	// (MISE_<TOOL>_VERSION, the tool kebab-cased), crates/mise-util/src/
	// env.rs:149,212,253 (XDG_DATA_HOME, MISE_DATA_DIR, MISE_INSTALLS_DIR:
	// <data>/installs/<tool>/<release>), 199 (MISE_CONFIG_DIR under
	// XDG_CONFIG_HOME); src/shims.rs (a shim is a link to the mise
	// program); mise's settings and config-file names are all MISE_ ones
	// (MISE_ENV, MISE_GLOBAL_CONFIG_FILE, ...), so each is named but
	// MISE_SHELL, which `mise activate` sets for its hook. A shim builds the
	// tool's environment by reversing __MISE_DIFF (env.rs:1205-1260,
	// PRISTINE_ENV), so the activate state names are selectors too.
	{name: "mise", root: "MISE_DATA_DIR", home: ".local/share/mise", xdgHome: "mise", shims: "shims", releases: "installs",
		toolRelease: regexp.MustCompile(`^MISE_([A-Z0-9_]+)_VERSION$`),
		homeOnly:    map[string]string{"MISE_DATA_DIR": ".local/share/mise", "MISE_INSTALLS_DIR": ".local/share/mise/installs", "XDG_DATA_HOME": "", "XDG_CONFIG_HOME": ""},
		pattern:     regexp.MustCompile(`^(?:MISE_[A-Z0-9_]+|__MISE_[A-Za-z0-9_]+)$`), quiet: []string{"MISE_SHELL"}, link: "mise"},
	// volta 2.0.2: crates/volta-core/src/layout/mod.rs:25 (VOLTA_HOME,
	// ~/.volta, which holds the toolchain its shims pick), VOLTA_INSTALL_DIR
	// (volta's own binaries), VOLTA_BYPASS (the shim runs the tool next on
	// PATH), VOLTA_FEATURE_PNPM and VOLTA_UNSAFE_GLOBAL (how pnpm and global
	// installs run); src/shim.rs (a shim is a link to volta-shim);
	// run/mod.rs:34 (_VOLTA_TOOL_RECURSION: a shim that sees it runs the tool
	// next on PATH).
	{name: "volta", root: "VOLTA_HOME", home: ".volta", shims: "bin",
		selectors: []string{"VOLTA_INSTALL_DIR", "_VOLTA_TOOL_RECURSION"}, passOn: []string{"VOLTA_BYPASS", "VOLTA_FEATURE_PNPM", "VOLTA_UNSAFE_GLOBAL"},
		homeOnly: map[string]string{"VOLTA_HOME": ".volta"}, link: "volta-shim"},
	// proto 0.65.0: crates/cli/src/main_shim.rs:32-45 and
	// crates/core/src/env.rs:51 (PROTO_HOME, else $XDG_DATA_HOME/proto,
	// else ~/.proto; shims in <root>/shims, hard links or copies of
	// proto-shim, crates/shim/src/unix.rs), crates/core/src/flow/detect.rs:40
	// (PROTO_<TOOL>_VERSION, <root>/tools/<tool>/<release>); proto's
	// settings are all PROTO_ names (PROTO_AUTO_INSTALL, PROTO_HOME, ...),
	// so each is named.
	{name: "proto", root: "PROTO_HOME", home: ".proto", xdgHome: "proto", shims: "shims", releases: "tools",
		toolRelease: regexp.MustCompile(`^PROTO_([A-Z0-9_]+)_VERSION$`),
		homeOnly:    map[string]string{"PROTO_HOME": ".proto", "XDG_DATA_HOME": ""},
		pattern:     regexp.MustCompile(`^PROTO_[A-Z0-9_]+$`)},
}

// releaseRe: a release name a selector may give for verify to follow it:
// no path, no "..", no spec prefix ("path:", "ref:").
var releaseRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// defaultRoot returns the manager's home where the session does not move
// it: under XDG_DATA_HOME for one that reads it, else under HOME.
func (m versionManager) defaultRoot(c *runCtx) string {
	if m.xdgHome != "" {
		if x := c.env["XDG_DATA_HOME"]; absPath(x) {
			return filepath.Join(x, m.xdgHome)
		}
	}
	if c.opts.Home == "" {
		return ""
	}
	return filepath.Join(c.opts.Home, managerHome(m.home))
}

// shimRoot reports whether path, a tool verify found, is one of m's shims,
// and returns the root the shim belongs to. A shim is told by where it is
// (in the shim directory under the session's root variable, the default
// home, or a directory named as the home's last element), or by what it is
// (its body exports the root or runs "<m> exec", or it is a link to the
// manager's program), wherever it is (ZFU2h-1).
func (c *runCtx) shimRoot(m versionManager, path string, file trust.Peeked) (string, bool) {
	cands := []string{path}
	resolved := file.Path
	if resolved != "" && resolved != path {
		cands = append(cands, resolved)
	}
	if root, ok := c.shimOnWindows(m, path); ok {
		return root, true
	}
	for _, q := range cands {
		dir := filepath.Dir(q)
		if filepath.Base(dir) != m.shims {
			continue
		}
		parent := filepath.Dir(dir)
		if r := c.env[m.root]; r != "" && sameLocDir(r, parent) {
			return parent, true
		}
		if def := m.defaultRoot(c); def != "" && sameLocDir(parent, def) {
			return parent, true
		}
		if m.link != "" && q == path && resolved != "" && filepath.Base(resolved) == m.link {
			return parent, true
		}
		// Identify the same copy that the user query selected. Never
		// interpret a prefix of a larger file as a complete shim script.
		if (m.exports != "" || m.runs != "") && int64(len(file.Head)) == file.Info.Size && m.shimBody(string(file.Head), parent) {
			return parent, true
		}
		if filepath.Base(parent) == filepath.Base(m.home) {
			return parent, true
		}
	}
	return "", false
}

// shimBody reports whether body is m's shim script for root: it exports
// root as m.exports (pyenv, nodenv, rbenv, goenv), or runs "<m> exec"
// (asdf), on a line of its own.
func (m versionManager) shimBody(body, root string) bool {
	if !strings.HasPrefix(body, "#!") {
		return false
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if m.exports != "" {
			if v, ok := strings.CutPrefix(line, "export "+m.exports+"="); ok && sameLocDir(strings.Trim(v, `"`), root) {
				return true
			}
		}
		if m.runs != "" {
			f := strings.Fields(line)
			if len(f) >= 3 && f[0] == "exec" && filepath.Base(f[1]) == m.runs && f[2] == "exec" {
				return true
			}
		}
	}
	return false
}

// shimTools returns only the tools whose shim did not receive name.
// Another installation of the same manager may have followed it.
func (c *runCtx) shimTools(m versionManager, name string) []string {
	var tools []string
	for t, followed := range c.shimPass[m.name] {
		if c.readerFound(t) && !slices.Contains(followed, name) {
			tools = append(tools, t)
		}
	}
	sort.Strings(tools)
	return tools
}

// installed reports whether each release in v (split by sep) is a plain
// release name installed under dir, or "system" where the manager takes it
// (pyenv, nodenv, rbenv, goenv: the tool next on PATH).
func (c *runCtx) installed(v, sep, dir string, system bool) bool {
	parts := []string{v}
	if sep != "" {
		parts = strings.Split(v, sep)
	}
	n := 0
	for _, p := range parts {
		if p == "" && sep == " " {
			continue
		}
		n++
		if system && p == "system" {
			continue
		}
		if !releaseRe.MatchString(p) {
			return false
		}
		h, err := c.opts.Resolver.OpenDir(filepath.Join(dir, p), c.opts.Policy)
		if err != nil {
			return false
		}
		h.Close()
	}
	return n > 0
}

// followFor returns the selector names usable by m's shim under root.
func (c *runCtx) followFor(m versionManager, root string) (names []string) {
	add := func(k string) { names = append(names, k) }
	if v := c.env[m.release]; m.release != "" && v != "" && c.installed(v, m.releaseSep, filepath.Join(root, m.releases), true) {
		add(m.release)
	}
	if m.toolRelease != nil {
		for k, v := range c.env {
			g := m.toolRelease.FindStringSubmatch(k)
			if g == nil || v == "" {
				continue
			}
			tool := strings.ReplaceAll(asciiLower(g[1]), "_", "-")
			if c.installed(v, m.releaseSep, filepath.Join(root, m.releases, tool), false) {
				add(k)
			}
		}
	}
	if v := c.env[m.root]; v != "" && v == filepath.Clean(v) && sameLocDir(v, root) {
		add(m.root)
	}
	if v := c.env["MISE_INSTALLS_DIR"]; m.name == "mise" && v != "" && v == filepath.Clean(v) && sameLocDir(v, filepath.Join(root, m.releases)) {
		add("MISE_INSTALLS_DIR")
	}
	// A pass-through flag can select by presence alone. Preserve the
	// difference between absent and empty, as handOver does for Volta.
	for _, k := range m.passOn {
		if _, set := c.env[k]; set {
			add(k)
		}
	}
	sort.Strings(names)
	return names
}

// noteShims records what the child will receive for each manager in
// the chain. For a repeated manager, require the same selector to be
// usable at every installation before passing it in the shared environment.
func (c *runCtx) noteShims(tool, bin string, sites []shimSite) {
	if c.isRoot || len(sites) == 0 {
		return
	}
	for _, site := range sites {
		m := site.manager
		if c.shimPass[m.name] == nil {
			c.shimPass[m.name] = map[string][]string{}
		}
		names := c.followFor(m, site.root)
		if prior, ok := c.shimPass[m.name][tool]; ok {
			names = slices.DeleteFunc(names, func(k string) bool { return !slices.Contains(prior, k) })
		}
		c.shimPass[m.name][tool] = names
	}
	var env []string
	for _, byTool := range c.shimPass {
		for _, k := range byTool[tool] {
			env = append(env, k+"="+c.env[k])
		}
	}
	sort.Strings(env)
	c.follow[bin] = slices.Compact(env)
	c.pendingShims[bin] = tool
}

// selectorsSet returns the selectors of m the session sets.
func (m versionManager) selectorsSet(c *runCtx) []string {
	var names []string
	if m.release != "" && c.env[m.release] != "" {
		names = append(names, m.release)
	}
	for _, n := range m.selectors {
		if c.env[n] != "" {
			names = append(names, n)
		}
	}
	for _, n := range m.passOn {
		if _, set := c.env[n]; set {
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
			def = filepath.Join(c.opts.Home, managerHome(def))
		}
		// ASDF_CONFIG_FILE names a file. A trailing slash changes
		// what the tool can open, unlike a directory setting.
		if !sameLocDir(v, def) || n == "ASDF_CONFIG_FILE" && v != def {
			names = append(names, n)
		}
	}
	for k, v := range c.env {
		if v == "" || slices.Contains(names, k) || slices.Contains(m.quiet, k) {
			continue
		}
		if _, ok := m.homeOnly[k]; ok {
			continue
		}
		if m.pattern != nil && m.pattern.MatchString(k) || m.toolRelease != nil && m.toolRelease.MatchString(k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return names
}

// checkVersionSelectors says, for each version manager whose shim is a tool
// verify found, which of its selectors the session sets: OK where verify
// followed each one, so the rows describe the release that runs; WEAK,
// naming the others (values omitted), where it did not.
func (c *runCtx) checkVersionSelectors() {
	// File-only checks discover shims without calling them. Keep these
	// tools in the report but count none of their selectors as forwarded.
	unasked := map[string]bool{}
	for _, tool := range c.pendingShims {
		unasked[tool] = true
	}
	var parts, followedParts, presence, included []string
	for _, m := range versionManagers {
		shims := c.shimPass[m.name]
		if len(shims) == 0 {
			continue
		}
		if m.name == "asdf" && c.opts.Home != "" && c.env["ASDF_CONFIG_FILE"] == filepath.Join(c.opts.Home, ".asdfrc") {
			// The clean probe already reads exactly this file.
			c.envOK["ASDF_CONFIG_FILE"] = true
		}
		selectors := m.selectorsSet(c)
		for tool, followed := range shims {
			if unasked[tool] {
				shims[tool] = nil
				for _, n := range selectors {
					c.envNamed[n] = true
				}
				if len(selectors) > 0 {
					presence = append(presence, fmt.Sprintf("%s (%s shim: %s)", envNameList(selectors), m.name, tool))
				}
				continue
			}
			for _, n := range followed {
				c.envOK[n] = true
			}
			var not, done, common []string
			for _, n := range selectors {
				if slices.Contains(followed, n) {
					done = append(done, n)
				} else {
					// The common child environment can pass a setting (notably
					// mise's XDG_CONFIG_HOME) independently of release selection.
					if slices.ContainsFunc(c.childEnv, func(v string) bool { return strings.HasPrefix(v, n+"=") }) {
						common = append(common, n)
					} else {
						not = append(not, n)
					}
					c.envNamed[n] = true
				}
			}
			shim := fmt.Sprintf("%s shim: %s", m.name, tool)
			if len(common) > 0 {
				included = append(included, fmt.Sprintf("%s (%s)", envNameList(common), shim))
			}
			if len(not) > 0 {
				parts = append(parts, fmt.Sprintf("%s (%s)", envNameList(not), shim))
			}
			if len(done) > 0 {
				followedParts = append(followedParts, fmt.Sprintf("%s (%s)", envNameList(done), shim))
			}
		}
	}
	sort.Strings(parts)
	sort.Strings(followedParts)
	sort.Strings(presence)
	sort.Strings(included)
	followedNote := ""
	if len(followedParts) > 0 {
		followedNote = "verify followed " + strings.Join(followedParts, "; ") + ", asking the release each picks (decision 63.1)"
	}
	switch {
	case len(presence) > 0 || len(included) > 0:
		evidence := EvidenceFunctional
		var notes []string
		if len(presence) > 0 {
			evidence = EvidencePresent
			notes = append(notes, "Shims found but not queried: "+strings.Join(presence, "; "))
		}
		if len(included) > 0 {
			notes = append(notes, "Included in the query environment with unconfirmed effect: "+strings.Join(included, "; "))
		}
		if len(parts) > 0 {
			notes = append(notes, "Queried without these settings: "+strings.Join(parts, "; "))
		}
		if followedNote != "" {
			notes = append(notes, followedNote)
		}
		detail := strings.Join(notes, ". ") + " (selector names only, values omitted)"
		c.report.add(StatusWEAK, evidence, "env version-manager selectors", detail, rowMeta{skipTools: true})
	case len(parts) > 0:
		detail := "caller environment sets variable(s) that pick the release a version manager's shim runs, or the code or files it reads, which verify does not follow (names only, values omitted): " + strings.Join(parts, "; ")
		if followedNote == "" {
			detail += "; verify asked each shim without them, so that tool's rows describe the release the manager picks by default (decisions 63.1 and 64)"
		} else {
			detail += ". Each listed shim was queried without the indicated settings. " + followedNote
		}
		c.report.add(StatusWEAK, EvidenceFunctional, "env version-manager selectors", detail, rowMeta{skipTools: true})
	case followedNote != "":
		c.report.add(StatusOK, EvidenceFunctional, "env version-manager selectors", followedNote+" (names only, values omitted)", rowMeta{skipTools: true})
	}
}
