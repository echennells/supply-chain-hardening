package verify

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 66: verify asks the copy of each tool that the shell would run,
// found on the session's PATH as it is, and never runs a tool from a project
// directory. When the shell's copy is in a project directory, verify runs no
// copy of that tool and its gate rows are GAP; it never quietly asks a
// different one. Decision 67: it asks the shell's copy whoever else could
// write its directory or file (another account's binary is code already on
// the machine, decision 62); all of this is the user's side only, and root's
// rules keep the strict trust policy.

// pathEntry is one entry of the session's PATH, as the shell searches it.
type pathEntry struct {
	// dir is the directory the shell searches, for trust.Look: the entry,
	// or the working directory it names (an empty or relative entry); ""
	// when that directory is not known.
	dir string
	// clean is the entry as verify searches it: a clean absolute path, ""
	// for an empty, relative or ".." entry, which verify never searches.
	clean   string
	project bool // decision 66's project directory
}

// vcsMarkers are the names a version-control checkout keeps at its top (CVS
// in every directory of one).
var vcsMarkers = []string{".git", ".hg", ".svn", ".bzr", "_darcs", ".jj", ".pijul", ".fslckout", "_FOSSIL_", "CVS"}

// pathPrograms are programs the covered tools, and the helpers the vouched
// list takes, start by name, so the shell finds them on PATH too: git (git
// dependencies, for every tool), ssh (git's default transport), sh and bash
// (scripts, and the version managers' shims), node (npm, pnpm and Yarn, and
// the scripts they run), php (Composer), ruby (Bundler), python (Poetry,
// uv), and mktemp, cat and rm (VS Code's askpass.sh). PATH is vouched only
// when, for each, the copy the shell would run is not in a project
// directory.
var pathPrograms = []string{"bash", "cat", "git", "mktemp", "node", "php", "python", "rm", "ruby", "sh", "ssh"}

// toolRoots are directories that are git clones by design and hold tools on
// PATH, so a ".git" there marks no project: the version managers installed
// by cloning (pyenv, nodenv, rbenv, goenv, asdf before 0.16, nvm, jenv,
// plenv) at their default homes, and Homebrew's repository where it is also
// the prefix (/opt/homebrew on Apple silicon; old Linuxbrew at
// ~/.linuxbrew and /home/linuxbrew/.linuxbrew).
func (c *runCtx) toolRoots() []string {
	roots := []string{"/opt/homebrew", "/home/linuxbrew/.linuxbrew"}
	for i, h := range []string{c.opts.Home, c.physicalHome} {
		if !absPath(h) || i == 1 && h == c.opts.Home {
			continue
		}
		for _, d := range []string{".pyenv", ".nodenv", ".rbenv", ".goenv", ".asdf", ".nvm", ".config/nvm", ".jenv", ".plenv", ".linuxbrew"} {
			roots = append(roots, filepath.Join(h, d))
		}
	}
	return roots
}

// readSessionPath splits the session's PATH into the entries the shell
// searches, and marks each project directory (decision 66).
func (c *runCtx) readSessionPath() {
	raw, ok := c.env["PATH"]
	if !ok {
		return
	}
	wd := ""
	if c.opts.WorkDir != "" && strings.HasPrefix(c.opts.WorkDir, "/") {
		wd = c.opts.WorkDir
	}
	for _, e := range strings.Split(raw, ":") {
		switch {
		case e == "" || !strings.HasPrefix(e, "/"):
			// The working directory, or a directory named from it.
			d := ""
			if wd != "" {
				d = wd
				if e != "" {
					d = wd + "/" + e
				}
			}
			c.pathEntries = append(c.pathEntries, pathEntry{dir: d, project: true})
			c.cwdPath = true
		case hasDotDotEntry(e):
			c.pathEntries = append(c.pathEntries, pathEntry{dir: e, project: true})
			c.cwdPath = true
		default:
			cl := filepath.Clean(e)
			c.pathEntries = append(c.pathEntries, pathEntry{dir: cl, clean: cl, project: c.projectDir(cl)})
		}
	}
}

func hasDotDotEntry(p string) bool {
	return slices.Contains(strings.Split(p, "/"), "..")
}

// projectDir reports whether d, a clean absolute directory, is a project
// directory (decisions 66 and 67): inside the working directory's tree, or
// below a version-control marker. A node_modules in neither (a tool's own,
// as pnpm/action-setup's ~/setup-pnpm) is none.
func (c *runCtx) projectDir(d string) bool {
	if v, ok := c.projectSeen[d]; ok {
		return v
	}
	v := c.inWorkTree(d) || c.belowMarker(d)
	// A PATH entry can be an alias for a directory in the checkout.
	if f, ok := c.shellFile(d, 0); !v && ok && f.Path != d {
		v = c.inWorkTree(f.Path) || c.belowMarker(f.Path)
	}
	if c.projectSeen == nil {
		c.projectSeen = map[string]bool{}
	}
	c.projectSeen[d] = v
	return v
}

// Apply the same HOME exception to the physical path as to the login name.
func (c *runCtx) homeAncestor(d string) bool {
	return d == c.opts.Home || within(c.opts.Home, d) || d == c.physicalHome || within(c.physicalHome, d)
}

// inWorkTree reports whether d is the working directory or below it. A
// working directory that is "/", HOME or one of HOME's parents makes no
// tree (it would hold every directory, or every per-user one), and a
// directory only root can change is no checkout the user made, unless it is
// under node_modules (what a checkout's install put there, as root or not).
func (c *runCtx) inWorkTree(d string) bool {
	wd := filepath.Clean(c.opts.WorkDir)
	if c.opts.WorkDir == "" || !strings.HasPrefix(wd, "/") || wd == "/" || c.homeAncestor(wd) {
		return false
	}
	if d != wd && !within(d, wd) {
		return false
	}
	if slices.Contains(strings.Split(d, "/"), "node_modules") {
		return true
	}
	h, err := c.opts.Resolver.OpenDir(d, trust.Root())
	if err == nil {
		h.Close()
		return false
	}
	return true
}

// within reports whether p is strictly below dir (both clean).
func within(p, dir string) bool {
	return dir != "" && strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// belowMarker reports whether d, or a directory above it, holds a
// version-control marker, other than HOME or a directory above it (a
// versioned home) and the tool roots.
func (c *runCtx) belowMarker(d string) bool {
	roots := c.toolRoots()
	for a := d; a != "/" && a != "."; a = filepath.Dir(a) {
		if !c.hasMarker(a) {
			continue
		}
		return !(c.homeAncestor(a) || slices.Contains(roots, a))
	}
	return false
}

func (c *runCtx) hasMarker(dir string) bool {
	for _, m := range vcsMarkers {
		if _, _, err := c.opts.Resolver.Look(dir + "/" + m); err == nil {
			return true
		}
	}
	return false
}

// shellHit returns the index of the first PATH entry where the shell would
// find name (an executable regular file), skipping the entries that are
// skip (a shim's own directory, which its manager takes off PATH), the
// file's path, and what is there; -1 when the shell would find none. An
// entry whose directory is not known (an empty or relative entry with no
// working directory) is taken as holding it.
func (c *runCtx) shellHit(name string, skip map[string]bool) (int, string, trust.Peeked) {
	for i, e := range c.pathEntries {
		if skip[e.clean] {
			continue
		}
		if e.dir == "" {
			return i, "", trust.Peeked{}
		}
		p := strings.TrimSuffix(e.dir, "/") + "/" + name
		if f, ok := c.shellFile(p, 0); ok && f.Exec {
			return i, p, f
		}
	}
	return -1, "", trust.Peeked{}
}

// copyGap is why verify cannot ask the copy the shell would run from entry
// i (file p, found as f): "" when it can, with that copy's virtual and host
// paths. Decision 67: only a project directory stops it, not who else could
// write the directory or the file.
func (c *runCtx) copyGap(i int, p string, f trust.Peeked) (why, virt, bin string) {
	if c.pathEntries[i].project || c.projectDir(filepath.Dir(f.Path)) {
		return "from a project directory", "", ""
	}
	return "", p, c.runPath(p, f)
}

// shellFile is what the shell would find at p, an absolute path, followed
// as the kernel follows it whoever owns each step, with up to n bytes from
// the start of the file (decision 67). Never on root's side: root's rules
// judge every file with the strict trust policy.
func (c *runCtx) shellFile(p string, n int) (trust.Peeked, bool) {
	if c.isRoot || c.opts.Resolver == nil {
		return trust.Peeked{}, false
	}
	f, err := c.opts.Resolver.Peek(p, n)
	return f, err == nil
}

// runPath is the path verify runs the shell's copy at p (found as f) by: p
// itself on the real root, so a shim that reads argv[0] sees its own name
// (as probe's resolveUserExec); below a test's resolver root, where p's
// links lead there, so an absolute link cannot leave it.
func (c *runCtx) runPath(p string, f trust.Peeked) string {
	if c.rootHost == "/" {
		return p
	}
	return f.HostPath
}

// d66Detail is a gate row's detail where verify does not ask a tool.
func d66Detail(what, where string) string {
	if where == "from a project directory" {
		return "the shell would run " + what + " " + where + "; verify does not run project code (decision 66)"
	}
	return "the shell would run " + what + " " + where + "; verify does not ask a different copy instead (decision 66)"
}

// sessionCopy returns the copy of name verify asks: the one the shell would
// run, when verify may ask it; else, where the shell would run none, the
// first verify trusts on its search path. where is set, and no copy
// returned, when the shell would run one verify may not ask (decision 66).
func (c *runCtx) sessionCopy(name string) (virt, bin, where string) {
	if i, p, f := c.shellHit(name, nil); i >= 0 {
		if p == "" {
			return "", "", whereUnknown
		}
		where, virt, bin = c.copyGap(i, p, f)
		return virt, bin, where
	}
	virt, bin = probe.LookPath(c.opts.Resolver, c.opts.Policy, c.rootHost, name, c.searchPath)
	if bin != "" {
		if f, ok := c.shellFile(virt, 0); !ok || c.projectDir(filepath.Dir(f.Path)) {
			return "", "", "from a project directory"
		}
	}
	return virt, bin, ""
}

const whereUnknown = "from a directory named from the working directory, which verify could not read"

type shimSite struct {
	manager versionManager
	root    string
}

// toolShims follows the same scripts and system handovers for the copy
// check and selector forwarding. A manager drops its own shim directory
// before handing over. Visit each executable path at most once.
func (c *runCtx) toolShims(tool, virt string) ([]shimSite, string) {
	type program struct {
		name, path string
		forward    bool
	}
	queue := []program{{tool, virt, true}}
	seen := map[string]bool{virt: true}
	skip := map[string]bool{}
	var sites []shimSite
	next := func(name, what string, forward bool) string {
		i, path, file := c.shellHit(name, skip)
		if i < 0 {
			return ""
		}
		if path == "" {
			return d66Detail(what, whereUnknown)
		}
		if why, _, _ := c.copyGap(i, path, file); why != "" {
			return d66Detail(what, why)
		}
		if c.omittedChildDirs[c.pathEntries[i].clean] {
			return d66Detail(what, "from a directory excluded from the child PATH because it contains a project helper")
		}
		if !seen[path] {
			seen[path] = true
			queue = append(queue, program{name, path, forward})
		}
		return ""
	}
	for len(queue) != 0 {
		cur := queue[0]
		queue = queue[1:]
		// One user-side lookup supplies the resolved path, interpreter
		// and bounded script body for all managers. Release directories
		// still have to pass the separate checks in installed.
		file, _ := c.shellFile(cur.path, 4096)
		if prog := envInterpreter(string(file.Head[:min(len(file.Head), 256)])); prog != "" {
			if why := next(prog, cur.name+" with "+prog, cur.forward); why != "" {
				return nil, why
			}
		}
		for _, m := range versionManagers {
			root, ok := c.shimRoot(m, cur.path, file)
			if !ok {
				continue
			}
			if cur.forward {
				sites = append(sites, shimSite{m, root})
			}
			if check, forward := c.handOver(m, root, cur.name); check {
				skip[filepath.Dir(cur.path)] = true
				what := "the " + cur.name + " that the " + m.name + " shim hands over to (the next one on PATH)"
				if why := next(cur.name, what, cur.forward && forward); why != "" {
					return nil, why
				}
			}
			break
		}
	}
	return sites, ""
}

// envInterpreter returns the program a "#!" line runs through env, found on
// PATH ("#!/usr/bin/env node", "#!/usr/bin/env -S node --flag"); "" for
// none.
func envInterpreter(head string) string {
	line, ok := strings.CutPrefix(head, "#!")
	if !ok {
		return ""
	}
	line, _, _ = strings.Cut(line, "\n")
	f := strings.Fields(line)
	if len(f) < 2 || filepath.Base(f[0]) != "env" {
		return ""
	}
	for _, a := range f[1:] {
		if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
			continue
		}
		if strings.Contains(a, "/") {
			return ""
		}
		return a
	}
	return ""
}

// handOver reports whether to check the next copy and whether to follow
// its selectors. The copy check includes any plausible handoff on
// PATH: volta with VOLTA_BYPASS set at any value (run/mod.rs get_executor:
// var_os().is_some()) or without a default platform
// (tools/user/platform.json; run/node.rs and npm.rs take the system PATH
// then); pyenv, nodenv, rbenv and goenv where <M>_VERSION, or with it unset
// the global version file (<root>/version, "system" when there is none),
// names "system"; asdf and mise where the home's .tool-versions, or mise's
// global config.toml, names "system" anywhere.
func (c *runCtx) handOver(m versionManager, root, command string) (check, forward bool) {
	// read: the file's text; absent when it is not there; a file verify
	// cannot read counts as naming "system".
	read := func(p string) (body string, absent bool) {
		b, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, p, 64<<10)
		if err != nil {
			if isNotExist(err) {
				return "", true
			}
			return "system", false
		}
		return string(b), false
	}
	hasSystem := func(s string) bool {
		return slices.Contains(strings.FieldsFunc(s, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
		}), "system")
	}
	switch m.name {
	case "volta":
		if _, set := c.env["VOLTA_BYPASS"]; set {
			return true, true
		}
		body, absent := read(filepath.Join(root, "tools", "user", "platform.json"))
		check = absent || hasSystem(body)
		return check, check
	case "pyenv", "nodenv", "rbenv", "goenv":
		if v := c.env[m.release]; v != "" {
			check = hasSystem(v)
			return check, check
		}
		// No global version file reads as "", which is "system" too.
		body, _ := read(filepath.Join(root, "version"))
		check = strings.TrimSpace(body) == "" || hasSystem(body)
		return check, check
	case "asdf", "mise":
		body, _ := read(filepath.Join(c.opts.Home, ".tool-versions"))
		check = hasSystem(body)
		global := false
		if m.name == "mise" {
			config, _ := read(filepath.Join(c.xdgConfigDir(), "mise", "config.toml"))
			global = hasSystem(config)
		}
		if check || global {
			// Still check the next copy for any possible handoff. A
			// selector from it applies only if this tool can hand off.
			return true, c.systemSelection(m, root, command, body, global)
		}
	}
	return false, false
}

// systemSelection separates a selection for this command from unrelated
// .tool-versions entries. An installed release selector takes precedence.
// Retain the conservative fallback for unknown plugins and global config.
func (c *runCtx) systemSelection(m versionManager, root, command, body string, global bool) bool {
	plugin := command
	switch command {
	case "go":
		if m.name == "asdf" {
			plugin = "golang"
		}
	case "node", "npm", "npx":
		plugin = "node"
		if m.name == "asdf" {
			plugin = "nodejs"
		}
	case "python3", "pip", "pip3":
		plugin = "python"
	case "gem", "bundle", "bundler":
		plugin = "ruby"
	case "cargo", "rustup":
		plugin = "rust"
	}
	selector := asciiUpper(m.name + "_" + plugin + "_VERSION")
	if slices.Contains(c.followFor(m, root), selector) {
		return false
	}
	if global {
		return true
	}
	for _, line := range strings.Split(body, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[0] == plugin {
			return slices.Contains(fields[1:], "system")
		}
	}
	return true
}

// xdgConfigDir is the session's XDG config directory: XDG_CONFIG_HOME where
// it is a clean absolute path, else ~/.config.
func (c *runCtx) xdgConfigDir() string {
	if x := probe.CleanAbsEnv(c.env["XDG_CONFIG_HOME"]); x != "" {
		return x
	}
	return filepath.Join(c.opts.Home, ".config")
}

// pathVouched reports whether PATH leads the shell to the copies verify
// asks (decisions 66 and 67): no entry the shell resolves from the working
// directory or through "..", no tool verify did not ask for that reason,
// and, for each program the covered tools start by name, the copy the shell
// would run is not in a project directory.
func (c *runCtx) pathVouched() bool {
	if c.cwdPath || len(c.d66) > 0 {
		return false
	}
	for _, prog := range pathPrograms {
		i, p, f := c.shellHit(prog, nil)
		if i < 0 {
			continue
		}
		if p == "" || c.pathEntries[i].project || c.omittedChildDirs[c.pathEntries[i].clean] || c.projectDir(filepath.Dir(f.Path)) {
			return false
		}
	}
	return true
}

// d66Rows are the rows a tool's check emits when findTool returns false.
// They can differ from the gate rows of an installed tool.
func d66Rows(tool string) []string {
	switch tool {
	case "uv":
		return []string{"uv"}
	case "bundle":
		return append(slices.Clone(bundlerRows), "bundler local config override")
	case "python3":
		return []string{"pip source-build blocking", "pip native age gate"}
	case "deno":
		return []string{"deno publish-age gate"}
	case "mvn":
		return []string{"maven"}
	case "gradle":
		return []string{"gradle HTTPS-only repos"}
	case "dotnet":
		return []string{"nuget config read by dotnet"}
	}
	return toolRows[tool]
}

// gradeShellCopies makes the rows of each tool verify did not ask, for
// decision 66, GAP with the reason.
func (c *runCtx) gradeShellCopies() {
	for i, row := range c.report.Rows {
		for tool, detail := range c.d66 {
			if row.Status == StatusNA && slices.Contains(d66Rows(tool), row.Protection) {
				c.report.Rows[i] = Row{Status: StatusGAP, Evidence: EvidencePresent, Protection: row.Protection, Detail: sanitizeText(detail)}
				c.report.meta[i] = rowMeta{class: ClassConfig}
			}
		}
	}
}

// childPath is the PATH the tools verify asks are given (decision 67): each
// of the session's own directories (session, project ones already taken
// out) that is there, whoever else could write it, then the trusted fixed
// search directories (rel, host aligned) not among them.
func (c *runCtx) childPath(session, rel, host []string) []string {
	// A helper in an otherwise ordinary bin directory can itself be a
	// symlink into the project. Keep that directory out of child PATH.
	c.omittedChildDirs = map[string]bool{}
	unsafe := func(d string) bool {
		for _, name := range pathPrograms {
			if f, ok := c.shellFile(filepath.Join(d, name), 0); ok && f.Exec && c.projectDir(filepath.Dir(f.Path)) {
				c.omittedChildDirs[d] = true
				return true
			}
		}
		return false
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range session {
		if f, ok := c.shellFile(d, 0); ok && f.Info.IsDir() && !strings.Contains(f.HostPath, ":") && !unsafe(d) {
			out = append(out, f.HostPath)
			seen[d] = true
		}
	}
	for i, d := range rel {
		if !seen[d] && !unsafe(d) {
			out = append(out, host[i])
		}
	}
	if len(out) == 0 {
		// Do not let the generic environment builder restore its default
		// directories after we have deliberately excluded them.
		return []string{"/dev/null"}
	}
	return out
}

// notProject is dirs without the project directories.
func (c *runCtx) notProject(dirs []string) []string {
	return slices.DeleteFunc(dirs, c.projectDir)
}
