package verify

import (
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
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
	here    bool // Windows: the working folder, see looksHereFirst
	one     bool // Windows: not every shell takes this entry, see probe.OneShell
}

const (
	fromProject = "from a project directory"
	fromHere    = fromProject + " (the Command Prompt, which also runs each .cmd file, looks in the folder you are in before PATH)"
	// fromWindows, with the path after it: in WSL, see probe.CopyOfWindows.
	fromWindows = "of Windows, "
)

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
	if c.looksHereFirst() && wd != "" {
		c.pathEntries = append(c.pathEntries, c.hereEntry(wd, raw))
		_, err := c.shellLook(wd, 0)
		c.farHere = probe.Unseen(wd, err)
		c.cwdPath = c.farHere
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
			if goosWindows {
				// The shell can find a program there. Windows also takes a dot
				// from the end of a name that sch refuses.
				_, err := c.shellLook(cl, 0)
				c.cwdPath = c.cwdPath || probe.Unseen(cl, err)
			}
			one := goosWindows && strings.HasSuffix(e, probe.OneShell)
			c.pathEntries = append(c.pathEntries, pathEntry{dir: cl, clean: cl, project: c.projectDir(cl), one: one})
		}
	}
}

func hasDotDotEntry(p string) bool {
	return slices.Contains(strings.Split(p, "/"), "..")
}

// within reports whether p is strictly below dir (both clean).
func within(p, dir string) bool {
	if goosWindows {
		p, dir = asciiLower(p), asciiLower(dir)
	}
	return dir != "" && strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

func (c *runCtx) projectDir(dir string) bool {
	return c.projects.Contains(dir)
}

// shellHit returns the index of the first PATH entry where the shell would
// find name (an executable regular file), skipping the entries that are
// skip (a shim's own directory, which its manager takes off PATH), the
// file's path, and what is there; -1 when the shell would find none. An
// entry whose directory is not known (an empty or relative entry with no
// working directory) is taken as holding it.
func (c *runCtx) shellHit(name string, skip map[string]bool) (int, string, trust.Peeked) {
	return c.shellHitFrom(0, name, skip)
}

func (c *runCtx) shellHitFrom(first int, name string, skip map[string]bool) (int, string, trust.Peeked) {
	for i, e := range c.pathEntries {
		if i < first || skip[e.clean] {
			continue
		}
		if e.dir == "" {
			return i, "", trust.Peeked{}
		}
		p := strings.TrimSuffix(e.dir, "/") + "/" + name
		if e.here && e.project {
			if p, f, ok := c.startsHere(p); ok {
				return i, p, f
			}
			continue
		}
		for _, p := range probe.ProgramFiles(p) {
			f, err := c.shellLook(p, 0)
			if err == nil && f.Exec {
				return i, p, f
			}
			if probe.Unseen(p, err) {
				c.cwdPath = true // the shell starts it, and what follows is about another
			}
		}
	}
	return -1, "", trust.Peeked{}
}

// copyGap is why verify cannot ask the copy the shell would run from entry
// i (file p, found as f): "" when it can, with that copy's virtual and host
// paths. Decision 67: only a project directory stops it, not who else could
// write the directory or the file.
func (c *runCtx) copyGap(i int, p string, f trust.Peeked) (why, virt, bin string) {
	if e := c.pathEntries[i]; e.here && e.project {
		return fromHere, "", ""
	} else if e.project || c.projectDir(filepath.Dir(f.Path)) {
		return fromProject, "", ""
	}
	// Only the Command Prompt looks first in the folder you are in, and a shell that
	// passes over one entry can pass over the next too.
	for j := i; j >= 0 && (c.pathEntries[j].here || c.pathEntries[j].one); {
		var other string
		var o trust.Peeked
		if j, other, o = c.shellHitFrom(j+1, probe.ProgramName(p), nil); other == "" || o.Info.Dev == f.Info.Dev && o.Info.Ino == f.Info.Ino {
			continue
		}
		if c.pathEntries[i].here {
			return "from the folder you are in at the Command Prompt, but " + trust.Quote(other) + " in PowerShell", "", ""
		}
		return "from " + trust.Quote(p) + ", or from " + trust.Quote(other) + " in a shell that passes over the first folder. PATH does not have that folder in the plain form: it is in quotes, has a space before or after it, or \\\\?\\ in front", "", ""
	}
	if h, ok := c.shellFile(p, probe.HeadOfScript); ok && probe.CopyOfWindows(c.opts.Resolver, h) {
		return fromWindows + trust.Quote(p), "", ""
	}
	return "", p, c.runPath(p, f)
}

// shellFile is what the shell would find at p, an absolute path, followed
// as the kernel follows it whoever owns each step, with up to n bytes from
// the start of the file (decision 67). Never on root's side: root's rules
// judge every file with the strict trust policy.
func (c *runCtx) shellFile(p string, n int) (trust.Peeked, bool) {
	f, err := c.shellLook(p, n)
	return f, err == nil
}

func (c *runCtx) shellLook(p string, n int) (trust.Peeked, error) {
	if c.isRoot || c.opts.Resolver == nil {
		return trust.Peeked{}, unix.ENOENT
	}
	return c.opts.Resolver.Peek(p, n)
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
	if where == fromProject || where == fromHere {
		return "the shell would run " + what + " " + where + "; verify does not run project code (decision 66)"
	}
	if strings.HasPrefix(where, fromWindows) {
		return "the shell would run " + what + " " + where + ", which reads the settings of Windows and not those of this distribution. Only the sch of Windows, run in Windows, can protect and check it. Or install " + what + " in this distribution"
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
		name, path        string
		forward, selected bool
	}
	queue := []program{{tool, virt, true, true}}
	seen := map[string]bool{virt: true}
	skip := map[string]bool{}
	var sites []shimSite
	next := func(name, what string, forward, selected bool) string {
		i, path, file := c.shellHit(name, skip)
		if i < 0 {
			// An interpreter or the next copy behind a shim can also
			// come from the fixed directories appended to child PATH.
			for _, dir := range c.searchPath {
				if skip[dir] {
					continue
				}
				candidate, f := "", trust.Peeked{}
				for _, p := range probe.ProgramFiles(filepath.Join(dir, name)) {
					if found, ok := c.shellFile(p, 0); ok && found.Exec {
						candidate, f = p, found
						break
					}
				}
				if candidate == "" {
					continue
				}
				if c.projectDir(filepath.Dir(f.Path)) {
					return d66Detail(what, "from a project directory")
				}
				if c.omittedChildDirs[dir] {
					return d66Detail(what, "from a directory excluded from the child PATH")
				}
				path = candidate
				break
			}
			if path == "" {
				return ""
			}
		} else {
			if path == "" {
				return d66Detail(what, whereUnknown)
			}
			if why, _, _ := c.copyGap(i, path, file); why != "" {
				return d66Detail(what, why)
			}
			if c.omittedChildDirs[c.pathEntries[i].clean] {
				return d66Detail(what, "from a directory excluded from the child PATH")
			}
		}
		if !seen[path] {
			seen[path] = true
			queue = append(queue, program{name, path, forward, selected})
		}
		return ""
	}
	for len(queue) != 0 {
		cur := queue[0]
		queue = queue[1:]
		// One user-side lookup supplies the resolved path, interpreter
		// and bounded script body for all managers. Release directories
		// still have to pass the separate checks in installed.
		file, ok := c.shellFile(cur.path, 4096)
		if !ok || !file.Exec || file.Head == nil {
			return nil, d66Detail(cur.name, "with an unconfirmed program header")
		}
		// A long Poetry launcher names /bin/sh on its first line. Check
		// the actual interpreter for the same project boundary as a
		// direct shebang, even though Poetry is never executed.
		if cur.name == "poetry" {
			if py := poetryInterpreter(string(file.Head)); py != "" {
				f, ok := c.shellFile(py, 0)
				if c.projectDir(filepath.Dir(py)) || (ok && (!pythonPath(f.Path) || c.projectDir(filepath.Dir(f.Path)))) {
					return nil, d66Detail("Poetry with a Python interpreter", "from a project directory")
				}
			}
		}
		prog, parsed := c.projects.Interpreter(string(file.Head[:min(len(file.Head), 256)]), c.interpreterHead)
		if !parsed {
			return nil, d66Detail(cur.name, "with an unconfirmed interpreter")
		}
		if goosWindows && prog == "" {
			prog = c.batchProgram(cur.path, string(file.Head))
		}
		if prog != "" {
			if why := next(prog, cur.name+" with "+prog, cur.forward, false); why != "" {
				return nil, why
			}
		}
		// Record the same-command handoff while we have its resolved
		// path. The first executable may instead be a version manager.
		if tool == "yarn" && cur.name == tool && cur.forward && isCorepack(file) {
			c.yarnCorepack = true
		}
		for _, m := range versionManagers {
			root, ok := c.shimRoot(m, cur.path, file)
			if !ok {
				continue
			}
			if cur.forward {
				sites = append(sites, shimSite{m, root})
			}
			if check, forward, explicit := c.handOver(m, root, cur.name); check {
				skip[filepath.Dir(cur.path)] = true
				what := "the " + cur.name + " that the " + m.name + " shim hands over to (the next one on PATH)"
				if why := next(cur.name, what, cur.forward && forward, cur.selected && explicit); why != "" {
					return nil, why
				}
			}
			break
		}
	}
	return sites, ""
}

// handOver separates inspection, selector forwarding and explicit selection.
// Only the last can establish which version a project pin selects. The
// copy check includes any plausible handoff on
// PATH: volta with VOLTA_BYPASS set at any value (run/mod.rs get_executor:
// var_os().is_some()) or without a default platform
// (tools/user/platform.json; run/node.rs and npm.rs take the system PATH
// then); pyenv, nodenv, rbenv and goenv where <M>_VERSION, or with it unset
// the global version file (<root>/version, "system" when there is none),
// names "system"; asdf and mise where the home's .tool-versions, or mise's
// global config.toml, names "system" anywhere.
func (c *runCtx) handOver(m versionManager, root, command string) (check, forward, explicit bool) {
	// read: the file's text; absent when it is not there; a file verify
	// cannot read counts as naming "system".
	read := func(p string) (body string, absent, readable bool) {
		b, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, p, 64<<10)
		if err != nil {
			if isNotExist(err) {
				return "", true, false
			}
			return "system", false, false
		}
		return string(b), false, true
	}
	hasSystem := func(s string) bool {
		return slices.Contains(strings.FieldsFunc(s, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.')
		}), "system")
	}
	switch m.name {
	case "volta":
		if _, set := c.env["VOLTA_BYPASS"]; set {
			return true, true, true
		}
		body, absent, _ := read(filepath.Join(root, "tools", "user", "platform.json"))
		check = absent || hasSystem(body)
		return check, check, false
	case "pyenv", "nodenv", "rbenv", "goenv":
		if v := c.env[m.release]; v != "" {
			check = hasSystem(v)
			return check, check, v == "system"
		}
		// No global version file reads as "", which is "system" too.
		body, _, readable := read(filepath.Join(root, "version"))
		check = strings.TrimSpace(body) == "" || hasSystem(body)
		return check, check, readable && strings.TrimSpace(body) == "system"
	case "asdf", "mise":
		body, _, _ := read(filepath.Join(c.opts.Home, ".tool-versions"))
		check = hasSystem(body)
		global := false
		if m.name == "mise" {
			config, _, _ := read(filepath.Join(c.xdgConfigDir(), "mise", "config.toml"))
			global = hasSystem(config)
		}
		if check || global {
			// Still check the next copy for any possible handoff. A
			// selector from it applies only if this tool can hand off.
			forward, explicit = c.systemSelection(m, root, command, body, global)
			return true, forward, explicit
		}
	}
	return false, false, false
}

// systemSelection separates a selection for this command from unrelated
// .tool-versions entries. An installed release selector takes precedence.
// Retain the conservative fallback for unknown plugins and global config.
func (c *runCtx) systemSelection(m versionManager, root, command, body string, global bool) (forward, explicit bool) {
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
		return false, false
	}
	if global {
		return true, false
	}
	for _, line := range strings.Split(body, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[0] == plugin {
			return slices.Contains(fields[1:], "system"), c.env[selector] == "" && len(fields) == 2 && fields[1] == "system"
		}
	}
	return true, false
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
	if c.cwdPath {
		return false
	}
	for _, why := range c.d66 {
		if !strings.Contains(why, " "+fromWindows) { // that is about its own tool alone
			return false
		}
	}
	for _, prog := range probe.PathPrograms() {
		// A shell that passes over an entry, or does not look first in the folder you
		// are in, takes the next copy.
		for i, more := 0, true; more; i++ {
			var p string
			var f trust.Peeked
			if i, p, f = c.shellHitFrom(i, prog, nil); i < 0 {
				break
			}
			if p == "" || c.pathEntries[i].project || c.omittedChildDirs[c.pathEntries[i].clean] || c.projectDir(filepath.Dir(f.Path)) {
				return false
			}
			more = c.pathEntries[i].one || c.pathEntries[i].here
		}
	}
	return !c.cwdPath
}

// d66Rows are the rows a tool's check emits when findTool returns false.
// They can differ from the gate rows of an installed tool.
func d66Rows(tool string) []string {
	switch tool {
	case "uv":
		return []string{"uv"}
	case "bundle":
		return bundlerRows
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

func (c *runCtx) interpreterHead(path string) (string, bool) {
	f, ok := c.shellFile(path, 256)
	return string(f.Head), ok && f.Head != nil
}

// childPath is the PATH the tools verify asks are given (decision 67): each
// of the session's own directories (session, project ones already taken
// out) that is there, whoever else could write it, then the trusted fixed
// search directories (rel, host aligned) not among them.
func (c *runCtx) childPath(session, rel, host []string) []string {
	// A helper in an otherwise ordinary bin directory can itself be a
	// symlink into the project. Keep that directory out of child PATH.
	c.omittedChildDirs = c.projects.UnsafeChildDirs(probe.MergeUniqueDirs(session, rel), c.interpreterHead)
	var out []string
	seen := map[string]bool{}
	for _, d := range session {
		f, ok := c.shellFile(d, 0)
		if !ok || !f.Info.IsDir() || probe.SplitsPath(f.HostPath) {
			c.omittedChildDirs[d] = true
		}
		if !c.omittedChildDirs[d] {
			out = append(out, f.HostPath)
			seen[d] = true
		}
	}
	for i, d := range rel {
		if !seen[d] && !c.omittedChildDirs[d] {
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
