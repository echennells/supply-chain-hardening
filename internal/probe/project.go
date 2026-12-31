//go:build linux || darwin || windows

package probe

import (
	"errors"
	"io"
	"io/fs"
	filepath "path"
	"slices"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// ProjectPaths identifies checkout directories for non-root discovery
// and verification. This is an exclusion in addition to any ownership
// checks the caller requires. It cannot establish trust.
type ProjectPaths struct {
	r            *trust.Resolver
	home         string
	PhysicalHome string
	WorkDir      string
	SearchFrom   string // where tools begin to look for a project's settings
	projectSeen  map[string]bool
}

// NewProjectPaths resolves aliases for the HOME boundary and the
// working directory, which Getwd may have preserved from PWD.
func NewProjectPaths(r *trust.Resolver, home, wd string) *ProjectPaths {
	p := &ProjectPaths{r: r, home: home, WorkDir: wd}
	if f, err := p.location(wd); err == nil && f.Info.IsDir() {
		p.WorkDir = f.Path
	}
	if f, err := p.location(home); err == nil && f.Info.IsDir() {
		p.PhysicalHome = f.Path
	}
	// Windows keeps the way in which a folder was entered, and npm, pnpm, uv,
	// cargo and Bundler look in the folders above a link to it (MEASURED).
	if p.SearchFrom = p.WorkDir; onWindows {
		p.SearchFrom = wd
	}
	return p
}

// AtHome reports whether dir is the home folder, whose settings are the person's
// own and no project's. SearchFrom has the names of the folders on Windows as
// somebody typed them: in small letters, short, or by way of a link.
func (c *ProjectPaths) AtHome(dir string) bool {
	if dir == c.home || dir == c.PhysicalHome {
		return true
	}
	f, err := c.location(dir)
	return onWindows && err == nil && f.Path == c.PhysicalHome
}

// location follows aliases to exclude checkout paths. Never read bytes or
// use these results to grant permission to execute a program.
func (c *ProjectPaths) location(path string) (trust.Peeked, error) {
	return c.r.Peek(path, 0)
}

// ErrNotRead is a file that is there and cannot be read, or not all of it.
var ErrNotRead = errors.New("cannot be read")

// Content is what a settings file holds, nil when there is none. It judges
// nobody who could have written the file: use it for text that verify
// compares, never for one that it believes.
func Content(r *trust.Resolver, path string, most int) ([]byte, error) {
	p, err := r.Peek(path, most+1)
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR):
		return nil, nil
	case err != nil || p.Head == nil || len(p.Head) > most:
		return nil, ErrNotRead
	}
	return p.Head, nil
}

// vcsMarkers are the names a version-control checkout keeps at its top (CVS
// in every directory of one).
var vcsMarkers = []string{".git", ".hg", ".svn", ".bzr", "_darcs", ".jj", ".pijul", ".fslckout", "_FOSSIL_", "CVS"}

// PathPrograms are programs the covered tools, and the helpers the vouched
// list takes, start by name, so the shell finds them on PATH too: git (git
// dependencies, for every tool), ssh (git's default transport), sh and bash
// (scripts, and the version managers' shims), node (npm, pnpm and Yarn, and
// the scripts they run), php (Composer), ruby (Bundler), python (Poetry,
// uv), and mktemp, cat and rm (VS Code's askpass.sh). PATH is vouched only
// when, for each, the copy the shell would run is not in a project
// directory.
func PathPrograms() []string {
	return []string{"bash", "cat", "git", "mktemp", "node", "php", "python", "rm", "ruby", "sh", "ssh"}
}

// toolRoots are directories that are git clones by design and hold tools on
// PATH, so a ".git" there marks no project: the version managers installed
// by cloning (pyenv, nodenv, rbenv, goenv, asdf before 0.16, nvm, jenv,
// plenv) at their default homes, and Homebrew's repository where it is also
// the prefix (/opt/homebrew on Apple silicon; old Linuxbrew at
// ~/.linuxbrew and /home/linuxbrew/.linuxbrew).
func (c *ProjectPaths) toolRoots() []string {
	roots := []string{"/opt/homebrew", "/home/linuxbrew/.linuxbrew"}
	for i, h := range []string{c.home, c.PhysicalHome} {
		if !strings.HasPrefix(h, "/") || i == 1 && h == c.home {
			continue
		}
		for _, d := range []string{".pyenv", ".nodenv", ".rbenv", ".goenv", ".asdf", ".nvm", ".config/nvm", ".jenv", ".plenv", ".linuxbrew"} {
			roots = append(roots, filepath.Join(h, d))
		}
	}
	return roots
}

// Contains reports whether d, a clean absolute directory, is a project
// directory (decisions 66 and 67): inside the working directory's tree, or
// below a version-control marker. A node_modules in neither (a tool's own,
// as pnpm/action-setup's ~/setup-pnpm) is none.
func (c *ProjectPaths) Contains(d string) bool {
	if c == nil || c.r == nil {
		return true
	}
	if v, ok := c.projectSeen[d]; ok {
		return v
	}
	v := c.inWorkTree(d) || c.belowMarker(d)
	// A PATH entry can be an alias for a directory in the checkout.
	if f, err := c.location(d); !v && err == nil && f.Path != d {
		v = c.inWorkTree(f.Path) || c.belowMarker(f.Path)
	}
	if c.projectSeen == nil {
		c.projectSeen = map[string]bool{}
	}
	c.projectSeen[d] = v
	return v
}

// Apply the same HOME exception to the physical path as to the login name.
func (c *ProjectPaths) homeAncestor(d string) bool {
	return d == c.home || within(c.home, d) || d == c.PhysicalHome || within(c.PhysicalHome, d)
}

// inWorkTree reports whether d is the working directory or below it. A
// working directory that is "/", HOME or one of HOME's parents makes no
// tree (it would hold every directory, or every per-user one), and a
// directory only root can change is no checkout the user made, unless it is
// under node_modules (what a checkout's install put there, as root or not).
func (c *ProjectPaths) inWorkTree(d string) bool {
	wd := filepath.Clean(c.WorkDir)
	if c.WorkDir == "" || !strings.HasPrefix(wd, "/") || wd == "/" || c.homeAncestor(wd) {
		return false
	}
	if d != wd && !within(d, wd) {
		return false
	}
	if slices.Contains(strings.Split(d, "/"), "node_modules") {
		return true
	}
	return !SystemDir(c.r, d)
}

// SystemDir reports whether d is a directory of the system: only root can change
// it, and on Windows it is one of Windows or of the programs for all accounts.
func SystemDir(r *trust.Resolver, d string) bool {
	h, err := r.OpenDir(d, trust.Root())
	if err != nil {
		return false
	}
	defer h.Close()
	return ofSystem(h)
}

// within reports whether p is strictly below dir (both clean).
func within(p, dir string) bool {
	return dir != "" && strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// belowMarker reports whether d, or a directory above it, holds a
// version-control marker, other than HOME or a directory above it (a
// versioned home) and the tool roots.
func (c *ProjectPaths) belowMarker(d string) bool {
	roots := c.toolRoots()
	for a := d; a != "/" && a != "."; a = filepath.Dir(a) {
		if !c.hasMarker(a) {
			continue
		}
		return !(c.homeAncestor(a) || slices.Contains(roots, a))
	}
	return false
}

func (c *ProjectPaths) hasMarker(dir string) bool {
	for _, m := range vcsMarkers {
		if _, _, err := c.r.Look(dir + "/" + m); err == nil {
			return true
		}
	}
	return false
}

// EnvInterpreter recognizes the common env and env -S shebangs.
// A non-env script needs no PATH interpreter. Withhold a query when
// parsing would require interpreting quoting, options or assignments.
func EnvInterpreter(head string) (string, bool) {
	line, ok := strings.CutPrefix(head, "#!")
	if !ok {
		return "", true
	}
	line, _, _ = strings.Cut(line, "\n")
	f := strings.Fields(line)
	if len(f) < 2 || filepath.Base(f[0]) != "env" {
		return "", true
	}
	args := f[1:]
	if args[0] == "-S" {
		args = args[1:]
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") || strings.ContainsAny(args[0], "/='\"\\$") {
		return "", false
	}
	return args[0], true
}

// Interpreter checks direct shebang paths, including the env launcher itself,
// before returning any interpreter name that still needs a PATH lookup.
// A direct path is unaffected by filtering the child's PATH. Use the caller's
// existing read policy for every link in a chain of interpreter scripts.
func (c *ProjectPaths) Interpreter(head string, header func(string) (string, bool)) (string, bool) {
	return c.interpreter(head, header, false)
}

// LaunchInterpreter requires every interpreter to exist during an explicit
// launch. Discovery can keep looking for other tools when one is missing.
func (c *ProjectPaths) LaunchInterpreter(head string, header func(string) (string, bool)) (string, bool) {
	return c.interpreter(head, header, true)
}

func (c *ProjectPaths) interpreter(head string, header func(string) (string, bool), required bool) (string, bool) {
	for depth := 0; strings.HasPrefix(head, "#!"); depth++ {
		line, _, ended := strings.Cut(head[2:], "\n")
		if depth >= 8 || (!ended && len(head) >= 256) {
			return "", false
		}
		trimmed := strings.TrimLeft(line, " \t")
		path := trimmed
		if i := strings.IndexAny(path, " \t"); i >= 0 {
			path = path[:i]
		}
		if !isCleanAbsPath(path) || c.Contains(filepath.Dir(path)) {
			return "", false
		}
		f, err := c.location(path)
		if err != nil {
			// A missing interpreter cannot start a program here. PATH
			// fallbacks are checked separately even if this copy fails.
			if !required && errors.Is(err, fs.ErrNotExist) {
				return EnvInterpreter(head)
			}
			return "", false
		}
		if c.Contains(filepath.Dir(f.Path)) {
			return "", false
		}
		next, ok := header(path)
		if !ok || len(next) == 0 && f.Info.Size > 0 {
			return "", false
		}
		if filepath.Base(path) == "env" || filepath.Base(f.Path) == "env" {
			if strings.HasPrefix(next, "#!") {
				return "", false
			}
			return EnvInterpreter("#!/usr/bin/env" + trimmed[len(path):])
		}
		head = next
	}
	return "", true
}

// UnsafeChildDirs follows helper and interpreter names through all
// potential child directories. A shim can skip a directory and execvp
// can continue after a script's interpreter is missing. Check every
// reachable copy, even when the first one looks usable. The caller
// supplies the header reader appropriate to its trust policy.
func (c *ProjectPaths) UnsafeChildDirs(dirs []string, header func(string) (string, bool)) map[string]bool {
	bad := make(map[string]bool)
	pending := append(PathPrograms(), "python3")
	seen := make(map[string]bool)
	check := func(name string, tool bool) {
		for _, dir := range dirs {
			// An installed tool can still be invoked by its absolute
			// path after its directory is omitted from child PATH.
			if c.Contains(dir) {
				continue
			}
			for _, path := range programFiles(filepath.Join(dir, name)) {
				f, err := c.location(path)
				if err != nil || !f.Exec {
					continue
				}
				if c.Contains(filepath.Dir(f.Path)) {
					bad[dir] = true
					continue
				}
				head, ok := header(path)
				if !ok {
					// An unrelated tool which failed discovery's ownership
					// check must not hide this directory's installed helpers.
					if !tool {
						bad[dir] = true
					}
					continue
				}
				interp, ok := c.Interpreter(head, header)
				if !ok {
					bad[dir] = true
				} else if interp != "" && !seen[interp] {
					pending = append(pending, interp)
				}
			}
		}
	}
	for _, dir := range dirs {
		if c.Contains(dir) {
			bad[dir] = true
		}
	}
	// A version manager can hand off to another copy by name.
	for _, name := range []string{"npm", "pnpm", "yarn", "bun", "composer", "poetry", "bundle", "go", "uv"} {
		check(name, true)
	}
	for len(pending) != 0 {
		name := pending[0]
		pending = pending[1:]
		if !seen[name] {
			seen[name] = true
			check(name, false)
		}
	}
	return bad
}

func scriptHead(h *trust.Handle) (string, bool) {
	var head [256]byte
	n, err := h.File().ReadAt(head[:], 0)
	return string(head[:n]), err == nil || err == io.EOF
}

func (search *toolSearch) trustedHead(path string) (string, bool) {
	h, err := search.r.OpenFile(path, search.pol)
	if err != nil {
		name := programName(path)
		if search.untrusted[name] == nil {
			search.untrusted[name] = make(map[string]bool)
		}
		search.untrusted[name][filepath.Dir(path)] = true
		return "", false
	}
	defer h.Close()
	return scriptHead(h)
}

// Also cover direct candidates outside PATH. Do not assume the first
// match will start successfully.
func (search *toolSearch) interpreterOK(h *trust.Handle, dirs []string, depth int, checked map[string]bool) bool {
	head, read := scriptHead(h)
	name, ok := search.projects.Interpreter(head, search.trustedHead)
	if !read || !ok || depth > 8 {
		return false
	}
	if name == "" {
		return true
	}
	// Multiple aliases can reach the same helper. Resolve a name once
	// per query and reject a cycle while its check is still in progress.
	if safe, seen := checked[name]; seen {
		return safe
	}
	checked[name] = false
	found := false
	for _, dir := range dirs {
		for _, path := range programFiles(filepath.Join(dir, name)) {
			f, err := search.projects.location(path)
			if err != nil || !f.Exec {
				continue
			}
			next, err := search.r.OpenFile(path, search.pol)
			if err != nil {
				return false
			}
			safe := !search.projects.Contains(filepath.Dir(next.Path())) && search.interpreterOK(next, dirs, depth+1, checked)
			next.Close()
			if !safe {
				return false
			}
			found = true
		}
	}
	checked[name] = found
	return found
}
