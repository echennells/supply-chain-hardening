//go:build linux || darwin || windows

package verify

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Ask the selected interpreter which folders it searches. Its own site module
// names them, as when Python starts, because Debian, Fedora and SUSE have
// changed it. It finds no start file (.pth, or .start since Python 3.15), as
// every folder looks empty to it. The one sitecustomize that runs here is
// Homebrew's, whose text is then the argument: the one that sch has checked,
// not the file, which can change in between.
const pythonLayoutQuery = `import json, os, site, sys
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
lib, exe = sys.path[:], sys.executable
os.listdir = os.scandir = lambda *_: []
site.ENABLE_USER_SITE = "PYTHONNOUSERSITE" not in os.environ
site.addsitepackages(site.addusersitepackages(site.venv(set(lib))))
for start in sys.argv[1:]:
    exec(start, {})
print(json.dumps(dict(exe=exe, prefix=sys.prefix, lib=lib, sites=sys.path[len(lib):], user=site.ENABLE_USER_SITE, builtin=sys.builtin_module_names)))`

type pythonLayout struct {
	Exe, Prefix string
	Lib, Sites  []string // in the order of Python's search path
	User        bool     // Python also looks for a usercustomize
	Builtin     []string // the modules in the program itself
}

// fromNative writes the folders as sch does. It is always true.
func (l *pythonLayout) fromNative() bool {
	l.Exe, l.Prefix = unix.FromNative(l.Exe), unix.FromNative(l.Prefix)
	for _, dirs := range [][]string{l.Lib, l.Sites} {
		for i, d := range dirs {
			dirs[i] = unix.FromNative(d)
		}
	}
	return true
}

// Start pip as python3 -m pip does, with the folders that sch has looked at
// and without Python's start files. Its arguments: the prefix, where pip looks
// for the pip.conf of an environment, the folders, "pip" and those for pip.
const pipQuery = `import runpy, site, sys
pip = sys.argv.index("pip")
if sys.prefix != sys.argv[1]:
    sys.prefix = sys.exec_prefix = sys.argv[1]
sys.path += sys.argv[2:pip]
sys.argv = sys.argv[pip:]
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"): # pip prints its folder, whose name may have no place in the code page
    sys.stdout.reconfigure(errors="backslashreplace")
site.getusersitepackages() # sets USER_SITE, which pip 9 of AlmaLinux 8 needs
runpy.run_module("pip", run_name="__main__", alter_sys=True)`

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
	if goosWindows {
		return c.kindOnWindows(filepath.Join(dir, name))
	}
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
	if goosWindows {
		return c.fileOnWindows(path, limit)
	}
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
// 3.11–3.14, 2026-12-22). CPython also reads the environment's home setting
// while initializing its search path, even with -S. Check the selected and
// resolved paths first, and any other interpreter that a launcher reports.
func (c *runCtx) pythonPathOverride(exe string) bool {
	f, err := c.opts.Resolver.LookForChild(exe)
	if err != nil || !f.Exec || !pythonPath(exe) || !pythonPath(f.Path) {
		return true
	}
	for _, at := range []string{exe, f.Path} {
		bin := filepath.Dir(at)
		if c.pythonEntry(bin, filepath.Base(at)+"._pth") != safefs.Missing || c.pthOnWindows(bin) || c.pythonEntry(bin, "pyvenv.cfg") != safefs.Missing {
			return true
		}
		cfg, missing := c.pythonSiteFile(filepath.Join(filepath.Dir(bin), "pyvenv.cfg"), 16384)
		if _, _, ok := pythonVenvConfig(cfg); !ok && !missing {
			return true
		}
	}
	return false
}

// homePython looks at the folder that the record of an environment names as the
// home of its Python. That one's library runs even with -S, so this is known
// before the first question. Python up to 3.10 follows a link to its program
// first, so the record there counts too. unclear: the folder has no full path on
// this machine: Python would start at the working directory, or at a network share.
func (c *runCtx) homePython(py string) (project, unclear bool) {
	at := []string{py}
	if f, err := c.opts.Resolver.LookForChild(py); err == nil && !samePath(f.Path, py) {
		at = append(at, f.Path)
	}
	for _, p := range at {
		cfg, _ := c.pythonSiteFile(filepath.Join(filepath.Dir(filepath.Dir(p)), "pyvenv.cfg"), 16384)
		for _, line := range strings.Split(strings.ReplaceAll(string(cfg), "\r", "\n"), "\n") {
			key, home, _ := strings.Cut(line, "=")
			if asciiLower(pyStrip(key)) != "home" {
				continue
			}
			home = filepath.Clean(unix.FromNative(pyStrip(home)))
			if !pythonPath(home) {
				unclear = true
			} else if c.projectDir(home) {
				return true, false
			}
		}
	}
	return false, unclear
}

// Start files that change neither pip nor its settings, by their content: the
// apport hook of Debian and Ubuntu, the abrt hook of Fedora, and the lines that
// setuptools and virtualenv write into a .pth file.
const aptSitecustomize = `# install the apport exception handler if available
try:
    import apport_python_hook
except ImportError:
    pass
else:
    apport_python_hook.install()`

// brewTexts are the texts that Homebrew's Python 3.10 and later have had for
// their sitecustomize.py, which changes the folders and the prefix: SHA-256,
// without the folders and version numbers in them (isBrewText). COMPUTED
// 2026-12-30 from every month of the formulas since 2022, and the same for the
// files in the packages of 3.10 to 3.14. A text that is not here is a start file
// like any other: sch does not run it, and names it.
var brewTexts = []string{
	"1df41b362b1dfd4efa1befeec0976f7e2d6d2c7a62c330404510cbe31aa6c426", // October 2021
	"eb27d96840e355b6b62e9375c0c0f2437a06ca7762a6ff1f67a4ef16177c3564", // October 2022
	"7a6874eec7fb0d8807377be933250bb18fcef6e81d0b27ae7754bea16e89c8d4", // December 2022
	"2c1b744f188665981e673258caf34661716222618725ea9521910f34e4bcc7bf", // December 2022
	"e7d8bbf361399306ab338ed981eddaa4d6ccffec6cac0c089d611b39d2cbdb55", // January 2023, 3.10
	"debd1592e705e7f5ff620b0376d72956c3a499fd34fc8c0cbeca1d1d53f93033", // January 2023, 3.11
	"66beb808e0a17539b25ff127d2d9741f1d2ae11b260bf0b7c97652715ebd0cc4", // June 2023, 3.10 until today
	"04a9e98b96b18586503be07ec09552d404a96b2a5a791d16bed7c67dac26665d", // June 2023, 3.11 until today
	"a390d4b991e7f273e979074de4e7bbd39a125ba8ec4188cbc5b9dc7976a4e859", // April 2025
	"0a8c8e60949f97cc8ffe0d9be40f10ec6308a6748617f5d1aa6631b0004ca357", // October 2025
	"57f55135ed5e9728e098130744e9802569556e6c27df577ab0a0ceb8d9c86740", // October 2026, 3.12 and later
}

// What differs between two installations: a version number, and the folders,
// each at the start of a string. Neither can end the string or add code.
var (
	brewTuple   = regexp.MustCompile(`\(3, [0-9]+\)`)
	brewVersion = regexp.MustCompile(`3\.[0-9]+`)
	brewFolder  = regexp.MustCompile(`(['"])/[A-Za-z0-9_.@+/-]*`)
)

func isBrewText(text string) bool {
	text = brewVersion.ReplaceAllString(brewTuple.ReplaceAllString(text, "(3, N)"), "3.N")
	return slices.Contains(brewTexts, textSum(brewFolder.ReplaceAllString(text, "${1}/")))
}

func textSum(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

// brewStart is Homebrew's file and its text, if Python would run it from one of
// the folders of its library.
func (c *runCtx) brewStart(lib []string) (path, text string) {
	for _, dir := range lib {
		path := filepath.Join(dir, "sitecustomize.py")
		if f, there := c.shellFile(path, 0); there {
			if text, ok := c.smallText(path); ok && isBrewText(text) && !c.projectDir(filepath.Dir(f.Path)) {
				return path, text
			}
			return "", ""
		}
	}
	return "", ""
}

var harmlessImport = regexp.MustCompile(`^(?:` +
	`import (?:_virtualenv|abrt_exception_handler3(?:_container)?|pywin32_bootstrap)` +
	`|import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os\.environ\.get\(var, '(?:local|stdlib)'\) == 'local'; enabled and __import__\('_distutils_hack'\)\.add_shim\(\);` +
	`)$`)

// namespaceLine is what setuptools writes for a namespace package (a.b): it adds
// the folder a/b beside the file to that package. Releases until some time after
// 68.1 have mfs in it.
func namespaceLine(name string, mfs bool) string {
	parts := strings.Split(name, ".")
	folders := "'" + strings.Join(parts, "', '") + "'"
	if len(parts) == 1 {
		folders += ","
	}
	set, has := "", ""
	if mfs {
		set, has = "has_mfs = sys.version_info > (3, 5);", "has_mfs and "
	}
	line := strings.NewReplacer("SET", set, "HAS ", has, "FOLDERS", folders, "NAME", "'"+name+"'").Replace(
		"import sys, types, os;SETp = os.path.join(sys._getframe(1).f_locals['sitedir'], *(FOLDERS));" +
			"importlib = HAS __import__('importlib.util');HAS __import__('importlib.machinery');" +
			"m = HAS sys.modules.setdefault(NAME, importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec(NAME, [os.path.dirname(p)])));" +
			"m = m or sys.modules.setdefault(NAME, types.ModuleType(NAME));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)")
	if at := strings.LastIndex(name, "."); at > 0 {
		line += ";m and setattr(sys.modules['" + name[:at] + "'], '" + name[at+1:] + "', m)"
	}
	return line
}

var namespaceName = regexp.MustCompile(`^import sys, types, os;.*sys\.modules\.setdefault\('(\w+(?:\.\w+)*)', types\.`)

// namespaceRoot is the first part of the package's name, when the line is one of
// those to the letter.
func namespaceRoot(line string) (string, bool) {
	m := namespaceName.FindStringSubmatch(line)
	if m == nil || line != namespaceLine(m[1], false) && line != namespaceLine(m[1], true) {
		return "", false
	}
	root, _, _ := strings.Cut(m[1], ".")
	return root, true
}

// setuptools' line for an editable install, and the modules in the file that it
// loads which can change pip: among them those that another start file imports.
var (
	editableFinder  = regexp.MustCompile(`^import (__editable___\w+_finder); (__editable___\w+_finder)\.install\(\)$`)
	editableChanges = regexp.MustCompile(`['"](?:` + pipChanges + `)['".]`)

	// The lines of that file which differ between two packages. They hold only
	// texts: in the names of modules without a backslash, so 'pip' is 'pip'.
	editableModules = regexp.MustCompile(`(?m)^(MAPPING|NAMESPACES)((?:: dict\[str, (?:str|list\[str\])\])?) = ` +
		`\{(?:` + pyName + `: (?:` + pyText + `|\[(?:` + pyText + `(?:, )?)*\])(?:, )?)*\}$`)
	editableName = regexp.MustCompile(`(?m)^PATH_PLACEHOLDER = '[A-Za-z0-9_.+!-]*'`)
)

const (
	pyName = `(?:'[^'\\\n]*'|"[^"\\\n]*")`
	pyText = `(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")`
)

// editableTexts are the texts of that file without those lines, SHA-256.
// COMPUTED 2026-12-30 from every setuptools since 63.
var editableTexts = []string{
	"757f69bb00816c5ab3f5c0c89b292faed5167e2f2fbad01ef9bb2266826b50ba", // 63.0
	"bfdcb3f08206a7c9417514f27c543d79b8a988b1f72d5dda396c816936523c69", // 65.1.1
	"7c7bebafca64484b45774969b62c34e99be31ae641b0f718fea39aa130b599c7", // 65.3
	"69a486f6b10196a0b4341d08b67907f0998bd2264f8e0decc760ce8520500dde", // 68.1.0
	"cabd4a2883e1f5d46e9801927903822d4f1d5ecde8118c179258ab70818948d5", // 68.1.2
	"65dcd6b45321080ff47416dbb021ea8bea64e8542f7c1779f979ba904d124c69", // 68.2
	"ab354035df062101ea4f68eefbefce2244db4058e49c6f9c369e7f0ee9a42ffb", // 70.0
	"ec032a44f2b00a89b1adbdf96f284d4d374aef226442213e3d194ff8d09bae55", // 71.0 until 84.2.1, the latest
}

// isEditableText: the file only makes the modules it names importable, after
// those in Python's folders, and pip is not one of them.
func isEditableText(text string) bool {
	plain := editableName.ReplaceAllString(editableModules.ReplaceAllString(text, "$1$2 = {}"), "PATH_PLACEHOLDER = N")
	return !editableChanges.MatchString(text) && slices.Contains(editableTexts, textSum(strings.TrimSpace(plain)+"\n"))
}

// coverageTexts are the two texts of coverage's a1_coverage.pth (7.13.0, and
// 7.13.1 until 7.18.1, the latest; CHECKED 2026-12-30). It does nothing here
// unless a variable asks for it.
var coverageTexts = []string{
	"320272733976834259547e559d769d87e2c1c7ead17c90446376800e79f2aeb4",
	"ef2ed06d19867ec669c09a804060666a9cd5e383af0a9d11aa2de79b77d448e8",
}

// startModules are the modules that the known lines import. Python takes one
// from the first folder that has it.
var startModules = regexp.MustCompile(`\b(?:` + startNames + `)\b`)

const (
	startNames = `_virtualenv|_distutils_hack|apport_python_hook|abrt_exception_handler3(?:_container)?|pywin32_bootstrap`
	pipChanges = `pip|sitecustomize|usercustomize|` + startNames
)

// besideStart is where the packages with these modules have them, seen from the
// folder of their start file. pywin32.pth adds win32/lib before it imports the one there.
var besideStart = map[string]string{"_virtualenv": "", "_distutils_hack": "", "pywin32_bootstrap": "/win32/lib"}

var pipChange = regexp.MustCompile(`^(?:` + pipChanges + `)$`)

// startFolders is what the start files that sch knows depend on: the folders of
// the search path in order, and the module that each file imports.
type startFolders struct {
	folders    []startFolder
	imports    []startImport
	namespaces []startImport // of setuptools: Python takes them from the folder of the file
	builtin    []string      // the modules in Python itself
}

type startFolder struct {
	dir   string
	names []string
	lib   bool // of Python's own library
}

type startImport struct{ dir, file, module string }

func (s *startFolders) imported(dir, file, text string) {
	for _, m := range startModules.FindAllString(text, -1) {
		s.imports = append(s.imports, startImport{dir, file, m})
	}
}

// replaced are the start files that change a module of Python, and those whose
// module comes from another folder than their own: it is neither one of the system
// nor one that lies beside its own start file, as each environment and each
// setuptools has them, or where pywin32 has it. Its text is not checked: a package
// that puts both there could replace pip itself in that folder.
func (c *runCtx) replaced(s startFolders) (files []string) {
	for _, i := range s.imports {
		for _, f := range s.folders {
			at := slices.IndexFunc(f.names, func(n string) bool { return pythonModule(n) == i.module })
			if at < 0 {
				continue
			}
			place, known := besideStart[i.module]
			own := known && slices.ContainsFunc(s.imports, func(o startImport) bool { return samePath(o.dir+place, f.dir) && o.module == i.module })
			if !own && !(&pythonStartup{c: c}).systemModule(filepath.Join(f.dir, f.names[at])) {
				files = append(files, i.file)
			}
			break
		}
	}
	// A namespace with the name of one of Python's own modules replaces it, for pip too.
	for _, i := range s.namespaces {
		if slices.Contains(s.builtin, i.module) || slices.ContainsFunc(s.folders, func(f startFolder) bool {
			return f.lib && slices.ContainsFunc(f.names, func(n string) bool { return pythonModule(n) == i.module })
		}) {
			files = append(files, i.file)
		}
	}
	return files
}

// smallText is the text of a file that is small enough to look at whole, with
// the line ends that Python makes of it. The wheels of coverage for Windows have
// other ones than those for Linux.
func (c *runCtx) smallText(path string) (string, bool) {
	const limit = 1 << 16
	f, ok := c.shellFile(path, limit)
	if !ok || !f.Info.IsRegular() || f.Info.Size > limit || int64(len(f.Head)) != f.Info.Size || !utf8.Valid(f.Head) {
		return "", false
	}
	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(f.Head)), true
}

// harmlessStart says whether a start file in dir is one of those, or adds only
// folders that bring no other pip and no customization module. pip says that
// Python finds one before the folders which the file adds. path gets those
// folders, and the modules that the file imports.
func (c *runCtx) harmlessStart(dir, name string, pip bool, path *startFolders) bool {
	text, ok := c.smallText(filepath.Join(dir, name))
	if !ok {
		return false
	}
	if name == "sitecustomize.py" {
		if strings.TrimSpace(text) != aptSitecustomize {
			return false
		}
		path.imported(dir, name, text)
		return true
	}
	// Releases of Python differ on what ends a line, so leave odd ones alone.
	if !strings.HasSuffix(name, ".pth") || strings.ContainsAny(text, "\ufeff\v\f\x1c\x1d\x1e\x1f\u0085\u2028\u2029") {
		return false
	}
	if slices.Contains(coverageTexts, textSum(text)) {
		return true
	}
	for line := range strings.Lines(text) {
		line = strings.TrimRightFunc(line, pySpace)
		if line == "" || line[0] == '#' {
			continue
		}
		if harmlessImport.MatchString(line) {
			path.imported(dir, name, line)
			continue
		}
		if root, ok := namespaceRoot(line); ok {
			if pipChange.MatchString(root) {
				return false
			}
			path.namespaces = append(path.namespaces, startImport{dir, name, root})
			continue
		}
		if m := editableFinder.FindStringSubmatch(line); m != nil && m[1] == m[2] {
			if finder, ok := c.smallText(filepath.Join(dir, m[1]+".py")); !ok || !isEditableText(finder) {
				return false
			}
			continue
		}
		if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t") {
			return false
		}
		if goosWindows {
			line = strings.ReplaceAll(unix.FromNative(line), `\`, "/")
		}
		if line[0] != '/' {
			line = dir + "/" + line
		}
		added, there := c.shellFile(filepath.Clean(line), 1<<20)
		if !there {
			if _, _, err := c.opts.Resolver.Look(filepath.Clean(line)); !isNotExist(err) {
				return false
			}
			continue // Python passes over a folder that is not there
		}
		if !added.Info.IsDir() || added.Names == nil || slices.ContainsFunc(added.Names, func(n string) bool {
			module := pythonModule(n)
			return module == "pip" && !pip || module == "sitecustomize" || module == "usercustomize"
		}) {
			return false
		}
		path.folders = append(path.folders, startFolder{dir: filepath.Clean(line), names: added.Names})
	}
	return true
}

// pythonModule is the module that Python can import from an entry of that name
// in one of its folders.
func pythonModule(name string) string {
	module, ext, file := strings.Cut(name, ".")
	if file && !strings.HasSuffix(ext, "py") && !strings.HasSuffix(ext, "pyc") && !strings.HasSuffix(ext, "so") && !(goosWindows && strings.HasSuffix(ext, "pyd")) {
		return ""
	}
	return module
}

// pipCommand starts the pip that python3 -m pip would start, but without
// Python's start files. note names those that can change it: a start file that
// sch does not know can set a variable or bring another pip. found reports
// whether a pip lies in the folders, and why is why verify may not ask it.
func (c *runCtx) pipCommand(py, bin string, env []string) (cmd []string, note string, found bool, why string) {
	if c.isRoot || c.pythonPathOverride(py) {
		return nil, "", false, pipUnclear
	}
	if project, unclear := c.homePython(py); project {
		return nil, "", false, d66Detail(pythonCmd, "from a project directory")
	} else if unclear {
		return nil, "", false, pipUnclear
	}
	ask := func(start ...string) (l pythonLayout, ok bool) {
		out, ok := c.runTool(bin, env, append([]string{"-I", "-S", "-B", "-c", pythonLayoutQuery}, start...)...)
		return l, ok && len(out) < probe.ToolOutputLimit && json.Unmarshal([]byte(out), &l) == nil && l.fromNative() && len(l.Lib) > 0 &&
			!slices.ContainsFunc(slices.Concat(l.Lib, l.Sites, []string{l.Exe, l.Prefix}), func(p string) bool { return !pythonPath(p) })
	}
	l, ok := ask()
	if !ok || !samePath(l.Exe, py) && (c.pythonPathOverride(l.Exe) || c.pipStartupBlocked(l.Exe)) {
		return nil, "", false, pipUnclear
	}
	if slices.ContainsFunc(append(l.Lib, filepath.Dir(l.Exe)), c.projectDir) {
		return nil, "", false, d66Detail(pythonCmd, "from a project directory")
	}
	brew, brewText := c.brewStart(l.Lib)
	var left []string
	if brew != "" {
		before := l.Sites
		if l, ok = ask(brewText); !ok {
			return nil, "", false, pipUnclear
		}
		// Python has run the .pth files of a folder that Homebrew's file then
		// takes out of the path.
		left = slices.DeleteFunc(before, func(dir string) bool { return slices.Contains(l.Sites, dir) })
	}
	folders := slices.Concat(l.Lib, l.Sites, left)
	cmd = []string{"-I", "-S", "-B", "-c", pipQuery, l.Prefix}
	var start []string
	changes := func(name string) {
		if name = trust.Quote(name); !slices.Contains(start, name) { // lib64 is often lib
			start = append(start, name)
		}
	}
	path := startFolders{builtin: l.Builtin}
	for i, dir := range folders {
		site, inPath, project := i >= len(l.Lib), i < len(folders)-len(left), c.projectDir(dir)
		f, _ := c.shellFile(dir, 1<<20)
		slices.Sort(f.Names)
		path.folders = append(path.folders, startFolder{dir, f.Names, !site})
		pipFirst := found || slices.Contains(f.Names, "pip") || slices.Contains(f.Names, "pip.py")
		for _, name := range f.Names {
			module, _, _ := strings.Cut(name, ".")
			switch {
			case site && (strings.HasSuffix(name, ".pth") || strings.HasSuffix(name, ".start")),
				module == "sitecustomize", l.User && module == "usercustomize":
				if filepath.Join(dir, name) != brew && !c.harmlessStart(dir, name, pipFirst, &path) {
					changes(name)
				}
			case !found && inPath && (name == "pip" || name == "pip.py"):
				var pip trust.Peeked
				pip, found = c.shellFile(filepath.Join(dir, name), 0)
				if found && (project || c.projectDir(pip.Path)) {
					return nil, "", false, d66Detail("pip", "from a project directory")
				}
			}
		}
		if site && inPath && !project {
			cmd = append(cmd, dir)
		}
	}
	for _, name := range c.replaced(path) {
		changes(name)
	}
	if n := len(start); n > 3 {
		start = append(start[:3], fmt.Sprintf("%d more", n-3))
	}
	if len(start) > 0 {
		note = "Python's start files can change this: " + strings.Join(start, ", ")
	}
	return cmd, note, found, ""
}

// pipScript is a line of pip's start script, as pip, uv and the Linux
// distributions write it. Pip renames the function it starts with (main until
// 26.2, cli since 26.3), so any name from its own package will do.
var pipScript = regexp.MustCompile(`^(|#.*|import re|import sys|from pip\._internal[.\w]* import \w+|if __name__ == .__main__.:| +(el)?if sys\.argv\[0\]\.endswith\(.*| +sys\.argv\[0\] = .*| +sys\.exit\(\w+\(\)\))$`)

// pipLauncher is the Python that starts a pip program with this head, and
// whether it leaves out the user's own packages. There is none for a program
// that is not pip's own script: the shim of a version manager, for example.
func pipLauncher(head string) (py string, noUser bool) {
	line, body, _ := strings.Cut(head, "\n")
	if !strings.HasPrefix(line, "#!") || !strings.Contains(body, "\nfrom pip._internal.") {
		return "", false
	}
	line = "#!" + strings.TrimLeft(line[2:], " \t")
	script := body
	if line == "#!/bin/sh" {
		_, script, _ = strings.Cut(body, "\n' '''\n")
	}
	for _, l := range strings.Split(script, "\n") {
		if !pipScript.MatchString(l) {
			return "", false
		}
	}
	for _, flags := range []string{" -sP", " -s", " -P"} {
		if rest, ok := strings.CutSuffix(line, flags); ok {
			line, noUser = rest, strings.Contains(flags, "s")
		}
	}
	return poetryInterpreter(line + "\n" + body), noUser
}

// pythonStartup reads the start files that belong to a Poetry, which sch does
// not start.
type pythonStartup struct {
	// Evidence of files only, including path-only .pth entries.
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
	case path == "/usr/lib/python3/dist-packages/distutils-precedence.pth",
		path == "/usr/lib/python3.14/site-packages/distutils-precedence.pth":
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
	if h.Path() != p || !s.inspect(p, names) {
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
