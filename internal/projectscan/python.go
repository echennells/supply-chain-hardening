//go:build linux || darwin || windows

package projectscan

import (
	"path"
	"slices"
	"strconv"
	"strings"
)

// Shadows: Python looks for a module in the folder where it is started, or in
// the folder of the script, before its own library. So a pip.py that comes with
// a project runs instead of pip when somebody types python -m pip there.
type shadows struct {
	files   map[string]*shadow // by folder
	project map[string]bool    // folders where people start Python; true: not only for a file that is a module itself
	inside  map[string]bool    // folders that are a package themselves
}

// A folder can hold many such files, so only a few names stay in memory.
type shadow struct {
	tools   []string
	library string
	more    int
}

func pythonProject(base string) bool {
	switch base {
	case "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "manage.py", "tox.ini", "noxfile.py", "poetry.lock", "uv.lock", "environment.yml":
		return true
	}
	return requirements(base)
}

// pythonModule returns the module that Python would load from this file, and the
// folder it has to be started in. Python compares the spelling of a module, also
// on a Mac and Windows, but not that of the __init__ file in a folder there.
func pythonModule(name string) (dir, module string) {
	dir, base := path.Dir(name), path.Base(name)
	if strings.HasPrefix(fold(base), "__init__.") {
		base = fold(base)
	}
	module, _, _ = strings.Cut(base, ".")
	switch path.Ext(base) {
	case ".py", ".pyc", ".pyw":
		if strings.Count(base, ".") != 1 {
			return "", ""
		}
	case ".so", ".pyd": // also json.cpython-312-x86_64-linux-gnu.so
	default:
		return "", ""
	}
	if module == "__init__" {
		dir, module = path.Dir(dir), path.Base(dir)
	}
	return dir, module
}

func (s *scanner) recordPython(name string) {
	base := matchBase(name)
	if pythonProject(base) && s.keep(name) {
		dir := path.Dir(name)
		s.python.project[dir] = s.python.project[dir] || path.Ext(base) != ".py"
	}
	if base == "__init__.py" && s.keep(name) {
		s.python.inside[path.Dir(name)] = true
	}
	dir, module := pythonModule(name)
	s.shadow(dir, module, name)
}

// A link can lead to a folder, which has no extension that tells.
func (s *scanner) linkedPython(name string) {
	dir, module := pythonModule(name)
	if base := path.Base(name); module == "" && pythonTools[base] {
		dir, module = path.Dir(name), base
	}
	s.shadow(dir, module, name)
}

func (s *scanner) shadow(dir, module, name string) {
	if module == "" || !pythonTools[module] && !pythonLibrary[module] || installed(dir) {
		return
	}
	f := s.python.files[dir]
	if f == nil {
		if !s.keep(name) {
			return
		}
		f = &shadow{}
		s.python.files[dir] = f
	}
	switch {
	case pythonTools[module]:
		f.tools = append(f.tools, name)
		slices.Sort(f.tools)
		f.tools = f.tools[:min(len(f.tools), 8)]
	case f.library == "":
		f.library = name
	default:
		f.library = min(f.library, name)
		f.more++
	}
}

func (s *scanner) shadowed() {
	for dir, f := range s.python.files {
		strong, project := s.python.project[dir]
		if dir != "." && !project {
			continue
		}
		for _, name := range f.tools {
			_, module := pythonModule(name)
			level := High
			if module == "" {
				module = path.Base(name)
				if module == "venv" {
					level = Review // people link their own environment like this
				}
			}
			if dir != "." && s.python.inside[dir] && !strong {
				level = Review // a package with a module called setup, as in Ansible
			}
			s.add(level, "python-shadow", name, 0, "Python runs this file instead of its own "+module+" when somebody starts python -m "+module+" in this folder. Read it before you use Python here.")
		}
		if f.library == "" {
			continue
		}
		detail := "This file has the name of a module that Python loads. In this folder python -m venv or python -m pip runs it. Read it before you use Python here."
		if f.more > 0 {
			detail += " " + strconv.Itoa(f.more) + " more like it are in the same folder."
		}
		s.add(Review, "python-shadow", f.library, 0, detail)
	}
}

// installed reports a folder that a package manager fills.
func installed(dir string) bool {
	return slices.ContainsFunc(strings.Split(dir, "/"), func(part string) bool { return part == "site-packages" || part == "dist-packages" })
}

// The tools that people start with python -m and that come with Python.
var pythonTools = words("pip venv ensurepip")

// Modules that python -m pip or python -m venv take from the folder where they
// are started. MEASURED with Python 3.9, 3.12 and 3.14, a planted file for each
// module. pip leaves the folder out as soon as it runs itself, so json is not here.
var pythonLibrary = words(`
	__future__ _bz2 _colorize _compression _heapq _lzma _opcode_metadata _posixsubprocess _py_warnings _weakrefset _zstd annotationlib
	argparse ast bz2 codeop collections compression contextlib copy copyreg dataclasses dis enum fcntl fnmatch functools gettext grp
	heapq importlib inspect _typing pathlib _math_integer _missing_stdlib_info _winapi nt keyword linecache locale logging lzma math msvcrt opcode operator pkgutil re reprlib runpy select
	selectors shlex shutil signal sre_compile sre_constants sre_parse string subprocess sysconfig textwrap threading token tokenize
	traceback types typing warnings weakref zlib`)

func words(list string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(list) {
		m[w] = true
	}
	return m
}
