//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const cleanPythonLayout = `{"exe":"/usr/bin/python3","prefix":"/usr","lib":["/usr/lib/python3.12"],"sites":["/home/u/site","/usr/lib/python3/dist-packages"],"user":true}`

// Homebrew's own file begins like this.
const brewSitecustomize = "# This file is created by Homebrew and is executed on each python startup.\n"

// asked is how the tests name a command of verify: the start of pip without
// Python's start files reads as "-m pip".
func asked(args []string) string {
	if len(args) > 4 && args[4] == pipQuery {
		args = append([]string{"-m"}, args[slices.Index(args, "pip"):]...)
	}
	return strings.Join(args, " ")
}

// verify asks pip whatever lies in Python's start files, and names those that
// can change its answer: the wait is then not OK. It starts no pip and no Python
// of a project, and no Python that it cannot place.
func TestPipWithoutStartFiles(t *testing.T) {
	testfs.NotOnWindows(t, "Homebrew and the folders of these environments belong to Linux and macOS")
	const hook = "import private_marker\n"
	const cfg = "/usr/pyvenv.cfg"
	const site = "/home/u/site/"
	const dist = "/usr/lib/python3/dist-packages/"
	const lib = "/usr/lib/python3.12/"
	const git = "/home/u/proj/.git/HEAD"
	const all = "/home/u/site /usr/lib/python3/dist-packages"
	const setuptools = "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n"
	const namespace84 = "import sys, types, os;p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('a', 'b'));importlib = __import__('importlib.util');__import__('importlib.machinery');m = sys.modules.setdefault('a.b', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('a.b', [os.path.dirname(p)])));m = m or sys.modules.setdefault('a.b', types.ModuleType('a.b'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p);m and setattr(sys.modules['a'], 'b', m)\n"
	const coverage = "import sys; exec('import os\\n\\nif os.getenv(\"COVERAGE_PROCESS_START\") or os.getenv(\"COVERAGE_PROCESS_CONFIG\"):\\n try:\\n  import coverage\\n except:\\n  pass\\n else:\\n  coverage.process_startup(slug=\"pth\")')\n"
	brewed, finderText := testText(t, "homebrew-sitecustomize.py.txt"), testText(t, "setuptools-finder.py.txt")
	modules := func(m string) string {
		return strings.Replace(finderText, "{'m': '/home/u/proj/m', 'pipeline': '/home/u/proj/pipeline'}", m, 1)
	}
	const changed = `{"exe":"/usr/bin/python3","prefix":"/opt/brew/opt","lib":["/usr/lib/python3.12"],"sites":["/home/u/site","/opt/brew/site-packages"],"user":true}`
	const editable = "import __editable___m_1_finder; __editable___m_1_finder.install()\n"
	const finder = site + "__editable___m_1_finder.py"
	const namespace = "import sys, types, os;has_mfs = sys.version_info > (3, 5);p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('zope',));importlib = has_mfs and __import__('importlib.util');has_mfs and __import__('importlib.machinery');m = has_mfs and sys.modules.setdefault('zope', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('zope', [os.path.dirname(p)])));m = m or sys.modules.setdefault('zope', types.ModuleType('zope'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)\n"
	const pywin32 = "# .pth file\r\nwin32\r\nwin32/lib\r\npythonwin\r\nimport pywin32_bootstrap\r\n"
	type entries = map[string]string
	for _, tc := range []struct {
		name         string
		files, links entries
		layout       []string // a change to the layout, from and to
		folders      string   // that pip gets, or why verify does not ask it
		note         string   // the start files in the row, which make it WEAK
		brew         string   // the layout after Homebrew's file
	}{
		{name: "clean", folders: all},
		{name: "environment", layout: []string{`"/home/u/site",`, ""}, folders: "/usr/lib/python3/dist-packages", files: entries{site + "a.pth": hook}},
		{name: "pth", files: entries{site + "a.pth": hook, dist + "a.pth.txt": hook}, folders: all, note: "a.pth"},
		{name: "only a path", files: entries{dist + "a.pth": "# a comment\n\n/home/u/other\nbeside\n/missing/folder\n", "/home/u/other/m.py": "", dist + "beside/n.py": ""}, folders: all},
		{name: "a path with pip", files: entries{site + "a.pth": "/home/u/other\n", "/home/u/other/pip/__main__.py": ""}, folders: all, note: "a.pth"},
		{name: "a path with pip after pip", files: entries{site + "a.pth": "/home/u/other\n", "/home/u/other/pip/__main__.py": "", site + "pip/__main__.py": ""}, folders: all},
		{name: "a path with pip before pip", files: entries{site + "a.pth": "/home/u/other\n", "/home/u/other/pip/__main__.py": "", dist + "pip/__main__.py": ""}, folders: all, note: "a.pth"},
		{name: "a path with files that are no modules", files: entries{site + "a.pth": "/home/u/other\n", "/home/u/other/pip.conf": "", "/home/u/other/pip-26.dist-info/x": ""}, folders: all},
		{name: "a path with usercustomize", files: entries{site + "a.pth": "/home/u/other\n", "/home/u/other/usercustomize.py": hook}, folders: all, note: "a.pth"},
		{name: "an old end of line", files: entries{site + "a.pth": "# a comment\r" + hook}, folders: all, note: "a.pth"},
		{name: "a large file", files: entries{site + "a.pth": strings.Repeat("# a comment\n", 6000)}, folders: all, note: "a.pth"},
		{name: "not text", files: entries{site + "a.pth": "/missing\xff\n"}, folders: all, note: "a.pth"},
		{name: "a path beside with code", files: entries{site + "a.pth": "beside\n", site + "beside/sitecustomize.py": hook}, folders: all, note: "a.pth"},
		{name: "a path to a file", files: entries{site + "a.pth": "/home/u/m.zip\n", "/home/u/m.zip": ""}, folders: all, note: "a.pth"},
		{name: "an unusual line", files: entries{site + "a.pth": "/missing\u0085import private_marker\n"}, folders: all, note: "a.pth"},
		{name: "ordinary files", files: entries{"/etc/python3.12/sitecustomize.py": aptSitecustomize + "\n", dist + "distutils-precedence.pth": setuptools, dist + "zope.interface-6.1-nspkg.pth": namespace,
			site + "_virtualenv.pth": "import _virtualenv", site + "old.pth": strings.Replace(setuptools, "'local')", "'stdlib')", 1)}, links: entries{"/usr/lib/python3.12/sitecustomize.py": "/etc/python3.12/sitecustomize.py"}, folders: all},
		{name: "more ordinary files", files: entries{dist + "abrt3.pth": "import abrt_exception_handler3\n", site + "a1_coverage.pth": coverage, site + "a.b-1-nspkg.pth": namespace84}, folders: all},
		{name: "coverage's variable with more", files: entries{site + "a1_coverage.pth": "import os; os.environ['P' + 'IP_UPLOADED_PRIOR_TO'] = 'P0D' # coverage.process_startup(\n"}, folders: all, note: "a1_coverage.pth"},
		{name: "an ordinary file that names pip", files: entries{site + "a1_coverage.pth": strings.Replace(coverage, "try:", "os.environ['PIP_X'] = '1'", 1)}, folders: all, note: "a1_coverage.pth"},
		// Homebrew's file runs in a second question about the folders.
		{name: "Homebrew", files: entries{lib + "sitecustomize.py": brewed}, brew: changed, folders: "/home/u/site /opt/brew/site-packages"},
		{name: "Homebrew with start files", files: entries{lib + "sitecustomize.py": brewed, "/opt/brew/site-packages/a.pth": hook, dist + "b.pth": hook}, brew: changed, folders: "/home/u/site /opt/brew/site-packages", note: "a.pth, b.pth"},
		{name: "Homebrew with a project's pip out of the path", files: entries{lib + "sitecustomize.py": brewed, git: "", "/home/u/proj/pip/__main__.py": ""}, links: entries{dist + "pip": "/home/u/proj/pip"}, brew: changed, folders: "/home/u/site /opt/brew/site-packages"},
		{name: "Homebrew's file fails", files: entries{lib + "sitecustomize.py": brewed}, brew: "{", folders: "search paths"},
		{name: "Homebrew's file with an import", files: entries{lib + "sitecustomize.py": brewed + "import private_marker\n"}, folders: all, note: "sitecustomize.py"},
		{name: "Homebrew's file with a command", files: entries{lib + "sitecustomize.py": brewed + "os.system('private_marker')\n"}, folders: all, note: "sitecustomize.py"},
		{name: "Homebrew's file with a variable", files: entries{lib + "sitecustomize.py": brewed + "os.environ['P' + 'IP_UPLOADED_PRIOR_TO'] = 'P0D'\n"}, folders: all, note: "sitecustomize.py"},
		{name: "Homebrew's first line alone", files: entries{lib + "sitecustomize.py": brewSitecustomize + "import os\n"}, folders: all, note: "sitecustomize.py"},
		{name: "not Homebrew's file", files: entries{lib + "sitecustomize.py": strings.TrimPrefix(brewed, brewSitecustomize)}, folders: all, note: "sitecustomize.py"},
		{name: "Homebrew's file in another folder", files: entries{site + "sitecustomize.py": brewed}, folders: all, note: "sitecustomize.py"},
		{name: "Homebrew's file in a project", files: entries{git: "", "/home/u/proj/s.py": brewed}, links: entries{lib + "sitecustomize.py": "/home/u/proj/s.py"}, folders: all, note: "sitecustomize.py"},
		{name: "nearly ordinary files", files: entries{dist + "sitecustomize.py": aptSitecustomize + "\n" + hook, dist + "distutils-precedence.pth": setuptools + hook, dist + "n.pth": strings.TrimSpace(namespace) + ";" + hook}, folders: all,
			note: "distutils-precedence.pth, n.pth, sitecustomize.py"},
		{name: "start", files: entries{dist + "b.start": "private_marker:run\n"}, folders: all, note: "b.start"},
		{name: "customize", files: entries{"/usr/lib/python3.12/sitecustomize.py": hook, "/usr/lib/python3.12/a.pth": hook, site + "usercustomize/__init__.py": hook}, folders: all, note: "sitecustomize.py, usercustomize"},
		{name: "no user site", layout: []string{"true", "false"}, files: entries{site + "usercustomize.py": hook}, folders: all},
		{name: "many", files: entries{site + "a.pth": hook, site + "b.pth": hook, site + "c.pth": hook, dist + "d.pth": hook, dist + "sitecustomize.py": hook}, folders: all, note: "a.pth, b.pth, c.pth, 2 more"},
		{name: "two names for a folder", files: entries{"/home/u/lib/a.pth": hook}, links: entries{"/home/u/site": "lib", "/usr/lib/python3/dist-packages": "/home/u/lib"}, folders: all, note: "a.pth"},
		{name: "a hostile name", files: entries{site + "a\x1b[2J.pth": hook}, folders: all, note: `"a\x1b[2J.pth"`},
		// Nothing of a project runs, so its start files do not matter either.
		{name: "editable", files: entries{site + "__editable__.m-1.pth": editable, finder: finderText, site + "m-1.dist-info/direct_url.json": `{"dir_info":{"editable":true},"url":"file:///home/u/proj"}`, git: ""}, folders: all},
		{name: "editable with sitecustomize", files: entries{site + "__editable__.m-1.pth": editable, finder: modules("{'m': '/home/u/proj/m', 'sitecustomize': '/home/u/proj/sitecustomize.py'}"), git: ""}, folders: all, note: "__editable__.m-1.pth"},
		{name: "editable with pip", files: entries{site + "__editable__.m-1.pth": editable, finder: modules("{'pip': '/home/u/proj/pip'}"), git: ""}, folders: all, note: "__editable__.m-1.pth"},
		{name: "editable with pip in other letters", files: entries{site + "__editable__.m-1.pth": editable, finder: modules(`{'\x70ip': '/home/u/proj/pip'}`), git: ""}, folders: all, note: "__editable__.m-1.pth"},
		{name: "editable with unusual folders", files: entries{site + "__editable__.m-1.pth": editable, finder: modules(`{'m': "/home/u/it's", 'n': '/home/u/a\\b'}`)}, folders: all},
		{name: "editable with code for a folder", files: entries{site + "__editable__.m-1.pth": editable, finder: modules("{'m': '/m'} if not exec('private_marker') else {}")}, folders: all, note: "__editable__.m-1.pth"},
		{name: "editable with more code", files: entries{site + "__editable__.m-1.pth": editable, finder: finderText + "import os; os.environ['P' + 'IP_UPLOADED_PRIOR_TO'] = 'P0D'\n"}, folders: all, note: "__editable__.m-1.pth"},
		{name: "editable without its finder", files: entries{site + "__editable__.m-1.pth": editable}, folders: all, note: "__editable__.m-1.pth"},
		{name: "editable with a module of a start file", files: entries{site + "__editable__.m-1.pth": editable, finder: modules("{'apport_python_hook': '/home/u/proj/hook'}")}, folders: all, note: "__editable__.m-1.pth"},
		// setuptools' line for a namespace, with other names.
		{name: "a namespace that is pip", files: entries{site + "a.pth": namespaceLine("pip", false)}, folders: all, note: "a.pth"},
		{name: "a namespace below pip", files: entries{site + "a.pth": namespaceLine("pip._internal", true)}, folders: all, note: "a.pth"},
		{name: "a namespace in another folder", files: entries{site + "a.pth": strings.Replace(namespaceLine("http", false), "*('http',)", "*('x', 'http')", 1)}, folders: all, note: "a.pth"},
		{name: "a namespace of Python's library", files: entries{site + "a.pth": namespaceLine("http", false), lib + "http/__init__.py": ""}, folders: all, note: "a.pth"},
		{name: "a namespace of Python itself", files: entries{site + "a.pth": namespaceLine("math", false)}, layout: []string{`"user":true`, `"user":true,"builtin":["math"]`}, folders: all, note: "a.pth"},
		{name: "namespaces", files: entries{site + "a.pth": namespaceLine("google", false) + "\n" + namespaceLine("google.cloud.x", true) + "\n", site + "google/cloud/x/y.py": "", dist + "google/z.py": ""}, folders: all},
		// The modules that the known lines import.
		{name: "own modules", files: entries{site + "_virtualenv.pth": "import _virtualenv", site + "_virtualenv.py": "", site + "distutils-precedence.pth": setuptools, site + "_distutils_hack/__init__.py": "", dist + "distutils-precedence.pth": setuptools, dist + "_distutils_hack/__init__.py": ""}, folders: all},
		{name: "a module before its own", files: entries{site + "_distutils_hack.py": hook, dist + "distutils-precedence.pth": setuptools, dist + "_distutils_hack/__init__.py": ""}, folders: all, note: "distutils-precedence.pth"},
		{name: "a module in an added folder", files: entries{site + "a.pth": "/home/u/other\n", "/home/u/other/_virtualenv.py": hook, dist + "_virtualenv.pth": "import _virtualenv", dist + "_virtualenv.py": ""}, folders: all, note: "_virtualenv.pth"},
		{name: "a module after its own", files: entries{site + "_virtualenv.pth": "import _virtualenv", site + "_virtualenv.py": "", dist + "_virtualenv.py": hook}, folders: all},
		// The wheels for Windows end their lines as Windows does.
		{name: "line ends of Windows", files: entries{site + "a1_coverage.pth": strings.TrimSuffix(coverage, "\n") + "\r\n", finder: strings.ReplaceAll(finderText, "\n", "\r\n"), site + "__editable__.m-1.pth": strings.ReplaceAll(editable, "\n", "\r\n")}, folders: all},
		{name: "pywin32", files: entries{site + "pywin32.pth": pywin32, site + "win32/lib/pywin32_bootstrap.py": ""}, folders: all},
		{name: "pywin32 and another module of that name", files: entries{site + "pywin32.pth": pywin32, site + "win32/lib/pywin32_bootstrap.py": "", site + "pywin32_bootstrap.py": hook}, folders: all, note: "pywin32.pth"},
		{name: "path of a project", files: entries{site + "m.pth": "/home/u/proj/src\n", git: "", "/home/u/proj/src/sitecustomize.py": hook}, folders: all, note: "m.pth"},
		{name: "file of a project", files: entries{git: "", "/home/u/proj/s.py": hook}, links: entries{site + "sitecustomize.py": "/home/u/proj/s.py"}, folders: all, note: "sitecustomize.py"},
		{name: "folder of a project", files: entries{git: "", "/home/u/proj/site/a.pth": hook}, links: entries{"/home/u/site": "proj/site"}, folders: "/usr/lib/python3/dist-packages", note: "a.pth"},
		{name: "folder of a project after pip", files: entries{git: "", site + "pip/__main__.py": "", "/home/u/proj/pip/__main__.py": ""}, links: entries{"/usr/lib/python3/dist-packages": "/home/u/proj"}, folders: "/home/u/site"},
		{name: "pip in a folder of a project", files: entries{git: "", "/home/u/proj/site/pip/__main__.py": ""}, links: entries{"/home/u/site": "proj/site"}, folders: "run pip from a project directory"},
		{name: "pip of a project", files: entries{git: "", "/home/u/proj/pip/__main__.py": ""}, links: entries{site + "pip": "/home/u/proj/pip"}, folders: "run pip from a project directory"},
		{name: "a file for pip", files: entries{git: "", "/home/u/proj/p.py": ""}, links: entries{site + "pip": "/missing", dist + "pip.py": "/home/u/proj/p.py"}, folders: "run pip from a project directory"},
		{name: "Python of a project", files: entries{git: ""}, layout: []string{"/usr/lib/python3.12", "/home/u/proj/lib"}, folders: "run python3 from a project directory"},
		{name: "program of a project", files: entries{git: ""}, layout: []string{"/usr/bin/python3", "/home/u/proj/bin/python3"}, folders: "search paths"},
		// Before the first question.
		{name: "adjacent", files: entries{"/usr/bin/python3._pth": "import site\n"}, folders: "search paths"},
		{name: "adjacent link", links: entries{"/usr/bin/python3._pth": "/missing"}, folders: "search paths"},
		{name: "adjacent to the target", files: entries{"/usr/bin/python3.12": "#!/bin/sh\n", "/usr/bin/python3.12._pth": "import site\n"}, links: entries{"/usr/bin/python3": "python3.12"}, folders: "search paths"},
		{name: "ordinary link", files: entries{"/usr/bin/python3.12": "#!/bin/sh\n"}, links: entries{"/usr/bin/python3": "python3.12"}, folders: all},
		{name: "process link", files: entries{"/opt/python3": "#!/bin/sh\n"}, links: entries{"/usr/bin/python3": "alias", "/usr/bin/alias": "/proc/self/cwd/python3", "/proc/self/cwd": "/opt"}, folders: "search paths"},
		{name: "cfg", files: entries{cfg: "home = /テスト\r\nversion = 3.12.3\r\nversion_info = 3.11.1.final.0\r\ninclude-system-site-packages = False\r\n"}, folders: all},
		{name: "cfg of a project's Python", files: entries{git: "", cfg: "Home=/home/u/proj/bin\ninclude-system-site-packages = false\n"}, folders: "run python3 from a project directory"},
		{name: "cfg of a project's Python through a link", files: entries{git: "", "/home/u/proj/bin/python3": "", cfg: "home = /opt/py\ninclude-system-site-packages = false\n"}, links: entries{"/opt/py": "/home/u/proj/bin"}, folders: "run python3 from a project directory"},
		{name: "cfg of a project's Python beside the target", files: entries{git: "", "/opt/venv/bin/python3": "#!/bin/sh\n", "/opt/venv/pyvenv.cfg": "home = /home/u/proj/bin\ninclude-system-site-packages = false\n"}, links: entries{"/usr/bin/python3": "/opt/venv/bin/python3"}, folders: "run python3 from a project directory"},
		{name: "cfg with a home below the working directory", files: entries{cfg: "home = bin\ninclude-system-site-packages = false\n"}, folders: "search paths"},
		{name: "cfg link", links: entries{cfg: "/missing"}, folders: "search paths"},
		{name: "cfg redirect", files: entries{"/home/u/alternate": "include-system-site-packages = false\n"}, links: entries{cfg: "/home/u/alternate"}, folders: "search paths"},
		{name: "cfg beside", links: entries{"/usr/bin/pyvenv.cfg": "/missing"}, folders: "search paths"},
		{name: "cfg of the target", files: entries{"/opt/env/bin/python3": "#!/bin/sh\n"}, links: entries{"/usr/bin/python3": "/opt/env/bin/python3", "/opt/env/pyvenv.cfg": "/missing"}, folders: "search paths"},
		{name: "cfg twice", files: entries{cfg: "include-system-site-packages = true\rinclude-system-site-packages = false\n"}, folders: "search paths"},
		{name: "cfg separator", files: entries{cfg: "include-system-site-packages = false\ninclude-system-site-packages\x1f= true\n"}, folders: "search paths"},
		{name: "cfg lookalike", files: entries{cfg: "include-\u017fystem-site-packages = false\n"}, folders: "search paths"},
		// After it.
		{name: "another Python", files: entries{"/opt/env/pyvenv.cfg": "include-system-site-packages = false\n", "/opt/env/bin/python3": "#!/bin/sh\n"}, links: entries{"/opt/current": "env"}, layout: []string{"/usr/bin/python3", "/opt/current/bin/python3"}, folders: all},
		{name: "another Python with cfg", files: entries{"/opt/env/bin/pyvenv.cfg": "", "/opt/env/bin/python3": "#!/bin/sh\n"}, layout: []string{"/usr/bin/python3", "/opt/env/bin/python3"}, folders: "search paths"},
		{name: "no layout", layout: []string{"{", "private_marker"}, folders: "search paths"},
		{name: "no library", layout: []string{`"/usr/lib/python3.12"`, ""}, folders: "search paths"},
		{name: "lost bytes", layout: []string{"/home/u/site", `/home/u/\udcff`}, folders: "search paths"},
		{name: "relative", layout: []string{"/home/u/site", "site"}, folders: "search paths"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layout := cleanPythonLayout
			if tc.layout != nil {
				layout = strings.Replace(layout, tc.layout[0], tc.layout[1], 1)
			}
			asks := strings.HasPrefix(tc.folders, "/")
			prefix := "/usr "
			if tc.brew != "" {
				prefix = "/opt/brew/opt "
			}
			var got []string
			pip, brew := 0, 0
			s := d631Setup{files: tc.files, links: tc.links, tools: map[string]map[string]string{"python3": {}}}
			s.modify = func(o *Options) {
				run := o.RunToolFn
				o.RunToolFn = func(bin string, env []string, args ...string) (string, bool) {
					switch {
					case len(args) == 5 && args[4] == pythonLayoutQuery:
						return layout, true
					case len(args) == 6 && args[4] == pythonLayoutQuery && args[5] == brewed:
						brew++
						return tc.brew, true
					case len(args) > 4 && args[4] == pipQuery:
						pip++
						got = args[5:slices.Index(args, "pip")]
						if asked(args) == "-m pip --version" {
							return "pip 26.3.1\n", true
						}
						return "global.uploaded-prior-to='P3D'\nglobal.only-binary=':all:'\n", true
					case strings.Contains(bin, "python"):
						t.Errorf("python3 %q", args)
					}
					return run(bin, env, args...)
				}
			}
			if os.Geteuid() == 0 { // the folder of the person, else it counts as one of the system
				pol := trust.User(testfs.UID)
				s.policy = &pol
				s.prep = func(tr *testfs.Tree) {
					check := filepath.WalkDir(tr.Path("/home/u"), func(p string, _ os.DirEntry, err error) error {
						if err != nil {
							return err
						}
						return os.Lchown(p, testfs.UID, testfs.UserGID)
					})
					if check != nil {
						t.Fatal(check)
					}
				}
			}
			r, _ := d631Run(t, s)
			if asks && (pip != 2 || strings.Join(got, " ") != prefix+tc.folders) || !asks && pip != 0 {
				t.Errorf("%d questions to pip, folders %q", pip, got)
			}
			if (brew == 1) != (tc.brew != "") || brew > 1 {
				t.Errorf("Homebrew's file ran %d times", brew)
			}
			for _, name := range pipRows {
				row := findRow(t, r, name)
				if asks {
					note, noted := strings.CutPrefix(row.Detail, "Python's start files can change this: ")
					note, _, _ = strings.Cut(note, "; ")
					if row.Evidence != EvidenceParsed || noted != (tc.note != "") || noted && note != tc.note ||
						name == "pip native age gate" && row.Status != map[bool]string{false: StatusOK, true: StatusWEAK}[noted] || row.Status == StatusGAP {
						t.Errorf("%+v", row)
					}
				} else if row.Status != StatusGAP || row.Evidence != EvidencePresent || !strings.Contains(row.Detail, tc.folders) {
					t.Errorf("%+v", row)
				}
			}
			if strings.Contains(d54Text(t, r), "private_marker") {
				t.Error("private value printed")
			}
		})
	}
}

// The two programs with the Python of this machine: no start file runs, and
// pip gets the prefix and the folders that python3 -m pip has.
func TestPythonStartFilesStayOff(t *testing.T) {
	testfs.NotOnWindows(t, "Homebrew and the folders of these environments belong to Linux and macOS")
	system, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	py, marker := home+"/env/bin/python3", home+"/marker"
	run := func(args ...string) string {
		cmd := exec.Command(py, args...)
		cmd.Dir, cmd.Env = "/", []string{"HOME=" + home}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(path, body string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(home+"/env/pyvenv.cfg", "home = "+filepath.Dir(system)+"\ninclude-system-site-packages = true\n")
	if err := os.Mkdir(filepath.Dir(py), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(system, py); err != nil {
		t.Fatal(err)
	}
	// On AlmaLinux 8 the first of these folders is one of the system.
	folders := strings.Fields(run("-c", "import site, sys; print(next(d for d in site.getsitepackages() if d.startswith(sys.prefix)), site.getusersitepackages())"))
	for _, dir := range folders {
		if !strings.HasPrefix(dir, home+"/") {
			t.Fatalf("%s is not a folder of this test", dir)
		}
	}
	hook := "import pathlib; pathlib.Path(" + strconv.Quote(marker) + ").touch()\n"
	write(folders[1]+"/pip/__init__.py", "") // without it the system's own pip comes first
	write(folders[1]+"/pip/__main__.py", "import site, sys; print(sys.prefix, site.USER_SITE, [d for d in dict.fromkeys(sys.path) if d.endswith('-packages')], sys.argv[1:])")
	for _, dir := range folders {
		for _, name := range []string{"a.pth", "sitecustomize.py", "usercustomize.py"} {
			write(dir+"/"+name, hook)
		}
	}
	want := run("-B", "-m", "pip", "a")
	if err := os.Remove(marker); err != nil {
		t.Fatal("control: ", err)
	}
	var l pythonLayout
	if err := json.Unmarshal([]byte(run("-I", "-S", "-B", "-c", pythonLayoutQuery)), &l); err != nil {
		t.Fatal(err)
	}
	for _, dir := range l.Lib { // on a Mac with Homebrew: its real file
		start := dir + "/sitecustomize.py"
		if b, _ := os.ReadFile(start); strings.HasPrefix(string(b), brewSitecustomize) {
			if !isBrewText(string(b)) {
				t.Errorf("Homebrew's file is not known: %s", b)
			}
			if err := json.Unmarshal([]byte(run("-I", "-S", "-B", "-c", pythonLayoutQuery, string(b))), &l); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := run(append(append([]string{"-I", "-S", "-B", "-c", pipQuery, l.Prefix}, l.Sites...), "pip", "a")...)
	if _, err := os.Lstat(marker); err == nil || got != want || !l.User || l.Exe != py || !strings.HasPrefix(got, home+"/env ") {
		t.Errorf("marker %v\n got %s\nwant %s\n%+v", err, got, want, l)
	}
}

// The texts that sch knows, as other versions and other folders have them, and
// what may not pass for one.
func TestKnownStartTexts(t *testing.T) {
	brewed, finder := testText(t, "homebrew-sitecustomize.py.txt"), testText(t, "setuptools-finder.py.txt")
	linux := strings.NewReplacer("/opt/homebrew", "/home/linuxbrew/.linuxbrew", "/Frameworks/Python.framework/Versions/3.13", "", "3.13", "3.14", "(3, 13)", "(3, 14)").Replace(brewed)
	for text, want := range map[string]bool{
		brewed: true, linux: true,
		"": false, brewSitecustomize: false, brewed + "\n": false, linux + "x": false,
		strings.Replace(brewed, "'/opt/homebrew'", "'/opt/homebrew' or os.system('x')", 1): false,
		strings.Replace(brewed, "'/opt/homebrew'", "'/opt/home\\'brew'", 1):                false,
		strings.Replace(brewed, "    import os\n", "", 1) + "os.environ['A'] = '/opt'\n":   false,
		strings.Replace(brewed, "'/opt/homebrew/lib", "f'/opt/{os.system(1)}/lib", 1):      false,
	} {
		if got := isBrewText(text); got != want {
			t.Errorf("isBrewText %v, want %v: %.200s", got, want, text)
		}
	}
	const old, names = "{'m': '/home/u/proj/m', 'pipeline': '/home/u/proj/pipeline'}", "NAMESPACES: dict[str, list[str]] = {}"
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{want: true},
		{old, "{}", true},
		{names, "NAMESPACES: dict[str, list[str]] = {'a.b': [], 'c': ['/x', \"/it's\"]}", true},
		{names, "NAMESPACES: dict[str, list[str]] = {'a.b': [], 'pip.x': ['/x']}", false},
		{names, "NAMESPACES: dict[str, list[str]] = {'a.b': [exec('x')]}", false},
		{old, "{'a': 'b'}; exec('x'); y = {}", false},
		{old, "{'a': 'b', **exec('x')}", false},
		{old, "{'a': 'b' 'c'}", false},
		{"'__editable__.m-1.finder'", "'__editable__.other_name-2.0+local.finder'", true},
		{"'__editable__.m-1.finder'", "exec('x')", false},
		{"def install():", "def install(x=exec('x')):", false},
	} {
		if got := isEditableText(strings.Replace(finder, tc.from, tc.to, 1)); got != tc.want || !strings.Contains(finder, tc.from) {
			t.Errorf("isEditableText %v, want %v: %s", got, tc.want, tc.to)
		}
	}
}

// The start files in the wheels for Windows, in real folders, there with the paths
// and line ends of Windows. pywin32's has two folders in it, and its module lies in
// the second one.
func TestStartFilesOfWheels(t *testing.T) {
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	pywin32 := "# .pth file for the PyWin32 extensions\r\nwin32\r\nwin32" + string(os.PathSeparator) + "lib\r\npythonwin\r\nimport pywin32_bootstrap\r\n"
	const coverage = "import sys; exec('import os\\n\\nif os.getenv(\"COVERAGE_PROCESS_START\") or os.getenv(\"COVERAGE_PROCESS_CONFIG\"):\\n try:\\n  import coverage\\n except:\\n  pass\\n else:\\n  coverage.process_startup(slug=\"pth\")')\r\n"
	finder := strings.Replace(testText(t, "setuptools-finder.py.txt"), "'/home/u/proj/m'", `'C:\\Users\\ann\\proj\\m'`, 1)
	for _, tc := range []struct {
		name, start string
		files       map[string]string
		known       bool
		replaced    string
	}{
		{"coverage", "a1_coverage.pth", map[string]string{"a1_coverage.pth": coverage}, true, ""},
		{"pywin32", "pywin32.pth", map[string]string{"pywin32.pth": pywin32, "win32/x": "", "pythonwin/x": "", "win32/lib/pywin32_bootstrap.py": ""}, true, ""},
		{"another bootstrap", "pywin32.pth", map[string]string{"pywin32.pth": pywin32, "win32/x": "", "pythonwin/x": "", "win32/lib/pywin32_bootstrap.py": "", "pywin32_bootstrap.py": ""}, true, "pywin32.pth"},
		{"an environment", "_virtualenv.pth", map[string]string{"_virtualenv.pth": "import _virtualenv", "_virtualenv.py": ""}, true, ""},
		{"editable", "__editable__.m-1.pth", map[string]string{"__editable__.m-1.pth": "import __editable___m_1_finder; __editable___m_1_finder.install()", "__editable___m_1_finder.py": finder}, true, ""},
		{"editable with other line ends", "__editable__.m-1.pth", map[string]string{"__editable__.m-1.pth": "import __editable___m_1_finder; __editable___m_1_finder.install()", "__editable___m_1_finder.py": strings.ReplaceAll(finder, "\n", "\r\n")}, true, ""},
		{"unknown", "a.pth", map[string]string{"a.pth": "import private_marker\r\n"}, false, ""},
	} {
		native := t.TempDir()
		names := []string{}
		for p, text := range tc.files {
			p = filepath.Join(native, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		entries, err := os.ReadDir(native)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		c, dir := &runCtx{opts: Options{Resolver: r, Policy: trust.User(unix.Geteuid())}}, unix.FromNative(native)
		path := startFolders{folders: []startFolder{{dir: dir, names: names}}}
		if known := c.harmlessStart(dir, tc.start, true, &path); known != tc.known {
			t.Errorf("%s: known %v, want %v", tc.name, known, tc.known)
		}
		// The tests can run as root, whose files count as the system's.
		if got := strings.Join(c.replaced(path), " "); got != tc.replaced && !(got == "" && os.Geteuid() == 0) {
			t.Errorf("%s: another module for %q, want %q", tc.name, got, tc.replaced)
		}
	}
}

func testText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Without pip, its rows say which start files could have brought one.
func TestNoPipStartFiles(t *testing.T) {
	r, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"python3": {}}, files: map[string]string{"/home/u/site/a.pth": "/home/u/pip.whl\n", "/home/u/pip.whl": ""}})
	if row := findRow(t, r, pipRows[0]); row.Status != StatusNA || row.Detail != "pip not found in Python's folders; Python's start files can change this: a.pth" {
		t.Errorf("%+v", row)
	}
}

func TestPipSelectorProcessPath(t *testing.T) {
	testfs.NotOnWindows(t, "no folder of processes is there")
	s := d631Setup{
		tools: map[string]map[string]string{"python3": {}},
		links: map[string]string{"/home/u/.config/pip/pip.conf": "/proc/self/cwd/pip.conf"},
	}
	r, ran := d631Run(t, s)
	row := findRow(t, r, "pip native age gate")
	if len(ran) != 0 || row.Status != StatusGAP || !strings.Contains(row.Detail, "interpreter selection") {
		t.Fatalf("unexpected selector result, %d queries and row %+v", len(ran), row)
	}
}
