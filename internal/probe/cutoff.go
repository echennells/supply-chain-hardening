//go:build linux || darwin || windows

package probe

import (
	filepath "path"
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// uvDateOnly says why uv.toml has to hold a date: a uv in dirs that is older
// than 0.9.17, which refuses the whole file at a span, or one that does not
// say its version. The first such uv ends the search.
func (search *toolSearch) uvDateOnly(dirs, env []string) string {
	own := *search // a uv that is not asked here is no news for the other notes
	own.withheld = false
	for _, d := range dirs {
		p := strings.TrimSuffix(d, "/") + "/uv"
		if !onPath(own.r, "uv", []string{d}) {
			continue
		}
		// Homebrew's folders are open to a group, so sch runs nothing there.
		// The folder of its uv is named after the version.
		if f, err := own.r.Peek(p, 0); err == nil {
			if m := cellarUVRe.FindStringSubmatch(f.Path); m != nil {
				if v := parseSemverPtr(m[1]); v != nil && !v.Less(policy.MustVersion("0.9.17")) {
					continue
				}
			}
		}
		// After a link, ".." is not the folder that Clean makes of it. A path
		// with one is not run, so the uv there counts as old.
		if !slices.Contains(strings.Split(p, "/"), "..") {
			p = filepath.Clean(p)
		}
		bin := own.resolveUserExec(p)
		if bin == "" {
			return trust.Quote(p) + ", which sch does not run"
		}
		out, ok := own.query("uv", bin, env, "--version")
		v := parseSemverPtr(firstLine(out))
		if !ok || v == nil {
			return trust.Quote(p) + ", which does not say its version"
		}
		if v.Less(policy.MustVersion("0.9.17")) {
			return trust.Quote(p) + ", which is uv " + v.String()
		}
	}
	return ""
}

// Folders in which one more Python, or the environment of a tool, has its
// own lib folder, below the home folder and below the root.
var (
	homePythons = []string{
		".local", ".pyenv/versions/*", ".asdf/installs/python/*", ".local/share/mise/installs/python/*",
		".local/share/uv/python/*", ".local/share/uv/tools/*",
		// pipx keeps the pip that it runs in shared.
		".local/share/pipx/venvs/*", ".local/share/pipx/shared", ".local/pipx/venvs/*", ".local/pipx/shared",
		"Library/Application Support/pipx/venvs/*", "Library/Application Support/pipx/shared",
		".local/share/virtualenvs/*", ".virtualenvs/*", ".venvs/*", ".venv", "venv",
		".cache/pypoetry/virtualenvs/*", "Library/Caches/pypoetry/virtualenvs/*",
		"miniconda3", "miniconda3/envs/*", "anaconda3", "anaconda3/envs/*", "miniforge3", "miniforge3/envs/*",
		"mambaforge", "mambaforge/envs/*", "micromamba", "micromamba/envs/*", ".local/share/mamba/envs/*", ".conda/envs/*",
	}
	hostPythons = []string{
		"/usr", "/usr/local", "/opt/conda", "/opt/conda/envs/*", "/opt/miniconda3", "/opt/miniconda3/envs/*",
		"/opt/anaconda3", "/opt/anaconda3/envs/*", "/opt/miniforge3", "/opt/miniforge3/envs/*",
		// macOS: python.org, Apple's, and Homebrew's, of which one is on PATH.
		"/Library/Frameworks/Python.framework/Versions/3.*",
		"/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.*",
		"/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.*",
		"/opt/homebrew/opt/python@3.*/Frameworks/Python.framework/Versions/3.*",
		"/usr/local/opt/python@3.*/Frameworks/Python.framework/Versions/3.*",
	}
	// Where a lib/python3.N folder holds a pip: the installed one, the one
	// that python -m venv installs, and the one of virtualenv.
	pipNames = []string{
		"site-packages/pip-26.0*-info", "dist-packages/pip-26.0*-info",
		"ensurepip/_bundled/pip-26.0*.whl",
		"site-packages/virtualenv/seed/wheels/embed/pip-26.0*.whl",
	}
	pythonNameRe = regexp.MustCompile(`/python3\.[0-9]+$`)
	cellarUVRe   = regexp.MustCompile(`/Cellar/uv/([0-9]+\.[0-9]+\.[0-9]+)(?:_[0-9]+)?/bin/uv$`)
	pipenvPipRe  = regexp.MustCompile(`(?m)^__version__ = "26\.0[."]`)
	globQuote    = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)
)

// ownPythons are the patterns of homePythons below home, and those of the
// version managers whose folder the session names.
func ownPythons(home string, env map[string]string) []string {
	out := make([]string, 0, len(homePythons))
	if home != "" {
		for _, p := range homePythons {
			out = append(out, globQuote.Replace(home)+"/"+p)
		}
	}
	for _, m := range [][2]string{{"PYENV_ROOT", "versions/*"}, {"MISE_DATA_DIR", "installs/python/*"}, {"ASDF_DATA_DIR", "installs/python/*"}} {
		if d := cleanAbsEnv(env[m[0]]); d != "" {
			out = append(out, globQuote.Replace(d)+"/"+m[1])
		}
	}
	return out
}

// uvOfTools are the folders with a uv that a tool brought into its own
// environment, that pip installed there, or that mise or asdf keeps, maybe for
// one project. It reads the same uv.toml.
func uvOfTools(rootHost, home string, env map[string]string) []string {
	var patterns, dirs []string
	for _, p := range ownPythons(home, env) {
		patterns = append(patterns, p+envPrograms+"uv"+exeSuffix)
	}
	for _, m := range [][2]string{{"MISE_DATA_DIR", ".local/share/mise"}, {"ASDF_DATA_DIR", ".asdf"}} {
		d := cleanAbsEnv(env[m[0]])
		if d == "" && home != "" {
			d = home + "/" + m[1]
		}
		if d != "" {
			// mise keeps the folder of the archive: installs/uv/0.9.16/uv-x86_64-unknown-linux-musl/uv.
			uv := globQuote.Replace(d) + "/installs/uv/*"
			patterns = append(patterns, uv+"/uv"+exeSuffix, uv+"/*/uv"+exeSuffix)
		}
	}
	for _, p := range patterns {
		for _, f := range globSorted(rootHost, p) {
			dirs = append(dirs, filepath.Dir(f))
		}
	}
	return dirs
}

// pipDateOnly says why pip.conf has to hold a date: a pip 26.0, which stops
// with an error at a wait in days, even where the environment has a date, or
// Python 3.9, for which pip 26.0.1 stays the last one (pip 26.1 needs Python
// 3.10). It looks for their files next to the programs in bins and in the
// usual places, and runs nothing. Whoever owns such a file, the date is the
// answer that always works. pip before 26.0 ignores either form.
func pipDateOnly(r *trust.Resolver, rootHost, home string, env map[string]string, bins []string) string {
	first := func(pattern string) string {
		if ms := globSorted(rootHost, pattern); len(ms) != 0 {
			return trust.Quote(ms[0])
		}
		return ""
	}
	// The wheels that Debian and Fedora keep for python -m venv.
	if f := first("/usr/share/python*wheels/pip-26.0*.whl"); f != "" {
		return f
	}
	// What macOS's Pythons install for the person has no version in its name.
	if home != "" {
		if f := first(globQuote.Replace(home) + "/Library/Python/3.*/lib/python/site-packages/pip-26.0*-info"); f != "" {
			return f
		}
	}
	prefixes := append(slices.Clone(hostPythons), ownPythons(home, env)...)
	for _, d := range bins {
		for _, p := range pythonPrefixes(d) {
			prefixes = append(prefixes, globQuote.Replace(p))
		}
		d = strings.TrimSuffix(d, "/") + "/"
		programs := []string{d + "python3", d + "python", d + "pip", d + "pip3"}
		for _, f := range globSorted(rootHost, globQuote.Replace(d)+"python3.*") {
			if pythonNameRe.MatchString(f) { // not python3.12-config
				programs = append(programs, f)
			}
		}
		for _, f := range programs {
			// An environment's python is a link to the one it was made from, and
			// pip can be a link into an environment.
			for _, f := range programFiles(f) {
				if p, err := r.Peek(f, 0); err == nil && p.Exec {
					for _, p := range pythonPrefixes(filepath.Dir(p.Path)) {
						prefixes = append(prefixes, globQuote.Replace(p))
					}
				}
			}
		}
	}
	for i, p := range prefixes {
		if slices.Contains(prefixes[:i], p) {
			continue
		}
		p = strings.TrimSuffix(p, "/")
		if f := first(python39(p)); f != "" && first(anyPython(p)) != "" {
			return "Python 3.9 at " + f
		}
		for _, name := range pipNames {
			if f := first(inLib(p, name)); f != "" {
				return f
			}
		}
		for _, f := range globSorted(rootHost, inLib(p, "site-packages/pipenv/patched/pip/__init__.py")) {
			if p, err := r.Peek(f, 4096); err == nil && pipenvPipRe.Match(p.Head) {
				return "pip 26.0 at " + trust.Quote(f)
			}
		}
	}
	return ""
}
