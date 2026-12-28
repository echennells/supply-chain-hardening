//go:build linux || darwin

package probe

import (
	"path/filepath"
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
		bin := own.resolveUserExec(filepath.Clean(p))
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
		"/usr", "/usr/local", "/opt/conda", "/opt/conda/envs/*",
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
	cellarUVRe  = regexp.MustCompile(`/Cellar/uv/([0-9]+\.[0-9]+\.[0-9]+)(?:_[0-9]+)?/bin/uv$`)
	pipenvPipRe = regexp.MustCompile(`(?m)^__version__ = "26\.0[."]`)
	globQuote   = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)
)

// ownPythons are the patterns of homePythons below home.
func ownPythons(home string) []string {
	if home == "" {
		return nil
	}
	out := make([]string, 0, len(homePythons))
	for _, p := range homePythons {
		out = append(out, globQuote.Replace(home)+"/"+p)
	}
	return out
}

// uvOfTools are the folders with a uv that a tool brought into its own
// environment, or that pip installed there. It reads the same uv.toml.
func uvOfTools(rootHost, home string) []string {
	var dirs []string
	for _, p := range ownPythons(home) {
		for _, f := range globSorted(rootHost, p+"/bin/uv") {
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
func pipDateOnly(r *trust.Resolver, rootHost, home string, bins []string) string {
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
	prefixes := append(slices.Clone(hostPythons), ownPythons(home)...)
	for _, d := range bins {
		prefixes = append(prefixes, globQuote.Replace(filepath.Dir(filepath.Clean(d))))
		for _, name := range []string{"python3", "python", "python3.9"} {
			// An environment's python is a link to the one it was made from.
			if p, err := r.Peek(strings.TrimSuffix(d, "/")+"/"+name, 0); err == nil && p.Exec {
				prefixes = append(prefixes, globQuote.Replace(filepath.Dir(filepath.Dir(p.Path))))
			}
		}
	}
	for i, p := range prefixes {
		if slices.Contains(prefixes[:i], p) {
			continue
		}
		lib := strings.TrimSuffix(p, "/") + "/lib*/python3"
		if f := first(lib + ".9/os.py"); f != "" {
			return "Python 3.9 at " + f
		}
		for _, name := range pipNames {
			if f := first(lib + "*/" + name); f != "" {
				return f
			}
		}
		for _, f := range globSorted(rootHost, lib+"*/site-packages/pipenv/patched/pip/__init__.py") {
			if p, err := r.Peek(f, 4096); err == nil && pipenvPipRe.Match(p.Head) {
				return "pip 26.0 at " + trust.Quote(f)
			}
		}
	}
	return ""
}
