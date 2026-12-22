//go:build linux || darwin

package verify

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
)

// Recognize a direct Python launcher or pip's long-path shell trampoline.
// The interpreter is only a location hint. Never execute it or the launcher.
var poetryPython = regexp.MustCompile(`^python(3(\.[0-9]{1,2})?)?$`)

func poetryInterpreter(head string) string {
	line, rest, ok := strings.Cut(head, "\n")
	if !ok || !strings.HasPrefix(line, "#!") {
		return ""
	}
	path := line[2:]
	if path == "/bin/sh" {
		cmd, tail, ended := strings.Cut(rest, "\n")
		const prefix, suffix = "'''exec' ", " \"$0\" \"$@\""
		if !ended || !strings.HasPrefix(tail, "' '''\n") || !strings.HasPrefix(cmd, prefix) || !strings.HasSuffix(cmd, suffix) {
			return ""
		}
		path = strings.TrimSuffix(strings.TrimPrefix(cmd, prefix), suffix)
		if len(path) > 1 && (path[0] == '\'' || path[0] == '"') && path[len(path)-1] == path[0] {
			path = path[1 : len(path)-1]
		} else if strings.ContainsAny(path, " \t") {
			return ""
		}
	} else if strings.ContainsAny(path, " \t") {
		return ""
	}
	if !pythonPath(path) || strings.ContainsAny(path, "'\"\r\n\x00$\\`") || !poetryPython.MatchString(filepath.Base(path)) {
		return ""
	}
	return path
}

// Recognize the complete console scripts used by pip, pipx, uv and the
// tested Linux packages. A shebang alone also matches a forwarding script.
func poetryLauncher(head string) (string, bool) {
	line, body, ok := strings.Cut(head, "\n")
	if !ok || !strings.HasPrefix(line, "#!") {
		return "", false
	}
	noUser := false
	if line == "#!/bin/sh" {
		_, body, _ = strings.Cut(body, "\n' '''\n")
	} else {
		line = "#!" + strings.TrimLeft(line[2:], " \t")
		line, noUser = strings.CutSuffix(line, " -sP")
		head = line + "\n"
	}
	body = strings.TrimPrefix(body, "# -*- coding: utf-8 -*-\n")
	const main = "import sys\nfrom poetry.console.application import main\nif __name__ == '__main__':\n"
	const exit = "    sys.exit(main())\n"
	const pip = "import re\n" + main + "    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n" + exit
	const short = main + "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n" + exit
	const trim = "sys.argv[0].endswith('.exe'):\n        sys.argv[0] = sys.argv[0][:-4]\n"
	const rpm = main + "    if " + trim + exit
	const uv = main + "    if sys.argv[0].endswith('-script.pyw'):\n        sys.argv[0] = sys.argv[0][:-11]\n    elif " + trim + exit
	switch body {
	case pip, strings.ReplaceAll(pip, "'", "\""), short, rpm, strings.ReplaceAll(uv, "'", "\""):
		return poetryInterpreter(head), noUser
	}
	return "", false
}

// A launcher, the package and a unique version record must agree. A
// script directory or plain path added by a .pth file can shadow a site.
type poetryRecords struct {
	site, record string
}

func (r *poetryRecords) inspect(path string, names []string) bool {
	for _, name := range names {
		n := asciiLower(name)
		switch {
		case n == "poetry" && filepath.Base(path) != "bin":
			if r.site != "" {
				return false
			}
			r.site = path
		case n == "poetry.py" || n == "poetry.pyc" || n == "poetry.egg-info" || n == "poetry.dist-info":
			return false
		case strings.HasPrefix(n, "poetry-") && !strings.HasPrefix(n, "poetry-plugin-") &&
			(strings.HasSuffix(n, ".dist-info") || strings.HasSuffix(n, ".egg-info")):
			if r.record != "" || !strings.HasSuffix(name, ".dist-info") {
				return false
			}
			r.record = filepath.Join(path, name)
		}
	}
	return true
}

func (c *runCtx) poetryVersion(launcher string) policy.Version {
	if c.isRoot || c.env["PYTHONPATH"] != "" || c.env["PYTHONHOME"] != "" || c.env["PYTHONPLATLIBDIR"] != "" {
		return nil
	}
	r, pol := c.opts.Resolver, c.opts.Policy.WithoutProcessPaths()
	f, err := r.OpenFile(launcher, pol)
	if err != nil {
		return nil
	}
	defer f.Close()
	head := pythonRecordBytes(f, f.Path(), 4096)
	py, noUser := poetryLauncher(string(head))
	bin := filepath.Dir(f.Path())
	if py == "" || filepath.Base(bin) != "bin" || c.projectDir(bin) || c.pythonPathOverride(py) {
		return nil
	}
	interp, err := r.OpenExec(py, pol)
	if err != nil {
		return nil
	}
	defer interp.Close()
	if c.projectDir(filepath.Dir(interp.Path())) {
		return nil
	}
	var rec poetryRecords
	check := pythonStartup{c: c, dirs: 64, remaining: 16384, bytes: 1 << 20, inspect: rec.inspect}
	pyBin, err := r.OpenDir(filepath.Dir(py), pol)
	if err != nil {
		return nil
	}
	defer pyBin.Close()
	if c.pythonEntry(pyBin.Path(), "pyvenv.cfg") != safefs.Missing {
		return nil
	}
	base := filepath.Dir(pyBin.Path())
	shared := pyBin.Path() == "/usr/bin"
	minor := filepath.Base(interp.Path())
	if shared {
		if c.pythonEntry(base, "pyvenv.cfg") != safefs.Missing {
			return nil
		}
	} else {
		if pyBin.Path() != bin {
			return nil
		}
		cfg := c.readPythonRecord(filepath.Join(base, "pyvenv.cfg"), 16384)
		share, version, ok := pythonVenvConfig(cfg)
		v, err := policy.ParseVersion(version)
		if !ok || err != nil || len(v) != 3 || v[0] != 3 || v[1] > 99 {
			return nil
		}
		shared = share
		minor = "python" + v[:2].String()
		for _, path := range []string{py, interp.Path()} {
			name := filepath.Base(path)
			if name != "python" && name != "python3" && name != minor {
				return nil
			}
		}
		site := filepath.Join(base, "lib", minor, "site-packages")
		if !check.dir(site, pythonSiteDir) {
			return nil
		}
		// Only accept an additional site when it aliases the same one.
		for _, extra := range []string{
			filepath.Join(base, "lib64", minor, "site-packages"),
			filepath.Join(base, "lib", "python3", "dist-packages"),
			filepath.Join(base, "lib", minor, "dist-packages"),
			filepath.Join(base, "local", "lib", minor, "dist-packages"),
		} {
			h, err := r.OpenDir(extra, pol)
			if isNotExist(err) {
				continue
			}
			if err != nil {
				return nil
			}
			h.Close()
			if h.Path() != site {
				return nil
			}
		}
	}
	if shared {
		if goosDarwin || filepath.Dir(interp.Path()) != "/usr/bin" || !strings.HasPrefix(minor, "python3.") || !poetryPython.MatchString(minor) {
			return nil
		}
		check.user = !noUser && len(probe.WithPythonUserSite(nil, c.env["PYTHONNOUSERSITE"])) == 0
		if check.user && (c.env["PYTHONUSERBASE"] != "" || !check.dir(filepath.Join(c.opts.Home, ".local/lib", minor, "site-packages"), pythonSiteDir)) {
			return nil
		}
		// Debian-family dist-packages and Fedora's split pure/arch sites.
		for _, path := range []string{
			"/usr/local/lib/" + minor + "/dist-packages", "/usr/lib/python3/dist-packages",
			"/usr/local/lib/" + minor + "/site-packages", "/usr/local/lib64/" + minor + "/site-packages",
			"/usr/lib/" + minor + "/site-packages", "/usr/lib64/" + minor + "/site-packages",
		} {
			if !check.dir(path, pythonSiteDir) {
				return nil
			}
		}
	}
	if !check.dir(bin, pythonLibraryDir) {
		return nil
	}
	for _, dir := range []string{"/usr/lib/" + minor, "/usr/lib64/" + minor} {
		if !check.dir(dir, pythonLibraryDir) || !check.dir(filepath.Join(dir, "lib-dynload"), pythonLibraryDir) {
			return nil
		}
	}
	if check.apport && check.shadowApport || check.distutils && check.shadowDistutils || rec.site == "" || filepath.Dir(rec.record) != rec.site {
		return nil
	}
	path := filepath.Join(rec.site, "poetry", "console", "application.py")
	app, err := r.OpenFile(path, pol)
	if err != nil {
		return nil
	}
	defer app.Close()
	if app.Path() != path || app.Info().Size == 0 {
		return nil
	}
	return poetryMetadata(filepath.Base(rec.record), c.readPythonRecord(filepath.Join(rec.record, "METADATA"), 65536))
}

// Check ownership and mode through the same descriptor as the read.
// Redirected records cannot identify an installation at this path.
func (c *runCtx) readPythonRecord(path string, limit int64) []byte {
	f, err := c.opts.Resolver.OpenFile(path, c.opts.Policy.WithoutProcessPaths())
	if err != nil {
		return nil
	}
	defer f.Close()
	return pythonRecordBytes(f, path, limit)
}

func poetryMetadata(record string, data []byte) policy.Version {
	if !utf8.Valid(data) {
		return nil
	}
	var name, ver, last string
	for _, b := range bytes.Split(data, []byte{'\n'}) {
		line := strings.TrimSuffix(string(b), "\r")
		if line == "" {
			break
		}
		if strings.ContainsAny(line, "\r\x00") {
			return nil
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last == "" || last == "name" || last == "version" {
				return nil
			}
			continue
		}
		key, val, has := strings.Cut(line, ":")
		if !has || key == "" || strings.IndexFunc(key, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
			return nil
		}
		last = asciiLower(key)
		switch last {
		case "name":
			if name != "" || asciiLower(strings.Trim(val, " \t")) != "poetry" {
				return nil
			}
			name = "poetry"
		case "version":
			verstr := strings.Trim(val, " \t")
			if ver != "" || verstr == "" || len(verstr) > 32 {
				return nil
			}
			ver = verstr
		}
	}
	v, err := policy.ParseVersion(ver)
	if name == "" || err != nil || len(v) != 3 || record != "poetry-"+ver+".dist-info" {
		return nil
	}
	return v
}

// Only credit an unambiguous positive decimal integer. A missing key in a
// project file inherits the user value, so distinguish absence from error.
func poetryAge(data []byte, inherited int) (days int, valid bool) {
	t := readTableSettings(string(data), true, "solver")
	if t == nil {
		return 0, false
	}
	raw, present := t["solver.min-release-age"]
	if !present {
		return inherited, true
	}
	digits := strings.TrimPrefix(raw, "+")
	n, err := strconv.Atoi(digits)
	return n, err == nil && n >= 0 && strconv.Itoa(n) == digits
}

// Poetry loads poetry.toml beside the nearest pyproject.toml. Ignore
// unrelated ancestors, and let the session override the project setting.
func (c *runCtx) poetryProjectGap(want int) bool {
	// Only the location of the project marker matters. It can exceed
	// the config read limit, and HOME itself can contain the project.
	dir := probe.CleanAbsEnv(c.opts.WorkDir)
	if dir == "" || c.isRoot || c.skipWorkdir {
		return false
	}
	for depth := 0; depth < 64; depth++ {
		// A writable ancestor such as /tmp prevents a trusted read.
		// Metadata alone can still establish absence. Never use it to
		// authorize reading a policy that does exist.
		_, markerErr := c.opts.Resolver.LookForChild(filepath.Join(dir, "pyproject.toml"))
		if !isNotExist(markerErr) {
			path := filepath.Join(dir, "poetry.toml")
			if _, err := c.opts.Resolver.LookForChild(path); isNotExist(err) {
				return false
			} else if err != nil || markerErr != nil {
				return true
			}
			data, ok := c.readUserFile(path)
			days, valid := poetryAge(data, want)
			return !ok || !valid || days < want
		}
		if dir == "/" {
			return false
		}
		dir = filepath.Dir(dir)
	}
	return true
}
