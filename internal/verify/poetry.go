//go:build linux || darwin

package verify

import (
	"bytes"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
)

// Recognize a direct venv launcher or pip's long-path shell trampoline.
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

// Only consider the conventional dedicated venv layout. The caller
// checks for competing site directories before using its metadata.
func poetrySite(cfg []byte) string {
	shared, ver, ok := pythonVenvConfig(cfg)
	v, err := policy.ParseVersion(ver)
	if !ok || shared || err != nil || len(v) != 3 || v[0] != 3 || v[1] > 99 {
		return ""
	}
	return "lib/python" + v[:2].String() + "/site-packages"
}

func (c *runCtx) poetryVersion(launcher string) policy.Version {
	if c.isRoot {
		return nil
	}
	r, pol := c.opts.Resolver, c.opts.Policy.WithoutProcessPaths()
	f, err := r.OpenFile(launcher, pol)
	if err != nil {
		return nil
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f.File(), 4096))
	if err != nil {
		return nil
	}
	py := poetryInterpreter(string(head))
	bin := filepath.Dir(f.Path())
	if py == "" || filepath.Base(bin) != "bin" || filepath.Dir(py) != bin || c.projectDir(bin) {
		return nil
	}
	interp, err := r.OpenExec(py, pol)
	if err != nil {
		return nil
	}
	defer interp.Close()
	if c.pythonPathOverride(py) || c.projectDir(filepath.Dir(interp.Path())) {
		return nil
	}

	// Python can prefer a second pyvenv.cfg beside the executable.
	if c.pythonEntry(bin, "pyvenv.cfg") != safefs.Missing {
		return nil
	}
	base := filepath.Dir(bin)
	cfg := c.readPythonRecord(filepath.Join(base, "pyvenv.cfg"), 16384)
	sub := poetrySite(cfg)
	if sub == "" {
		return nil
	}
	// Reject stale config when either the launcher or the resolved
	// executable explicitly names a different Python minor version.
	for _, path := range []string{py, interp.Path()} {
		name := filepath.Base(path)
		if name != "python" && name != "python3" && sub != "lib/"+name+"/site-packages" {
			return nil
		}
	}
	site := filepath.Join(base, sub)
	dir, err := r.OpenDir(site, pol)
	if err != nil {
		return nil
	}
	defer dir.Close()
	if dir.Path() != site {
		return nil
	}
	// A second site can have higher priority. Without running Python
	// we cannot decide between them. A lib64 alias is the same site.
	lib := filepath.Base(filepath.Dir(sub))
	for _, extra := range []string{
		filepath.Join(base, "lib64", lib, "site-packages"),
		filepath.Join(base, "lib", "python3", "dist-packages"),
		filepath.Join(base, "lib", lib, "dist-packages"),
		filepath.Join(base, "local", "lib", lib, "dist-packages"),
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
	const limit = 4096
	names, err := dir.File().Readdirnames(limit + 1)
	if err != nil || len(names) > limit {
		return nil
	}
	// MEASURED on Linux with Poetry 2.5.3: a stale second record
	// made the first sorted match disagree with Poetry's own version.
	record := ""
	for _, name := range names {
		n := strings.ToLower(name)
		if n == "poetry.egg-info" || n == "poetry.dist-info" {
			return nil
		}
		if strings.HasPrefix(n, "poetry-") && (strings.HasSuffix(n, ".dist-info") || strings.HasSuffix(n, ".egg-info")) {
			if record != "" || !strings.HasSuffix(name, ".dist-info") {
				return nil
			}
			record = name
		}
	}
	if record == "" {
		return nil
	}
	path := filepath.Join(site, record, "METADATA")
	return poetryMetadata(record, c.readPythonRecord(path, 65536))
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
	n, err := strconv.Atoi(raw)
	return n, err == nil && strconv.Itoa(n) == raw
}

// Poetry loads poetry.toml beside the nearest pyproject.toml. Ignore
// unrelated ancestors, and let the session override the project setting.
func (c *runCtx) poetryProjectGap(want int) bool {
	hits, _ := c.walkUpFiles("pyproject.toml")
	if len(hits) == 0 {
		return false
	}
	path := filepath.Join(filepath.Dir(hits[0].path), "poetry.toml")
	data, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, path, maxConfigBytes)
	if err != nil {
		return !isNotExist(err)
	}
	days, valid := poetryAge(data, want)
	return !valid || days < want
}
