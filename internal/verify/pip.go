//go:build linux || darwin || windows

package verify

import (
	"errors"
	"fmt"
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// scanPipFile walks the bounded INI input once. An empty key marks a
// section header. Continuations belong to the preceding option.
func scanPipFile(body string, visit func(section, key, value string, continuation bool)) bool {
	// Python also strips these separators next to an option delimiter.
	// Treat them as ambiguous anywhere, including in a selector key.
	if !utf8.ValidString(body) || strings.ContainsAny(body, "\x00\x1c\x1d\x1e\x1f") {
		return false
	}
	var section string
	var key string
	indent := -1
	for line := range strings.Lines(strings.ReplaceAll(body, "\r", "\n")) {
		left := strings.TrimLeft(line, " \t")
		s := strings.TrimSpace(left)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		// ConfigParser counts Unicode whitespace too. Refuse unclear
		// indentation rather than promoting a continuation to an option.
		if !strings.HasPrefix(left, s) {
			return false
		}
		n := len(line) - len(left)
		if indent >= 0 && n > indent {
			visit(section, key, s, true)
			continue
		}
		if strings.HasPrefix(s, "[") && strings.LastIndexByte(s, ']') > 1 {
			section = s[1:strings.LastIndexByte(s, ']')]
			visit(section, "", "", false)
			indent = -1
			continue
		}
		indent = n
		sep := strings.IndexAny(s, "=:")
		if sep <= 0 || section == "" {
			return false
		}
		key = pipEnvKey(strings.TrimSpace(s[:sep]))
		visit(section, key, strings.TrimSpace(s[sep+1:]), false)
	}
	return true
}

// The main parser runs before command dispatch. Look only for its Python
// selector, treating malformed input as a possible selection. Section names
// are case-sensitive and option names are normalized.
func pipMaySelectPython(body string) bool {
	type value struct{ set, active bool }
	var global, defaults, env value
	hasGlobal, duplicate := false, false
	valid := scanPipFile(body, func(section, key, text string, continuation bool) {
		if section == "global" {
			hasGlobal = true
		}
		if pipEnvKey(key) != "python" {
			return
		}
		var selected *value
		switch section {
		case "global":
			selected = &global
		case "DEFAULT":
			selected = &defaults
		case ":env:":
			selected = &env
		default:
			return
		}
		if continuation {
			selected.active = true
			return
		}
		if selected.set {
			duplicate = true
		}
		*selected = value{true, text != ""}
	})
	if !valid || duplicate || env.active {
		return true
	}
	if !global.set && hasGlobal {
		global = defaults
	}
	return global.active
}

// pipFileWaits reports whether the system file sets a wait, once and plainly.
func pipFileWaits(body []byte) bool {
	n, set := 0, false
	valid := scanPipFile(string(body), func(section, key, value string, continuation bool) {
		if pipEnvKey(key) == "uploaded-prior-to" && section == "global" {
			n++
			set = key == "uploaded-prior-to" && !continuation && value != ""
		}
	})
	return valid && set && n == 1
}

// Root can inspect the system file only. Require a direct restriction
// and decline to credit ambiguous continuations or source exceptions.
func pipFileBlocksSources(body []byte) bool {
	var global, install string
	ambiguous := false
	seen := map[[2]string]bool{}
	valid := scanPipFile(string(body), func(section, key, value string, continuation bool) {
		// Some parsers normalize a second option prefix. Root cannot
		// establish the installed parser, so accept neither interpretation.
		option := pipEnvKey(key)
		if option != "only-binary" && option != "no-binary" {
			return
		}
		if section != "global" && section != "install" && section != "DEFAULT" && section != ":env:" {
			return
		}
		id := [2]string{section, key}
		if key != option || seen[id] || continuation || value == "" {
			ambiguous = true
		}
		seen[id] = true
		switch {
		case key == "no-binary":
			ambiguous = ambiguous || value != ":none:"
		case section == "global":
			global = value
		case section == "install":
			install = value
		default:
			ambiguous = ambiguous || value != ":all:"
		}
	})
	if install != "" {
		global = install
	}
	return valid && !ambiguous && global == ":all:"
}

// pipReadsData is the first pip that follows XDG_DATA_HOME and XDG_DATA_DIRS
// on macOS (its release notes).
var pipReadsData = policy.MustVersion("26.2")

// pipDataDir is the user's directory of such a pip in this session.
func (c *runCtx) pipDataDir() string {
	return probe.PipDataDir(c.opts.Resolver, c.opts.Policy, c.opts.Home, c.env["XDG_DATA_HOME"])
}

// pipDirsVar is the variable that lists the folders of pip's system file, the
// file that pip reads without it, and whether a listed folder other than that
// one has or may have a pip.conf.
func (c *runCtx) pipDirsVar() (name, file string, held bool) {
	if goosWindows {
		return "", "", true // no variable moves them there
	}
	if goosDarwin {
		return "XDG_DATA_DIRS", root.PipConfigDir + "/pip.conf", c.dataDirsHold("pip", "pip.conf")
	}
	return "XDG_CONFIG_DIRS", "/etc/xdg/pip/pip.conf", c.configDirsHold(c.pipConfigDirs(), "pip", "pip.conf")
}

// pipDirsEnv gives pip's query the session's variables that move its settings
// files, so that a file that pip leaves out here counts as missing. It gives
// them only where sch has read or missed every file that they can lead to:
// another one could name another Python. The switches report that one.
func (c *runCtx) pipDirsEnv() []string {
	var env []string
	if name, _, held := c.pipDirsVar(); !held && c.env[name] != "" {
		env = append(env, name+"="+c.env[name])
	}
	if c.pipDataDir() != "" {
		env = append(env, "XDG_DATA_HOME="+c.env["XDG_DATA_HOME"])
	}
	return env
}

// nameSkippedPipFile adds to a gap of pip that this session's variable keeps
// pip from reading the system file.
func (c *runCtx) nameSkippedPipFile() {
	name, file, held := c.pipDirsVar()
	if held || goosDarwin && (c.pipVer == nil || c.pipVer.Less(pipReadsData)) || !c.mayExist(filepath.Dir(file), "pip.conf") {
		return
	}
	moved := false
	for _, d := range strings.Split(c.env[name], ":") {
		if d = pyStrip(d); sameLocDir(d, filepath.Dir(filepath.Dir(file))) {
			return
		}
		moved = moved || absPath(d)
	}
	for _, row := range pipRows {
		if moved {
			c.addToGap(row, "pip does not read "+file+" in this session, because "+name+" does not list its folder")
		}
	}
}

// The filtered child receives HOME, possibly XDG_CONFIG_HOME, and what
// pipDirsEnv adds. It never inherits the caller's explicit pip file.
// Check both apparent and resolved bin prefixes. A shim may obscure the
// actual prefix, so also suppress pip's second dispatch and check readback.
func (c *runCtx) pipStartupBlocked(py string) bool {
	var paths []string
	if goosWindows {
		paths = c.pipOnWindows(py)
	} else if !goosDarwin {
		paths = append(paths, "/etc/xdg/pip/pip.conf")
	}
	if !goosWindows {
		paths = append(paths, root.PipConfigDir+"/pip.conf")
	}
	if c.opts.Home != "" && !goosWindows {
		dir, _ := c.pythonDirs()
		paths = append(paths, filepath.Join(c.opts.Home, ".pip", "pip.conf"), filepath.Join(dir, "pip.conf"))
		if dir = c.pipDataDir(); dir != "" {
			paths = append(paths, filepath.Join(dir, "pip.conf"))
		}
	}
	if filepath.Base(filepath.Dir(py)) == "bin" {
		paths = append(paths, filepath.Join(filepath.Dir(filepath.Dir(py)), "pip.conf"))
	}
	if f, ok := c.shellFile(py, 0); ok && f.Path != py && filepath.Base(filepath.Dir(f.Path)) == "bin" && filepath.Dir(f.Path) != filepath.Dir(py) {
		paths = append(paths, filepath.Join(filepath.Dir(filepath.Dir(f.Path)), "pip.conf"))
	}

	// With a selector in one file and an empty value in a later file,
	// pip 25.3 kept the selector while 24.3.1 and 26.3.1 cleared it.
	// We cannot ask pip for its version before this check.
	for _, path := range paths {
		b, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy.WithoutProcessPaths(), path, maxConfigBytes)
		if errors.Is(err, unix.ENOENT) || err != nil && c.absentOnWindows(path) {
			continue
		}
		if err != nil || pipMaySelectPython(string(b)) {
			c.pipBlocker = path
			return true
		}
	}
	return false
}

const (
	pipSelector = "cannot confirm which Python pip would use; check interpreter selection and readable pip configuration"
	pipUnclear  = "Python's search paths could not be confirmed. Skipped pip queries"
)

func (c *runCtx) pipWithheld(why string) {
	for _, gate := range []string{"pip source-build blocking", "pip native age gate"} {
		c.report.add(StatusGAP, EvidencePresent, gate, why, rowMeta{class: ClassConfig})
	}
}

func (c *runCtx) limitPipAge(status, detail string) {
	c.limitGate("pip native age gate", status, detail)
}

// After parseCutoffTime, reject the single-digit hours Go accepts but
// pip rejects. Do not credit an offset with hour 24 or minute 60 either.
// Keep these checks local to pip so uv retains its own parsing rules.
func pipClockOK(s string) bool {
	_, clock, timed := strings.Cut(s, "T")
	if !timed {
		return true
	}
	return len(clock) >= 3 && clock[2] == ':' &&
		!strings.Contains(clock, "+24:") && !strings.Contains(clock, "-24:") && !strings.HasSuffix(clock, ":60")
}

// pip accepts a compact numeric offset. Zone-free dates and times use
// local time. Allow a full day for an unknown offset without opening TZ.
func (c *runCtx) pipCommandCutoff(v policy.Version, cut string, overridden bool) (string, string) {
	if cut == "" {
		return "", ""
	}
	if strings.HasPrefix(cut, "P") {
		days, ok := parsePipDurationDays(cut, c.opts.Now)
		if ok && v.Less(policy.MustVersion("26.1")) {
			return StatusGAP, " has a duration, which pip " + v.String() + " refuses. sch apply --fixed-cutoff writes a date in your own file"
		} else if !ok {
			return StatusGAP, " has an invalid or unsupported duration"
		}
		if !overridden && days < (c.wantHours+23)/24 {
			return StatusGAP, " " + pipDays(days) + " is shorter than requested"
		}
		return "", ""
	}

	hours := c.wantHours
	n := len(cut)
	switch {
	case n == len("2006-01-02"):
		hours -= 24
	case n == len("2006-01-02T15:04:05") && !strings.HasSuffix(cut, "Z"):
		hours -= 24
		cut += "Z"
	case n >= len("2006-01-02T15:04:05+0000") && (cut[n-5] == '+' || cut[n-5] == '-'):
		cut = cut[:n-2] + ":" + cut[n-2:]
	}
	// Go permits year zero. Python rejects it. Local conversion at
	// the calendar boundaries is uncertain.
	if _, ok := parseCutoffTime(cut); !ok {
		return StatusWEAK, " format is unconfirmed"
	}
	if strings.HasPrefix(cut, "0000-") {
		return StatusGAP, " has an invalid year"
	}
	localBoundary := hours != c.wantHours && (strings.HasPrefix(cut, "0001-01-01") || strings.HasPrefix(cut, "9999-12-31"))
	if localBoundary || !pipClockOK(cut) {
		return StatusWEAK, " calendar, time or offset is unconfirmed"
	}
	if overridden {
		return "", ""
	}
	if !cutoffCoversWindow(cut, c.opts.Now, hours, false, true) {
		return StatusGAP, " does not meet the requested age"
	}
	if hours != c.wantHours {
		return StatusWEAK, " uses local time. Check its offset and freshness"
	}
	return StatusWEAK, " needs a separate freshness check"
}

// pip lists files in filename order, which cannot establish precedence.
// A short wait is certain only if every possible value falls short.
func (c *runCtx) checkPipOverrides(v policy.Version, cfg string, session bool) {
	var waits []string
	// pip parses global and command settings before the final override.
	// A valid shorter wait can be replaced, but a parse error still stops pip.
	overridden := session
	for _, section := range []string{"global", ":env:", "install", "download", "wheel", "index", "lock"} {
		if section == "global" && !session {
			continue // the caller already graded the default
		}
		// pip 26 applies a literal [:env:] scalar last. An empty
		// session setting clears it. Nonempty cutoffs are graded by
		// the caller. Whitespace alone is not an empty setting.
		if section == ":env:" {
			if session {
				continue
			}
			keys := envSpellings(c.env, "PIP_UPLOADED_PRIOR_TO")
			for _, key := range keys {
				if c.env[key] != "" {
					c.limitPipAge(StatusWEAK, "pip session cutoff contains only whitespace")
				}
			}
			if len(keys) > 0 {
				continue
			}
			// A listing can end inside the key or just before the
			// opening quote. A complete empty value includes its quotes.
			if len(cfg) >= probe.ToolOutputLimit {
				last := cfg[strings.LastIndexByte(cfg, '\n')+1:]
				if last != "" && strings.HasPrefix(":env:.uploaded-prior-to=", last) {
					overridden = true
					continue
				}
			}
		}
		values := pipValues(cfg, section, "uploaded-prior-to")
		if len(values) == 0 {
			continue
		}
		allShort, conflict, mayProtect, allValid := true, false, false, true
		var why string
		for _, cut := range values {
			status, reason := c.pipCommandCutoff(v, cut, overridden)
			allShort = allShort && status == StatusGAP
			allValid = allValid && status == ""
			conflict = conflict || cut != values[0]
			mayProtect = mayProtect || (cut != "" && status != StatusGAP)
			why = reason
		}
		prefix := "pip " + section + " cutoff"
		if allShort {
			if conflict {
				why = " has no reported value meeting the requested age"
			}
			c.limitPipAge(StatusGAP, prefix+why)
			// A short literal still wins over valid command cutoffs.
			// Continue checking for independent parsing failures.
			if section == ":env:" {
				overridden = true
			}
			continue
		}
		if conflict && !(overridden && allValid) {
			why = " has conflicting values. Check file precedence"
		} else if !overridden && why == "" && len(cfg) < probe.ToolOutputLimit {
			if days, ok := parsePipDurationDays(values[0], c.opts.Now); ok {
				waits = append(waits, fmt.Sprintf("%s %s meets %dh", prefix, pipDays(days), c.wantHours))
			}
		}
		if why != "" {
			c.limitPipAge(StatusWEAK, prefix+why)
		}
		// An empty value falls back to the command. A conflict
		// between empty and short cannot protect a short command.
		if section == ":env:" {
			overridden = mayProtect
		}
	}
	if len(waits) != 0 {
		for i := range c.report.Rows {
			row := &c.report.Rows[i]
			if row.Protection == "pip native age gate" {
				detail := strings.Join(waits, "; ")
				if row.Status == StatusOK {
					row.Detail = detail + "; " + row.Detail
				} else {
					row.Detail += "; " + detail
				}
				break
			}
		}
	}
}

// withoutOutranked leaves out the global cutoff of /etc/pip.conf where the
// person's own file has another one, as after sch apply (decision 82). pip
// lists both and says of neither which file it is from. The own file outranks
// the other. So the two files have to account for exactly the values that pip
// lists, and otherwise, as with one more file, the listing stays as it is.
func (c *runCtx) withoutOutranked(out string) string {
	const section, key = "global", "uploaded-prior-to"
	values := pipValues(out, section, key)
	if len(values) != 2 || values[0] == values[1] || len(out) >= probe.ToolOutputLimit {
		return out
	}
	dir, _ := c.pythonDirs()
	own, ok := c.readUserFile(filepath.Join(dir, pipConf))
	etc, _, ok2 := c.systemPipFile()
	if dir == "" || !ok || !ok2 {
		return out
	}
	ours, theirs := parseIniSectionVal(string(own), section, key), parseIniSectionVal(string(etc), section, key)
	if !slices.Contains(values, ours) || !slices.Contains(values, theirs) || ours == theirs {
		return out
	}
	var b strings.Builder
	for line := range strings.Lines(out) {
		if v := pipValues(line, section, key); len(v) == 0 || v[0] != theirs {
			b.WriteString(line)
		}
	}
	return b.String()
}

// systemPipFile is pip's file for all accounts, and its path.
func (c *runCtx) systemPipFile() (data []byte, path string, ok bool) {
	if goosWindows {
		path = systemData("pip", pipConf)
		data, ok = c.readUserFile(path)
		return data, path, ok
	}
	data, ok = c.readTrustedRootFile(root.PipConfigDir, pipConf)
	return data, root.PipConfigDir + "/" + pipConf, ok
}

func pipValues(out, section, key string) []string {
	var values []string
	// Trimming a line would let an unrelated [ :env:] section mask
	// a command cutoff. pip preserves spaces inside section names.
	prefix := section + "." + key + "="
	for line := range strings.Lines(out) {
		v, ok := strings.CutPrefix(line, prefix)
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		values = append(values, v)
	}
	return values
}

func pipOption(out, section, key string) (string, bool) {
	values := pipValues(out, section, key)
	if len(values) == 0 {
		return "", false
	}
	for _, v := range values[1:] {
		if v != values[0] {
			return "", true
		}
	}
	return values[0], false
}

// Accept only plain additions to an existing wheel requirement. A reset
// anywhere in the list, or a value we cannot read, needs a fresh check.
var pipWheelAddition = regexp.MustCompile(`^(:all:|[A-Za-z0-9][A-Za-z0-9_.-]*)$`)

func pipBlocksIndexSources(out string) bool {
	only := ""
	// pip can report a literal [:env:] file section even in a clean
	// child. It follows command settings. Check it for exceptions but
	// still require the underlying global or install restriction.
	for _, section := range []string{"global", "install", ":env:"} {
		v, ambiguous := pipOption(out, section, "only-binary")
		if ambiguous {
			return false
		}
		if section == ":env:" && v != "" {
			for part := range strings.SplitSeq(v, ",") {
				if !pipWheelAddition.MatchString(part) {
					return false
				}
			}
		} else if v != "" {
			only = v
		}
		ex, ambiguous := pipOption(out, section, "no-binary")
		if ambiguous || ex != "" && ex != ":none:" {
			return false
		}
	}
	return only == ":all:"
}
