//go:build linux || darwin

package verify

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"golang.org/x/sys/unix"
)

// The main parser runs before command dispatch. Look only for its Python
// selector, treating malformed input as a possible selection. Section names
// are case-sensitive and option names are normalized.
func pipMaySelectPython(body string) bool {
	type value struct{ set, active bool }
	var global, defaults, env value
	var section string
	var selected *value
	indent := -1
	hasGlobal := false
	for line := range strings.Lines(strings.ReplaceAll(body, "\r", "\n")) {
		left := strings.TrimLeft(line, " \t")
		s := strings.TrimSpace(left)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		n := len(line) - len(left)
		if indent >= 0 && n > indent {
			if selected != nil {
				selected.active = true
			}
			continue
		}
		selected = nil
		if strings.HasPrefix(s, "[") && strings.LastIndexByte(s, ']') > 1 {
			section = s[1:strings.LastIndexByte(s, ']')]
			if section == "global" {
				hasGlobal = true
			}
			indent = -1
			continue
		}
		indent = n
		sep := strings.IndexAny(s, "=:")
		if sep <= 0 || section == "" {
			return true
		}
		key := pipEnvKey(pipEnvKey(strings.TrimSpace(s[:sep])))
		if key != "python" {
			continue
		}
		switch section {
		case "global":
			selected = &global
		case "DEFAULT":
			selected = &defaults
		case ":env:":
			selected = &env
		default:
			continue
		}
		if selected.set {
			return true
		}
		*selected = value{true, strings.TrimSpace(s[sep+1:]) != ""}
	}
	if env.active {
		return true
	}
	if !global.set && hasGlobal {
		global = defaults
	}
	return global.active
}

// The filtered child receives HOME and possibly XDG_CONFIG_HOME. It never
// inherits the caller's explicit pip file or XDG system search list.
// Check both apparent and resolved bin prefixes. A shim may obscure the
// actual prefix, so also suppress pip's second dispatch and check readback.
func (c *runCtx) pipStartupBlocked(py string) bool {
	var paths []string
	if !goosDarwin {
		paths = append(paths, "/etc/xdg/pip/pip.conf")
	}
	paths = append(paths, root.PipConfigDir+"/pip.conf")
	if c.opts.Home != "" {
		dir, _ := c.pythonDirs()
		paths = append(paths, filepath.Join(c.opts.Home, ".pip", "pip.conf"), filepath.Join(dir, "pip.conf"))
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
		b, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, path, maxConfigBytes)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil || pipMaySelectPython(string(b)) {
			return true
		}
	}
	return false
}

func (c *runCtx) pipWithheld() {
	for _, gate := range []string{"pip source-build blocking", "pip native age gate"} {
		c.report.add(StatusGAP, EvidencePresent, gate, "cannot confirm which Python pip would use; check interpreter selection and readable pip configuration", rowMeta{class: ClassConfig})
	}
}

// Evaluate each operation against its own value. The same option can be
// printed for multiple files in filename order, not precedence order.
func (c *runCtx) checkPipOverrides(v policy.Version, cfg string) {
	const gate = "pip native age gate"
	for _, section := range []string{"global", "install", "download", "wheel", "index", ":env:"} {
		cut, ambiguous := pipOption(cfg, section, "uploaded-prior-to")
		if ambiguous {
			c.limitGate(gate, StatusWEAK, "pip reports conflicting "+section+" cutoffs; precedence unconfirmed")
			continue
		}
		if section == "global" || cut == "" {
			continue
		}
		if strings.HasPrefix(cut, "P") {
			days, overflow, ok := parsePipDurationDays(cut)
			if !ok || (!overflow && days < (c.wantHours+23)/24) || v.Less(policy.MustVersion("26.1")) {
				c.limitGate(gate, StatusGAP, "pip "+section+" cutoff does not meet the requested age")
			}
		} else if _, ok := parseCutoffTime(cut); ok && !cutoffCoversWindow(cut, c.opts.Now, c.wantHours, false, true) {
			c.limitGate(gate, StatusGAP, "pip "+section+" cutoff does not meet the requested age")
		} else {
			c.limitGate(gate, StatusWEAK, "pip "+section+" uses a separate cutoff; check freshness")
		}
	}
}

func pipOption(out, section, key string) (string, bool) {
	var value string
	found := false
	for line := range strings.Lines(out) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(k) != section+"."+key {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if found && v != value {
			return "", true
		}
		found, value = true, v
	}
	return value, false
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
