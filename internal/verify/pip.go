//go:build linux || darwin

package verify

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"golang.org/x/sys/unix"
)

// The main parser runs before command dispatch. Look only for its Python
// selector. Empty values can cancel a lower-priority file. Section names
// are case-sensitive, option names are normalized. Reject ambiguous input.
func pipSelector(body string) (set, active, valid bool) {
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
			return false, false, false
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
			return false, false, false
		}
		*selected = value{true, strings.TrimSpace(s[sep+1:]) != ""}
	}
	if env.active {
		return true, true, true
	}
	if !global.set && hasGlobal {
		global = defaults
	}
	return global.set, global.active, true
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
	var prefixes []string
	if filepath.Base(filepath.Dir(py)) == "bin" {
		prefixes = append(prefixes, filepath.Dir(filepath.Dir(py)))
	}
	if f, ok := c.shellFile(py, 0); ok && f.Path != py && filepath.Base(filepath.Dir(f.Path)) == "bin" {
		prefix := filepath.Dir(filepath.Dir(f.Path))
		if len(prefixes) == 0 || prefix != prefixes[0] {
			prefixes = append(prefixes, prefix)
		}
	}
	read := func(path string) (set, active, ok bool) {
		b, err := probe.ReadSmallFile(c.opts.Resolver, c.opts.Policy, path, maxConfigBytes)
		if errors.Is(err, unix.ENOENT) {
			return false, false, true
		}
		if err != nil {
			return false, false, false
		}
		return pipSelector(string(b))
	}
	selected := false
	for _, p := range paths {
		set, on, ok := read(p)
		if !ok {
			return true
		}
		if set {
			selected = on
		}
	}
	for _, prefix := range prefixes {
		set, on, ok := read(filepath.Join(prefix, "pip.conf"))
		if !ok || on {
			return true
		}
		if set && len(prefixes) == 1 {
			selected = false
		}
	}
	return selected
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
	for _, section := range []string{"global", "install", "download", "wheel", "index"} {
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

func pipBlocksIndexSources(out string) bool {
	only := ""
	for _, section := range []string{"global", "install"} {
		v, ambiguous := pipOption(out, section, "only-binary")
		if ambiguous {
			return false
		}
		if v != "" {
			only = v
		}
		ex, ambiguous := pipOption(out, section, "no-binary")
		if ambiguous || ex != "" && ex != ":none:" {
			return false
		}
	}
	return only == ":all:"
}
