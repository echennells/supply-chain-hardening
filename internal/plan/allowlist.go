package plan

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// Rule allows ops on one exact path, or (Dir) on entries directly inside one
// directory, optionally only under some names.
type Rule struct {
	Path  string
	Dir   bool
	Names []string // with Dir: the entry names allowed; empty means any
	Ops   []Op
}

// Allowlist is everything the root step may touch.
type Allowlist struct {
	Rules []Rule
	// Aliases are the platform's own root-owned links on the way to an
	// allowlisted directory (macOS: /etc is /private/etc). A dest's directory
	// must resolve to the allowlisted directory itself or its alias, nowhere else.
	Aliases map[string]string
}

var (
	write   = []Op{WriteFile}
	merge   = []Op{MergeNpmrc}
	mkdir   = []Op{EnsureDir}
	wrapOps = []Op{MoveAside, InstallWrapper}
)

// rootRules is the root allowlist: the /etc files v2 writes (minus what v3
// drops: the root refresh timer and the docker socket shim), npm's global
// config files (merge only), the directories they need, the root-owned record,
// and wrappers for the tools v2 wraps in root-owned bin directories.
var rootRules = []Rule{
	{Path: "/etc/profile.d/supply-chain-hardening.sh", Ops: write},
	{Path: "/etc/profile.d/npq-aliases.sh", Ops: write},
	{Path: "/etc/profile.d/deno-cooldown.sh", Ops: write},
	{Path: "/etc/environment", Ops: write},
	{Path: "/etc/pip.conf", Ops: write},
	{Path: "/etc/uv/uv.toml", Ops: write},
	{Path: "/etc/containers/policy.json", Ops: write},
	{Path: "/etc/containers/registries.conf", Ops: write},
	{Path: "/etc/npmrc", Ops: []Op{WriteFile, MergeNpmrc}},
	{Path: "/usr/etc/npmrc", Ops: merge},
	{Path: "/usr/local/etc/npmrc", Ops: merge},
	{Path: "/var/lib/supply-chain-hardening/record.json", Ops: write},

	{Path: "/etc/uv", Ops: mkdir},
	{Path: "/etc/containers", Ops: mkdir},
	{Path: "/var/lib/supply-chain-hardening", Ops: mkdir},
	{Path: "/usr/local/libexec/supply-chain-hardening", Ops: mkdir},

	{Path: "/usr/local/libexec/supply-chain-hardening", Dir: true, Ops: write},
	{Path: "/usr/local/bin", Dir: true, Names: wrapper.Names, Ops: wrapOps},
	{Path: "/usr/bin", Dir: true, Names: wrapper.Names, Ops: wrapOps},
	{Path: "/usr/local/cargo/bin", Dir: true, Names: []string{"cargo"}, Ops: wrapOps},
}

// DefaultAllowlist is the root allowlist for this platform.
func DefaultAllowlist() Allowlist {
	return Allowlist{Rules: rootRules, Aliases: platformAliases}
}

// Match finds the rule allowing op on dest, and returns the directory dest
// must be found in. dest must already be a clean absolute path.
func (a Allowlist) Match(op Op, dest string) (string, bool) {
	if CheckPath(dest) != nil {
		return "", false
	}
	dir, name := filepath.Dir(dest), filepath.Base(dest)
	for _, r := range a.Rules {
		if !slices.Contains(r.Ops, op) {
			continue
		}
		if !r.Dir && r.Path == dest {
			return dir, true
		}
		if r.Dir && r.Path == dir && (len(r.Names) == 0 || slices.Contains(r.Names, name)) {
			return dir, true
		}
	}
	return "", false
}

// Resolves reports whether physical, where the trust walk found the directory
// lexical, is that directory itself or its platform alias.
func (a Allowlist) Resolves(lexical, physical string) bool {
	if physical == lexical {
		return true
	}
	for from, to := range a.Aliases {
		if lexical == from {
			if physical == to {
				return true
			}
		} else if rest, ok := strings.CutPrefix(lexical, from+"/"); ok && physical == to+"/"+rest {
			return true
		}
	}
	return false
}
