package root

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// Op names what a root step does, for the allowlist.
type Op string

const (
	OpWriteFile  Op = "write_file"
	OpEnsureDir  Op = "ensure_dir"
	OpWrap       Op = "wrap" // move the tool aside and put the sch wrapper in its place
	OpMergeNpmrc Op = "merge_npmrc"
	OpMergeEnv   Op = "merge_env"
)

// Rule allows ops on one exact path, or (Dir) on entries directly inside one
// directory under the names listed. There is no "any name" rule.
type Rule struct {
	Path  string
	Dir   bool
	Names []string // with Dir: the entry names allowed (required)
	Ops   []Op
}

// Allowlist is everything the root step may touch. Root computes its steps
// itself; the allowlist is the check that its computation stays in bounds.
type Allowlist struct {
	Rules []Rule
	// Aliases are the platform's own root-owned links on the way to an
	// allowlisted directory (macOS: /etc is /private/etc; ostree: /usr/local is
	// /var/usrlocal). A dest's directory must resolve to the allowlisted
	// directory itself or its alias, nowhere else. The trust walk follows only
	// root-owned links, so only a root-owned alias can be reached.
	Aliases map[string]string
}

var (
	write = []Op{OpWriteFile}
	merge = []Op{OpMergeNpmrc}
	mkdir = []Op{OpEnsureDir}
	wrap  = []Op{OpWrap}
)

// rootRules is the root allowlist: the /etc files v2 writes (minus what v3
// drops: the root refresh timer and the docker socket shim), npm's global
// config files (merge only), the record, its private half (decision 2 as
// amended, XR1-2) and their directory, and wrappers for
// the tools v2 wraps in root-owned bin directories. Nothing in
// /usr/local/libexec yet: root installs no helper there until a pinned,
// verified download exists, and then under exact names. Auxiliary files root
// creates inside an already-allowlisted directory (RecordDir/.lock, .sch-*
// staging temps, and 0600 overwrite copies) are reached through that
// directory's handle under fixed or generated names and are not Match targets.
var rootRules = []Rule{
	{Path: "/etc/profile.d/supply-chain-hardening.sh", Ops: write},
	{Path: "/etc/profile.d/npq-aliases.sh", Ops: write},
	{Path: "/etc/profile.d/deno-cooldown.sh", Ops: write},
	{Path: "/etc/environment", Ops: []Op{OpWriteFile, OpMergeEnv}},
	{Path: "/etc/pip.conf", Ops: write},
	{Path: "/etc/uv/uv.toml", Ops: write},
	{Path: "/etc/containers/policy.json", Ops: write},
	{Path: "/etc/containers/registries.conf", Ops: write},
	{Path: "/etc/npmrc", Ops: []Op{OpWriteFile, OpMergeNpmrc}},
	{Path: "/usr/etc/npmrc", Ops: merge},
	{Path: "/usr/local/etc/npmrc", Ops: merge},
	{Path: RootHome + "/.yarnrc.yml", Ops: write},
	{Path: RootHome + "/.cargo/cooldown.toml", Ops: write},
	{Path: RootHome + "/.config/composer/config.json", Ops: write},
	{Path: RootHome + "/.composer/config.json", Ops: write},
	{Path: RecordDir + "/" + RecordName, Ops: write},
	{Path: RecordDir + "/" + PrivateName, Ops: write},
	{Path: RecordDir + "/" + safefs.ApplyPending, Ops: write},

	{Path: "/etc/uv", Ops: mkdir},
	{Path: "/etc/containers", Ops: mkdir},
	{Path: "/usr/etc", Ops: mkdir},
	{Path: "/usr/local/etc", Ops: mkdir},
	{Path: RootHome + "/.cargo", Ops: mkdir},
	{Path: RootHome + "/.config", Ops: mkdir},
	{Path: RootHome + "/.config/composer", Ops: mkdir},
	{Path: RecordDir, Ops: mkdir},

	{Path: "/usr/local/bin", Dir: true, Names: wrapper.Names, Ops: wrap},
	{Path: "/usr/bin", Dir: true, Names: wrapper.Names, Ops: wrap},
	{Path: "/usr/local/cargo/bin", Dir: true, Names: []string{"cargo"}, Ops: wrap},
}

// DefaultAllowlist is the root allowlist for this platform: rootRules, and
// on macOS merge_env on /etc/zshenv (envlayer.go).
func DefaultAllowlist() Allowlist {
	return Allowlist{Rules: platformRules(), Aliases: platformAliases}
}

// Match finds the rule allowing op on dest, and returns the directory dest
// must be found in.
func (a Allowlist) Match(op Op, dest string) (string, bool) {
	if checkPath(dest) != nil {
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
		if r.Dir && r.Path == dir && slices.Contains(r.Names, name) {
			return dir, true
		}
	}
	return "", false
}

// MatchFileOp checks whether dest is an allowlisted file target (write_file,
// merge_npmrc, or merge_env) without expanding the allowlist.
func (a Allowlist) MatchFileOp(dest string) (Op, string, bool) {
	for _, op := range []Op{OpWriteFile, OpMergeNpmrc, OpMergeEnv} {
		if dir, ok := a.Match(op, dest); ok {
			return op, dir, true
		}
	}
	return "", "", false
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
