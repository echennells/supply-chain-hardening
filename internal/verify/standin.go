//go:build linux || darwin || windows

package verify

import (
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// A settings file can name variables that sch does not pass on. pnpm 10 leaves
// the whole file out if one of them is missing, and answers from the next file.
// pnpm 11 and 12 and Yarn 4 give no answer at all. (MEASURED 2026-12-26: pnpm
// 10.16.0, 10.25.0, 10.34.10, 11.29.1 and 12.29.0, Yarn 4.10.3 and 4.19.0.)
var fileVariable = regexp.MustCompile(`\$\{([^${}\r\n]+)\}`)

// With one of these the tool takes the default. ${NAME:-} has none for pnpm,
// which then leaves the file out even if NAME is set.
var variableDefault = regexp.MustCompile(`[^:-]+:?-.+`)

// Names that change what the shell, the loader, a version manager, node, pnpm
// or Yarn does. A token is none of them.
var (
	toolVariable = regexp.MustCompile(`(?i)^(?:(?:npm|pnpm)_config_.*|(?:asdf|bash|corepack|dyld|fnm|ld|mise|node|nodenv|nvm|openssl|uv|volta|yarn)_.*|` +
		`destdir|env|gconv_path|glibc_tunables|home|ifs|n_prefix|node|path|prefix|shellopts|te?mp|tmpdir|xdg_config_home)$`)
	tokenVariable = regexp.MustCompile(`(?i)_token$`)
)

// standIns gives a made-up value to each variable in data that the session has
// and child lacks. One that the session lacks stays unset, because the tool
// then does in the session what it does here. The session's own value never
// goes to the tool, only that it is empty. The made-up one is 1: a wait that
// comes from a variable is then reported too short and not as long enough.
// held are the names for which the tool can do something else in the session.
// HOME is never missing: node looks it up. For use-node-version pnpm 10 would
// ask the registry.
func (c *runCtx) standIns(data []byte, child []string) (env, held []string) {
	for line := range strings.Lines(strings.ReplaceAll(string(data), "\r", "\n")) {
		if s := strings.TrimSpace(line); s == "" || s[0] == '#' || s[0] == ';' {
			continue
		}
		// An escaped name needs no value, and one does no harm.
		for _, m := range fileVariable.FindAllStringSubmatch(line, -1) {
			name := m[1]
			value, set := c.env[name]
			passed := slices.ContainsFunc(child, func(e string) bool { return strings.HasPrefix(e, name+"=") })
			switch {
			case set == passed || name == "HOME" || variableDefault.MatchString(name) || slices.Contains(held, name):
			case !set || toolVariable.MatchString(name) && !tokenVariable.MatchString(name) || strings.Contains(line, "use-node-version"):
				held = append(held, name)
			default:
				if value != "" {
					value = "1"
				}
				env = append(env, name+"="+value)
			}
		}
	}
	return env, held
}

// pnpmStandIns does so for the files that pnpm reads its settings from. why is
// what can still make its answers differ from those in the session. Only the
// names in a file are used, so it may be one that other accounts can write:
// Homebrew's folder is open to the administrators.
func (c *runCtx) pnpmStandIns(files ...string) (why string) {
	for _, path := range files {
		if probe.CleanAbsEnv(path) == "" {
			continue
		}
		data, err := probe.Content(c.opts.Resolver, path, maxConfigBytes)
		if err != nil {
			why = "sch could not read " + trust.Quote(path) + ", and pnpm can leave that file out when a variable is missing"
			continue
		}
		env, held := c.standIns(data, c.childEnv)
		c.pnpmEnv = append(c.pnpmEnv, env...)
		if len(held) > 0 {
			why = trust.Quote(path) + " names " + envNameList(held) + ", which sch does not pass on, so pnpm may have answered without that file. Compare with pnpm config get in your own shell"
		}
	}
	return why
}
