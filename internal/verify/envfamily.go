package verify

import (
	"fmt"
	filepath "path"
	"slices"
	"sort"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
)

// Decision 59: verify stops listing a tool's bad session variables one by
// one. Each covered tool's own variable family, read by that tool's own name
// rule, is checked against a reviewed list, and any name in it that verify
// neither judges (the redirect row's values, the env layer's own names, the
// switches of decisions 55, 58 and 59) nor has on the list is named, value
// omitted, on a WEAK row of its own: verify cannot say it leaves the tool's
// gates alone. A name goes on the list only where the tool's source, at the
// stated version, shows it cannot change release age, install scripts, the
// registry, where settings or code are read from, or what code runs. Some are
// harmless only at one value (the tool's own, asked in a clean environment);
// those carry ok.
//
// The list holds the names that real environments set, measured in round
// 2E-zshenv-followup2-6 (x6-scriptenv.sh, x6-src*.sh, the official images,
// the devcontainer images, the GitHub runners): what npm run, npx, pnpm run
// (10.34.10, 11.29.1, 12.29.0), yarn run, bun run and a Corepack shim put
// into a script's environment, and what the node, python, ruby, php, rust
// and composer images and the GitHub runner images export. What still shows
// there, and why, is in the round notes and the README.
type famEntry struct {
	why string                         // what the tool does with it, and the source read
	ok  func(c *runCtx, v string) bool // nil: harmless at any value; else only while ok
}

type envFamily struct {
	label string   // for the row
	tools []string // findTool names whose rows it can change; counted only when one was found
	// in reports whether name is in the family, by its tool's own name
	// rule, and the setting it reads it as.
	in    func(name string) (key string, ok bool)
	allow map[string]famEntry
}

// The tool versions read for each list.
const (
	famVerNpm      = "npm 11.21.3 and 10.9.9, pnpm 10.34.10"
	famVerPnpm     = "pnpm 10.34.10, 11.29.1, 12.29.0"
	famVerYarn     = "yarn 4.19.0, Yarn Classic 1.22.22"
	famVerCorepack = "Corepack 0.36.0"
)

var envFamilies = []envFamily{
	{label: "npm", tools: []string{"npm", "pnpm", "yarn", "bun"},
		in: func(k string) (string, bool) {
			if !hasPrefixFold(k, nsNpm) {
				return "", false
			}
			return npmEnvKey(k[len(nsNpm):]), true
		},
		allow: map[string]famEntry{
			"audit":           {why: famVerNpm + ": whether npm install also sends an audit report and prints its counts; it blocks nothing (definitions.js); pnpm runs no audit on install"},
			"fund":            {why: famVerNpm + ": the funding message after install"},
			"update-notifier": {why: famVerNpm + ": the notice that a newer npm or pnpm exists"},
			"loglevel":        {why: famVerNpm + ": how much is logged"},
			"reporter":        {why: famVerNpm + ": pnpm's output reporter"},
			"save-exact": {why: famVerNpm + ": whether npm install writes an exact version into package.json instead of a range; sch writes true (decision 47), and only true is on the list",
				ok: func(c *runCtx, v string) bool { return v == "true" }},
			// Yarn Classic's yarn run exports its whole config as npm_config_
			// names (cli.js, Yarn Classic 1.22.22): these are its defaults.
			"save-prefix":         {why: famVerNpm + ", " + famVerYarn + ": the range operator written into package.json (^ is the default); what installs goes through the gates either way"},
			"init-license":        {why: famVerNpm + ", " + famVerYarn + ": only the default license npm init and yarn init write"},
			"init-version":        {why: famVerNpm + ", " + famVerYarn + ": only the default version npm init and yarn init write"},
			"ignore-optional":     {why: famVerYarn + ": whether Yarn Classic skips optional dependencies; npm and pnpm 10 have no such setting; what installs goes through the gates either way"},
			"argv":                {why: famVerNpm + ", " + famVerYarn + ": Yarn Classic puts its own command line here for scripts (nopt output) and reads it back as no setting; npm 11 and pnpm 10 define no argv setting"},
			"version-git-message": {why: famVerYarn + ": only yarn version's commit message; npm 11 and pnpm 10 define no such setting (npm's is message)"},
			"version-tag-prefix":  {why: famVerYarn + ": only yarn version's tag prefix; npm 11 and pnpm 10 define no such setting"},
			"version-git-tag":     {why: famVerYarn + ": only whether yarn version tags; npm 11 and pnpm 10 define no such setting"},
			"version-git-sign":    {why: famVerYarn + ": only whether yarn version signs its tag; npm 11 and pnpm 10 define no such setting"},
			"version-commit-hooks": {why: famVerYarn + ": whether yarn version's commit skips the repository's git hooks; only true, the default (the hooks run as without it)",
				ok: func(c *runCtx, v string) bool { return v == "true" }},
			"strict-ssl": {why: famVerNpm + ", " + famVerYarn + ": whether the registry's TLS certificate is checked; only true, the default",
				ok: func(c *runCtx, v string) bool { return v == "true" }},
			"bin-links": {why: famVerNpm + ", " + famVerYarn + ": whether package executables are linked into node_modules/.bin; only true, the default",
				ok: func(c *runCtx, v string) bool { return v == "true" }},
			"minimum-release-age-strict": {why: famVerPnpm + ": pnpm 10 run passes the value from pnpm's rc on to scripts; pnpm 11 and 12 do not read this spelling (decision 48, MEASURED); only true, which can only make pnpm stricter",
				ok: func(c *runCtx, v string) bool { return v == "true" }},
			"frozen-lockfile": {why: famVerPnpm + ": whether pnpm install refuses to change the lockfile; either way what it installs goes through the gates (pnpm 10 run passes it on, empty)"},
			"user-agent":      {why: famVerNpm + ": the User-Agent request header"},
			"noproxy":         {why: famVerNpm + ": hosts that bypass a proxy; what is fetched, and from which registry, does not change"},
			"npm-version":     {why: famVerNpm + ": npm keeps it internal (@npmcli/config internalEnv) and only passes it on to scripts; pnpm 10 has no such setting"},
			"global-prefix":   {why: famVerNpm + ": npm sets it for scripts and does not read it back (internalEnv; the global prefix comes from PREFIX, the prefix setting or node's path); pnpm 10 has no such setting"},
			"local-prefix":    {why: famVerNpm + ": as global-prefix (bun run sets it too)"},
			"_jsr-registry": {why: famVerPnpm + ": pnpm 10 passes its own @jsr:registry to scripts under this name; read back it is the key _jsr-registry, which no tool takes as a registry",
				ok: func(c *runCtx, v string) bool { return v == "https://npm.jsr.io/" }},
			"verify-deps-before-run": {why: famVerPnpm + ": whether pnpm run first checks, or installs, the dependencies; an install it starts is gated as any other (pnpm run sets it to false for its scripts)"},
			"verify-store-integrity": {why: famVerPnpm + ": sch writes true to pnpm's rc and pnpm run passes it on; only true, which checks the store's files",
				ok: func(c *runCtx, v string) bool { return v == "true" }},
			"init-module": {why: famVerNpm + ": the module npm init loads; only npm's own, or its default ~/.npm-init.js (npm run passes it on)",
				ok: func(c *runCtx, v string) bool {
					return sameCleanPath(v, c.npmOwn("init-module")) || (c.opts.Home != "" && sameCleanPath(v, filepath.Join(c.opts.Home, ".npm-init.js")))
				}},
			"npm-globalconfig": {why: famVerNpm + ": pnpm 10 run passes its own npm-globalconfig to scripts and pnpm 10 does not read it back (MEASURED, x6-more.sh: a pnpmfile= and a minimum-release-age=0 in the file it named were not taken); npm has no such setting"},
			"registry": {why: famVerNpm + ": the registry; compare the value separately for each reader",
				ok: func(c *runCtx, v string) bool {
					return len(c.registryReaders(v)) == 0
				}},
			"node-gyp": {why: famVerNpm + ": the node-gyp a build runs; only the one bundled with the npm or pnpm verify found (npm run and pnpm run pass theirs on)",
				ok: func(c *runCtx, v string) bool { return c.ownNodeGyp(v) }},
			"_auth":      {why: famVerNpm + ": a credential for the default registry; it does not change what is installed or from where"},
			"_authtoken": {why: famVerNpm + ": as _auth"},
			"_password":  {why: famVerNpm + ": as _auth"},
			"username":   {why: famVerNpm + ": as _auth"},
		}},
	{label: "pnpm", tools: []string{"pnpm"},
		in: func(k string) (string, bool) {
			if !hasPrefixFold(k, nsPnpm) || (k != asciiLower(k) && k != asciiUpper(k)) {
				return "", false
			}
			return asciiLower(k[len(nsPnpm):]), true
		},
		allow: map[string]famEntry{
			"verify_deps_before_run": {why: famVerPnpm + ": as npm_config_verify_deps_before_run (pnpm 11 and 12 read this spelling; pnpm run sets it)"},
		}},
	{label: "Yarn", tools: []string{"yarn"},
		in: func(k string) (string, bool) {
			if !hasPrefixFold(k, nsYarn) {
				return "", false
			}
			return yarnEnvKey(k[len(nsYarn):]), true
		},
		allow: map[string]famEntry{
			"version":    {why: famVerYarn + ": Yarn 4 skips it when it comes from the environment (its list of legacy names: version, wrapOutput, registry, ignoreScripts and others); Yarn Classic reads yarn_ names into its config, where nothing reads version; the node images export YARN_VERSION"},
			"wrapOutput": {why: famVerYarn + ": Yarn 4 skips it from the environment, as version; Yarn Classic reads it only to decide whether to wrap its output, and sets it to false for the scripts it runs"},
			"ignorePath": {why: famVerYarn + ": only makes yarn ignore a yarnPath, so the installed yarn runs"},
		}},
	{label: "pip", tools: []string{"python3"},
		in: func(k string) (string, bool) {
			if !strings.HasPrefix(k, "PIP_") {
				return "", false
			}
			return pipEnvKey(k[len("PIP_"):]), true
		},
		allow: map[string]famEntry{
			"disable-pip-version-check": {why: "pip 26.3.1: whether pip checks PyPI for a newer pip (decision 43: a preference)"},
		}},
	{label: "uv", tools: []string{"uv"}, in: exactFamily("UV_"),
		allow: map[string]famEntry{
			"UV_LINK_MODE": {why: "uv 0.13.15: how installed files are linked from the cache; the same files either way (decision 43: a preference)"},
		}},
	{label: "Poetry", tools: []string{"poetry"}, in: exactFamily("POETRY_")},
	{label: "Composer", tools: []string{"composer"},
		in: func(k string) (string, bool) {
			if k == "COMPOSER" || strings.HasPrefix(k, "COMPOSER_") {
				return k, true
			}
			return "", false
		},
		allow: map[string]famEntry{
			"COMPOSER_SKIP_SCRIPTS": {why: "Composer 2.11.4: the scripts it skips; judged by the composer lifecycle scripts row"},
			"COMPOSER_VERSION":      {why: "Composer 2.11.3: nothing in its phar reads it; the composer images export it"},
		}},
	{label: "Bundler", tools: []string{"bundle"}, in: exactFamily("BUNDLE_"),
		allow: map[string]famEntry{
			"BUNDLE_SILENCE_ROOT_WARNING": {why: "Bundler 2.6.9 (ruby 3.4's own; cli/install.rb, settings.rb): only whether bundle install warns when run as root (the ruby images export it)"},
			"BUNDLE_FROZEN":               {why: "Bundler 4.1.2 (settings.rb, cli/install.rb): only whether a command may change Gemfile.lock, which sch leaves to the project; the cooldown applies either way"},
		}},
	{label: "Cargo", tools: []string{"cargo"}, in: exactFamily("CARGO_")},
	{label: "Corepack", tools: []string{"corepack"}, in: exactFamily("COREPACK_"),
		allow: map[string]famEntry{
			"COREPACK_ENABLE_DOWNLOAD_PROMPT": {why: famVerCorepack + ": only whether it asks before a download (it prompts on 1 only); a Corepack shim sets it for the tool it runs"},
			"COREPACK_ROOT": {why: famVerCorepack + ": Corepack sets it for the tool it runs and does not read it. Set by hand (CHECKED, round 7): pnpm 10, 11 and 12 stop switching to the" +
				" packageManager release, so the pnpm verify asked runs; Yarn Classic, whose rows are GAP already, runs in a project pinned to another manager; yarn 4's script shims run" +
				" $COREPACK_ROOT/dist/yarn.js inside scripts only, which the gate blocks"},
			"COREPACK_ENABLE_AUTO_PIN": {why: famVerCorepack + ": only whether it writes the release already running into packageManager (on 1 only)"},
			"COREPACK_NPM_TOKEN":       {why: famVerCorepack + ": a credential for the registry Corepack downloads from; it does not change that registry"},
			"COREPACK_NPM_USERNAME":    {why: famVerCorepack + ": as COREPACK_NPM_TOKEN"},
			"COREPACK_NPM_PASSWORD":    {why: famVerCorepack + ": as COREPACK_NPM_TOKEN"},
		}},
	{label: "bun", tools: []string{"bun"}, in: exactFamily("BUN_"),
		allow: map[string]famEntry{
			"BUN_INSTALL": {why: "bun 1.4.5: where bun itself and its global packages live; only bun's own ~/.bun, which bun's installer exports",
				ok: func(c *runCtx, v string) bool {
					return c.opts.Home != "" && sameCleanPath(v, filepath.Join(c.opts.Home, ".bun"))
				}},
		}},
}

// exactFamily is the name rule of a tool that reads its variables by exact
// name (uv, Poetry, Bundler, cargo, Corepack, bun): the key is the name.
func exactFamily(prefix string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if strings.HasPrefix(k, prefix) && len(k) > len(prefix) {
			return k, true
		}
		return "", false
	}
}

// envFamilyOf returns the index in envFamilies of the family name is in,
// and the setting its tool reads it as.
func envFamilyOf(name string) (int, string, bool) {
	for i, f := range envFamilies {
		if key, ok := f.in(name); ok {
			return i, key, true
		}
	}
	return -1, "", false
}

// familyToolFound reports whether verify found a tool the family belongs to
// (Corepack: a yarn or pnpm that is a Corepack shim).
func (c *runCtx) familyToolFound(f envFamily) bool {
	for _, t := range f.tools {
		if t == "corepack" {
			if c.corepackShimFound() {
				return true
			}
			continue
		}
		if c.readerFound(t) {
			return true
		}
	}
	return false
}

// corepackShimFound reports whether the yarn, the pnpm or the npm verify
// found is a Corepack shim (corepackFound).
func (c *runCtx) corepackShimFound() bool {
	return (c.checkedTools["yarn"] != "" && corepackFound(c, "yarn hardening")) ||
		(c.checkedTools["pnpm"] != "" && corepackFound(c, "pnpm age gate")) ||
		(c.checkedTools["npm"] != "" && corepackFound(c, "npm age gate"))
}

// switchMatches reports whether name is a spelling sw is read by, whatever
// its value.
func switchMatches(sw codeSwitch, name string) bool {
	switch {
	case sw.exact:
		return name == sw.name || slices.Contains(sw.also, name) || slices.Contains(sw.vars, name)
	case sw.fold:
		return asciiLower(name) == asciiLower(sw.name)
	case sw.pre:
		return strings.HasPrefix(name, sw.name) && len(name) > len(sw.name)
	}
	return envKey(name) == envKey(sw.name)
}

// registryReaders lists the readers for which npm_config_registry is
// unconfirmed. Only npm and pnpm 10 report comparable registry settings.
// pnpm 11 and modern Yarn use their own config prefixes. Keep the warning
// for the pnpm 12 installer, Yarn Classic and Bun (envinventory_list.go).
func (c *runCtx) registryReaders(v string) (changed []string) {
	if c.readerFound("npm") && (v == "" || v != c.npmOwn("registry")) {
		changed = append(changed, "npm")
	}
	if c.readerFound("pnpm") && (pnpmFrom12(c) || pnpmIs10(c) && (v == "" || v != c.pnpmOwn("registry"))) {
		changed = append(changed, "pnpm")
	}
	if c.readerFound("yarn") && !c.yarnModern {
		changed = append(changed, "yarn")
	}
	if c.readerFound("bun") {
		changed = append(changed, "bun")
	}
	sort.Strings(changed)
	return changed
}

// envReviewed reports whether name, in family f as key with value v, is one
// verify judges or has reviewed (decision 59).
func (c *runCtx) envReviewed(f envFamily, name, key, v string, layer map[string]bool) bool {
	k := envKey(name)
	if c.judgedEnv[k] {
		// The redirect row's names, and the names whose value it judges.
		return true
	}
	if layer[k] {
		// The env layer's own names, where the propagation row compared
		// each value with the layer's (ZSH1-4); not where that row is N/A
		// or never got to the values (ZFU2f-10).
		return true
	}
	for _, sw := range codeSwitches {
		if switchMatches(sw, name) {
			return true
		}
	}
	if envNonCanonical(name) >= 0 {
		return true
	}
	if strings.HasPrefix(key, "//") {
		return registryCredential(key)
	}
	e, ok := f.allow[key]
	return ok && (e.ok == nil || e.ok(c, v))
}

// registryCredential reports whether key is a registry-scoped credential:
// npm and pnpm 10 use it for that registry's requests only (nerf-darted
// keys).
func registryCredential(key string) bool {
	if !strings.HasPrefix(key, "//") {
		return false
	}
	i := strings.LastIndex(key, ":")
	return i > 0 && slices.Contains([]string{"_authToken", "_auth", "_password", "username"}, key[i+1:])
}

// checkUnreviewedEnvNames names, without values, the session's variables in
// a covered tool's own family that verify neither judges nor has on its
// reviewed list (decision 59).
func (c *runCtx) checkUnreviewedEnvNames() {
	layer := c.layerCompared
	byFam := make([][]string, len(envFamilies))
	for name, v := range c.env {
		i, key, ok := envFamilyOf(name)
		if !ok {
			continue
		}
		f := envFamilies[i]
		if !c.familyToolFound(f) {
			continue
		}
		if c.envReviewed(f, name, key, v, layer) {
			// Decision 63.1: on the reviewed list at a value its entry
			// takes, or a registry's own credential: it changes nothing.
			if e, ok := f.allow[key]; ok && (e.ok == nil || e.ok(c, v)) || registryCredential(key) {
				c.envOK[name] = true
			}
			continue
		}
		c.envNamed[name] = true
		byFam[i] = append(byFam[i], name)
	}
	var parts []string
	for i, names := range byFam {
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		parts = append(parts, fmt.Sprintf("%s (%s)", envNameList(names), envFamilies[i].label))
	}
	if len(parts) == 0 {
		return
	}
	c.report.add(StatusWEAK, EvidenceFunctional, "env unreviewed tool variables",
		strings.Join(parts, "; ")+". The effect of these session variables is unknown (values omitted, decision 59)",
		rowMeta{skipTools: true})
}

// ownNodeGyp reports whether v names the node-gyp bundled with the npm or
// pnpm verify found (its package's own node_modules, links followed), a file
// that is there (decision 67: whoever else could write it, as that copy).
func (c *runCtx) ownNodeGyp(v string) bool {
	cv := probe.CleanAbsEnv(v)
	if cv == "" || !strings.HasSuffix(cv, "/node_modules/node-gyp/bin/node-gyp.js") {
		return false
	}
	inOwn := false
	for _, t := range []string{"npm", "pnpm"} {
		if c.checkedTools[t] == "" {
			continue
		}
		// Decision 67: the copy verify asked, whoever else could write it.
		f, ok := c.shellFile(c.checkedTools[t], 0)
		if !ok {
			continue
		}
		// npm: <root>/bin/npm-cli.js; pnpm: <root>/bin/pnpm.cjs.
		root := filepath.Dir(filepath.Dir(f.Path))
		if within(cv, root) || goosWindows && within(cv, filepath.Join(filepath.Dir(f.Path), "node_modules", t)) {
			inOwn = true
		}
	}
	if !inOwn && c.opts.Home != "" && c.checkedTools["pnpm"] != "" && corepackFound(c, "pnpm age gate") {
		// A Corepack shim runs the pnpm in Corepack's home. Only the
		// default home, ~/.cache/node/corepack, is the shim's own: a home
		// the session picks (COREPACK_HOME, XDG_CACHE_HOME, LOCALAPPDATA)
		// is a switch of its own (decision 60, ZFU2f-6).
		home, _ := corepackHome(c.verifyLocEnv(), c.opts.Home)
		inOwn = strings.HasPrefix(cv, filepath.Join(home, "v1", "pnpm")+"/")
	}
	if !inOwn {
		return false
	}
	f, ok := c.shellFile(cv, 0)
	return ok && f.Info.IsRegular()
}
