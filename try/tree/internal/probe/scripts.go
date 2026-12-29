package probe

import (
	"encoding/json"
	"maps"
	filepath "path"
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Which npm and pnpm decide about sch's script block (decision 83). The block
// goes only if each one that the person can start is known to have a list of
// approved scripts, so a tool that sch does not run counts here too.

const noVersion = ", whose version sch does not know"

// quiet is the search without news for the other notes.
func (search *toolSearch) quiet() *toolSearch {
	own := *search
	return &own
}

// there: a shell can start p, and it reads the settings of this system. The
// folders of Windows in the PATH of WSL come last, so what lies there counts
// only if nothing else is found before it.
func (search *toolSearch) there(p string) bool {
	name := filepath.Base(p)
	if !onPath(search.r, name, []string{filepath.Dir(p)}) {
		return false
	}
	f, err := search.r.Peek(p, HeadOfScript)
	if err != nil || !search.r.WindowsDrive(f.Path) {
		return true
	}
	first, _ := firstOnPath(search.r, name, search.path)
	return first == p && !CopyOfWindows(search.r, f)
}

// versionOf asks the npm or pnpm at p for its version. If sch does not run it,
// or it does not answer, the package.json beside its program says it. nil is
// not known, or none: Volta makes its links also for a tool that it does not
// have (MEASURED, Volta 2.0.2 without a pnpm).
func (search *toolSearch) versionOf(name, p string, env []string) (v *policy.Version, none bool) {
	own := search.quiet()
	if bin := own.resolveUserExec(p); bin != "" {
		v, asked := own.asked[bin]
		if !asked {
			out, ok := own.query(name, bin, env, "--version")
			if ok {
				v = exactVersion(headLine(out))
			}
			own.asked[bin] = v
		}
		if v != nil {
			return v, false
		}
	}
	if beside := besideProgram(p, name); beside != "" {
		return own.packageVersion(name, beside), false
	}
	f, err := own.r.Peek(p, 0)
	if err != nil {
		return nil, false
	}
	if filepath.Base(f.Path) == "volta-shim" {
		return nil, true // what it has is in the folders that versions looks into
	}
	if own.r.WindowsDrive(f.Path) { // a script of npm in Windows, for a package beside it
		return own.packageVersion(name, filepath.Join(filepath.Dir(f.Path), "node_modules", name, "package.json")), false
	}
	dir := filepath.Dir(filepath.Dir(f.Path)) // PACKAGE/bin/npm-cli.js
	if filepath.Base(dir) == name {
		return own.packageVersion(name, filepath.Join(dir, "package.json")), false
	}
	if in := filepath.Dir(f.Path); filepath.Base(in) == name { // PACKAGE/pnpm, from pnpm 12 on
		return own.packageVersion(name, filepath.Join(in, "package.json")), false
	}
	// Homebrew's pnpm 12 is one program without a package.json, in
	// Cellar/pnpm/VERSION/bin. A new build of a version has _1 behind it.
	if keg := filepath.Dir(dir); filepath.Base(keg) == name && filepath.Base(filepath.Dir(keg)) == "Cellar" {
		version, _, _ := strings.Cut(filepath.Base(dir), "_")
		return exactVersion(version), false
	}
	return nil, false
}

// readVersions are the versions of each npm or pnpm (name) that the person can
// start, for one that sch does not run: Homebrew's folders are open to a group.
func (search *toolSearch) readVersions(name, home string, env map[string]string, sys *sysDirs, childEnv []string) (out []policy.Version) {
	add := func(v *policy.Version) {
		if v != nil && !slices.ContainsFunc(out, func(o policy.Version) bool { return o.String() == v.String() }) {
			out = append(out, *v)
		}
	}
	for _, p := range search.programs(name, home, env, sys) {
		if search.there(p) {
			v, _ := search.versionOf(name, p, childEnv)
			add(v)
		}
	}
	packages, _ := managerFolders(name, home, env, sys)
	for _, pattern := range packages {
		for _, f := range globSorted(search.rootHost, pattern) {
			add(search.packageVersion(name, f))
		}
	}
	return out
}

// packageVersion is the version in a package.json, if it is the one of name.
func (search *toolSearch) packageVersion(name, file string) *policy.Version {
	data, err := Content(search.r, file, maxOutput)
	var p struct{ Name, Version string }
	if err != nil || json.Unmarshal(data, &p) != nil || p.Name != name {
		return nil
	}
	return exactVersion(p.Version)
}

func exactVersion(s string) *policy.Version {
	if s = strings.TrimSpace(s); !npmExactRe.MatchString(s) {
		return nil
	}
	v, err := policy.ParseVersion(s)
	if err != nil {
		return nil
	}
	return &v
}

// ScriptBlockWhy names an npm or pnpm (name) that the person can start and that
// needs sch's script block, "" for none, as apply looks for it.
func ScriptBlockWhy(r *trust.Resolver, pol trust.Policy, name, home, wd string, env map[string]string, run RunFunc) string {
	rootH, err := r.OpenDir("/", pol)
	if err != nil {
		return ""
	}
	rootHost := rootH.HostPath()
	rootH.Close()
	sys := defaultSysDirs()
	search, _, childEnv := newToolSearch(r, pol, rootHost, home, wd, env, sys)
	search.run = run
	if name == "pnpm" {
		childEnv = PnpmProbeEnv(childEnv)
	}
	return search.blockWhy(name, home, env, sys, childEnv)
}

// ownBlockWhy names a file, other than ~/.npmrc, in which somebody has npm or
// pnpm 10 run no install script, "" for none. What sch writes into ~/.npmrc
// goes before these files, so without the block sch would undo it. rewritten is
// a file whose line sch takes for its own (npmrc.OwnBlock).
func (search *toolSearch) ownBlockWhy(res *Result, home string, env map[string]string, sys *sysDirs, childEnv []string) (why, rewritten string) {
	files := []string{"/etc/npmrc", res.NpmGlobalConfig}
	if f := search.globalConfig(env, childEnv); f != "" {
		files = append(files, f)
	} else {
		files = append(files, search.namedGlobals(home, env)...)
	}
	prefix := func(p string) { files = append(files, filepath.Join(p, "etc", "npmrc")) }
	for _, p := range search.programs("npm", home, env, sys) {
		if search.there(p) {
			prefix(npmPrefix(p))
		}
	}
	packages, _ := managerFolders("npm", home, env, sys)
	for _, pattern := range packages {
		for _, f := range globSorted(search.rootHost, pattern) {
			if p, ok := strings.CutSuffix(f, "/lib/node_modules/npm/package.json"); ok {
				prefix(p)
			}
		}
	}
	if search.pnpm10 {
		config := cleanAbsEnv(env["XDG_CONFIG_HOME"])
		if config == "" && home != "" {
			files = append(files, filepath.Join(home, "Library", "Preferences", "pnpm", "rc"))
			config = filepath.Join(home, ".config")
		}
		if config != "" {
			files = append(files, filepath.Join(config, "pnpm", "rc"))
		}
		if onWindows && home != "" {
			files = append(files, filepath.Join(home, "AppData", "Local", "pnpm", "config", "rc"))
		}
	}
	var seen []string
	for _, f := range files {
		if f == "" || f == "/dev/null" || slices.Contains(seen, f) {
			continue
		}
		seen = append(seen, f)
		data, err := Content(search.r, f, maxOutput)
		if err != nil {
			return trust.Quote(f) + ", which sch cannot read or which is too long", ""
		}
		own, again := npmrc.OwnBlock(data)
		if own {
			return trust.Quote(f) + ", which has an ignore-scripts setting that is not from sch", ""
		}
		if again {
			rewritten = f
		}
	}
	return "", rewritten
}

// globalConfig is npm's global file as the person's own prefix has it, in
// ~/.npmrc or in the environment. The other questions leave these out.
func (search *toolSearch) globalConfig(env map[string]string, childEnv []string) string {
	if search.npm == "" {
		return ""
	}
	own := slices.DeleteFunc(slices.Clone(childEnv), func(kv string) bool { return strings.HasPrefix(kv, "npm_config_userconfig=") })
	for k, v := range env {
		if l := strings.ToLower(k); l == "npm_config_prefix" || l == "npm_config_globalconfig" || k == "PREFIX" {
			own = append(own, k+"="+v)
		}
	}
	out, ok := search.quiet().query("npm", search.npm, own, "config", "get", "globalconfig")
	if !ok {
		return ""
	}
	return cleanAbsEnv(lastNonEmptyLine(out))
}

var npmVariable = regexp.MustCompile(`\$\{([^}?]+)\??\}`)

// namedGlobals are npm's global files as the environment and ~/.npmrc name them,
// for an npm that sch does not ask. As in npm (MEASURED), the name of the file goes
// before a prefix, and a prefix in the environment before one in ~/.npmrc. For two
// names of the file the measured answer is not the usual one, so both count.
func (search *toolSearch) namedGlobals(home string, env map[string]string) []string {
	named := map[string][]string{}
	add := func(key, value string) { // value as npm reads it
		value = npmVariable.ReplaceAllStringFunc(value, func(v string) string {
			name := npmVariable.FindStringSubmatch(v)[1]
			if _, ok := env[name]; onWindows && !ok {
				name = strings.ToUpper(name)
			}
			return unix.Native(env[name])
		})
		if strings.HasPrefix(value, "~/") || onWindows && strings.HasPrefix(value, `~\`) {
			value = unix.Native(home) + value[1:]
		}
		if value != "" {
			named[key] = append(named[key], cleanAbsEnv(fromSession(value)))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(env)) {
		if l := strings.ToLower(k); l == "npm_config_globalconfig" || l == "npm_config_prefix" {
			add(strings.TrimPrefix(l, "npm_config_"), unix.Native(env[k]))
		}
	}
	asked := named["prefix"] != nil
	for i, dir := range []string{home, cleanAbsEnv(env["HOME"])} {
		if dir == "" || i > 0 && dir == home {
			continue
		}
		data, _ := Content(search.r, dir+"/.npmrc", maxOutput)
		for _, set := range npmrc.Settings(data) {
			if set.Key == "globalconfig" || set.Key == "prefix" && !asked {
				add(set.Key, set.Value)
			}
		}
	}
	if files := named["globalconfig"]; files != nil {
		return files
	}
	if named["prefix"] == nil {
		add("prefix", unix.Native(env["PREFIX"]))
	}
	var files []string
	for _, p := range named["prefix"] {
		if p != "" {
			files = append(files, filepath.Join(p, "etc", "npmrc"))
		}
	}
	return files
}

// blockWhy names an npm or pnpm (name) that needs the block, "" for none: one
// that runs every install script, or one whose version is not known.
func (search *toolSearch) blockWhy(name, home string, env map[string]string, sys *sysDirs, childEnv []string) string {
	why := func(p string, v *policy.Version) string {
		if name == "pnpm" && v != nil && v.Less(policy.MustVersion("11.0.0")) {
			search.pnpm10 = true
		}
		runs := " and runs every install script"
		if name == "pnpm" && v != nil && !v.Less(policy.MustVersion("10.0.0")) {
			runs = " and runs the prepare script of a package from Git without an approval"
		}
		old := v != nil && !policy.PnpmBlocksScripts(v)
		if name == "npm" {
			old = v != nil && !policy.NpmBlocksScripts([]policy.Version{*v})
		}
		switch {
		case v == nil:
			return trust.Quote(p) + noVersion
		case old:
			return trust.Quote(p) + ", which is " + name + " " + v.String() + runs
		}
		return ""
	}
	var seen []string
	for _, p := range search.programs(name, home, env, sys) {
		if slices.Contains(seen, p) || !search.there(p) {
			continue
		}
		seen = append(seen, p)
		v, none := search.versionOf(name, p, childEnv)
		if w := why(p, v); w != "" && !none {
			return w
		}
	}
	packages, versions := managerFolders(name, home, env, sys)
	for _, pattern := range packages {
		for _, f := range globSorted(search.rootHost, pattern) {
			if w := why(f, search.packageVersion(name, f)); w != "" {
				return w
			}
		}
	}
	for _, pattern := range versions {
		for _, d := range globSorted(search.rootHost, pattern) {
			// mise has links such as 9 and latest beside the folder of a version.
			if f, err := search.r.Peek(d, 0); err != nil || !f.Info.IsDir() || filepath.Base(f.Path) != filepath.Base(d) || strings.HasPrefix(filepath.Base(d), ".") {
				continue
			}
			if w := why(d, exactVersion(filepath.Base(d))); w != "" {
				return w
			}
		}
	}
	return ""
}

// programs are the places of an npm or pnpm that a shell, a desktop program or
// a service of the person can start: the usual folders, and all of PATH.
func (search *toolSearch) programs(name, home string, env map[string]string, sys *sysDirs) []string {
	out := slices.Clone(sys.npmBins)
	if name == "pnpm" {
		out = joinEach(sys.pnpmDirs, name)
	}
	dirs := []string{"/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin", "/opt/local/bin", "/snap/bin"}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".local", "bin"), filepath.Join(home, "bin"))
	}
	if name == "pnpm" { // pnpm's own installer
		homes := []string{cleanAbsEnv(env["PNPM_HOME"])}
		if d := cleanAbsEnv(env["XDG_DATA_HOME"]); d != "" {
			homes = append(homes, filepath.Join(d, "pnpm"))
		}
		if home != "" {
			homes = append(homes, filepath.Join(home, ".local", "share", "pnpm"), filepath.Join(home, "Library", "pnpm"))
		}
		for _, d := range homes {
			if d != "" {
				dirs = append(dirs, d, filepath.Join(d, "bin"))
			}
		}
	}
	dirs = append(dirs, installDirs(home)...)
	for _, d := range absPathEntries(env["PATH"]) {
		dirs = append(dirs, filepath.Clean(d))
	}
	return append(out, joinEach(dirs, name)...)
}

// managerFolders are patterns for what the version managers installed, whether
// or not it is in PATH now: package.json files, and folders whose name is the
// version.
func managerFolders(tool, home string, env map[string]string, sys *sysDirs) (packages, versions []string) {
	in := func(parts ...string) string {
		return filepath.Join(append(parts, "lib", "node_modules", tool, "package.json")...)
	}
	packages = packageJSONGlobs(tool, home, env, sys)
	// Homebrew links no older version, such as node@22 or pnpm@9, into its bin
	// (CHECKED in its recipes, 2026-12-28; an older recipe had pnpm in libexec).
	for _, brew := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew", cleanAbsEnv(env["HOMEBREW_PREFIX"])} {
		if brew != "" {
			packages = append(packages, in(brew, "opt", "node@*"), in(brew, "opt", tool+"@*", "libexec"), filepath.Join(brew, "opt", tool+"@*", "libexec", "package.json"))
		}
	}
	if home == "" {
		return packages, nil
	}
	dir := func(name string, fallback ...string) string {
		if d := cleanAbsEnv(env[name]); d != "" {
			return d
		}
		return filepath.Join(append([]string{home}, fallback...)...)
	}
	data := dir("XDG_DATA_HOME", ".local", "share")
	mise, asdf := cleanAbsEnv(env["MISE_DATA_DIR"]), dir("ASDF_DATA_DIR", ".asdf")
	if mise == "" {
		mise = filepath.Join(data, "mise")
	}
	proto, volta := dir("PROTO_HOME", ".proto"), dir("VOLTA_HOME", ".volta")
	packages = append(packages,
		in(home, ".nvm", "versions", "node", "*"),
		in(dir("XDG_CONFIG_HOME", ".config"), "nvm", "versions", "node", "*"),
		in(data, "nvm", "versions", "node", "*"),
		in(data, "nvm", "*"), // nvm.fish
		in(data, "fnm", "node-versions", "*", "installation"),
		in(data, "pnpm", "nodejs", "*"),
		in(dir("PNPM_HOME", "Library", "pnpm"), "nodejs", "*"),
		in(mise, "installs", "node", "*"),
		in(proto, "tools", "node", "*"),
		in(dir("NVS_HOME", ".nvs"), "node", "*", "*"),
		in(dir("NODEBREW_ROOT", ".nodebrew"), "node", "*"),
		in(volta, "tools", "image", "packages", tool),
		in(mise, "installs", "npm-"+tool, "*"),
	)
	for _, d := range []string{filepath.Join(mise, "installs"), filepath.Join(asdf, "installs"), filepath.Join(proto, "tools")} {
		versions = append(versions, filepath.Join(d, tool, "*"))
	}
	return packages, versions
}
