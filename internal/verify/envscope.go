//go:build linux || darwin || windows

package verify

import (
	filepath "path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// The rule of 25 December 2026, which took the place of decision 63.1's:
// when sch does not know a variable, it names it and lowers no grade.
// A variable lowers a grade only if
//
//   - a package manager found here, or the runtime or version manager it
//     runs on, reads settings under that name or prefix (runtimeTools,
//     invReaders, settingTools), or
//   - it can make any program load other code, read other settings files or
//     reach another server: wideEnv, and the functions of functionTools.
//
// wideVar is one of the second kind.
type wideVar struct {
	// name is a name, or a prefix ending in "*".
	name string
	// how says in which way it changes an install.
	how string
	// at, where set, tells the values that do; the others are only named.
	at func(c *runCtx, v string) bool
	// tools, where set, are the only ones it reaches (checkedTools' keys).
	tools []string
}

// wideEnv names every such variable; a prefix stands only where all of it
// is meant. Left out, since no way is known in which they change an install
// (MEASURED with the real tools: no program of theirs was started, and the
// wait and the script block held): git's pager, editors, log, identity and
// output names, GIT_SSH_VARIANT and GIT_INDEX_FILE; the names a login gives
// ssh; LD_DEBUG and LD_BIND_NOW; MALLOC_ and GLIBC_TUNABLES; perl's, less's
// and Java's names; TZ and TZDIR (sch writes every wait in UTC or as an age);
// LANG, LOCPATH, NLSPATH and TERM (texts). A shell takes no IFS from its
// caller; GLOBIGNORE, BASHOPTS and CDPATH name no code, and PS4 needs
// SHELLOPTS.
//
// What only a build reads counts for Go alone: go build and go install
// always run the C compiler for cgo (MEASURED), and no setting stops that.
// Cargo's and Bundler's builds always run too, but their rows are never OK.
// The other tools build only what the person's settings let them.
//
// PS1 is on the vouched list at any value, though bash runs a $(...) in it:
// very many people export one that shows git's branch.
var wideEnv = []wideVar{
	// Where programs, settings and the home are.
	{name: "PATH", how: "picks the programs"},
	{name: "HOME", how: "picks every settings file of the user"},
	{name: "XDG_CONFIG_HOME", how: "picks git's settings file beside the tools' own"},
	// The dynamic loader and the C library.
	{name: "LD_PRELOAD", how: "loads a library into every program"},
	{name: "LD_AUDIT", how: "loads a library into every program"},
	// By Apple's xcrun(1); not tried.
	{name: "DEVELOPER_DIR", how: "macOS: the folder from which /usr/bin/git, python3 and cc take the real program", at: func(_ *runCtx, v string) bool {
		return goosDarwin && v != "" && xcodeElsewhere(v)
	}},
	{name: "LD_LIBRARY_PATH", how: "picks the libraries of every program"},
	{name: "LD_ORIGIN_PATH", how: "picks the libraries of a program that finds them beside itself"},
	{name: "DYLD_*", how: "macOS's loader: picks or loads libraries"},
	{name: "GCONV_PATH", how: "picks the libraries that convert texts"},
	// Shells: the version managers' shims, pnpm 12's starter and git's own
	// scripts are shell programs, and the user types into one.
	{name: "BASH_ENV", how: "a file that every bash script runs first"},
	{name: "ENV", how: "a file that an interactive sh runs first", at: func(c *runCtx, v string) bool {
		// ENV=production means a file only where the folder has one.
		f, there := c.shellFile(c.opts.WorkDir+"/"+v, 0)
		return strings.ContainsAny(v, "/~$`") || v != "" && there && f.Info.IsRegular()
	}},
	{name: "ZDOTDIR", how: "the folder of zsh's start files"},
	{name: "FPATH", how: "folders from which an interactive zsh loads functions", at: (*runCtx).notRoots},
	{name: "PROMPT_COMMAND", how: "text that an interactive bash runs before each prompt"},
	{name: "PS0", how: "an interactive bash runs the commands in it before each command", at: expands},
	{name: "PS2", how: "as PS0, before each further line of a command", at: expands},
	{name: "MAILPATH", how: "as PS0, in the text that says there is new mail", at: expands},
	{name: "INPUTRC", how: "what the keys do in an interactive bash: a key can type a command", at: func(c *runCtx, v string) bool {
		return c.notRoots(v) && v != c.opts.Home+"/.inputrc" // where it looks without the variable
	}},
	{name: "SHELLOPTS", how: "with xtrace, every bash script runs what PS4 says", at: func(c *runCtx, v string) bool {
		_, ps4 := c.env["PS4"]
		return ps4 && slices.Contains(strings.Split(v, ":"), "xtrace")
	}},
	// git: which settings, which repository, which programs, which servers.
	{name: "GIT_CONFIG*", how: "git's settings, or the files they come from"},
	{name: "GIT_DIR", how: "another repository than the one the tool fetched"},
	{name: "GIT_COMMON_DIR", how: "another repository than the one the tool fetched"},
	{name: "GIT_WORK_TREE", how: "another folder than the one the tool fetched into"},
	{name: "GIT_OBJECT_DIRECTORY", how: "another store of objects, which can hold another text under a pinned name"},
	{name: "GIT_ALTERNATE_OBJECT_DIRECTORIES", how: "one more store of objects, as above"},
	{name: "GIT_NAMESPACE", how: "other refs than the repository's"},
	{name: "GIT_REPLACE_REF_BASE", how: "refs that put another commit in the place of a pinned one"},
	{name: "GIT_EXEC_PATH", how: "picks git's own programs"},
	{name: "GIT_TEMPLATE_DIR", how: "hooks that git copies into each clone and runs"},
	{name: "GIT_SSH", how: "a program that git runs"},
	{name: "GIT_SSH_COMMAND", how: "a program that git runs"},
	{name: "GIT_PROXY_COMMAND", how: "a program that git runs"},
	{name: "GIT_ASKPASS", how: "a program that git runs"},
	{name: "VSCODE_GIT_ASKPASS_NODE", how: "a program that VS Code's GIT_ASKPASS runs"},
	{name: "VSCODE_GIT_ASKPASS_MAIN", how: "a script that VS Code's GIT_ASKPASS runs"},
	{name: "VSCODE_GIT_ASKPASS_EXTRA_ARGS", how: "options for VS Code's GIT_ASKPASS"},
	{name: "GIT_TEST_*", how: "git's switches for its own tests, on in each release: GIT_TEST_FSMONITOR starts a program"},
	{name: "GIT_ALLOW_PROTOCOL", how: "lets an address run a command (ext::)", at: func(_ *runCtx, v string) bool {
		return slices.ContainsFunc(strings.Split(v, ":"), func(p string) bool {
			return !slices.Contains([]string{"", "file", "git", "http", "https", "ssh"}, p)
		})
	}},
	{name: "GIT_SSL_NO_VERIFY", how: "git trusts any server"},
	// ssh, which git runs. It starts a ProxyCommand and a "Match exec" of the
	// person's own ssh settings with SHELL, and with Kerberos on it loads the
	// libraries that these two files name (MEASURED).
	{name: "SHELL", how: "the program with which ssh starts a ProxyCommand", at: func(c *runCtx, v string) bool {
		return c.notRoots(v) && !c.loginShell(v) // root lists a shell of Homebrew's or the user's own there
	}},
	{name: "GSS_MECH_CONFIG", how: "names the libraries that ssh loads for Kerberos", at: (*runCtx).notRoots},
	{name: "KRB5_CONFIG", how: "Kerberos' settings, which can load libraries into ssh", at: (*runCtx).notRoots},
	{name: "SSH_ASKPASS", how: "a program that ssh and git run"},
	{name: "SSH_PKCS11_HELPER", how: "a program that ssh runs"},
	{name: "SSH_SK_HELPER", how: "a program that ssh runs"},
	{name: "SSH_SK_PROVIDER", how: "a library that ssh loads"},
	// Mercurial, a Python program. Composer asks it about each folder, if it is
	// here, pip runs it for hg+ addresses and go for a module's own server.
	{name: "HGRCPATH", how: "Mercurial's settings, which can load code", tools: []string{"composer", "go", "python3"}, at: hgHere},
	{name: "PYTHONPATH", how: "code that Mercurial loads", tools: []string{"composer"}, at: hgHere},
	{name: "PYTHONHOME", how: "code that Mercurial loads", tools: []string{"composer"}, at: hgHere},
	{name: "PYTHONUSERBASE", how: "code that Mercurial loads", tools: []string{"composer"}, at: hgHere},
	// The C compiler, which go runs for cgo in an ordinary build. A name
	// without a folder comes from PATH, which is judged by itself.
	{name: "CC", how: "the C compiler that go runs", tools: goBuilds, at: (*runCtx).ownCompiler},
	{name: "CXX", how: "the C++ compiler that go runs", tools: goBuilds, at: (*runCtx).ownCompiler},
	{name: "FC", how: "the Fortran compiler that go runs", tools: goBuilds, at: (*runCtx).ownCompiler},
	{name: "PKG_CONFIG", how: "a program that go runs for cgo", tools: goBuilds, at: (*runCtx).ownCompiler},
	{name: "COMPILER_PATH", how: "picks the programs that the C compiler runs", tools: goBuilds, at: (*runCtx).notRoots},
	{name: "GCC_EXEC_PREFIX", how: "picks the programs that the C compiler runs", tools: goBuilds, at: (*runCtx).notRoots},
	{name: "CGO_CFLAGS", how: "options for the C compiler", tools: goBuilds, at: compilerLoads},
	{name: "CGO_CPPFLAGS", how: "options for the C compiler", tools: goBuilds, at: compilerLoads},
	{name: "CGO_CXXFLAGS", how: "options for the C++ compiler", tools: goBuilds, at: compilerLoads},
	{name: "CGO_FFLAGS", how: "options for the Fortran compiler", tools: goBuilds, at: compilerLoads},
	{name: "CGO_LDFLAGS", how: "options for the C compiler where it links", tools: goBuilds, at: compilerLoads},
	// The password helpers of git and Poetry can ask the session bus.
	{name: "DBUS_SESSION_BUS_ADDRESS", how: "with unixexec:, a program that is started in the place of the bus", at: func(_ *runCtx, v string) bool {
		return strings.Contains(v, "unixexec:")
	}},
	// OpenSSL, which most of the tools use. The proxies are in the
	// inventories, the certificates in certificateEnv.
	{name: "OPENSSL_CONF", how: "OpenSSL's settings, which can load libraries"},
	{name: "OPENSSL_CONF_INCLUDE", how: "where OpenSSL's settings include files from"},
	{name: "OPENSSL_MODULES", how: "picks the libraries that OpenSSL loads"},
	{name: "OPENSSL_ENGINES", how: "picks the libraries that OpenSSL loads"},
	// Host names: with ndots a registry's name is first looked for under
	// LOCALDOMAIN. Without it, that is asked only for names that do not
	// exist, but where /etc/resolv.conf has ndots itself (a Kubernetes pod);
	// the registry's certificate still has to fit. HOSTALIASES is asked only
	// for names without a dot.
	{name: "RES_OPTIONS", how: "with ndots, looks for a registry's name in another domain first", at: func(_ *runCtx, v string) bool {
		return strings.Contains(v, "ndots")
	}},
}

// certificateEnv are the names under which a tool, or all of them, is told
// which certificate authorities to trust. Companies set them for everybody, and
// they do not help anyone who does not also stand between here and the registry.
// So another env row names them, and they lower no grade (decision 61).
// What switches the check off (GIT_SSL_NO_VERIFY,
// NODE_TLS_REJECT_UNAUTHORIZED) is not one of them.
var certificateEnv = []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
	"GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_PROXY_SSL_CAINFO",
	"npm_config_ca", "npm_config_cafile", "YARN_HTTPS_CA_FILE_PATH", "PIP_CERT", "COMPOSER_CAFILE", "COMPOSER_CAPATH", "BUNDLE_SSL_CA_CERT", "CARGO_HTTP_CAINFO"}

func certificateName(name string) bool {
	return slices.ContainsFunc(certificateEnv, func(n string) bool { return envKey(n) == envKey(name) })
}

var goBuilds = []string{"go"}

// expands: bash runs what is in a text with $( or a backquote, and a plain
// $name can hold one more such text.
func expands(_ *runCtx, v string) bool { return strings.ContainsAny(v, "$`") }

func hgHere(c *runCtx, v string) bool {
	i, _, _ := c.shellHit("hg", nil)
	return v != "" && i >= 0
}

// xcodeElsewhere: only an administrator puts a program into these folders.
func xcodeElsewhere(v string) bool {
	v = filepath.Clean(v) + "/"
	return !strings.HasPrefix(v, "/Applications/") && !strings.HasPrefix(v, "/Library/Developer/")
}

// notRoots reports whether v, a path or several, names one that others than
// root can write or put in place.
func (c *runCtx) notRoots(v string) bool {
	return v != "" && slices.ContainsFunc(strings.Split(v, ":"), func(p string) bool { return !c.rootsAlone(p) })
}

// rootsAlone reports whether only root can write what is at p, or put
// something there: a login can name a file that is not there (INPUTRC on
// Azure Linux).
func (c *runCtx) rootsAlone(p string) bool {
	if c.opts.Resolver == nil || !absPath(p) || hasDotDotEntry(p) {
		return false
	}
	p = filepath.Clean(p)
	if c.rootFile(p) {
		return true
	}
	h, err := c.opts.Resolver.OpenDir(p, trust.Root())
	if err != nil {
		return p != "/" && isNotExist(err) && c.rootsAlone(filepath.Dir(p))
	}
	h.Close()
	return true
}

// loadOption: the options with which a C compiler starts a program or loads
// a library that the caller names, or reads more options from a file.
var loadOption = regexp.MustCompile(`^["']*(@|-B|--?specs|-fplugin|-fpass-plugin|-iplugindir|-wrapper|-load|--?plugin|--?(ld|linker)-path|-fuse-ld=.*/|--?gcc-toolchain|--prefix|-Wl,.*-plugin)`)

func compilerLoads(_ *runCtx, v string) bool {
	return slices.ContainsFunc(strings.Fields(v), loadOption.MatchString)
}

// ownCompiler reports whether v, a program with its options (go splits it
// like a shell), is or starts one from a folder that is not root's.
func (c *runCtx) ownCompiler(v string) bool {
	return compilerLoads(c, v) || slices.ContainsFunc(strings.Fields(v), func(w string) bool {
		return !strings.HasPrefix(w, "-") && strings.Contains(w, "/") && c.notRoots(strings.Trim(w, `"'`))
	})
}

// wide returns the found tools that the session's name reaches by wideEnv,
// at its value, and whether it does so at all.
func (c *runCtx) wide(name string) ([]string, bool) {
	if strings.HasPrefix(name, "DYLD_PRINT_") { // only a log
		return nil, false
	}
	if goosWindows {
		if slices.ContainsFunc(windowsMoved, func(w wideVar) bool { return w.name == name }) {
			return c.foundTools(), c.movedOnWindows(name)
		}
		if name == "HOME" {
			return c.foundTools(), probe.CleanAbsEnv(c.env[name]) == ""
		}
	}
	for _, w := range wideEnv {
		p, prefix := strings.CutSuffix(w.name, "*")
		if w.name != name && !(prefix && strings.HasPrefix(name, p)) {
			continue
		}
		if w.at != nil && !w.at(c, c.env[name]) {
			return nil, false
		}
		if w.tools == nil {
			return c.foundTools(), true
		}
		tools := slices.DeleteFunc(c.foundTools(), func(t string) bool { return !slices.Contains(w.tools, t) })
		return tools, len(tools) > 0
	}
	return nil, false
}

// shellFunction returns the name of the function that a session variable
// carries: bash passes an exported function on as BASH_FUNC_<name>%%, or as
// BASH_FUNC_<name>() in the first releases that did so, and every bash script
// takes it up, one run as sh too. The other shells take none.
func shellFunction(name string) (string, bool) {
	f, ok := strings.CutPrefix(name, "BASH_FUNC_")
	if !ok {
		return "", false
	}
	for _, end := range []string{"%%", "()"} {
		if g, ok := strings.CutSuffix(f, end); ok && g != "" {
			return g, true
		}
	}
	return "", false
}

// scriptCommands are the names that a shell program which starts a tool, or
// which a tool starts, calls: a function under such a name runs in it in
// their place. MEASURED, with a function under each name of this system's
// programs, in the shims of pyenv, rbenv, nodenv, goenv and asdf 0.15 (bash
// programs), in the starters of pnpm 12 and Yarn 1 where /bin/sh is bash,
// and in what the tools start in an install: Composer and Bundler ask the
// terminal's width (stty, grep, tput), Composer drops sudo's ticket, and
// Composer 2.2 runs git, svn, fossil, lsmod and rm with sh; git-submodule is a
// shell program. CHECKED in their source, for what those runs did not reach:
// the other programs that the managers' libexec, git-submodule and
// Composer 2.2 (hg, p4) name. The starters that npm and pnpm write call
// dirname, sed and uname. bash runs command_not_found_handle where a script
// calls a program that is not there (git-submodule and gettext, on a small
// system). First the shell's own commands, but for those of an interactive
// shell only; then programs. None calls which, or a function of a login's
// own such as module or pathappend.
var scriptCommands = strings.Fields(`. : [ break builtin cd command continue declare echo enable eval exec exit export false
	getopts hash let local mapfile printf pwd read readarray readonly return set shift shopt source test trap true type typeset
	umask unalias unset wait
	awk basename cat chmod comm command_not_found_handle cp cut diff dirname egrep envsubst expr find fossil gettext git
	git-upload-pack grep head hg ls lsmod mkdir mktemp ngettext p4 readlink realpath rm rmdir sed sleep sort stty sudo svn tac tail
	touch tput tr uname uniq wc`)

// toolCommands are the commands of each tool (by checkedTools' keys): a
// function under one is what the user's bash runs in the tool's place.
var toolCommands = map[string]*regexp.Regexp{
	"npm":      regexp.MustCompile(`^(npm|npx|node|nodejs)$`),
	"pnpm":     regexp.MustCompile(`^(pnpm|pnpx|corepack|node|nodejs)$`),
	"yarn":     regexp.MustCompile(`^(yarn|yarnpkg|corepack|node|nodejs)$`),
	"bun":      regexp.MustCompile(`^bunx?$`),
	"python3":  regexp.MustCompile(`^(pip|python)[0-9]*(\.[0-9]+)?$`),
	"uv":       regexp.MustCompile(`^uvx?$`),
	"poetry":   regexp.MustCompile(`^poetry$`),
	"go":       regexp.MustCompile(`^go$`),
	"composer": regexp.MustCompile(`^(composer|php)$`),
	"bundle":   regexp.MustCompile(`^(bundler?|gem|ruby)$`),
	"cargo":    regexp.MustCompile(`^(cargo|rustup)$`),
	"deno":     regexp.MustCompile(`^deno$`),
}

// commandName reports whether f, a function's name, is one of these: such a
// name (python3.12, [) can be shown as it is.
func commandName(f string) bool {
	if slices.Contains(scriptCommands, f) {
		return true
	}
	for _, re := range toolCommands {
		if re.MatchString(f) {
			return true
		}
	}
	return managerOf(f) != nil
}

// managerOf returns the version manager whose shims are bash programs and
// call f by its name: one of its own commands (nodenv-which, which says what
// program runs), or, in goenv and in asdf's plugins, the manager itself
// (MEASURED). The function that a manager gives the user's shell under its
// own name (nvm, pyenv) is called by none of the others.
func managerOf(f string) *versionManager {
	for i, m := range versionManagers {
		if m.exports == "" && m.runs == "" {
			continue // its shims are no scripts
		}
		if strings.HasPrefix(f, m.name+"-") || f == m.name && (f == "goenv" || f == "asdf") {
			return &versionManagers[i]
		}
	}
	return nil
}

// functionTools returns the found tools whose install a function named f
// changes: every one for scriptCommands, those that a version manager's shim
// starts for a command of that manager, else the one it stands in for.
func (c *runCtx) functionTools(f string) []string {
	if slices.Contains(scriptCommands, f) {
		return c.foundTools()
	}
	if m := managerOf(f); m != nil {
		return c.shimTools(*m, f)
	}
	var tools []string
	for _, t := range c.foundTools() {
		if re := toolCommands[t]; re != nil && re.MatchString(f) {
			tools = append(tools, t)
		}
	}
	return tools
}

// goSettingName is a fallback after the exact inventory and manager
// selectors. Keep compact names (GOTOOLCHAIN), GO_ names and extensions
// of a known Go setting. A different namespace such as GOLDEN_BUILD_ID
// does not belong to Go just because its first two letters match.
func goSettingName(name string) bool {
	if !strings.HasPrefix(name, "GO") {
		return false
	}
	stem, _, split := strings.Cut(name, "_")
	if !split || stem == "GO" {
		return true
	}
	invIdxOnce.Do(invIndex)
	for _, r := range invIdxExact[envKey(stem)] {
		if r.tool == "go" {
			return true
		}
	}
	return false
}

// settingTools supplies readers when no inventory identifies one. Reuse
// the setting parsers so the spelling rules stay the same. The second
// result distinguishes an absent reader from an unrelated session name.
func (c *runCtx) settingTools(name string) ([]string, bool) {
	if i, _, ok := envFamilyOf(name); ok {
		f := envFamilies[i]
		if f.label == "Corepack" {
			var tools []string
			for _, tool := range []string{"npm", "pnpm", "yarn"} {
				if c.readerFound(tool) && corepackFound(c, tool+" age gate") {
					tools = append(tools, tool)
				}
			}
			return tools, true
		}
		var tools []string
		for _, tool := range f.tools {
			if c.readerFound(tool) {
				tools = append(tools, tool)
			}
		}
		slices.Sort(tools)
		return tools, true
	}
	for _, m := range versionManagers {
		if strings.HasPrefix(name, asciiUpper(m.name)+"_") {
			return c.shimTools(m, name), true
		}
	}
	if goSettingName(name) {
		if c.readerFound("go") {
			return []string{"go"}, true
		}
		return nil, true
	}
	for _, family := range []struct{ prefix, tool string }{
		{"RUSTUP_", "cargo"}, {"PNPM_", "pnpm"}, {nsPnpm, "pnpm"},
		{"DENO_", "deno"}, {"JSR_URL", "deno"}, {"MAVEN_", "mvn"}, {"MVN_", "mvn"},
		{"GRADLE_", "gradle"}, {"DOTNET_", "dotnet"}, {"NUGET_", "dotnet"},
	} {
		if strings.HasPrefix(name, family.prefix) {
			if c.readerFound(family.tool) {
				return []string{family.tool}, true
			}
			return nil, true
		}
	}
	return nil, false
}

func gitConfigField(name string) bool {
	return name == "GIT_CONFIG_COUNT" || strings.HasPrefix(name, "GIT_CONFIG_KEY_") ||
		strings.HasPrefix(name, "GIT_CONFIG_VALUE_")
}

// Git's git-config(1), ENVIRONMENT: the count selects zero-based key/value
// pairs. Accept only complete, canonical groups of display settings.
// core.quotePath controls how Git quotes non-ASCII pathnames in text
// output (git-config(1), core.quotePath).
// Even one stray field leaves the whole group unvouched. The count is
// bounded by the fields actually present before any indexed lookups.
func gitDisplayOnly(env map[string]string) bool {
	raw, ok := env["GIT_CONFIG_COUNT"]
	if !ok {
		return false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > (len(env)-1)/2 || strconv.Itoa(n) != raw {
		return false
	}
	fields := 0
	for k := range env {
		if gitConfigField(k) {
			fields++
		}
	}
	if fields != 1+2*n {
		return false
	}
	for i := range n {
		index := strconv.Itoa(i)
		switch asciiUpper(env["GIT_CONFIG_KEY_"+index]) {
		case "ADVICE.DETACHEDHEAD", "ADVICE.STATUSHINTS", "CORE.QUOTEPATH":
		default:
			return false
		}
		switch env["GIT_CONFIG_VALUE_"+index] {
		case "true", "false":
		default:
			return false
		}
	}
	return true
}
