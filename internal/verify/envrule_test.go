//go:build linux || darwin || windows

package verify

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// The rule of 25 December 2026: when sch does not know a variable, it names
// it and lowers no grade; only what can change an install lowers one.
// CONTROL for this file: with the rule before it, TestRule_OrdinaryLogins
// and TestRule_OnlyNamed fail at nearly every name.

// ruleOther runs s with env, checks that every gate row is as in base, and
// returns what the row of other names says.
func ruleOther(t *testing.T, s d631Setup, base Report, env map[string]string) string {
	t.Helper()
	rep, calls := d631Run(t, d631With(s, env))
	for _, r := range base.Rows {
		got := zfu3Row(rep, r.Protection)
		if goosDarwin { // said in addition where SHELL is another shell
			got.Detail = strings.TrimSuffix(got.Detail, ", and this session's $SHELL is not zsh")
		}
		if got != r && r.Protection != "env other variables" {
			t.Errorf("%v: %q is %+v, want %+v", slices.Sorted(maps.Keys(env)), r.Protection, got, r)
		}
	}
	if r := zfu3Row(rep, "env unvouched variables"); r.Status != zfu3Row(base, r.Protection).Status {
		t.Errorf("%v: %+v", slices.Sorted(maps.Keys(env)), r)
	}
	if strings.Contains(d54Text(t, rep), "zzv-value") {
		t.Errorf("%v: a value is printed", slices.Sorted(maps.Keys(env)))
	}
	for tool, child := range calls {
		if strings.Contains(strings.Join(child, "\n"), "zzv-value") {
			t.Errorf("%s got the variable", tool)
		}
	}
	r := zfu3Row(rep, "env other variables")
	if r.Detail != "" && r.Status != StatusNA {
		t.Errorf("row of other names: %+v", r)
	}
	names, _, _ := strings.Cut(r.Detail, ": sch knows no way")
	return names
}

// The environment that /etc/profile.d gives an ordinary login of
// AlmaLinux 8 and 9, Azure Linux 3 and SLES 15 (MEASURED).
func TestRule_OrdinaryLogins(t *testing.T) {
	testfs.NotOnWindows(t, "these are the logins of Linux systems")
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, tc := range []struct {
		system string
		env    map[string]string
		want   string
	}{
		{"AlmaLinux", map[string]string{
			"which_declare":            "declare -f",
			"BASH_FUNC_which%%":        "() {  ( alias;\n eval ${which_declare} ) | /usr/bin/which --tty-only --read-alias --read-functions --show-tilde --show-dot $@\n}",
			"LESSOPEN":                 "||/usr/bin/lesspipe.sh %s",
			"DEBUGINFOD_IMA_CERT_PATH": "/etc/keys/ima:",
		}, "function which, DEBUGINFOD_IMA_CERT_PATH, LESSOPEN, which_declare"},
		{"Azure Linux", map[string]string{
			"BASH_FUNC_pathappend%%": "() {  zzv-value\n}", "BASH_FUNC_pathprepend%%": "() {  zzv-value\n}", "BASH_FUNC_pathremove%%": "() {  zzv-value\n}",
			"INPUTRC": "/etc/inputrc", "HISTIGNORE": "&:[bf]g:exit", "XDG_CONFIG_DIRS": "/etc/xdg/",
		}, "function pathappend, function pathprepend, function pathremove, HISTIGNORE, INPUTRC"},
		{"SLES", map[string]string{
			"LESS": "-M -I -R", "LESSOPEN": "lessopen.sh %s", "LESSCLOSE": "lessclose.sh %s %s", "LESSKEY": "/etc/lesskey.bin", "LESS_ADVANCED_PREPROCESSOR": "no",
			"CSHEDIT": "emacs", "MINICOM": "-c on", "MORE": "-sl", "XNLSPATH": "/usr/share/X11/nls",
		}, "CSHEDIT, LESSCLOSE, LESSKEY, LESSOPEN, LESS_ADVANCED_PREPROCESSOR, MINICOM, MORE, XNLSPATH"},
	} {
		if got := ruleOther(t, s, base, tc.env); got != tc.want {
			t.Errorf("%s: %q named, want %q", tc.system, got, tc.want)
		}
	}
}

// Names beside those of wideEnv, or at a value that does nothing: named,
// and no grade is lower.
func TestRule_OnlyNamed(t *testing.T) {
	s := d631All(t)
	s.prep = func(tr *testfs.Tree) {
		if goosWindows { // the account made these for the fixture
			for _, dir := range []string{"/", "/etc", "/usr", "/usr/bin"} {
				tr.Dir(dir, 0, 0, 0o755)
			}
		}
		tr.File("/etc/shells", "/home/u/zzv-value/bash\n", 0, 0, 0o644)
		tr.File("/home/u/.inputrc", "", testfs.UID, testfs.UserGID, 0o644)
		tr.Dir("/home/u/zzv-value", testfs.UID, testfs.UserGID, 0o755)
		tr.File("/home/u/zzv-value/bash", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
	}
	base := d631Base(t, s, d631Need...)
	values := map[string][]string{
		"ENV": {"zzv-value"}, "RES_OPTIONS": {"timeout:1 zzv-value"}, "SHELLOPTS": {"xtrace:zzv-value"},
		"GIT_ALLOW_PROTOCOL": {"https:ssh:file"}, "DBUS_SESSION_BUS_ADDRESS": {"tcp:host=zzv-value"},
		// PS4 is taken from the session only where SHELLOPTS turns tracing on.
		"PS4": {"$(zzv-value)"}, "PS0": {"\\e[0mzzv-value"}, "PS2": {"> "}, "MAILPATH": {"/var/mail/u?zzv-value"},
		// What only root can write, or put there, is as good as the system's
		// own; a compiler by its name comes from PATH.
		"INPUTRC": {"/etc/inputrc", "/etc/zzv-value/inputrc", "/home/u/.inputrc"}, "KRB5_CONFIG": {"/etc/krb5.conf:/etc/krb5.conf.d"}, "GSS_MECH_CONFIG": {"/etc/gss/mech"},
		// Root lists the user's own shell for logins (Homebrew's is one).
		"SHELL": {"/usr/bin/npm", "/home/u/zzv-value/bash"}, "CC": {"zzv-value", "ccache gcc -O2", "/usr/bin/npm -O2 -I/work/zzv-value"}, "CXX": {"clang++ --target=x86_64-linux-gnu"}, "PKG_CONFIG": {"zzv-value"},
		"COMPILER_PATH": {"/usr/bin"}, "CGO_CFLAGS": {"-O2 -I/work/zzv-value -isystem /work/zzv-value"}, "CGO_LDFLAGS": {"-L/work/zzv-value -fuse-ld=lld -Wl,-rpath,/work/zzv-value"},
		"HGRCPATH": {"/work/zzv-value"}, // no hg is here
	}
	for _, n := range strings.Fields(`GIT_ZZV GIT_TRACE GIT_SEQUENCE_EDITOR GIT_EXTERNAL_DIFF GIT_TERMINAL_PROMPT GIT_LFS_SKIP_SMUDGE GIT_SSH_VARIANT GIT_INDEX_FILE GIT_PROTOCOL_FROM_USER GIT_SSL_VERSION GIT_CEILING_DIRECTORIES
		SSH_ZZV SSH_ASKPASS_REQUIRE SSH_ORIGINAL_COMMAND LD_ZZV LD_DEBUG LD_BIND_NOW DYLD_PRINT_LIBRARIES BASH_ZZV BASH_XTRACEFD BASH_COMPAT BASHOPTS IFS CDPATH GLOBIGNORE
		PERL5LIB PERL5OPT MALLOC_ARENA_MAX MALLOC_CHECK_ GLIBC_TUNABLES LOCPATH NLSPATH TZDIR HOSTALIASES LOCALDOMAIN OPENSSL_ia32cap OPENSSL_DIR SSL_ZZV
		XDG_ZZV XDG_GREETER_DATA_DIR AR LD CFLAGS LDFLAGS CLASSPATH JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS CA_BUNDLE APPDATA`) {
		values[n] = []string{"zzv-value"}
	}
	if goosWindows {
		values["KRB5_CONFIG"] = []string{"/etc/krb5.conf"} // a colon parts no paths there
		// Programs of the fixture belong to the account, and TestWindowsVariables has APPDATA.
		for _, n := range []string{"SHELL", "CC", "APPDATA"} {
			delete(values, n)
		}
	}
	for n, vs := range values {
		for _, v := range vs {
			if got := ruleOther(t, s, base, map[string]string{n: v}); got != n {
				t.Errorf("%s=%s: %q named", n, v, got)
			}
		}
	}
	// Folders that are root's alone need no name at all.
	if got := ruleOther(t, s, base, map[string]string{"FPATH": "/usr/share/zsh/functions:/usr/bin"}); got != "" && !goosWindows {
		t.Errorf("zsh's own folders: %q named", got)
	}
}

// ruleLowers is what has to lower a grade, written out once more by hand: a
// name or a value that gets lost from envscope.go fails here. tools: which
// rows; none is every row. A name with several values stands once for each.
var ruleLowers = []struct {
	names, value string
	tools        []string
}{
	{`LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH LD_ORIGIN_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH GCONV_PATH
		BASH_ENV ENV ZDOTDIR FPATH PROMPT_COMMAND INPUTRC
		GIT_CONFIG GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_DIR GIT_COMMON_DIR GIT_WORK_TREE GIT_OBJECT_DIRECTORY
		GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_NAMESPACE GIT_REPLACE_REF_BASE GIT_EXEC_PATH GIT_TEMPLATE_DIR GIT_SSH GIT_SSH_COMMAND GIT_PROXY_COMMAND
		GIT_ASKPASS VSCODE_GIT_ASKPASS_NODE VSCODE_GIT_ASKPASS_MAIN VSCODE_GIT_ASKPASS_EXTRA_ARGS GIT_TEST_FSMONITOR
		GIT_SSL_NO_VERIFY SSH_ASKPASS SSH_PKCS11_HELPER SSH_SK_HELPER SSH_SK_PROVIDER
		SHELL GSS_MECH_CONFIG KRB5_CONFIG OPENSSL_CONF OPENSSL_CONF_INCLUDE OPENSSL_MODULES OPENSSL_ENGINES`, "/home/u/zzv-value", nil},
	{"ENV", "$HOME/zzv-value", nil},
	{"ENV", "zzv-value", nil}, // a file of that name is in the folder
	{"SHELLOPTS", "braceexpand:xtrace", nil},
	{"PS0 PS2", "$(/home/u/zzv-value)", nil},
	{"PS0 PS2", "`/home/u/zzv-value`", nil},
	{"MAILPATH", "/var/mail/u?$(/home/u/zzv-value)", nil},
	{"INPUTRC SHELL", "zzv-value", nil},
	{"INPUTRC SHELL KRB5_CONFIG", "/home/u/zzv-value/bash", nil},
	{"INPUTRC FPATH", "/home/u/zzv-value/../../../usr/bin", nil}, // the kernel follows a link before the ".."
	{"FPATH KRB5_CONFIG", "/usr/bin:/home/u/zzv-value", nil},
	{"GIT_ALLOW_PROTOCOL", "https:ext", nil},
	{"DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/x;unixexec:path=/home/u/zzv-value", nil},
	{"RES_OPTIONS", "timeout:1 ndots:9", nil},
	{"CC CXX FC PKG_CONFIG COMPILER_PATH GCC_EXEC_PREFIX", "/home/u/zzv-value", []string{"go"}},
	{"CC CXX", "ccache '/home/u/zzv-value' -O2", []string{"go"}},
	{"CC CGO_CFLAGS CGO_CPPFLAGS CGO_CXXFLAGS CGO_FFLAGS CGO_LDFLAGS", "/usr/bin/npm -O2 -B/home/u/zzv-value", []string{"go"}},
	{"CGO_CFLAGS", "-fplugin=/home/u/zzv-value", []string{"go"}},
	{"CGO_CFLAGS", "-wrapper zzv-value", []string{"go"}},
	{"CGO_LDFLAGS", "-Wl,-plugin,/home/u/zzv-value", []string{"go"}},
	{"CGO_LDFLAGS", "-fuse-ld=/home/u/zzv-value", []string{"go"}},
	{"HGRCPATH", "/home/u/zzv-value", []string{"composer", "go", "python3"}},
	{"PYTHONPATH", "/home/u/zzv-value", []string{"composer", "python3", "uv", "poetry", "npm", "pnpm"}}, // npm and pnpm by node-gyp
	{"PYTHONHOME PYTHONUSERBASE", "/home/u/zzv-value", []string{"composer", "python3", "uv", "poetry"}},
}

// CONTROL: with a name of the list taken out of wideEnv, or its condition
// turned around, the test fails at that name.
func TestRule_MustLower(t *testing.T) {
	s := d631All(t)
	s.prep = func(tr *testfs.Tree) {
		d631Prep(tr)
		tr.File("/usr/bin/hg", "#!/bin/sh\n", 0, 0, 0o755)
		tr.File("/work/ws/zzv-value", "", testfs.UID, testfs.UserGID, 0o644)
		tr.Dir("/home/u/zzv-value", testfs.UID, testfs.UserGID, 0o755)
		tr.File("/home/u/zzv-value/bash", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
	}
	base := d631Base(t, s, d631Need...)
	tried := []string{"PATH", "HOME", "XDG_CONFIG_HOME", "DEVELOPER_DIR"} // TestD66, TestD631_VouchedValuesOnly, TestRule_Xcode
	for _, tc := range ruleLowers {
		for _, name := range strings.Fields(tc.names) {
			tried = append(tried, name)
			env := map[string]string{name: tc.value}
			if name == "SHELLOPTS" {
				env["PS4"] = "$(/work/zzv-value)"
			}
			rep, _ := d631Run(t, d631With(s, env))
			var rows []string
			for _, tool := range tc.tools {
				rows = append(rows, toolRows[tool]...)
			}
			for _, p := range d631GateOK(base) {
				lower := tc.tools == nil || slices.Contains(rows, p)
				if r := zfu3Row(rep, p); lower && (r.Status == StatusOK || !invNames(r.Detail, name)) || !lower && r != zfu3Row(base, p) {
					t.Errorf("%s=%s: %+v, want it lower: %v", name, tc.value, r, lower)
				}
			}
			if strings.Contains(d54Text(t, rep), "zzv-value") {
				t.Errorf("%s=%s: a value is printed", name, tc.value)
			}
		}
	}
	for _, n := range tried {
		if !slices.ContainsFunc(wideEnv, func(w wideVar) bool {
			p, prefix := strings.CutSuffix(w.name, "*")
			return w.name == n || prefix && strings.HasPrefix(n, p)
		}) {
			t.Errorf("%s is not on wideEnv", n)
		}
	}
	for _, w := range wideEnv {
		p, prefix := strings.CutSuffix(w.name, "*")
		if w.how == "" || !slices.ContainsFunc(tried, func(n string) bool { return n == w.name || prefix && strings.HasPrefix(n, p) }) {
			t.Errorf("%s: how does it change an install (%q), and which line above tries it?", w.name, w.how)
		}
	}
	// What says that a protection is off stays a GAP.
	rep, _ := d631Run(t, d631With(s, map[string]string{"GIT_DIR": "/work/zzv-value", "npm_config_ignore_scripts": "false"}))
	for _, p := range []string{"npm lifecycle scripts blocked", "pnpm lifecycle scripts blocked"} {
		if r := zfu3Row(rep, p); r.Status != StatusGAP {
			t.Errorf("scripts are on, and the row is %+v", r)
		}
	}
}

func TestRule_Xcode(t *testing.T) {
	for v, want := range map[string]bool{"/Applications/Xcode_26.app/Contents/Developer": false, "/Library/Developer/CommandLineTools": false,
		"/work/x": true, "x": true, "/Applications/../work/x": true, "/Users/u/Applications/Xcode.app": true} {
		if got := xcodeElsewhere(v); got != want {
			t.Errorf("DEVELOPER_DIR=%s: %v, want %v", v, got, want)
		}
	}
}

// The names of functions that lower a grade, by hand like ruleLowers.
// CONTROL: with a name taken out of scriptCommands or toolCommands it fails.
func TestRule_FunctionNames(t *testing.T) {
	c := &runCtx{checkedTools: map[string]string{}, pipVer: policy.Version{26, 3}}
	for tool := range toolRows {
		c.checkedTools[tool] = "/usr/bin/" + tool
	}
	every := strings.Fields(`. : [ break builtin cd command continue declare echo enable eval exec exit export false getopts hash let local mapfile
		printf pwd read readarray readonly return set shift shopt source test trap true type typeset umask unalias unset wait
		awk basename cat chmod comm command_not_found_handle cp cut diff dirname egrep envsubst expr find fossil gettext git git-upload-pack grep head hg
		ls lsmod mkdir mktemp ngettext p4 readlink realpath rm rmdir sed sleep sort stty sudo svn tac tail touch tput tr uname uniq wc`)
	want := map[string]string{
		"npm": "npm", "npx": "npm", "node": "npm pnpm yarn", "nodejs": "npm pnpm yarn", "corepack": "pnpm yarn", "pnpm": "pnpm", "pnpx": "pnpm", "yarn": "yarn", "yarnpkg": "yarn",
		"bun": "bun", "bunx": "bun", "pip": "python3", "pip3": "python3", "pip3.12": "python3", "python": "python3", "python3": "python3", "python3.12": "python3",
		"uv": "uv", "uvx": "uv", "poetry": "poetry", "go": "go", "composer": "composer", "php": "composer",
		"bundle": "bundle", "bundler": "bundle", "gem": "bundle", "ruby": "bundle", "cargo": "cargo", "rustup": "cargo",
	}
	for _, f := range every {
		want[f] = strings.Join(c.foundTools(), " ")
	}
	for _, f := range strings.Fields("which module ml scl _module_raw pathappend nvm pyenv rbenv nodenv mise volta conda npm-x zzv") {
		want[f] = ""
	}
	for f, tools := range want {
		if got := strings.Join(c.functionTools(f), " "); got != tools {
			t.Errorf("a function %s lowers %q, want %q", f, got, tools)
		}
	}
	for _, f := range scriptCommands {
		if !slices.Contains(every, f) {
			t.Errorf("%s is not on the list above", f)
		}
	}
}

// A version manager's shims are bash programs that call the manager's own
// commands by name: with a function nodenv-which another npm runs, one
// without a wait (MEASURED). It lowers the tools behind those shims, and no
// other. CONTROL: before, every one was only named.
func TestRule_ManagerFunctions(t *testing.T) {
	const shims = "/home/u/.nodenv/shims"
	s := d631All(t)
	s.files[shims+"/npm"], s.files["/home/u/.nodenv/version"] = d631Shim("nodenv", "/home/u/.nodenv"), "24.24.0\n"
	s.env = map[string]string{"PATH": shims + ":/usr/bin"}
	base := d631Base(t, s, d631Need...)
	for _, f := range []string{"nodenv-which", "nodenv-version-name", "nodenv-hooks"} {
		rep, _ := d631Run(t, d631With(s, map[string]string{"BASH_FUNC_" + f + "%%": "() {  echo /work/zzv-value\n}"}))
		for _, p := range d631GateOK(base) {
			lower := slices.Contains(npmRows, p)
			if r := zfu3Row(rep, p); lower && (r.Status != StatusWEAK || !strings.Contains(r.Detail, "sets function "+f+",")) || !lower && r != zfu3Row(base, p) {
				t.Errorf("%s: %+v, want it lower: %v", f, r, lower)
			}
		}
	}
	if got := ruleOther(t, s, base, map[string]string{"BASH_FUNC_nodenv%%": "() {  :\n}", "BASH_FUNC_pyenv-which%%": "() {  :\n}"}); got != "function nodenv, function pyenv-which" {
		t.Errorf("no shim here calls these: %q named", got)
	}
	for f, want := range map[string]string{"goenv": "goenv", "goenv-which": "goenv", "asdf": "asdf", "rbenv-exec": "rbenv", "pyenv-hooks": "pyenv",
		"pyenv": "", "nvm": "", "mise-x": "", "volta-x": "", "nodenvx": ""} {
		got := ""
		if m := managerOf(f); m != nil {
			got = m.name
		}
		if got != want {
			t.Errorf("%s belongs to %q, want %q", f, got, want)
		}
	}
}

// An exported function lowers a grade only under a name that a shell script
// of the tools calls (every tool), or that a tool has (that tool).
func TestRule_Functions(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for name, rows := range map[string][]string{
		"npm": npmRows, "npx": npmRows, "pnpm": pnpmRows, "corepack": slices.Concat(pnpmRows, yarnRows), "node": slices.Concat(npmRows, pnpmRows, yarnRows),
		"python3": pipRows, "python3.12": pipRows, "pip": pipRows, "go": goRows, "composer": composerRows, "php": composerRows,
		"cd": nil, "[": nil, "exec": nil, "command": nil, "sed": nil, "readlink": nil, "uname": nil, "git": nil, "command_not_found_handle": nil, // nil: every row
	} {
		for _, form := range []string{"%%", "()"} {
			rep, _ := d631Run(t, d631With(s, map[string]string{"BASH_FUNC_" + name + form: "() {  zzv-value\n}"}))
			if u := zfu3Row(rep, "env unvouched variables"); u.Status != StatusWEAK || !strings.HasPrefix(u.Detail, "function "+name+" (") {
				t.Errorf("%s: %+v", name, u)
			}
			for _, p := range d631GateOK(base) {
				want := StatusOK
				if rows == nil || slices.Contains(rows, p) {
					want = StatusWEAK
				}
				if r := zfu3Row(rep, p); r.Status != want || want == StatusWEAK && !strings.Contains(r.Detail, "sets function "+name+",") {
					t.Errorf("%s: %+v, want %s", name, r, want)
				}
			}
			if strings.Contains(d54Text(t, rep), "zzv-value") {
				t.Errorf("%s: a value is printed", name)
			}
		}
	}
	env := map[string]string{}
	for _, n := range []string{"which", "module", "ml", "scl", "nvm", "pyenv", "_module_raw", "zzv"} {
		env["BASH_FUNC_"+n+"%%"] = "() {  zzv-value\n}"
	}
	// A name of another shape can hold any text, so it is counted only.
	env["BASH_FUNC_https://user:zzv-value@example.test%%"] = "() {  :\n}"
	env["BASH_FUNC_"], env["BASH_FUNC_%%"] = "x", "x"
	want := "BASH_FUNC_, function _module_raw, function ml, function module, function nvm, function pyenv, function scl, function which, function zzv, 2 names omitted"
	if got := ruleOther(t, s, base, env); got != want {
		t.Errorf("named %q, want %q", got, want)
	}
	// A function in the place of a tool that is not here changes nothing.
	only := d631Setup{applyRun: true, tools: map[string]map[string]string{"go": s.tools["go"]}}
	if got := ruleOther(t, only, d631Base(t, only, "go checksum verification"), map[string]string{"BASH_FUNC_npm%%": "() {  zzv-value\n}"}); got != "function npm" {
		t.Errorf("npm is not here: %q named", got)
	}
}

// Which certificates are trusted lowers nothing, whatever name says it, and is
// named all the same (decision 61). No list may have one alone.
func TestRule_Certificates(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for _, name := range strings.Fields(`SSL_CERT_FILE SSL_CERT_DIR GIT_SSL_CAINFO GIT_SSL_CAPATH GIT_PROXY_SSL_CAINFO REQUESTS_CA_BUNDLE CURL_CA_BUNDLE
		NODE_EXTRA_CA_CERTS NODE_USE_SYSTEM_CA npm_config_cafile NPM_CONFIG_CA PIP_CERT YARN_HTTPS_CA_FILE_PATH COMPOSER_CAFILE COMPOSER_CAPATH`) {
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "/home/u/zzv-value"}))
		for _, p := range d631GateOK(base) {
			if r := zfu3Row(rep, p); r.Status != StatusOK {
				t.Errorf("%s lowers %+v", name, r)
			}
		}
		if !slices.ContainsFunc(rep.Rows, func(r Row) bool {
			return strings.HasPrefix(r.Protection, "env ") && r.Status == StatusWEAK && strings.Contains(r.Detail, name)
		}) {
			t.Errorf("no row names %s", name)
		}
	}
}

// The names that only some tools read lower those tools only.
func TestRule_ToolsOwnNames(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	for name, tools := range map[string][]string{
		"NODE_TLS_REJECT_UNAUTHORIZED": {"npm", "pnpm", "yarn"}, "TMPDIR": {"npm", "pnpm", "yarn"},
	} {
		var weak []string
		for _, tool := range tools {
			weak = append(weak, toolRows[tool]...)
		}
		rep, _ := d631Run(t, d631With(s, map[string]string{name: "/work/zzv-value"}))
		for _, p := range d631GateOK(base) {
			want := StatusOK
			if slices.Contains(weak, p) {
				want = StatusWEAK
			}
			if r := zfu3Row(rep, p); r.Status != want {
				t.Errorf("%s: %+v, want %s", name, r, want)
			}
		}
	}
}
