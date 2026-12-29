//go:build linux || darwin || windows

package verify

import (
	"maps"
	"os"
	filepath "path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// pre631 is the row as it was before decision 63.1 graded it: an OK row it
// made WEAK for unvouched variables, back to OK with the tool's own answer.
// Older tests compare with it where the variable they set is one no tool
// reads (so not vouched for either); this file tests the grading itself.
func pre631(r Row) Row {
	const mid = ", which sch does not vouch for (names only, values omitted; decision 63.1); the installed tool: "
	if r.Status != StatusWEAK || !strings.HasPrefix(r.Detail, "caller environment sets ") {
		return r
	}
	i := strings.Index(r.Detail, mid)
	if i < 0 {
		return r
	}
	r.Status = StatusOK
	r.Detail = r.Detail[i+len(mid):]
	return r
}

// d631Setup is a session: tool stubs, the session's variables, files and
// links, and prep to make anything else in the tree. answer,
// where set, answers a tool's call before the stubs do and sees the
// environment verify passes it.
type d631Setup struct {
	applyRun      bool
	sourceAllowed bool // no --block-source-builds, which is the default
	hours         int
	tools         map[string]map[string]string
	env           map[string]string
	files, links  map[string]string
	prep          func(tr *testfs.Tree)
	answer        func(tool string, env []string, args string) (string, bool, bool)
	// policy is the trust policy for ownership cases; workDir the working
	// directory (default /work/ws); ran, where set, gets the path of each
	// program verify runs (decision 66).
	policy  *trust.Policy
	modify  func(*Options)
	workDir string
	ran     *[]string
}

// These scenarios depend on real root ownership, including the absence
// of a system setting beneath a trusted directory. Composer checks the
// root-owned XDG defaults even when only its user config is populated.
func (s d631Setup) needsRoot() bool {
	if s.prep != nil || s.policy != nil || s.modify != nil || s.ran != nil || s.applyRun {
		return true
	}
	if _, composer := s.tools["composer"]; composer {
		return true
	}
	for _, paths := range []map[string]string{s.files, s.links} {
		for path := range paths {
			if strings.HasPrefix(path, "/etc/") || strings.HasPrefix(path, root.RecordDir+"/") || strings.HasPrefix(path, root.PipConfigDir+"/") {
				return true
			}
		}
	}
	return false
}

// sessionFiles uses the calling user's real ownership for ordinary
// configuration tests. Explicit trust policies and custom setup still
// require the exact root fixture. The root suite always takes that path.
func sessionFiles(t *testing.T, s d631Setup) (string, trust.Policy, int) {
	t.Helper()
	var tr *testfs.Tree
	var dir string
	uid := unix.Geteuid()
	pol := trust.User(uid)
	if uid == 0 || s.needsRoot() {
		tr = testfs.New(t)
		dir, pol, uid = tr.Root, fixturePolicy, testfs.UID
		if s.policy != nil {
			pol = *s.policy
		}
	} else {
		dir = unix.FromNative(t.TempDir())
	}
	tree, err := os.OpenRoot(unix.Native(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"etc", "usr/bin", "home/u", "work/ws"} {
		check(tree.MkdirAll(path, 0o755))
	}
	for _, paths := range []map[string]string{s.files, s.links} {
		for path := range paths {
			check(tree.MkdirAll(filepath.Dir(strings.TrimPrefix(fixturePath(path), "/")), 0o755))
		}
	}
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if mode&0o111 != 0 {
			path = fixtureProgram(path)
		}
		name := strings.TrimPrefix(fixturePath(path), "/")
		check(tree.WriteFile(name, []byte(body), mode))
		check(tree.Chmod(name, mode))
	}
	for name := range s.tools {
		if name == "composer" {
			write("/usr/bin/php", "#!/bin/sh\n", 0o755)
		}
		if _, ok := s.links["/usr/bin/"+name]; !ok {
			write("/usr/bin/"+name, testProgram(name, s.tools[name]), 0o755)
		}
	}
	for p, body := range s.files {
		mode := os.FileMode(0o644)
		if strings.HasPrefix(body, "#!") {
			mode = 0o755
		}
		write(p, body, mode)
	}
	for p, target := range s.links {
		check(tree.Symlink(target, strings.TrimPrefix(p, "/")))
	}
	if s.prep != nil {
		s.prep(tr)
	}
	return dir, pol, uid
}

// d631Run runs verify on s and returns the report and, per tool, the
// environment of the last call verify made to it.
func d631Run(t *testing.T, s d631Setup) (Report, map[string][]string) {
	t.Helper()
	dir, pol, uid := sessionFiles(t, s)
	r, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	e := maps.Clone(fixtureEnv)
	maps.Copy(e, s.env)
	var mu sync.Mutex
	seen := map[string][]string{}
	wd := "/work/ws"
	if s.workDir != "" {
		wd = s.workDir
	}
	if wd == "-" { // not known (os.Getwd failed)
		wd = ""
	}
	opts := Options{
		ApplyRun: s.applyRun, ReleaseAgeHours: s.hours, blockSource: !s.sourceAllowed,
		Resolver: r, Allow: root.DefaultAllowlist(), Policy: pol, EUID: uid,
		Home: "/home/u", JVMHome: "/home/u", WorkDir: wd, Hostname: "h", Now: fixedNow, Env: e,
		RunToolFn: func(bin string, env []string, args ...string) (string, bool) {
			tool := fixtureTool(bin[strings.LastIndex(bin, "/")+1:])
			mu.Lock()
			seen[tool] = slices.Clone(env)
			if s.ran != nil {
				*s.ran = append(*s.ran, fixtureTool(strings.TrimPrefix(bin, dir)))
			}
			mu.Unlock()
			a := fixtureAsked(asked(args))
			if s.answer != nil {
				if out, ok, done := s.answer(tool, env, a); done {
					return out, ok
				}
			}
			if tool == "python3" && a == "-I -S -B -c "+pythonLayoutQuery {
				return fixtureLayout(cleanPythonLayout), true
			}
			out, ok := s.tools[tool][a]
			return out, ok
		},
	}
	if s.modify != nil {
		s.modify(&opts)
	}
	opts.RunToolFn = askedBy(opts.RunToolFn)
	return Run(opts), seen
}

// askedBy gives a stub the name of the program as the fixture has it.
func askedBy(stub func(string, []string, ...string) (string, bool)) func(string, []string, ...string) (string, bool) {
	return func(bin string, env []string, args ...string) (string, bool) {
		return stub(fixtureTool(bin), env, args...)
	}
}

func parentDir(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/"
}

// d631All is a session with every covered tool verify can grade OK: npm 11,
// pnpm 11, Yarn 4, pip 26, go, Composer, with uv, Poetry, Bundler, cargo
// and bun beside them.
func d631All(t *testing.T) d631Setup {
	t.Helper()
	s := d631Setup{tools: map[string]map[string]string{}, files: map[string]string{}}
	setups := invSetups(t)
	for _, k := range []struct{ inv, ver string }{
		{"npm", "11.21.3"}, {"pnpm", "11.29.1"}, {"yarn", "4.19.0"}, {"pip", ""}, {"uv", ""}, {"poetry", ""},
		{"go", ""}, {"composer", ""}, {"bundler", ""}, {"cargo", ""}, {"bun", ""},
	} {
		for _, st := range setups[k.inv] {
			if k.ver != "" && st.ver != k.ver {
				continue
			}
			maps.Copy(s.tools, st.tools)
			maps.Copy(s.files, st.files)
			break
		}
	}
	s.tools["python3"] = map[string]string{ // pip 26 with a relative cutoff
		"-m pip --version":                   "pip 26.3.1 from /usr/lib/python3/dist-packages/pip (python 3.12)\n",
		"-m pip config list --log /dev/null": "global.only-binary=':all:'\nglobal.uploaded-prior-to='P2D'\n",
	}
	return s
}

// Keep the complete cross-tool checks in the root suite. For an ordinary
// account omit only tools that also resolve trusted system defaults.
func projectSession(t *testing.T) d631Setup {
	t.Helper()
	s := d631All(t)
	if unix.Geteuid() != 0 {
		delete(s.tools, "composer")
		delete(s.tools, "uv")
	}
	for name, answers := range s.tools {
		s.tools[name] = maps.Clone(answers)
	}
	return s
}

// d631GateOK returns the gate rows (toolRows) that are OK in rep.
func d631GateOK(rep Report) []string {
	var out []string
	for _, r := range rep.Rows {
		for _, rows := range toolRows {
			if slices.Contains(rows, r.Protection) && r.Status == StatusOK && !slices.Contains(out, r.Protection) {
				out = append(out, r.Protection)
			}
		}
	}
	slices.Sort(out)
	return out
}

// d631With is s with env set.
func d631With(s d631Setup, env map[string]string) d631Setup {
	s.env = maps.Clone(s.env)
	if s.env == nil {
		s.env = map[string]string{}
	}
	maps.Copy(s.env, env)
	return s
}

// d631Base runs s and checks the gate rows the test needs OK are OK.
func d631Base(t *testing.T, s d631Setup, need ...string) Report {
	t.Helper()
	base, _ := d631Run(t, s)
	ok := d631GateOK(base)
	for _, p := range need {
		if !slices.Contains(ok, p) {
			t.Fatalf("clean session: %q is not OK (%+v); the stubs should make it OK", p, zfu3Row(base, p))
		}
	}
	return base
}

var d631Need = []string{
	"npm lifecycle scripts blocked", "npm age gate", "pnpm age gate", "pnpm lifecycle scripts blocked",
	"yarn lifecycle scripts blocked", "yarn age gate", "pip native age gate",
	"go checksum verification", "go toolchain switching", "composer config in effect",
}

// Decision 63.1: a Git variable that picks a program can affect all tools.
// It makes every OK gate row WEAK, naming it (never its value), and the
// unvouched row names it for every tool found. CONTROL: on 4645c54 every row
// stays OK and there is no unvouched row.
func TestD631_UnvouchedMakesGateRowsWeak(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	rep, _ := d631Run(t, d631With(s, map[string]string{"GIT_SSH_COMMAND": "/work/zzv-value"}))
	if strings.Contains(d54Text(t, rep), "zzv-value") {
		t.Error("a value is printed")
	}
	for _, p := range d631GateOK(base) {
		r := zfu3Row(rep, p)
		if r.Status != StatusWEAK || !strings.Contains(r.Detail, "GIT_SSH_COMMAND") || pre631(r) != zfu3Row(base, p) {
			t.Errorf("%q: %+v, want WEAK naming the variable around %q", p, r, zfu3Row(base, p).Detail)
		}
	}
	u := zfu3Row(rep, "env unvouched variables")
	if u.Status != StatusWEAK || !strings.Contains(u.Detail, "GIT_SSH_COMMAND (every tool found)") {
		t.Errorf("unvouched row: %+v", u)
	}
	// Rows that are not a tool's gate keep their status.
	for _, r := range base.Rows {
		if !slices.ContainsFunc(slices.Collect(maps.Values(toolRows)), func(rows []string) bool { return slices.Contains(rows, r.Protection) }) {
			if got := zfu3Row(rep, r.Protection); got.Status != r.Status && r.Protection != "env unvouched variables" {
				t.Errorf("%q changed: %+v -> %+v", r.Protection, r, got)
			}
		}
	}
	if rep.ExitCode(false, "any") != base.ExitCode(false, "any") || rep.ExitCode(true, "any") != 1 {
		t.Errorf("exit code: WEAK must fail verify only with --strict")
	}
}

// d631Session is an ordinary honest session: the login, a desktop, a
// terminal, an ssh connection, a CI runner's job metadata, official images'
// records, a pam_tmpdir login, a root-installed editor's terminal and a
// version manager's shell state.
var d631Session = map[string]string{
	"HOME": "/home/u", "USER": "u", "LOGNAME": "u", "USERNAME": "u", "SHELL": "/bin/bash", "PWD": "/work/ws", "OLDPWD": "/home/u",
	"SHLVL": "2", "_": "/usr/bin/env", "HOSTNAME": "h", "MAIL": "/var/mail/u", "TZ": "America/Vancouver", "LANG": "en_US.UTF-8",
	"LANGUAGE": "en_US:en", "LC_ALL": "C.UTF-8", "LC_CTYPE": "UTF-8", "TERM": "xterm-256color", "COLORTERM": "truecolor",
	"TERM_PROGRAM": "vscode", "TERM_PROGRAM_VERSION": "1.111.0", "COLUMNS": "80", "LS_COLORS": "rs=0:di=01;34",
	"EDITOR": "vim", "VISUAL": "vim", "PAGER": "less", "LESS": "-R", "LESSOPEN": "| /usr/bin/lesspipe %s", "LESSCLOSE": "/usr/bin/lesspipe %s %s",
	"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland", "XDG_SESSION_CLASS": "user",
	"XDG_CURRENT_DESKTOP": "ubuntu:GNOME", "XDG_RUNTIME_DIR": "/run/user/1000", "XDG_CONFIG_HOME": "/home/u/.config",
	"XDG_DATA_DIRS": "/usr/share/ubuntu:/usr/local/share/:/usr/share/", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
	"GTK_MODULES": "gail:atk-bridge", "QT_IM_MODULE": "ibus", "SYSTEMD_EXEC_PID": "1234", "MEMORY_PRESSURE_WRITE": "c29tZQ==",
	"SSH_AUTH_SOCK": "/run/user/1000/keyring/ssh", "SSH_CLIENT": "10.0.0.1 5555 22", "SSH_CONNECTION": "10.0.0.1 5555 10.0.0.2 22", "SSH_TTY": "/dev/pts/0",
	"TMPDIR": "/tmp/user/1000", "TMP": "/tmp/user/1000", "TEMP": "/tmp/user/1000", "TEMPDIR": "/tmp/user/1000",
	"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_SHA": "0123", "GITHUB_WORKSPACE": "/work/ws", "GITHUB_API_URL": "https://api.github.com",
	"GITHUB_SERVER_URL": "https://github.com", "RUNNER_OS": "Linux", "RUNNER_TEMP": "/work/tmp", "ImageOS": "ubuntu24",
	"GOROOT_1_25_X64": "/opt/hostedtoolcache/go/1.25.14/x64", "JAVA_HOME_17_X64": "/usr/lib/jvm/17", "ANDROID_HOME": "/usr/local/lib/android/sdk",
	"NODE_VERSION": "22.23.5", "PYTHON_VERSION": "3.12.13", "PYTHON_SHA256": "ab12", "GPG_KEY": "7169605F", "GOLANG_VERSION": "1.25.14",
	"GIT_ASKPASS": d631Askpass, "VSCODE_GIT_IPC_HANDLE": "/run/user/1000/vscode-git-1.sock",
	"VSCODE_INJECTION": "1", "USER_ZDOTDIR": "/home/u", "ZDOTDIR": "/home/u", "PYTHONSTARTUP": "/home/u/.config/Code/User/pythonrc.py",
	"PYENV_SHELL": "bash", "NVM_DIR": "/home/u/.nvm", "DIRENV_DIR": "-/work/ws", "container": "podman", "DEBIAN_FRONTEND": "noninteractive",
}

// d631Askpass is VS Code's git helper in a root-owned install: the .deb's
// on Linux, the app bundle's on macOS.
var d631Askpass = func() string {
	if goosDarwin {
		return "/Applications/Visual Studio Code.app/Contents/Resources/app/extensions/git/dist/askpass.sh"
	}
	return "/usr/share/code/resources/app/extensions/git/dist/askpass.sh"
}()

// d631Prep makes the session's directories: pam_tmpdir's /tmp/user/<uid>,
// systemd's /run/user/<uid>, and root-owned programs it names (/etc/shells
// lists its shell; VS Code's helper has VS Code's text).
func d631Prep(tr *testfs.Tree) {
	tr.Dir("/tmp", 0, 0, 0o1777)
	tr.Dir("/tmp/user", 0, 0, 0o711)
	tr.Dir("/tmp/user/1000", testfs.UID, testfs.UserGID, 0o700)
	tr.Dirs("/run/user", "/bin", parentDir(d631Askpass))
	tr.Dir("/run/user/1000", testfs.UID, testfs.UserGID, 0o700)
	tr.File("/bin/bash", "#!/bin/sh\n", 0, 0, 0o755)
	tr.File("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n", 0, 0, 0o644)
	tr.File("/usr/bin/lesspipe", "#!/bin/sh\n", 0, 0, 0o755)
	tr.File(d631Askpass, vscodeAskpassText, 0, 0, 0o755)
}

// Decision 63.1: an ordinary honest session keeps every row as a clean one
// has it, and no row names a variable. (bun reads $XDG_CONFIG_HOME/.bunfig.toml
// where XDG_CONFIG_HOME is set, and verify follows it: the same file is
// there.) CONTROL: on 4645c54 the redirect row names TMPDIR (pam_tmpdir's
// directory) and PYTHONSTARTUP.
func TestD631_VouchedSessionStaysOK(t *testing.T) {
	testfs.NotOnWindows(t, "the account's folder for temporary files is another one there (TestWindowsVariables)")
	s := d631All(t)
	s.prep = d631Prep
	s.files["/home/u/.config/.bunfig.toml"] = s.files["/home/u/.bunfig.toml"]
	base := d631Base(t, s, d631Need...)
	// Explicit XDG_CONFIG_HOME also moves Poetry off Application Support
	// on macOS. Give the session the same policy at only its active path.
	const xdgPoetry = "/home/u/.config/pypoetry/config.toml"
	original := testPoetryDir() + "/config.toml"
	if goosDarwin {
		s.files[xdgPoetry] = s.files[original]
		delete(s.files, original)
	}
	rep, _ := d631Run(t, d631With(s, d631Session))
	for _, r := range base.Rows {
		got := zfu3Row(rep, r.Protection)
		if strings.HasPrefix(r.Protection, "bun ") {
			got.Detail = strings.ReplaceAll(got.Detail, "/home/u/.config/.bunfig.toml", "/home/u/.bunfig.toml")
		}
		if goosDarwin && r.Protection == "poetry publish-age gate" {
			if !strings.Contains(r.Detail, trust.Quote(original)) {
				t.Fatalf("missing default Poetry location: %+v", r)
			}
			r.Detail = strings.Replace(r.Detail, trust.Quote(original), xdgPoetry, 1)
		}
		// On macOS the propagation row says the session's $SHELL is not
		// zsh (decision 33, zshShells), never which.
		got.Detail = strings.TrimSuffix(got.Detail, ", and this session's $SHELL is not zsh")
		if got != r {
			t.Errorf("%q: %+v, want %+v", r.Protection, got, r)
		}
	}
	for _, r := range rep.Rows {
		if zfu3Row(base, r.Protection).Protection == "" {
			t.Errorf("new row: %+v", r)
		}
	}
}

// Decision 63.1: an entry with a condition vouches only for the values it
// takes. At any other value a name that can change an install makes the gate
// rows WEAK (CONTROL: on 4645c54 they are OK for most), and one that cannot
// is only named (CONTROL: with the rule before 25 December 2026 it made every
// gate row WEAK).
func TestD631_VouchedValuesOnly(t *testing.T) {
	s := d631All(t)
	s.prep = func(tr *testfs.Tree) {
		d631Prep(tr)
		tr.Dir("/tmp/zzv-mine", testfs.UID, testfs.UserGID, 0o700)
		tr.File("/home/u/zzv-sh", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
		tr.File("/work/ws/zzv-askpass.sh", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
	}
	base := d631Base(t, s, d631Need...)
	for _, tc := range []struct{ name, val string }{
		{"TZ", "/work/zzv-tz"}, {"TZ", ":/work/zzv-tz"}, {"TZ", "Etc/../../work/zzv"},
		{"LANG", "/work/zzv-locale"}, {"LC_ALL", "/work/zzv-locale"}, {"TERM", "../zzv"},
		{"LESS", "+!zzv"}, {"LESS", "--lesskey-file=zzv"}, {"LESSOPEN", "| /home/u/zzv-sh %s"},
		{"XDG_RUNTIME_DIR", "/tmp/zzv-mine"}, {"TEMPDIR", "/tmp/zzv-mine"}, {"TERM_SESSION_ID", "w0t0p0:../zzv"},
	} {
		rep, _ := d631Run(t, d631With(s, map[string]string{tc.name: tc.val}))
		if strings.Contains(d54Text(t, rep), "zzv") {
			t.Errorf("%s=%s: a value is printed", tc.name, tc.val)
		}
		if !invNames(zfu3Row(rep, "env other variables").Detail, tc.name) || !slices.Equal(d631GateOK(rep), d631GateOK(base)) {
			t.Errorf("%s=%s: %+v, want it only named", tc.name, tc.val, zfu3Row(rep, "env other variables"))
		}
	}
	for _, tc := range []struct{ name, val string }{
		{"GIT_ASKPASS", "/work/ws/zzv-askpass.sh"}, {"XDG_CONFIG_HOME", "/work/zzv-config"}, {"SHELL", "/home/u/zzv-sh"},
		{"ZDOTDIR", "/work/zzv"}, {"HOME", "/work/zzv-home"},
	} {
		if goosWindows && tc.name == "HOME" {
			continue // a variable of Git Bash there, which each query gets too
		}
		rep, _ := d631Run(t, d631With(s, map[string]string{tc.name: tc.val}))
		// A file row names the file it read (ZFU2f-9), so a config
		// directory's path is shown; no other value is.
		if tc.name != "XDG_CONFIG_HOME" && strings.Contains(d54Text(t, rep), "zzv") {
			t.Errorf("%s=%s: a value is printed", tc.name, tc.val)
		}
		named := false
		for _, r := range rep.Rows {
			if strings.HasPrefix(r.Protection, "env ") && r.Status == StatusWEAK && strings.Contains(r.Detail, tc.name) {
				named = true
			}
		}
		if !named {
			t.Errorf("%s=%s: no env row names it", tc.name, tc.val)
		}
		weak := 0
		for _, p := range d631GateOK(base) {
			if r := zfu3Row(rep, p); r.Status == StatusWEAK && strings.Contains(r.Detail, tc.name) {
				weak++
			}
		}
		if weak == 0 {
			t.Errorf("%s=%s: no gate row is WEAK naming it", tc.name, tc.val)
		}
	}
	// The temporary directory matters to node's compile cache only.
	gs := d631Setup{tools: map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}, prep: d631Prep}
	gbase := d631Base(t, gs, "go toolchain switching")
	for _, v := range []string{"/work/zzv", "/tmp/user/1000"} {
		rep, _ := d631Run(t, d631With(gs, map[string]string{"TMPDIR": v}))
		r := zfu3Row(rep, "go toolchain switching")
		if r != zfu3Row(gbase, "go toolchain switching") || zfu3Row(rep, "env unvouched variables").Detail != "" {
			t.Errorf("go only, TMPDIR=%s: %+v", v, r)
		}
	}
	// The hosted runners' own names the round 63.1 probe found (run
	// 49213329943), on ubuntu-24.04 and macos-15.
	for _, k := range []string{"GITHUB_ARTIFACTS", "GITHUB_ARTIFACTS_LIST", "ENABLE_RUNNER_TRACING", "HCA_CLOUD_PROVIDER",
		"ACTIONS_RUNNER_RETURN_JOB_RESULT_FOR_HOSTED", "XCODE_16_DEVELOPER_DIR", "XCODE_26_1_DEVELOPER_DIR"} {
		rep, _ := d631Run(t, d631With(gs, map[string]string{k: "/Applications/Xcode_16.4.app/Contents/Developer"}))
		if r := zfu3Row(rep, "go toolchain switching"); r != zfu3Row(gbase, "go toolchain switching") {
			t.Errorf("%s: %+v, want it vouched", k, r)
		}
	}
	// NO_PROXY can only exempt hosts from a proxy (decision 65 left it for
	// this list).
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		rep, _ := d631Run(t, d631With(gs, map[string]string{k: "localhost,127.0.0.1,.internal"}))
		if r := zfu3Row(rep, "go toolchain switching"); r != zfu3Row(gbase, "go toolchain switching") {
			t.Errorf("%s: %+v, want it vouched", k, r)
		}
	}
	// PKG_CONFIG_PATH (setup-python's) is silent only where each entry is
	// absolute.
	for v, want := range map[string]bool{"/opt/hostedtoolcache/Python/3.13.1/x64/lib/pkgconfig": true, "/usr/lib/pkgconfig:lib/pkgconfig": false, "/usr/lib/pkgconfig:": false} {
		rep, _ := d631Run(t, d631With(gs, map[string]string{"PKG_CONFIG_PATH": v}))
		if r := zfu3Row(rep, "go toolchain switching"); r != zfu3Row(gbase, "go toolchain switching") {
			t.Errorf("PKG_CONFIG_PATH=%q: %+v", v, r)
		}
		if got := !invNames(zfu3Row(rep, "env other variables").Detail, "PKG_CONFIG_PATH"); got != want {
			t.Errorf("PKG_CONFIG_PATH=%q: vouched %v, want %v", v, got, want)
		}
	}
	// A command run over ssh (sshd starts the login shell with -c) or by
	// bash -c from an environment with no SHLVL gets SHLVL=0: bash 5.2
	// execs the last command and lowers the level first (MEASURED, round
	// 63.1). SHLVL and SSH_CLIENT are vouched for at any value.
	for _, env := range []map[string]string{
		{"SSH_CLIENT": "10.0.0.1 5555 22", "SSH_CONNECTION": "10.0.0.1 5555 10.0.0.2 22", "SHLVL": "0"},
		{"SSH_CLIENT": "10.0.0.1 5555 22"}, {"SHLVL": "0"}, {"SHLVL": "x"}, {"SHLVL": "1"},
	} {
		rep, _ := d631Run(t, d631With(s, env))
		if !slices.Equal(rep.Rows, base.Rows) {
			t.Errorf("%v: rows changed, want them vouched (unvouched row: %+v)", slices.Sorted(maps.Keys(env)), zfu3Row(rep, "env unvouched variables"))
		}
	}
}

// Decision 63.1: an unvouched name changes the gate rows of the tools that
// may read it: those whose inventory classes it as able to change a gate,
// source or code, and those whose runtime reads it; a name a program every
// tool starts reads (git, the loader) changes every tool's. An unrelated
// name changes none (decision 69). CONTROL: on 4645c54 every row stays OK.
func TestD631_ScopeFollowsReaders(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	npm, pip, gorows, comp := "npm lifecycle scripts blocked", "pip native age gate", "go toolchain switching", "composer config in effect"
	for _, tc := range []struct {
		name, val  string
		weak, keep []string
	}{
		{"NODE_ZZV", "1", []string{npm, "pnpm age gate", "yarn age gate"}, []string{pip, gorows, comp}},
		{"PYTHONZZV", "1", []string{pip}, []string{npm, gorows, comp}},
		{"COMPOSER_HOME", "/work/zzv-c", nil, []string{npm, pip, gorows}},
		// Unlisted Composer settings affect Composer alone.
		{"COMPOSER_ZZV_UNKNOWN", "1", []string{comp}, []string{npm, pip, gorows}},
		{"GOMODCACHE", "/work/zzv-mod", []string{gorows}, []string{npm, pip, comp}},
		{"GIT_CONFIG_COUNT", "1", []string{npm, pip, gorows, comp}, nil},
		{"LD_LIBRARY_PATH", "/work/zzv", []string{npm, pip, gorows, comp}, nil},
		{"ZZV_ANYTHING", "1", nil, []string{npm, pip, gorows, comp}},
	} {
		rep, _ := d631Run(t, d631With(s, map[string]string{tc.name: tc.val}))
		for _, p := range tc.weak {
			if r := zfu3Row(rep, p); r.Status != StatusWEAK || !strings.Contains(r.Detail, tc.name) {
				t.Errorf("%s: %q is %+v, want WEAK naming it", tc.name, p, r)
			}
		}
		for _, p := range tc.keep {
			if r := zfu3Row(rep, p); r != zfu3Row(base, p) {
				t.Errorf("%s: %q is %+v, want it as in a clean session", tc.name, p, r)
			}
		}
	}
}

// Decision 63.1: a name another env row names (the redirect row here) is
// not vouched for: the gate rows of its tool are WEAK too, and the
// unvouched row does not repeat it. A switch's GAP rows stay GAP; its
// tool's other OK rows are WEAK. CONTROL: on 4645c54 the go toolchain row
// stays OK in both.
func TestD631_NamedAndSwitchedNames(t *testing.T) {
	s := d631All(t)
	base := d631Base(t, s, d631Need...)
	rep, _ := d631Run(t, d631With(s, map[string]string{"GOMODCACHE": "/work/zzv-mod"}))
	if r := zfu3Row(rep, "env config-redirect vars"); r.Status != StatusWEAK || !strings.Contains(r.Detail, "GOMODCACHE") {
		t.Errorf("redirect row: %+v", r)
	}
	if r := zfu3Row(rep, "env unvouched variables"); strings.Contains(r.Detail, "GOMODCACHE") {
		t.Errorf("unvouched row repeats a named variable: %+v", r)
	}
	rep, _ = d631Run(t, d631With(s, map[string]string{"GOFLAGS": "-modfile=/work/zzv/go.mod"}))
	if r := zfu3Row(rep, "go checksum verification"); r.Status != StatusGAP {
		t.Errorf("switch row: %+v, want GAP", r)
	}
	if r := zfu3Row(rep, "go toolchain switching"); r.Status != StatusWEAK || !strings.Contains(r.Detail, "GOFLAGS") || pre631(r) != zfu3Row(base, "go toolchain switching") {
		t.Errorf("the switch's other go row: %+v", r)
	}
	if r := zfu3Row(rep, "npm age gate"); r != zfu3Row(base, "npm age gate") {
		t.Errorf("npm: %+v", r)
	}
	// A switch no other row names: its row GAP, the tool's other OK row
	// WEAK (mutant V10).
	rep, _ = d631Run(t, d631With(s, map[string]string{"PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS": "1"}))
	if r := zfu3Row(rep, pnpmRows[1]); r.Status != StatusGAP {
		t.Errorf("pnpm switch row: %+v, want GAP", r)
	}
	for _, p := range pnpmRows {
		if b := zfu3Row(base, p); p != pnpmRows[1] && b.Status == StatusOK {
			if r := zfu3Row(rep, p); r.Status != StatusWEAK || !strings.Contains(r.Detail, "PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS") || pre631(r) != b {
				t.Errorf("the pnpm switch's other row %q: %+v", p, r)
			}
		}
	}
	// A name only the redirect row names (no switch, no location rule).
	rep, _ = d631Run(t, d631With(s, map[string]string{"NODE_OPTIONS": "--require /work/zzv.js"}))
	if r := zfu3Row(rep, "npm age gate"); r.Status != StatusWEAK || !strings.Contains(r.Detail, "NODE_OPTIONS") {
		t.Errorf("NODE_OPTIONS: npm age gate %+v, want WEAK naming it", r)
	}
	if r := zfu3Row(rep, "pip native age gate"); r != zfu3Row(base, "pip native age gate") {
		t.Errorf("NODE_OPTIONS: pip %+v", r)
	}
	// A name a row names is never vouched for, whatever the list or a
	// rule's judgement says.
	c := &runCtx{env: map[string]string{"LANG": "C.UTF-8", "ZZV": "1"}, envNamed: map[string]bool{"LANG": true, "ZZV": true}, envOK: map[string]bool{"ZZV": true}}
	if c.envVouched("LANG") || c.envVouched("ZZV") {
		t.Error("a named name is vouched for")
	}
	c.envNamed = map[string]bool{}
	if !c.envVouched("LANG") || !c.envVouched("ZZV") {
		t.Error("an unnamed name on the list, or judged, is not vouched for")
	}
	// A switch the session takes is named, so never vouched for, even where
	// no other row names it (mutant V10).
	c = &runCtx{env: map[string]string{"PIP_PYTHON": "/work/zzv/python"}}
	c.noteSwitchJudgements()
	if !c.envNamed["PIP_PYTHON"] || c.envOK["PIP_PYTHON"] || c.envVouched("PIP_PYTHON") {
		t.Errorf("a taken switch: named %v, judged %v", c.envNamed["PIP_PYTHON"], c.envOK["PIP_PYTHON"])
	}
}

// Decision 63.1: pam_tmpdir's /tmp/user/<uid> (root-owned 0711 parent, the
// user's 0700 directory) is no move of node's temporary directory; a
// directory of the user's directly in sticky /tmp is. CONTROL: on 4645c54
// the redirect row names TMPDIR for both.
func TestD631_PamTmpdir(t *testing.T) {
	testfs.NotOnWindows(t, "the account's folder for temporary files is another one there (TestWindowsVariables)")
	s := d631All(t)
	s.prep = func(tr *testfs.Tree) {
		d631Prep(tr)
		tr.Dir("/tmp/zzv-mine", testfs.UID, testfs.UserGID, 0o700)
	}
	base := d631Base(t, s, d631Need...)
	pam := map[string]string{"TMPDIR": "/tmp/user/1000", "TMP": "/tmp/user/1000", "TEMP": "/tmp/user/1000/", "TEMPDIR": "/tmp/user/1000"}
	rep, _ := d631Run(t, d631With(s, pam))
	for _, r := range base.Rows {
		if got := zfu3Row(rep, r.Protection); got != r {
			t.Errorf("pam_tmpdir: %q is %+v, want %+v", r.Protection, got, r)
		}
	}
	rep, _ = d631Run(t, d631With(s, map[string]string{"TMPDIR": "/tmp/zzv-mine"}))
	if r := zfu3Row(rep, "env config-redirect vars"); !strings.Contains(r.Detail, "TMPDIR") {
		t.Errorf("TMPDIR in sticky /tmp: redirect row %+v", r)
	}
	if r := zfu3Row(rep, "npm age gate"); r.Status != StatusWEAK || !strings.Contains(r.Detail, "TMPDIR") {
		t.Errorf("TMPDIR in sticky /tmp: npm %+v", r)
	}
}

// The vouched list agrees with the inventory: every tool that lists a
// vouched name (or one under a vouched prefix or rule) classes it harmless,
// unless the entry's condition holds it to the values where the tool's own
// rule finds nothing (listed here with the reason). Each entry has a reason
// and a source, and none is a name verify follows a selector or switch by.
func TestD631_VouchedAgreesWithInventory(t *testing.T) {
	conditional := map[string]string{
		"HOME":            "verify follows HOME; vouched only at the home verify uses",
		"XDG_CONFIG_HOME": "vouched only at its default, where mise's selector and every tool's rule find nothing",
		"TMPDIR":          "vouched only where tmpdirMoved finds no move (safeTempDir)",
		"TMP":             "as TMPDIR",
		"TEMP":            "as TMPDIR",
		"XDG_DATA_DIRS":   "pip reads it on macOS only, and it is vouched only off macOS",
	}
	seen := map[string]bool{}
	for _, e := range vouchedEnv {
		if e.why == "" || e.src == "" || e.name == "" {
			t.Errorf("%q: no reason, source or label", e.name)
		}
		if seen[e.name] {
			t.Errorf("%q listed twice", e.name)
		}
		seen[e.name] = true
		match := func(n string) bool { v := vouchFor(n); return v != nil && v.name == e.name }
		for _, inv := range envInventory {
			for _, ie := range inv.entries {
				if ie.class == invFileRef {
					continue
				}
				n, _ := invTry(ie)
				if strings.Contains(ie.name, "<") {
					// A rule: harmful only where a vouched name is one it
					// takes and the tool lists no entry of that exact name.
					if !e.matchesRule(ie.name) || e.re == nil && !strings.HasSuffix(e.name, "*") &&
						slices.ContainsFunc(inv.entries, func(x invEntry) bool { return x.name == e.name }) {
						continue
					}
				} else if !match(n) {
					continue
				}
				if !invHarmless(ie.class) && conditional[e.name] == "" {
					t.Errorf("%s is vouched for, and %s classes %s as %d", e.name, inv.tool, ie.name, ie.class)
				}
			}
		}
	}
	for _, m := range versionManagers {
		for _, n := range append(append(slices.Clone(m.selectors), m.release), slices.Collect(maps.Keys(m.homeOnly))...) {
			if n != "" && vouchFor(n) != nil && conditional[n] == "" {
				t.Errorf("%s is a %s selector and on the vouched list", n, m.name)
			}
		}
	}
	for _, n := range redirectEnvVars {
		if vouchFor(n) != nil && conditional[n] == "" {
			t.Errorf("%s is on the redirect row's list and on the vouched list", n)
		}
	}
	for _, sw := range codeSwitches {
		for _, n := range append([]string{sw.name}, sw.also...) {
			if vouchFor(n) != nil && conditional[n] == "" {
				t.Errorf("%s is a code switch's and on the vouched list", n)
			}
		}
	}
}

// matchesRule reports whether a name the inventory gives by rule (<...> for
// the part that varies) can be one this entry vouches for: the rule's
// fixed parts, with each hole as any text, match one of the entry's names.
func (e vouch) matchesRule(rule string) bool {
	re := regexp.MustCompile("(?i)^" + regexp.MustCompile(`\\<[^<>]+\\>|<[^<>]+>`).ReplaceAllString(regexp.QuoteMeta(rule), ".+") + "$")
	switch p, prefix := strings.CutSuffix(e.name, "*"); {
	case e.re != nil:
		// The entry's own names: its alternatives, tried one by one.
		for _, n := range d631ReNames(e.re) {
			if re.MatchString(n) {
				return true
			}
		}
		return false
	case prefix:
		return re.MatchString(p+"ZZV") || strings.HasPrefix(strings.ToUpper(rule), strings.ToUpper(p))
	default:
		return re.MatchString(e.name)
	}
}

// d631ReNames lists the names a vouch rule of the form ^PREFIX(A|B|...)SUFFIX$
// takes, with [0-9]+ as 1.
func d631ReNames(re *regexp.Regexp) []string {
	s := strings.TrimSuffix(strings.TrimPrefix(re.String(), "^"), "$")
	s = strings.ReplaceAll(s, "[0-9]+", "1")
	i, j := strings.Index(s, "("), strings.LastIndex(s, ")")
	if i < 0 || j < i {
		return []string{s}
	}
	var out []string
	for _, alt := range strings.Split(s[i+1:j], "|") {
		out = append(out, s[:i]+alt+s[j+1:])
	}
	return out
}

// d631Shim is a pyenv-style shim script for m at root (pyenv rehash writes
// one per tool; nodenv's, rbenv's and goenv's come from the same template).
func d631Shim(m, root string) string {
	return "#!/usr/bin/env bash\nset -e\n[ -n \"$" + strings.ToUpper(m) + "_DEBUG\" ] && set -x\n\nprogram=\"${0##*/}\"\n\nexport " +
		strings.ToUpper(m) + "_ROOT=\"" + root + "\"\nexec \"" + root + "/libexec/" + m + "\" exec \"$program\" \"$@\"\n"
}

// d631Picked answers tool with alt where the environment verify passes it
// holds want (NAME=value): the release a followed selector picks.
func d631Picked(tool, want string, alt map[string]string) func(string, []string, string) (string, bool, bool) {
	return func(got string, env []string, args string) (string, bool, bool) {
		if got != tool || !slices.Contains(env, want) {
			return "", false, false
		}
		out, ok := alt[args]
		return out, ok, true
	}
}

// d631OldNpm is npm whose config says ignore-scripts=false (its age gate
// holds): another release, without sch's scripts setting.
var d631OldNpm = map[string]string{
	"--version": "11.21.3\n",
	"config list --json --logs-dir=/dev/null/x --logs-max=0": `{"ignore-scripts":false,"min-release-age":2,"before":null,` +
		`"userconfig":"/home/u/.npmrc","globalconfig":"/usr/etc/npmrc","prefix":"/usr","cache":"/home/u/.npm","init-module":"/home/u/.npm-init.js","registry":"https://registry.npmjs.org/"}`,
	"config list --logs-dir=/dev/null/x --logs-max=0": "ignore-scripts = false\nmin-release-age = 2\n",
}

// Another account's sch apply gives this shell variables that protect. npm's
// own settings do not, so the rows stay gaps, and say what a variable does.
func TestNpmOnlyInThisShell(t *testing.T) {
	npm := maps.Clone(d631OldNpm)
	for k, v := range npm {
		npm[k] = strings.NewReplacer(`"min-release-age":2`, `"min-release-age":null`, "min-release-age = 2", "min-release-age = null").Replace(v)
	}
	for _, env := range []map[string]string{nil, {"NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_MIN_RELEASE_AGE": "2"}} {
		r, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"npm": npm}, env: env})
		for _, name := range []string{"npm lifecycle scripts blocked", "npm age gate"} {
			row := findRow(t, r, name)
			if row.Status != StatusGAP || strings.Contains(row.Detail, "a variable protects this shell") != (env != nil) {
				t.Errorf("%v: %+v", env, row)
			}
		}
	}
}

// Decision 63.1: verify follows a version manager's release selector that
// names releases installed under the shim's own root: it passes it into its
// clean run of the shim, and the rows describe the release that runs (here
// one without ignore-scripts, a GAP). The selectors row is OK, naming what
// it followed; nothing else names the selector. A release not installed, a
// path, or a selector that loads code is not followed: named WEAK as in
// decision 64, never passed, and the tool's gate rows are WEAK. CONTROL: on
// 4645c54 no selector is passed and the npm row is OK.
func TestD631_FollowsInstalledRelease(t *testing.T) {
	const shims = "/home/u/.nodenv/shims"
	base := d631Setup{
		tools: map[string]map[string]string{"npm": d59NpmPrefix["npm"]},
		files: map[string]string{shims + "/npm": d631Shim("nodenv", "/home/u/.nodenv"), "/home/u/.nodenv/versions/11.9.0/bin/npm": "#!/bin/sh\n"},
		env:   map[string]string{"PATH": shims + ":/usr/bin"},
	}
	base.answer = d631Picked("npm", "NODENV_VERSION=11.9.0", d631OldNpm)
	const scripts = "npm lifecycle scripts blocked"
	if rep, _ := d631Run(t, base); zfu3Row(rep, scripts).Status != StatusOK {
		t.Fatalf("clean session: %+v", zfu3Row(rep, scripts))
	}
	rep, seen := d631Run(t, d631With(base, map[string]string{"NODENV_VERSION": "11.9.0"}))
	if r := zfu3Row(rep, scripts); r.Status != StatusGAP {
		t.Errorf("followed: %q is %+v, want the release's GAP", scripts, r)
	}
	// A followed selector is vouched for: the release's OK row stays OK.
	if r := zfu3Row(rep, "npm age gate"); r.Status != StatusOK {
		t.Errorf("followed: npm age gate %+v, want the release's OK", r)
	}
	if !slices.Contains(seen["npm"], "NODENV_VERSION=11.9.0") {
		t.Errorf("followed: npm was run with %q", seen["npm"])
	}
	if r := zfu3Row(rep, d64Selectors); r.Status != StatusOK || !strings.Contains(r.Detail, "verify followed NODENV_VERSION (nodenv shim: npm)") || strings.Contains(r.Detail, "11.9.0") {
		t.Errorf("followed: selectors row %+v", r)
	}
	if r := zfu3Row(rep, "env unvouched variables"); r.Protection != "" {
		t.Errorf("followed: %+v", r)
	}
	for _, tc := range []struct {
		label string
		env   map[string]string
		named []string
	}{
		{"not installed", map[string]string{"NODENV_VERSION": "9.9.9"}, []string{"NODENV_VERSION"}},
		{"a path", map[string]string{"NODENV_VERSION": "../../../../work/ws"}, []string{"NODENV_VERSION"}}, // /work/ws is there
		{"a path spec", map[string]string{"NODENV_VERSION": "path:/work/zzv"}, []string{"NODENV_VERSION"}},
		{"a hook path beside it", map[string]string{"NODENV_VERSION": "11.9.0", "NODENV_HOOK_PATH": "/work/zzv"}, []string{"NODENV_HOOK_PATH"}},
		{"a version file's directory", map[string]string{"NODENV_DIR": "/work/zzv"}, []string{"NODENV_DIR"}},
	} {
		rep, seen := d631Run(t, d631With(base, tc.env))
		r := zfu3Row(rep, d64Selectors)
		if r.Status != StatusWEAK || strings.Contains(r.Detail, "zzv") {
			t.Errorf("%s: selectors row %+v", tc.label, r)
		}
		for _, n := range tc.named {
			if !invNames(strings.SplitN(r.Detail, "verify followed", 2)[0], n) {
				t.Errorf("%s: selectors row does not name %s: %+v", tc.label, n, r)
			}
			// A GAP (the followed release's own) stays a GAP.
			if g := zfu3Row(rep, "npm age gate"); g.Status == StatusOK || g.Status == StatusWEAK && !strings.Contains(g.Detail, n) {
				t.Errorf("%s: npm age gate %+v, want WEAK naming %s", tc.label, g, n)
			}
		}
		for _, kv := range seen["npm"] {
			if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "NODENV_") && (k != "NODENV_VERSION" || v != "11.9.0") {
				t.Errorf("%s: npm was run with %s", tc.label, kv)
			}
		}
	}
}

// Decision 63.1, each manager's own layout: pyenv's and goenv's several
// releases (":"; "system" is the tool next on PATH), asdf's, mise's and
// proto's per-tool selectors (<root>/installs|tools/<tool>/<release>).
// CONTROL: on 4645c54 none is followed (goenv and proto are not managers
// there, INFO-2).
func TestD631_FollowsEachManager(t *testing.T) {
	goAlt := map[string]string{"env GOTOOLCHAIN": "auto", d60GoEnvArgs: d60GoEnvOut}
	for _, tc := range []struct {
		label, shim, tool, sel, val, dir, row string
		alt                                   map[string]string
		body                                  string
	}{
		{"pyenv", "/home/u/.pyenv/shims", "python3", "PYENV_VERSION", "3.12.1:system", "/home/u/.pyenv/versions/3.12.1", "pip native age gate",
			map[string]string{"-m pip --version": "pip 24.3.1 from /x (python 3.12)\n", "-m pip config list --log /dev/null": ""}, d631Shim("pyenv", "/home/u/.pyenv")},
		{"goenv", "/home/u/.goenv/shims", "go", "GOENV_VERSION", "1.24.0", "/home/u/.goenv/versions/1.24.0", "go toolchain switching", goAlt, d631Shim("goenv", "/home/u/.goenv")},
		{"asdf", "/home/u/.asdf/shims", "npm", "ASDF_NODEJS_VERSION", "22.1.0", "/home/u/.asdf/installs/nodejs/22.1.0", "npm lifecycle scripts blocked", d631OldNpm,
			"#!/usr/bin/env bash\n# asdf-plugin: nodejs 22.1.0\nexec /usr/local/bin/asdf exec \"npm\" \"$@\" # asdf_allow: ' asdf '\n"},
		{"mise", "/home/u/.local/share/mise/shims", "npm", "MISE_NODE_VERSION", "22.1.0", "/home/u/.local/share/mise/installs/node/22.1.0", "npm lifecycle scripts blocked", d631OldNpm, "#!/bin/sh\n"},
		{"proto", "/home/u/.proto/shims", "npm", "PROTO_NODE_VERSION", "22.1.0", "/home/u/.proto/tools/node/22.1.0", "npm lifecycle scripts blocked", d631OldNpm, "#!/bin/sh\n"},
	} {
		tools := map[string]map[string]string{"npm": d59NpmPrefix["npm"], "go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}
		maps.Copy(tools, zfu3Pip(t))
		s := d631Setup{tools: map[string]map[string]string{tc.tool: tools[tc.tool]},
			files: map[string]string{tc.shim + "/" + tc.tool: tc.body, tc.dir + "/.keep": "x\n"},
			env:   map[string]string{"PATH": tc.shim + ":/usr/bin", tc.sel: tc.val},
		}
		s.answer = d631Picked(tc.tool, tc.sel+"="+tc.val, tc.alt)
		rep, seen := d631Run(t, s)
		if r := zfu3Row(rep, tc.row); r.Status == StatusOK || strings.Contains(r.Detail, "63.1") {
			t.Errorf("%s: %q is %+v, want the picked release's answer", tc.label, tc.row, r)
		}
		if r := zfu3Row(rep, d64Selectors); r.Status != StatusOK || !strings.Contains(r.Detail, "verify followed "+tc.sel+" ("+tc.label+" shim: "+tc.tool+")") {
			t.Errorf("%s: selectors row %+v", tc.label, r)
		}
		if !slices.Contains(seen[tc.tool], tc.sel+"="+tc.val) {
			t.Errorf("%s: %s run with %q", tc.label, tc.tool, seen[tc.tool])
		}
		// Not installed: named, not passed. verify follows "system" (the
		// tool next on PATH) for pyenv, nodenv, rbenv and goenv only;
		// elsewhere only a release installed under that name.
		for _, v := range []string{"9.9.9", "system"} {
			if v == "system" && (tc.label == "pyenv" || tc.label == "goenv") {
				continue
			}
			s.env[tc.sel] = v
			rep, seen = d631Run(t, s)
			if r := zfu3Row(rep, d64Selectors); r.Status != StatusWEAK || !invNames(r.Detail, tc.sel) {
				t.Errorf("%s %s: selectors row %+v", tc.label, v, r)
			}
			if slices.Contains(seen[tc.tool], tc.sel+"="+v) {
				t.Errorf("%s %s: passed", tc.label, v)
			}
		}
	}
}

// The over-flag measurement (round 63.1) found a volta user's VOLTA_HOME,
// at the shim's own root, and a mise user's MISE_SHELL, which `mise
// activate` sets for its hook, unvouched: verify passes the first into its
// run of the shim (it is followed), and mise's own source says the second
// picks nothing (vouched, as pyenv's PYENV_SHELL is). Each leaves the gate
// rows OK; the root moved elsewhere, or a mise setting, does not.
// CONTROL: on 9688613 the first two make the npm rows WEAK.
func TestD631_ManagerStateAtItsOwnValues(t *testing.T) {
	for _, tc := range []struct {
		label, shim string
		env         map[string]string
		ok          bool
	}{
		{"volta, its own root", "/home/u/.volta/bin", map[string]string{"VOLTA_HOME": "/home/u/.volta"}, true},
		{"mise, activate's hook state", "/home/u/.local/share/mise/shims", map[string]string{"MISE_SHELL": "bash"}, true},
		{"volta, another root", "/home/u/.volta/bin", map[string]string{"VOLTA_HOME": "/work/zzv"}, false},
		{"mise, a setting", "/home/u/.local/share/mise/shims", map[string]string{"MISE_ENV": "zzv"}, false},
	} {
		s := d631Setup{tools: map[string]map[string]string{"npm": d59NpmPrefix["npm"]},
			files: map[string]string{tc.shim + "/npm": "#!/bin/sh\n"}, prep: d631Prep,
			env: map[string]string{"PATH": tc.shim + ":/usr/bin"}}
		base := d631Base(t, s, "npm lifecycle scripts blocked")
		maps.Copy(s.env, tc.env)
		rep, _ := d631Run(t, s)
		r := zfu3Row(rep, "npm lifecycle scripts blocked")
		if tc.ok && (r != zfu3Row(base, "npm lifecycle scripts blocked") || zfu3Row(rep, "env unvouched variables").Status != "") {
			t.Errorf("%s: %+v, unvouched row %+v", tc.label, r, zfu3Row(rep, "env unvouched variables"))
		}
		if !tc.ok && r.Status == StatusOK {
			t.Errorf("%s: %+v, want it not OK", tc.label, r)
		}
	}
}

// ZFU2h-1: a shim is told by what it is, wherever it is: pyenv's (and
// nodenv's, rbenv's, goenv's) exports its own root, so one under /opt/pyenv
// with no PYENV_ROOT in the session is pyenv's. A shim directory under a
// directory named as the manager's home is one too (mutant N5). A script
// that is not a shim, in a directory named shims, is not. CONTROL: on
// 4645c54 the first is silent.
func TestD631_ShimByWhatItIs(t *testing.T) {
	for _, tc := range []struct {
		label, shim, body string
		named             bool
	}{
		{"exports its root", "/opt/pyenv/shims", d631Shim("pyenv", "/opt/pyenv"), true},
		{"under a .pyenv", "/srv/zzv/.pyenv/shims", "#!/bin/sh\n", true},
		{"another root's body", "/opt/other/shims", d631Shim("pyenv", "/opt/pyenv"), false},
		{"not a shim", "/opt/tools/shims", "#!/bin/sh\nexec /usr/bin/python3 \"$@\"\n", false},
	} {
		s := d631Setup{tools: zfu3Pip(t), files: map[string]string{tc.shim + "/python3": tc.body},
			env: map[string]string{"PATH": tc.shim + ":/usr/bin", "PYENV_VERSION": "zzv-24"}}
		rep, _ := d631Run(t, s)
		r := zfu3Row(rep, d64Selectors)
		if got := invNames(r.Detail, "PYENV_VERSION") && r.Status == StatusWEAK; got != tc.named {
			t.Errorf("%s: selectors row %+v, want named %v", tc.label, r, tc.named)
		}
	}
}

// ZFU2h-5: go and Bundler open a file-valued variable as it is: go's own
// env file with "/" or "/." after it is no file (go then reads none, and
// GOTOOLCHAIN=local is gone), so only the clean spelling is the default.
// CONTROL: on 4645c54 both go rows stay OK for the "/" forms.
func TestD631_FileValuedExactly(t *testing.T) {
	own := fixturePath("/home/u/.config/go/env")
	if goosDarwin {
		own = "/home/u/Library/Application Support/go/env"
	}
	s := d58Setup{tools: map[string]map[string]string{"go": {"env GOTOOLCHAIN": "local", d60GoEnvArgs: d60GoEnvOut}}, rows: goRows[:2]}
	d58Check(t, s, []d58Case{
		{"its own", map[string]string{"GOENV": own}, nil, nil},
		{"trailing /", map[string]string{"GOENV": own + "/"}, goRows[:2], []string{"GOENV"}},
		{"trailing /.", map[string]string{"GOENV": own + "/."}, goRows[:2], []string{"GOENV"}},
		{"through ..", map[string]string{"GOENV": filepath.Dir(own) + "/zzv/../env"}, goRows[:2], []string{"GOENV"}},
	})
	for _, n := range []string{"BUNDLE_USER_CONFIG", "BUNDLE_CONFIG"} {
		rep := d58Run(t, d55Bundle, map[string]string{n: "/home/u/.bundle/config/"}, map[string]string{"/home/u/.bundle/config": d55BundleConfig}, nil)
		if r := zfu3Row(rep, bundlerRows[0]); r.Status != StatusGAP || !strings.Contains(r.Detail, n) {
			t.Errorf("%s with a trailing /: %+v", n, r)
		}
		rep = d58Run(t, d55Bundle, map[string]string{n: "/home/u/.bundle/config"}, map[string]string{"/home/u/.bundle/config": d55BundleConfig}, nil)
		if r := zfu3Row(rep, bundlerRows[0]); strings.Contains(r.Detail, "caller environment sets "+n) {
			t.Errorf("%s at its own: %+v", n, r)
		}
	}
}

// ZFU2h-2: each tool's own platformdirs. Poetry 2.5.3's 4.14.10 takes
// XDG_DATA_HOME as it is when absolute (no strip): a trailing space is
// another directory, a leading one is no value. pip 26's 4.12.4 strips
// with Python's rule (U+001C counts) and, on macOS too, takes the absolute
// result; pip 24 and 25 take any value not blank. CONTROL: on 4645c54 the
// Poetry cases are the other way round, and the darwin pip case is silent.
func TestD631_EachToolsPlatformdirs(t *testing.T) {
	testfs.NotOnWindows(t, "the tools ask Windows for these folders and not the XDG variables")
	home := "/home/u"
	for _, tc := range []struct {
		label string
		f     locFunc
		env   map[string]string
		by    string
	}{
		{"poetry, trailing space", poetryDataDir, map[string]string{"XDG_DATA_HOME": "/home/u/.local/share "}, "XDG_DATA_HOME"},
		{"poetry, leading space", poetryDataDir, map[string]string{"XDG_DATA_HOME": " /home/u/x"}, ""},
		{"poetry, its default", poetryDataDir, map[string]string{"XDG_DATA_HOME": "/home/u/.local/share"}, "XDG_DATA_HOME"},
		{"pip, U+001C before", pipCacheDir, map[string]string{"XDG_CACHE_HOME": "\x1c/x"}, "XDG_CACHE_HOME"},
		{"pip, U+001C only", pipCacheDir, map[string]string{"XDG_CACHE_HOME": "\x1c"}, ""},
	} {
		if _, by := tc.f(tc.env, home); by != tc.by {
			t.Errorf("%s: by %q, want %q", tc.label, by, tc.by)
		}
	}
	if d, _ := poetryDataDir(map[string]string{"XDG_DATA_HOME": "/home/u/.local/share "}, home); d != "/home/u/.local/share /pypoetry" {
		t.Errorf("poetry, trailing space: %q", d)
	}
	// N11 and N13: pip 26 strips each XDG_CONFIG_DIRS entry with Python's
	// rule (U+001C too) and drops a relative one; pip 25 takes each as it is.
	pip := []string{"pip native age gate", "pip source-build blocking"}
	files := map[string]string{"/etc/xdg/pip/pip.conf": "[global]\n", "/work/zzv-s/pip/pip.conf": "[global]\npython = /zzv\n"}
	d58Check(t, d58Setup{tools: zfu3Pip(t), rows: pip, files: files}, []d58Case{
		{"pip 26, U+001C around one", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg:\x1c/work/zzv-s\x1f"}, onLinux(pip), onLinux([]string{"XDG_CONFIG_DIRS"})},
	})
	pip25 := invVersion(zfu3Pip(t), "python3", "-m pip --version", "pip 25.3 from /usr/lib/python3/dist-packages/pip (python 3.12)\n")
	d58Check(t, d58Setup{tools: pip25, rows: pip[1:], files: files}, []d58Case{
		{"pip 25, relative", map[string]string{"XDG_CONFIG_DIRS": "zzv-s:/etc/xdg"}, onLinux(pip[1:]), onLinux([]string{"XDG_CONFIG_DIRS"})},
		// pip 25 reads "/work/zzv-s /pip/pip.conf", which is not there.
		{"pip 25, a space after one", map[string]string{"XDG_CONFIG_DIRS": "/etc/xdg:/work/zzv-s "}, nil, nil},
	})
}

// INFO-5 of review 8: the default table shows a detail's first 66
// characters, so the unvouched row puts the names first. CONTROL: on
// 4645c54 there is no such row.
func TestD631_TableShowsTheNames(t *testing.T) {
	rep, _ := d631Run(t, d631With(d631All(t), map[string]string{"GIT_SSH": "1"}))
	var b strings.Builder
	FormatTable(&b, rep, FormatOptions{})
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.Contains(line, "env unvouched variables") {
			if !strings.Contains(line, "GIT_SSH (every tool found)") {
				t.Errorf("table line %q", line)
			}
			return
		}
	}
	t.Error("no unvouched row in the table")
}
