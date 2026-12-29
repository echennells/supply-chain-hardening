//go:build linux || darwin || windows

package verify

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// d631bNamed reports whether an env row names name (as a whole name).
func d631bNamed(rep Report, name string) bool {
	re := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(name) + `([^A-Za-z0-9_]|$)`)
	for _, r := range rep.Rows {
		// The macOS env layer row ends with a note about $SHELL, not a name.
		d := strings.TrimSuffix(r.Detail, ", and this session's $SHELL is not zsh")
		if len(r.Protection) > 4 && r.Protection[:4] == "env " && r.Status == StatusWEAK && re.MatchString(d) {
			return true
		}
	}
	return false
}

const (
	d631bCommit = "c1c08d4bc39acf595a956a93846b9cd257d466af"
	d631bShared = "/vscode/vscode-server/bin/linux-x64/" + d631bCommit
)

// d631bVSCode lays out VS Code's install (root-owned, the .deb's or the
// app bundle's) and a VS Code Server under HOME (the user's), each with
// VS Code's own helper texts.
func d631bVSCode(tr *testfs.Tree) {
	d631Prep(tr)
	dist := parentDir(d631Askpass)
	tr.File(dist+"/askpass-empty.sh", vscodeAskpassEmptyText, 0, 0, 0o755)
	tr.File(dist+"/askpass-main.js", "// main\n", 0, 0, 0o664)
	tr.Dirs(parentDir(d631bDesktopNode))
	tr.File(d631bDesktopNode, "\x7fELF", 0, 0, 0o755)
	for _, root := range []string{"/home/u/.vscode-server/bin/" + d631bCommit, "/home/u/.vscode-server/cli/servers/Stable-" + d631bCommit + "/server", "/home/u/.vscode-server/bin/zzv"} {
		p := "/home/u"
		for _, c := range splitRel(root[len("/home/u/"):] + "/extensions/git/dist") {
			p += "/" + c
			tr.Dir(p, testfs.UID, testfs.UserGID, 0o755)
		}
		tr.File(root+"/node", "\x7fELF", testfs.UID, testfs.UserGID, 0o755)
		tr.File(root+"/extensions/git/dist/askpass.sh", vscodeAskpassText, testfs.UID, testfs.UserGID, 0o755)
		tr.File(root+"/extensions/git/dist/askpass-main.js", "// main\n", testfs.UID, testfs.UserGID, 0o644)
	}
	// Dev Containers' shared copy in its "vscode" volume, root-owned.
	tr.Dirs(d631bShared + "/extensions/git/dist")
	tr.File(d631bShared+"/node", "\x7fELF", 0, 0, 0o755)
	tr.File(d631bShared+"/extensions/git/dist/askpass.sh", vscodeAskpassText, 0, 0, 0o755)
	tr.File(d631bShared+"/extensions/git/dist/askpass-main.js", "// main\n", 0, 0, 0o644)
	// A VS Code Server whose node is not executable, a user's own
	// ssh-askpass, and a program at /code.
	ins := "/home/u/.vscode-server-insiders/bin/" + d631bCommit
	p := "/home/u"
	for _, c := range splitRel(ins[len("/home/u/"):] + "/extensions/git/dist") {
		p += "/" + c
		tr.Dir(p, testfs.UID, testfs.UserGID, 0o755)
	}
	tr.File(ins+"/node", "\x7fELF", testfs.UID, testfs.UserGID, 0o644)
	tr.File(ins+"/extensions/git/dist/askpass.sh", vscodeAskpassText, testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u/bin", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/home/u/bin/ssh-askpass", "\x7fELF", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/code", "\x7fELF", 0, 0, 0o755)
	tr.Dirs("/usr/lib/ssh", "/opt/zzv")
	tr.File("/usr/lib/ssh/x11-ssh-askpass", "\x7fELF", 0, 0, 0o755)
	tr.Link("/usr/bin/ssh-askpass", "/usr/lib/ssh/x11-ssh-askpass", 0, 0)
	tr.Link("/opt/zzv/ssh-askpass", "/bin/sh", 0, 0)
	tr.File("/bin/sh", "\x7fELF", 0, 0, 0o755)
	tr.File("/usr/bin/dash", "\x7fELF", 0, 0, 0o755)
	tr.File("/usr/bin/env", "\x7fELF", 0, 0, 0o755)
	tr.Dirs("/opt/zzv/resources/app/extensions/git/dist")
	tr.File("/opt/zzv/resources/app/extensions/git/dist/askpass.sh", "#!/bin/sh\nexec /bin/sh \"$@\"\n", 0, 0, 0o755)
	tr.Dirs("/opt/zzvu")
	tr.Dir("/opt/zzvu/resources", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/zzvu/resources/app", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/zzvu/resources/app/extensions", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/zzvu/resources/app/extensions/git", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/opt/zzvu/resources/app/extensions/git/dist", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/opt/zzvu/resources/app/extensions/git/dist/askpass.sh", vscodeAskpassText, testfs.UID, testfs.UserGID, 0o755)
}

func splitRel(p string) []string {
	var out []string
	for _, c := range regexp.MustCompile(`/`).Split(p, -1) {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

var d631bDesktopNode = func() string {
	if goosDarwin {
		return "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	}
	return "/usr/share/code/code"
}()

// d631bRun runs a session (d631All, d631bVSCode) with env, under the
// user's trust policy (as sch verify runs).
func d631bRun(t *testing.T, env map[string]string) Report {
	t.Helper()
	s := d631All(t)
	s.prep = d631bVSCode
	p := trust.User(testfs.UID)
	s.policy = &p
	rep, _ := d631Run(t, d631With(s, env))
	return rep
}

// Review EVV1-3: GIT_ASKPASS is vouched only where it is VS Code's own
// helper (its text byte for byte, a root-owned install on Linux or a VS
// Code Server under HOME) or a root-owned ssh-askpass program, never a
// shell or an interpreter; VSCODE_GIT_ASKPASS_NODE and _MAIN only at that
// install's own files, _EXTRA_ARGS empty or the legacy Electron flag. CONTROL: on c132e1c /bin/sh,
// dash, env and the root-owned helper with another text are vouched, and
// the VS Code Server's is not.
func TestD631_AskpassOnlyTheHelpers(t *testing.T) {
	testfs.NotOnWindows(t, "VS Code keeps its helper in other places there (tests/windows/sessions.py)")
	dist := parentDir(d631Askpass)
	srv := "/home/u/.vscode-server/bin/" + d631bCommit
	cli := "/home/u/.vscode-server/cli/servers/Stable-" + d631bCommit + "/server"
	vs := func(askpass, node, main string) map[string]string {
		return map[string]string{"GIT_ASKPASS": askpass, "VSCODE_GIT_ASKPASS_NODE": node, "VSCODE_GIT_ASKPASS_MAIN": main, "VSCODE_GIT_ASKPASS_EXTRA_ARGS": ""}
	}
	legacy := vs(d631Askpass, d631bDesktopNode, dist+"/askpass-main.js")
	legacy["VSCODE_GIT_ASKPASS_EXTRA_ARGS"] = "--ms-enable-electron-run-as-node"
	base := d631bRun(t, nil)
	ok := d631GateOK(base)
	for _, p := range d631Need {
		if !slices.Contains(ok, p) {
			t.Fatalf("clean session: %q not OK", p)
		}
	}
	for _, tc := range []struct {
		name  string
		env   map[string]string
		named []string // the names an env row names; none: the rows stay OK
	}{
		{name: "desktop", env: vs(d631Askpass, d631bDesktopNode, dist+"/askpass-main.js")},
		{name: "legacy Electron flag", env: legacy},
		{name: "desktop empty helper", env: vs(dist+"/askpass-empty.sh", d631bDesktopNode, dist+"/askpass-main.js")},
		{name: "server", env: vs(srv+"/extensions/git/dist/askpass.sh", srv+"/node", srv+"/extensions/git/dist/askpass-main.js")},
		{name: "server, CLI layout", env: vs(cli+"/extensions/git/dist/askpass.sh", cli+"/node", cli+"/extensions/git/dist/askpass-main.js")},
		{name: "dev containers' shared copy", env: vs(d631bShared+"/extensions/git/dist/askpass.sh", d631bShared+"/node", d631bShared+"/extensions/git/dist/askpass-main.js")},
		{name: "ssh-askpass", env: map[string]string{"GIT_ASKPASS": "/usr/bin/ssh-askpass"}},
		{name: "sh", env: map[string]string{"GIT_ASKPASS": "/bin/sh"}, named: []string{"GIT_ASKPASS"}},
		{name: "dash", env: map[string]string{"GIT_ASKPASS": "/usr/bin/dash"}, named: []string{"GIT_ASKPASS"}},
		{name: "env", env: map[string]string{"GIT_ASKPASS": "/usr/bin/env"}, named: []string{"GIT_ASKPASS"}},
		{name: "ssh-askpass name on a shell", env: map[string]string{"GIT_ASKPASS": "/opt/zzv/ssh-askpass"}, named: []string{"GIT_ASKPASS"}},
		{name: "helper path, other text", env: vs("/opt/zzv/resources/app/extensions/git/dist/askpass.sh", d631bDesktopNode, dist+"/askpass-main.js"),
			named: []string{"GIT_ASKPASS", "VSCODE_GIT_ASKPASS_NODE", "VSCODE_GIT_ASKPASS_MAIN"}},
		{name: "server shape wrong", env: vs("/home/u/.vscode-server/bin/zzv/extensions/git/dist/askpass.sh", "/home/u/.vscode-server/bin/zzv/node", "/home/u/.vscode-server/bin/zzv/extensions/git/dist/askpass-main.js"),
			named: []string{"GIT_ASKPASS", "VSCODE_GIT_ASKPASS_NODE", "VSCODE_GIT_ASKPASS_MAIN"}},
		{name: "node an interpreter", env: vs(d631Askpass, "/usr/bin/env", dist+"/askpass-main.js"), named: []string{"VSCODE_GIT_ASKPASS_NODE"}},
		{name: "node another install's", env: vs(d631Askpass, srv+"/node", dist+"/askpass-main.js"), named: []string{"VSCODE_GIT_ASKPASS_NODE"}},
		{name: "server node an interpreter", env: vs(srv+"/extensions/git/dist/askpass.sh", "/usr/bin/env", srv+"/extensions/git/dist/askpass-main.js"), named: []string{"VSCODE_GIT_ASKPASS_NODE"}},
		{name: "server node not executable", env: map[string]string{"GIT_ASKPASS": "/home/u/.vscode-server-insiders/bin/" + d631bCommit + "/extensions/git/dist/askpass.sh",
			"VSCODE_GIT_ASKPASS_NODE": "/home/u/.vscode-server-insiders/bin/" + d631bCommit + "/node"}, named: []string{"VSCODE_GIT_ASKPASS_NODE"}},
		{name: "a user's ssh-askpass", env: map[string]string{"GIT_ASKPASS": "/home/u/bin/ssh-askpass"}, named: []string{"GIT_ASKPASS"}},
		{name: "node /code without the helper", env: map[string]string{"VSCODE_GIT_ASKPASS_NODE": "/code"}, named: []string{"VSCODE_GIT_ASKPASS_NODE"}},
		{name: "main a shell", env: vs(d631Askpass, d631bDesktopNode, "/bin/sh"), named: []string{"VSCODE_GIT_ASKPASS_MAIN"}},
		{name: "extra args", env: map[string]string{"GIT_ASKPASS": d631Askpass, "VSCODE_GIT_ASKPASS_NODE": d631bDesktopNode, "VSCODE_GIT_ASKPASS_MAIN": dist + "/askpass-main.js", "VSCODE_GIT_ASKPASS_EXTRA_ARGS": "./payload"},
			named: []string{"VSCODE_GIT_ASKPASS_EXTRA_ARGS"}},
		{name: "node without the helper", env: map[string]string{"VSCODE_GIT_ASKPASS_NODE": d631bDesktopNode}, named: []string{"VSCODE_GIT_ASKPASS_NODE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if goosDarwin && strings.Contains(tc.name, "dev containers") {
				t.Skip("Dev Containers runs Linux")
			}
			rep := d631bRun(t, tc.env)
			for k := range tc.env {
				if want := slices.Contains(tc.named, k); d631bNamed(rep, k) != want {
					t.Errorf("%s named %v, want %v", k, !want, want)
				}
			}
			if len(tc.named) == 0 && !slices.Equal(d631GateOK(rep), ok) {
				t.Errorf("OK rows %v, want %v", d631GateOK(rep), ok)
			}
		})
	}
	if !goosDarwin {
		// On Linux, a user's own copy of an install is not root's.
		rep := d631bRun(t, map[string]string{"GIT_ASKPASS": "/opt/zzvu/resources/app/extensions/git/dist/askpass.sh"})
		if !d631bNamed(rep, "GIT_ASKPASS") {
			t.Error("a user-owned desktop install's helper is vouched")
		}
	}
}

// Review EVV1-4, EVV1-6 and EVV1-7: values each entry takes and those it
// does not: these are named, and lower a grade where the name can change an
// install (weak). CONTROL: on c132e1c every value here is vouched.
func TestD631_EntryConditions(t *testing.T) {
	testfs.NotOnWindows(t, "D-Bus, less and pkg-config belong to Linux and macOS")
	for _, tc := range []struct {
		name, val string
		vouched   bool
		weak      bool
		prep      func(tr *testfs.Tree)
	}{
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unix:path=/run/user/1000/bus", vouched: true},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unix:abstract=/tmp/dbus-AbC,guid=0123abcd", vouched: true},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unixexec:path=/bin/sh,argv1=-c,argv2=zzv", weak: true},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "autolaunch:"},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unix:path=/run/user/1000/bus;tcp:host=zzv,port=1"},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unix:path=/run/user/1000/bus,zzv=1"},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unix:tmpdir=/tmp"},
		{name: "DBUS_SESSION_BUS_ADDRESS", val: "unixexec:path=/bin/zzv", weak: true},
		{name: "TMP", val: "/work/zzv-tmp", weak: true},
		{name: "LESS", val: "+Gg"}, {name: "LESS", val: "-kzzv"}, {name: "LESS", val: "-ozzv"}, {name: "LESS", val: "-Tzzv"},
		{name: "LESS", val: "--RAW-CONTROL-CHARS"}, {name: "LESS", val: "-R --RAW"}, {name: "LESS", val: "-FRX", vouched: true}, {name: "LESS", val: "FRSX -x4", vouched: true},
		{name: "LESSOPEN", val: "| /usr/bin/lesspipe %s", vouched: true}, {name: "LESSOPEN", val: "||/usr/bin/lesspipe %s", vouched: true},
		{name: "LESSOPEN", val: "| /usr/bin/lesspipe %s; zzv"}, {name: "LESSOPEN", val: "| /usr/bin/lesspipe %s zzv"},
		{name: "LESSOPEN", val: "|/bin/bash %s"}, {name: "LESSOPEN", val: "| /usr/bin/lesspipe zzv"}, {name: "LESSOPEN", val: "| /home/u/zzv/lesspipe %s"}, {name: "LESSCLOSE", val: "/usr/bin/lesspipe %s %s", vouched: true},
		{name: "LESSCLOSE", val: "/usr/bin/lesspipe %s %s zzv"}, {name: "LESSCLOSE", val: "/usr/bin/lesspipe %s"},
		{name: "SHELL", val: "/bin/bash", vouched: true}, {name: "SHELL", val: "/usr/bin/python3"},
		{name: "PKG_CONFIG_PATH", val: "/usr/lib/pkgconfig:/usr/share/pkgconfig", vouched: true},
		{name: "PKG_CONFIG_PATH", val: "/usr/lib/pkgconfig:/work/ws/node_modules/zzv/lib/pkgconfig"},
		{name: "PKG_CONFIG_PATH", val: "/usr/lib/pkgconfig:/usr/../work/zzv"},
		{name: "PKG_CONFIG_PATH", val: "/srv/p/lib/pkgconfig", prep: func(tr *testfs.Tree) { tr.Dirs("/srv/p/.git") }},
		{name: "GIT_EDITOR", val: "true", vouched: true}, {name: "BASH_ENV", val: "/work/zzv-env", weak: true},
	} {
		t.Run(tc.name+"="+tc.val, func(t *testing.T) {
			s := d631All(t)
			s.prep = func(tr *testfs.Tree) {
				d631Prep(tr)
				tr.File("/usr/bin/python3", "\x7fELF", 0, 0, 0o755)
				tr.Dir("/home/u/zzv", testfs.UID, testfs.UserGID, 0o755)
				tr.File("/home/u/zzv/lesspipe", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
				if tc.prep != nil {
					tc.prep(tr)
				}
			}
			rep, _ := d631Run(t, d631With(s, map[string]string{tc.name: tc.val}))
			if got := d631bNamed(rep, tc.name); got != tc.weak {
				t.Errorf("a WEAK row names it: %v, want %v", got, tc.weak)
			}
			if got := invNames(zfu3Row(rep, "env other variables").Detail, tc.name); got != (!tc.vouched && !tc.weak) {
				t.Errorf("only named: %v, want %v", got, !tc.vouched && !tc.weak)
			}
		})
	}
}

// Review EVV1-6 (M14): a release selector naming a path below versions/ is
// not followed, even where that path is there. CONTROL: with "/" allowed in
// a release name it is.
func TestD631_ReleaseNameNoPath(t *testing.T) {
	const shims = "/home/u/.pyenv/shims"
	s := d631Setup{tools: zfu3Pip(t), files: map[string]string{shims + "/python3": d631Shim("pyenv", "/home/u/.pyenv"), "/home/u/.pyenv/versions/zzv/rel/.keep": "x\n"},
		env: map[string]string{"PATH": shims + ":/usr/bin", "PYENV_VERSION": "zzv/rel"}}
	rep, seen := d631Run(t, s)
	if r := zfu3Row(rep, d64Selectors); r.Status != StatusWEAK || !invNames(r.Detail, "PYENV_VERSION") {
		t.Errorf("selectors row %+v, want PYENV_VERSION named", r)
	}
	if slices.Contains(seen["python3"], "PYENV_VERSION=zzv/rel") {
		t.Error("a release name with a / is followed")
	}
}

// Review EVV1-5: the names honest sessions set (tmux, screen, Claude Code,
// JetBrains, WSL, GitLab, Jenkins, CircleCI, Buildkite, kitty, Alacritty,
// Ghostty, Konsole, AWS, kubectl, docker, SDKMAN!, history, GNOME) keep
// every gate row OK; BASH_ENV (CircleCI), which bash sources, does not.
// CONTROL: on c132e1c each makes the OK rows WEAK.
func TestD631_HonestSessionNames(t *testing.T) {
	s := d631All(t)
	s.prep = d631Prep
	base := d631Base(t, s, d631Need...)
	env := map[string]string{
		"TMUX": "/tmp/tmux-1000/default,1234,0", "TMUX_PANE": "%0", "STY": "1234.pts-0.h", "WINDOW": "0", "TERMCAP": "SC|screen|VT 100/ANSI X3.64 virtual terminal:",
		"CLAUDECODE": "1", "CLAUDE_CODE_ENTRYPOINT": "cli", "GIT_EDITOR": "true",
		"CLAUDE_CODE_SESSION_ID": "0123", "CLAUDE_CODE_EXECPATH": "/home/u/.local/share/claude/versions/2/claude", "CLAUDE_CODE_SESSION_ATTENDED": "1",
		"CLAUDE_CONFIG_DIR": "/home/u/.claude", "CLAUDE_PID": "1234", "CLAUDE_EFFORT": "high", "AI_AGENT": "claude-code", "NoDefaultCurrentDirectoryInExePath": "1",
		"WEZTERM_EXECUTABLE": "/usr/bin/wezterm-gui", "WEZTERM_PANE": "0", "WEZTERM_UNIX_SOCKET": "/run/user/1000/wezterm/gui-sock-1234",
		"STARSHIP_SHELL": "bash", "STARSHIP_SESSION_KEY": "0123456789abcdef",
		"TERMINAL_EMULATOR": "JetBrains-JediTerm", "__INTELLIJ_COMMAND_HISTFILE__": "/home/u/.cache/JetBrains/x/history", "IDEA_INITIAL_DIRECTORY": "/work/ws",
		"WSL_DISTRO_NAME": "Ubuntu", "WSLENV": "WT_SESSION:WT_PROFILE_ID::", "WT_SESSION": "0123", "WT_PROFILE_ID": "{0123}", "WSL_INTEROP": "/run/WSL/1_interop",
		"WSL2_GUI_APPS_ENABLED": "1", "NAME": "h", "PULSE_SERVER": "unix:/mnt/wslg/PulseServer",
		"GITLAB_CI": "true", "CI_SERVER_URL": "https://gitlab.example", "CI_JOB_TOKEN": "zzv", "CI_PROJECT_DIR": "/builds/o/r", "FF_USE_FASTZIP": "true", "GITLAB_USER_LOGIN": "u",
		"BUILD_ID": "1", "BUILD_NUMBER": "1", "BUILD_TAG": "jenkins-x-1", "BUILD_URL": "https://ci.example/1", "JOB_NAME": "x", "JENKINS_URL": "https://ci.example/",
		"JENKINS_HOME": "/var/lib/jenkins", "HUDSON_HOME": "/var/lib/jenkins", "WORKSPACE": "/var/lib/jenkins/workspace/x", "NODE_NAME": "built-in", "NODE_LABELS": "built-in", "EXECUTOR_NUMBER": "0",
		"RUN_DISPLAY_URL": "https://ci.example/1/display",
		"CIRCLECI":        "true", "CIRCLE_BRANCH": "main", "CIRCLE_WORKING_DIRECTORY": "~/project",
		"BUILDKITE": "true", "BUILDKITE_AGENT_NAME": "a", "BUILDKITE_BUILD_CHECKOUT_PATH": "/var/lib/buildkite/builds/x",
		"KITTY_WINDOW_ID": "1", "KITTY_PID": "1234", "KITTY_PUBLIC_KEY": "1:abc", "KITTY_INSTALLATION_DIR": "/usr/lib/kitty",
		"ALACRITTY_WINDOW_ID": "1", "ALACRITTY_SOCKET": "/run/user/1000/Alacritty-wayland-0-1234.sock", "ALACRITTY_LOG": "/tmp/Alacritty-1234.log",
		"GHOSTTY_RESOURCES_DIR": "/usr/share/ghostty", "GHOSTTY_BIN_DIR": "/usr/bin", "GHOSTTY_SHELL_FEATURES": "cursor,title",
		"KONSOLE_VERSION": "240802", "KONSOLE_DBUS_SERVICE": ":1.42", "KONSOLE_DBUS_SESSION": "/Sessions/1", "KONSOLE_DBUS_WINDOW": "/Windows/1", "PROFILEHOME": "", "SHELL_SESSION_ID": "0123",
		"AWS_PROFILE": "dev", "AWS_REGION": "us-west-2", "KUBECONFIG": "/home/u/.kube/config", "DOCKER_HOST": "unix:///run/user/1000/docker.sock",
		"SDKMAN_DIR": "/home/u/.sdkman", "SDKMAN_CANDIDATES_DIR": "/home/u/.sdkman/candidates", "SDKMAN_PLATFORM": "linuxx64",
		"HISTFILE": "/home/u/.bash_history", "LESSHISTFILE": "-", "IM_CONFIG_CHECK_ENV": "1", "SSH_AGENT_LAUNCHER": "gnome-keyring",
	}
	rep, _ := d631Run(t, d631With(s, env))
	if got := d631GateOK(rep); !slices.Equal(got, d631GateOK(base)) {
		t.Errorf("OK rows %v, want %v", got, d631GateOK(base))
	}
	for k := range env {
		if d631bNamed(rep, k) {
			t.Errorf("%s is named", k)
		}
	}
	env2 := maps.Clone(env)
	env2["BASH_ENV"] = "/tmp/.bash_env-zzv"
	rep, _ = d631Run(t, d631With(s, env2))
	if !d631bNamed(rep, "BASH_ENV") {
		t.Error("BASH_ENV is not named")
	}
}

// Review EVV1-6 (M22): TMP outside a private directory, with TMPDIR unset,
// is a move of node's compile cache; go alone has none (the rule of 25
// December 2026; before it, go's row was WEAK too).
func TestD631_TmpNamedAlone(t *testing.T) {
	testfs.NotOnWindows(t, "the account's folder for temporary files is another one there (TestWindowsVariables)")
	all := d631All(t)
	for tool, row := range map[string]string{"go": "go toolchain switching", "npm": "npm age gate"} {
		s := d631Setup{applyRun: true, tools: map[string]map[string]string{tool: all.tools[tool]}, prep: d631Prep}
		base := d631Base(t, s, row)
		rep, _ := d631Run(t, d631With(s, map[string]string{"TMP": "/work/zzv-tmp"}))
		if r := zfu3Row(rep, row); tool == "go" && r != zfu3Row(base, row) || tool == "npm" && (r.Status != StatusWEAK || !strings.Contains(r.Detail, "TMP")) {
			t.Errorf("%s: %+v", row, r)
		}
		rep, _ = d631Run(t, d631With(s, map[string]string{"TMP": "/tmp/user/1000"}))
		if r := zfu3Row(rep, row); r.Status != StatusOK {
			t.Errorf("%s, TMP private: %+v", row, r)
		}
	}
}

// Review EVV1-3: VS Code's helper in a project directory (decision 66) is
// not vouched, whatever its text. CONTROL: without the check (mutant A03)
// it is.
func TestD631_AskpassNotInAProject(t *testing.T) {
	if goosDarwin {
		t.Skip("Dev Containers runs Linux")
	}
	s := d631All(t)
	s.prep = func(tr *testfs.Tree) {
		d631bVSCode(tr)
		tr.Dirs("/vscode/.git")
	}
	p := trust.User(testfs.UID)
	s.policy = &p
	rep, _ := d631Run(t, d631With(s, map[string]string{"GIT_ASKPASS": d631bShared + "/extensions/git/dist/askpass.sh"}))
	if !d631bNamed(rep, "GIT_ASKPASS") {
		t.Error("GIT_ASKPASS in a project directory is vouched")
	}
}
