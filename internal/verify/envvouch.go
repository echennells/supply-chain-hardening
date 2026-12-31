//go:build linux || darwin || windows

package verify

import (
	"fmt"
	filepath "path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decisions 63.1 and 69, and the rule of 25 December 2026 (envscope.go): the
// vouched list. An OK gate needs a judgement for each session variable that
// can change an install. This can be a name on the list below (at a value
// its condition takes), or a name a rule of verify's own judged at the value
// the session gives it and found to change nothing (the redirect row's value
// checks, a code switch set to the tool's own value, a reviewed family name
// at a value its entry takes, an env layer variable at the layer's value or
// one at least as strict, a version manager's selector verify followed). For
// one that is not, the gate rows of each affected tool are WEAK. They show
// the name but omit its value. The "env unvouched variables" row lists the
// names that have no row of their own. Every other name, one of this list at
// a value it does not vouch for too, lowers nothing: the "env other
// variables" row names it. Known switches stay GAP, and the named WEAK rows
// of decisions 57 to 64 stay.
//
// A name is on the list only if each covered tool whose inventory
// (envinventory_list.go) lists it classes it harmless there (irrelevant,
// reviewed or followed; TestD631_VouchedAgreesWithInventory), and only if
// the programs the tools start (the dynamic loader, git, sh, node, python,
// ruby, php) cannot be made by it to run other code, read other settings or
// fetch from elsewhere. Each entry gives the reason and where it rests. A
// prefix is used only where no name under it is read by any of them to such
// an effect. A name gets on the list by the same evidence: its reading in
// each tool's source (the inventory) and in the programs they start, with a
// test that a session setting it keeps the gate rows OK.

// vouch is one entry of the vouched list.
type vouch struct {
	// name is a name, a prefix ending in "*", or, where re is set, a label
	// for the names re matches.
	name string
	re   *regexp.Regexp
	ok   func(c *runCtx, v string) bool // the values vouched for; nil: any
	why  string                         // why it changes no gate, source or code
	src  string                         // what the reason rests on
}

// Reasons and sources several entries share.
const (
	vwOutput      = "Output only: colour, width, progress, language of messages."
	vwOnAsk       = "Runs a program only on a command that asks for one (an editor, a pager, a browser) at a terminal, never in an install, a build or a script."
	vwSession     = "Session bookkeeping: identifies the login, terminal or desktop; no covered tool or program they start takes code, settings or packages from it."
	vwDesktop     = "Read by desktop and GUI programs (toolkits, input methods, accessibility, the session manager); no covered tool or program they start reads it."
	vwCI          = "CI job metadata: provenance, telemetry and output only."
	vwOtherSDK    = "Read only by another SDK's own programs (Android, Java, .NET, Haskell, Swift, Homebrew, conda's own launcher), which no covered tool or program it starts runs."
	vwImage       = "Set by an official image's Dockerfile to record what it built; read by no covered tool, nor by node, python, ruby, php, git or sh."
	vwShellRC     = "Set by a shell's or a version manager's own startup code for its own functions or prompt; read by no covered tool and by no non-interactive shell."
	vwIntegration = "Set by a terminal's shell integration for its own functions and prompt; read by no covered tool and by no non-interactive shell."
	vwEditor      = "Read by the editor's own helper scripts (shell integration, its git and browser helpers), which run only from the editor's own terminal or on request."
	vsInv         = "envinventory_list.go (each tool that reads it classes it irrelevant)"
	vsNotRead     = "not in any covered tool's inventory; no runtime or program reader (research/runtime-envs.md, round 63.1 notes)"
	vsRuntime     = "research/runtime-envs.md section 11 (round 63.1 notes)"
	vsGlibc       = "glibc setlocale(3), locale(7): a name, not a path; no '/' in the value"
	vsPosixEnv    = "POSIX environ(7), login(1)"
	vsGH          = "GitHub Actions runner (actions/runner RunnerContext.cs, GitHubContext.cs) and runner-images; " + vsInv
	vsVSCode      = "VS Code terminalEnvironment.ts, shellIntegration-*.sh, extensions/git (round 63.1 notes); " + vsNotRead
)

// vouchedEnv is the list. Keep each entry to one name (or one prefix or
// rule) and one reason.
var vouchedEnv = []vouch{
	// Followed by verify itself.
	{name: "PATH", ok: func(c *runCtx, _ string) bool { return c.pathVouched() },
		why: "Where no entry is empty, relative or has \"..\", and, for each tool verify checks, for the interpreter its \"#!/usr/bin/env\" line names, for the copy a version manager's shim hands over to, and for git, ssh, sh, bash, node, python, php, ruby, mktemp, cat and rm, the copy the shell would run is the one verify asks or one it trusts outside a project directory (decision 66).",
		src: "verify shellpath.go (trust.Resolver.Look: the shell's search, stat and access X_OK); inventory class followed"},
	{name: "HOME", ok: func(c *runCtx, v string) bool { return c.opts.Home != "" && v == c.opts.Home },
		why: "verify takes its home from HOME (sch's callerHome) and gives the tools that home, so every file under it that a tool or runtime reads is the one verify reads.", src: "cmd/sch callerHome; inventory class followed"},
	{name: "XDG_CONFIG_HOME", ok: func(c *runCtx, v string) bool { return c.xdgAtDefault("XDG_CONFIG_HOME", v) },
		why: "At its default only: verify passes a clean value to the tools it asks, but git also reads $XDG_CONFIG_HOME/git/config (credential helpers, sshCommand, insteadOf), which verify does not judge.", src: "git-config(1) FILES; inventory class followed"},
	{name: "XDG_DATA_DIRS", ok: func(*runCtx, string) bool { return !goosDarwin },
		why: "On Linux no covered tool reads it (pip reads it on macOS only, where the redirect row judges it); desktop menus and icons.", src: vsInv + "; " + vsRuntime},
	// The login.
	{name: "USER", why: vwSession, src: vsPosixEnv + "; " + vsInv},
	{name: "LOGNAME", why: vwSession, src: vsPosixEnv + "; " + vsRuntime},
	{name: "USERNAME", why: vwSession, src: vsInv},
	{name: "SHELL", ok: func(c *runCtx, v string) bool { return c.rootFile(v) && c.loginShell(v) },
		why: "The login shell, where it is a root-owned program that root's /etc/shells lists: npm, pnpm, Yarn, bun and Composer run scripts with sh, never $SHELL; ssh runs a configured ProxyCommand through it.", src: vsInv + "; " + vsRuntime + "; shells(5)"},
	{name: "PWD", why: "The shell's working directory: shells, glibc, go and git use it only where it names the same directory as \".\".", src: vsInv + "; " + vsRuntime},
	{name: "OLDPWD", why: vwSession, src: vsRuntime},
	{name: "SHLVL", why: "The shell's nesting level, at any value: a command run over ssh, or by bash -c with none set, gets 0 (bash execs it and lowers the level first, MEASURED in bash 5.2). The one thing it changes is that a bash started as bash -c under ssh at level 0 reads the user's own ~/.bashrc, as the ssh session's shell already did; the covered tools run sh, and bash run as sh reads no startup file.", src: "bash 5.2 shell.c run_startup_files (SSH_SOURCE_BASHRC), variables.c adjust_shell_level; " + vsRuntime},
	{name: "_", why: "The shell's last command: bookkeeping, overwritten by bash and zsh.", src: vsRuntime},
	{name: "HOSTNAME", why: vwSession, src: vsInv + "; " + vsRuntime},
	{name: "HOSTTYPE", why: vwSession, src: vsRuntime},
	{name: "MACHTYPE", why: vwSession, src: vsRuntime},
	{name: "OSTYPE", why: vwSession, src: vsRuntime},
	{name: "MAIL", why: vwSession, src: vsPosixEnv},
	{name: "MOTD_SHOWN", why: vwSession, src: vsRuntime},
	{name: "TZ", ok: func(_ *runCtx, v string) bool { return tzName(v) },
		why: "A time zone named by its ID: sch writes every cutoff as an absolute UTC time or a relative age; a path form (leading '/', ':/', or '..') is not vouched.", src: vsInv + "; tzset(3)"},
	{name: "LANG", ok: noSlash, why: "Locale: message language and character set.", src: vsGlibc},
	{name: "LANGUAGE", ok: noSlash, why: "Locale: message language.", src: vsGlibc},
	{name: "LC_*", ok: noSlash, why: "Locale categories: language, character set and formats.", src: vsGlibc},
	{name: "PS1", why: "The interactive prompt: non-interactive shells do not read it. bash runs a $(...) in it before each prompt; very many people export one that shows git's branch, so it is a known limit and lowers nothing.", src: vsRuntime},
	{name: "PROMPT_DIRTRIM", why: vwShellRC, src: vsNotRead},
	{name: "HISTCONTROL", why: "Interactive history only.", src: vsRuntime},
	{name: "HISTSIZE", why: "Interactive history only.", src: vsRuntime},
	{name: "HISTFILESIZE", why: "Interactive history only.", src: vsRuntime},
	{name: "HISTFILE", why: "Interactive history only: bash and zsh read and write it only in an interactive shell.", src: "bash(1), zshparam(1) HISTFILE; " + vsNotRead},
	{name: "ZDOTDIR", ok: func(c *runCtx, v string) bool { return c.opts.Home != "" && v == c.opts.Home },
		why: "At HOME only: zsh reads $ZDOTDIR/.zshenv even non-interactive, and HOME is followed (VS Code's zsh integration ends with ZDOTDIR=$USER_ZDOTDIR, the user's HOME).", src: vsRuntime + " (zsh)"},
	{name: "USER_ZDOTDIR", why: vwEditor, src: vsVSCode},
	{name: "FPATH", ok: func(c *runCtx, v string) bool { return !c.notRoots(v) },
		why: "zsh's function path for autoloading in an interactive zsh, where every folder is root's; no covered tool starts zsh.", src: vsInv + "; zshparam(1)"},
	// The terminal.
	{name: "TERM", ok: noSlash, why: vwOutput, src: vsInv + "; terminfo(5): a name, not a path"},
	{name: "COLORTERM", why: vwOutput, src: vsInv},
	{name: "COLORFGBG", why: vwOutput, src: vsNotRead},
	{name: "TERM_PROGRAM", ok: noSlash, why: vwOutput, src: vsInv},
	{name: "TERM_PROGRAM_VERSION", why: vwOutput, src: vsInv},
	{name: "TERM_SESSION_ID", ok: noSlash, why: vwSession + " (macOS's interactive zsh builds a session file name from it, hence no '/')", src: vsRuntime},
	{name: "TERM_FEATURES", why: vwOutput, src: vsNotRead},
	{name: "ITERM_SESSION_ID", why: vwSession, src: vsNotRead},
	{name: "ITERM_PROFILE", why: vwSession, src: vsNotRead},
	{name: "VTE_VERSION", why: vwOutput, src: vsNotRead},
	{name: "GNOME_TERMINAL_SCREEN", why: vwSession, src: vsNotRead},
	{name: "GNOME_TERMINAL_SERVICE", why: vwSession, src: vsNotRead},
	{name: "COLUMNS", why: vwOutput, src: vsInv},
	{name: "LINES", why: vwOutput, src: vsInv},
	{name: "NO_COLOR", why: vwOutput, src: vsInv},
	{name: "FORCE_COLOR", why: vwOutput, src: vsInv},
	{name: "CLICOLOR", why: vwOutput, src: vsInv},
	{name: "CLICOLOR_FORCE", why: vwOutput, src: vsInv},
	{name: "LS_COLORS", why: vwOutput, src: vsRuntime},
	{name: "LSCOLORS", why: vwOutput, src: vsNotRead},
	// Deno's own that its image, installer or a job sets.
	{name: "DENO_VERSION", why: vwImage, src: "denoland/deno images; not in deno 2.9.10 (its strings)"},
	{name: "DENO_INSTALL", why: "Where deno's installer put deno; deno itself does not read it.", src: "deno.land/install.sh; not in deno 2.9.10 --help"},
	{name: "DENO_INSTALL_ROOT", why: "Where deno install puts its commands.", src: "deno 2.9.10 --help, Environment variables"},
	{name: "DENO_NO_UPDATE_CHECK", why: "Only whether deno looks for a newer deno.", src: "deno 2.9.10 --help, Environment variables"},
	{name: "DENO_NO_PROMPT", why: "deno asks for no permission at the terminal and refuses instead.", src: "deno 2.9.10 --help, Environment variables"},
	{name: "DENO_USE_CGROUPS", why: "How deno finds its memory limit.", src: "deno 2.9.10 --help, Environment variables"},
	// Programs run only on request.
	{name: "EDITOR", why: vwOnAsk, src: vsInv + "; " + vsRuntime},
	{name: "VISUAL", why: vwOnAsk, src: vsInv + "; " + vsRuntime},
	{name: "PAGER", why: vwOnAsk, src: vsInv + "; " + vsRuntime},
	{name: "MANPAGER", why: vwOnAsk, src: vsNotRead},
	{name: "BROWSER", why: vwOnAsk, src: vsInv + "; " + vsRuntime},
	{name: "LESS", ok: func(_ *runCtx, v string) bool { return lessOptions(v) },
		why: "less's short options, letters, digits, '-' and spaces only, none of k, o, O, t or T (the options that name a file): output only, and less runs only on request.", src: vsRuntime + "; less(1) OPTIONS"},
	{name: "LESSOPEN", ok: func(c *runCtx, v string) bool { return c.lessFilter(v, 1) },
		why: "less's input filter, where the whole command is a root-owned lesspipe or lesspipe.sh given %s and nothing else (Ubuntu's \"| /usr/bin/lesspipe %s\"): less runs only on request.", src: vsRuntime + "; less(1) INPUT PREPROCESSOR"},
	{name: "LESSCLOSE", ok: func(c *runCtx, v string) bool { return c.lessFilter(v, 2) },
		why: "less's input postprocessor, where the whole command is a root-owned lesspipe or lesspipe.sh given %s %s and nothing else: less runs only on request.", src: vsRuntime + "; less(1) INPUT PREPROCESSOR"},
	{name: "LESSHISTFILE", why: "Where less keeps its search history: less runs only on request.", src: "less(1) ENVIRONMENT; " + vsNotRead},
	// Session metadata has to be reviewed for the programs the manager
	// starts too. Never infer a shared exemption from one inventory reader.
	{name: "GIT_PAGER", why: vwOnAsk, src: "git-var(1) GIT_PAGER, non-interactive package queries; " + vsInv},
	{name: "GIT_AUTHOR_NAME", why: "Identity on new commits only.", src: "git-commit(1) COMMIT INFORMATION"},
	{name: "GIT_AUTHOR_EMAIL", why: "Identity on new commits only.", src: "git-commit(1) COMMIT INFORMATION"},
	{name: "GIT_COMMITTER_NAME", why: "Identity on new commits only.", src: "git-commit(1) COMMIT INFORMATION"},
	{name: "GIT_COMMITTER_EMAIL", why: "Identity on new commits only.", src: "git-commit(1) COMMIT INFORMATION"},
	{name: "BASH_VERSION", why: "Shell version used in shell detection and output.", src: "bash(1) Shell Variables; " + vsInv},
	{name: "XDG_SEAT_PATH", why: vwSession, src: "LightDM seat identifier; " + vsRuntime},
	{name: "PYTHONUNBUFFERED", why: "Output buffering only.", src: "python(1) -u; " + vsInv},
	{name: "GOMAXPROCS", why: "Go runtime concurrency.", src: "runtime.GOMAXPROCS; " + vsInv},
	{name: "GOOS", why: "Compilation target, independent of toolchain switching and checksums.", src: "cmd/go/internal/cfg; " + vsInv},
	{name: "GOARCH", why: "Compilation target, independent of toolchain switching and checksums.", src: "cmd/go/internal/cfg; " + vsInv},
	{name: "GIT_EDITOR", why: "git runs it only for a command that edits a message or a list with none given (commit without -m, rebase -i, merge --edit, tag -a without -m); no covered tool runs one of those (npm version commits and tags with -m). Claude Code sets it to true.", src: "git-var(1) GIT_EDITOR, git editor.c (REASONED from each tool's git calls); " + vsInv},
	{name: "MANPATH", why: "Where man looks: man runs only on request.", src: vsInv},
	{name: "INFOPATH", why: "Where info looks: info runs only on request.", src: vsNotRead},
	{name: "DEBUGINFOD_URLS", why: "Where gdb and elfutils fetch debug symbols: debuggers only.", src: vsNotRead},
	// The desktop and the session bus.
	{name: "DISPLAY", why: vwSession, src: vsInv + "; " + vsRuntime},
	{name: "WAYLAND_DISPLAY", why: vwSession, src: vsRuntime},
	{name: "XAUTHORITY", why: "The X server's cookie file: read only by X clients to connect.", src: vsNotRead},
	{name: "XDG_SESSION_*", why: vwSession, src: vsRuntime},
	{name: "XDG_SEAT", why: vwSession, src: vsRuntime},
	{name: "XDG_VTNR", why: vwSession, src: vsRuntime},
	{name: "XDG_CURRENT_DESKTOP", why: vwSession, src: vsInv + "; " + vsRuntime},
	{name: "XDG_MENU_PREFIX", why: vwSession, src: vsRuntime},
	// Composer checks for any XDG_ name. Its config lookup already
	// follows that choice even when one of these is the only XDG name.
	{name: "XDG_BIN_HOME",
		why: "uv uses this as an executable install destination. The verifier checks PATH and program selection separately.",
		src: "uv-dirs/src/lib.rs (XDG_BIN_HOME) and Composer Factory::useXdg in envinventory_list.go, research/runtime-envs.md sections 2–10"},
	{re: regexp.MustCompile(`^XDG_(DESKTOP|DOWNLOAD|TEMPLATES|PUBLICSHARE|DOCUMENTS|MUSIC|PICTURES|VIDEOS)_DIR$`), name: "XDG_<user directory>_DIR",
		why: "Desktop folder locations from user-dirs.dirs. The covered tools take no settings, packages or code from these values.",
		src: "user-dirs.dirs(5), Composer Factory::useXdg in envinventory_list.go, research/runtime-envs.md sections 2–10"},
	{name: "DESKTOP_SESSION", why: vwSession, src: vsNotRead},
	{name: "GDMSESSION", why: vwSession, src: vsNotRead},
	{name: "GNOME_SHELL_SESSION_MODE", why: vwSession, src: vsNotRead},
	{name: "GNOME_DESKTOP_SESSION_ID", why: vwSession, src: vsNotRead},
	{name: "GNOME_SETUP_DISPLAY", why: vwSession, src: vsNotRead},
	{name: "SESSION_MANAGER", why: vwDesktop, src: vsNotRead},
	{name: "WINDOWPATH", why: vwSession, src: vsNotRead},
	{name: "GTK_MODULES", why: vwDesktop, src: vsNotRead},
	{name: "QT_ACCESSIBILITY", why: vwDesktop, src: vsNotRead},
	{name: "QT_IM_MODULE", why: vwDesktop, src: vsNotRead},
	{name: "XMODIFIERS", why: vwDesktop, src: vsNotRead},
	{name: "IM_CONFIG_PHASE", why: vwDesktop, src: vsNotRead},
	{name: "CLUTTER_DISABLE_MIPMAPPED_TEXT", why: vwDesktop, src: vsNotRead},
	{name: "GDK_BACKEND", why: vwDesktop, src: vsNotRead},
	{name: "NO_AT_BRIDGE", why: vwDesktop, src: vsNotRead},
	{name: "CHROME_DESKTOP", why: vwDesktop, src: vsNotRead},
	{name: "GIO_LAUNCHED_DESKTOP_FILE", why: vwDesktop, src: vsNotRead},
	{name: "GIO_LAUNCHED_DESKTOP_FILE_PID", why: vwDesktop, src: vsNotRead},
	{name: "ORIGINAL_XDG_CURRENT_DESKTOP", why: vwDesktop, src: vsNotRead},
	{name: "DBUS_SESSION_BUS_ADDRESS", ok: func(_ *runCtx, v string) bool { return dbusSocket(v) },
		why: "The session bus, where every address is a unix:path= or unix:abstract= socket (a unixexec: or autolaunch: address would start a program): Poetry's keyring asks it for credentials only.", src: vsInv + "; D-Bus specification, Server Addresses"},
	{name: "IM_CONFIG_CHECK_ENV", why: vwDesktop, src: "im-config (Ubuntu) xinputrc; " + vsNotRead},
	{name: "SSH_AGENT_LAUNCHER", why: "GNOME's record of which program started the ssh agent; OpenSSH's ssh and ssh-add do not read it (MEASURED: not among the names in OpenSSH 10.2p1's ssh and ssh-add).", src: "gnome-keyring / gcr ssh-agent session scripts; " + vsNotRead},
	{name: "GSM_SKIP_SSH_AGENT_WORKAROUND", why: vwDesktop, src: vsNotRead},
	{name: "GPG_AGENT_INFO", why: "Ignored by GnuPG 2.1 and later; gpg runs only to sign or verify on request.", src: "gpg-agent(1); " + vsNotRead},
	{name: "GPG_TTY", why: "Where pinentry asks for a passphrase.", src: vsRuntime},
	{name: "XDG_RUNTIME_DIR", ok: func(c *runCtx, v string) bool { return c.privateDir(v) },
		why: "The login's runtime directory, where it is one only the user and root can write (systemd's /run/user/<uid>): sockets and locks only.", src: vsInv + "; pam_systemd(8)"},
	{name: "INVOCATION_ID", why: vwSession, src: "systemd.exec(5); " + vsNotRead},
	{name: "JOURNAL_STREAM", why: "systemd's journal stream for this unit's output: logging only.", src: "systemd.exec(5); " + vsNotRead},
	{name: "MANAGERPID", why: vwSession, src: "systemd.exec(5); " + vsNotRead},
	{name: "MANAGERPIDFDID", why: vwSession, src: "systemd.exec(5); " + vsNotRead},
	{name: "SYSTEMD_EXEC_PID", why: vwSession, src: "systemd.exec(5); " + vsNotRead},
	{name: "MEMORY_PRESSURE_WATCH", why: "systemd's memory-pressure notification for services that ask for it.", src: "systemd.exec(5); " + vsNotRead},
	{name: "MEMORY_PRESSURE_WRITE", why: "As MEMORY_PRESSURE_WATCH.", src: "systemd.exec(5); " + vsNotRead},
	// macOS.
	{name: "__CF_USER_TEXT_ENCODING", why: "CoreFoundation's default text encoding.", src: vsRuntime},
	{name: "__CFBundleIdentifier", why: vwSession, src: vsRuntime},
	{name: "XPC_FLAGS", why: vwSession, src: vsRuntime},
	{name: "XPC_SERVICE_NAME", why: vwSession, src: vsRuntime},
	{name: "COMMAND_MODE", why: "macOS libc's conformance mode (legacy or unix2003).", src: "compat(5); " + vsRuntime},
	{name: "LaunchInstanceID", why: vwSession, src: vsNotRead},
	{name: "SECURITYSESSIONID", why: vwSession, src: vsNotRead},
	{name: "OSLogRateLimit", why: "Logging only.", src: vsNotRead},
	{name: "MallocNanoZone", why: "libmalloc's allocator choice (Electron sets 0).", src: vsRuntime},
	{name: "HOMEBREW_*", why: vwOtherSDK, src: "Homebrew brew shellenv; " + vsNotRead},
	// SSH.
	{name: "SSH_AUTH_SOCK", why: "The ssh agent's socket: keys for authentication only.", src: "ssh(1) ENVIRONMENT; " + vsRuntime},
	{name: "SSH_AGENT_PID", why: vwSession, src: "ssh-agent(1)"},
	{name: "SSH_CLIENT", why: "Server-side connection data; with SHLVL 0 it makes a bash -c read the user's own ~/.bashrc (see SHLVL).", src: "ssh(1) ENVIRONMENT; " + vsRuntime},
	{name: "SSH_CONNECTION", why: vwSession, src: "ssh(1) ENVIRONMENT; " + vsInv},
	{name: "SSH_TTY", why: vwSession, src: "ssh(1) ENVIRONMENT; " + vsInv},
	// Terminal multiplexers and emulators, WSL.
	{name: "TMUX", why: vwSession + " (tmux's own socket and session).", src: "tmux(1) ENVIRONMENT; " + vsInv},
	{name: "TMUX_PANE", why: vwSession, src: "tmux(1) ENVIRONMENT; " + vsNotRead},
	{name: "STY", why: vwSession + " (screen's session name).", src: "screen(1); " + vsInv},
	{name: "WINDOW", why: vwSession + " (screen's window number).", src: "screen(1); " + vsNotRead},
	{name: "TERMCAP", why: vwOutput + " The terminal's capabilities, for programs that read termcap.", src: "screen(1), termcap(5); " + vsNotRead},
	{name: "TERMINAL_EMULATOR", why: vwSession + " (JetBrains' terminal).", src: "JetBrains terminal; " + vsInv},
	{name: "__INTELLIJ_COMMAND_HISTFILE__", why: vwIntegration, src: "JetBrains terminal; " + vsNotRead},
	{name: "IDEA_INITIAL_DIRECTORY", why: vwIntegration, src: "JetBrains terminal; " + vsNotRead},
	{name: "KITTY_WINDOW_ID", why: vwSession, src: "kitty glossary; " + vsNotRead},
	{name: "KITTY_PID", why: vwSession, src: "kitty glossary; " + vsNotRead},
	{name: "KITTY_PUBLIC_KEY", why: vwSession + " (kitty's remote-control key exchange).", src: "kitty glossary; " + vsNotRead},
	{name: "KITTY_INSTALLATION_DIR", why: vwIntegration, src: "kitty shell integration; " + vsNotRead},
	{name: "ALACRITTY_WINDOW_ID", why: vwSession, src: "alacritty(1); " + vsNotRead},
	{name: "ALACRITTY_SOCKET", why: vwSession, src: "alacritty msg; " + vsNotRead},
	{name: "ALACRITTY_LOG", why: vwSession + " (alacritty's own log file).", src: "alacritty(1); " + vsInv},
	{name: "GHOSTTY_RESOURCES_DIR", why: vwIntegration, src: "Ghostty shell integration; " + vsNotRead},
	{name: "GHOSTTY_BIN_DIR", why: vwIntegration, src: "Ghostty shell integration; " + vsNotRead},
	{name: "GHOSTTY_SHELL_FEATURES", why: vwIntegration, src: "Ghostty shell integration; " + vsNotRead},
	{name: "KONSOLE_VERSION", why: vwSession, src: "Konsole; " + vsInv},
	{name: "KONSOLE_DBUS_SERVICE", why: vwSession, src: "Konsole; " + vsNotRead},
	{name: "KONSOLE_DBUS_SESSION", why: vwSession, src: "Konsole; " + vsNotRead},
	{name: "KONSOLE_DBUS_WINDOW", why: vwSession, src: "Konsole; " + vsNotRead},
	{name: "WEZTERM_EXECUTABLE", why: vwSession + " (WezTerm).", src: "WezTerm; " + vsNotRead},
	{name: "WEZTERM_PANE", why: vwSession + " (WezTerm).", src: "WezTerm; " + vsNotRead},
	{name: "WEZTERM_UNIX_SOCKET", why: vwSession + " (WezTerm's own CLI socket).", src: "WezTerm; " + vsNotRead},
	{name: "STARSHIP_SHELL", why: vwIntegration, src: "starship init; " + vsNotRead},
	{name: "STARSHIP_SESSION_KEY", why: vwIntegration, src: "starship init; " + vsNotRead},
	{name: "PROFILEHOME", why: vwSession + " (Konsole's profile).", src: "Konsole; " + vsNotRead},
	{name: "SHELL_SESSION_ID", why: vwSession + " (Konsole's session restore).", src: "Konsole; " + vsNotRead},
	{name: "WSL_DISTRO_NAME", why: vwSession, src: "WSL; " + vsNotRead},
	{name: "WSL2_GUI_APPS_ENABLED", why: vwSession, src: "WSL; " + vsNotRead},
	{name: "WSL_INTEROP", why: vwSession + " (the socket WSL starts Windows programs through, when one is run).", src: "WSL interop; " + vsNotRead},
	{name: "WSLENV", why: "Which variables WSL passes between Linux and a Windows program it starts: it names variables and moves none into a Linux program.", src: "WSL WSLENV; " + vsNotRead},
	{name: "WT_SESSION", why: vwSession + " (Windows Terminal).", src: "Windows Terminal; " + vsInv},
	{name: "WT_PROFILE_ID", why: vwSession + " (Windows Terminal).", src: "Windows Terminal; " + vsNotRead},
	{name: "NAME", why: vwSession + " (WSL sets the machine's name).", src: "WSL; " + vsNotRead},
	{name: "PULSE_SERVER", why: vwDesktop + " (The sound server.)", src: "pulseaudio(1), WSLg; " + vsNotRead},
	// Agents that run commands.
	{name: "CLAUDECODE", why: "Set by Claude Code in the commands it runs, to say so: read by no covered tool or program they start.", src: "Claude Code's command environment (MEASURED by review 1); " + vsInv},
	{name: "CLAUDE_CODE_*", why: "As CLAUDECODE: Claude Code's own session state (its entry point, session id, executable, messaging socket); bun reads one for its output and Composer one for its User-Agent.", src: "Claude Code's command environment (MEASURED by review 1 and in round 2's own session); " + vsInv},
	{name: "CLAUDE_CONFIG_DIR", why: "As CLAUDECODE: where Claude Code keeps its own settings; read by no covered tool or program they start.", src: "Claude Code's command environment (MEASURED); " + vsNotRead},
	{name: "CLAUDE_PID", why: "As CLAUDECODE: Claude Code's process id.", src: "Claude Code's command environment (MEASURED); " + vsNotRead},
	{name: "CLAUDE_EFFORT", why: "As CLAUDECODE: Claude Code's own setting for its model.", src: "Claude Code's command environment (MEASURED); " + vsNotRead},
	{name: "AI_AGENT", why: "Says an agent runs the command: Composer puts it in its User-Agent, and no covered tool takes code, settings or packages from it.", src: "Claude Code's command environment (MEASURED); " + vsInv},
	{name: "NoDefaultCurrentDirectoryInExePath", why: "Read only on Windows (bun's which, Go's os/exec), to keep the working directory out of a program search.", src: "Claude Code's command environment (MEASURED); bun src/which/lib.rs cfg(windows), Go os/exec lp_windows.go; " + vsInv},
	// Other programs' own settings.
	{name: "AWS_PROFILE", why: "Which profile of the user's own AWS config the AWS CLI and SDKs use: no covered tool or program they start reads it.", src: "AWS CLI environment variables; " + vsInv},
	{name: "AWS_REGION", why: "The AWS region for the AWS CLI and SDKs: no covered tool or program they start reads it.", src: "AWS CLI environment variables; " + vsInv},
	{name: "KUBECONFIG", why: "kubectl's config files: no covered tool or program they start reads it.", src: "kubectl; " + vsNotRead},
	{name: "DOCKER_HOST", why: "The docker CLI's daemon: no covered tool or program they start runs docker.", src: "docker(1) ENVIRONMENT; " + vsNotRead},
	{name: "SDKMAN_*", why: vwShellRC, src: "SDKMAN! sdkman-init.sh; " + vsNotRead},
	// Proxies: the proxy names themselves change where requests go and are
	// named on their own row; these only exempt hosts from one.
	{name: "NO_PROXY", why: "Can only exempt hosts from a proxy, so a request goes direct to the host it names; it never sends one elsewhere.", src: vsInv + "; curl(1) (git)"},
	// Temporary directories.
	{name: "TMPDIR", ok: func(c *runCtx, v string) bool { return c.safeTempDir(v) },
		why: "At /tmp, macOS's per-login directory, or a directory only the user and root can write (pam_tmpdir's /tmp/user/<uid>): node's compile cache under it then holds only what the user's own runs put there; the other tools make unique scratch directories.", src: vsInv + "; tmpdirMoved"},
	{name: "TMP", ok: func(c *runCtx, v string) bool { return c.safeTempDir(v) || c.safeTempDir(c.env["TMPDIR"]) },
		why: "As TMPDIR; node and python read it only when TMPDIR is unset or empty.", src: vsInv + "; tmpdirMoved"},
	{name: "TEMP", ok: func(c *runCtx, v string) bool { return c.safeTempDir(v) || c.safeTempDir(c.env["TMPDIR"]) },
		why: "As TMPDIR; node and python read it only when TMPDIR is unset or empty.", src: vsInv + "; tmpdirMoved"},
	{name: "TEMPDIR", ok: func(c *runCtx, v string) bool { return c.safeTempDir(v) },
		why: "pam_tmpdir sets it beside TMPDIR; no covered tool or runtime reads it.", src: "pam_tmpdir.c set_environment; " + vsNotRead},
	// CI.
	{name: "CI", why: vwCI + " Yarn makes installs immutable under it.", src: vsInv},
	{name: "CI_*", why: vwCI + " (GitLab's predefined variables; npm and pnpm read some to describe a publish's provenance, ci-info to detect CI.)", src: "GitLab CI/CD predefined variables; " + vsInv},
	{name: "GITLAB_*", why: vwCI + " (GitLab's predefined variables.)", src: "GitLab CI/CD predefined variables; " + vsInv},
	{name: "FF_*", why: vwCI + " (GitLab Runner's feature flags, read by the runner.)", src: "GitLab Runner feature flags; " + vsNotRead},
	{re: regexp.MustCompile(`^(BUILD_(ID|NUMBER|TAG|URL|DISPLAY_NAME)|JOB_(NAME|BASE_NAME|URL)|RUN_(DISPLAY|ARTIFACTS_DISPLAY|CHANGES_DISPLAY|TESTS_DISPLAY)_URL|JENKINS_(URL|HOME)|HUDSON_(HOME|URL|SERVER_COOKIE)|WORKSPACE|WORKSPACE_TMP|NODE_NAME|NODE_LABELS|EXECUTOR_NUMBER)$`),
		name: "Jenkins <job metadata>", why: vwCI + " (Jenkins' predefined variables; node reads none of NODE_NAME and NODE_LABELS.)", src: "Jenkins env-vars.html; node(1) ENVIRONMENT; " + vsInv},
	{name: "CIRCLECI", why: vwCI, src: "CircleCI built-in environment variables; " + vsInv},
	{name: "CIRCLE_*", why: vwCI + " (CircleCI's built-in variables.)", src: "CircleCI built-in environment variables; " + vsNotRead},
	{name: "BUILDKITE", why: vwCI, src: "Buildkite environment variables; " + vsInv},
	{name: "BUILDKITE_*", why: vwCI + " (Buildkite's variables, read by its agent and plugins.)", src: "Buildkite environment variables; " + vsNotRead},
	{name: "GITHUB_ACTIONS", why: vwCI, src: vsGH},
	{name: "GITHUB_API_URL", ok: func(_ *runCtx, v string) bool { return v == "https://api.github.com" },
		why: "At GitHub's own API only: bun fetches github: dependencies from it.", src: vsGH},
	{name: "GITHUB_SERVER_URL", ok: func(_ *runCtx, v string) bool { return v == "https://github.com" },
		why: "At GitHub's own server only: pnpm and bun build git URLs from it.", src: vsGH},
	{name: "GITHUB_TOKEN", why: "A credential: tools use it to authenticate to GitHub, not to pick what to fetch.", src: vsGH},
	{re: regexp.MustCompile(`^GITHUB_(ACTION|ACTION_PATH|ACTION_REF|ACTION_REPOSITORY|ACTOR|ACTOR_ID|GRAPHQL_URL|BASE_REF|HEAD_REF|ENV|OUTPUT|PATH|STATE|STEP_SUMMARY|EVENT_NAME|EVENT_PATH|JOB|REF|REF_NAME|REF_PROTECTED|REF_TYPE|REPOSITORY|REPOSITORY_ID|REPOSITORY_OWNER|REPOSITORY_OWNER_ID|RETENTION_DAYS|RUN_ATTEMPT|RUN_ID|RUN_NUMBER|SHA|TRIGGERING_ACTOR|WORKFLOW|WORKFLOW_REF|WORKFLOW_SHA|WORKSPACE|USER|CODESPACES_PORT_FORWARDING_DOMAIN|ARTIFACTS|ARTIFACTS_LIST)$`),
		name: "GITHUB_<job metadata>", why: vwCI, src: vsGH},
	{re: regexp.MustCompile(`^RUNNER_(OS|ARCH|NAME|ENVIRONMENT|TEMP|TOOL_CACHE|WORKSPACE|TRACKING_ID|DEBUG)$`), name: "RUNNER_<job metadata>", why: vwCI, src: vsGH},
	{re: regexp.MustCompile(`^ACTIONS_(ORCHESTRATION_ID|RUNNER_ACTION_ARCHIVE_CACHE|RUNNER_RETURN_JOB_RESULT_FOR_HOSTED|ID_TOKEN_REQUEST_URL|ID_TOKEN_REQUEST_TOKEN)$`), name: "ACTIONS_<job metadata>",
		why: vwCI + " The OIDC request names let npm and pnpm publish with provenance; they pick nothing an install takes.", src: vsGH},
	{name: "ImageOS", why: vwCI, src: vsGH},
	{name: "ENABLE_RUNNER_TRACING", why: vwCI + " The hosted runner's own setting.", src: "hosted runners' step environment (round 63.1 probe); " + vsNotRead},
	{name: "HCA_CLOUD_PROVIDER", why: vwCI + " The hosted runner's host agent's own record.", src: "hosted runners' step environment (round 63.1 probe); " + vsNotRead},
	{name: "ImageVersion", why: vwCI, src: vsGH},
	{name: "AGENT_TOOLSDIRECTORY", why: "The runner's tool cache, read by setup actions only.", src: vsGH},
	{name: "ACCEPT_EULA", why: vwOtherSDK, src: vsGH},
	{name: "POWERSHELL_DISTRIBUTION_CHANNEL", why: vwOtherSDK, src: vsGH},
	{name: "PSModulePath", why: vwOtherSDK, src: vsGH},
	{name: "SGX_AESM_ADDR", why: vwSession, src: vsGH},
	{name: "JAVA_HOME", why: vwOtherSDK, src: vsGH},
	{re: regexp.MustCompile(`^JAVA_HOME_[0-9]+_(X64|ARM64|arm64|AARCH64)$`), name: "JAVA_HOME_<version>_<arch>", why: vwOtherSDK, src: vsGH},
	{re: regexp.MustCompile(`^GOROOT_[0-9]+_[0-9]+_(X64|ARM64|AARCH64)$`), name: "GOROOT_<version>_<arch>",
		why: "The runner's record of a go in its tool cache: go reads GOROOT, never these names; setup-go puts the release asked for on PATH.", src: vsGH + "; go help environment"},
	{name: "ANDROID_*", why: vwOtherSDK, src: vsGH},
	{re: regexp.MustCompile(`^XCODE_[0-9]+(_[0-9]+)*_DEVELOPER_DIR$`), name: "XCODE_<version>_DEVELOPER_DIR",
		why: "The macOS runner's record of each Xcode it holds: xcrun and xcode-select read DEVELOPER_DIR, never these names.", src: vsGH + "; xcrun(1)"},
	{re: regexp.MustCompile(`^DOTNET_(NOLOGO|SKIP_FIRST_TIME_EXPERIENCE|MULTILEVEL_LOOKUP|CLI_TELEMETRY_OPTOUT|RUNNING_IN_CONTAINER|USE_POLLING_FILE_WATCHER)$`), name: "DOTNET_<first-run and telemetry>",
		why: vwOtherSDK + " These only quiet the dotnet CLI's banner and telemetry or tune its file watcher.", src: vsGH},
	{name: "ANT_HOME", why: vwOtherSDK, src: vsGH},
	{name: "GRADLE_HOME", why: vwOtherSDK + " (No Gradle row is ever OK.)", src: vsGH},
	{name: "BOOTSTRAP_HASKELL_NONINTERACTIVE", why: vwOtherSDK, src: vsGH},
	{name: "BOOTSTRAP_HASKELL_INSTALL_NO_STACK_HOOK", why: vwOtherSDK, src: vsGH},
	{name: "GHCUP_INSTALL_BASE_PREFIX", why: vwOtherSDK, src: vsGH},
	{name: "SWIFT_PATH", why: vwOtherSDK, src: vsGH},
	{name: "VCPKG_INSTALLATION_ROOT", why: vwOtherSDK, src: vsGH},
	{name: "CHROMEWEBDRIVER", why: vwOtherSDK, src: vsGH},
	{name: "EDGEWEBDRIVER", why: vwOtherSDK, src: vsGH},
	{name: "GECKOWEBDRIVER", why: vwOtherSDK, src: vsGH},
	{name: "CHROME_BIN", why: vwOtherSDK, src: vsGH},
	{name: "SELENIUM_JAR_PATH", why: vwOtherSDK, src: vsGH},
	{name: "AZURE_EXTENSION_DIR", why: vwOtherSDK, src: vsGH},
	{name: "USE_BAZEL_FALLBACK_VERSION", why: vwOtherSDK, src: vsGH},
	{name: "LEIN_HOME", why: vwOtherSDK, src: vsGH},
	{name: "LEIN_JAR", why: vwOtherSDK, src: vsGH},
	{name: "VM_ASSETS", why: vwOtherSDK, src: vsGH},
	{name: "NUNIT_BASE_PATH", why: vwOtherSDK, src: vsGH},
	{name: "NUNIT3_PATH", why: vwOtherSDK, src: vsGH},
	{name: "RCT_NO_LAUNCH_PACKAGER", why: vwOtherSDK, src: vsGH},
	{name: "PARALLELS_DMG_URL", why: vwOtherSDK, src: vsGH},
	{name: "PIPX_HOME", why: "pipx's own home: pip, uv and Poetry do not read it.", src: vsGH + "; " + vsNotRead},
	{name: "PIPX_BIN_DIR", why: "pipx's own: pip, uv and Poetry do not read it.", src: vsGH + "; " + vsNotRead},
	{name: "CONDA", why: vwOtherSDK, src: vsGH},
	{name: "pythonLocation", why: "setup-python's record of the Python it put on PATH: read by later actions only.", src: "actions/setup-python find-python.ts; " + vsNotRead},
	{name: "Python_ROOT_DIR", why: "A CMake hint (FindPython): read by CMake only, in a native build.", src: "actions/setup-python find-python.ts; " + vsNotRead},
	{name: "Python2_ROOT_DIR", why: "As Python_ROOT_DIR.", src: "actions/setup-python find-python.ts; " + vsNotRead},
	{name: "Python3_ROOT_DIR", why: "As Python_ROOT_DIR.", src: "actions/setup-python find-python.ts; " + vsNotRead},
	{name: "PKG_CONFIG_PATH", ok: func(c *runCtx, v string) bool {
		return absList(v) && !slices.ContainsFunc(strings.Split(v, ":"), c.projectEntry)
	},
		why: "Where every entry is an absolute path outside a project directory (decision 66): read by pkg-config alone, which runs only inside a native build a gate has already let run (a build script, a gem's extconf.rb, an allowed wheel build), to pick the .pc files that build reads; no covered tool's gate, source or release reads it.",
		src: "pkg-config(1) ENVIRONMENT; actions/setup-python find-python.ts; " + vsNotRead},
	// Images.
	{name: "container", why: "Set by podman, systemd-nspawn and flatpak for the container's init: detection only.", src: vsRuntime},
	{name: "DEBIAN_FRONTEND", why: "apt and debconf's prompts: no covered tool reads it.", src: vsRuntime},
	{name: "NODE_DISABLE_COMPILE_CACHE", why: "Only disables the Node compile cache. It selects no directory.", src: vsInv},
	{name: "NODE_VERSION", why: vwImage, src: "docker-library/node Dockerfile; research/runtime-envs.md section 2"},
	{name: "PYTHON_VERSION", why: vwImage, src: "docker-library/python Dockerfile; research/runtime-envs.md section 3"},
	{name: "PYTHON_SHA256", why: vwImage, src: "docker-library/python Dockerfile; research/runtime-envs.md section 3"},
	{name: "PYTHON_PATH", why: vwImage + " (Not PYTHONPATH.)", src: "devcontainers python feature; research/runtime-envs.md section 3"},
	{name: "GPG_KEY", why: vwImage, src: "docker-library/python Dockerfile; " + vsNotRead},
	{name: "GPG_KEYS", why: vwImage, src: "docker-library/php Dockerfile; " + vsNotRead},
	{name: "RUBY_VERSION", why: vwImage, src: "docker-library/ruby Dockerfile; research/runtime-envs.md section 4"},
	{name: "RUBY_DOWNLOAD_URL", why: vwImage, src: "docker-library/ruby Dockerfile; research/runtime-envs.md section 4"},
	{name: "RUBY_DOWNLOAD_SHA256", why: vwImage, src: "docker-library/ruby Dockerfile; research/runtime-envs.md section 4"},
	{name: "GOLANG_VERSION", why: vwImage, src: "docker-library/golang Dockerfile; go help environment"},
	{name: "RUST_VERSION", why: vwImage, src: "docker-library/rust Dockerfile; " + vsNotRead},
	{name: "PHP_VERSION", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_URL", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_ASC_URL", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_SHA256", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_INI_DIR", why: vwImage + " PHP reads its ini directory from its build, never from this name.", src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHPIZE_DEPS", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_CFLAGS", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_CPPFLAGS", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "PHP_LDFLAGS", why: vwImage, src: "docker-library/php Dockerfile; research/runtime-envs.md section 9"},
	{name: "APACHE_CONFDIR", why: vwImage, src: "docker-library/php Dockerfile; " + vsNotRead},
	{name: "APACHE_ENVVARS", why: vwImage, src: "docker-library/php Dockerfile; " + vsNotRead},
	// Editors and their terminals.
	{name: "GIT_ASKPASS", ok: func(c *runCtx, v string) bool { return c.vscodeAskpass(v).root != "" || c.sshAskpass(v) },
		why: "The program git runs for a password, where it is VS Code's own helper (extensions/git/dist/askpass.sh or askpass-empty.sh of a root-owned VS Code install, or of a macOS app bundle or a VS Code Server (under HOME, or Dev Containers' shared copy in /vscode) in directories only the user and root can write, outside a project directory, its text VS Code's byte for byte: it runs \"$VSCODE_GIT_ASKPASS_NODE\" \"$VSCODE_GIT_ASKPASS_MAIN\" $VSCODE_GIT_ASKPASS_EXTRA_ARGS $*, with mktemp, cat and rm), or a root-owned ssh-askpass program (ssh-askpass, x11-ssh-askpass, gnome-ssh-askpass, ksshaskpass, lxqt-openssh-askpass, ssh-askpass-fullscreen), so named after its links: it shows a prompt and prints what is typed. On Windows VS Code's helper is the copy that it makes under the account's User/globalStorage, or the one of an unpacked archive, where only the account and administrators can write.",
		src: "vscode extensions/git/src/askpass.sh (a6272c9416), askpass.ts; MEASURED: VS Code 1.150.0's .deb and server-linux-x64 c1c08d4b ship the same askpass.sh (sha256 93817f42); CHECKED: Dev Containers 0.490.0 server folders; git-credential(1)"},
	{name: "VSCODE_GIT_ASKPASS_NODE", ok: func(c *runCtx, v string) bool { return c.vscodeAskpassNode(v) },
		why: "The program VS Code's helper runs, where GIT_ASKPASS is that helper and this is its own install's: the server's node, or the editor's own executable (code, code-insiders; on macOS its Helper (Plugin); on Windows a Code.exe outside a project directory).", src: "vscode askpass.ts (process.execPath); " + vsVSCode},
	{name: "VSCODE_GIT_ASKPASS_MAIN", ok: func(c *runCtx, v string) bool { return c.vscodeAskpassMain(v) },
		why: "The script VS Code's helper runs, where GIT_ASKPASS is that helper and this is askpass-main.js beside it.", src: "vscode askpassManager.ts; " + vsVSCode},
	{name: "VSCODE_GIT_ASKPASS_EXTRA_ARGS", ok: func(_ *runCtx, v string) bool { return v == "" || v == "--ms-enable-electron-run-as-node" },
		why: "Empty, as VS Code sets it (or the one flag older releases set).", src: "vscode askpass.ts; " + vsVSCode},
	{name: "VSCODE_GIT_IPC_HANDLE", why: vwEditor, src: vsVSCode},
	{name: "VSCODE_IPC_HOOK_CLI", why: vwEditor, src: vsVSCode},
	{name: "VSCODE_INJECTION", why: vwEditor, src: vsVSCode},
	{name: "VSCODE_PROFILE_INITIALIZED", why: vwEditor, src: vsVSCode},
	{name: "VSCODE_LOGIN_INITIALIZED", why: vwEditor, src: vsVSCode},
	{name: "VSCODE_PYTHON_AUTOACTIVATE_GUARD", why: vwEditor, src: vsVSCode},
	{name: "REMOTE_CONTAINERS", why: vwEditor, src: vsVSCode},
	{name: "REMOTE_CONTAINERS_IPC", why: vwEditor, src: vsVSCode},
	{name: "REMOTE_CONTAINERS_SOCKETS", why: vwEditor, src: vsVSCode},
	{name: "REMOTE_CONTAINERS_DISPLAY_SOCK", why: vwEditor, src: vsVSCode},
	{name: "APPLICATION_INSIGHTS_NO_DIAGNOSTIC_CHANNEL", why: "Telemetry only.", src: vsVSCode},
	{name: "PYTHONSTARTUP", why: "Python runs it only in an interactive session, never in python -m pip, a build backend or uv's interpreter query.", src: "CPython Modules/main.c pymain_run_startup; research/runtime-envs.md section 3"},
	{name: "PYDEVD_DISABLE_FILE_VALIDATION", why: "The Python debugger's own setting.", src: vsVSCode},
	{name: "CODESPACES", why: vwCI, src: vsNotRead},
	{name: "CODESPACE_NAME", why: vwCI, src: vsNotRead},
	{name: "CLOUDENV_ENVIRONMENT_ID", why: vwCI, src: vsNotRead},
	// Version managers' shell state (their selectors are envselect.go's).
	{name: "PYENV_SHELL", why: vwShellRC, src: "pyenv libexec/pyenv-init; " + vsNotRead},
	{name: "NODENV_SHELL", why: vwShellRC, src: "nodenv libexec/nodenv-init; " + vsNotRead},
	{name: "RBENV_SHELL", why: vwShellRC, src: "rbenv libexec/rbenv-init; " + vsNotRead},
	{name: "GOENV_SHELL", why: vwShellRC, src: "goenv libexec/goenv-init; " + vsInv},
	{name: "PYENV_VIRTUALENV_INIT", why: vwShellRC, src: "pyenv-virtualenv bin/pyenv-virtualenv-init; " + vsNotRead},
	{name: "MISE_SHELL", why: vwShellRC, src: "mise src/env.rs:17 (`mise activate` sets it for its hook; it picks no release); " + vsInv},
	{name: "NODENV_ROOT", why: "The nodenv shim exports its own, so the session's is not read by it.", src: vsInv},
	{name: "RBENV_ROOT", why: "The rbenv shim exports its own, so the session's is not read by it.", src: vsInv},
	{name: "GOENV_ROOT", why: "The goenv shim exports its own, so the session's is not read by it.", src: vsInv},
	{name: "NVM_DIR", why: "nvm's own home: nvm runs only from the shell's startup code; no covered tool reads it.", src: "nvm.sh; " + vsNotRead},
	{name: "NVM_BIN", why: vwShellRC, src: "nvm.sh; " + vsNotRead},
	{name: "NVM_INC", why: vwShellRC, src: "nvm.sh; " + vsNotRead},
	{name: "NVM_CD_FLAGS", why: vwShellRC, src: "nvm.sh; " + vsNotRead},
	{name: "NVM_SYMLINK_CURRENT", why: vwShellRC, src: "nvm.sh, devcontainers node feature; " + vsNotRead},
	{name: "NVM_RC_VERSION", why: vwShellRC, src: "nvm.sh; " + vsNotRead},
	{name: "FNM_*", why: "fnm's own settings: fnm runs only from the shell's hook, and the tools verify finds are the files of the node it linked.", src: "fnm src/commands/env.rs; " + vsNotRead},
	{name: "DIRENV_DIR", why: "direnv's own state: direnv runs only from the shell's hook; the variables an .envrc exports are judged one by one.", src: vsNotRead},
	{name: "DIRENV_FILE", why: "As DIRENV_DIR.", src: vsNotRead},
	{name: "DIRENV_DIFF", why: "As DIRENV_DIR.", src: vsNotRead},
	{name: "DIRENV_WATCHES", why: "As DIRENV_DIR.", src: vsNotRead},
	{name: "VIRTUAL_ENV_PROMPT", why: vwShellRC, src: vsInv},
	{name: "CONDA_EXE", why: vwShellRC + " (conda's own launcher)", src: "conda conda/activate.py; " + vsNotRead},
	{name: "_CONDA_EXE", why: vwShellRC, src: "conda conda/activate.py; " + vsNotRead},
	{name: "_CONDA_ROOT", why: vwShellRC, src: "conda conda/activate.py; " + vsInv},
	{name: "CONDA_PYTHON_EXE", why: vwShellRC + " (conda's own launcher)", src: "conda conda/activate.py; " + vsNotRead},
	{name: "CONDA_SHLVL", why: vwShellRC, src: "conda conda/activate.py; " + vsNotRead},
	{name: "CONDA_DEFAULT_ENV", why: vwShellRC + " (uv and Poetry use it only to name the environment CONDA_PREFIX gives)", src: "conda conda/activate.py; " + vsInv},
	{name: "CONDA_PROMPT_MODIFIER", why: vwShellRC, src: "conda conda/activate.py; " + vsNotRead},
}

// noSlash: a value with no "/", so a name, never a path.
func noSlash(_ *runCtx, v string) bool { return !strings.Contains(v, "/") }

// tzName: a time zone ID (or a POSIX rule), not a file path: no leading
// '/', none after the optional ':', and no ".." element.
func tzName(v string) bool {
	t := strings.TrimPrefix(v, ":")
	return v != "" && !strings.HasPrefix(t, "/") && !slices.Contains(strings.Split(t, "/"), "..")
}

// lessOptions: less's option letters, with no startup command ('+') and no
// file named ('=').
func lessOptions(v string) bool {
	for _, r := range v {
		if !(r == '-' || r == ' ' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') || strings.ContainsRune("koOtT", r) {
			return false
		}
	}
	return !strings.Contains(v, "--")
}

// rootFile reports whether v names a file only root can have written, all
// the way from "/" (trust.Root).
func (c *runCtx) rootFile(v string) bool {
	if c.opts.Resolver == nil || !absPath(v) || v != filepath.Clean(v) {
		return false
	}
	h, err := c.opts.Resolver.OpenFile(v, trust.Root())
	if err != nil {
		return false
	}
	h.Close()
	return true
}

// loginShell reports whether root's /etc/shells lists v.
func (c *runCtx) loginShell(v string) bool {
	b, ok := c.rootFileText("/etc/shells")
	if !ok {
		return false
	}
	for _, line := range strings.Split(b, "\n") {
		if strings.TrimSpace(line) == v {
			return true
		}
	}
	return false
}

// rootFileText reads a small file only root can have written.
func (c *runCtx) rootFileText(p string) (string, bool) {
	if c.opts.Resolver == nil {
		return "", false
	}
	b, err := probe.ReadSmallFile(c.opts.Resolver, trust.Root(), p, 64<<10)
	return string(b), err == nil
}

// lessFilter reports whether v, a less filter ("|prog %s", "||prog %s",
// "prog %s %s"), is as a whole a root-owned lesspipe or lesspipe.sh given
// n "%s" arguments and nothing else.
func (c *runCtx) lessFilter(v string, n int) bool {
	f := strings.Split(strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(v), "|-")), " ")
	if len(f) != n+1 || !slices.Contains([]string{"lesspipe", "lesspipe.sh"}, filepath.Base(f[0])) {
		return false
	}
	for _, a := range f[1:] {
		if a != "%s" {
			return false
		}
	}
	return c.rootFile(f[0])
}

// dbusSocket reports whether v, a D-Bus address list, names only unix
// sockets (unix:path= or unix:abstract=, with a guid at most).
func dbusSocket(v string) bool {
	for _, a := range strings.Split(v, ";") {
		rest, ok := strings.CutPrefix(a, "unix:")
		if !ok {
			return false
		}
		kv := strings.Split(rest, ",")
		if !strings.HasPrefix(kv[0], "path=") && !strings.HasPrefix(kv[0], "abstract=") {
			return false
		}
		for _, x := range kv[1:] {
			if !strings.HasPrefix(x, "guid=") {
				return false
			}
		}
	}
	return v != ""
}

// projectEntry reports whether p, a path list entry, is a project
// directory (decision 66).
func (c *runCtx) projectEntry(p string) bool {
	return !absPath(p) || hasDotDotEntry(p) || c.opts.Resolver != nil && c.projectDir(filepath.Clean(p))
}

// absList reports whether v is a ":"-separated list of absolute paths, none
// empty (an empty or relative entry names a place under the working
// directory).
func absList(v string) bool {
	for _, p := range strings.Split(v, ":") {
		if !absPath(p) {
			return false
		}
	}
	return v != ""
}

// xdgAtDefault reports whether v is the XDG name's own default under the
// home, spelled as a clean path.
func (c *runCtx) xdgAtDefault(name, v string) bool {
	def := c.xdgDefault(name)
	return def != "" && v == filepath.Clean(v) && v == def
}

// safeTempDir reports whether v is a temporary directory sch vouches for:
// /tmp (with a trailing "/" or not), macOS's per-login one, or one only the
// user and root can write (trust.PrivateDir).
func (c *runCtx) safeTempDir(v string) bool {
	if v == "" {
		return false
	}
	if goosWindows {
		return c.ownTemp(v)
	}
	if strings.TrimRight(v, "/") == "/tmp" || goosDarwin && launchdTemp(v) {
		return true
	}
	return c.privateDir(strings.TrimSuffix(v, "/"))
}

// privateDir reports whether v names a directory only the user and root can
// write, made by a root-side setup (trust.PrivateDir).
func (c *runCtx) privateDir(v string) bool {
	if c.opts.Resolver == nil || c.opts.EUID <= 0 || v != filepath.Clean(v) {
		return false
	}
	return c.opts.Resolver.PrivateDir(v, c.opts.EUID, c.opts.Policy)
}

// vouchFor returns the list's entry for name, or nil.
func vouchFor(name string) *vouch {
	// Match the exact exemption name in any ASCII case, as proxyEnvName
	// does. A scheme, prefix or suffix still needs its own check.
	if len(name) == len("NO_PROXY") && asciiUpper(name) == "NO_PROXY" {
		name = "NO_PROXY"
	}
	for i, e := range vouchedEnv {
		if goosWindows {
			e.name = asciiUpper(e.name) // as probe.UserEnv writes the names there
		}
		switch p, prefix := strings.CutSuffix(e.name, "*"); {
		case e.re != nil:
			if !e.re.MatchString(name) {
				continue
			}
		case prefix:
			if !strings.HasPrefix(name, p) || len(name) == len(p) {
				continue
			}
		case e.name != name:
			continue
		}
		return &vouchedEnv[i]
	}
	return nil
}

// vouchedAt reports whether the list vouches for name at value v.
func (c *runCtx) vouchedAt(name, v string) bool {
	if c.vouchedOnWindows(name, v) {
		return true
	}
	e := vouchFor(name)
	return e != nil && (e.ok == nil || e.ok(c, v))
}

// toolRows are the gate rows of each tool verify finds (checkedTools'
// keys): the rows an unvouched variable the tool may read makes WEAK.
var toolRows = map[string][]string{
	"npm":      npmRows,
	"yarn":     yarnRows,
	"pnpm":     pnpmRows,
	"bun":      bunRows,
	"python3":  pipRows,
	"uv":       uvRows,
	"poetry":   poetryRows,
	"go":       goRows,
	"composer": composerRows,
	"bundle":   bundlerRows,
	"cargo":    cargoRows,
	"deno":     denoRows,
}

// invFound maps an inventory's tool to the tools verify found that it is
// part of.
var invFound = map[string][]string{
	"npm": {"npm"}, "pnpm": {"pnpm"}, "yarn": {"yarn"}, "bun": {"bun"}, "pip": {"python3"}, "uv": {"uv"},
	"poetry": {"poetry"}, "go": {"go"}, "composer": {"composer"},
	"bundler": {"bundle"}, "rubygems": {"bundle"}, "ruby": {"bundle"},
	"cargo": {"cargo"}, "cargo-cooldown": {"cargo"}, "rustup": {"cargo"},
}

// runtimeTools are the found tools that run on the runtime reading name, by
// its prefix: node's NODE_ names (bun takes NODE_TLS_REJECT_UNAUTHORIZED
// and NODE_EXTRA_CA_CERTS too), Python's PYTHON names, Ruby's and
// RubyGems', and PHP's. A name under one is read by that runtime in every
// tool that runs on it, whatever the tool's own inventory says.
// ok is false where no runtime's prefix takes name.
func (c *runCtx) runtimeTools(name string) (tools []string, ok bool) {
	for _, r := range []struct {
		prefix string
		tools  []string
	}{
		{"NODE_", []string{"npm", "pnpm", "yarn", "bun"}},
		{"PYTHON", []string{"python3", "uv", "poetry"}},
		{"RUBY", []string{"bundle"}},
		{"GEM_", []string{"bundle"}},
		{"BUNDLER_", []string{"bundle"}},
		{"PHP", []string{"composer"}},
	} {
		if !strings.HasPrefix(name, r.prefix) {
			continue
		}
		ok = true
		for _, t := range r.tools {
			if c.readerFound(t) {
				tools = append(tools, t)
			}
		}
	}
	return tools, ok
}

// invHarmless: the classes that say a tool reading the name does nothing
// a gate, a source or the code run depends on.
func invHarmless(cl invClass) bool {
	return cl == invIrrelevant || cl == invAllow || cl == invFollowed || cl == invFileRef
}

// invRule is an inventory entry that names a variable by rule (<...>).
type invRule struct {
	re    *regexp.Regexp
	tool  string
	class invClass
}

var (
	invIdxOnce  sync.Once
	invIdxExact map[string][]invRule // by the setting key the tool compares
	invIdxRules []invRule
)

// invIndex uses the same comparison keys as the setting parsers (decision
// 52). For example, npm folds case and Go requires the exact spelling.
// Apply the same rule to the fixed parts of inventory patterns.
func invIndex() {
	invIdxExact = map[string][]invRule{}
	hole := regexp.MustCompile(`<[^<>]+>`)
	for _, inv := range envInventory {
		for _, e := range inv.entries {
			if e.class == invFileRef {
				continue
			}
			if !strings.Contains(e.name, "<") {
				k := envKey(e.name)
				invIdxExact[k] = append(invIdxExact[k], invRule{tool: inv.tool, class: e.class})
				continue
			}
			pattern := hole.ReplaceAllString(regexp.QuoteMeta(envKey(e.name)), ".+")
			// The generic proxy readers accept mixed-case suffixes.
			// Leave the spellings of exact inventory keys alone.
			if e.name == "<scheme>_proxy" || e.name == "<SCHEME>_PROXY" {
				pattern = "(?i:" + pattern + ")"
			}
			re, err := regexp.Compile("^" + pattern + "$")
			if err != nil {
				continue
			}
			invIdxRules = append(invIdxRules, invRule{re: re, tool: inv.tool, class: e.class})
		}
	}
}

// invReaders returns only readers for which the inventory says name
// can change a gate, a source or the code run. A match for metadata
// alone leaves the ordinary namespace rules in force.
func invReaders(name string) (tools []string) {
	invIdxOnce.Do(invIndex)
	add := func(r invRule) {
		if !invHarmless(r.class) && !slices.Contains(tools, r.tool) {
			tools = append(tools, r.tool)
		}
	}
	key := envKey(name)
	for _, r := range invIdxExact[key] {
		add(r)
	}
	// npm and Yarn fold these names. Other inventories (including Go)
	// use exact spellings. A suffix match alone can miss a folded reader.
	lower := asciiLower(name)
	switch lower {
	case "http_proxy", "https_proxy", "proxy":
		for _, r := range invIdxExact[envKey(lower)] {
			if r.tool == "npm" || r.tool == "yarn" {
				add(r)
			}
		}
	}
	for _, r := range invIdxRules {
		if r.re.MatchString(key) {
			add(r)
		}
	}
	sort.Strings(tools)
	return tools
}

// unvouched is one session variable sch does not vouch for, and the gate
// rows it can change.
type unvouched struct {
	name  string
	rows  []string // the found tools' gate rows it can change
	tools []string // those tools, for the row detail
	named bool     // another env row names it already
}

// The pip rows use the python3 tool key. Finding the interpreter alone
// does not make it a reader for those rows (checkPipAndPoetry).
func (c *runCtx) readerFound(tool string) bool {
	return c.checkedTools[tool] != "" && (tool != "python3" || c.pipVer != nil)
}

// foundTools returns the covered tools verify found, by checkedTools key.
func (c *runCtx) foundTools() []string {
	var out []string
	for t := range toolRows {
		if c.readerFound(t) {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// scopeOf returns the found tools that the session's name can change, and
// whether it is such a name at all: one that is not is only named
// (envscope.go has the rule).
func (c *runCtx) scopeOf(name string) ([]string, bool) {
	if f, ok := shellFunction(name); ok {
		tools := c.functionTools(f)
		return tools, len(tools) > 0
	}
	tools, ok := c.readersOf(name)
	wide, isWide := c.wide(name)
	for _, t := range wide {
		if !slices.Contains(tools, t) {
			tools = append(tools, t)
		}
	}
	sort.Strings(tools)
	return tools, ok || isWide
}

// readersOf is scopeOf for the tools that read the name themselves.
func (c *runCtx) readersOf(name string) ([]string, bool) {
	// Noncanonical spellings have a known family even where the tool's
	// regular parser would ignore their casing or separators.
	if envNonCanonical(name) >= 0 {
		return c.settingTools(asciiUpper(name))
	}
	if envKey(name) == "npm registry" {
		tools := c.registryReaders(c.env[name])
		// This spelling alone (MEASURED, 2.8.0 and 2.9.10), but Windows finds a name in any letters.
		if (name == "NPM_CONFIG_REGISTRY" || goosWindows && strings.EqualFold(name, "NPM_CONFIG_REGISTRY")) && c.readerFound("deno") {
			tools = append(tools, "deno")
			slices.Sort(tools)
		}
		return tools, true
	}
	readers := invReaders(name)
	// The default GitHub endpoints are vouched. A different endpoint
	// matters only where the tool uses it as a package or metadata source.
	switch name {
	case "GITHUB_API_URL":
		readers = []string{"bun"}
	case "GITHUB_SERVER_URL":
		readers = []string{"bun", "pnpm"}
	case "TMPDIR", "TMP", "TEMP":
		// node's compile cache is under it (tmpdirMoved); the other tools
		// make folders of their own there.
		readers = []string{"npm", "yarn"}
		if c.pnpmOnNode() {
			readers = append(readers, "pnpm")
		}
	}
	rt, isRT := c.runtimeTools(name)
	if len(readers) == 0 && !isRT {
		if tools, ok := c.settingTools(name); ok {
			return tools, true
		}
		if c.envNamed[name] {
			return c.foundTools(), true
		}
		return nil, false
	}
	var out []string
	add := func(t string) {
		if c.readerFound(t) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for _, t := range rt {
		add(t)
	}
	// Suffix rules can also match a new setting in a different
	// namespace. Include both sets of readers in that case.
	if strings.HasSuffix(name, "_PREBUILD") || proxyEnvName(name) {
		prefixTools, _ := c.settingTools(name)
		for _, t := range prefixTools {
			add(t)
		}
	}
	for _, r := range readers {
		for _, t := range invFound[r] {
			add(t)
		}
		if r == "corepack" {
			for _, t := range []string{"npm", "pnpm", "yarn"} {
				if c.readerFound(t) && corepackFound(c, t+" age gate") {
					add(t)
				}
			}
		}
		for _, m := range versionManagers {
			if m.name == r {
				for _, t := range c.shimTools(m, name) {
					add(t)
				}
			}
		}
	}
	sort.Strings(out)
	return out, true
}

// envVouched reports whether the session's variable k is vouched for: named
// by no row, and on the list at its value, or judged by a rule of verify's
// at its value where no other program the tools start reads it (wideEnv): a
// rule judges the name for its tool only.
func (c *runCtx) envVouched(k string) bool {
	if c.envNamed[k] {
		return false
	}
	_, wide := c.wide(k)
	return c.vouchedAt(k, c.env[k]) || c.envOK[k] && !wide
}

// checkUnvouchedEnv works out the session's unvouched variables (after the
// other env rows and the tools' own checks), and names on a WEAK row of its
// own those no other row names, with the tools they may change.
func (c *runCtx) checkUnvouchedEnv() {
	c.noteSwitchJudgements()
	c.unvouchedEnv = nil
	var other []string
	displayOnly := gitDisplayOnly(c.env)
	for k := range c.env {
		if c.envVouched(k) || displayOnly && gitConfigField(k) && !c.envNamed[k] || certificateName(k) && c.envNamed[k] {
			continue
		}
		// A switch it takes keeps the rows it turns off GAP
		// (gradeCodeSwitches); the other OK rows of the tools that may read
		// it are WEAK, as for any unvouched name.
		tools, setting := c.scopeOf(k)
		if !setting {
			other = append(other, k)
			continue
		}
		if len(tools) == 0 {
			continue
		}
		var rows []string
		for _, t := range tools {
			rows = append(rows, toolRows[t]...)
		}
		c.unvouchedEnv = append(c.unvouchedEnv, unvouched{name: k, rows: rows, tools: tools, named: c.envNamed[k]})
	}
	if len(other) > 0 {
		sort.Strings(other)
		c.report.add(StatusNA, EvidenceByDesign, "env other variables",
			envNameList(other)+": sch knows no way in which these change an install, so they lower no grade (names only)",
			rowMeta{skipTools: true})
	}
	sort.Slice(c.unvouchedEnv, func(i, j int) bool { return c.unvouchedEnv[i].name < c.unvouchedEnv[j].name })
	byTools := map[string][]string{}
	var keys []string
	for _, u := range c.unvouchedEnv {
		if u.named {
			continue
		}
		key := strings.Join(u.tools, ", ")
		if slices.Equal(u.tools, c.foundTools()) {
			key = "every tool found"
		}
		if _, ok := byTools[key]; !ok {
			keys = append(keys, key)
		}
		byTools[key] = append(byTools[key], u.name)
	}
	if len(keys) == 0 {
		return
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, key := range keys {
		parts[i] = fmt.Sprintf("%s (%s)", envNameList(byTools[key]), key)
	}
	// The names come first: the default table shows a detail's first 66
	// characters only (condenseDetail, INFO-5 of review 8).
	c.report.add(StatusWEAK, EvidenceFunctional, "env unvouched variables",
		strings.Join(parts, "; ")+": set by the caller environment, and they can make those tools run other code, read other settings or ask another server "+
			"(names only, values omitted; decision 63.1); the OK gate rows of those tools are WEAK while they are set",
		rowMeta{skipTools: true})
}

// gradeUnvouched turns each OK gate row an unvouched variable can change
// WEAK, naming the variables (after gradeCodeSwitches: a GAP stays GAP).
func (c *runCtx) gradeUnvouched() {
	for i, row := range c.report.Rows {
		if row.Status != StatusOK {
			continue
		}
		var names []string
		for _, u := range c.unvouchedEnv {
			if slices.Contains(u.rows, row.Protection) {
				names = append(names, u.name)
			}
		}
		if len(names) == 0 {
			continue
		}
		c.report.Rows[i].Status = StatusWEAK
		c.report.Rows[i].Detail = sanitizeText(fmt.Sprintf("caller environment sets %s, which sch does not vouch for (names only, values omitted; decision 63.1); the installed tool: %s",
			envNameList(names), row.Detail))
	}
}

// noteSwitchJudgements records, for each session variable a code switch
// reads, whether the switch takes it (named: its rows are GAP) or judges
// its value to change nothing.
func (c *runCtx) noteSwitchJudgements() {
	if c.envOK == nil {
		c.envOK = map[string]bool{}
	}
	if c.envNamed == nil {
		c.envNamed = map[string]bool{}
	}
	judged := map[string]bool{}
	for _, sw := range codeSwitches {
		for k := range c.env {
			if switchMatches(sw, k) || sw.loc != nil && slices.Contains(sw.vars, k) {
				judged[k] = true
			}
		}
		for _, k := range c.switchTaken(sw) {
			c.envNamed[k] = true
		}
	}
	for k := range judged {
		if !c.envNamed[k] {
			c.envOK[k] = true
		}
	}
}
