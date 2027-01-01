package wrapper

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
)

// Find the command without parsing the program's own arguments. In particular
// never treat the operand of --cwd or --color as the subcommand.
func command(name string, args []string) (int, string) {
	values := map[string]string{
		"bun":      "--cwd --config -c --env-file --preload -r --bunfig",
		"cargo":    "--color --explain -C --config -Z",
		"deno":     "--config -c --import-map --lock --cert --log-level -L --v8-flags --seed",
		"composer": "-d --working-dir",
		"npm":      "--registry --prefix -C --userconfig --globalconfig --cache --workspace -w --loglevel --location --omit --include --before --node-options --script-shell --depth --tag --otp --auth-type --ca --cafile --cert --key --proxy --https-proxy --noproxy",
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if name == "cargo" && strings.HasPrefix(arg, "+") {
			continue
		}
		if slices.Contains(strings.Fields(values[name]), arg) {
			i++
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			return i, arg
		}
	}
	return -1, ""
}

func insert(args []string, at int, flag string) []string {
	return slices.Insert(slices.Clone(args), at, flag)
}

// Return the exact argv tail and whether to place the Socket Firewall in
// front of the tool. Never interpolate arguments into shell source.
func (p Policy) arguments(name string, args []string, at place) ([]string, bool, error) {
	i, cmd := command(name, args)
	intel := p.Intel == "sfw"
	switch name {
	case "bun":
		switch cmd {
		case "install", "i", "add", "a", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "link", "unlink", "pm", "outdated", "why", "audit", "publish", "patch", "patch-commit", "init", "create":
			return args, false, nil
		case "x":
			at.bunTool(args[i+1:])
			return insert(args, i+1, "--no-install"), false, nil
		}
		// Bun reads the bunfig.toml of the folder after the flags, and auto under
		// [install] there switched --no-install off again. With -c=, which stands for
		// the same file, it reads it first, and the flag holds (MEASURED, Bun 1.0.0 to
		// 1.5.0). A plain -c made 1.5.0 print its help for "bun --cwd DIR run dev".
		// Keep equal to the wrapper in action/harden.sh.
		return slices.Concat([]string{"--no-install", "-c="}, args), false, nil
	case "bunx":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
			return args, false, nil
		}
		at.bunTool(args)
		return insert(args, 0, "--no-install"), false, nil
	case "composer":
		return p.composerArgs(args, i, cmd, at)
	case "deno":
		hours := max(p.Hours, at.npmrcDays*24)
		switch cmd {
		case "x":
			if p.Deno == "" {
				return nil, false, errors.New("sch does not know the version of this Deno, and before 2.8.3 it cannot leave out install scripts for x")
			}
			if before(p.Deno, denoAll) {
				return nil, false, errors.New("Deno " + p.Deno + " cannot leave out install scripts for x")
			}
			return p.denoArgs(args, i, cmd, hours)
		case "run", "cache", "install", "i", "test", "compile", "eval", "bench":
			if oldDeno(p.Deno, denoAge) {
				return args, false, nil
			}
			return p.denoArgs(args, i, cmd, hours)
		case "info", "check", "serve", "watch", "repl", "outdated", "update":
			if oldDeno(p.Deno, denoAll) {
				return args, false, nil
			}
			return p.denoArgs(args, i, cmd, hours)
		}
		// Shorthand for "deno run". Its flags precede the script.
		if strings.ContainsAny(cmd, "./:") && !oldDeno(p.Deno, denoAge) {
			return p.denoArgs(args, -1, "run", hours)
		}
	case "cargo":
		switch cmd {
		case "build", "b", "check", "c", "test", "t", "run", "r", "bench", "doc", "d", "rustc", "rustdoc", "tree", "fetch", "package", "publish", "clippy", "fix", "install":
			if cmd == "install" && len(args) == i+2 && args[i+1] == "--list" {
				return args, false, nil
			}
			for _, arg := range args[i+1:] {
				if arg == "--" {
					break
				}
				if arg == "--locked" || arg == "--frozen" || arg == "--offline" {
					return args, intel, nil
				}
			}
			// A crate from the registry brings its own lock file. Elsewhere the
			// flag stops a project that has none, such as a new one.
			if cmd != "install" {
				locked, stale := at.cargoLock(args)
				if !locked {
					return args, intel, nil
				}
				if stale {
					at.say("this wrapper adds --locked because the project has a Cargo.lock, and Cargo.toml is newer than that. If Cargo stops because of the flag, record the change with: cargo update --workspace")
				}
			}
			return insert(args, i+1, "--locked"), intel, nil
		case "update", "add", "remove", "rm", "generate-lockfile", "vendor", "search", "info":
			return args, intel, nil
		}
	case "npm":
		switch cmd {
		case "config", "get", "set", "help", "version", "list", "ls", "root", "prefix", "run", "run-script", "test", "start", "stop", "restart":
			return args, false, nil
		}
		if len(args) == 0 || (len(args) == 1 && slices.Contains([]string{"--version", "-v", "--help", "-h"}, args[0])) {
			return args, false, nil
		}
		return args, intel, nil
	default:
		return nil, false, errors.New("this tool has no v3 wrapper")
	}
	return args, false, nil
}

// --no-scripts makes a named script end well without running, so a script that
// the person calls by its name goes without it. Which it is depends on the
// project: Composer runs a script "req" for "composer req". The rules are those
// of action/harden.sh.
func (p Policy) composerArgs(args []string, i int, cmd string, at place) ([]string, bool, error) {
	builtin, several := composerBuiltin(cmd)
	_, exact := composerBuiltins[cmd]
	defined := ""
	if i >= 0 {
		project := at.composerProject(args)
		defined = composerScript(project, cmd)
		// Composer itself ends well here and does not say who left them out.
		switch {
		case defined == "alias", defined != "" && !exact, slices.Contains(args, "--help"), slices.Contains(args, "-h"):
			// A script of the project, a name that is refused below, or help.
		case builtin == "create-project":
			at.say("this wrapper leaves out plugins and automatic scripts. A new project that is built by them stays unfinished, such as one of Symfony or Laravel. What to do then is in docs/v3/wrappers.md of sch")
		case slices.Contains([]string{"install", "update", "require"}, builtin) && !slices.Contains(args, "--no-plugins") && composerWantsPlugins(project):
			at.say("this project allows plugins of Composer, and this wrapper leaves them out. Files that they write can be missing, such as vendor/autoload_runtime.php of Symfony. See docs/v3/wrappers.md of sch")
		}
	}
	switch {
	case defined == "alias" && exact, defined != "" && !exact && (builtin != "" || several):
		return nil, false, errComposerName
	case i >= 0 && builtin == "" && !several, builtin == "run-script":
		// A script of the project, or nothing that Composer knows.
	case !before(p.Composer, composerAll):
		return append([]string{"--no-plugins", "--no-scripts"}, args...), false, nil
	case slices.Contains([]string{"install", "update", "require", "remove", "dump-autoload", "create-project", "reinstall"}, builtin):
		args = insert(args, i+1, "--no-scripts")
	}
	return append([]string{"--no-plugins"}, args...), false, nil
}

// Only inspect the option prefix. A flag belonging to the executed program
// must never satisfy Deno's waiting period or suppress the script block.
func (p Policy) denoArgs(args []string, i int, cmd string, hours int) ([]string, bool, error) {
	const age = "--minimum-dependency-age"
	haveWait, haveIgnore := false, false
	for j := i + 1; j < len(args); j++ {
		a := args[j]
		if a == "--" || !strings.HasPrefix(a, "-") {
			break
		}
		key, value, equals := strings.Cut(a, "=")
		switch key {
		case age:
			if !equals && j+1 < len(args) {
				j++
				value = args[j]
			}
			n, err := strconv.Atoi(value)
			if strings.HasPrefix(value, "P") && strings.HasSuffix(value, "D") {
				n, err = strconv.Atoi(value[1 : len(value)-1])
				if err == nil && n >= policy.NpmMinReleaseAgeDays(p.Hours) {
					haveWait = true
					continue
				}
			} else if err == nil && n >= p.Hours*60 {
				haveWait = true
				continue
			}
			return nil, false, errors.New("specify a Deno wait in minutes or PnD days at least as long as the wrapper policy")
		case "--ignore-scripts":
			if cmd == "x" && equals {
				return nil, false, errors.New("deno x needs unscoped --ignore-scripts")
			}
			haveIgnore = true
		case "--allow-scripts":
			if cmd == "x" {
				return nil, false, errors.New("deno x install scripts are disabled")
			}
		}
	}
	if !haveWait {
		args = insert(args, i+1, age+"="+policy.DenoMinimumDependencyAge(hours))
	}
	if cmd == "x" && !haveIgnore {
		args = insert(args, i+1, "--ignore-scripts")
	}
	return args, false, nil
}
