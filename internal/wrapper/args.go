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
func (p Policy) arguments(name string, args []string) ([]string, bool, error) {
	i, cmd := command(name, args)
	intel := p.Intel == "sfw"
	switch name {
	case "bun":
		switch cmd {
		case "install", "i", "add", "a", "remove", "rm", "uninstall", "un", "update", "up", "upgrade", "link", "unlink", "pm", "outdated", "why", "audit", "publish", "patch", "patch-commit", "init", "create":
			return args, false, nil
		case "x":
			return insert(args, i+1, "--no-install"), false, nil
		}
		return insert(args, 0, "--no-install"), false, nil
	case "bunx":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
			return args, false, nil
		}
		return insert(args, 0, "--no-install"), false, nil
	case "composer":
		return composerArgs(args, i, cmd)
	case "deno":
		switch cmd {
		case "x", "run", "cache", "install", "test", "compile", "eval", "bench",
			"info", "check", "serve", "watch", "repl", "outdated", "update":
			return denoArgs(args, i, cmd, p.Hours)
		}
		// Shorthand for "deno run". Its flags precede the script.
		if strings.ContainsAny(cmd, "./:") {
			return denoArgs(args, -1, "run", p.Hours)
		}
	case "cargo":
		switch cmd {
		case "build", "b", "check", "c", "test", "t", "run", "r", "bench", "doc", "d", "rustc", "rustdoc", "tree", "fetch", "package", "publish", "clippy", "install":
			if cmd == "install" && len(args) == i+2 && args[i+1] == "--list" {
				return args, false, nil
			}
			for _, arg := range args[i+1:] {
				if arg == "--" {
					break
				}
				if arg == "--locked" || arg == "--frozen" {
					return args, intel, nil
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

// --no-scripts makes a named script silently succeed without running.
// Route explicit names through run-script. Never turn an abbreviation
// for a built-in (e.g. "req") into a project script.
func composerArgs(args []string, i int, cmd string) ([]string, bool, error) {
	const builtins = "_complete about archive audit browse bump cc check-platform-reqs clear-cache clearcache completion config create-project depends diagnose dump-autoload dumpautoload exec fund global help home i info init install licenses list outdated policy prohibits r reinstall remove repo repository require rm run run-script search self-update selfupdate show status suggests u uninstall update upgrade validate why why-not"
	flags := []string{"--no-plugins"}
	if cmd != "run" && cmd != "run-script" {
		names := strings.Fields(builtins)
		if i < 0 || slices.Contains(names, cmd) {
			flags = append(flags, "--no-scripts")
		} else {
			for _, name := range names {
				if strings.HasPrefix(name, cmd) {
					return nil, false, errors.New("ambiguous Composer command; spell out the built-in or use composer run-script NAME")
				}
			}
			args = insert(args, i, "run-script")
		}
	}
	return append(flags, args...), false, nil
}

// Only inspect the option prefix. A flag belonging to the executed program
// must never satisfy Deno's waiting period or suppress the script block.
func denoArgs(args []string, i int, cmd string, hours int) ([]string, bool, error) {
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
				if err == nil && n >= policy.NpmMinReleaseAgeDays(hours) {
					haveWait = true
					continue
				}
			} else if err == nil && n >= hours*60 {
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
