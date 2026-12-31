//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/projectscan"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// This opt-in gate launches only the command chosen by the caller. It never
// selects a command from the checkout or installs tools or wrappers.
func cmdProjectExec(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: sch exec --project [--extended] [--strict] -- COMMAND [ARG...]"
	sep := slices.Index(args, "--")
	flags := args
	if sep >= 0 {
		flags = args[:sep]
	}
	var project, extended, strict bool
	for _, flag := range flags {
		switch flag {
		case "--help", "-h":
			fmt.Fprintln(stdout, usage)
			return 0
		case "--project":
			project = true
		case "--extended":
			extended = true
		case "--strict":
			strict = true
		default:
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}
	if !project || sep < 1 || sep+1 >= len(args) || args[sep+1] == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if !projectscan.UserAllowed() {
		fmt.Fprintln(stderr, "sch exec: run as an ordinary account")
		return wrapper.ExitRefused
	}
	result := projectscan.Inspect(".", projectscan.Options{Extended: extended})
	if result.Files == 0 || len(result.Findings) > 0 || result.SkippedLinks > 0 {
		result.Print(stderr)
	}
	if result.ExitCode(strict) != 0 {
		fmt.Fprintln(stderr, "sch exec: project scan refused launch. Inspect findings before running this command.")
		return wrapper.ExitRefused
	}
	if err := launchProject(args[sep+1:]); err != nil {
		fmt.Fprintf(stderr, "sch exec: refused: %s\n", trust.Quote(err.Error()))
	}
	return wrapper.ExitRefused
}

func launchProject(args []string) error {
	uid := os.Geteuid()
	wd := probe.UserWorkDir()
	if wd == "" {
		return errors.New("cannot identify the current directory")
	}
	hs, err := homeOf(uid)
	if err != nil {
		return err
	}
	r, err := newResolver()
	if err != nil {
		return err
	}
	defer r.Close()
	pol, _ := trust.PrivateGroup(r, uid, os.Getegid())
	project := probe.NewProjectPaths(r, hs.dir, wd)
	session := probe.SessionEnv()
	dirs, _ := probe.FilterTrustedDirs(r, pol, probe.SafePathDirs(session["PATH"]))
	dirs = slices.DeleteFunc(dirs, project.Contains)
	if len(dirs) == 0 {
		return errors.New("no trusted, non-project PATH directories")
	}
	// Check the actual first choice. Silently running a different tool after
	// dropping a project-controlled PATH entry could change the user's command.
	command, err := exec.LookPath(args[0])
	if err != nil || !path.IsAbs(command) || path.Clean(command) != command ||
		project.Contains(path.Dir(command)) {
		return errors.New("choose an installed command outside the project")
	}
	handle, err := r.OpenExec(command, pol)
	if err != nil {
		return errors.New("cannot trust the executable or its directory. Check ownership, shared write access and mount policy")
	}
	defer handle.Close()
	if project.Contains(path.Dir(handle.Path())) {
		return errors.New("command resolves inside the project")
	}
	head, ok := commandHeader(handle)
	if !ok || !trustedInterpreters(r, pol, project, dirs, head) {
		return errors.New("cannot verify an interpreter outside the project")
	}
	env := make([]string, 0, len(session))
	for name, value := range session {
		if name != "PATH" {
			env = append(env, name+"="+value)
		}
	}
	env = append(env, "PATH="+strings.Join(dirs, ":"))
	return syscall.Exec(launchPath(handle, head), append([]string{command}, args[1:]...), env)
}

// The kernel and env can select other programs independently of the first
// executable. Inspect the trusted handle, then check every interpreter in
// the chain. Never silently substitute a different PATH interpreter.
func commandHeader(h *trust.Handle) (string, bool) {
	var b [256]byte
	n, err := h.File().ReadAt(b[:], 0)
	return string(b[:n]), n > 0 && (err == nil || err == io.EOF)
}

func trustedInterpreters(r *trust.Resolver, pol trust.Policy, project *probe.ProjectPaths, dirs []string, head string) bool {
	read := func(file string) (string, bool) {
		h, err := r.OpenExec(file, pol)
		if err != nil {
			return "", false
		}
		defer h.Close()
		if project.Contains(path.Dir(h.Path())) {
			return "", false
		}
		return commandHeader(h)
	}
	for depth := 0; depth < 8; depth++ {
		name, ok := project.Interpreter(head, read)
		if !ok {
			return false
		}
		if name == "" {
			return true
		}
		original, err := exec.LookPath(name)
		if err != nil || !path.IsAbs(original) || project.Contains(path.Dir(original)) {
			return false
		}
		// Filtering removes entries but never changes their order. The first
		// executable must still be in the filtered PATH.
		if !slices.Contains(dirs, path.Dir(original)) {
			return false
		}
		head, ok = read(original)
		if !ok {
			return false
		}
	}
	return false
}
