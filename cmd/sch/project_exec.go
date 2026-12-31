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
	"golang.org/x/sys/unix"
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
	result, recheck := projectscan.InspectForLaunch(extended)
	if result.Files == 0 || len(result.Findings) > 0 || result.SkippedLinks > 0 {
		result.Print(stderr)
	}
	if result.ExitCode(strict) != 0 {
		fmt.Fprintln(stderr, "sch exec: project scan refused launch. Inspect findings before running this command.")
		return wrapper.ExitRefused
	}
	if err := launchProject(args[sep+1:], recheck); err != nil {
		fmt.Fprintf(stderr, "sch exec: refused: %s\n", trust.Quote(err.Error()))
	}
	return wrapper.ExitRefused
}

func launchProject(args []string, recheck func() bool) error {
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
	session := probe.SessionEnv()
	search := probe.SafePathDirs(session["PATH"])
	env := make([]string, 0, len(session))
	for name, value := range session {
		if name != "PATH" {
			env = append(env, name+"="+value)
		}
	}

	// Resolve twice, with the final checkout walk in between. Rebuild the
	// project-path cache too. No project or interpreter descriptor is passed
	// to children. Linux still executes native programs by the checked fd.
	var first []launchIdentity
	var firstDirs []string
	for {
		project := probe.NewProjectPaths(r, hs.dir, wd)
		dirs, _ := probe.FilterTrustedDirs(r, pol, search)
		dirs = slices.DeleteFunc(dirs, project.Contains)
		if len(dirs) == 0 {
			return errors.New("no trusted, non-project PATH directories")
		}
		// Do not silently substitute a different executable after filtering.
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
		var chain []launchIdentity
		head, ok := commandHeader(handle, command, &chain)
		if !ok || !trustedInterpreters(r, pol, project, dirs, head, &chain) {
			return errors.New("cannot verify an interpreter outside the project")
		}
		if first == nil {
			first, firstDirs = chain, dirs
			env = append(env, "PATH="+strings.Join(dirs, ":"))
			if !recheck() {
				return errors.New("project files changed or could not be rechecked. Review the checkout and try again")
			}
			continue
		}
		if !slices.Equal(first, chain) || !slices.Equal(firstDirs, dirs) {
			return errors.New("command, interpreter or PATH changed during the project check")
		}
		return syscall.Exec(launchPath(handle, head), append([]string{command}, args[1:]...), env)
	}
}

// Keep the original lookup name as well as the resolved target. A new
// PATH winner, symlink change or replaced interpreter must fail even if
// each version could independently pass the trust policy.
type launchIdentity struct {
	name, resolved, header string
	info                   trust.Info
	changed, modified      unix.Timespec
}

// The kernel and env can select other programs independently of the first
// executable. Inspect the trusted handle, then check every interpreter in
// the chain. Never silently substitute a different PATH interpreter.
func commandHeader(h *trust.Handle, name string, chain *[]launchIdentity) (string, bool) {
	var before, after unix.Stat_t
	if unix.Fstat(h.Fd(), &before) != nil || trust.StatInfo(&before) != h.Info() {
		return "", false
	}
	var b [256]byte
	n, err := h.File().ReadAt(b[:], 0)
	if n == 0 || (err != nil && err != io.EOF) || unix.Fstat(h.Fd(), &after) != nil ||
		trust.StatInfo(&after) != h.Info() || before.Ctim != after.Ctim || before.Mtim != after.Mtim {
		return "", false
	}
	head := string(b[:n])
	*chain = append(*chain, launchIdentity{name, h.Path(), head, h.Info(), after.Ctim, after.Mtim})
	return head, true
}

func trustedInterpreters(r *trust.Resolver, pol trust.Policy, project *probe.ProjectPaths, dirs []string, head string, chain *[]launchIdentity) bool {
	read := func(file string) (string, bool) {
		h, err := r.OpenExec(file, pol)
		if err != nil {
			return "", false
		}
		defer h.Close()
		if project.Contains(path.Dir(h.Path())) {
			return "", false
		}
		return commandHeader(h, file, chain)
	}
	for depth := 0; depth < 8; depth++ {
		name, ok := project.LaunchInterpreter(head, read)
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
