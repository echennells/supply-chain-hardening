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
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	sep := slices.Index(args, "--")
	if sep < 1 || sep+1 >= len(args) || args[sep+1] == "" || args[0] != "--project" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var extended, strict bool
	for _, flag := range args[1:sep] {
		switch flag {
		case "--extended":
			extended = true
		case "--strict":
			strict = true
		default:
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}
	if os.Geteuid() == 0 || os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		fmt.Fprintln(stderr, "sch exec: run as an ordinary account")
		return wrapper.ExitRefused
	}
	result := projectscan.Inspect(".", projectscan.Options{Extended: extended})
	if result.Files == 0 || len(result.Findings) > 0 {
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
	handle, err := r.OpenFile(command, pol)
	if err != nil {
		return errors.New("cannot establish trust in the selected command")
	}
	defer handle.Close()
	if !handle.Info().IsRegular() || !handle.Executable() || project.Contains(path.Dir(handle.Path())) {
		return errors.New("command must resolve to an executable outside the project")
	}
	env := make([]string, 0, len(session))
	for name, value := range session {
		if name != "PATH" {
			env = append(env, name+"="+value)
		}
	}
	env = append(env, "PATH="+strings.Join(dirs, ":"))
	return syscall.Exec(command, append([]string{command}, args[1:]...), env)
}
