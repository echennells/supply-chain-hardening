//go:build linux || darwin || windows

package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// Give a non-login agent and its descendants the same PATH as an interactive
// user. No shell evaluation, startup file changes or privileged execution.
func cmdExec(args []string, stderr io.Writer) int {
	if len(args) < 2 || args[0] != "--" || args[1] == "" {
		fmt.Fprintln(stderr, "usage: sch exec -- COMMAND [ARG...]")
		return 2
	}
	if err := execWithWrappers(args[1:], stderr); err != nil {
		fmt.Fprintln(stderr, "sch exec: refused: "+trust.Quote(err.Error()))
	}
	return wrapper.ExitRefused
}

func execWithWrappers(args []string, stderr io.Writer) error {
	if onWindows {
		return errors.New("there are no wrappers on Windows")
	}
	uid := unix.Geteuid()
	if uid == 0 {
		return errors.New("run sch exec as the agent account, never as root")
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
	pol, _ := trust.PrivateGroup(r, uid, unix.Getegid())
	env := probe.UserEnv()
	path, notes, err := verify.WrapperPath(verify.Options{
		Resolver: r, Policy: pol, EUID: uid, Home: hs.dir,
		WorkDir: probe.UserWorkDir(), Env: env,
	})
	if err != nil {
		return err
	}
	for _, n := range notes {
		fmt.Fprintln(stderr, "sch exec: "+n)
	}
	env["PATH"] = path
	return wrapper.Exec(r, pol, hs.dir, env, args)
}
