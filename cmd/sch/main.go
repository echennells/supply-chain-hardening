//go:build linux || darwin

// Command sch is supply-chain-hardening v3: one static binary. Under its own
// name it is the CLI (version, preflight, apply); under a wrapped tool's name
// (argv[0]) it is that tool's wrapper.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/runas"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args, os.Stdin, os.Stdout, os.Stderr))
}

// Hooks a test may replace: where root's trust walk starts, and how user steps run.
var (
	newResolver = trust.System
	runUser     = plan.SystemRunUser
)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// argv[0] first: a wrapper never reaches the CLI or the internal subcommands.
	if len(args) > 0 {
		if name, ok := wrapper.Name(args[0]); ok {
			return wrapper.Run(name, args[1:], stderr)
		}
	}
	if code, ok := runas.Main(args, plan.Handlers(), stdin, stdout, stderr); ok {
		return code
	}
	if len(args) < 2 {
		usage(stderr)
		return 2
	}
	switch args[1] {
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return 0
	case "preflight":
		return cmdPreflight(args[2:], stdout, stderr)
	case "apply":
		return cmdApply(args[2:], stdin, stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	}
	fmt.Fprintf(stderr, "sch: unknown command %s\n", trust.Quote(args[1]))
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: sch <command>

  version                          print the version
  preflight                        print the plan (a built-in demo plan in this milestone); writes nothing
  apply --plan <file|-> [--dry-run] apply a plan; --dry-run checks every step and changes nothing
`)
}

func versionLine() string {
	s := "sch " + version + " (" + runtime.Version() + ", " + runtime.GOOS + "/" + runtime.GOARCH
	if bi, ok := debug.ReadBuildInfo(); ok {
		var rev, dirty string
		for _, kv := range bi.Settings {
			switch kv.Key {
			case "vcs.revision":
				rev = kv.Value
			case "vcs.modified":
				if kv.Value == "true" {
					dirty = "+dirty"
				}
			}
		}
		if rev != "" {
			s += ", " + rev + dirty
		}
	}
	return s + ")"
}

func cmdPreflight(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "sch preflight: takes no arguments in this milestone")
		return 2
	}
	p, err := demoPlan(os.Geteuid(), os.Getegid())
	if err != nil {
		fmt.Fprintln(stderr, "sch preflight: "+err.Error())
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(p); err != nil {
		return 1
	}
	return 0
}

// demoPlan is preflight's plan until the config writers exist: one root file
// that sets nothing, and for a non-root caller a demo file in their own home
// (from the account database, not $HOME).
func demoPlan(uid, gid int) (*plan.Plan, error) {
	content := "# supply-chain-hardening v3 (core milestone): demo plan. This file sets nothing.\n"
	p := &plan.Plan{Schema: plan.Schema, Steps: []plan.Step{{
		Op: plan.WriteFile, Dest: "/etc/profile.d/supply-chain-hardening.sh", Content: &content,
		Owner: &plan.Owner{UID: 0, GID: 0}, Mode: "0644",
		Reason: "demo: the env layer for every login shell (sets nothing yet)",
	}}}
	if uid == 0 {
		return p, nil
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, fmt.Errorf("no account for uid %d: %v", uid, err)
	}
	if plan.CheckPath(u.HomeDir) != nil {
		return nil, fmt.Errorf("uid %d: home %s is not a clean absolute path", uid, trust.Quote(u.HomeDir))
	}
	own := &plan.Owner{UID: uid, GID: gid}
	cfg := filepath.Join(u.HomeDir, ".config")
	dir := filepath.Join(cfg, "supply-chain-hardening")
	note := "supply-chain-hardening v3 core milestone: written by your own account, not by root.\n"
	p.Steps = append(p.Steps,
		plan.Step{Op: plan.EnsureDir, Dest: cfg, Owner: own, Mode: "0755", Reason: "demo: your config directory"},
		plan.Step{Op: plan.EnsureDir, Dest: dir, Owner: own, Mode: "0700", Reason: "demo: this project's per-user directory"},
		plan.Step{Op: plan.WriteFile, Dest: filepath.Join(dir, "demo.txt"), Content: &note, Owner: own, Mode: "0600",
			Reason: "demo: a file written as you"},
	)
	return p, nil
}

func cmdApply(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	planPath := fs.String("plan", "", "the plan file, or - for stdin")
	dryRun := fs.Bool("dry-run", false, "check every step and change nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *planPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: sch apply --plan <file|-> [--dry-run]")
		return 2
	}
	var in io.Reader = stdin
	if *planPath != "-" {
		f, err := os.Open(*planPath)
		if err != nil {
			fmt.Fprintln(stderr, "sch apply: the plan cannot be opened")
			return 2
		}
		defer f.Close()
		in = f
	}
	p, err := plan.Parse(in)
	if err != nil {
		fmt.Fprintln(stderr, "sch apply: "+err.Error())
		return 2
	}
	r, err := newResolver()
	if err != nil {
		fmt.Fprintln(stderr, "sch apply: "+err.Error())
		return 1
	}
	defer r.Close()
	ex := &plan.Executor{
		Resolver: r,
		Allow:    plan.DefaultAllowlist(),
		DryRun:   *dryRun,
		EUID:     os.Geteuid(),
		EGID:     os.Getegid(),
	}
	if ex.EUID == 0 {
		ex.RunUser = onlyInvoker(runUser(*dryRun), os.Getenv("SUDO_UID"))
	}
	results := ex.Apply(p)
	plan.Print(stdout, results)
	if plan.AnyRefused(results) {
		return 1
	}
	return 0
}

// onlyInvoker limits root's user steps to the account that ran sudo. A plan
// can name any uid, and root can become any uid: without this, an account
// allowed to run only "sudo sch apply" could write files as any other account.
// SUDO_UID only narrows what root does here (sudo sets it; a caller can change
// it only where sudoers grants SETENV); it never chooses a binary or a path.
// Without it (root not started by sudo) no user step runs.
func onlyInvoker(run func(int, []plan.Step) ([]plan.Result, error), sudoUID string) func(int, []plan.Step) ([]plan.Result, error) {
	invoker, err := strconv.Atoi(sudoUID)
	return func(uid int, steps []plan.Step) ([]plan.Result, error) {
		switch {
		case sudoUID == "" || err != nil || invoker <= 0:
			return nil, errors.New("root applies a user's steps only for the account that ran sudo, and SUDO_UID names none")
		case uid != invoker:
			return nil, fmt.Errorf("a step for uid %d, but sudo was run by uid %d; root applies user steps only for that account", uid, invoker)
		}
		return run(uid, steps)
	}
}
