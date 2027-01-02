//go:build linux || darwin || windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/echennells/supply-chain-hardening/internal/projectscan"
)

// repeated is an option that can be given more than once.
type repeated []string

func (r *repeated) String() string     { return "" }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

// unreadFiles collects paths as the report writes them. The project as a whole
// cannot be accepted.
type unreadFiles []string

func (u *unreadFiles) String() string { return strings.Join(*u, ",") }
func (u *unreadFiles) Set(v string) error {
	name := path.Clean(filepath.ToSlash(v))
	if v == "" || name == "." || path.IsAbs(name) {
		return errors.New("expected the path of one file in the report")
	}
	*u = append(*u, name)
	return nil
}

func cmdScan(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	// flag.Parse can echo arbitrary input. Keep URLs and private data out of errors.
	fs.SetOutput(io.Discard)
	var opt projectscan.Options
	fs.BoolVar(&opt.Extended, "extended", false, "review additional build, workspace and agent settings")
	fs.StringVar(&opt.Remote, "remote", "", "scan the default tip of an explicitly chosen HTTPS Git URL")
	fs.StringVar(&opt.Baseline, "baseline", "", "compare with a reviewed, full local commit ID")
	fs.BoolVar(&opt.Branches, "all-branches", false, "include all locally known tips, or all advertised branches with --remote")
	fs.Var((*unreadFiles)(&opt.AcceptUnread), "accept-unread", "accept that this `file` of the report stays unread (repeatable)")
	var exclude repeated
	fs.Var(&exclude, "exclude", "leave out this file or folder of the project, for example broken test data (repeatable)")
	auth := fs.Bool("auth-stdin", false, "read username:token from standard input for this HTTPS remote only")
	strict := fs.Bool("strict", false, "fail on review items as well as high findings")
	asJSON := fs.Bool("json", false, "emit a machine-readable report")
	const usage = "usage: sch scan [--extended] [--all-branches] [--strict] [--json] [--exclude PATH]... [--accept-unread FILE]... [--remote URL [--auth-stdin] | [--baseline COMMIT] [DIR]]"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stdout, usage)
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			fmt.Fprintln(stdout, "Git modes require Linux, WSL or macOS. Exit 0 may include reviews, 1 means findings, 2 means incomplete or invalid input.")
			return 0
		}
		fmt.Fprintln(stderr, usage)
		return 2
	}
	invalid := false
	for _, v := range exclude {
		name := path.Clean(filepath.ToSlash(v))
		invalid = invalid || v == "" || name == "." || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../")
		opt.Exclude = append(opt.Exclude, name)
	}
	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "baseline" && opt.Baseline == "") || (f.Name == "remote" && opt.Remote == "") {
			invalid = true
		}
	})
	if invalid || fs.NArg() > 1 || (*auth && opt.Remote == "") || (opt.Remote != "" && (fs.NArg() != 0 || opt.Baseline != "")) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if !projectscan.UserAllowed() {
		fmt.Fprintln(stderr, "sch scan: run as an ordinary account")
		return 2
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Args()[0]
	}
	if *auth {
		opt.RemoteAuth = stdin
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second Ctrl-C ends the program at once
	rep := projectscan.InspectContext(ctx, dir, opt)
	if *asJSON {
		if err := json.NewEncoder(stdout).Encode(rep); err != nil {
			return 2
		}
	} else {
		rep.Print(stdout)
	}
	return rep.ExitCode(*strict)
}
