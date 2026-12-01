//go:build linux || darwin

// Command sch is supply-chain-hardening v3: one static binary. Under its own
// name it is the CLI; under a wrapped tool's name (argv[0]) it is that tool's
// wrapper; under any other name it refuses.
//
//   - sch apply runs as the person being hardened (decision 1). It writes their
//     own files itself, then asks sudo for the root half: sudo sch root-apply,
//     with a few typed options on stdin.
//   - sch root-apply is the root half. It reads only those options (stdin, never
//     a path: decision 7), computes its own steps from templates compiled into
//     sch, and applies the allowlisted ones (H1).
//   - sch preflight runs both halves as a dry run and writes nothing.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/proc"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

// wrappersReady: the wrappers' tool logic is step 4. Until then root-apply
// refuses to install them on a host (tests exercise the mechanism directly).
const wrappersReady = false

// sudoPath is the only sudo sch apply runs, after the trust walk judged it.
var sudoPath = "/usr/bin/sudo"

// installedSch are the places a root-trusted sch is looked for when the
// running one is not root-trusted (decision 8).
var installedSch = []string{"/usr/local/bin/sch", "/usr/bin/sch", "/usr/local/libexec/supply-chain-hardening/sch"}

// sudoEnv is the whole environment sch apply gives sudo (I-b): nothing of the
// person's reaches the root half, not even what the Go runtime reads.
var sudoEnv = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}

func main() {
	os.Exit(mainWith(os.Args, os.Stdin, os.Stdout, os.Stderr))
}

// mainWith is main: first, nothing this process inherited may reach a child
// it starts (M2), then the command.
func mainWith(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if err := proc.SanitizeFDs(); err != nil {
		fmt.Fprintln(stderr, "sch: inherited descriptors cannot be closed on exec: "+err.Error())
		return 1
	}
	return run(args, stdin, stdout, stderr)
}

// Hooks a test may replace.
var (
	newResolver = trust.System // where every trust walk starts
	selfExe     = root.SelfExe // the running sch, trusted for root
	selfPath    = os.Executable
	homeOf      = passwdHome // an account's home, from the account database
	// runRootHelper runs the root half as root for a non-root sch apply.
	runRootHelper = sudoRootApply
)

// sch names: "sch" or a release file name such as sch-linux-amd64.
var schName = regexp.MustCompile(`^sch([-_.][A-Za-z0-9._-]+)?$`)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	argv0 := "sch"
	if len(args) > 0 {
		argv0 = args[0]
	}
	if name, ok := wrapper.Name(argv0); ok {
		return wrapper.Run(name, args[1:], stderr)
	}
	if base := filepath.Base(argv0); !schName.MatchString(base) {
		// I1: a link or copy under some other name must not become the CLI.
		fmt.Fprintf(stderr, "sch: %s: refused: not a wrapped tool's name and not sch, so nothing was run\n", trust.Quote(base))
		return wrapper.ExitRefused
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
	case "root-apply":
		return cmdRootApply(args[2:], stdin, stdout, stderr)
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

  version      print the version
  preflight    both halves as a dry run; writes nothing
  apply        harden: your own files as you, then the root half through sudo
  root-apply   the root half (run by apply through sudo; options on stdin)

apply and preflight take:
  --release-age-hours N      the release window (default 48)
  --env-layer                write /etc/profile.d/supply-chain-hardening.sh
  --accept-overwrite PATH    let root replace PATH after a 0600 copy (repeatable)
  --home-only                your own files only: no sudo, nothing outside home
  --plan FILE|-              your files from a plan instead of the built-in planner (not as root)
  --dry-run                  (apply) check every step and change nothing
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

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type flags struct {
	opts     root.Options
	planPath string
	homeOnly bool
	dryRun   bool
}

func parseFlags(name string, args []string, stderr io.Writer, withDryRun bool) (flags, bool) {
	var f flags
	var accept multi
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.IntVar(&f.opts.ReleaseAgeHours, "release-age-hours", 48, "the release window in hours")
	fs.BoolVar(&f.opts.EnvLayer, "env-layer", false, "write the env layer in /etc/profile.d")
	fs.BoolVar(&f.opts.Wrappers, "wrappers", false, "install wrappers (not built yet)")
	fs.Var(&accept, "accept-overwrite", "let root replace this file after a 0600 copy")
	fs.StringVar(&f.planPath, "plan", "", "your files from this plan (- for stdin)")
	fs.BoolVar(&f.homeOnly, "home-only", false, "your own files only")
	if withDryRun {
		fs.BoolVar(&f.dryRun, "dry-run", false, "change nothing")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return f, false
	}
	f.opts.AcceptOverwrite = accept
	if err := f.opts.Validate(); err != nil {
		fmt.Fprintln(stderr, "sch "+name+": "+err.Error())
		return f, false
	}
	if f.opts.Wrappers && !wrappersReady {
		fmt.Fprintln(stderr, "sch "+name+": --wrappers: the wrappers are not built yet (step 4); refusing")
		return f, false
	}
	return f, true
}

func cmdPreflight(args []string, stdout, stderr io.Writer) int {
	f, ok := parseFlags("preflight", args, stderr, false)
	if !ok {
		return 2
	}
	f.dryRun = true
	return both(f, nil, stdout, stderr, true)
}

func cmdApply(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Decision 1: sch apply runs as the person. Under sudo (or doas, or
	// pkexec) it would write the person's files as root. These variables only
	// pick this message; root never takes an account from them.
	if os.Geteuid() == 0 && (os.Getenv("SUDO_UID") != "" || os.Getenv("DOAS_USER") != "" || os.Getenv("PKEXEC_UID") != "") {
		fmt.Fprintln(stderr, "sch apply: run as yourself; sch asks sudo for the root part")
		return 2
	}
	f, ok := parseFlags("apply", args, stderr, true)
	if !ok {
		return 2
	}
	return both(f, stdin, stdout, stderr, false)
}

// both runs the user half, then the root half.
func both(f flags, stdin io.Reader, stdout, stderr io.Writer, preflight bool) int {
	euid := os.Geteuid()
	if euid == 0 && f.planPath != "" {
		fmt.Fprintln(stderr, "sch: --plan is not taken as root (decision 7); root's own files come from the built-in planner")
		return 2
	}
	if euid == 0 && !preflight {
		// Nothing about where root was started from matters (I-b).
		if err := os.Chdir("/"); err != nil {
			fmt.Fprintln(stderr, "sch: cannot change to /: "+err.Error())
			return 1
		}
		if !f.homeOnly {
			// Decision 8, for root as the invoker too: root runs only an sch it trusts.
			h, err := selfExe()
			if err != nil {
				fmt.Fprintln(stderr, "sch: the root half: refused: "+err.Error()+"; "+installHint)
				return 1
			}
			h.Close()
		}
	}
	r, err := newResolver()
	if err != nil {
		fmt.Fprintln(stderr, "sch: "+err.Error())
		return 1
	}
	defer r.Close()
	failed := false

	fmt.Fprintln(stdout, "== your files (as uid "+strconv.Itoa(euid)+")")
	p, ex, err := userHalf(r, f, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "sch: "+err.Error())
		return 2
	}
	rs := ex.Apply(p)
	report.Print(stdout, rs)
	failed = report.AnyRefused(rs)

	if f.homeOnly {
		fmt.Fprintln(stdout, "== root's files: skipped (--home-only)")
		return exit(failed)
	}
	switch {
	case euid == 0 || preflight:
		// Root as the invoker applies its half itself; preflight previews it
		// as whoever runs it, reading /etc.
		label := "== root's files"
		if preflight && euid != 0 {
			label += " (a preview as uid " + strconv.Itoa(euid) + ": what root would do)"
		}
		fmt.Fprintln(stdout, label)
		rs := rootHalf(r, f.opts, f.dryRun)
		report.Print(stdout, rs)
		failed = failed || report.AnyRefused(rs)
	default:
		fmt.Fprintln(stdout, "== root's files (sudo sch root-apply)")
		sch, err := rootSch(r)
		if err != nil {
			fmt.Fprintln(stderr, "sch: the root half: "+err.Error())
			return 1
		}
		if err := runRootHelper(sch, f.opts, f.dryRun, stdout, stderr); err != nil {
			fmt.Fprintln(stderr, "sch: the root half: "+err.Error())
			failed = true
		}
	}
	return exit(failed)
}

func exit(failed bool) int {
	if failed {
		return 1
	}
	return 0
}

// userHalf builds the user's plan (the built-in planner, or --plan as that
// user) and its executor.
func userHalf(r *trust.Resolver, f flags, stdin io.Reader) (*plan.Plan, *plan.Executor, error) {
	uid, gid := os.Geteuid(), os.Getegid()
	home, err := homeOf(uid)
	if err != nil {
		return nil, nil, err
	}
	ex := &plan.Executor{Resolver: r, UID: uid, GID: gid, DryRun: f.dryRun, Self: selfBytes}
	if uid == 0 {
		ex.Policy, ex.Home = trust.Root(), home // root's own files, at root's passwd home
	} else {
		ex.Policy, _ = trust.PrivateGroup(r, uid, gid) // falls back to User(uid)
		if f.homeOnly {
			ex.Home = home // decision 1: --home-only writes at the passwd home only (I-f)
		}
	}
	if f.planPath == "" {
		return demoPlan(uid, gid, home), ex, nil
	}
	var in io.Reader = stdin
	if f.planPath != "-" {
		fh, err := os.Open(f.planPath) // as the user, with the user's own rights
		if err != nil {
			return nil, nil, fmt.Errorf("the plan cannot be opened: %v", err)
		}
		defer fh.Close()
		in = fh
	}
	p, err := plan.Parse(in)
	return p, ex, err
}

func selfBytes() ([]byte, error) {
	h, err := selfExe()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	return io.ReadAll(io.NewSectionReader(h.File(), 0, h.Info().Size))
}

// demoPlan is the user planner until the config writers exist: a demo file in
// the user's passwd home (decision 1: never $HOME).
func demoPlan(uid, gid int, home string) *plan.Plan {
	own := &plan.Owner{UID: uid, GID: gid}
	cfg := filepath.Join(home, ".config")
	dir := filepath.Join(cfg, "supply-chain-hardening")
	note := "supply-chain-hardening v3 core milestone: written by your own account.\n"
	return &plan.Plan{Schema: plan.Schema, Steps: []plan.Step{
		{Op: plan.EnsureDir, Dest: cfg, Owner: own, Mode: "0755", Reason: "demo: your config directory"},
		{Op: plan.EnsureDir, Dest: dir, Owner: own, Mode: "0700", Reason: "demo: this project's per-user directory"},
		{Op: plan.WriteFile, Dest: filepath.Join(dir, "demo.txt"), Content: &note, Owner: own, Mode: "0600", Reason: "demo: a file written as you"},
	}}
}

func passwdHome(uid int) (string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", fmt.Errorf("no account for uid %d in the account database: %v", uid, err)
	}
	if plan.CheckPath(u.HomeDir) != nil {
		return "", fmt.Errorf("uid %d: its home %s is not a clean absolute path", uid, trust.Quote(u.HomeDir))
	}
	return u.HomeDir, nil
}

// rootHalf computes and applies root's steps (or previews them).
func rootHalf(r *trust.Resolver, o root.Options, dryRun bool) []report.Result {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	allow := root.DefaultAllowlist()
	facts := root.Gather(r, allow, selfExe)
	ex := &root.Executor{Resolver: r, Allow: allow, DryRun: dryRun}
	return ex.Apply(ctx, o, facts)
}

// cmdRootApply is the root half. It reads only Options, from stdin.
func cmdRootApply(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root-apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "change nothing")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: sch root-apply [--dry-run] < options.json")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "sch root-apply: the root half runs as root (sch apply starts it through sudo)")
		return 2
	}
	// Nothing about where it was started from matters (I-b).
	if err := os.Chdir("/"); err != nil {
		fmt.Fprintln(stderr, "sch root-apply: cannot change to /: "+err.Error())
		return 1
	}
	// Decision 8: root runs only an sch it trusts. A user-writable sch would
	// let code running as the user choose what root writes at the next apply.
	if h, err := selfExe(); err != nil {
		fmt.Fprintln(stderr, "sch root-apply: refused: "+err.Error()+"; "+installHint)
		return 2
	} else {
		h.Close()
	}
	o, err := root.ParseOptions(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "sch root-apply: "+err.Error())
		return 2
	}
	if o.Wrappers && !wrappersReady {
		fmt.Fprintln(stderr, "sch root-apply: wrappers are not built yet (step 4); refusing")
		return 2
	}
	r, err := newResolver()
	if err != nil {
		fmt.Fprintln(stderr, "sch root-apply: "+err.Error())
		return 1
	}
	defer r.Close()
	rs := rootHalf(r, o, *dryRun)
	report.Print(stdout, rs)
	return exit(report.AnyRefused(rs))
}

// installHint is the one line that says how to get a root-trusted sch.
const installHint = "install sch as root: sudo install -o root -g 0 -m 0755 ./sch /usr/local/bin/sch"

// rootSch is the sch the root half runs: the running one if it is
// root-trusted, else an installed root-trusted one, never a path the person
// could have changed (decision 8).
func rootSch(r *trust.Resolver) (string, error) {
	var candidates []string
	if p, err := selfPath(); err == nil {
		candidates = append(candidates, p)
	}
	candidates = append(candidates, installedSch...)
	for _, p := range candidates {
		if path, err := r.ResolveExec(p, trust.Root()); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no root-trusted sch to run as root; %s", installHint)
}

// sudoRootApply runs "sudo -- <sch> root-apply" with the options on stdin,
// sudo and sch both judged by the trust walk, a fixed environment and "/" as
// the directory. It runs as the person, so sudo may use the terminal for its
// prompt.
func sudoRootApply(sch string, o root.Options, dryRun bool, stdout, stderr io.Writer) error {
	r, err := newResolver()
	if err != nil {
		return err
	}
	defer r.Close()
	sudoHost, err := r.ResolveExec(sudoPath, trust.Root())
	if err != nil {
		return err
	}
	body, err := json.Marshal(o)
	if err != nil {
		return err
	}
	args := []string{"--", sch, "root-apply"}
	if dryRun {
		args = append(args, "--dry-run")
	}
	cmd := exec.Command(sudoHost, args...)
	cmd.Env = sudoEnv
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(body)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}
