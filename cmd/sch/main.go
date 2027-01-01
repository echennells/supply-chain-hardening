//go:build linux || darwin || windows

// Command sch is supply-chain-hardening v3: one static binary. Under its own
// name it is the CLI; under a wrapped tool's name (argv[0]) it is that tool's
// wrapper; under any other name it refuses.
//
//   - sch apply runs as the person being hardened (decision 1). It probes
//     installed tools as that user, renders and writes their own files itself,
//     then asks sudo for the root half: sudo sch root-apply, with a few typed
//     options on stdin.
//   - sch root-apply is the root half. It reads only those options (stdin, never
//     a path: decision 7), computes its own steps from templates compiled into
//     sch, and applies the allowlisted ones (H1).
//   - sch preflight runs both halves as a dry run, and sch writes nothing. The
//     package managers the user half asks their version run as the user, in
//     "/", with a fixed environment (internal/probe). Composer is identified
//     from the installed archive without starting PHP.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	filepath "path"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/composer"
	"github.com/echennells/supply-chain-hardening/internal/gemrc"
	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/proc"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

// Managed header lines carried by unsigned per-user files so re-applies
// converge cleanly when --release-age-hours changes without overwriting foreign files.
const (
	cargoCooldownMarker = "# Managed by ansible-supply-chain-security. Local edits are overwritten."
	gradleInitMarker    = "// Managed by ansible-supply-chain-security"
)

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
//
// A wrapper and sch exec run no tool of their own. They become the one program
// that the person asked for, and it gets what they inherited: a pipe, the
// sockets of a service, a job server. Both refuse root.
func mainWith(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if !becomesAnother(args) {
		if err := proc.SanitizeFDs(); err != nil {
			fmt.Fprintln(stderr, "sch: inherited descriptors cannot be closed on exec: "+err.Error())
			return 1
		}
	}
	return run(args, stdin, written(stdout), written(stderr))
}

func becomesAnother(args []string) bool {
	if len(args) == 0 || unix.Geteuid() == 0 {
		return false
	}
	_, wrapped := wrapper.Name(args[0])
	return wrapped || len(args) > 1 && args[1] == "exec"
}

func defaultNowUTC() time.Time { return time.Now().UTC() }

// Hooks a test may replace.
var (
	newResolver = trust.System // where every trust walk starts
	selfExe     = root.SelfExe // the running sch, trusted for root
	selfPath    = os.Executable
	homeOf      = callerHome // where the caller's own files go: $HOME, or else its passwd home (decision 16)
	// runRootHelper runs the root half as root for a non-root sch apply.
	runRootHelper = sudoRootApply
	nowUTC        = defaultNowUTC
	runProbe      = probe.Run
	onWSL1        = safefs.OnWSL1 // where sch can write no file
	// betweenCheckAndWrite runs after both halves' checks passed and before
	// the user half writes (a test changes a file there, S3C2R2-7).
	betweenCheckAndWrite = func() {}
)

// sch names: "sch" or a release file name such as sch-linux-amd64, also with the
// number that a browser gives to a second download: "sch-windows-amd64 (1).exe".
var schName = regexp.MustCompile(`^sch([-_.][A-Za-z0-9._-]+)?( ?\([0-9]+\)(\.exe)?)?$`)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	argv0 := "sch"
	if len(args) > 0 {
		argv0 = args[0]
	}
	if name, ok := wrapper.Name(argv0); ok {
		self, _ := selfPath()
		return wrapper.Run(name, args[1:], self, probe.UserWorkDir(), probe.UserEnv(), stderr)
	}
	if base := calledAs(argv0); !schName.MatchString(base) {
		// I1: a link or copy under some other name must not become the CLI.
		fmt.Fprintf(stderr, "sch: %s: refused: not a wrapped tool's name and not sch, so nothing was run\n", trust.Quote(base))
		return wrapper.ExitRefused
	}
	if len(args) < 2 {
		usage(stderr)
		return 2
	}
	switch args[1] {
	case "apply", "remove", "root-apply", "root-remove":
		// A run that may write sets its signals up first (signals.go,
		// POL1-1 to POL1-3), and a root one takes none of its caller's
		// resource limits (P2D1-1: sudo passes them on) before it reads or
		// writes anything. docs/v3/inherited-state.md lists the rest of what
		// a root sch inherits, and what it does with each.
		asRoot := unix.Geteuid() == 0
		st := startStops(asRoot)
		curStops = st
		defer func() { curStops = nil }()
		out, errw := stdout, stderr
		var held *heldOutput
		if asRoot {
			// PL2-2: root writes its output once it holds nothing.
			held = &heldOutput{}
			out, errw = held.writer(stdout), held.writer(stderr)
		}
		code := 1
		if err := runtimeEnvRefusal(asRoot); err != nil {
			fmt.Fprintf(errw, "sch %s: refused: %v; nothing was changed\n", args[1], err)
			code = 2
		} else if err := resetLimitsIf(asRoot); err != nil {
			fmt.Fprintf(errw, "sch %s: refused: %v; nothing was changed\n", args[1], err)
		} else {
			code = command(args, stdin, out, errw)
		}
		if held != nil {
			st.ttouDefault()
			held.flush()
		}
		if name := st.end(); name != "" {
			fmt.Fprintln(stderr, stoppedNote(args[1], name))
		}
		return code
	}
	return command(args, stdin, stdout, stderr)
}

// resetLimitsIf is proc.ResetLimits for a root run (P2D1-1).
func resetLimitsIf(asRoot bool) error {
	if !asRoot {
		return nil
	}
	return proc.ResetLimits()
}

// command runs the subcommand args[1].
func command(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if onWindows && (args[1] == "root-apply" || args[1] == "root-remove") {
		fmt.Fprintln(stderr, "sch "+args[1]+": not on Windows, where sch writes only your own files")
		return 2
	}
	switch args[1] {
	case "exec":
		return cmdExec(args[2:], stderr)
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return 0
	case "scan":
		return cmdScan(args[2:], stdin, stdout, stderr)
	case "preflight":
		return cmdPreflight(args[2:], stdout, stderr)
	case "apply":
		return cmdApply(args[2:], stdin, stdout, stderr)
	case "verify":
		return cmdVerify(args[2:], stdout, stderr)
	case "remove":
		return cmdRemove(args[2:], stdout, stderr)
	case "root-apply":
		return cmdRootApply(args[2:], stdin, stdout, stderr)
	case "root-remove":
		return cmdRootRemove(args[2:], stdout, stderr)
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
  scan         inspect a checkout or Git branch tips without running project code (see sch scan --help)
  exec -- COMMAND [ARG...]  run with verified personal wrappers first on PATH (non-root only)
  preflight    both halves as a dry run; sch writes nothing (the tools it asks their version run as you)
  apply        harden: your own files as you, then the root half through sudo
  verify       check what package-manager protections are actually enforcing right now
  remove       revert recorded hardening changes (restore backups, strip managed blocks, unlink created files)
  root-apply   the root half (run by apply through sudo; options on stdin)
  root-remove  the root removal half (run by remove through sudo)

apply and preflight take:
  --release-age-hours N         the release window in hours (default 48)
  --env-layer                   write the env layer (default true): /etc/profile.d/supply-chain-hardening.sh
                                and /etc/environment; on macOS a block in /etc/zshenv, which only zsh reads
  --podman                      write /etc/containers/policy.json and registries.conf
  --wrappers                    install personal PATH wrappers in ~/.sch/bin (Linux and macOS, non-root)
  --intel=sfw                   enable wrappers and route npm and Cargo fetches through an installed sfw
  --wrappers --intel=none       turn off Socket filtering while keeping personal wrappers
  --agent-host                  system UV_EXCLUDE_NEWER, plus personal wrappers for the caller
  --wrappers=false              skip wrapper installation or refresh, including on an agent host
  --python-safe-path            system PYTHONSAFEPATH=1: Python does not load modules from the current folder
                                or from beside a script, so python -m APP and sibling imports fail (default: off)
  --uv-exclude-newer-env        override UV_EXCLUDE_NEWER in the env layer (bool)
  --fixed-cutoff                your uv.toml and pip.conf get the wait as a date, which only the next apply
                                with this option moves (default: only where a uv or pip that sch finds needs one)
  --block-source-builds         have pip and uv refuse packages that they would build from source, which runs
                                the package's code (default: they may; many packages have no other form)
  --pnpm-block-exotic-subdeps   write block-exotic-subdeps=true to pnpm rc (pnpm 10.26+)
  --accept-overwrite PATH       let root replace PATH after a 0600 copy (repeatable)
  --accept-user-overwrite       let the user half replace foreign user configs after a 0600 copy
  --home-only                   your own files only: no sudo, nothing outside home
  --plan FILE|-                 your files from a plan instead of the built-in planner (not as root)
  --dry-run                     (apply) check every step and change nothing
  --skip-refused                (apply) apply clean steps and leave refused files untouched (exits 1 if any refused)

verify takes:
  --project                     include a local project scan, independently of host counts
  --extended                    check additional files with --project
  --accept-unread FILE          with --project, accept that this file stays unread (repeatable)
  --home-only                   root only, compare home files with the personal record (no tools)
  --strict                      also exit 1 on any WEAK row or project review item
  --verbose, -v                 print full rationale for every row
  --json                        emit machine-readable JSON document on stdout
  --quiet                       suppress table output (exit code still reflects findings)
  --apply-run                   omit shell PATH and env-layer propagation caveats
  --fail-on any|config|never    which GAP rows produce exit 1 (default any)
  --release-age-hours N         override recorded release window in hours

remove takes:
  --dry-run                     check every recorded file and change nothing
  --home-only                   remove only your own recorded files (no sudo)
  --forget PATH                 drop PATH from sch's record and touch no file (repeatable): the way
                                out of a refusal, once you have made PATH what you want by hand
`+usageHere)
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

type optBool struct{ v **bool }

func (o optBool) IsBoolFlag() bool { return true }
func (o optBool) String() string {
	if o.v == nil || *o.v == nil {
		return ""
	}
	return strconv.FormatBool(**o.v)
}
func (o optBool) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	*o.v = &b
	return nil
}

type flags struct {
	wrappers                 bool
	noWrappers               bool // --wrappers=false
	autoWrappers             bool // the agent default can skip a host with no eligible tools
	intel                    string
	scopes                   *sharedFiles
	unread                   map[string]bool // files that no tool reads in this session (plan.Step.Unread)
	opts                     root.Options
	planPath                 string
	homeOnly                 bool
	dryRun                   bool
	acceptUserOverwrite      bool
	pnpmRCBlockExoticSubdeps bool
	fixedCutoff              bool
}

// personal: there is no root half in this run.
func (f flags) personal() bool { return f.homeOnly || onWindows }

// setsVariables: this run writes variables for the account.
func (f flags) setsVariables() bool {
	return f.opts.EnvLayer && !f.homeOnly && f.planPath == "" && variableStore() != nil
}

func parseFlags(name string, args []string, stderr io.Writer, withDryRun bool) (flags, bool) {
	var f flags
	f.opts.Configs = true
	var accept multi
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.IntVar(&f.opts.ReleaseAgeHours, "release-age-hours", 48, "the release window in hours")
	fs.BoolVar(&f.opts.EnvLayer, "env-layer", true, envLayerUsage)
	fs.BoolVar(&f.opts.Podman, "podman", false, "write /etc/containers/policy.json and registries.conf")
	fs.BoolVar(&f.opts.AgentHost, "agent-host", false, "system-wide environment and personal wrappers for dedicated agent hosts")
	fs.Var(optBool{&f.opts.PythonSafePath}, "python-safe-path", "export PYTHONSAFEPATH=1 in the env layer")
	fs.Var(optBool{&f.opts.UVExcludeNewerEnv}, "uv-exclude-newer-env", "export UV_EXCLUDE_NEWER in the env layer")
	fs.BoolVar(&f.pnpmRCBlockExoticSubdeps, "pnpm-block-exotic-subdeps", false, "write block-exotic-subdeps=true to pnpm rc")
	fs.BoolVar(&f.opts.BlockSourceBuilds, "block-source-builds", false, "have pip and uv refuse packages that they would build from source")
	fs.BoolVar(&f.fixedCutoff, "fixed-cutoff", false, "write the wait of uv and pip as a date in your own files")
	fs.BoolVar(&f.wrappers, "wrappers", false, "install personal PATH wrappers")
	fs.StringVar(&f.intel, "intel", "", "none or sfw (requires Socket Firewall)")
	fs.Var(&accept, "accept-overwrite", "let root replace this file after a 0600 copy")
	fs.BoolVar(&f.acceptUserOverwrite, "accept-user-overwrite", false, "let the user half replace foreign user configs after a 0600 copy")
	fs.StringVar(&f.planPath, "plan", "", "your files from this plan (- for stdin)")
	fs.BoolVar(&f.homeOnly, "home-only", false, "your own files only")
	if withDryRun {
		fs.BoolVar(&f.dryRun, "dry-run", false, "change nothing")
		fs.BoolVar(&f.opts.SkipRefused, "skip-refused", false, "apply clean steps and leave refused files untouched")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return f, false
	}
	explicitEnvLayer := false
	var explicitIntel, explicitWrappers bool
	fs.Visit(func(fl *flag.Flag) {
		explicitEnvLayer = explicitEnvLayer || fl.Name == "env-layer"
		explicitIntel = explicitIntel || fl.Name == "intel"
		explicitWrappers = explicitWrappers || fl.Name == "wrappers"
	})
	f.opts.AcceptOverwrite = accept
	// POL1-7: the Python and uv exports require the environment layer,
	// independent of whether the personal wrappers are selected.
	if v := f.opts.EnvOnlyVars(); len(v) > 0 && (!f.opts.EnvLayer || f.personal()) {
		why := "--env-layer=false"
		switch {
		case onWindows:
			why = "sch on Windows"
		case f.homeOnly:
			why = "--home-only"
		}
		fmt.Fprintf(stderr, "sch %s: refused: %s would be exported only by the env layer, which %s does not write (from --agent-host, --python-safe-path or --uv-exclude-newer-env; =false turns either variable off); nothing was changed\n",
			name, strings.Join(v, " and "), why)
		return f, false
	}
	// Decision 36: the env layer macOS writes by default is left out for a
	// host /etc/zshenv root does not take, with a note, and the rest is
	// applied. One asked for (--env-layer), or needed by an env-only
	// variable, refuses instead.
	f.opts.EnvLayerDefault = root.ZshenvLayer() && f.opts.EnvLayer && !explicitEnvLayer && !f.personal() && len(f.opts.EnvOnlyVars()) == 0
	if onWindows && f.opts.Podman {
		fmt.Fprintln(stderr, "sch "+name+": --podman: not on Windows")
		return f, false
	}
	if err := f.opts.Validate(); err != nil {
		fmt.Fprintln(stderr, "sch "+name+": "+err.Error())
		return f, false
	}
	if explicitIntel && f.intel != "sfw" && f.intel != "none" {
		fmt.Fprintln(stderr, "sch: --intel must be none or sfw")
		return f, false
	}
	// Agent defaults only affect this account. Never send a wrapper request
	// to the root helper, or derive an opt-in to an external service.
	if explicitWrappers && !f.wrappers && f.intel == "sfw" {
		fmt.Fprintln(stderr, "sch: --intel=sfw conflicts with --wrappers=false")
		return f, false
	}
	f.noWrappers = explicitWrappers && !f.wrappers
	f.autoWrappers = f.opts.AgentHost && !explicitWrappers && f.intel != "sfw" && unix.Geteuid() != 0 && !onWindows
	f.wrappers = f.wrappers || f.autoWrappers || f.intel == "sfw"
	if f.wrappers && onWindows {
		fmt.Fprintln(stderr, "sch "+name+": --wrappers and --intel=sfw: not on Windows")
		return f, false
	}
	if f.intel == "none" && !f.wrappers {
		fmt.Fprintln(stderr, "sch: use --wrappers --intel=none to disable Socket filtering")
		return f, false
	}
	if f.wrappers && (unix.Geteuid() == 0 || f.planPath != "" || f.opts.SkipRefused) {
		fmt.Fprintln(stderr, "sch: personal wrappers require an ordinary user, the built-in plan and no --skip-refused")
		if f.autoWrappers {
			fmt.Fprintln(stderr, "sch: use --wrappers=false to skip the agent host's personal wrappers")
		}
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
	if unix.Geteuid() == 0 && (os.Getenv("SUDO_UID") != "" || os.Getenv("DOAS_USER") != "" || os.Getenv("PKEXEC_UID") != "") {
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
	euid := unix.Geteuid()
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
	if onWSL1() {
		// Otherwise the preflight finds nothing wrong, and the apply asks
		// for the password first and is then refused.
		fmt.Fprintln(stderr, "sch: this kernel cannot rename a file without replacing another one, and sch writes no file without that. This is so in WSL 1; sch works in WSL 2. Nothing was changed.")
		return 1
	}

	p, ex, pr, notes, err := userHalf(r, f, stdin)
	if err != nil {
		fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+")")
		fmt.Fprintln(stderr, "sch: "+err.Error())
		return 2
	}
	// Announce the effective choices before the privileged step. The two
	// variables can be overridden independently of the profile.
	if names := f.opts.EnvOnlyVars(); len(names) != 0 {
		warning := "system-wide setting for all users who load the system profile: " + strings.Join(names, ", ") + "."
		if slices.Contains(names, "PYTHONSAFEPATH") {
			warning += " Python sibling imports can fail."
		}
		if slices.Contains(names, "UV_EXCLUDE_NEWER") {
			warning += " uv can override a project cutoff."
		}
		if f.dryRun {
			notes = append(notes, warning)
		} else {
			fmt.Fprintln(stderr, "sch: "+warning)
		}
	}
	if preflight && euid != 0 && !f.personal() {
		notes = append(notes, "this preview does not test sudo access. For user files only, run sch preflight --home-only")
	}
	// POL1-3: a stop signal ends the user half between steps, and its record
	// is written for the steps done (recordUser).
	ex.Stop = stopCtx()
	if pr.Probed {
		if extra := enrichRootOptions(&f.opts, pr, f.personal()); extra != "" {
			notes = append(notes, extra)
		}
		if err := f.opts.Validate(); err != nil {
			fmt.Fprintln(stderr, "sch: "+err.Error())
			return 2
		}
	} else if euid == 0 && !f.homeOnly && f.opts.NpmGlobalPath == "" {
		// Passive, non-executing discovery for bare-root runs (rule 1.4: zero
		// execs; uses only paths already on the root allowlist and verifies
		// Allowlist.Resolves so symlinks outside the allowlist are never followed).
		f.opts.NpmGlobalPath = passiveBareRootNpmGlobal(r, root.DefaultAllowlist())
	}

	f.unread = map[string]bool{}
	for _, s := range p.Steps {
		f.unread[s.Dest] = s.Unread != ""
	}

	// Check before write (S3C2-2, decision 25):
	//   - Always dry-run the user half first.
	//   - For preflight, apply --dry-run, --home-only, and bare-root apply,
	//     dry-run root too (in-process for preflight/bare-root; one sudo --dry-run
	//     for apply --dry-run) and write nothing if either half refuses unless
	//     --skip-refused is set.
	//   - For non-root real `sch apply` (decision 25), collapse root's check and
	//     apply into a SINGLE `sudo -- <sch> root-apply` call: if the user dry-run
	//     refused (without --skip-refused), skip sudo completely (0 sudo prompts,
	//     0 writes). Otherwise invoke root-apply once; root runs its own internal
	//     dry-run check before writing anything, and if root refuses (without
	//     --skip-refused) the user half is not written either.
	// Every built-in user write depends on a usable recovery record.
	// --skip-refused cannot make a missing prerequisite safe to ignore.
	loadHistory := func(marked *trust.Handle) *report.Result {
		if f.planPath != "" || len(p.Steps) == 0 {
			return nil
		}
		var refusal *report.Result
		f.scopes, refusal = loadUserFiles(r, ex, euid, pr, f, marked)
		return refusal
	}
	if refusal := loadHistory(nil); refusal != nil {
		report.Print(stdout, []report.Result{*refusal})
		printNotes(stdout, append(notes, outsideGroupNotes(r)...))
		return 1
	}
	dry := ex.DryRun
	ex.DryRun = true
	userRs := leaveUnread(p, ex.Apply(p), &notes)
	ex.DryRun = dry
	for i, res := range userRs {
		if strings.HasSuffix(res.Detail, poetryNoWait) {
			set := "To set the wait"
			if unread := p.Steps[i].Unread; unread != "" {
				set = "This session does not read it. It is for " + unread + ". To set the wait, run this in such a session"
			}
			notes = append(notes, fmt.Sprintf("Poetry has no wait from sch: %s holds settings of yours, and sch does not change such a file. %s: poetry config solver.min-release-age %d",
				trust.Quote(res.Dest), set, policy.PoetryMinReleaseAgeDays(f.opts.ReleaseAgeHours)))
		}
	}
	// MAC2-2: the per-user record is judged with the rest of the user half.
	var recRefusal *report.Result
	if f.planPath == "" {
		if recRefusal = userRecordCheck(r, ex, euid, f, p, userRs); recRefusal != nil {
			rr := *recRefusal
			rr.Index = len(userRs) + 1
			userRs = append(userRs, rr)
		}
	}
	vars, varNotes, varRefusal := f.planVariables(r, ex, pr, p, userRs)
	if varRefusal != nil {
		userRs = append(userRs, *varRefusal)
	}
	notes = append(notes, varNotes...)
	userRs = append(userRs, vars.preview()...)
	userRefused := report.AnyRefused(userRs)
	varsDone := f.dryRun && (!userRefused || f.opts.SkipRefused) // or would be done

	writeUser := func() {
		betweenCheckAndWrite()
		userRs = nil // Preview outcomes cannot count as changes if marking fails.
		var complete func() error
		letGo := func() {}
		refuse := func(err error) {
			userRs = append(userRs, report.Result{Op: "record", Dest: safefs.ApplyPending, Index: len(userRs) + 1, Outcome: report.Refused, Detail: err.Error()})
			userRefused = true
		}
		if f.planPath == "" && len(p.Steps) > 0 {
			h, err := r.OpenDir(f.scopes.home, ex.Policy)
			if err != nil {
				refuse(err)
				return
			}
			defer h.Close()
			complete, err = safefs.BeginApply(h, euid)
			if err != nil {
				refuse(err)
				return
			}
			// Reload both histories after publishing intent. Another
			// writer may have finished and cleared its marker since preview.
			if refusal := loadHistory(h); refusal != nil {
				userRs, userRefused = []report.Result{*refusal}, true
				if err := complete(); err != nil {
					refuse(err)
				}
				return
			}
			// The record goes last. If it could not, sch would not know its own files any more.
			if d, err := r.OpenDir(f.scopes.recordDir, ex.Policy); err == nil {
				defer d.Close()
				if letGo, err = safefs.Hold(d, root.RecordName); err != nil {
					letGo = func() {}
					refuse(err)
					if err := complete(); err != nil {
						refuse(err)
					}
					return
				}
				defer letGo()
			}
			if onWindows {
				dirs := []string{f.scopes.home, f.scopes.recordDir}
				for _, s := range p.Steps {
					dirs = append(dirs, filepath.Dir(s.Dest))
				}
				sweepLeftovers(r, ex.Policy, dirs)
			}
		}
		userRs = leaveUnread(p, ex.Apply(p), &notes)
		// The record gets the old variables before one of them changes.
		var vars *variables
		var varRefusal *report.Result
		if !report.AnyRefused(userRs) || f.opts.SkipRefused {
			if vars, _, varRefusal = f.planVariables(r, ex, pr, p, userRs); vars != nil {
				f.scopes.variables = vars.record
			}
		}
		letGo()
		// Record every successful step even if another was refused.
		if f.planPath == "" {
			var note string
			if userRs, note = recordUser(r, ex, euid, f, p, userRs, recRefusal); note != "" {
				notes = append(notes, note)
			}
		}
		if complete != nil {
			if ex.IncompleteWrite {
				refuse(errors.New("incomplete in-place write; preserve the backup and review changed files before clearing the pending marker"))
				return
			}
			// A failed save appends a refusal. Leave the pending marker for
			// manual review even if every individual file write succeeded.
			if len(userRs) > 0 && userRs[len(userRs)-1].Op == "record" && userRs[len(userRs)-1].Outcome == report.Refused {
				userRefused = true
				return
			}
			if varRefusal != nil {
				userRs = append(userRs, *varRefusal)
			}
			written := vars.write(stopCtx())
			userRs = append(userRs, written...)
			_, changed := countVariables(written, false)
			varsDone = vars != nil && (changed > 0 || !report.AnyRefused(written))
			if err := complete(); err != nil {
				refuse(err)
				return
			}
		}
		userRefused = report.AnyRefused(userRs)
	}

	var rootRs []report.Result
	var rootOut bytes.Buffer
	rootLabel, rootErr, rootRefused := "", error(nil), false
	var sch string
	var rootChecked, rootChanged int

	if f.dryRun || f.personal() || euid == 0 {
		if f.personal() {
			rootLabel = noRootHalf
		} else if euid == 0 || preflight {
			rootLabel = "== root's files"
			if preflight && euid != 0 {
				rootLabel += " (a preview as uid " + strconv.Itoa(euid) + ": what root would do)"
				if rh, rerr := r.OpenDir(root.RootHome, trust.Root()); rerr == nil {
					rh.Close()
				} else if errors.Is(rerr, unix.EACCES) || errors.Is(rerr, unix.EPERM) {
					notes = append(notes, fmt.Sprintf("root's home (%s) cannot be inspected without root; its sudo-coverage files (.yarnrc.yml, .cargo/cooldown.toml, composer config.json) were not checked in this preview", root.RootHome))
				}
			}
			rootRs = rootHalf(r, f.opts, true)
			rootRefused = report.AnyRefused(rootRs)
		} else {
			rootLabel = "== root's files (sudo sch root-apply)"
			if sch, rootErr = rootSch(r); rootErr == nil {
				rootErr = runRootHelper(sch, f.opts, true, &rootOut, stderr)
			}
			if rootErr != nil && rootOut.Len() == 0 {
				notes = append(notes, personalHint)
			}
			_, _, n := parseReportSummary(rootOut.String())
			rootRefused = rootErr != nil || n > 0
		}
		switch {
		case f.dryRun:
			// The check is the whole of a preflight or a dry run.
		case (userRefused || rootRefused) && !f.opts.SkipRefused:
			notes = zshenvNotes(notes, rootRs, rootOut.String(), true)
			fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+"): checked only, nothing was changed")
			printYours(stdout, userRs)
			if f.personal() {
				fmt.Fprintln(stdout, rootLabel)
			} else {
				fmt.Fprintln(stdout, rootLabel+": checked only, nothing was changed")
				report.Print(stdout, rootRs)
				io.Copy(stdout, &rootOut)
				if rootErr != nil {
					fmt.Fprintln(stderr, "sch: the root half: "+rootErr.Error())
				}
			}
			fmt.Fprintln(stderr, "sch: a step was refused, so nothing was changed; the refused lines say why")
			printNotes(stdout, append(notes, outsideGroupNotes(r)...))
			return 1
		default:
			writeUser()
			rootRs, rootOut = nil, bytes.Buffer{}
			switch {
			case f.personal():
			case stopCtx().Err() != nil:
				// POL1-2: root as the caller runs both halves in this
				// process, and no half starts after a stop signal.
				rootLabel, rootRefused = notStartedLabel, true
			case userRefused && !f.opts.SkipRefused:
				rootLabel = "== root's files: skipped (a step of yours was refused while it was applied)"
			default:
				rootRs = rootHalf(r, f.opts, false)
				rootRefused = report.AnyRefused(rootRs)
			}
		}
	} else {
		// Non-root real `sch apply` with root half (Decision 25: single sudo).
		rootLabel = "== root's files (sudo sch root-apply)"
		if userRefused && !f.opts.SkipRefused {
			fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+"): checked only, nothing was changed")
			printYours(stdout, userRs)
			fmt.Fprintln(stdout, "== root's files: skipped (a step of yours was refused; nothing was changed)")
			fmt.Fprintln(stderr, "sch: a step was refused, so nothing was changed; the refused lines say why")
			printNotes(stdout, append(notes, outsideGroupNotes(r)...))
			return 1
		}
		if stopCtx().Err() != nil {
			// POL1-3: a stop signal came before sudo: nothing was changed.
			fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+"): checked only, nothing was changed")
			printYours(stdout, userRs)
			fmt.Fprintln(stdout, notStartedLabel)
			printNotes(stdout, append(notes, outsideGroupNotes(r)...))
			return 1
		}
		if sch, rootErr = rootSch(r); rootErr != nil {
			fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+"): checked only, nothing was changed")
			printYours(stdout, userRs)
			fmt.Fprintln(stdout, rootLabel+": checked only, nothing was changed")
			fmt.Fprintln(stderr, "sch: the root half: "+rootErr.Error())
			fmt.Fprintln(stderr, "sch: "+personalHint)
			fmt.Fprintln(stderr, "sch: a step was refused, so nothing was changed; the refused lines say why")
			printNotes(stdout, append(notes, outsideGroupNotes(r)...))
			return 1
		}
		rootErr = runRootHelper(sch, f.opts, false, &rootOut, stderr)
		rootStr := rootOut.String()
		_, _, rRefused := parseReportSummary(rootStr)
		rAnyChanged := parseReportAnyChanged(rootStr)
		rootRefused = rootErr != nil || rRefused > 0
		// POL1-11: whether root printed anything is read before its output
		// is copied out (io.Copy empties the buffer).
		rootSilent := rootErr != nil && rootOut.Len() == 0
		if (!f.opts.SkipRefused && rootRefused) || rootSilent {
			notes = zshenvNotes(notes, nil, rootStr, !rAnyChanged)
			fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+"): checked only, nothing was changed")
			printYours(stdout, userRs)
			switch {
			case rootSilent:
				// P2C1-13 (rule 1.8): root-apply exited without printing results
				// (e.g. cancelled sudo or killed mid-run); do not claim nothing changed.
				fmt.Fprintln(stdout, rootLabel+": failed without reporting results")
			case rAnyChanged:
				fmt.Fprintln(stdout, rootLabel+": stopped on refusal after partial changes")
			default:
				fmt.Fprintln(stdout, rootLabel+": checked only, nothing was changed")
			}
			io.Copy(stdout, &rootOut)
			if rootErr != nil {
				fmt.Fprintln(stderr, "sch: the root half: "+rootErr.Error())
			}
			switch {
			case rootSilent:
				fmt.Fprintln(stderr, "sch: the root half failed without reporting results; your files were not changed")
				fmt.Fprintln(stderr, "sch: "+personalHint)
			case rAnyChanged:
				fmt.Fprintln(stderr, "sch: a root step was refused after partial changes; your files were not changed")
			default:
				fmt.Fprintln(stderr, "sch: a step was refused, so nothing was changed; the refused lines say why")
			}
			printNotes(stdout, append(notes, outsideGroupNotes(r)...))
			return 1
		}
		writeUser()
	}

	if varsDone && vars != nil && f.opts.EnvLayer {
		notes = append(notes, unreadWaits(pr, vars.record)...)
	}
	switch {
	case !vars.changes():
	case !varsDone && !f.dryRun:
		notes = append(notes, variablesLeft)
	case varsDone && f.opts.EnvLayer:
		notes = append(notes, sessionNote)
	case varsDone:
		notes = append(notes, sessionAfter)
	}
	fmt.Fprintln(stdout, "== your files ("+asCaller(euid)+")")
	printYours(stdout, userRs)
	notes = zshenvNotes(notes, rootRs, rootOut.String(), f.dryRun)
	failed := userRefused || rootRefused
	userChecked, userChanged, _ := report.Summary(userRs)
	userRefusedN := countAllRefused(userRs)
	var rootRefusedN int
	fmt.Fprintln(stdout, rootLabel)
	if rootRs != nil {
		report.Print(stdout, rootRs)
		rootChecked, rootChanged, _ = report.Summary(rootRs)
		rootRefusedN = countAllRefused(rootRs)
	} else if rootOut.Len() > 0 {
		rootChecked, rootChanged, rootRefusedN = parseReportSummary(rootOut.String())
		io.Copy(stdout, &rootOut)
	}
	if rootErr != nil {
		fmt.Fprintln(stderr, "sch: the root half: "+rootErr.Error())
	}

	if euid == 0 && f.opts.Configs {
		all := slices.Concat(userRs, rootRs)
		notes = append(notes, root.Moved(rootShell(), func(path string) bool {
			return slices.ContainsFunc(all, func(res report.Result) bool { return res.Dest == path && res.Outcome != report.Refused })
		})...)
	}
	printNotes(stdout, append(notes, outsideGroupNotes(r)...))
	totalChecked := userChecked + rootChecked
	totalChanged := userChanged + rootChanged
	totalRefused := userRefusedN + rootRefusedN
	rootFailSuffix, varsChanged := countVariables(userRs, f.dryRun)
	if rootErr != nil {
		rootFailSuffix += "; root half failed"
	}
	if suffix, stop := uncheckedSummary(append(slices.Clone(userRs), rootRs...), preflight, f.opts); suffix != "" {
		rootFailSuffix = suffix + rootFailSuffix
		if stop != "" {
			failed = true
			fmt.Fprintln(stderr, stop)
		}
	}
	switch {
	case preflight:
		fmt.Fprintf(stdout, "sch: preflight complete (%d files checked, %d would change, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	case f.dryRun:
		fmt.Fprintf(stdout, "sch: dry run complete (%d files checked, %d would change, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	case !failed && totalChecked > 0 && totalChanged == 0 && varsChanged == 0:
		fmt.Fprintf(stdout, "sch: already up to date (%d files checked, 0 changed)\n", totalChecked)
	case failed && f.opts.SkipRefused:
		fmt.Fprintf(stdout, "sch: apply finished with refusals (%d files checked, %d changed, %d refused%s)\n", totalChecked, totalChanged, totalRefused, rootFailSuffix)
	}
	return exit(failed)
}

// uncheckedSummary (ZFU1-1) is what a run's summary says of the results in
// rs only root's run can check (report.Unchecked, ZSH2-1): their count
// (suffix, "" when there are none); and, for a preflight with the env layer
// asked for (not the default), where an apply refuses the whole run if root
// does not take the file, the line that says the preview cannot say the run
// would go through (stop): the preflight then exits 1.
func uncheckedSummary(rs []report.Result, preflight bool, o root.Options) (suffix, stop string) {
	n := 0
	for _, r := range rs {
		if r.Outcome == report.Unchecked {
			n++
		}
	}
	if n == 0 {
		return "", ""
	}
	suffix = fmt.Sprintf(", %d unchecked", n)
	if preflight && o.EnvLayer && !o.EnvLayerDefault {
		stop = "sch: only root can check the unchecked line, and with the env layer asked for, sch apply refuses the whole run if root does not take that file: sch apply --dry-run asks root"
	}
	return suffix, stop
}

// zshenvNotes is notes with the note on the env layer in /etc/zshenv that
// root's result for it calls for, in its results (rs, run in this process) or
// in its report (out, through sudo): policy.ZshenvOnlyZsh where the block is
// written, would be, or is already there; policy.ZshenvKeptNote where root
// left a host /etc/zshenv alone (decision 36), saying whether an earlier
// apply's block stays in force (ZSH2-4); and none where the env layer was
// refused, skipped, not checked, or not reached (ZSH2-5: the zsh-only note
// spoke of a block that was not there). preview: the run changed nothing (a
// preflight, a dry run, or a run a refusal stopped), so the note says what
// an apply would do.
func zshenvNotes(notes []string, rs []report.Result, out string, preview bool) []string {
	notes = slices.DeleteFunc(notes, func(n string) bool { return n == policy.ZshenvOnlyZsh || n == policy.ZshenvOwnerGroupOnly })
	outcome, detail := zshenvResult(rs, out)
	switch {
	case outcome == report.Kept:
		earlier := strings.Contains(detail, "from an earlier apply") || strings.Contains(detail, "an earlier apply wrote")
		return append(notes, policy.ZshenvKeptNote(preview, earlier))
	case (outcome == "unchanged" || outcome != "" && report.Changes(outcome)) && strings.Contains(detail, root.ZshenvOwnerGroupOnly):
		// ZFU1-6: the kept mode keeps other accounts' zsh out of the file.
		return append(notes, policy.ZshenvOwnerGroupOnly)
	case outcome == "unchanged" || outcome != "" && report.Changes(outcome):
		return append(notes, policy.ZshenvOnlyZsh)
	}
	return notes
}

// zshenvResult is root's outcome for its merge_env step on /etc/zshenv, and
// the step's detail: from rs, or from out as report.Print wrote it ("" when
// neither has the step).
func zshenvResult(rs []report.Result, out string) (string, string) {
	for _, r := range rs {
		if r.Dest == root.ZshenvPath && r.Op == string(root.OpMergeEnv) {
			return r.Outcome, r.Detail
		}
	}
	for _, line := range strings.Split(out, "\n") {
		fs := strings.Fields(line)
		outcome := ""
		switch {
		case len(fs) >= 4 && fs[0] == "would" && fs[2] == string(root.OpMergeEnv):
			outcome, fs = "would "+fs[1], fs[1:]
		case len(fs) >= 3 && fs[1] == string(root.OpMergeEnv):
			outcome = fs[0]
		default:
			continue
		}
		if dest, _, _ := strings.Cut(fs[2], ":"); dest == root.ZshenvPath {
			_, detail, _ := strings.Cut(line, root.ZshenvPath+":")
			return outcome, strings.TrimSpace(detail)
		}
	}
	return "", ""
}

// skipRefusedRecordWording replaces safefs.RefusedBeforeWrite in the record's
// refusal when a --skip-refused run wrote the other files (END1-7).
const skipRefusedRecordWording = "not written; the files not refused were (--skip-refused)"

// recordUser writes the per-user record after a real apply of the user half
// (saveUserRecord), and adds its refused step to rs when it is refused for
// the ACL entries it would inherit: as the dry run judged it (refusal, from
// userRecordCheck; it is not written then), or at the write. MAC2-1: when no
// file step was refused for an inherited entry, the record's refusal is the
// first such refusal, and lists the directories the run made that pass the
// entry on.
func recordUser(r *trust.Resolver, ex *plan.Executor, euid int, f flags, p *plan.Plan, rs []report.Result, refusal *report.Result) ([]report.Result, string) {
	note := ""
	judged := refusal != nil
	if refusal == nil {
		note, refusal = saveUserRecord(r, ex, euid, f, p, rs)
	}
	if refusal == nil {
		return rs, note
	}
	rr := *refusal
	if judged {
		// The dry run refused it before anything was written; a real run
		// gets here past that refusal only with --skip-refused, which wrote
		// the files not refused (END1-7).
		rr.Detail = strings.Replace(rr.Detail, safefs.RefusedBeforeWrite, skipRefusedRecordWording, 1)
	}
	if ex.InheritedRefusals() == 0 {
		if dirs := ex.MadeDirsPassingOn(); len(dirs) > 0 {
			rr.Detail += "; " + safefs.MadeDirsWayOut(dirs)
		}
	}
	rr.Index = len(rs) + 1
	return append(rs, rr), note
}

func outsideGroupNotes(r *trust.Resolver) []string {
	var out []string
	for _, d := range r.OutsideUnverifiedDirs() {
		out = append(out, fmt.Sprintf("%s is group-writable with the user-namespace overflow group; read-only preflight/dry-run skipped fchownat verification (sch apply verifies before writing)", trust.Quote(d)))
	}
	for _, d := range r.OutsideAcceptedDirs() {
		out = append(out, fmt.Sprintf("%s is group-writable with a group outside this user namespace; accepted for caller home files only assuming no other process or host account holds that group", trust.Quote(d)))
	}
	return out
}

func printNotes(stdout io.Writer, notes []string) {
	if len(notes) > 0 {
		fmt.Fprintln(stdout, "== notes")
		for _, note := range notes {
			fmt.Fprintln(stdout, "note: "+report.Quote(note))
		}
	}
}

func exit(failed bool) int {
	if failed {
		return 1
	}
	return 0
}

// enrichRootOptions passes validated probed tool versions (and an allowlisted
// root npm globalconfig path, when present) into root's typed Options.
func enrichRootOptions(o *root.Options, pr probe.Result, homeOnly bool) string {
	// The versions sch_npm_versions keeps (X.Y.Z only, in order): the probe's
	// lines can hold a pre-release or other line v2 drops (S3C2-7), which
	// Validate would refuse. Root's policy.NpmVersionsFromProbe of this list
	// gives the same versions, the first one included.
	var vers []string
	o.KeepScriptBlock = pr.ScriptBlockWhy != ""
	for _, v := range pr.NpmVersions {
		if len(vers) >= 32 {
			o.KeepScriptBlock = true // root does not hear of the others
			break
		}
		if s := v.String(); !slices.Contains(vers, s) {
			vers = append(vers, s)
		}
	}
	o.NpmVersions = vers
	if pr.YarnVersion != nil {
		o.YarnVersion = pr.YarnVersion.String()
	}
	if pr.ComposerVersion != nil {
		o.ComposerVersion = pr.ComposerVersion.String()
	}
	if !homeOnly && pr.NpmGlobalConfig != "" && !pr.NpmGlobalIsUser && pr.NpmGlobalConfig != "/etc/npmrc" {
		if _, ok := root.DefaultAllowlist().Match(root.OpMergeNpmrc, pr.NpmGlobalConfig); ok {
			o.NpmGlobalPath = pr.NpmGlobalConfig
		} else {
			// DECISION FOR ERIC (D5): v2 writes npm's resolved global config
			// wherever root alone controls the path (tasks/npm.yml:138-160).
			// Root here writes only the allowlisted two, so root's write set
			// does not depend on what the user's npm says; any other path
			// gets this note.
			return fmt.Sprintf("npm global config: %s is outside root's allowlist (/usr/etc/npmrc, /usr/local/etc/npmrc) and was not modified", pr.NpmGlobalConfig)
		}
	}
	return ""
}

// parseReportSummary counts file steps printed by report.Print in a subprocess.
func parseReportSummary(out string) (checked, changed, refused int) {
	for _, line := range strings.Split(out, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 3 {
			continue
		}
		outcome, op := fs[0], fs[1]
		if outcome == "would" && len(fs) >= 4 {
			outcome = "would " + fs[1]
			op = fs[2]
		}
		switch outcome {
		case "unchanged", "created", "replaced", "moved", "updated", "wrapped", "removed", "restored", root.Forgotten, report.Refused, report.Skipped, report.Kept,
			"would create", "would replace", "would move", "would update", "would wrap", "would remove", "would restore", "would forget":
		default:
			continue
		}
		if !report.CountsAsFile(op, outcome) {
			if outcome == report.Refused {
				refused++
			}
			continue
		}
		checked++
		if outcome == report.Refused {
			refused++
		} else if report.Changes(outcome) {
			changed++
		}
	}
	return checked, changed, refused
}

// parseReportAnyChanged reports whether any step in out (including ensure_dir,
// remove_dir, and record) actually mutated the filesystem (excludes dry-run
// "would ..." lines; P2C1-13 rule 1.8).
func parseReportAnyChanged(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 3 {
			continue
		}
		switch fs[0] {
		case "created", "replaced", "moved", "updated", "wrapped", "removed", "restored", root.Forgotten:
			return true
		}
	}
	return false
}

// poetryNoWait ends the line of a Poetry config.toml that is kept as it is
// and does not set the wait itself; a note then says what to run.
const poetryNoWait = "; Poetry has no wait from sch, see the note"

// userHalf builds the user's plan (the built-in planner, or --plan as that
// user) and its executor.
func userHalf(r *trust.Resolver, f flags, stdin io.Reader) (*plan.Plan, *plan.Executor, probe.Result, []string, error) {
	uid, gid := unix.Geteuid(), unix.Getegid()
	hs, err := homeOf(uid)
	if err != nil {
		return nil, nil, probe.Result{}, nil, err
	}
	home := hs.dir
	var homeNotes []string
	if hs.note != "" {
		homeNotes = []string{hs.note}
	}
	ex := &plan.Executor{
		Resolver:      r,
		UID:           uid,
		GID:           gid,
		DryRun:        f.dryRun,
		AcceptForeign: f.acceptUserOverwrite,
		Self:          selfBytes,
	}
	if uid == 0 {
		// Root's own files, below its home only. This is the one place
		// decision 17/21's exception applies (trust.RootCaller). Read-only
		// preflight and --dry-run skip fchownat so no ctime is bumped.
		pol := trust.RootCaller()
		if f.dryRun {
			pol = trust.RootCallerReadOnly()
		}
		ex.Policy, ex.Home = pol, home
	} else {
		ex.Policy, _ = trust.PrivateGroup(r, uid, gid) // falls back to User(uid)
		if f.homeOnly {
			ex.Home = home // decisions 1 and 16: --home-only writes below the home only (I-f)
		}
	}
	if f.planPath == "" {
		var pr probe.Result
		ex.Kept = func(_ plan.Step, content []byte) string {
			if verify.PoetryWaits(content, policy.PoetryMinReleaseAgeDays(f.opts.ReleaseAgeHours)) || f.setsVariables() {
				return ""
			}
			return poetryNoWait
		}
		if uid != 0 {
			pr = runProbe(r, ex.Policy, home)
			local := filepath.Join(home, ".config")
			if pr.XDGConfigHome != "" && !underHome(home, pr.XDGConfigHome) && sameUserDirectory(r, ex.Policy, pr.XDGConfigHome, local) {
				pr.XDGConfigHome = local
			}
		}
		p, notes, err := buildUserPlan(r, ex.Policy, uid, gid, home, hs.jvm, f, pr)
		return p, ex, pr, append(homeNotes, notes...), err
	}
	var in io.Reader = stdin
	if f.planPath == "-" && isDevice(stdin) {
		return nil, nil, probe.Result{}, nil, errors.New("--plan -: refused: standard input is a terminal or another device; give the plan through a pipe or as a file (--plan FILE)")
	}
	if f.planPath != "-" {
		fh, err := os.Open(f.planPath) // as the user, with the user's own rights
		if err != nil {
			return nil, nil, probe.Result{}, nil, fmt.Errorf("the plan cannot be opened: %v", err)
		}
		defer fh.Close()
		in = fh
	}
	p, err := plan.Parse(in)
	return p, ex, probe.Result{}, homeNotes, err
}

// leaveUnread takes a file that no tool reads in this session
// (plan.Step.Unread), or that is an extra (plan.Step.Extra), out of p and of
// its results rs when it is refused, for whatever reason, so that it does not
// stop the rest. A note says why, in the words of the refusal. A folder that
// this run already made for it stays.
func leaveUnread(p *plan.Plan, rs []report.Result, notes *[]string) []report.Result {
	why := map[string]string{}
	of := func(s plan.Step) string {
		if s.Unread != "" {
			return s.Unread
		}
		return s.Extra
	}
	for i, s := range p.Steps {
		if r := rs[i]; of(s) != "" && why[of(s)] == "" && r.Outcome == report.Refused && r.Detail != report.Interrupted {
			detail := strings.TrimPrefix(r.Detail, trust.Quote(r.Dest)+": ")
			for _, skip := range []string{root.SkipRest, plan.SkipChanged, safefs.SkipLink} {
				detail = strings.TrimSuffix(detail, skip) // sch leaves the file without that option
			}
			why[of(s)] = detail
		}
	}
	if len(why) == 0 {
		return rs
	}
	var steps []plan.Step
	var kept []report.Result
	for i, s := range p.Steps {
		reason := why[of(s)]
		if reason == "" || rs[i].Outcome == string(safefs.Created) {
			steps, kept = append(steps, s), append(kept, rs[i])
			continue
		}
		switch {
		case s.Op == plan.EnsureDir:
		case s.Unread == "":
			*notes = append(*notes, fmt.Sprintf("sch leaves %s as it is: %s. %s", trust.Quote(s.Dest), reason, s.Extra))
		default:
			*notes = append(*notes, fmt.Sprintf("sch leaves %s as it is: %s. This session does not read it. It is for %s. Run sch verify in such a session",
				trust.Quote(s.Dest), reason, s.Unread))
		}
	}
	p.Steps = steps
	return kept
}

func selfBytes() ([]byte, error) {
	h, err := selfExe()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	return io.ReadAll(io.NewSectionReader(h.File(), 0, h.Info().Size))
}

// uvCutoffAtLogin reports whether a login gets uv's cutoff from the env layer:
// from the one of this apply, or if that writes none, from the one that is
// there. uv.toml then has to say it in the same form (Decisions.UVRelative).
func uvCutoffAtLogin(r *trust.Resolver, s render.Settings, f flags) bool {
	if f.opts.EnvLayer && !f.personal() {
		return s.UVCutoffInEnv()
	}
	layer, err := r.Peek(root.EnvLayerFile(), 64<<10)
	return err == nil && bytes.Contains(layer.Head, []byte("export UV_EXCLUDE_NEWER="))
}

// buildUserPlan renders every per-user config file (check before write: validate and
// render everything before touching any file) and emits the user's steps.
func buildUserPlan(r *trust.Resolver, pol trust.Policy, uid, gid int, home, jvmHome string, f flags, pr probe.Result) (*plan.Plan, []string, error) {
	settings := render.Defaults()
	settings.Decisions.NpmIgnoreExtension = true
	settings.Decisions.ToolApprovals = true
	settings.Decisions.CargoWait = true
	settings.PipOnlyBinary, settings.UVNoBuild = f.opts.BlockSourceBuilds, f.opts.BlockSourceBuilds
	settings.ReleaseAgeHours = f.opts.ReleaseAgeHours
	settings.AgentHost = f.opts.AgentHost
	settings.PythonSafePath = f.opts.PythonSafePath
	settings.UVExcludeNewerEnv = f.opts.UVExcludeNewerEnv
	settings.Decisions.PnpmRCBlockExoticSubdeps = f.pnpmRCBlockExoticSubdeps
	// Decision 82: where the versions found here take it, the person's own
	// files say the wait itself, not a date that only the next apply moves.
	// Without a probe (as root) nothing is known about them.
	if f.fixedCutoff {
		pr.UVDateOnly, pr.PipDateOnly = "--fixed-cutoff", "--fixed-cutoff"
	}
	if pr.HasUV && uvCutoffAtLogin(r, settings, f) {
		pr.UVDateOnly = "UV_EXCLUDE_NEWER in " + root.EnvLayerFile() + ", which holds a date"
	}
	settings.Decisions.UVRelative = pr.HasUV && pr.UVDateOnly == ""
	settings.Decisions.PipRelative = pr.Probed && pr.PipDateOnly == ""

	// UID 0 never probes the session. For its own home the same fixed
	// package facts apply as in the system pass, even with --home-only.
	if uid == 0 && f.homeOnly {
		if build := composer.System(r); build.Version != nil {
			dot, err := build.RootDotHome(r, home)
			if err != nil {
				return nil, nil, fmt.Errorf("cannot select root's Composer home: %w", err)
			}
			pr.ComposerVersion = build.Version
			pr.ComposerLegacyHome = dot
			pr.HasEtcXDG = !dot
		}
	}
	rendered, err := render.Render(settings, pr.Facts(nowUTC()))
	if err != nil {
		return nil, nil, err
	}
	goEnvData, err := render.GoEnv(settings)
	if err != nil {
		return nil, nil, err
	}
	byName := make(map[string]string, len(rendered)+1)
	for _, rf := range rendered {
		byName[rf.Name] = string(rf.Data)
	}
	byName["go-env"] = string(goEnvData)
	byName["gemrc"] = string(gemrc.File(policy.BundlerCooldownDays(f.opts.ReleaseAgeHours)))
	strPtr := func(name string) *string {
		s := byName[name]
		return &s
	}

	inHome := uid == 0 || f.homeOnly
	allowDir := func(p string) bool {
		return p != "" && (!inHome || underHome(home, p))
	}
	own := &plan.Owner{UID: uid, GID: gid}
	var steps []plan.Step
	seenDirs := map[string]bool{}

	ensureParent := func(dest string) {
		dir := filepath.Dir(dest)
		var missing []string
		for cur := dir; cur != "" && cur != "/" && !seenDirs[cur]; cur = filepath.Dir(cur) {
			h, err := r.OpenDir(cur, pol)
			if err == nil {
				h.Close()
				break
			}
			if !errors.Is(err, unix.ENOENT) {
				// Non-ENOENT (e.g. untrusted dir or ENOTDIR): stop walking up
				// so the file step itself reports the exact refusal.
				break
			}
			missing = append(missing, cur)
		}
		for i := len(missing) - 1; i >= 0; i-- {
			d := missing[i]
			seenDirs[d] = true
			mode := "0755"
			if d == filepath.Join(home, ".sch") || d == wrapper.Dir(home) || d == filepath.Join(home, ".config") || (allowDir(pr.XDGConfigHome) && d == pr.XDGConfigHome) {
				// XR1-1: the XDG base directory spec asks for 0700 on
				// $XDG_CONFIG_HOME, which holds the per-user record.
				mode = "0700"
			}
			steps = append(steps, plan.Step{
				Op:     plan.EnsureDir,
				Dest:   d,
				Owner:  own,
				Mode:   mode,
				Reason: "config directory",
			})
		}
	}
	// P2C1-4: on bare-root full apply (uid == 0 && !f.homeOnly), when rootHalf
	// manages root.RootHome (matching root.Gather's trust + Resolves gate),
	// omit root-allowlisted /root/* write steps from the user plan so rootHalf
	// writes and records them once with accurate PriorBackup metadata and
	// Decision D3 Kept semantics.
	allow := root.DefaultAllowlist()
	skipRootOwned := uid == 0 && !f.homeOnly && f.opts.Configs && rootHalfHandlesRootHome(r, allow, home)
	// Tools whose folder Windows has where sch cannot write.
	var away []string
	isAway := func(dest, reason string) bool {
		if !onWindows || strings.HasPrefix(dest, "/") {
			return false
		}
		if tool, _, _ := strings.Cut(strings.ReplaceAll(reason, ":", " "), " "); !slices.Contains(away, tool) {
			away = append(away, tool)
		}
		return true
	}
	addWrite := func(dest, contentName, mode, scKind, marker, reason string, createOnly bool) {
		if isAway(dest, reason) {
			return
		}
		if skipRootOwned {
			if _, ok := allow.Match(root.OpWriteFile, rootAllowPath(dest, home)); ok {
				return
			}
		}
		ensureParent(dest)
		steps = append(steps, plan.Step{
			Op:            plan.WriteFile,
			Dest:          dest,
			Content:       strPtr(contentName),
			Owner:         own,
			Mode:          mode,
			SelfCheck:     scKind,
			ManagedMarker: marker,
			CreateOnly:    createOnly,
			Reason:        reason,
		})
	}
	addNpmrc := func(dest, mode, reason string) {
		ensureParent(dest)
		steps = append(steps, plan.Step{
			Op:      plan.MergeNpmrc,
			Dest:    dest,
			Content: strPtr(render.NpmrcSettings),
			Owner:   own,
			Mode:    mode,
			Reason:  reason,
		})
	}

	xdg := filepath.Join(home, ".config")
	if allowDir(pr.XDGConfigHome) {
		xdg = pr.XDGConfigHome
	}
	pnpmDir := pnpmConfigDir(home, pr.XDGConfigHome, allowDir(pr.XDGConfigHome))
	cargoHome := filepath.Join(home, ".cargo")
	if allowDir(pr.CargoHome) {
		cargoHome = pr.CargoHome
	}
	bunDir := home
	if allowDir(pr.XDGConfigHome) {
		bunDir = pr.XDGConfigHome
	}
	compBase, compExtra, compOutside := composerConfigDirs(r, pol, home, pr, inHome)
	var configNotes []string
	// other marks the steps that add makes for a file that a tool reads in
	// the other kind of session of this account: many people set
	// XDG_CONFIG_HOME in a shell start file, so a terminal and a cron job read
	// different files. This session does not read it, so it never stops the
	// apply (leaveUnread). Every file has its own text for unread, so one that
	// is refused leaves the next one alone, unless that one needs a folder
	// that only the refused one was going to make.
	other := func(unread string, add func()) {
		n := len(steps)
		add()
		for i := range steps[n:] {
			steps[n+i].Unread = unread
		}
	}
	otherXDG, sessions, example := "", "sessions without XDG_CONFIG_HOME", ", such as cron jobs"
	if pr.XDGConfigHome == "" {
		otherXDG, sessions = filepath.Join(home, ".config"), "sessions with XDG_CONFIG_HOME"
		example = " set to " + trust.Quote(otherXDG)
	}
	// DECISION FOR ERIC: v2 writes the files that this session reads. The
	// variable moves Bun's file, on macOS those of pnpm and Poetry too, and
	// with an unusual folder all that follow it. So twoPlaces lets add
	// write a file in dir, where this session reads it, and in otherDir. The
	// steps in second come after everything that this session reads.
	var second []func()
	twoPlaces := func(tool, dir, otherDir string, add func(dir, sessions string)) {
		add(dir, "")
		if pr.XDGConfigHome != "" && !underHome(home, pr.XDGConfigHome) || dir == otherDir || sameUserDirectory(r, pol, dir, otherDir) ||
			filepath.Base(dir) == filepath.Base(otherDir) && sameUserDirectory(r, pol, filepath.Dir(dir), filepath.Dir(otherDir)) {
			return
		}
		second = append(second, func() {
			other(tool+" in "+sessions+example, func() { add(otherDir, " for "+sessions) })
		})
	}
	if onWindows && pr.XDGConfigHome == "" {
		// Few people set the variable there, and only pnpm, Bun and RubyGems
		// follow it.
		otherXDG = ""
	}
	otherConfig := filepath.Join(home, ".config") // of a session without the variable, and of one that sets it to that

	// 1. npm (~/.npmrc, merged preserving user tokens, tightened to 0600).
	addNpmrc(filepath.Join(home, ".npmrc"), "0600", "npm user hardening")
	// npm, Bundler and RubyGems take HOME before USERPROFILE on Windows, and
	// sessions such as Git Bash have it, on a company's network maybe on
	// another drive.
	otherHome, awayHome := "", pr.Places.HomeAway
	if h := pr.Places.Home; allowDir(h) && !sameUserDirectory(r, pol, home, h) && !canHold(r, pol, h) {
		awayHome = h // such as /c/Users/ann, which is C:\c\Users\ann outside Git Bash
	}
	if awayHome != "" {
		configNotes = append(configNotes, "no settings for npm, Bundler and RubyGems in "+trust.Quote(awayHome)+", where they look because HOME names it: sch cannot write there")
	} else if h := pr.Places.Home; allowDir(h) && !sameUserDirectory(r, pol, home, h) {
		otherHome = h
		addNpmrc(filepath.Join(otherHome, ".npmrc"), "0600", "npm user hardening for sessions with HOME")
	}

	// 2. pnpm (config.yaml + rc).
	otherPnpm := pnpmConfigDir(home, otherXDG, true)
	if onWindows {
		if !allowDir(pr.XDGConfigHome) {
			pnpmDir = pr.Places.Pnpm
		}
		otherPnpm = pr.Places.Pnpm
	}
	twoPlaces("pnpm 11 and newer", pnpmDir, otherPnpm, func(dir, sessions string) {
		addWrite(filepath.Join(dir, "config.yaml"), render.UserPrefix+string(selfcheck.PnpmYAML), "0644", string(selfcheck.PnpmYAML), "", "pnpm 11+ hardening"+sessions, false)
	})
	twoPlaces("pnpm 10", pnpmDir, otherPnpm, func(dir, sessions string) {
		addWrite(filepath.Join(dir, "rc"), render.UserPrefix+string(selfcheck.PnpmRC), "0644", string(selfcheck.PnpmRC), "", "pnpm 10 hardening"+sessions, false)
	})

	// 3. Yarn (~/.yarnrc.yml).
	addWrite(filepath.Join(home, ".yarnrc.yml"), render.UserPrefix+string(selfcheck.Yarn), "0644", string(selfcheck.Yarn), "", "yarn hardening", false)

	// 4–5. Skip an out-of-scope reader instead of writing a shadow file.
	pipDir, poetryDir := probe.PythonConfigDirs(r, pol, home, pr.XDGConfigHome)
	otherPip, otherPoetry := probe.PythonConfigDirs(r, pol, home, otherXDG)
	uvDir, otherUV := filepath.Join(xdg, "uv"), filepath.Join(otherConfig, "uv")
	goDir, otherGo := filepath.Dir(goEnvPath(home, xdg)), filepath.Dir(goEnvPath(home, otherConfig))
	if onWindows {
		pipDir, poetryDir, uvDir, goDir = pr.Places.Pip, pr.Places.Poetry, pr.Places.UV, pr.Places.Go
		otherPip, otherPoetry, otherUV, otherGo = pipDir, poetryDir, uvDir, goDir
	}
	if compOutside {
		configNotes = append(configNotes, "active Composer configuration skipped because its directory is outside HOME. Only the base file is in scope")
	}
	if pr.CargoHome != "" && !allowDir(pr.CargoHome) {
		configNotes = append(configNotes, "Cargo gets no settings in this session, because CARGO_HOME names a folder outside HOME. ~/.cargo is for sessions without it")
	}
	if pr.XDGConfigHome != "" && !allowDir(pr.XDGConfigHome) {
		configNotes = append(configNotes, "pnpm, Bun and other tools that follow XDG_CONFIG_HOME get no settings in this session, because it names a folder outside HOME. ~/.config is for sessions without it")
	}
	if allowDir(pipDir) {
		twoPlaces("pip", pipDir, otherPip, func(dir, sessions string) {
			addWrite(filepath.Join(dir, pipFile), render.UserPrefix+string(selfcheck.Pip), "0644", string(selfcheck.Pip), "", "pip hardening"+sessions, false)
		})
	} else {
		configNotes = append(configNotes, "pip configuration skipped because its directory is outside HOME")
	}
	// On macOS pip 26.2 and newer follow XDG_DATA_HOME, and older ones do not.
	// sch does not know which of them this session starts.
	if newer := probe.PipDataDir(r, pol, home, pr.XDGDataHome); newer != "" && newer != pipDir && !sameUserDirectory(r, pol, newer, pipDir) {
		if allowDir(newer) {
			addWrite(filepath.Join(newer, "pip.conf"), render.UserPrefix+string(selfcheck.Pip), "0644", string(selfcheck.Pip), "", "pip hardening for pip 26.2 and newer in sessions with XDG_DATA_HOME", false)
		} else {
			configNotes = append(configNotes, "pip 26.2 and newer get no settings in this session, because the folder that XDG_DATA_HOME gives them is outside HOME")
		}
	}
	if allowDir(poetryDir) {
		twoPlaces("Poetry", poetryDir, otherPoetry, func(dir, sessions string) {
			addWrite(filepath.Join(dir, "config.toml"), render.PoetryConfig, "0644", "", "", "poetry age gate"+sessions, true)
		})
	} else {
		configNotes = append(configNotes, "Poetry configuration skipped because its directory is outside HOME")
	}

	// 6. uv (<xdg>/uv/uv.toml).
	twoPlaces("uv", uvDir, otherUV, func(dir, sessions string) {
		addWrite(filepath.Join(dir, "uv.toml"), render.UserPrefix+string(selfcheck.UV), "0644", string(selfcheck.UV), "", "uv hardening"+sessions, false)
	})

	pipConf, uvToml := "", ""
	if allowDir(pipDir) && !pr.PipConfigFile {
		pipConf = filepath.Join(pipDir, pipFile)
	}
	if !pr.UVConfigFile {
		uvToml = filepath.Join(uvDir, "uv.toml")
	}
	configNotes = append(configNotes, shorterWaitNotes(r, pol, uid, home, pipConf, uvToml, f)...)

	// 7. Bun (<XDG_CONFIG_HOME or home>/.bunfig.toml).
	otherBun := home
	if otherXDG != "" {
		otherBun = otherXDG
	}
	twoPlaces("Bun", bunDir, otherBun, func(dir, sessions string) {
		addWrite(filepath.Join(dir, ".bunfig.toml"), render.UserPrefix+string(selfcheck.Bun), "0644", string(selfcheck.Bun), "", "bun hardening"+sessions, false)
	})

	// 8. Bundler (~/.bundle/config).
	addWrite(filepath.Join(home, ".bundle", "config"), render.UserPrefix+string(selfcheck.Bundler), "0644", string(selfcheck.Bundler), "", "bundler hardening", false)
	if otherHome != "" {
		addWrite(filepath.Join(otherHome, ".bundle", "config"), render.UserPrefix+string(selfcheck.Bundler), "0644", string(selfcheck.Bundler), "", "bundler hardening for sessions with HOME", false)
	}

	// 8b. RubyGems (~/.gemrc), whose wait `gem install` takes since 4.1.0, and
	// Bundler too: it takes the longer one, so a project's own BUNDLE_COOLDOWN
	// cannot shorten it (MEASURED). RubyGems reads gem/gemrc in the XDG folder
	// only where there is no ~/.gemrc, so a new one would hide the person's.
	addGemrc := func(dest, sessions string) {
		ensureParent(dest)
		steps = append(steps, plan.Step{
			Op:      plan.WriteFile,
			Dest:    dest,
			Content: strPtr("gemrc"),
			Owner:   own,
			Mode:    "0644",
			Merge:   plan.MergeGemrc,
			Reason:  "rubygems waiting period" + sessions,
			Extra:   "gem install has no waiting period from sch then. To set it, add this line to the file: :cooldown: " + strconv.Itoa(policy.BundlerCooldownDays(f.opts.ReleaseAgeHours)),
		})
	}
	there := func(p string) bool {
		if uid == 0 { // root looks in no folder that its files may not go to
			h, err := r.OpenDir(filepath.Dir(p), pol)
			if err != nil {
				return false
			}
			h.Close()
		}
		data, err := probe.Content(r, p, plan.MaxPlanBytes)
		return data != nil || err != nil
	}
	dotGemrc, xdgGemrc, otherGemrc := filepath.Join(home, ".gemrc"), filepath.Join(xdg, "gem", "gemrc"), filepath.Join(otherConfig, "gem", "gemrc")
	if there(dotGemrc) || !there(xdgGemrc) && !there(otherGemrc) {
		addGemrc(dotGemrc, "")
	} else {
		twoPlaces("RubyGems", filepath.Dir(xdgGemrc), filepath.Dir(otherGemrc), func(dir, sessions string) {
			addGemrc(filepath.Join(dir, "gemrc"), sessions)
		})
	}

	if otherHome != "" {
		dest := filepath.Join(otherHome, ".gemrc")
		if own := filepath.Join(otherHome, ".config", "gem", "gemrc"); !there(dest) && there(own) {
			dest = own
		}
		addGemrc(dest, " for sessions with HOME")
	}

	// 9. Cargo (<CARGO_HOME>/config.toml + cooldown.toml).
	addWrite(filepath.Join(cargoHome, "config.toml"), render.UserPrefix+string(selfcheck.Cargo), "0644", string(selfcheck.Cargo), "", "cargo hardening", false)
	// DECISION FOR ERIC (D4): v2 renders $CARGO_HOME/cooldown.toml as a
	// template every run (tasks/cargo.yml:87-97). Here one without our marker
	// line is refused unless --accept-user-overwrite (then copied 0600 first).
	addWrite(filepath.Join(cargoHome, "cooldown.toml"), render.CargoCooldown, "0644", "", cargoCooldownMarker, "cargo publish-age gate", false)

	// 10. Composer (base config.json + optional extra COMPOSER_HOME when composer is installed).
	addWrite(filepath.Join(compBase, "config.json"), render.UserPrefix+string(selfcheck.Composer), "0644", string(selfcheck.Composer), "", "composer hardening", false)
	if compExtra != "" {
		addWrite(filepath.Join(compExtra, "config.json"), render.UserPrefix+string(selfcheck.Composer), "0644", string(selfcheck.ComposerHome), "", "composer home hardening", false)
	}
	// Without /etc/xdg Composer reads ~/.config/composer only in a session
	// that has an XDG variable, and ~/.composer in every other.
	if dot := filepath.Join(home, ".composer"); pr.HasXDGEnv && !pr.HasEtcXDG && pr.ComposerHome == "" && (pr.ComposerVersion != nil || pr.ComposerUnknown) &&
		compBase != dot && compExtra != dot && !sameUserDirectory(r, pol, compBase, dot) && !sameUserDirectory(r, pol, compExtra, dot) {
		other("Composer in sessions without an XDG variable, such as cron jobs", func() {
			addWrite(filepath.Join(dot, "config.json"), render.UserPrefix+string(selfcheck.Composer), "0644", string(selfcheck.ComposerHome), "", "composer hardening for sessions without an XDG variable", false)
		})
	}

	// 10b. Go file-backed go/env (decision 24: protects Go on macOS, --home-only,
	// and non-login/non-PAM shells; omits GOFLAGS=-mod=readonly).
	// Decision 39: an existing go/env keeps every key it sets; sch adds the
	// ones it does not set (after a 0600 copy, for remove). DECISION FOR ERIC
	// (decision 39 itself): v2's `go env -w` replaced the person's GOPROXY.
	twoPlaces("Go", goDir, otherGo, func(dir, sessions string) {
		dest := filepath.Join(dir, "env")
		if isAway(dest, "go") {
			return
		}
		ensureParent(dest)
		steps = append(steps, plan.Step{
			Op:      plan.WriteFile,
			Dest:    dest,
			Content: strPtr("go-env"),
			Owner:   own,
			Mode:    "0644",
			Merge:   plan.MergeGoEnv,
			Reason:  "go toolchain and checksum hardening" + sessions,
		})
	})

	// 11. Tool-gated configs (Maven, Gradle, NuGet) and user-owned npm global config.
	// The gates are v2's role's: mvn, gradle, dotnet or java found on the
	// searched PATH whoever else could write it, or an executable
	// $JAVA_HOME/bin/java, with nothing run (probe, decision 68).
	// Maven and Gradle take their home from the JVM's user.home, which is the
	// account's passwd home, not $HOME (as v2: docs/limitations.md). Their
	// files go there. Where that is outside the directory this run may write
	// below (--home-only with $HOME somewhere else), or the account database
	// gives a home that cannot be one (jvmHome is empty), they are left out
	// and a note says so: a file under $HOME would protect nothing. Root as
	// the caller never comes here with a tool found: it runs none
	// (rootToolFilesNote).
	var jvmNotes []string
	jvmOutside := jvmHome == "" || (inHome && jvmHome != home)
	jvmNote := func(tool string) {
		if jvmHome == "" {
			jvmNotes = append(jvmNotes, fmt.Sprintf("%s reads its settings below the account's home, and the account database gives none that can be a home directory; "+
				"%s is not hardened", tool, tool))
			return
		}
		jvmNotes = append(jvmNotes, fmt.Sprintf("%s reads its settings below the account's home %s, which is outside HOME (%s); "+
			"this run writes below HOME only, so %s is not hardened", tool, trust.Quote(jvmHome), trust.Quote(home), tool))
	}
	if pr.HasMaven {
		if jvmOutside {
			jvmNote("maven")
		} else {
			addWrite(filepath.Join(jvmHome, ".m2", "settings.xml"), render.UserPrefix+string(selfcheck.Maven), "0644", string(selfcheck.Maven), "", "maven: no http repositories (Maven 3.8.1 and later), checksums of Central enforced", false)
		}
	}
	if pr.HasGradle {
		gradleHome := ""
		switch {
		case allowDir(pr.GradleUserHome):
			gradleHome = pr.GradleUserHome // the directory gradle itself names
		case !jvmOutside:
			gradleHome = filepath.Join(jvmHome, ".gradle")
		}
		if gradleHome == "" {
			jvmNote("gradle")
		} else {
			addWrite(filepath.Join(gradleHome, "init.d", "supply-chain-security.gradle"), render.GradleInit, "0644", "", gradleInitMarker, "gradle: https only, no dynamic or SNAPSHOT versions", false)
		}
	}
	if pr.HasDotnet {
		dotnetHome := home
		if allowDir(pr.DotnetCLIHome) {
			dotnetHome = pr.DotnetCLIHome
		}
		nuget := filepath.Join(dotnetHome, ".nuget", "NuGet")
		if onWindows {
			nuget = pr.Places.NuGet
		}
		addWrite(filepath.Join(nuget, "NuGet.Config"), render.UserPrefix+string(selfcheck.NuGet), "0644", string(selfcheck.NuGet), "", "nuget: only nuget.org by default, signed packages only", false)
	}
	if allowDir(pr.NpmGlobalConfig) && pr.NpmGlobalIsUser {
		addNpmrc(pr.NpmGlobalConfig, "0644", "npm user-owned global config hardening")
	}

	for _, add := range second {
		add()
	}
	for _, name := range pr.Places.Far {
		configNotes = append(configNotes, farNote(name))
	}
	if len(away) > 0 {
		configNotes = append(configNotes, "no settings for "+strings.Join(away, ", ")+": APPDATA or LOCALAPPDATA is no folder on a drive of this machine, and sch does not write to a network share yet")
	}

	extra, wrapperNotes, err := wrapperPlan(r, pol, home, own, f, pr)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range extra {
		ensureParent(s.Dest)
		steps = append(steps, s)
	}
	notes := append(jvmNotes, probe.SkippedProtections(settings, pr)...)
	notes = append(notes, wrapperNotes...)
	notes = append(notes, configNotes...)
	if uid == 0 {
		// DECISION FOR ERIC (S3C2-9, D8): v2 run as root asks npm its version
		// as root (tasks/npm_versions.yml) and leaves out a key the npm it
		// finds would warn about. sch runs no tool as root (decision 1), so
		// the root invoker's npmrc files get both keys, as for an npm that
		// does not say its version, and this note says so. Reading the
		// version from .../node_modules/npm/package.json through the trust
		// walk (no exec) would close most of the gap, at the cost of a list
		// of paths root reads.
		notes = append(notes, rootNpmVersionNote, rootToolFilesNote)
		if len(r.WindowsDrives()) > 0 {
			notes = append(notes, rootInWSLNote)
		}
	}
	return &plan.Plan{Schema: plan.Schema, Steps: steps}, notes, nil
}

// rootNpmVersionNote is the root invoker's note about npm (S3C2-9, P1R1-6).
const rootNpmVersionNote = "npm version not known: sch runs no tool as root, so min-release-age, allow-git and ignore-extension are written, " +
	"as for an npm that does not say its version; npm 11.2.0 to 11.x warns about keys it does not know on every command"

// rootToolFilesNote: the per-user files that are written only for a tool the
// probe found. Root as the caller runs no probe (decision 1), so it writes
// none of them, wherever its home is, and says so (review 1 of v3/env-fixes,
// EF1-4).
const rootToolFilesNote = "maven, gradle and nuget: sch runs no tool as root, so it does not look for them, and their per-user files are not written"

// rootInWSLNote is all that sch says to root about the tools that WSL takes
// from Windows. For another account probe.copiesOfWindows names them, from the
// PATH of the session, which sch does not read as root.
const rootInWSLNote = "in WSL, npm or another tool can be the copy of Windows, which reads nothing that sch writes here. sch does not look for that as root. " +
	"If command -v npm shows a path on a drive of Windows, such as /mnt/c, it is that copy. sch verify, run as an ordinary account, checks each tool"

func countAllRefused(rs []report.Result) int {
	n := 0
	for _, r := range rs {
		if r.Outcome == report.Refused {
			n++
		}
	}
	return n
}

// passiveBareRootNpmGlobal inspects allowlisted locations with zero execs and
// zero file opens (safefs.Stat / fstatat only) for bare-root runs (P1R1-5).
// It stats child directory names via their parent before calling OpenDir so a
// root-owned symlink (e.g. /usr/local/etc -> /opt/secret) never even triggers
// a transient openat on the symlink target directory (P1R2-3). Precedence
// checks an existing root-owned /usr/local/etc/npmrc before the absent-/usr/etc
// NodeSource heuristic so RHEL/Fedora prefix=/usr/local hosts stay covered
// (P1R2-4).
func passiveBareRootNpmGlobal(r *trust.Resolver, allow root.Allowlist) string {
	openChildDir := func(parent, child string) (*trust.Handle, safefs.Kind, bool) {
		ph, err := r.OpenDir(parent, trust.Root())
		if err != nil {
			return nil, 0, false
		}
		if !allow.Resolves(parent, ph.Path()) {
			ph.Close()
			return nil, 0, false
		}
		ent, serr := safefs.Stat(ph, child)
		ph.Close()
		if serr != nil {
			return nil, 0, false
		}
		if ent.Kind != safefs.Directory {
			return nil, ent.Kind, true
		}
		full := parent + "/" + child
		ch, err := r.OpenDir(full, trust.Root())
		if err != nil {
			return nil, ent.Kind, true
		}
		if !allow.Resolves(full, ch.Path()) {
			ch.Close()
			return nil, ent.Kind, true
		}
		return ch, ent.Kind, true
	}

	usrEtc, usrEtcKind, usrOK := openChildDir("/usr", "etc")
	if usrEtc != nil {
		usrEtc.Close()
		return "/usr/etc/npmrc"
	}
	if localEtc, _, ok := openChildDir("/usr/local", "etc"); ok && localEtc != nil {
		e, err := safefs.Stat(localEtc, "npmrc")
		localEtc.Close()
		if err == nil && e.Kind == safefs.Regular && e.Info.UID == 0 {
			return "/usr/local/etc/npmrc"
		}
	}
	// On NodeSource Debian/Ubuntu containers npm reads /usr/etc/npmrc even when
	// /usr/etc has not been created yet. Only trigger when /usr/etc is absent
	// (not a symlink or file) and a root-owned /usr/bin/npm exists inside /usr/bin.
	if usrOK && usrEtcKind == safefs.Missing {
		if ub, _, ok := openChildDir("/usr", "bin"); ok && ub != nil {
			npmEnt, npmErr := safefs.Stat(ub, "npm")
			ub.Close()
			if npmErr == nil && npmEnt.Info.UID == 0 && (npmEnt.Kind == safefs.Regular || npmEnt.Kind == safefs.Symlink) {
				return "/usr/etc/npmrc"
			}
		}
	}
	return ""
}

func underHome(home, p string) bool {
	if plan.CheckPath(home) != nil || plan.CheckPath(p) != nil {
		return false
	}
	return p == home || strings.HasPrefix(p, home+"/")
}

// personalFile says that the settings file at path is there and is not one sch
// wrote, or cannot be told to be.
func personalFile(r *trust.Resolver, pol trust.Policy, path string, kind selfcheck.Kind) bool {
	h, err := r.OpenDir(filepath.Dir(path), pol)
	if err != nil {
		return false // no folder yet, or the step says what is wrong with it
	}
	defer h.Close()
	ent, data, err := safefs.ReadFile(h, filepath.Base(path), plan.MaxPlanBytes)
	if err != nil {
		return true
	}
	return ent.Kind != safefs.Missing && (ent.Kind != safefs.Regular || selfcheck.Classify(kind, data) != selfcheck.Ours)
}

func goEnvPath(home, xdg string) string {
	// Go's os.UserConfigDir() ignores XDG_CONFIG_HOME on macOS.
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "go", "env")
	}
	return filepath.Join(xdg, "go", "env")
}

func pnpmConfigDir(home, xdg string, useXDG bool) string {
	if useXDG && xdg != "" {
		return filepath.Join(xdg, "pnpm")
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Preferences", "pnpm")
	}
	return filepath.Join(home, ".config", "pnpm")
}

func trustedDirExists(r *trust.Resolver, pol trust.Policy, dir string) bool {
	h, err := r.OpenDir(dir, pol)
	if err != nil {
		return false
	}
	h.Close()
	return true
}

// farNote says which tools read their settings where sch does not write on
// Windows, because the session's variable name leads to no drive.
func farNote(name string) string {
	tools := map[string]string{"CARGO_HOME": "cargo", "COMPOSER_HOME": "Composer", "GRADLE_USER_HOME": "Gradle", "XDG_CONFIG_HOME": "pnpm and Bun"}[name]
	return "no settings for " + tools + " where this session reads them: " + name + " is no folder on a drive of this machine, and sch does not write to a network share yet"
}

// canHold reports whether files of the account can go to dir, or to a new folder
// of that name.
func canHold(r *trust.Resolver, pol trust.Policy, dir string) bool {
	for ; dir != "/" && dir != "."; dir = filepath.Dir(dir) { // no more is left of a drive that is not there
		h, err := r.OpenDir(dir, pol)
		if err == nil {
			defer h.Close()
			return unix.Faccessat(h.Fd(), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS) == nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return false
		}
	}
	return false
}

// composerConfigDirs implements files/user-config.sh's ucf_composer_base and
// ucf_composer_home rules so creating ~/.config/composer never hides an
// existing ~/.composer/auth.json.
func composerConfigDirs(r *trust.Resolver, pol trust.Policy, home string, pr probe.Result, inHome bool) (base, extra string, outside bool) {
	if onWindows {
		if pr.ComposerHome != "" && inHome && !underHome(home, pr.ComposerHome) {
			return pr.Places.Composer, "", true
		}
		if pr.ComposerHome != "" && pr.ComposerHome != pr.Places.Composer {
			extra = pr.ComposerHome
		}
		return pr.Places.Composer, extra, false
	}
	cfgDir := filepath.Join(home, ".config", "composer")
	dotDir := filepath.Join(home, ".composer")
	hasConfig := pr.HasConfigComposer || trustedDirExists(r, pol, cfgDir)
	hasDot := pr.HasDotComposer || trustedDirExists(r, pol, dotDir)
	base = cfgDir
	if pr.ComposerLegacyHome || (!hasConfig && (hasDot || (pr.Probed && !pr.HasXDGEnv && !pr.HasEtcXDG))) {
		// On minimal images without /etc/xdg or XDG_* vars, Composer reads
		// ~/.composer/config.json rather than ~/.config/composer/config.json.
		base = dotDir
	}
	if pr.ComposerVersion == nil && !pr.ComposerUnknown {
		return base, "", false
	}
	var ch string
	switch {
	case pr.ComposerHome != "":
		ch = pr.ComposerHome
	case pr.ComposerLegacyHome:
		ch = dotDir
	case pr.HasEtcXDG || pr.HasXDGEnv:
		xdg := pr.XDGConfigHome
		if xdg == "" {
			xdg = filepath.Join(home, ".config")
		}
		d := filepath.Join(xdg, "composer")
		if trustedDirExists(r, pol, d) || d == base || !hasDot {
			ch = d
		} else {
			ch = dotDir
		}
	default:
		ch = dotDir
	}
	// The base and extra names can reach the same config.json. A
	// duplicate write would give a single record conflicting histories.
	if ch != "" && ch != base && inHome && !underHome(home, ch) {
		return base, "", true
	}
	if ch != "" && ch != base && !sameUserDirectory(r, pol, base, ch) {
		extra = ch
	}
	return base, extra, false
}

// homes is where a caller's own files go.
type homes struct {
	dir  string // the caller's home: $HOME, or else its passwd home (decision 16)
	jvm  string // where Maven and Gradle read: the passwd home; $HOME for a uid with no account or when the lookup failed; empty when the account's home cannot be one
	note string // says when $HOME is not the account's home
}

// callerHome is where the caller's own files go (decision 16): the directory
// $HOME names, because that is where the tools read their per-user config;
// the account's home from the account database when there is no $HOME.
//
// sch never falls back from one to the other, because a file the tools do not
// read protects nothing: a $HOME that is not a clean absolute path is refused
// here, and a home that fails the caller's trust policy is refused when the
// steps are applied (plan.Executor, trust.Policy). The note says when $HOME
// is not the account's home.
//
// Only the caller's own half comes here. The root step (sch root-apply) takes
// nothing from the environment, and sch apply refuses to run under sudo, so a
// $HOME that sudo kept is never root's.
//
// DECISION FOR ERIC (rule 1.11): v2's role takes each account's home from the
// account database, and its harden.sh --home-only takes $HOME; v3 takes $HOME
// for every caller.
func callerHome(uid int) (homes, error) {
	env, _ := os.LookupEnv(homeVariable)
	env = unix.FromNative(env)
	pw, pwErr := passwdHome(uid)
	return homesFor(uid, asAccount(env, pw), pw, pwErr)
}

// rootShell is what root's shell says in the variables with which a tool reads
// its settings from another folder, and the home folder. sch only names them
// (root.Moved).
func rootShell() map[string]string {
	home := root.RootHome
	if hs, err := homeOf(0); err == nil {
		home = hs.dir
	}
	return map[string]string{"HOME": home, "COMPOSER_HOME": os.Getenv("COMPOSER_HOME"), "CARGO_HOME": os.Getenv("CARGO_HOME"), "XDG_CONFIG_HOME": os.Getenv("XDG_CONFIG_HOME")}
}

// farHome is a path on a network share, and none like \\?\C:\Users.
var farHome = regexp.MustCompile(`^[\\/]{2}[^\\/?.]`)

// checkHome is plan.CheckPath, with the reason in plain words for a home on a
// network share, which is a full path on Windows.
func checkHome(home string) error {
	if onWindows && farHome.MatchString(home) {
		return errors.New("it is on no drive of this machine, and sch does not write to a network share yet")
	}
	return plan.CheckPath(home)
}

// homesFor is callerHome's rule, on what it read: $HOME (empty when unset)
// and the account's home, or why there is none.
func homesFor(uid int, env, pw string, pwErr error) (homes, error) {
	if env == "" {
		return homes{dir: pw, jvm: pw}, pwErr
	}
	if err := checkHome(env); err != nil {
		return homes{}, fmt.Errorf("%s is %s, which cannot be the home directory: %v", homeVariable, trust.Quote(env), err)
	}
	switch {
	case errors.Is(pwErr, errNoAccount):
		return homes{dir: env, jvm: env, note: fmt.Sprintf("uid %d has no entry in the account database; its files go under HOME, %s", uid, trust.Quote(env))}, nil
	case errors.Is(pwErr, errAccountUnread):
		return homes{dir: env, jvm: env, note: fmt.Sprintf("%v, so whether the account has another home is not known; its files go under HOME, %s", pwErr, trust.Quote(env))}, nil
	case pwErr != nil:
		// The account has a home that cannot be one ("/", or not a clean
		// path). The JVM tools read there, and sch writes nothing there.
		return homes{dir: env, note: fmt.Sprintf("%v; the files go under HOME, %s", pwErr, trust.Quote(env))}, nil
	case env != pw:
		return homes{dir: env, jvm: pw, note: fmt.Sprintf("%s is %s and %s gives %s as this account's home; the files go under %[1]s, where the tools read them",
			homeVariable, trust.Quote(env), homeSource, trust.Quote(pw))}, nil
	}
	return homes{dir: env, jvm: pw}, nil
}

// errNoAccount: the uid has no entry in the account database.
// errAccountUnread: the account database could not be asked, so whether the
// uid has an entry is not known. The files go under HOME either way; the two
// are told apart so the note says which happened (rule 1.8; review 2 of
// v3/env-fixes, EF2-7: an unreadable /etc/passwd was reported as "no entry").
var (
	errNoAccount     = errors.New("no entry in the account database")
	errAccountUnread = errors.New("the account database could not be read")
)

var lookupUserHome func(string) (string, error) // test hook for passwdHome (nil uses user.LookupId)

func passwdHome(uid int) (string, error) {
	id := strconv.Itoa(uid)
	var home string
	var err error
	if lookupUserHome != nil {
		home, err = lookupUserHome(id)
	} else {
		home, err = systemHome(id)
	}
	if err != nil {
		return accountHome(uid, "", err)
	}
	return accountHome(uid, home, nil)
}

// accountHome is passwdHome's rule, on the account database's answer: the
// home it gave, or why the lookup gave none.
func accountHome(uid int, home string, lookupErr error) (string, error) {
	var unknown user.UnknownUserIdError
	switch {
	case errors.As(lookupErr, &unknown):
		return "", fmt.Errorf("uid %d: %w", uid, errNoAccount)
	case lookupErr != nil:
		return "", fmt.Errorf("uid %d: %w (%v)", uid, errAccountUnread, lookupErr)
	}
	if err := checkHome(home); err != nil {
		return "", fmt.Errorf("uid %d: its home in the account database, %s, cannot be a home directory (%v)", uid, trust.Quote(home), err)
	}
	return home, nil
}

// rootHalf computes and applies root's steps (or previews them), stopped
// between steps by a stop signal (signals.go).
func rootHalf(r *trust.Resolver, o root.Options, dryRun bool) []report.Result {
	allow := root.DefaultAllowlist()
	facts := root.Gather(r, allow, selfExe)
	ex := &root.Executor{Resolver: r, Allow: allow, DryRun: dryRun}
	if o.Configs && facts.HasRootHome && unix.Geteuid() == 0 {
		ex.RecheckPersonal = func() error { return rootConfigOverlap(r, false) }
		if err := ex.RecheckPersonal(); err != nil {
			return []report.Result{{Index: 1, Op: "record", Dest: filepath.Join(root.RootHome, ".config", verify.UserRecordSubdir, root.RecordName), Outcome: report.Refused, Detail: err.Error()}}
		}
	}
	return ex.Apply(stopCtx(), o, facts)
}

// notStartedLabel is the root half's heading when a stop signal came before
// it started (POL1-2, POL1-3).
const notStartedLabel = "== root's files: not started (a stop signal came first; nothing was changed)"

// cmdRootApply is the root half. It reads only Options, from stdin.
func cmdRootApply(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("root-apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "change nothing")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: sch root-apply [--dry-run] < options.json")
		return 2
	}
	if unix.Geteuid() != 0 {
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
	if isDevice(stdin) {
		// PL2-1: sch apply gives the options through a pipe.
		fmt.Fprintln(stderr, "sch root-apply: refused: standard input is a terminal or another device; the options are JSON on standard input (sch apply gives them through sudo), and nothing was changed")
		return 2
	}
	o, err := root.ParseOptions(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "sch root-apply: "+err.Error())
		return 2
	}
	if o.Wrappers {
		fmt.Fprintln(stderr, "sch root-apply: wrappers are personal only; refusing to replace system tools")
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

const personalHint = "if sudo is unavailable, preview user files with sch preflight --home-only. sch apply --home-only omits system files and the environment layer"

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
