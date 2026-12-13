# supply-chain-hardening v3 (`sch`)

v3 is a single static Go binary, `sch`, built in gated steps on `v3/main`. It
implements `preflight`, `apply`, `verify`, `remove`, `root-apply`, and
`root-remove` with strict privilege separation between your user configs and
root-owned system configs.

## How it splits the work

- **`sch apply` runs as you.** It resolves `$HOME` (or your passwd home if
  `$HOME` is unset, noting when they differ and refusing invalid or untrusted
  paths), probes installed tools as you, and dry-runs your user plan first.
  Without `--skip-refused`, any user-half refusal stops immediately with zero
  `sudo` prompts and zero writes. Otherwise, for a real non-root apply it
  invokes a **single** `sudo -- <sch> root-apply` call (Decision 25), passing
  only typed JSON options on stdin with a fixed minimal environment and cwd
  `/`. `root-apply` runs its own internal dry-run check first; if root refuses
  without `--skip-refused`, neither half is written. `--skip-refused` applies
  every clean step, leaves refused files untouched, records only applied files
  plus declared policy intent (when at least one file step succeeded), and
  exits `1` if any step was refused. Your record is
  `<XDG config home>/supply-chain-hardening/record.json`, yours and 0600 in a
  0700 directory (XR1-1): it holds the SHA-256 of files that may hold a token,
  such as `~/.npmrc` and its 0600 copies. A config home `sch` makes is 0700,
  and the next apply narrows a record or record directory left wider.
  `--home-only` skips the root half and
  confines writes under `$HOME`. Started under `sudo`, `doas`, or `pkexec`,
  `sch apply` refuses ("run as yourself"). Bare-root runs (containers, CI)
  handle overlapping allowlisted root-home configs once inside the root half.
- **`sch root-apply` takes no content from anyone.** It changes directory to `/`
  and refuses unless its own executable is root-trusted. It reads nothing from
  the environment, `$HOME` included. Its only input is
  `{"release_age_hours": N, "env_layer": bool, "wrappers": bool,
  "accept_overwrite": [...], "skip_refused": bool}` on stdin (never a path), with `release_age_hours`
  in `1..8760`. It computes every step itself, from templates compiled into
  `sch`, those values, and facts it gathers: the wrapped tools in root-owned bin
  directories (judged by the trust walk; inspected, never run) and its own
  executable, the only source of a wrapper's bytes. Each step must be on the
  root allowlist and resolve there. Root's record and lock live in
  `/var/lib/supply-chain-hardening` on Linux and
  `/var/db/supply-chain-hardening` on macOS; root makes that directory
  (0755) when it is missing, never its parent. A root run that changes
  something holds an exclusive lock on `.lock` there (root-owned 0600, owner
  and mode set when root creates it), so concurrent runs cannot interfere and
  unprivileged accounts cannot block it: root only locks that file, never
  writes, chmods or chowns it, so its link count is not judged. Once locked,
  the file at `.lock` must still be the one locked (same device and inode,
  still linked); a remove that just unlinked it makes the run try again, and
  after three tries it refuses (XR1-6). A run with nothing to do takes no lock
  and creates neither. An existing file is replaced only if root's record
  (`record.json` there, root-owned 0644) says root wrote it, or it already
  holds the new content, or you passed `--accept-overwrite=<path>` (then a
  0600 copy is made first). Decision 2 amended by Eric 2026-12-09 (XR1-2,
  decision 28): the SHA-256 of every recorded file other accounts may not be
  able to read, and of every 0600 copy, is not in `record.json` but only in
  `record-private.json` beside it, root-owned 0600, so no other account gets
  a hash to test guesses against. A file's hash goes in `record.json` only
  when every account can read the file: its mode gives read to others and to
  its group, and to its owner when that is not root, and every directory
  above it gives search to the same classes. Anything else is private: a
  0640 `/etc/npmrc` with a token, a 0604 one (its group cannot read it:
  P2D2-5), a 0644 file under a 0700 or 0705 directory (XF1-2, P2D2-5), or a
  file that has, or has a directory above it that has, a POSIX ACL (P2D1-4:
  an ACL can shut out one account the mode bits let in); when root cannot
  tell, it counts as private. This is judged again on every
  apply, so a hash moves out of `record.json` when a directory above the file
  is closed later (P2D1-6). (The per-user record is the caller's own 0600
  file in a 0700 directory, so all of its hashes are private already.)
  `record-private.json` is the whole record, and root writes it first;
  `record.json` is its copy without the private hashes, written second, for
  the accounts that cannot read the first (P2D1-1). Root goes by
  `record-private.json` whenever it is there and readable, so a write of
  `record.json` that failed or never happened changes nothing. If
  `record-private.json` is missing or damaged, root goes by `record.json`:
  remove refuses each entry that needs a hash only the private record held
  (each refusal says how to end it, below) and removes the rest. A non-root
  `sch preflight` does not read it, and says that the private hashes were not
  checked (XF1-3). A root record in an earlier v3 format is refused as
  unreadable.
- **A root `sch` raises its caller's resource limits, or refuses** (P2D1-1,
  P2D2-1, CLN1-3; one residual below). `sudo` passes the caller's limits on,
  and a low file size or open file limit made root replace files and then
  fail before it wrote its record. Before it writes anything, `root-apply`, `root-remove`, and `apply`
  or `remove` run as root set the core dump limit to 0 (a process that reads
  root-only files never leaves a core); raise the file size, CPU time,
  real-time CPU time (Linux), address space and data limits to unlimited,
  and the open file and stack limits to at least 1024 and 8 MiB. Any of
  those that root cannot raise that far (a hard limit the caller lowered,
  where `sch` is not root of the initial user namespace, as in a rootless
  container) is refused before anything is written, and the refusal names
  it. The process limit is raised to unlimited where it can be (root of
  the initial user namespace, which the kernel does not hold to it anyway).
  Root of another user namespace (a rootless container, an unprivileged LXC)
  is held to it, and a thread past it ends `sch` with a fatal error, so
  there its soft limit is raised to its hard limit, and a hard limit under
  64 is refused before anything is written (CLN1-3; a root run has at most
  14 threads, MEASURED). A hard limit so low that Go cannot start its own
  first threads (about 6, MEASURED) ends `sch` with a fatal error as it
  starts, before it reads or writes anything (POL1-9). The residual: the
  kernel counts against that limit
  every process and thread of root's uid in the namespace, and holds the
  namespace to the limit of the one that made it, so with enough other
  processes of that uid running a thread can still fail to start part
  way. A write past a limit fails rather than kills (SIGXFSZ is
  ignored). No other limit can stop it: the resident set and file lock
  limits are not enforced; the pending signal limit holds back only queued
  signals (real-time ones, or `sigqueue`), which `sch` never sends (the Go
  runtime catches the real-time ones and does nothing with them), and a
  standard signal past it is still delivered, without its extra
  information (CLN1-7, POL1-10); and `sch` uses no locked memory, message
  queue, nice value or real-time priority. The rest of what a root `sch`
  inherits from `sudo` or its parent (the environment, signal dispositions
  and masks, the umask, the working directory, open descriptors, the
  terminal and its process group, scheduling, capabilities, the control
  group, namespaces, core dump settings and more) is listed item by item in
  [inherited-state.md](inherited-state.md), with what root does with each
  and the test that shows it where one can.
- **Signals** (CLN1-1, POL1-1 to POL1-3, PL2-1, PL2-2). Every run that may
  write (`sch apply` and `sch remove`, as root or not, and `root-apply` and
  `root-remove`) catches SIGINT, SIGQUIT, SIGTERM and SIGHUP from its start
  until it exits. The first one ends the run after the step in progress:
  each step not started, in either half, is reported as interrupted and
  changes nothing, each record is written for the steps done, a half not
  started yet does not start, and `sch` says which signal stopped it. The
  exit status is 1 when a step was interrupted; a signal that comes after
  the last step stops nothing, and the run keeps its own exit status (0
  included) with the same note (MEASURED by the 2d-polish2 review, PL2-4).
  A remove stopped so keeps its record for what is left, and the next
  remove finishes. Of these four, a SIGHUP or SIGINT the run was started
  with ignored (`nohup`, a background job of a non-interactive shell)
  stays ignored, and the run goes on to the end; Go cannot keep an inherited
  ignore of SIGQUIT or SIGTERM, so those always stop it. A command that
  reads all of its input from standard input before it starts
  (`root-apply`'s options, `sch apply --plan -`) refuses a terminal, or any
  other character device, there (exit 2) before reading (it asks `fstat`:
  root makes no `ioctl`): no one types that input, and while such a read
  waits the signals above cannot end it, because they end a run only
  between steps (PL2-1: ^C, ^\ and ^Z did nothing until ^D). A root `sch`
  ignores SIGTSTP, SIGTTIN, SIGTTOU and SIGPIPE while its command runs, so
  it is never stopped part way. They are ignored rather than caught: with
  `stty tostop`, a root `sch` in the background of its terminal that caught
  SIGTTOU spun at 100% CPU on its first write to the terminal, and no signal
  the caller could send stopped it (POL1-1). A root `sch` writes nothing to
  standard output or error until its command has returned, its records are
  written and its lock is released (with root as the caller, after both
  halves' records); it then puts SIGTTOU back to its default, with the
  sigaction system call itself (Go's `signal.Reset` does not undo an
  ignore: PL2-8), and only then writes what it held (PL2-2, DECISION FOR
  ERIC, the review's recommendation). In the background of a terminal with
  `stty tostop` it then stops ("Stopped (tty output)") holding nothing,
  with its work done and recorded, and brought to the foreground it prints
  its report and exits with its own status (MEASURED with sudo 1.9.15p5,
  `use_pty` and `!use_pty`: `sch` at 0.03 s of CPU, no "Broken pipe", exit
  0; options from the terminal: stopped at the refusal, exit 2). Before, it printed with
  SIGTTOU ignored: a `sudo` running it in a pseudo-terminal (`use_pty`,
  Ubuntu's default) spun at 100% CPU until the job was brought to the
  foreground, and with `!use_pty` spun and then said "sudo: unable to
  execute ...: Broken pipe" and exited 1 after root had written everything
  (MEASURED by the review, sudo 1.9.15p5). Not as root, those four keep
  their defaults: ^Z stops your own `sch` between two system calls until
  you resume it, and `sch` writes its own output only after its records.
  The caller reaches a root `sch` only through `sudo`, which relays SIGINT,
  SIGQUIT, SIGTSTP, SIGTERM, SIGHUP, SIGPIPE, SIGUSR1, SIGUSR2 and SIGCONT,
  and through the terminal it runs in (SIGINT, SIGQUIT and SIGTSTP from the
  keyboard, SIGHUP, SIGTTIN, SIGTTOU, SIGWINCH); the rest do nothing to a Go
  program. Residuals: SIGKILL, which no program can catch, and `sudo`'s
  answer to a SIGALRM from the caller: SIGHUP and SIGTERM to the command
  and, two seconds later, SIGKILL; a step still running then is ended
  there. The caller can make that likely: the scheduling class, nice value
  and CPU affinity of their own process are inherited by root (none needs
  privilege), and so is a host they load themselves (MEASURED by the
  review: SCHED_IDLE, nice 19, one CPU and two busy loops, then SIGALRM to
  their own `sudo`: 1 of 6 runs with `!use_pty` was killed between
  replacing `/etc/pip.conf` and writing root's record, 0 of 6 with
  `use_pty`). What is not a resource limit or a signal can still stop a run
  part way, as a crash or a power loss can: a control group the caller set
  up (`memory.max`, `pids.max`, `cgroup.kill`, `cgroup.freeze`). A run
  stopped between writing a file and writing its record leaves that file
  out of the record: the next apply records it as already holding `sch`'s
  content, and remove leaves it, with any 0600 copy beside it. A step whose
  write is refused after it copied the file names that copy in its
  refusal, in the person's half and in root's (PL2-5, ZSH1-3: the copy,
  which may hold a token, is in no record).
- **`sch verify`** checks what package-manager protections are active (table
  output or `--json`, plus `--strict`, `--fail-on`, `--quiet`, `--verbose`,
  `--apply-run`, `--release-age-hours`, `--home-only`). As root
  (`euid == 0`) it is strictly read-only and zero-exec, and compares each
  config file root's record lists with its recorded SHA-256, the private ones
  included; as a normal user it runs offline tool probes from `/`, reads
  optional policy intent from root and per-user `record.json`, and names the
  recorded files whose hashes only root may read as checkable only with
  `sudo sch verify`. `--home-only` changes nothing for a normal user. Root
  with `--home-only` checks its own home instead, as below
  ([Root's own --home-only](#roots-own---home-only)). A row it cannot
  confirm names the section of [not-confirmed.md](not-confirmed.md) that
  explains why, at the end of its detail and, in `--json`, in an
  `explained_in` field that only such rows have (decision 56; DECISION FOR
  ERIC: v2's rows have exactly four keys). **An agent asked why a row is not
  confirmed reads that section and answers from it.** Its "env layer
  propagation" row compares each variable's value in this shell with the
  env layer's, not only its presence: one set to another value (the
  session's own, a startup file read after the env layer, a session from
  before the last apply) makes the row `WEAK` and is named, never printed
  (ZSH1-4). DECISION FOR ERIC: v2's row compares presence only
  (`action/verify.sh` `scv_env_presence`).
- **`sch remove`** (`[--dry-run] [--home-only] [--forget=<path>]...`) reverts
  recorded hardening changes strictly from root's and your own record, in
  reverse order. Its rule, the same in both halves, is simple: it restores or
  deletes a file only when the file is exactly what `sch` last wrote and any
  0600 copy it would put back matches its recorded SHA-256. Then it restores
  the copy (and deletes it), strips `sch`'s intact block from an `npmrc` or
  `/etc/environment` (any lines you added stay), or unlinks a file `sch`
  made. A file that already held exactly `sch`'s content before `sch` wrote
  it stays, with the narrower mode or group apply replaced put back where
  that is safe, never another owner. A copy of an `npmrc` that `sch` had made
  or merged into before your edit holds `sch`'s block from that apply; it
  goes back without that block (P2C3-1).

  Anything else is refused, and remove changes nothing for that file: it was
  changed after `sch` wrote it, it is missing, its copy does not match or
  does not hold `sch`'s block intact (P2D1-2, P2D1-3), a later apply copied
  an edit of it aside (XR1-4), its entry does not say what was there before
  `sch` (XR1-3), the record cannot vouch for its hash, or it has an ACL a
  restore would not keep. The refusal says why, and names every copy `sch`
  made of the file, with its full path and whether it is still there.
  **There is one way out of every refusal:** make the file what you want by
  hand (one of the copies, say, or delete it), then run
  `sch remove --forget=<path>`. Remove handles that path as usual, and when
  it is refused again, that drops the path from `sch`'s record and touches
  no file, neither the file nor any copy; the copies stay until you delete
  them, and they may hold a token. The rest of the remove runs as usual.
  A refusal that only the real step meets counts the same (CLN1-2): a file
  bind-mounted over (EBUSY), an immutable file, a read-only file system.
  `--forget` is that way out only: a file remove can handle is handled as a
  remove without `--forget` would, and the report says `--forget` was not
  needed (P2D2-2), so it never drops a file remove can handle. It drops a
  file that still holds exactly what `sch` last wrote only when the real
  step is refused (such a file bind-mounted, say), and then the line says
  so and names each copy `sch` made, by path (POL1-4): `sch`'s content stays
  in place with no record naming it, a later apply records it as there
  before `sch`, and remove then leaves it. So make the file what you want
  first, as the way out says. In your own half, `sch` writes a file it
  cannot rename onto in place (decision 5), after a 0600 copy of it as it
  was; when that write fails part way, the step is refused ("may be
  incomplete", with the copy's path, which is kept: 2dpol2-1), and
  `--forget` does not drop that entry in the same run, because the step
  changed the file: the next remove sees the change, and `--forget` then
  drops it. A dry run cannot foresee a refusal only the real step meets, so with
  `--forget` it says what remove would do and that the path is dropped
  instead only if that step is refused when it runs. A `--forget` path in
  neither record is refused, and where a record was not read
  (`--home-only`, or a root half that failed) the refusal says which
  (P2D2-3). The path in the way out, and the path of each copy a refusal
  names, is one shell word: bare, single-quoted, or in `$'...'` when it
  holds a byte outside printable ASCII (bash, zsh and ksh read that form;
  dash and fish do not), so the way out can be pasted as printed (P2D2-6).
  A path inside the reason (what remove found) is not: it is in Go's
  quoting, and a reason that is not printable ASCII is quoted whole
  (CLN1-5).

  Remove removes empty directories created by `sch`, and removes
  `record.json` (plus `record-private.json`, `.lock` and the empty record
  directory for root) when nothing is left in it. It skips `sudo` when root
  has no record, and refuses under `sudo`/`doas`/`pkexec`.
- **`sch root-remove`** (`[--dry-run] [--forget=<path>]...`) is the zero-exec
  root removal half invoked by `sch remove` via `sudo -- <sch> root-remove`.
  It changes to `/`, checks `selfExe()` trust, reads zero caller env/cwd, and
  touches only paths on the root allowlist listed in root's trusted record.
  A `--forget` path not in root's record is passed over (`sch remove` refuses
  it if your record does not have it either), and one remove would not
  refuse is refused. `--forget` and `--dry-run` come on the command line,
  not on stdin as `root-apply`'s options do (decision 7): `sudo` logs them, a
  sudoers rule can allow or forbid them, and root opens no file by them; a
  forget only drops the entry of a file remove refuses (P2D2-4).
- **`sch preflight`** runs both halves as a dry run, and `sch` writes nothing.
  The package managers the user half asks their version (never as root) run
  as you, in `/`, with a fixed environment: Python with
  `PYTHONDONTWRITEBYTECODE=1`, so a pip under your HOME gets no bytecode;
  Composer creates and removes a temporary file in `/tmp`.
- Under a wrapped tool's name (`npm`, `pip`, `cargo`, ...) `sch` is that tool's
  wrapper; for now every wrapper refuses and exits 126. Under any other name
  that is not `sch` (or `sch-*`, `sch_*`, `sch.*`) it refuses with 126.

## Packages

| Package | What it does |
|---|---|
| `internal/trust` | The one trust rule, walked on descriptors from `/`: every component root's (or, for a user, the user's) and not writable by group or others; links judged by owner and read through their own descriptor (macOS 13+ via `freadlink`); `..` never above the root. A user's private group may be group-writable. For its own per-user files as the caller (`RootCaller`), root in a Linux user namespace accepts a group-writable directory whose group is outside the namespace's id map (see below); `root-apply` and every executable keep the plain rule. `OpenExec` and `ResolveExec` (for execute-only binaries such as `/usr/bin/sudo`) also refuse a file that is not executable or sits on a nosuid (user) mount. On macOS, an ACL that permits anyone to write is refused whoever runs `sch`: the ACL is read with `fgetattrlist(2)`, which answers any account that may stat the file, and the user half opens an execute-only binary such as `sudo` with `O_EXEC` to judge it (macOS 13 and later; before 13 it refuses such a binary, see Known limits). |
| `internal/safefs` | Changes inside trusted directory handles only: create or replace by a 0600 temporary file and `renameat2(RENAME_NOREPLACE)` (macOS `renameatx_np`), move-aside, a 0600 copy beside the original, a directory maker that never follows a link, the hard-link rule, a sweep of leftover temporary files, and (for the user's own files only) an in-place fallback where a rename is impossible. |
| `internal/proc` | The only way root starts a child: a just-judged native binary (executed through its descriptor on Linux), fixed environment, `/`, stdin `/dev/null`, a new session, a parent-death signal, a timeout. `main` first marks every inherited descriptor close-on-exec. |
| `internal/root` | The root half: `Options`, the allowlist, the template, facts, the record, and the executor. |
| `internal/plan` | The user half: the plan of a user's own files and its executor. |
| `internal/report` | One line of printable ASCII per step; content is never printed. |
| `internal/wrapper` | argv[0] dispatch to the wrappers (refusing for now). |
| `internal/verify` | Read-only offline verifier (root zero-exec mode + non-root tool probes, table and JSON formatting). |
| `cmd/sch` | `version`, `preflight`, `apply`, `verify`, `remove`, `root-apply`, `root-remove`. |

## Build

Go 1.25.14, the standard library and `golang.org/x/sys` only. The release
build is reproducible:

```bash
GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 go build -mod=readonly -trimpath -o sch ./cmd/sch
./sch version
./sch preflight
```

Set `GOOS`/`GOARCH` for `linux/amd64`, `linux/arm64`, `darwin/amd64` or
`darwin/arm64`. Other systems are not supported: the packages do not build there.
For `root-apply` to install wrappers (a later step), `sch` itself must be
root-owned in root-owned directories: root never copies an `sch` it cannot
trust.

## Test

Most tests build fake root trees with files owned by uid 1000 and 65534, and
some re-execute the test binary as uid 1000, so they need root. Run as a normal
user they skip; with `SCH_REQUIRE_ROOT_TESTS=1` a skip is a failure. Run them as
root only in a container or a throwaway VM; they touch nothing outside their own
directories under `/tmp` (and `/dev/shm` for the nosuid test).

```bash
go vet ./...
go test -race ./...                                    # as a user: root tests skip
SCH_REQUIRE_ROOT_TESTS=1 go test -race -count=1 ./...  # as root, in a container
go test -run '^$' -fuzz FuzzRootInput -fuzztime 60s ./internal/root   # as root
```

`TestRootSideReadsNoEnvironmentOrCwd` (`internal/root`) needs the `go`
command: it lists the import graph of `cmd/sch` for all four release targets
(`linux`/`darwin` × `amd64`/`arm64`, `-mod=readonly`, refusing any `vendor/`
tree, unexpected module, or unbuilt `.go` file such as cgo), type-checks every
package in it, and fails on any identifier used from `os`, `syscall`,
`golang.org/x/sys/unix`, `os/exec`, `os/user`, `flag`, `path/filepath`, `time`
and the other watched packages that is not on the reviewed list in that test,
each entry with its reason, enforced argument/assignment invariants, and the
functions it may appear in. Watched functions may not be leaked as values or
through closures, deny-listed method names (`Chdir`, `Run`, …) may not be
reached through interfaces, a path resolved against the working directory must
be an allowed constant absolute path, and directory descriptors must come from
a trusted handle or `openat` (never a constant or unreviewed `int`). `cmd/sch`'s
`TestRootApplyIgnoresAmbientInput` is the behavioural half: root-apply under a
hostile working directory and an environment that sets every upper-case string
in the sources writes exactly what a clean run writes, from `/`.

Fuzz targets: `FuzzOpenPath`, `FuzzLinkTarget` (`internal/trust`);
`FuzzRootInput`, `FuzzRootOptions`, `FuzzAllowlistMatch` (`internal/root`);
`FuzzParse` (`internal/plan`). `FuzzRootInput` feeds arbitrary bytes to
root-apply's input and checks that every byte root then writes comes from the
compiled template, the parsed options, the running `sch`, or the files it
moved or copied. CI (`.github/workflows/go.yml`) runs vet for every target,
gofmt, the dependency check, the tests as the runner user and again as root on
Linux and macOS, reproducible double builds of every target, and a job that
fuzzes each target for 10 minutes on each push to `v3/main` that changes Go
code, `go.mod`, `go.sum` or the workflow (and on demand).

## Root in a user namespace

Some agent VMs run every command as root inside a user namespace, with a home
that root owns, that is writable by its group (mode `2770`), and whose group is
outside the namespace's id map. That group has no number inside the namespace,
so no process can take it there (who can still hold it is below). For
**root's own per-user files, when root is
the caller of `sch apply`**, the trust rule accepts such a directory. Every
part of this must hold, and anything else is refused as "writable by group":

- `sch` runs as root, and root owns the directory;
- `sch` is in a user namespace (`/proc/self/gid_map` is not the identity map);
- the directory's group reads as the kernel's overflow id
  (`/proc/sys/kernel/overflowgid`, normally 65534);
- the gid map gives the overflow id a number of its own: otherwise the
  kernel rejects that number outright (`EINVAL`), so it cannot be asked
  below, and every command, read-only ones included, refuses the directory
  (decision 56);
- none of `sch`'s own groups (real gid, effective gid, supplementary groups)
  reads as the overflow id;
- the directory has no POSIX ACL, access or default;
- the kernel refuses (`EPERM`) to set on the directory the group number it
  reads as, and does set the owner the directory already has.

What it is not used for:

- **`sch root-apply`** (root's system files) never accepts such a directory.
- **No executable is trusted through it.** Root as the caller, with `sch`
  under such a home and without `--home-only`, is refused up front: the running
  `sch` is not one root trusts. Use `--home-only` there. Root's own
  `--home-only` does run tools (decision 38), so decision 21's reasoning that
  root runs no child process no longer covers it (decisions 40 and 21, review
  AVM1-5): what covers it is that a tool, its interpreter, the directories
  and links on their way are judged by the root tool rule, which refuses a
  group-writable directory such as this home (a tool or a config below it is
  not run or not given); that root runs no tool at all unless `HOME` passes
  the same rule (decision 56); and that root gives its tools no location
  from its environment ([Root's own --home-only](#roots-own---home-only)).

What `sch` cannot see: who else holds that group. A process keeps the groups
it held when it entered the namespace, and the kernel grants it their access.
Outside the namespace the group is an ordinary one: an account there that is
in it, and can reach the directory, can write it too. `sch` can read only its
own groups. It refuses when it holds such a group itself. Beyond that it
relies on nobody but root holding the group: no other process in the
namespace, and no account outside it that can reach the directory. Whoever
holds it can write root's home there, with or without `sch`.

The last part asks the kernel with `fchownat` on the directory. Known network
filesystems (`NFS`, `CIFS`, `SMB`, `SMB2`, `AFS`, `kAFS`, `CODA`, `CEPH`, `9p`,
`NCP`) and FUSE, whatever its mount options, are refused before `fchownat` via
`fstatfs` (decision 21). The Hatch VM's home is btrfs (FROM REPORTS, 2026-12-05
probe), so it is not refused. Read-only `sch preflight` and
`sch apply --dry-run` check every non-mutating precondition and skip `fchownat`
so directory change times are untouched (note: a directory whose `65534` group
is actually mapped inside the namespace previews with an unverified note on
preflight/dry-run, shows in `sch verify` as a `WEAK` row it could not confirm
([not-confirmed.md](not-confirmed.md#home-writable-by-a-group-sch-cannot-place)),
and is refused by real `sch apply` before writing). Real
`sch apply` caches each verified `fchownat` result on the resolver keyed by
`(dev, ino, uid, gid, mode, ctime)` — one `fchownat` pair on a steady-state
re-apply, or re-probed when creating top-level entries advances the home's
`ctime`.
Where the kernel's own permission check decides the call (measured: a local
filesystem shared in from outside the namespace), it cannot change the group:
for a group inside the map the call names the group the directory already has,
and for one outside it the kernel grants the call only to a member of the group
named, which the part above rules out. The owner question succeeds and changes
nothing but the directory's change time. The filesystems listed above, where
a server decides the call, are refused before it is made. Not measured: such a
filesystem missing from that list, or a filesystem mounted inside the
namespace; if the call is granted there, `sch` refuses the directory (not
`EPERM`), and its group may have changed.

A file `sch` creates in such a directory, when the directory is setgid, gets
that same group from the kernel. `sch` leaves it: the kernel will not set a
group it has no number for.

A file `sch` rewrites and keeps lines of (a merged npmrc, `/etc/environment`)
keeps its old group where `sch` may give it one, and nobody can read it who
could not before. Run by an ordinary account, `sch apply` cannot give a file
a group that account is not in. One more group is not kept, in `sch apply`
and in `sch root-apply` alike:
inside a user namespace, a group that reads as the overflow id. That number
may stand for a group outside the id map, and setting it would give the file
the namespace's own group of that number, which is another group. A file
whose group is not kept gets the group a new file gets (root's, for a system
file), and its group and other bits keep only what both had. A file that
really belongs to the namespace's own group of that number is treated the
same way and loses its group access: `sch` does not ask the kernel which of
the two it is, because the one question `sch` could ask as itself is a write to
the old file. Where the kernel's overflow id cannot be read and the id map does not
show the initial namespace, the number an outside group reads as is not
known, and no group is kept.

## Hosts where only the home survives

Some agent VMs are rebuilt between sessions and keep only the home directory.
What `sch` wrote under the home is still there afterwards; what root wrote is
not, and neither is `/usr/local/bin/sch`. Nothing runs on a schedule there, so
the agent runs `sch` itself at the start of a session. Keep a copy of `sch`
under the home, for example `~/.local/bin/sch`. `tests/env` runs both shapes
below.

- **Root is the only account, and nothing outside the home lasts** (root in a
  user namespace, as above):

  ```bash
  ~/.local/bin/sch apply --home-only
  ```

  Exit status 0 means the files under the home are in place. The system files
  and the env layer are not written: they would be gone at the next boot.

- **An ordinary user with sudo:**

  ```bash
  sudo install -o root -g 0 -m 0755 ~/.local/bin/sch /usr/local/bin/sch
  sch apply
  ```

  The first line gives root a copy it can trust; `sch apply` from the copy
  under the home then hands that one to sudo. Without it, `sch apply` exits 1
  and prints that line. Both lines can be run at every start: a run with
  nothing to do changes nothing.

  - **Other phase-1 hardening defaults:** system npmrc merges preserve existing
    non-conflicting settings and narrower modes (`0600`/`0640`) without widening,
    warning with key labels only when a world-readable file carries credentials
    (decision 22, `B+`); `npmrc` merges strip `before` spellings (with a `0600`
    copy), emit `ignore-extension=true` on npm 12+ / `< 11.2` / unknown versions,
    and warn on wildcard `min-release-age-exclude` globs; user applies write
    file-backed `go/env` (`~/.config/go/env` on Linux, `~/Library/Application Support/go/env`
    on macOS) with `GOTOOLCHAIN=local` and checksum defaults, omitting `GOFLAGS`
    (decision 24). An existing `go/env` that `sch` did not write is merged
    (decision 39): every key in it stays, with its value, and the keys
    `sch` sets that it lacks are added below a comment line, with a 0600 copy
    of the old file beside it. `sch remove` puts that copy back while the file
    is still what `sch` wrote. `go env` reads the result (MEASURED with go
    1.25.14). `sch verify` reports a kept `GOTOOLCHAIN` other than `local` as
    a GAP, and a kept `GOSUMDB=off` or `GONOSUMDB`/`GOPRIVATE` pattern the
    same way it reports one set anywhere else. DECISION FOR ERIC: v2 replaced
    such a file, the person's `GOPROXY` included; a kept `GOPROXY`,
    `GONOPROXY` or `GOINSECURE` is not graded (as in v2).
  - **Files v2 wrote:** a per-user file whose first line is the header v2's
    `harden.sh` or role writes (`# Managed by supply-chain-harden`, and the
    other headers `internal/selfcheck` lists) counts as one `sch` may replace,
    as its own header does: no copy, no refusal. `cmd/sch`'s
    `TestV2HardenFilesAreRecognised` checks each per-user file v2's
    `harden.sh --home-only` writes, from its captured output in
    `cmd/sch/testdata/v2-harden-home-only`.

## Root's own --home-only

Decision 38. On an agent VM where root is the only account and only the home
lasts, root's `sch apply --home-only` and `sch preflight --home-only` read
the tool versions they need, and root's `sch verify --home-only` checks the
home's files and runs each tool, as they do for an ordinary user. Without
`--home-only`, root keeps decision 1: zero-exec. Nothing detects the
environment (decision 19): the flag decides. Under `sudo`, `doas` or
`pkexec`, `sch verify --home-only` refuses (exit 2): it checks the caller's
own home.

**Which tool root runs (decisions 38, 40, 56).** A tool runs only when every
part of its path is root's and not writable by group or others: each
directory from `/` down, every link on the way and the link's owner, and the
file, which must be a regular executable file on a mount without `nosuid`.
None of them may sit on an idmapped mount: there `fstat` shows that mount's
view of the owner, and through another mount the same file may belong to
another account (`idmapped` among its mount's options in
`/proc/self/mountinfo`, found by the mount id `statx` gives; a mount `sch`
cannot place is refused too). A read-only mount counts for nothing (decision
40): an ordinary user can make one (a disk image on macOS, attached without
`sudo`; a `udisks` mount on Linux), with any owner on its files. A file that
starts with `#!` is judged with its interpreter, by the same rule, up to four
deep. The interpreter must be a clean absolute path. For `#!/usr/bin/env X`,
`env` is judged, and so is the first `X` along the child's `PATH`, as `env`
itself searches it (an `X` that is missing there does not stop the search).
An `env` with an option, or an `X` that is a path or holds `=`, is refused.
There is no exception for an owner or a group that reads as the overflow id
(`nobody`, 65534): inside a user namespace that number stands both for every
id outside the namespace's map and for the namespace's own `nobody`, and
neither the file nor the account list tells them apart, so `sch` cannot
confirm that root is the only account able to change such a file
([not-confirmed.md](not-confirmed.md#why-sch-does-not-assume-root-is-the-only-account)).
A group-writable directory is refused here even where decision 17 accepts it
for root's own files (DECISION FOR ERIC: "not writable by others" read
strictly). A tool that fails is not run: `sch verify` still finds it, and its
rows are GAPs (decision 41) that name the path that failed and what `fstat`
showed (an owner other than root, a group or every account that may write
it, a `nosuid` or idmapped mount), or what `sch` could not establish; each
says what would settle it and names its section of
[not-confirmed.md](not-confirmed.md). None tells root to run `sch` as
someone else: on an agent VM root may be the only account (review AVM2-3).
`apply` and `preflight` print a note for each one they would have run (a
directory on `PATH` that fails is not searched there, so a tool only in it
gets no note). On an ordinary machine `sch` is not in a user namespace and
the same rule holds; macOS has no user namespaces or idmapped mounts.

**One HOME rule for the tools (decision 56).** Root runs no tool unless
`HOME` and every directory above it are root's and not writable by group or
others (`trust.Root()`), in `sch apply`, `sch preflight` and `sch verify`
alike. A tool reads its configuration below `HOME`, and some of it names code
to run. Decision 17's exception, a group outside the namespace's id map, is
for root's own files only: `sch apply` asks the kernel before it writes them,
and the read-only commands do not ask (decision 21), so they could not give
apply's answer; for the tools, every command refuses such a `HOME`. `apply`
and `preflight` print one note saying why no tool ran; `verify`'s tool rows
are GAPs that say it. A `HOME` of Hatch's shape (`0:65534`, mode `2770`)
therefore runs no tool, while `sch apply --home-only` still writes root's own
files there when the kernel confirms the group is outside the map. DECISION
FOR ERIC: the stricter answer was chosen; the alternative is the kernel's
answer in the read-only commands too, which decision 21 rules out.

**What it does with Hatch's image (FROM REPORTS, 2026-12-12 probe).** Hatch
runs root in a user namespace whose maps are `0 131072 65536`, so 65534 has
a number there. `/opt/hatch-image/bin` and its `npm` (a link to
`npm-package/bin/npm-cli.js`, `#!/usr/bin/env node`) and `bun` are owned
`65534:65534` on a read-only overlay; `node` is `/usr/bin/node`, root's. Root
does not run npm or bun (their owner is not root), and their rows are GAPs
saying so. It would run a root-owned tool, but on Hatch it runs none: the
home is `0:65534` mode `2770` (the HOME rule above), and three mounts sit
below it (decision 46). `tests/env`'s `hatch` builds that shape in nested
user namespaces: `apply --home-only` writes the home's files, `verify`
shows npm and bun as GAPs, a root-owned tool runs with a root-owned home in
the same map, and every command refuses the tools with a group-writable home,
whether its group is outside the map or the namespace's own.

**A mount below HOME (decision 46).** With `--home-only`, root runs no tool
while the mount table of the mount namespace `sch` runs in shows a mount
point below `HOME` (Linux: `/proc/self/mountinfo`, its octal escapes
decoded; macOS: `getfsstat`). A tool run as root reads its configuration
below `HOME`, and a mount there holds whatever its maker put in it (review
AVM2-4: a volume a desktop user's label puts at `~/.config`). `HOME` itself
being a mount is fine (Hatch's home is a btrfs volume), and so is a mount
above it. `HOME` is compared as the trust walk resolved it, links followed.
`apply` and `preflight` print one note that names the mounts (up to eight);
`verify`'s tool rows are GAPs that name them. A table that cannot be read
runs no tool either. `sch` looks once, before the tools run: a mount made
below `HOME` while they run is not seen.

**Where `PATH` comes from.** Root's own `PATH`, then `sch`'s default
directories for the home (as for a user), each kept only when it passes the
rule above and is not on a `nosuid` mount. That list is the child's `PATH`
and the list `env` searches. A tool in a directory that fails is still found
by name, from the unfiltered list, and is not run.

**Root takes no location from its environment (decision 40).** As root,
`sch` takes no location for a tool's data from its environment or from a
config file: the child gets `HOME`, `PATH` as above, `PYTHONNOUSERSITE=1`
(MEASURED: `python3 -m pip` as root otherwise reads
`~/.local/lib/python3.*/site-packages`), and the offline settings it gives an
ordinary user's tools, and none of root's `XDG_*` variables or any other
variable that names a path (`COREPACK_HOME`, `NPM_CONFIG_*`, `npm_config_*`
and the like). A Corepack shim gets only `~/.cache/node/corepack` under the
checked `HOME`, and only when every directory and file in it is root's and
not writable by group or others, with no link or special file, on a mount
without `nosuid` (at most 20000 entries). Otherwise it gets a directory that
does not exist, prints no version, and its rows say why.

**What this does not judge (known limits, decision 46).** The libraries
and modules a tool loads from its own install tree (a Python package, a node
module, the dynamic loader and shared libraries), and code that a tool's own
config names (npm's `node-options` can make node load a file; Yarn's
`yarnPath` and plugins): `sch` judges the tool's path and interpreter, and
the home's files only as root's rule for its own files does (decision 17
included), not what those files name. `HOME` itself is root's
environment's (`su -m` keeps the caller's); `sch` judges it with the root
rule before anything below it is used. `root-apply` and `root-remove` run no
tool; their syscall set is unchanged.

`tests/privsep` runs `apply`, `verify` and `preflight --home-only` as root
with mallory's directories first on `PATH` (`v3-05`, `v3-09`), and with
root's `XDG_CACHE_HOME` and `COREPACK_HOME` naming a read-only bind of
mallory's Corepack cache and a read-only bind of her directory first on
`PATH` (`v3-10`); with `V3_ROOT_TOOLS=1` each exec must pass R1's test with
its interpreter, and the product may walk any path but read only what
judging a tool needs; selftest cases `m67`-`m73` show a run that breaks
either is flagged (`m72`, `m73`: the root product's `fchownat` on a
descriptor, which no rule makes now, review AVM2-5). `tests/env`'s `hatch`
runs the root tool rule, the HOME rule and decision 46 as described above.

## What verify reports for a tool it cannot fully check

A protection `sch` cannot confirm is a GAP (decision 41), with the reason and
what to do. Each such row names the section of
[not-confirmed.md](not-confirmed.md) that explains its reason in plain words
(what it means, what is still in force, what `sch` cannot know, what would
settle it): at the end of its detail, and in `--json` in the row's
`explained_in` field (decision 56). The table's footer names the page
whenever a row does. When someone asks why a row is not confirmed, read that
section and answer from it.

- **A tool root would not run** (see above): the row names the path that
  failed and what `fstat` showed, or what `sch` could not establish, and what
  would settle it. With a `HOME` that fails the HOME rule, or a mount below
  it, every tool row says that instead.
- **A tool that gives no version:** the row says so and what to run (`X
  --version`). A Corepack shim with no cached release (Corepack stays
  offline, `COREPACK_ENABLE_NETWORK=0`, so it downloads nothing): run `X
  --version` once with the network on, as this account, so Corepack caches
  it. When the cache was there but failed the trust rule, the row says that
  running it would not change this, and what would (review AVM2-3): for
  root, a tool installed outside Corepack, since root takes only
  `~/.cache/node/corepack`, and only when every directory from `/` down to
  it is root's and not writable by group or others (on Hatch,
  `/home/hatch` is group-writable, so no tool runs at all).
- A missing or wrong config file stays a GAP whatever the tool does: such a
  row names the file first (for example `~/.npmrc missing
  ignore-scripts=true`), then the tool's reason, and is classed as config.
- **Corepack.** `pnpm` and `yarn` run through Corepack find their release in
  Corepack's cache: for a user `COREPACK_HOME`, else
  `$XDG_CACHE_HOME/node/corepack`, else `~/.cache/node/corepack`. `sch`
  passes that directory to the child as `COREPACK_HOME` when it passes the
  user's trust rule (for root, only the cache under `HOME`, as above), with
  `COREPACK_ENV_FILE=0` and `COREPACK_ENABLE_AUTO_PIN=0`; otherwise it passes
  a directory that does not exist, and the row says why.
- **Cargo.** Cargo does not read `cooldown.toml` (MEASURED on cargo
  1.100.1: an invalid value in `$CARGO_HOME/cooldown.toml` leaves `cargo`
  exiting 0, where the same value in `config.toml` fails it with exit 101;
  Cargo's documentation lists `registry.global-min-publish-age` in
  `config.toml`, "Respected as of 1.100+", and never names `cooldown.toml`).
  Only `cargo-cooldown` reads that file, when a wrapper routes `cargo`
  through it, and v3 has no wrapper before Phase 3. So the row is a GAP that
  says nothing in force reads the file, even when the value in it is right.
  DECISION FOR ERIC: whether to write `registry.global-min-publish-age` to
  `config.toml` for Cargo 1.100 and later.
- **Bun.** `bun run` installs a missing package at run time (auto-install),
  and `bunx` fetches and runs a package. Both rows are GAPs that need a
  wrapper; the wrapper rows themselves are unchanged.

## Known limits

- macOS: no `O_PATH`, so a directory on the way must be readable; `freadlink`
  requires macOS 13 (Darwin 22) or later (older macOS refuses cleanly instead of
  trapping); macOS 15 is measured in CI while 13 and 14 are not (no GitHub
  runner label exists); no parent-death signal for a child; a binary is
  executed by its path after the trust walk.
- macOS: the env layer is `sch`'s block in `/etc/zshenv` (decision 33;
  DECISION FOR ERIC, below). No macOS shell reads `/etc/profile.d` or
  `/etc/environment`, and a stock Mac has neither. Every zsh reads
  `/etc/zshenv` first, before any other startup file: login or not,
  interactive or not, `zsh -c`, scripts, `zsh -f`, `env -i zsh`, and zsh
  started by python, node, `sudo zsh -c` or `ssh`; bash, sh (bash on macOS),
  zsh as `sh` and `sudo -i` never read it (MEASURED on macos-15.8.2, zsh 5.9,
  probe runs 48672760582 and 48625859967). A stock Mac has no `/etc/zshenv`,
  no package claims it (`pkgutil`), and the system's data templates hold
  none, so an update is not expected to touch it (inferred). So on macOS
  `sch apply` writes, by default, a block between `# BEGIN SUPPLY CHAIN
  HARDENING (managed by sch)` and its END marker, holding the profile.d
  script's variables with the same values. Each line fills in its variable
  only where the environment does not have it (decision 35):
  `[ -n "${NAME+x}" ] || export NAME='value'`, single-quoted, so zsh expands
  nothing in the value. A value the session already has, even an empty one,
  is kept: a child `zsh -c` or zsh script keeps the `GOPRIVATE` or `GOPROXY`
  a `~/.zshrc` set, as the children of a Linux login shell do, and a
  variable something unset is filled in again by the next zsh. A zsh started
  with none of them (`env -i zsh`, a launchd job running zsh) gets every
  value (MEASURED on macos-15 by go.yml's job "default apply on a stock Mac",
  `tests/zshenv/macos.sh`; on Linux zsh 5.9 by the root tests). Root checks
  every line of the block against exactly that grammar before it writes, and
  runs no shell; `sch verify` and the tests read the same grammar and no
  other. The line runs under every zsh option, on and off, and each
  single-letter flag, as a stock zsh does but for tracing (`xtrace`,
  `verbose`), which shows it (`tests/zshenv/optmatrix.py`, MEASURED on
  macos-15 and on Linux zsh 5.9: 1195 invocations). Where there is no
  `/etc/zshenv`, root makes it, 0644 root:wheel, holding the block only, and
  `sch remove` deletes it (lines the host added later stay). Where there is
  one, the block goes first in the file (decision 37) and every byte of the
  host's follows unchanged. The file is then root's, and its mode and group
  are kept but narrowed, never widened: group and other write and every
  execute bit go (0664, 0666 and 0755 become 0644), and a note says so where
  other accounts may not read it, since their zsh then skips it. Its
  extended attributes and file flags are not kept, and a hard link to it
  keeps the old file under its other name. `sch remove` takes the block out
  and gives back the host's bytes exactly, with the narrowed mode, owned by
  root (MEASURED by review 2E-zshenv-1). A later apply replaces the block
  where it is; if the host has since put lines above it, the apply says how
  many, since a `return` among them keeps zsh from the block (ZSH1-7). First,
  not last (decision 37): a `return`, `exit`, an `alias export=:`, an
  unterminated heredoc or a trailing backslash above the block keeps zsh
  from it (MEASURED), and host files do return early for non-interactive
  shells; below it, only lines that could change anything anyway can change
  its values. Root does not take, before anything is written, a
  `/etc/zshenv` that is a link (nix-darwin's) or not a regular file, one
  holding a CR, a NUL or invalid UTF-8, a half-marked or doubled block,
  another tool's look-alike marker (v2's ansible one included), one larger
  than it reads (16 MiB), one with an ACL or a mode it does not keep, and one with a
  `/etc/zshenv.zwc` beside it, which zsh reads in place of the file when it
  is not older (MEASURED). With the default env layer, `sch apply` then
  goes on with the rest of the run and leaves the env layer out: the file's
  line says why, a note says what to change and names `--env-layer=false`,
  and `sch verify` shows the layer as a gap, saying why (decision 36); a
  preview says the layer would not be written (ZSH2-5). An error of reading
  or writing the file is not the host's file: it refuses the run, default or
  not (ZSH2-6). With `--env-layer` asked for, or a variable only the env
  layer exports, it is refused, as any refused step is. Every refusal of the
  env layer names the way out in one step: `--env-layer=false`, which writes
  no env layer, with `--python-safe-path=false` and
  `--uv-exclude-newer-env=false` where one of those is on (ZSH2-5). Where
  root's record names the file (an earlier apply wrote the block) and the
  host has since changed it so, the block that apply wrote stays in force
  with its values (MEASURED by review 2E-zshenv-2): `sch apply` neither
  updates it nor, with `--env-layer=false`, takes it out, and its line, the
  note and `sch verify` say so (ZSH2-4). `sch preflight` as the person reads
  `/etc/zshenv` as the person: where that account may not read it (mode
  0600, an ACL denying it, an owner denied by 0044), its line is `unchecked`,
  not a refusal, and says what root's apply does then (ZSH2-1). `sch verify`
  reads the file as far as root takes it, so a block root wrote in a large
  file is not a gap; past that, it says the file is larger than sch takes
  (ZSH2-3). `sch remove` says when a
  `/etc/zshenv.zwc` is beside the file: zsh reads it in place of the file,
  so one compiled after an apply keeps the block in force until it is taken
  away (ZSH1-6). Where the block is written, would be, or is there,
  `apply` and `preflight` print one note that a bash or sh
  not started from a zsh, and a GUI app or launchd job started without a
  shell, get only the config files: such a program reads no startup file,
  and a launchd job running `env` saw none of the block's variables
  (MEASURED). `sch verify` checks the block, compares each variable's value
  in this shell with it, and says, under bash or sh, that this shell read
  none of it, naming `$SHELL`. Only protective variables count (decision
  43, on both platforms): a session value of one that is weaker than the
  block's, or that sch cannot compare with it, or one unset, is WEAK,
  naming it. A value at least as strict (decision 45: a longer age gate, an
  earlier upload cutoff, install scripts off, a non-empty
  `PYTHONSAFEPATH`, more Composer events skipped) is a note on the row,
  naming it; the other protective variables have no order, and any other
  value of one counts. The env layer's seven preferences
  (`NPM_CONFIG_AUDIT`, `NPM_CONFIG_FUND`, `NPM_CONFIG_SAVE_EXACT`,
  `NPM_CONFIG_UPDATE_NOTIFIER`, `PYTHONDONTWRITEBYTECODE`,
  `PIP_DISABLE_PIP_VERSION_CHECK`, `UV_LINK_MODE`) protect nothing: a
  session's own value of one, or one unset, is a note on the row, naming
  it, that does not count against the host (`internal/verify/envclass.go`
  gives each its reason). No value is printed. `--python-safe-path`, `--uv-exclude-newer-env` and
  `--agent-host` only add variables to the env layer, so on both platforms
  they are refused (exit 2, nothing changed) where it is not written
  (`--env-layer=false`, `--home-only`), and `root-apply` refuses
  `env_layer:false` with either variable on (POL1-7). go.yml's job
  "default apply on a stock Mac" runs this on macos-15, and the end-state
  checks run zsh as a login shell, interactive and with `-c` (and bash and
  sh) on it and compare every variable of the block with the values they
  write down. DECISION FOR ERIC: v2's `harden.sh`, its macOS path, keeps
  the env layer in an env file the caller sources (and in `$GITHUB_ENV` on
  GitHub) and writes no shell file; v2's role refuses macOS; and where v2's
  role merges a block (`/etc/environment`, blockinfile) it goes at the end
  of the file, where here it goes first.
- macOS ACLs (MEASURED on macos-15, arm64 and Intel, as the runner account
  and as root; 13 and 14 are inferred): every caller reads them with
  `fgetattrlist(2)`, trapped directly as syscall 228 as `freadlink` is (Apple
  does not promise syscall numbers). Three answers read as "no ACL":
  `ENOTSUP`; a well-formed reply whose returned attribute set leaves
  `ATTR_CMN_EXTENDED_SECURITY` clear, which is xnu's answer for every file
  that has no ACL, on APFS as on FAT and ExFAT (xnu sets that bit only when
  the filesystem gave it an ACL); and an ACL whose entry count is
  `KAUTH_FILESEC_NOACL`, which `kauth.h` defines as "no ACL", as distinct
  from an empty one, and which xnu sends on purpose (MAC2-3, read in the
  xnu-11417 source). Every other error refuses, and so does every malformed
  reply: a size under the fixed part or past the buffer, an ACL outside the
  reply, or the attribute bit set with an ACL of length 0 (decision 32). A
  filesystem that enforces ACLs but gives `fgetattrlist` none would read as
  no ACL; none is known.
- macOS inherited ACL entries (decision 31; MEASURED on macos-15 in CI, as the
  runner account and as root, including the dry run's model of what a file
  inherits through directories it would make): the mode bits do not mask an
  entry a new file inherits (`file_inherit`), so a new 0600 file under "allow
  read" is readable by the entry's account. Each file `sch` makes or rewrites
  (a new file, a merge's rewrite, a 0600 copy, a record) is judged, with its
  final mode, by the entries it inherits, and refused before anything is
  written when one of them is an allow entry that grants a right beyond
  reading (write, append, delete, attributes, security, owner), or that grants
  reading while the mode does not let owner, group and others all read (0600,
  0640; also 0604, where the mode keeps the file's group out). So a 0644
  config under an inherited read entry is written and carries the entry; a
  0600 `~/.npmrc`, record or copy there is refused. Deny entries are kept: a
  file that carries exactly the entries its directory passes on is rewritten
  and gets them again, so a home whose inheritable entries are deny-only
  converges (a second run changes nothing). A file is not rewritten when one
  of its entries already reaches past its mode, or when it has entries the
  rewrite would drop (its own, or inherited ones its directory no longer
  passes on) other than read grants on a file everyone may read: dropping a
  deny entry could let someone read it. A dry run judges the same entries,
  also through directories it would make, so a refusal without
  `--skip-refused` still means zero writes. Each refusal names the entry as
  `ls -le` numbers it and the command that removes it: `chmod -a# N <path>`
  for one entry (a directory's entry that a new file would inherit, or a
  file's own entry that reaches past its mode), and `chmod -N <file>` for
  entries of a file's own that a rewrite would not keep, such as a deny entry
  (MAC2-4); with `sudo` first when root runs `sch`. The trust walk's refusal
  of a directory or file whose ACL lets another account write names that
  entry and its command too; it also refuses an `only_inherit` entry, which
  does not apply to the directory itself. Every path in a command is one
  shell word that bash and zsh read back as printed (`$'...'` for a path with
  a byte outside printable ASCII), and the line stays printable ASCII, so it
  can be pasted. Removing one entry can bring up the next refusal (another
  entry of the file's own, the one its directory would pass to the rewrite,
  or a deny entry a file kept from a directory entry since removed), again
  with its command. Directories `sch` makes inherit entries too
  (`directory_inherit`). One that would take an allow entry with a right
  beyond reading is not made (the trust walk would refuse it); read-only
  entries are kept, so the entry's account may list such a directory, and
  pass through it with `search`, whatever its mode. Such a directory also
  passes the entry on to every file made in it later, by `sch` or by another
  tool: a 0600 secret that `cargo login` or Composer writes there would be
  readable by the entry's account. So in a real run, the first refusal for an
  inherited entry also lists each directory the run made and kept that would
  pass an allow entry on to a 0600 file made in it or in a directory made in
  it, each with its own `chmod -N <dir>` (every entry of a directory `sch`
  has just made came from its parent). After those commands and the
  refusal's own, a 0600 file another tool makes there carries no entry
  (MAC2-1, MEASURED on macos-15). Without `--skip-refused` a run that refuses
  makes no directory, so there is none to list; directories an earlier run
  made are not listed. The user half removes again a directory it made that
  is left empty after a file in it was refused for these entries. The 0600
  per-user record is judged with the rest of the user half, in the dry run,
  through the directories the run would make for it: a record that would be
  refused is a refused step (`refused record ...`), so without
  `--skip-refused` nothing is written (MAC2-2). With `--skip-refused` the
  other files are written and the record is not, and the run exits 1; `sch
  remove` cannot take back what that run wrote, and a later record lists
  those files as there before `sch`. No record directory is left behind.
  Root does not remove its directories, nor list them: they are in root's
  record and `sch remove` takes them away, and the stock root directories it
  writes in carry no inheritable entry (MEASURED on 15 and 26 by review 1).
  The residual: where an administrator has added an inheritable read entry to
  one of them (`/private/etc`, `/private/var/root`), a directory root makes
  under it, such as `/private/var/root/.cargo`, keeps its copy of the entry
  until `sch remove`, and a 0600 file another root tool writes there before
  then (`sudo cargo login`) carries it; no refusal lists it with its `chmod
  -N` (inferred from the user half's MAC2-1 measurement; root's case not
  measured). Nor are directories listed that `sch` did not make: one that
  macOS or another tool made under the entry after it was added, such as a
  folder in `~/Library/Application Support`, `~/Library/Caches` or
  `~/Library/Preferences`, or `~/Library/Application Support/go` when the `go`
  command made it, holds its own copy and passes it on in the same way. `sch`
  names such a directory only when it is refused a file in it, with the `chmod
  -a# N` for that directory's copy; it does not look for the others (`chmod
  -N` on each, or `ls -le` to find them, is the person's to run).
- macOS execute-only binaries: the user half judges `sudo` (04511) through an
  `O_EXEC` descriptor (macOS 13 and later, from xnu-8792's headers; measured on
  15 only). macOS 12 has no `O_EXEC` (the bit opens `O_RDONLY` there, read in
  the xnu-8020 source, not measured), so there the user half refuses an
  execute-only binary it cannot open, `sudo` included: `sch apply` cannot start
  the root half on macOS 12, and `--home-only` is not affected. A binary it can
  open neither way on 13 and later (0100, which only root may run) is judged by
  `fstatat`, without its ACL; the user half cannot run it. Root judges the
  `sch` binary it is handed, ACL included, but not the `sudo` that started it.
- Account lookups read `/etc/passwd` and `/etc/group` only (a static binary has
  no NSS): an LDAP or sssd account has no passwd home here. `sch apply` then
  uses `$HOME` and says so in a note; with no `$HOME` either, it refuses. The
  same holds where `/etc/passwd` cannot be read, and the note says that
  instead. In both cases Maven's and Gradle's files go below `$HOME` too; a
  JVM that takes another home for the account (its NSS home) does not read
  them there.
- Gradle and Maven take their home from the passwd entry, not from `$HOME`,
  so their two files go below the passwd home. They are not written, and a
  note says so, where `$HOME` is another directory and the run writes below
  `$HOME` only (`--home-only`), and where the passwd entry's home cannot be a
  home directory (`/`, or a path that is not clean). If the passwd home fails
  the trust rule, that step is refused, and with it the whole run.
- Root as the caller, without `--home-only`, runs no tool, so it does not
  look for Maven, Gradle or NuGet and writes none of their per-user files,
  wherever its home is. A note says so. With `--home-only` it runs the tools
  that pass decision 38's rule ([Root's own --home-only](#roots-own---home-only)).
- `root-apply` executes no wrapped tool when gathering facts (inspected only);
  runtime tool checks belong to the wrappers (step 4).
