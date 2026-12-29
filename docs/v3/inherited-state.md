# What a root `sch` inherits, and what it does with it

A root `sch` (`sudo sch root-apply` or `root-remove`, which `sch apply` and
`sch remove` start, or `sch apply` and `sch remove` run by root itself)
starts with process state its caller chose. Through `sudo`, that is what
`sudo` passes on: `sudo` resets the environment and its own signal handling,
but passes most of the rest on as the caller set it, and `sudo` restores the
caller's signal dispositions and mask before it starts the command. Each
item below says what root does with it: **reset** (root sets its own value
before it reads or writes anything), **refused** (root stops before writing
anything), or **accepted** (left as it is, and why that is safe). "Root as
the caller" means root running `sch apply` or `sch remove` itself: it can
set any of these for its own run, so only what a less privileged caller can
set matters there.

Evidence: MEASURED is a test or a run (named), CHECKED is read in the
source (Go 1.25, `sudo` 1.9), REASONED is neither.

| State | What root does | Evidence |
|---|---|---|
| Environment | **Accepted, unread.** Root's code reads no environment variable; the static test `internal/root/ambient_test.go` holds every use of the environment to a reviewed list. Root as the caller reads `HOME` for its own files (decision 16) and `SUDO_UID`, `DOAS_USER` and `PKEXEC_UID` only to refuse a run under them. `sch apply` starts `sudo` with `PATH=/usr/bin:/bin` and `LC_ALL=C` only, and `sudo` resets the environment again (`env_reset`). The Go runtime reads `GODEBUG`, `GOTRACEBACK`, `GOGC`, `GOMEMLIMIT` and `GOMAXPROCS` before `main`. A caller passes them to root through `sudo -E` or `sudo VAR=value sch ...` where their sudoers rule carries SETENV (which `ALL` implies), through `env_keep`, or as root itself; a rule for `sch` only, without SETENV, refuses both (MEASURED by the 2d-polish2 review, PL2-3). **Refused** (PL2-3): a root run with `GODEBUG` or `GOTRACEBACK` set and not empty exits 2 before it reads or writes anything, so no file root reads (some hold tokens) and no write it makes goes through a runtime they changed (traces it prints, how it manages memory, older defaults; `GOTRACEBACK=crash` makes a core). It cannot undo what the runtime did with them before `main`: it parsed them and started what they ask for at start-up (a trace on standard error, a core if it crashes there), before `sch` read anything but its own binary and environment. `GOGC`, `GOMEMLIMIT` and `GOMAXPROCS` change only speed and memory use, and are accepted. | MEASURED: `cmd/sch` `TestRootApplyIgnoresAmbientInput` (every upper-case name in the sources set to a hostile value: with `GODEBUG` or `GOTRACEBACK` set, refused with nothing changed and no value printed; with the rest, the same files, modes and record), `TestRuntimeEnvRefusal` |
| Resource limits | **Reset or refused** before anything is read or written (P2D1-1, P2D2-1, CLN1-3; [README](README.md)). A hard process limit so low that Go cannot start its first threads (about 6, in a user namespace) ends `sch` as it starts, before it reads or writes anything (POL1-9). | MEASURED: `internal/proc` `TestResetLimits*`, `TestCLN1_3*`; review 2d-polish-1 `nproc-*.out` |
| Signal dispositions | **Reset** at the start of every run that may write (`cmd/sch/signals.go`): SIGINT, SIGTERM, SIGHUP and SIGQUIT caught, the first one ending the run after the step in progress; SIGTSTP, SIGTTIN, SIGTTOU and SIGPIPE ignored as root while the command runs (POL1-1: caught, SIGTTOU looped), and SIGTTOU back to SIG_DFL once it has returned, before root writes its output (PL2-2); SIGXFSZ ignored (P2D1-1). **Accepted:** an inherited ignore of SIGHUP or SIGINT (`nohup`) is kept, and the run then goes to the end; Go replaces an inherited ignore of SIGQUIT and SIGTERM. The others do nothing to a Go program. | MEASURED: `cmd/sch` `TestInheritedSignalState` (plain, nohup), `TestSigDefaultMakesSIGTTOUStopAgain`, `TestCLN1_1*`, `TestPOL1_1*`, `TestPOL1_2*`, `TestPOL1_3*` |
| Signal mask | **Reset** for the four that stop a run: Go unblocks them on every thread as it starts. **Accepted** for SIGTSTP, SIGTTIN, SIGTTOU and SIGPIPE: root ignores them, and a blocked SIGTTIN or SIGTTOU counts as ignored for the terminal. | MEASURED: `TestInheritedSignalState` (blocked) |
| Pending signals | **Accepted.** `sudo` forks the command, and a fork starts with none pending. A stop signal pending as `sch` starts (root as the caller) is delivered when Go unblocks it, before `run` sets up its handling, and ends `sch` with Go's default before it reads or writes anything. Ignoring SIGTSTP, SIGTTIN, SIGTTOU or SIGPIPE discards one pending. | CHECKED (kernel `copy_process`, `do_sigaction`; Go `runtime/signal_unix.go`) |
| umask | **Accepted, no effect.** Every file and directory is created 0600 or 0700 and then given its mode with `fchmod`. Through `sudo` on Ubuntu, root's umask is 0022 whatever the caller's (000, 022, 077 and 777 all gave 0022: the PAM session sets it; MEASURED by the 2d-polish2 review, PL2-3); root as the caller keeps its own. In a person's own run, a umask that takes the owner's read permission (0777) made each new directory mode 0000, which `sch` could not open: it is now taken away again and the refusal says why (PL2-7). | MEASURED: `cmd/sch` `TestInheritedUmask` (0000, 0077, 0777: the same modes as 0022); `internal/safefs` `TestEnsureDirUnderAUmaskThatHidesIt` and the other umask tests in `internal/safefs` and `internal/root` |
| Working directory | **Reset** to `/` before anything is read (I4-d). | MEASURED: `TestApplyAsRootInvoker`, `TestRootApplyIgnoresAmbientInput` |
| Root directory (`chroot`) | **Accepted.** Only root can set it (sudoers `runchroot`, `sudo -R`), and then it chooses the tree that is hardened. | REASONED |
| Open descriptors above 2 | **Reset** to close-on-exec at start-up (root starts no process anyway). `sudo` closes them unless sudoers allows `-C`. | MEASURED: `TestMainMarksInheritedFDs`, `internal/proc` `TestSanitizeFDs` |
| Descriptors 0 to 2 | **Accepted.** Closed ones are opened on `/dev/null` by the Go runtime before `main`, so no file root opens takes the number its report goes to; `sudo` also opens them. Root reads only its options from stdin, and refuses a terminal or another character device there before reading (PL2-1: no one types them, and the stop signals cannot end such a read; `fstat`, not `ioctl`); a closed fd 0, which the Go runtime opens on `/dev/null`, is refused so too; a read that fails is refused before anything is written. A write to a closed pipe fails rather than ends root (SIGPIPE ignored). | MEASURED: `TestInheritedClosedStandardFDs`, `TestPOL1_1RootInTheBackgroundOfATerminal` |
| Controlling terminal, process group, session | **Accepted.** Root never opens `/dev/tty`. In the background of its terminal it is never stopped while its command runs (SIGTSTP, SIGTTIN, SIGTTOU ignored); once its records are written and its lock released, it writes its held output with SIGTTOU at its default, so with `stty tostop` it stops there, holding nothing, until it is brought to the foreground (PL2-2). A hangup's SIGHUP ends the run after the step in progress; the kernel sends SIGHUP and SIGCONT to an orphaned stopped process group, so a root stopped at its report ends at a hangup (REASONED). | MEASURED: `TestPOL1_1RootInTheBackgroundOfATerminal` (in the background: stopped as it writes, its record written, then in the foreground the report and exit 0; options from the terminal: refused before reading, in the foreground at once), `TestIsDevice`; the review's `bgjob` probe re-run (2e-macos-zshenv round 1) |
| Timers | **Accepted.** `sudo` forks, so no interval timer reaches root through it. SIGALRM, SIGVTALRM and SIGPROF from a timer root as the caller set do nothing to `sch`. | CHECKED (POSIX `fork`; Go `sigtable`) |
| Parent-death signal | **Accepted.** Cleared by the kernel when `sudo` (set-user-ID) is executed. Root as the caller can set one; SIGKILL there is the residual below. | CHECKED (kernel `commit_creds`, `begin_new_exec`) |
| Nice value, scheduling policy, I/O priority, CPU affinity, timer slack | **Accepted.** They change only how fast root runs. Residual: a slow run widens `sudo`'s two seconds between SIGTERM and SIGKILL after a SIGALRM (README, Signals). | REASONED |
| `oom_score_adj` | **Accepted.** A caller may raise its own, and root inherits it, so under memory pressure root is killed first. Residual, the same class as a control group's `memory.max`. | REASONED |
| Capabilities, securebits | **Accepted.** Only root can drop them (a container, `capsh`). A run without one it needs is refused where the kernel refuses it (EPERM), step by step, and the record says what was done. | REASONED |
| `no_new_privs`, seccomp, Landlock | **Accepted.** A caller who is not root can set `no_new_privs` (Landlock and an unprivileged seccomp filter need it), and then `sudo` cannot run anything as root. Root as the caller, or a container runtime: a refused system call fails a step; a filter that kills is the SIGKILL residual. | REASONED |
| Personality | **Accepted.** The kernel clears the flags that matter (`PER_CLEAR_ON_SETID`: address randomisation, `READ_IMPLIES_EXEC`, ...) when `sudo` is executed. | CHECKED (kernel `begin_new_exec`) |
| `PR_SET_THP_DISABLE`, `PR_SET_MDWE`, `PR_SET_SPECULATION_CTRL` | **Accepted.** These prctl settings survive fork and exec, so a caller's reach root. Transparent huge pages off and speculation mitigations change only speed; memory-deny-write-execute could only stop the Go runtime as it starts, before it reads or writes anything (Go maps no memory both writable and executable). | REASONED (PL2-3) |
| Control group | **Accepted, residual.** Through `sudo`, root runs in the caller's control group, where a caller with a delegated subtree can set `memory.max`, `pids.max`, `cgroup.kill` or `cgroup.freeze`: like a crash, that can stop a run between a write and its record (README, Signals). | REASONED |
| Namespaces | **Accepted.** A caller who is not root cannot reach root through `sudo` inside a namespace it made. Root of a user namespace is handled where it matters: its resource limits (CLN1-3) and the group outside its id map (decision 17). | MEASURED: `internal/root/userns_linux_test.go`, `internal/proc` `TestCLN1_3*` |
| Audit login uid and session id | **Accepted.** They only attribute root's actions to the person who logged in, which is right. | REASONED |
| SELinux or AppArmor context | **Accepted.** The host's policy (and `sudo`'s role and type options) decides it. | REASONED |
| Core dumps | **Reset:** the core size limit is 0 (P2D1-1). **Accepted:** a `core_pattern` that pipes to a handler is run whatever that limit; `systemd-coredump` keeps a root process's core readable by root only. `GOTRACEBACK=crash` reaches root only through `env_keep` or root itself. | CHECKED (kernel `do_coredump`); REASONED for the handler |
| Session keyring, locale | **Accepted.** Root uses no key and formats nothing by locale. | REASONED |

## Left open

Each of these can stop a root run between a write and its record, or slow
it, and none is reset; the README's Signals bullet says what a person sees
then (the file is left out of the record: the next apply records it as
already holding `sch`'s content, and remove leaves it).

- A SIGKILL: from root itself, a seccomp filter that kills, the OOM killer
  (raised by an inherited `oom_score_adj`), or `cgroup.kill`.
- A control group the caller was delegated: `memory.max`, `pids.max`,
  `cgroup.freeze`.
- `sudo`'s SIGKILL two seconds after the SIGTERM it sends on a SIGALRM, made
  more likely by a low nice value, an idle scheduling policy or I/O class,
  or a narrow CPU affinity, none of which root resets.
- `GOGC`, `GOMEMLIMIT` and `GOMAXPROCS`, through `sudo -E` or `sudo VAR=`
  with SETENV (which `ALL` implies), or `env_keep`: a tiny `GOMEMLIMIT` or
  `GOGC` slows root. `GODEBUG` and `GOTRACEBACK` are refused (PL2-3), but
  what the runtime did with them before `main` has happened.
- A `core_pattern` handler, run as root with root's memory whatever the core
  size limit (REASONED: no handler was tried).
