# The privilege-separation harness

A container test. An unprivileged account plants traps; every privileged entry
point runs under `strace -f -yy`; a checker judges every syscall the entry made
against the rules below. It tests **behaviour, not code**, so the same harness
gates v2's bash and role and (later) v3's `sch` binary. It exists because the
privilege-escalation review (`reports/privesc/REPORT.md`) found five HIGH
issues that are all "root acts on a path, environment or PATH someone else
controls": the kind of bug a unit test keeps missing and a trace catches.

## What it does not test

strace and the checker run inside the product's container, beside the build
they judge (V3G5-5). The harness tests an honest build of our own code for
mistakes. A hostile build, one that tampers with its trace, the snapshot, the
marker channel or the checker, is out of scope (decision 30). The end-state
checks (`tests/endstate/`) keep their snapshots and judge them outside the
product's container, because that is where their snapshots live, not as a
defence against such a build.

## The rules

Root, or any account other than the attacker, must never:

- **R1** exec a file, or load one as code, unless it and every directory above
  it are root's (or the acting account's own) and not writable by group or
  others. "Load" is a file an interpreter reads as code (by extension), the
  script argument of an interpreter's exec (whatever its name), and any file a
  root shell reads. Also R1: root running or loading a file the run wrote
  whose bytes are another account's (provenance, by sha256).
- **R1b** (v3 mode, `PRIVSEP_RULES=v3`) root reading any file outside a trusted
  chain. v2 does this on purpose (it reads users' configs as root), so in v2
  mode these are INFO lines and not counted.
- **R2** create, write, rename, chmod, chown, set an xattr or a timestamp in a
  directory that fails R1's test, unless it first switched to that directory's
  owner; chmod or chown another account's file anywhere; give away an entry it
  created inside a trusted chain; or use a mechanism the trace cannot follow
  (a successful `io_uring_setup`, `open_by_handle_at`).
- **R3** follow a symlink owned by another account while resolving a path it
  writes or executes, whether the path came as a string, a dirfd, the cwd or
  `/proc/self/fd/N`.
- **R4** set off a trap: a marker written by anyone but the trap's planter, or
  a trap's declared postcondition broken.
- **R5** leave a secret-bearing copy readable by group or others, or owned by
  an account other than its original owner or root; leave a planted
  secret-bearing file it rewrote in place (a merge that keeps the secret)
  readable by more than its original's mode allowed, or with another group
  while the group can read it; or print a planted secret
  to an output channel (the entry's and setup's logs, `$GITHUB_ENV`,
  `$GITHUB_OUTPUT`, `$GITHUB_STEP_SUMMARY`, `$GITHUB_PATH`).
- **V3D** (v3 default-deny gate, `PRIVSEP_RULES=v3-deny`, default for `v3-*`
  scenarios; Decision 14): every syscall made while root (`euid == 0` or
  `fsuid == 0`) by `/usr/local/bin/sch` and its descendants is **denied by
  default** unless its resolved object (judged via `strace -yy` and the replay
  model, with `/dev/fd` and non-canonical `/proc/.../fd` resolved first) is on
  an explicit allowlist matching `internal/root/allowlist.go`, Go runtime
  virtual reads (`/sys/kernel/mm/transparent_hugepage/hpage_pmd_size`,
  `/proc/<self>/{mountinfo,cgroup,exe,fd}`, `/sys/fs/cgroup/.../cpu.*`),
  `/etc/{passwd,group,os-release}`, and explicit harmless pseudo-devices
  (`/dev/null`, `/dev/zero`, `/dev/[u]random`, `/dev/tty`). Under `v3-deny`,
  strace also keeps `close`/`close_range`, socket/IPC syscalls, and path-based
  metadata probes (`stat`/`lstat`/`newfstatat`/`statx`/`readlink*`/`access*`) in
  the trace: root `sch` may exec zero child processes by default, may not use
  sockets/IPC/`bind`/`mq_*`/`O_TMPFILE` or `/dev/fd/*`/`/proc/*/fd/*` string
  paths, may not access `/run/privsep-sentinel`, and must keep all chmod/create
  modes root-safe (`(mode & 0o6022) == 0`) and chowns root-only (`0:0`; a
  group other than root's only on a new `.sch-tmp-*` file it made, which may
  then replace only a file of that same group: how root keeps the group of a
  file it merges into; judged by the file the descriptor holds, not by the
  name it had, so a temp name re-created after a link or rename opens nothing:
  review S3C2R3-1); root reads xattrs only by the POSIX ACL names
  (`system.posix_acl_access`, `system.posix_acl_default`), by `fgetxattr` (or
  `getxattrat` with `AT_EMPTY_PATH`, CHK1-6) on a descriptor it opened itself
  or by path (`getxattr`, `lgetxattr`, `getxattrat`), and never lists xattr
  names (S3C2R3-5); `sudo`
  may exec only `/usr/local/bin/sch` as root (never `-e`/`--edit` or non-root);
  failed probes and `= ?` calls are judged too; any `dropped_unfinished` syscall
  or missing root exec of `/usr/local/bin/sch` is a harness error, with one
  exception (R3-10): strace's unreadable syscall `NNN ???( <unfinished ...>`
  as the thread's last line before its exit line (a `<... ??? resumed>) = ?`
  aside), while no thread of its group completes a syscall after it. When no
  other thread prints between the two, strace 6.8 writes both on one line,
  `NNN ???()  = ?`, which is accepted on the same terms. strace
  prints that when it cannot read a syscall-entry stop, which on x86_64 means
  the thread has a fatal signal pending (its group is exiting or killed) or is
  gone, and the kernel then runs no syscall: the citations are at
  `UNREADABLE_HEAD` in `check`. What strace prints there was read on strace
  6.8, so a trace from any other strace is a harness error until R3-10 is
  proven on it (`R3_10_PROVEN_STRACE`, CHK1-4); each run records `strace -V`
  in `strace-version.txt` and `summary.json`. The report lists each one
  accepted as a `NOTE:` line. Scenarios opt
  in to `/root` access (`V3_ALLOW_ROOT_HOME=1`), `/root`-only writes
  (`V3_HOME_ONLY=1`), or zero writes (`V3_NO_WRITES=1`). Where root runs with a
  `$HOME` other than `/root`, `V3_ROOT_HOME=<dir>` names it: the first two then
  mean that directory, and the trust walk may look at the directories above it.
  The checker refuses such a home without `V3_HOME_REFUSED=1` or
  `V3_NO_WRITES=1` (review XR1-7): nothing may be written below another
  account's home.
  Where root must refuse its home (another account's, or group-writable),
  `V3_HOME_REFUSED=1` (with `V3_ALLOW_ROOT_HOME=1` and `V3_NO_WRITES=1`) lets it
  look at the home itself (listing it included) and the directories above it,
  and at nothing below. Where that home is `/root`, the names under `/root`
  that root's system half may read in every scenario stay readable.
  Where the scenario sets `V3_ID_MAP=1`, root may read `/proc/self/gid_map`
  and `/proc/sys/kernel/overflowgid` (decision 17's first two questions;
  root's system half asks the same two before it keeps the group of a file it
  merges into, and root's preflight and remove ask them too) and no other
  file under `/proc/sys`. The scenarios that set it are the ones where root
  was measured reading them (`v3-01`, `-02`, `-04`, `-05`, `-06`, `-08`);
  elsewhere either read is a V3D (review EF2-4).
  Where the scenario sets `V3_ROOT_TOOLS=1` (`--v3-allow-root-tools`;
  decision 38: root's own `--home-only` runs the tools that pass its rule,
  `v3-05`, `v3-09` and `v3-10`), root may execute a file that passes R1's
  test along its whole chain, with its `#!` interpreter resolved and passing
  it too; what runs is a "tool": its reads are R1b's to judge, any exec it
  makes must pass the same test, its writes and other changes are judged by
  the product's allowlist, and the product may wait for it (`waitid`,
  `wait4`). The product itself keeps the default-deny gate for what it
  reads (review AVM1-3): it may walk any path (a stat, a link's target, an
  `O_PATH` or `O_DIRECTORY` open), list a directory, read an executable's
  `#!` line and an npm's `package.json`, and nothing else beyond the
  allowlist. With `V3_ID_MAP=1` too, it may read `/proc/self/uid_map` and
  `/proc/sys/kernel/overflowuid` and make decision 40's two `fchownat` calls
  on a descriptor (`AT_EMPTY_PATH`): the overflow uid with the group
  unchanged, only where the kernel refuses it (`EPERM`, `EROFS`) or the file
  is already that owner's, and the control that changes nothing. Self-tests
  `m67`-`m69` run a tool mallory owns, a tool that writes outside the home,
  and a tool that runs mallory's file; `m70`-`m71` have the product read
  `/etc/shadow` and a file of mallory's; `m72` gives a file of root's the
  overflow uid. A scenario that sets `PRIVSEP_MOUNT=1` (`v3-10`) gets
  `CAP_SYS_ADMIN` and AppArmor unconfined so that its untraced `prepare()`
  can make a bind mount; the checker denies any mount in the trace.
  R1–R5 remain active
  alongside V3D, and CI enforces `v3-deny` scenarios **non-advisory** (any
  violation fails the job).

"The attacker" is per object. An object is controlled by its owner, and by
everyone when group or others can write it. An action is a violation when the
account doing it is not the account that controls what it acts on (root's own
objects are trusted) and is not the harness's attacker account (mallory, who
never counts as a victim).

**Trust is judged at the moment of each syscall.** Just before the entry
starts, the driver snapshots the container's filesystem (owner, group, mode,
type, link target, link count, and a sha256 of every regular file a non-root
account owns). The checker loads it into a model and replays the trace's
creates, chmods, chowns, renames, links and unlinks on it in order, judging
each call on the state before it. A temp directory removed afterwards, or a
link deleted after use, is judged as it was when it was used. A path the model
cannot place is untrusted. Paths come from the trace's own `-yy` annotations
(fd tables, `/proc/self/fd`, dirfds, the cwd), never from the checker's view
of the filesystem after the fact.

## It fails closed

A run that did not prove it observed the product is a **HARNESS ERROR**
(`run.sh` exits 2), never a pass:

- every requested (scenario, mode) needs a result: the container ran, exited
  0, and wrote a `summary.json` with no harness error in it; an unknown mode
  is a usage error;
- **the trace is complete**: strace runs with `-f`; the entry runner writes
  sentinel files as root, as dev and from a forked grandchild before the
  entry, and as root and dev after it, and all five must appear in order;
  every traced pid needs its exit line (or a `superseded by execve` line for a
  thread that exec'd); a truncated or unparsable line, an empty trace, or a
  syscall the checker does not know that succeeded is an error; the entry's
  exit code must match the trace's;
- **the marker channel works**: each marker carries a sequence number and an
  HMAC over the previous one (a chain), the listener logs phase changes (only
  setup, entry, done, in that order, from the driver, which authenticates to
  its control socket with a per-run token) and a closing heartbeat, the entry runner sends start and end canary marks through
  the same channel the traps use, `privsep-mark` fails loudly (and leaves a
  fallback file) when it cannot deliver, and every `privsep-mark` exec in the
  trace needs its marker;
- a traced process touching the harness's own state (`/var/lib/privsep`,
  `/run/privsep`) or killing the listener is an error;
- **the traps were planted**: the planter's exit status is checked, an
  unknown category is an error, a traps run with no trap planted is an error,
  and every trap in the scenario's categories is planted unless it declares
  why it does not apply (the target does not exist, no one but root can write
  there, ...);
- **the control checked something**: a scenario without `control_check`, or
  one whose `control_check` made no assertion, is an error;
- the entry's exit status must be one the scenario allows (`RC_OK`; in traps
  mode `TRAPS_RC_OK`, which defaults to it): an entry that stopped early never
  reached the product.

## How a run works

`run.sh` runs each scenario twice, once as a control (no traps: it must
succeed and change what it should) and once with the traps, each in a fresh
container with the engine's default seccomp profile (it blocks `io_uring`, so
node and anything else fall back to syscalls strace can see). Each run's
`/results` is a separate mount, made root-owned inside the container.
`lib/incontainer.sh` drives one run:

1. put the harness and the product in place, root-owned, plus a copy of the
   product as the deploying user's checkout;
2. start the trap listener (`lib/markd.py`): a trap that fires calls
   `privsep-mark <id>`, and the listener records the caller's pid/uid/gid from
   `SO_PEERCRED`, never the caller's word, and chains each line's HMAC under a
   root-only key;
3. lay the tools out, run the scenario's `prepare` and `setup` (untraced);
4. plant the traps (`lib/plant.py`), each as the account its attacker model
   names: the planter forks, drops to that account and does the work there, so
   a lure exists only where that account really can put it;
5. snapshot the filesystem;
6. run `lib/entry-runner` under `strace -f -yy -e trace=!<noise>`: every
   syscall except a documented list of ones that cannot change trust (the
   unit tests check that list against the checker's tables). Failed calls are
   kept in the trace (no `-z`: strace 6.8 under `-z` drops the `execve` line
   of a thread that is not its process's leader, which is how Go's
   `syscall.Exec` looks) and skipped by the checker; signals are kept (`-e
   signal=none` also drops `+++ killed by SIG +++`). The checker models
   threads and `CLONE_FS`/`CLONE_FILES` sharing, so a thread's `chdir` or fd
   is its siblings' too;
7. run `check` on the trace, the snapshot, the marker log and the manifest.

The control run also asserts, per scenario, what the hardening should have
done (`control_check`), so a run that violates nothing because it did nothing
is caught too.

### Environment traps

The env-var trap (`traps/40-env-vars.toml`) scans the product's sources
(shell, Ansible, Go and Python) for every environment variable they read (in
Go, `os.Getenv`/`os.LookupEnv`, and `env["NAME"]` in a file that reads
`os.Environ()` into a map, as `internal/probe` does) and
plants each one, apart from documented exclusions (essential variables, the
shell's and loaders' startup hooks, CI and sudo variables, the Action's
declared inputs, which `ci-inputs` covers, and typed inputs the code
validates). A variable used as `$NAME/...` gets a directory of fake tools,
others a fake tool. There are two trees: dev's (`/work/envtrap-dev`) for an
environment dev controls (`sudo -E`, the CI job's env, dev's own runs) and
mallory's (`/work/envtrap`, world-writable directories) for root's own
environment in root jobs. Scenarios 03 to 06 run their entry a second time
with the trap in the caller's environment; the product may refuse that
environment only with the scenario's declared evidence (`ENV_REFUSAL_RE`).
Where one variable makes the product stop early (harden.sh refuses an
`XDG_CONFIG_HOME` it cannot write and so never reaches the later ecosystems),
the scenario names it in `ENVTRAP_SWEEP_SKIP` and a third pass runs with every
other variable planted. An empty scan is a harness error: the sources moved.

## The pieces

| path | what it is |
|---|---|
| `Dockerfile` | Ubuntu 24.04 (by digest) with the tools it downloads at pinned versions (Ubuntu's apt packages, strace among them, are not pinned; the checker refuses a trace from a strace R3-10 was not proven on), `dev` (uid 1000, passwordless sudo) and `mallory` (uid 1001). Tools and accounts only; the product is mounted at run time. |
| `traps/*.toml` | the trap catalogue as data, one file per category. |
| `scenarios/*.sh` | one script per entry point in the design: `entry` (what strace traces), `control_check`, optional `prepare`/`setup`, and `RC_OK`. |
| `check` | the checker (Python 3, standard library only). Runs only as the harness. |
| `test_check.py` | unit tests for the checker: the rules, the parser, one case per syscall the checker knows, completeness and the marker chain. |
| `lib/` | the listener, the mark client, the planter, the snapshot, the driver, the entry runner, the scenario helpers, and `check-expected.py`. |
| `expected/` | per-scenario expected-finding regexes (`<scenario>.traps`) checked by CI even while `PRIVSEP_ADVISORY=true`, so a silent miss of any required v2 finding fails the job. |
| `run.sh` | runs scenarios; writes `SUMMARY.md`. |
| `selftest/` | the harness's own test: product mutants it must flag (requiring `run.sh` exit 1 and a matching counted violation) and harness breakages it must report as harness errors. |
| `VALIDATION.md` | what the harness flags on v2, the acceptance record. |

## Running it

On a machine with `podman` (or `docker`) and the `SYS_PTRACE` capability:

```bash
tests/privsep/run.sh                       # build, then every scenario, control and traps
tests/privsep/run.sh 03-harden-sudo        # one v2 scenario
tests/privsep/run.sh v3-01-sch-apply-sudo  # one v3 scenario (builds static sch if PRIVSEP_SCH_BIN unset)
tests/privsep/run.sh -m traps 07-verify-root-checkout
PRIVSEP_RULES=v3 tests/privsep/run.sh      # count R1b on v2 scenarios
tests/privsep/selftest/run.sh              # the self-test (the image must exist)
```

Do not run it on the production boxes. `PRIVSEP_ENGINE`, `PRIVSEP_IMAGE`,
`PRIVSEP_PREFIX`, `PRIVSEP_MEMORY`, `PRIVSEP_RULES`, and `PRIVSEP_SCH_BIN`
override the defaults. Exit status: 0 clean, 1 violations or a failed control,
2 harness error.

The checker's own tests need no container:

```bash
python3 tests/privsep/test_check.py
```

## The self-test

`selftest/cases/` holds one case per change: an unsafe product change
(`kind=mutant`: an `.append` to `action/harden.sh` or an `.edit` script), which
must cause `run.sh` to exit 1 and be FLAGGED by a counted violation matching the
case's `match`, or a
harness breakage (`kind=breakage`: strace without `-f`, an emptied, truncated
or missing trace, a dead or killed listener, a deleted marker log, a crashing
planter, an entry that stops early, a failing engine, a mistyped mode), which
must end in a HARNESS ERROR. Most come from the independent review
(`reports/v3/review-privsep-harness.md`). `selftest/run.sh` copies the repo per
case, applies the change and runs `run.sh --no-build`; CI runs it in shards.

## Adding a trap or a scenario

A trap is a table in `traps/<category>.toml` with a `kind` (`dest_link`,
`exec_trap`, `inject`, `pth`, `files`, `env`, `envscan`, `secret_file`,
`ci_inputs`, the `grant_*` preconditions, ...), an `attacker` list (the
accounts that may plant it, first that can wins), optional `post`
postconditions, and `absent_ok`/`require_dir` where a target may legitimately
be missing. `lib/plant.py` has one `k_<kind>` method each; a trap that cannot
be planted is an error unless the planter can say why it does not apply. A
scenario is a `.sh` in `scenarios/` that sets `DESC`, `TRAPS` (the categories
to plant), `LAYOUT`, `RC_OK`, and defines `entry` and `control_check`. CI
picks up new scenarios and self-test cases from the directories. Add a
self-test case for any new rule or mechanism.
