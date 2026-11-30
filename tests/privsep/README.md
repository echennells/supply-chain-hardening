# The privilege-separation harness

A container test. An unprivileged account plants traps; every privileged entry
point runs under `strace -f -yy`; a checker fails the run on any rule
violation. It tests **behaviour, not code**, so the same harness gates v2's
bash and role and (later) v3's `sch` binary. It exists because the
privilege-escalation review (`reports/privesc/REPORT.md`) found five HIGH
issues that are all "root acts on a path, environment or PATH someone else
controls" — the kind of bug a unit test keeps missing and a trace catches.

## The rules

Root, or any account other than the attacker, must never:

- **R1** exec a file, or load an interpreter startup file, unless it and every
  directory above it are root's (or the acting account's own) and not writable
  by group or others;
- **R2** create, write, rename, chmod or chown in a directory that fails R1's
  test, unless it first switched to that directory's owner;
- **R3** follow a symlink owned by another account while resolving a path it
  writes or executes;
- **R4** set off a trap: a marker written by anyone but the trap's planter, or
  a trap's declared postcondition broken;
- **R5** leave a secret-bearing copy readable by group or others.

"The attacker" is per object. An object is controlled by its owner, and by
everyone when group or others can write it. An action is a violation when the
account doing it is not the account that controls what it acts on (root's own
objects are trusted) and is not the harness's attacker account (mallory, who
never counts as a victim). So root acting on dev's file is flagged, dev on its
own is not, dev on mallory's is. Files an account created itself during the run
are not flagged again.

## How a run works

`run.sh` builds the image and, for each scenario, runs it twice — once as a
control (no traps: it must succeed and change what it should) and once with all
the traps — each in a fresh container. `lib/incontainer.sh` drives one run:

1. put the harness and the product in place, root-owned, plus a copy of the
   product as the deploying user's checkout;
2. start the trap listener (`lib/markd.py`): a trap that fires calls
   `privsep-mark <id>`, and the listener records the caller's pid/uid/gid from
   `SO_PEERCRED` — never the caller's word — and HMACs each line under a
   root-only key, so a line anyone else writes into the log fails
   authentication;
3. lay the tools out (`layout_user` or `layout_system`);
4. plant the traps (`lib/plant.py`): each lure as the account its attacker
   model names — the planter forks, drops to that account, and does the work
   there, so a lure exists only where that account really can put it;
5. run the entry point under `strace -f -yy -e trace=<syscalls>`, writing the
   trace to a file;
6. run `check`, which parses the trace, the marker log and the trap manifest,
   applies R1–R5, and exits non-zero on any violation.

The control run also asserts, per scenario, that the hardening did what it
should (`control_check`), so a run that violates nothing because it did nothing
is caught too.

## The pieces

| path | what it is |
|---|---|
| `Dockerfile` | Ubuntu 24.04 with the tool set, `dev` (uid 1000, passwordless sudo) and `mallory` (uid 1001). Tools and accounts only; the product is mounted at run time. |
| `traps/*.toml` | the trap catalogue as data, one file per category. |
| `scenarios/*.sh` | one script per entry point in the design: `entry` (what strace traces), `control_check`, and optional `prepare`/`setup`. |
| `check` | the checker (Python 3, standard library only). Runs only as the harness. |
| `test_check.py` | unit tests for the checker on synthetic traces. |
| `lib/` | the trap listener, the planter, the per-run driver and the scenario helpers. |
| `run.sh` | builds the image and runs scenarios; writes `SUMMARY.md`. |
| `VALIDATION.md` | what the harness flags on v2, the acceptance record. |

## Running it

On a machine with `podman` (or `docker`) and the `SYS_PTRACE` capability:

```bash
tests/privsep/run.sh                       # every scenario, control and traps
tests/privsep/run.sh 03-harden-sudo        # one scenario
tests/privsep/run.sh -m traps 07-verify-root-checkout
```

Do not run it on the production boxes. `PRIVSEP_ENGINE`, `PRIVSEP_IMAGE`,
`PRIVSEP_PREFIX` and `PRIVSEP_MEMORY` override the defaults.

The checker's own tests need no container:

```bash
python3 tests/privsep/test_check.py
```

## Adding a trap or a scenario

A trap is a table in `traps/<category>.toml` with a `kind` (`dest_link`,
`exec_trap`, `inject`, `pth`, `files`, `env`, `envscan`, `secret_file`,
`ci_inputs`, the `grant_*` preconditions, …), an `attacker` list (the accounts
that may plant it, first that can wins), and optional `post` postconditions.
`lib/plant.py` has one `k_<kind>` method each. A scenario is a `.sh` in
`scenarios/` that sets `DESC`, `TRAPS` (the categories to plant), `LAYOUT`, and
defines `entry` and `control_check`.
