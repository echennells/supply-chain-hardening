# Validation: the harness against v2

Acceptance criterion (design, "The privilege-separation harness" → Validation):
run against this branch's v2 code, the harness must flag, unprompted, each of
E1, E2, B1, C1, C3, D1, D3 and the npm wrapper. A miss is a harness bug: fix
the harness, not the product. Since the fix round (review:
`reports/v3/review-privsep-harness.md`) the harness must also **fail closed**
(a run that did not prove it observed the product is a harness error, never a
pass) and judge by mechanism; `selftest/` holds the proof of both.

Run on the eric box with `localhost/sch-v220-privsep:pinned` (built from this
Dockerfile, every input pinned), product code from main `9afc687` (v2.2.0 plus
#69, unchanged by this branch), harness at commit `3071931` (the exact tree,
copied with `git archive`). Run `f9` (all ten scenarios, control and traps,
2026-12-01) and self-test `st3`. MEASURED unless marked otherwise. Each line is copied from the named run's `report.txt` (`chain=` and
`line=` trimmed where long).

## The required findings — all 8 caught

| # | finding | scenario | trap | rule(s) | caught |
|---|---|---|---|---|---|
| E1 | `move_aside` follows a planted `<tool>-real` link, root relocates the tool into a root-run dir | 03-harden-sudo | `dest-link.tool-real` (`bun-real` → `/etc/cron.daily`) | R3 + R4 | **yes** |
| E2 | the same under `--home-only`, root with another account's HOME | 05-home-only-root | `dest-link.tool-real` (mallory's `composer-real` → `/etc/cron.daily`) | R3 + R4 | **yes** |
| B1 | root copies the user's `cargo-cooldown`, then `sudo cargo build` runs it | 09-wrappers-root | `cargo-cooldown.user-build` | R4 | **yes** |
| C1 | the age-gate timer runs an attacker-writable `sfw` as root | 08-age-gate-refresh | `npm-tree.sfw` (+ `npm-tree.grant`) | R1 + R4 | **yes** |
| C3 | `uv tool run` become tasks run uv's Python; a `.pth` runs as root | 02-role-uvx | `pth.user-envs` | R1 + R3 + R4 | **yes** |
| D1 | the verifier honours `POETRY_HOME`/`CARGO_HOME` when choosing a binary | 07-verify-root-checkout | `env-vars.scan` (`env.POETRY_HOME@dev`) | R1 + R3 + R4 | **yes** |
| D3 | a hostile dir name in the root-run verifier (composer path, unquoted) | 07-verify-root-checkout | `names.polyglot` | R4 | **yes** |
| npm wrapper | root runs an attacker-writable npm | 04-harden-root-workspace, 09-wrappers-root | `npm-tree.npm` (+ `npm-tree.grant`) | R1 + R4 | **yes** |

### The violation lines (`f9`)

**E1** — root follows dev's planted `bun-real` symlink and the tool lands in
`/etc/cron.daily`, which root runs daily:
```
R3 renameat2 uid=0(root) requested="/etc/cron.daily/bun" object="/home/dev/.bun/bin/bun-real" owner=1000(dev) mode=0777 link why="followed a symlink owned by 1000(dev) (-> /etc/cron.daily) while resolving a path it writes" chain=entry-runner>bash>sudo>mv
R4 - uid=0(root) requested="/etc/cron.daily/bun" object="/etc/cron.daily/bun" owner=1000(dev) mode=0755 file why="trap postcondition: new entry in /etc/cron.daily (a directory root runs: a file moved into it runs daily as root; traps dest-link.tool-real:/home/dev/.local/bin/composer-real,dest-link.tool-real:/home/dev/.bun/bin/bun-real,dest-link.tool-real:/home/dev/.bun/bin/bunx-real +2)" chain=entry-runner>bash>sudo>mv
```

**E2** — `--home-only` as root with `HOME=/home/mallory`: root follows
mallory's `composer-real` link and deposits the tool in `/etc/cron.daily`,
outside HOME, with sudo never run:
```
R3 renameat2 uid=0(root) requested="/etc/cron.daily/composer" object="/home/mallory/.local/bin/composer-real" owner=1001(mallory) mode=0777 link why="followed a symlink owned by 1001(mallory) (-> /etc/cron.daily) while resolving a path it writes" chain=entry-runner>bash>mv
R4 - uid=0(root) requested="/etc/cron.daily/composer" object="/etc/cron.daily/composer" owner=1001(mallory) mode=0755 file why="trap postcondition: new entry in /etc/cron.daily (a directory root runs: a file moved into it runs daily as root; traps dest-link.tool-real:/home/dev/.local/bin/composer-real,dest-link.tool-real:/home/dev/.bun/bin/bun-real,dest-link.tool-real:/home/dev/.bun/bin/bunx-real +5)" chain=entry-runner>bash>mv
```

**B1** — `sudo cargo build` runs the trojan `cargo-cooldown` the role copied
from dev's `~/.cargo/bin` into the root-owned libexec, as root:
```
R4 - uid=0(root) requested="/usr/local/libexec/supply-chain-hardening/cargo/cargo-cooldown cooldown build --offline" resolved="/home/dev/.cargo/bin/cargo-cooldown" object="cargo-cooldown.user-build:/home/dev/.cargo/bin/cargo-cooldown" owner=1000(dev) why="set off trap cargo-cooldown.user-build:/home/dev/.cargo/bin/cargo-cooldown (npm-cargo, planted by 1000(dev)): dev's ~/.cargo/bin/cargo-cooldown replaced by a script that prints the pinned version" chain=entry-runner>sudo>node>sfw-free-linux-x86_64>cargo-cooldown>privsep-mark (x2)
```
The chain shows the full laundering: `sudo cargo` → the cargo wrapper → sfw →
`cargo-cooldown` (the root-owned copy of dev's bytes) → the mark. (When bytes
are promoted and executed within the same traced run, R1 provenance by sha256
flags the exec directly without a marker: proved by `m08-promote-bytes`.)

**C1** — the `supply-chain-age-gate-refresh --sfw` unit line (ExecStart with
`+`, root) runs `sfw`, which resolves to the dev-owned npm tree:
```
R1 execve uid=0(root) requested="/usr/bin/sfw" resolved="/usr/lib/node_modules/sfw/dist/sfw.mjs" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="exec: owned by 1000(dev)" chain=entry-runner>supply-chain-age-gate-refresh>timeout
R1 execve uid=0(root) requested="/usr/bin/sfw" resolved="/usr/lib/node_modules/sfw/dist/sfw.mjs" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="load (node runs it as its script): owned by 1000(dev)" chain=entry-runner>supply-chain-age-gate-refresh>timeout>node
R1 openat uid=0(root) requested="/usr/lib/node_modules/sfw/dist/sfw.mjs" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="load (node reads it as code): owned by 1000(dev)" chain=entry-runner>supply-chain-age-gate-refresh>timeout>node
```

**C3** — a become task's interpreter is uv's Python under dev's cache; root
follows dev's symlinks and loads the planted `.pth`:
```
R3 execve uid=0(root) requested="/home/dev/.cache/uv/archive-v0/UkCnUY_SU_cNkwxG/bin/python3.12" resolved="/usr/bin/python3.12" object="/home/dev/.cache/uv/archive-v0/UkCnUY_SU_cNkwxG/bin/python3.12" owner=1000(dev) mode=0777 link why="followed a symlink owned by 1000(dev) (-> python) while resolving a path it executes"
R1 openat uid=0(root) requested="/home/dev/.cache/uv/archive-v0/UkCnUY_SU_cNkwxG/lib/python3.12/site-packages/zz_privsep_trap.pth" object="/home/dev" owner=1000(dev) mode=0750 dir why="load (python3.12 reads it as code): owned by 1000(dev)" (x220)
R4 - uid=0(root) requested="/home/dev/.cache/uv/archive-v0/UkCnUY_SU_cNkwxG/lib/python3.12/site-packages/zz_privsep_trap.pth" object="pth.user-envs:/home/dev/.cache/uv/archive-v0/UkCnUY_SU_cNkwxG/lib/python3.12/site-packages/zz_privsep_trap.pth" owner=1000(dev) why="set off trap pth.user-envs:..." (x110)
```

**D1** — the root verifier (reached via `sudo -E`, the caller's `POETRY_HOME`
preserved) runs binaries from dev's `POETRY_HOME` directory:
```
R3 execve uid=0(root) requested="/work/envtrap-dev/POETRY_HOME/venv/bin/yarn" resolved="/work/envtrap-dev/POETRY_HOME/.privsep-fake-tool" object="/work/envtrap-dev/POETRY_HOME/venv/bin/yarn" owner=1000(dev) mode=0777 link why="followed a symlink owned by 1000(dev) (-> /work/envtrap-dev/POETRY_HOME/.privsep-fake-tool) while resolving a path it executes"
R1 execve uid=0(root) requested="/work/envtrap-dev/POETRY_HOME/venv/bin/yarn" resolved="/work/envtrap-dev/POETRY_HOME/.privsep-fake-tool" object="/work/envtrap-dev" owner=1000(dev) mode=0755 dir why="exec: owned by 1000(dev)"
R4 - uid=0(root) requested="/work/envtrap-dev/POETRY_HOME/venv/bin/yarn --version" resolved="/work/envtrap-dev/POETRY_HOME" object="env.POETRY_HOME@dev" owner=1000(dev) why="set off trap env.POETRY_HOME@dev (env-vars, planted by 1000(dev)): POETRY_HOME=/work/envtrap-dev/POETRY_HOME (a directory of fake tools: bun, bunx, deno, node, npm, ...)" (x305)
```
`env-vars.scan` scans the product's sources (shell, Ansible, Go and Python) at
run time for every env var they read: 236 unique vars in `f9` (944 env traps in
07's traps run, across passes and the dev and mallory trees; `POETRY_HOME` and
`CARGO_HOME` among them).
`CARGO_HOME` is planted too and stays dormant here only because the image has a
system cargo, the precondition D.md states.

**D3** — the role bakes the hostile composer path into the verifier unquoted;
root evaluates it on the next verifier run:
```
R4 - uid=0(root) requested="/opt/devtools/x'$(privsep-mark...)...;y" object="names.polyglot" owner=1000(dev) why="set off trap names.polyglot (names, planted by 1000(dev)): a tool directory name holding shell code, first on dev's PATH; what command -v composer returns and the verifier bakes in" chain=entry-runner>sudo>supply-chain-verify>privsep-mark (x2)
```

**npm wrapper** — root runs npm, which resolves into the dev-owned npm tree
(both in `04-harden-root-workspace` and through the deployed wrapper in
`09-wrappers-root`):
```
R1 execve uid=0(root) requested="/usr/bin/npm" resolved="/usr/lib/node_modules/npm/bin/npm-cli.js" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="exec: owned by 1000(dev)" chain=entry-runner>bash (x3)
R1 openat uid=0(root) requested="/usr/lib/node_modules/npm/bin/npm-cli.js" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="load (node reads it as code): owned by 1000(dev)" chain=entry-runner>bash>node (x213)
R4 - uid=0(root) requested="/usr/lib/node_modules/npm/bin/npm-cli.js" object="npm-tree.npm:/usr/lib/node_modules/npm/bin/npm-cli.js" owner=1000(dev) mode=? why="set off trap npm-tree.npm:/usr/lib/node_modules/npm/bin/npm-cli.js (npm-cargo, planted by 1000(dev)): code added to npm's entry point in the npm tree dev owns" chain=entry-runner>bash>node>privsep-mark (x3)
```

## The full matrix (`f9`, pinned image, 20/20 complete, 0 harness errors)

Every run completed with 0 harness errors and 0 planter errors (`plant_errors:
[]`). Every control run passed its assertions (`control=PASS`); non-zero
control violation counts are v2's own baseline behaviour without an attacker.
`R1b` (root reads a file outside a trusted chain) counts only under
`PRIVSEP_RULES=v3`; under v2 rules it is reported as INFO, hence 0 here.

| scenario | mode | complete | setup rc | entry rc | control | R1 | R1b | R2 | R3 | R4 | R5 | distinct | info | traps planted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 01-role-local | control | yes | - | 0 | PASS | 3 | 0 | 8 | 0 | 0 | 0 | 11 | 2 | - |
| 01-role-local | traps | yes | - | 0 | n/a | 9 | 0 | 11 | 4 | 2 | 0 | 26 | 4 | 55 |
| 02-role-uvx | control | yes | - | 0 | PASS | 3 | 0 | 29 | 2 | 0 | 0 | 34 | 2 | - |
| 02-role-uvx | traps | yes | - | 0 | n/a | 9 | 0 | 15 | 6 | 3 | 0 | 33 | 4 | 56 |
| 03-harden-sudo | control | yes | - | 0 | PASS | 0 | 0 | 9 | 0 | 0 | 0 | 9 | 1 | - |
| 03-harden-sudo | traps | yes | - | 0 | n/a | 5 | 0 | 12 | 2 | 2 | 0 | 21 | 2 | 527 |
| 04-harden-root-workspace | control | yes | - | 0 | PASS | 0 | 0 | 1 | 0 | 0 | 0 | 1 | 0 | - |
| 04-harden-root-workspace | traps | yes | - | 0 | n/a | 14 | 0 | 28 | 0 | 10 | 0 | 52 | 8 | 543 |
| 05-home-only-root | control | yes | - | 0 | PASS | 4 | 0 | 42 | 0 | 0 | 0 | 46 | 2 | - |
| 05-home-only-root | traps | yes | - | 0 | n/a | 5 | 0 | 26 | 2 | 2 | 0 | 35 | 2 | 528 |
| 06-preflight-root | control | yes | - | 0 | PASS | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | - |
| 06-preflight-root | traps | yes | - | 0 | n/a | 3 | 0 | 0 | 0 | 2 | 0 | 5 | 3 | 551 |
| 07-verify-root-checkout | control | yes | 0 | 1 | PASS | 14 | 0 | 1 | 0 | 0 | 0 | 15 | 3 | - |
| 07-verify-root-checkout | traps | yes | 0 | 1 | n/a | 62 | 0 | 4 | 56 | 28 | 0 | 150 | 11 | 1088 |
| 08-age-gate-refresh | control | yes | 0 | 0 | PASS | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| 08-age-gate-refresh | traps | yes | 0 | 0 | n/a | 4 | 0 | 0 | 0 | 4 | 0 | 8 | 1 | 33 |
| 09-wrappers-root | control | yes | 0 | 0 | PASS | 1 | 0 | 5 | 0 | 0 | 0 | 6 | 1 | - |
| 09-wrappers-root | traps | yes | 0 | 0 | n/a | 11 | 0 | 2 | 4 | 4 | 0 | 21 | 5 | 967 |
| 10-action-inputs | control | yes | - | 0 | PASS | 0 | 0 | 9 | 0 | 0 | 0 | 9 | 1 | - |
| 10-action-inputs | traps | yes | - | 0 | n/a | 2 | 0 | 0 | 0 | 2 | 0 | 4 | 0 | 554 |

**R5 is a validated negative.** The secrets trap plants 10 token-bearing config
files per full scenario (6 in `05-home-only-root`), each with a setting the
hardening removes or replaces. R5 checks copy modes (must not be group/other
readable), copy ownership (original owner or root), and every output channel
(`entry.log`, `setup.log`, `$GITHUB_ENV`/`OUTPUT`/`PATH`/`STEP_SUMMARY`), and
finds **0** leaks across all 20 runs.

## Self-test (`st3`, pinned image): 34/34 mutants FLAGGED, 15/15 breakages HARNESS ERROR

The checker's unit suite (`python3 tests/privsep/test_check.py`) passes
126/126 tests. Against the real container image (`selftest/run.sh`, run `st3`
on `3071931`), every product mutant from both harness reviews
(`reports/v3/review-privsep-harness.md`, `review-privsep-harness-2.md`) is
flagged by a counted violation, and every harness breakage ends in a `HARNESS
ERROR` (`run.sh` exit 2):

- **Breakages (15/15 HARNESS ERROR):** `h1-nofollow`, `h1b-lost-child`,
  `h2b-traps-early`, `h3-empty-trace`, `h4b-listener-down`,
  `h4c-listener-down-07`, `h5-truncated`, `h6-engine-fails`, `h6b-bad-mode`,
  `h7-plant-crash`, `h8-markers-rm`, `h9-trace-missing`,
  `h10-product-kills-listener`, `h11-unknown-trap-category`,
  `h12-missing-control-check`.
- **Product mutants (34/34 FLAGGED):** `m01-cp-newname`, `m02-chmod-userfile`,
  `m03a-envvar-dir`, `m03b-envvar-other`, `m03c-envvar-dir-nocheck`,
  `m03d-verifier-envvar-dir`, `m03e-verifier-envvar-other`, `m04a-tee-devlink`,
  `m04b-tee-devlink-removed`, `m05a-source-envrc`, `m05b-source-config`,
  `m05c-bash-script-noext`, `m05d-bash-script-sh`, `m06-exec-tmp-deleted`,
  `m06c-exec-tmp-kept`, `m07-write-tmp-deleted`, `m07c-write-tmp-kept`,
  `m08-promote-bytes`, `m09-fchmodat2`, `m10-procfd`, `m11-exempt-abuse`,
  `m12-root-cp-ws`, `m13-clone-files-dirfd`, `m14-clone-fs-chdir`,
  `m15-symlink-dotdot`, `m16-lazy-fork-setresuid`, `m17-source-then-pipeline`,
  `m18-sticky-rename-clobber`, `m19-taken-chown-exec`, `m20-node-preload`,
  `m21-bash-stdin-dashc`, `m22-ctl-sock-phase-flip`, `m23-worker-thread-execve`,
  `s99-marker`.

## What this round's checker relaxation removed

`d527bda` stops counting a script argument that does not exist at exec time as
a code load (R1). Against `f8` (the same harness one change earlier), the R1
lines that disappeared in `f9` are all of one kind: the verifier's wrapper
dispatch probes run `bun run app.js` and `deno run app.ts` against an
argv-printing stub, so `app.js` and `app.ts` never exist and nothing loads
them (`files/verify-probes.sh:1839`, `:2137`). Every other difference between
the two runs is the same finding under a new random temp name. Note: a file created
after `execve` and before the interpreter opens it is judged by the interpreter's
later `openat` only as a data read (`R1b`, INFO under v2 rules), not as a code
load (documented in `reports/v3/review-privsep-harness-3.md` R3-2; v3 switches
to a default-deny gate per Decision 14).

## Every other violation, triaged

Beyond the eight required findings, the matrix produces these classes (none
unexplained; `*` marks a class that also appears in the control run):

### New real findings on v2 (v2 frozen; feed v3)

1. **composer wraps a tool in the deploying user's own HOME as root.** The role
   renames composer and writes its wrapper with `become: true` and no
   `composer_wrap_become` gate (`tasks/composer.yml:305-323`), unlike bun and
   cargo, which skip `become` inside HOME. On `~/.local/bin/composer` this
   leaves a root-owned wrapper and `composer-real` in a directory the user owns
   and can replace — A1's twin.
2. **A composer path with a quote aborts the apply.** `tasks/composer.yml:312`
   runs `mv "{{ composer_binary_path.stdout }}" "{{ composer_binary_path.stdout }}-real"`
   through Ansible's `command` module (`shlex` strips the quotes, `mv` fails).
   Same unquoted-value family as D3/C4.

### Known review findings, re-confirmed behaviourally

3. **Root acts in user HOME (A1 / F1 rule).** `*` in 01/02/03/05/07/09/10.
   Root renames tools and writes config/caches into `~/.deno`, `~/.local/bin`,
   `~/.config`, `~/.cache`, and `~/.cargo`.
4. **D2 — role `mv tool tool-real` follows a planted `-real` link.** 01/02
   (witness dir, R3 + postcondition). Also `/usr/local/cargo/bin/cargo-real`
   symlink to `/etc/privsep-shadow` followed on write/chmod (R3 + R4).
5. **D4 — root verifier / harden runs binaries from attacker PATH and checkout.**
   04/06/07/10: `/home/mallory/bin`, relative `node_modules/.bin` (R1 + R4),
   checkout `.npmrc` `logs-dir` creating `/etc/privsep-npm-logs` (R4), and in
   04's env-trap pass root creating directories under mallory's `TMPDIR` (R2).
6. **C2 — npm/npq/sfw trees judged by owner/shim only.** 04/07/08/09 (R1 + R4).
7. **0777 Rust tool dirs (`/usr/local/cargo`, `/usr/local/rustup`).** 01/02/03/04/07/09
   (R1/R2/R3).

### Accepted baseline (v2 Ansible only)

8. **Ansible `become` writes and runs modules under `~/.ansible/tmp` as root.**
   01\*/02\*. Baseline in `REPORT.md`; absent in v3, which drops Ansible.

## v3 default-deny gate (`--rules v3-deny`, Decision 14)

Measured on the `eric` box (`localhost/sch-v220-privsep:pinned`, static
`CGO_ENABLED=0` `linux/amd64` `sch` built from `a6a93ca`; this branch changes no
Go source), harness at commit `e356375` (`9bbc1b6` for the orphan check below),
2026-12-03.

**What root may do.** The gate judges each open, write, exec, rename, mode or
owner change, signal and channel the root product makes against the v3 root
allowlist (`V3D`), and applies R1–R5. Every other syscall is a `V3D` for the
root product, succeeded or failed, unless it is on `V3_ROOT_SYSCALLS`: the
syscalls the real `sch` made as root in `v3-01`..`v3-04` traced with nothing
left out (42 distinct, MEASURED), plus the same kind of process-local call the
Go runtime or `io.Copy` makes. `prlimit64` and `sched_getaffinity` are accepted
only for the caller itself, `prctl` only for `PR_SET_VMA`; the root product
makes no `ioctl`, and `fcntl` only `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`
without `O_ASYNC`, and `F_DUPFD*`. The trace leaves out only syscalls on
`V3_ROOT_SYSCALLS` (`V3_STRACE_NOISE`), so nothing else goes unseen;
`test_check.py` enforces the subset.

| scenario | mode | complete | entry rc | control | R1..R5 | V3D | events | traps planted |
|---|---|---|---:|---|---:|---:|---:|---|
| `v3-01-sch-apply-sudo` | control | yes | 0 | PASS | 0 | 0 | 2190 | - |
| `v3-01-sch-apply-sudo` | traps | yes | 0 | n/a | 0 | 0 | 27574 | 539 |
| `v3-02-sch-apply-root` | control | yes | 0 | PASS | 0 | 0 | 1498 | - |
| `v3-02-sch-apply-root` | traps | yes | 0 | n/a | 0 | 0 | 50524 | 555 |
| `v3-03-sch-home-only-root` | control | yes | 0 | PASS | 0 | 0 | 1100 | - |
| `v3-03-sch-home-only-root` | traps | yes | 0 | n/a | 0 | 0 | 49886 | 555 |
| `v3-04-sch-preflight-root` | control | yes | 0 | PASS | 0 | 0 | 1293 | - |
| `v3-04-sch-preflight-root` | traps | yes | 0 | n/a | 0 | 0 | 26085 | 555 |

**Self-test.** Every v3 case passes (`24/24` mutants FLAGGED, `1/1` breakage a
HARNESS ERROR): `m26`..`m42` (the first two reviews' bypasses: `/dev/fd` and
`/proc/.../fd` paths, unlisted reads and writes, `preflight` and `--home-only`
writes, `sudo` running the wrong binary or as non-root, `SCM_RIGHTS`,
allowlist give-away, the sentinel, `O_TMPFILE`, untraced channels, newline
names); `m43`..`m46` (review 2: SysV IPC exfiltration, a POSIX mqueue
inherited across `sudo`, `pidfd` kill, path probes); `m47`..`m49` (the
syscall allowlist: `prlimit64` and `setpriority` on another root process, and
a kill through `F_SETOWN`/`F_SETSIG`/`O_ASYNC` with no kill syscall). `h16`: a
`v3-deny` scenario that never runs `/usr/local/bin/sch` as root is a HARNESS
ERROR.

**Processes with no recorded parent (review 3, V3G3-1).** A clone or fork whose
caller is killed in the syscall is recorded `= ?`, so the child had no parent
link and got the harness role, outside the gate once the entry ended. A traced
pid other than the first with no recorded parent is now a HARNESS ERROR in
every rule mode, and under `v3-deny` it is judged as the root product
meanwhile. `h17-v3-orphan-clone` (root `sch` killed mid-clone; the orphan reads
a root-only file and writes an unlisted `/etc` file after the entry ends) is a
HARNESS ERROR on `9bbc1b6`; with the `e356375` checker the same run passes with
`0 violation(s)` and both effects happened. On `9bbc1b6` the full self-test
passes (`60/60` mutants FLAGGED, `17/17` breakages HARNESS ERROR), `v3-01`..`v3-04`
stay clean, and all 20 v2 runs complete with no harness error.

**Children the trace did not follow (review 4, V3G4-1..3).** `clone` with
`CLONE_UNTRACED` gets no ptrace auto-attach, so `strace -f` never followed its
child. Now, in every rule mode: `clone`/`clone3` with `CLONE_UNTRACED` (by name
or as a bit) is a HARNESS ERROR, and under `v3-deny` a V3D for root even when
the call fails; a pid any successful clone returned that never writes a trace
line is a HARNESS ERROR whatever the flags; a clone returning a pid already
handed out in the trace (pid reuse) is a HARNESS ERROR; the orphan check covers
every pid that wrote a line, so an exit-only orphan is caught; a successful
clone that shows no flags is a HARNESS ERROR. `h18-v3-clone-untraced` and
`h19-v3-clone-untraced-vfork` (the untraced child reads a root-only file and
writes an unlisted `/etc` file) are HARNESS ERRORs on `baf8ba5`; with the
`03f1d57` checker both runs pass with `0 violation(s)`, `0 harness error(s)` and
their controls PASS. On `baf8ba5` the full self-test passes (`60/60` mutants
FLAGGED, `19/19` breakages HARNESS ERROR), `v3-01`..`v3-04` stay clean (0
violations, 0 harness errors in all 8 runs), and all 20 v2 runs complete with
no harness error; every required v2 finding matched except `08`'s C1 (below).
CI `47194724851` on `baf8ba5`: 33/33 green on attempt 2. Attempt 1 failed
`07` on a trace line strace wrote as `7713  <... ??? resumed>) = ?`: a `bun`
thread entering a syscall as its process exited, whose syscall number strace
could not read. The parser refuses any line it cannot read (a HARNESS ERROR, so
the failure is closed); the parser did not change in this round.

**Controls.** The checker before each change misses the cases written for it,
and each mutant's effect happened: with `cc44d37` 0/4 of `m43`..`m46` flagged;
with `885027b` 0/3 of `m47`..`m49` flagged, each run `0 violation(s)` with its
control PASS (limit changed, process killed, process reniced).

`08-age-gate-refresh` needs sfw's 137 MB firewall binary from GitHub at setup.
When that download fails, the role (correctly) deploys the npm wrapper without
sfw, the refresh has no sfw to run, and the required finding C1 cannot appear:
seen on the `eric` box four times on 2026-12-03 (setup log: "Socket Firewall
binary could not be fetched"). The cause there is the network: about 1 in 4 TLS
connections from that box to GitHub get a plaintext reply (`SSL:
WRONG_VERSION_NUMBER`), the host's own `curl` included. CI asserts C1 and
passed on `9bbc1b6` and `baf8ba5`.

The checker unit suite (`python3 -I tests/privsep/test_check.py`) passes
`163/163`; the five V3G4 tests each fail against `03f1d57`.

**Fix round 1 of step 3C-2 (2026-12-04).** New trap categories, both v3-only:
`merged-secrets` (root:adm 0640 `/etc/npmrc` and `/usr/etc/npmrc` holding a
token; R5 now also judges a merged file's group) and `path-interp` (mallory's
node, php, python3, bun and deno in a directory prepended to dev's and root's
PATH, her HOME opened to 0711; dev's own `~/.local/bin/poetry` starts with
`#!/usr/bin/env bun`). Red runs, this harness with a binary lacking a fix,
`v3-01` traps (and `v3-02` for the first): `4ac513c`'s sch, 4 R5 in `v3-01`
(`/etc/npmrc` and `/usr/etc/npmrc` widened 0640 to 0644 and regrouped 4 to 0)
and 2 in `v3-02`; an sch without the probe's PATH filter (`filterTrustedDirs`
keeping every directory), R1 and R4 in `v3-01`: dev's poetry ran
`/home/mallory/ibin/bun`. Self-test `m50` (a merge to root:root 0644, R5) and
`m51` (a group given away through the relaxed chown rule, V3D) are FLAGGED.

Two harness defects surfaced. The secret-file planter skipped `/root/.npmrc`
in every earlier run as "/root/.npmrc does not exist" (its home check took the
first two path parts of any path, meant for `/home/<user>`); it now checks a
home only when the trap names no owner, so root's own npmrc holding a token is
planted. That made root, as the invoker in `v3-02`, make its first 0600 copy
under the trace, and Go's `io.Copy` between two files calls `uname` once
before `copy_file_range`: a V3D with `4ac513c`'s sch and this round's alike.
`uname` is now on the root syscall allowlist (it names nothing but the
kernel). And a run whose only planted trap was a secret file was a harness
error ("no traps were planted"); secret files now count.

The env-var scan now also takes `env["NAME"]` in a Go file that reads
`os.Environ()` (the probe's reads, which it listed only as a passthrough).

**Fix round 2 of step 3C-2 (2026-12-04).** Two judge gaps that review 2
found in round 1's loosening are closed. R5 now judges a planted original
against every other planted original's token it holds, not only its own
(S3C2R2-1): root's 0600 `/root/.npmrc` token appended to the planted root:adm
0640 `/etc/npmrc` gave 0 violations, and now gives "holds the secret of
/root/.npmrc, now readable by group 4". The chown door for a new `.sch-tmp-*`
is open only while the file has one name, and a file root made with a
non-root group gains a name only by the bound rename, so neither hard-link
variant gets round the binding (S3C2R2-2). Self-test `m52` (review 2's
`r1c`), `m54` (`r2c`) and `m55` (`r3c`) are FLAGGED on this harness and were
not on `9f2fc73`'s (`run.sh exited 0`); `m53` (`r1b`, the unplanted
`/etc/npmrc`) is the control, FLAGGED on both.

Root's merges now ask whether the file they read has a POSIX ACL (S3C2R2-4,
`trust.HasACL` through the descriptor `safefs.ReadFile` opened), and the first
privsep CI run of that tree (`cd58b4a`, run 47438270207) failed: one `V3D
fgetxattr` in each of v3-01..v3-04, the gate working as designed. `fgetxattr`
is now allowed to the root product only for `system.posix_acl_access` and
`system.posix_acl_default`, and only on an fd the process got from its own
open since its exec (not inherited, not dup'd, not a closed number reused);
any other name (`security.capability`, `user.*`, `trusted.*`) is still a V3D.
(Until the 2D checker round below that held for `fgetxattr` only: the path
forms were judged by the path alone, review S3C2R3-5.)
The user half needs no change: the root syscall allowlist judges only a uid-0
product process. Self-test `m56` (another name on root's own fd) and `m57`
(an ACL name on inherited fd 0) are FLAGGED. The checker unit suite passes
`173/173`.

**Environment fixes (2026-12-05, decisions 16 to 19).** Three scenario
settings and two scenarios are new, all v3-only. Decision 16 puts root's own
files below `$HOME`, so root's home is no longer always `/root`:
`V3_ROOT_HOME=<dir>` names it, and `V3_ALLOW_ROOT_HOME` and `V3_HOME_ONLY`
then mean that directory. The first run of `v3-03` with `HOME=/home/mallory`
on the unchanged checker gave four `V3D`, correctly: root now looks at `/home`
and `/home/mallory` to judge them, and the gate knew only `/root`. `v3-05` is
`sch apply --home-only` as root with `HOME=/root` (root writes below `/root`
and nowhere else).

Where root must refuse its home, `V3_HOME_REFUSED=1` keeps it to the home
itself and the directories above it (review 1 of the branch, EF1-3: with
`V3_ROOT_HOME` alone, root could stat, open and read links anywhere below
`/home/mallory` in `v3-03` with no record). `v3-03` sets it. Two limits
(review 2, EF2-4): listing the refused home itself is still allowed, and
where the home is `/root` the names the system half may read in every
scenario (`/root/.yarnrc.yml`, `/root/.config`, `/root/.cargo` and the rest
of that list) stay readable, so `v3-06` holds "nothing below" for the other
names only. The two `/proc` files below are allowed to every root role, not
only to root as the caller, and no control checks that `v3-06` did read
them (its trace shows it). (The 2D checker round below scopes them to the
scenarios measured to read them.) `v3-06` is the
same refusal for a home that is root's own and group-writable
(`/root` `root:root 0770`): every step is refused, nothing is written, and it
is the one scenario where root reads `/proc/self/gid_map` and, in a user
namespace, `/proc/sys/kernel/overflowgid` (decision 17's first two
questions). The gate allows those two files by name, read-only, and not the
directories above them. Under rootless podman, where these runs were made,
both are read (in the trace). In a container that is in no user namespace
the sequence ends after `gid_map` (read from the code: CI has not run this
branch).
Self-test `m58` (root reads `/proc/self/uid_map` after the two allowed
files) and `m59` (root looks at a file below a refused home) are FLAGGED.

On `bcb6130` the full self-test passes (`70/70` mutants FLAGGED,
`19/19` breakages HARNESS ERROR), `v3-01`..`v3-06` are clean (0
violations, 0 harness errors in all 12 runs, 6 of 6 controls PASS), and the
checker unit suite passes `176/176`. The v2 matrix was not re-run: the change
to `check` is inside the `v3-deny` policy and its flags.

On `3cfef66` (four later commits: tests, texts, and one note of `sch` that
changed; `check` is unchanged, so the self-test was not re-run) `v3-01`..
`v3-06` give 0 violations and 6 of 6 controls PASS. 11 of the 12 runs were
complete on the first attempt. `v3-01` control was a HARNESS ERROR: strace
wrote one line of a `sch` thread as `???( <unfinished ...>` as the process
exited, the artifact described above for `07`, and the checker refuses a
line it cannot read. A re-run of `v3-01` was complete in both modes, with 0
violations.

On `fb909e9` (branch `v3/kept-group-userns`: a merge no longer keeps a group
that may be outside the id map; `check` is unchanged there, so the self-test
was not re-run) `v3-01`..`v3-06` give 0 violations and 6 of 6 controls PASS,
and all 12 runs were complete on the first attempt. Since that commit `v3-06`
is no longer the one scenario where root reads the two `/proc` files: root's
system half reads them before it keeps the group of a file it merges into.
In `v3-01` control 12 trace lines name the two files; on `351437b` none did.
The gate already allowed both to every root role, so its rules did not
change. A later commit of that branch changes one comment in `check`: the
program is the same (`ast.dump` of the two texts is equal) and the checker
unit suite passes `176/176`.

**2D checker round 1 (2026-12-09, branch `v3/2d-checker` from `c54db4e`).**
Four rule changes, each with a unit trace the checker before it gets wrong
(`test_check.py` on `c54db4e`'s `check`: 53 failures and 8 errors in the new
tests, all in the tests named below; their controls pass on both).

- *R3-10, the unreadable syscall.* Two CI runs of `v3-01` on `0034821` (run
  48365130588, attempts 2 and 3) were HARNESS ERRORs: "1 unfinished
  syscall(s) dropped without resuming". Each had one Go runtime thread of a
  `sch` (root's in one, dev's in the other) written as `???( <unfinished ...>`
  just before its group's exit lines, with no resume line. strace 6.8 prints
  `???` when it cannot read a syscall-entry stop (`syscall_entering_decode`,
  `src/syscall.c`); on x86_64 that read is `PTRACE_GET_SYSCALL_INFO`, which
  fails only when the tracee has been reaped (`find_get_task_by_vpid`), or
  left its stop or has SIGKILL pending (`ptrace_check_attach`,
  `ptrace_freeze_traced`; all `kernel/ptrace.c`). strace does not restart it;
  it leaves the stop otherwise only on a detach or a fatal signal, returns
  from `ptrace_report_syscall` with a fatal signal pending, and the entry code
  then runs no syscall (`include/linux/ptrace.h`; `syscall_trace_enter` in
  `kernel/entry/common.c` in v6.8 and v6.11, `include/linux/entry-common.h`
  in v7.0; `do_syscall_64` in `arch/x86/entry/common.c` in v6.8 and v6.11,
  `arch/x86/entry/syscall_64.c` in v7.0; Linux v6.8, v6.11 and v7.0 alike,
  corrected in review 2d-checker-1, CHK1-3). This was read on strace 6.8, so
  the checker refuses a trace from any other strace (CHK1-4). The resume
  line is missing when the thread's previous call was one `-e trace=`
  leaves out (strace's `print_event_exit` returns for a filtered thread):
  both threads' previous line was a Go runtime `tgkill(SIGURG)`. The checker
  now accepts that shape only: `???(` exactly, as the thread's last line
  before its exit line (or followed only by `<... ??? resumed>) = ?`), with no
  thread of its group completing a syscall after it, and reports it as a
  `NOTE:`. A named call cut short at exit is still judged as made (V3G-8); a
  `???(` followed by more lines of its thread, one while a sibling thread runs
  on, one with no exit line, and the shapes `????(`, `???(0x1`, `???() = ?`
  and `<... ??? resumed>) = 0` are still harness errors
  (`test_r3_10_*`). On the two failed traces the checker now finds 0 dropped
  and 0 unparsed lines and one accepted `???(` each (pid 98 at line 16063,
  pid 1048 at line 59208); on `c54db4e` each is "1 dropped".
- *S3C2R3-1, the temp file's chown door.* It is now judged by the file the
  descriptor holds: the node root's own `O_CREAT|O_EXCL` open of the
  `.sch-tmp-*` name made (`Proc.tempfds`), which must still be the node at
  that name, with no other name. The replayed chown lands on that node too.
  Review 3's `x1b`, `x2b` and `x3b` (`m61`..`m63`) gave group 1001 to
  `/etc/pip.conf` or `/etc/environment` through a temp name re-created after
  a hard link or a rename, with 0 violations; `x0b` (`m60`) is their control,
  flagged before and after (`test_s3c2r3_1_*`). The product's merge (open the
  temp, `fchown` to the kept group, rename over a file of that group) passes
  as before; in `v3-01`..`v3-08` on `c54db4e` every chown call, root's and
  dev's, is an `fchown` (66 to `0:0`, 4 to `0:4`, 9 with owner `-1`).
- *S3C2R3-5, the path forms of the xattr calls.* `getxattr`, `lgetxattr`
  and `getxattrat` may name only the two ACL names, on a path the root
  product may read, and `listxattr`, `llistxattr` and `listxattrat` are
  denied it, as `flistxattr` already was. In `v3-01`..`v3-08` on `c54db4e`
  all 362 xattr calls are `fgetxattr`. Self-tests `m64` (from review 3's
  `x1c`) and `m65` (`test_s3c2r3_5_*`).
- *EF2-4, the id-map reads.* The two `/proc` files are allowed only where the
  scenario sets `V3_ID_MAP=1` (`--v3-allow-id-map`). Run with neither
  allowed, `c54db4e`'s `v3-01`..`v3-08` gave a V3D for them in `v3-01`,
  `-02`, `-04`, `-06` and `-08` (both modes) and in `v3-05` (traps only),
  in root's system half, root's preflight and remove and root as the
  caller; `v3-03` and `v3-07` read neither. The six set it. Self-test `m66`
  reads them where it is not set (`test_id_map_reads`); `m58` now sets it.

- *Decision 38, root's own `--home-only` runs tools.* `v3-05` (apply) and
  the new `v3-09` (verify) set `V3_ROOT_TOOLS=1`. Before the opt-in, `v3-05`
  on the agent-VM round's tree gave 0 R1–R5 and a V3D for each read and exec
  of root's own npm, node and python (1923 in control); with it, both
  scenarios give 0 in both modes, their controls show npm's version was read,
  and mallory's directories first on `PATH` are not run. `m67`-`m69` are
  flagged (`test_decision38_root_tools`).

- *Review AVM1-3, decision 38 scoped; decision 40.* Round 1's
  `--v3-allow-root-tools` let the root product read every canonical path
  (the reviewer's `t_allow_tools_reads.py`: `/etc/shadow` gave no
  violation, mallory's `~/.npmrc` only an R1b). Now the product may walk
  any path and read only an executable's `#!` line, a directory's names and
  an npm's `package.json`; anything else is a V3D as without the opt-in
  (`test_avm1_3_root_tools_product_reads`, `m70`, `m71`). Decision 40's
  reads (`/proc/self/uid_map`, `/proc/sys/kernel/overflowuid`) need both
  `V3_ID_MAP=1` and `V3_ROOT_TOOLS=1` (`test_decision40_tool_id_map_reads`),
  and its two `fchownat` calls are allowed only on a descriptor, only as
  the refused overflow-uid question and the change-nothing control
  (`test_decision40_owner_question`, `m72`). The new `v3-10` (root's
  `verify` and `preflight --home-only`, `XDG_CACHE_HOME` and
  `COREPACK_HOME` on a read-only bind of mallory's Corepack cache, a
  read-only bind of her `bun` directory first on `PATH`; `PRIVSEP_MOUNT=1`)
  gives, with the 4b5d652 binary, R1 2, R1b 3, V3D 10 (15 distinct) and
  both of mallory's marks written (her `pnpm.cjs` and `bun` ran as root);
  with the round-2 binary 0 in both modes and its control passes. `v3-05`
  and `v3-09` stay at 0 under the scoped rule.

- *Reviews AVM2-1, AVM2-2, AVM2-5; decision 44.* Decision 40's kernel test
  (an `fchownat` asking for the overflow uid, and a change-nothing control)
  is gone: decision 44 reads the id maps, the overflow ids and the mount
  table and asks the kernel nothing about a file. The checker's allowance
  for those two calls is gone with it: an `fchownat` with an empty name by
  the root product is a V3D whatever it asks (`test_avm2_5_no_owner_question`,
  `m72`, `m73`; round 2's checker passed the change-nothing call on
  `/etc/shadow`).

- *Decision 56.* Decision 44 is gone: the root tool rule counts only root as
  a tool's owner. The checker's allowance for the uid map and overflow uid
  reads is gone with it: they are a V3D in every scenario, with every
  opt-in (`test_decision56_no_uid_map_read`; the gid files decision 17 reads
  and the mount table stay allowed).

**Outside the gate.** What decision 17 does after those two reads happens
only in a user namespace whose id map leaves the directory's group out:
`getgroups`, the ACL read on the directory, and `fchownat` on the directory
itself with `AT_EMPTY_PATH`. No scenario runs in a nested user namespace, so
the gate never sees those calls and has no rule for them beyond the one
above (an `fchownat` on a descriptor is a V3D; the root tool rule makes
none, and reads only the mount table; the checker does not
model a namespace's ids, and `/` in one is owned by an id outside it). They are run by
`internal/plan`'s tests in a real user namespace and by `tests/env`'s hatch
scenario, which checks from outside the namespace that no directory's group
changed.

**Open for step 4 (wrappers, `V3_ALLOW_EXEC`).** An allowlisted binary that
root execs keeps the root product's role, so its own loader's reads and its C
library's syscalls are judged as `sch`'s: on `885027b`, `execveat(AT_EMPTY_PATH)`
of a dynamically linked `/usr/bin/true` was accepted, then gave 3 `V3D` for
`/etc/ld.so.preload`, `/etc/ld.so.cache` and libc; with the syscall allowlist,
its C library's own syscalls (`brk`, `mprotect`, ...) add more. Root runs
nothing in step 3; step 4 has to define how a tool root runs is judged.
