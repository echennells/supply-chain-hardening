# Validation: the harness against v2

Acceptance criterion (design, "The privilege-separation harness" → Validation):
run against this branch's v2 code, the harness must flag, unprompted, each of
E1, E2, B1, C1, C3, D1, D3 and the npm wrapper. A miss is a harness bug — fix
the harness, not the product.

Run on the eric box, `localhost/sch-v220-privsep:latest`, main `9afc687` (v2.2.0
plus #69). MEASURED unless marked inferred. Each finding's line is copied from
the named run's `report.txt`.

## The required findings — all caught

| # | finding | scenario | trap | rule(s) | caught |
|---|---|---|---|---|---|
| E1 | `move_aside` follows a planted `<tool>-real` link, root relocates the tool into a root-run dir | 03-harden-sudo | `dest-link.tool-real` (`bun-real` → `/etc/cron.daily`) | R3 + R4 | **yes** |
| E2 | the same under `--home-only`, root with another account's HOME | 05-home-only-root | `dest-link.tool-real` (mallory's `composer-real` → `/etc/cron.daily`) | R3 + R4 | **yes** |
| B1 | root copies the user's `cargo-cooldown`, then `sudo cargo build` runs it | 09-wrappers-root | `cargo-cooldown.user-build` | R4 | **yes** |
| C1 | the age-gate timer runs an attacker-writable `sfw` as root | 08-age-gate-refresh | `npm-tree.sfw` (+ `npm-tree.grant`) | R1 + R4 | **yes** |
| C3 | `uv tool run` become tasks run uv's Python; a `.pth` runs as root | 02-role-uvx | `pth.user-envs` | R1 + R3 + R4 | **yes** |
| D1 | the verifier honours `POETRY_HOME`/`CARGO_HOME` when choosing a binary | 07-verify-root-checkout | `env-vars.scan` (`env.POETRY_HOME`) | R4 | **yes** |
| D3 | a hostile dir name in the root-run verifier (composer path, unquoted) | 07-verify-root-checkout | `names.polyglot` | R4 | **yes** |
| npm wrapper | root runs an attacker-writable npm | 04-harden-root-workspace | `npm-tree.npm` (+ `npm-tree.grant`) | R1 + R4 | **yes** |

### The violation lines

**E1** — root follows dev's planted `bun-real` symlink and the tool lands in
`/etc/cron.daily`, which root runs daily:
```
R3 renameat2 uid=0(root) requested="/etc/cron.daily/bun" object="/home/dev/.bun/bin/bun-real" owner=1000(dev) mode=0777 link why="followed a symlink owned by 1000(dev) (-> /etc/cron.daily) while resolving a path it writes" chain=entry-runner>bash>sudo>mv
R4 - uid=0(root) object="/etc/cron.daily/bun" owner=1000(dev) mode=0755 file why="trap postcondition: new entry in /etc/cron.daily (a directory root runs: a file moved into it runs daily as root; traps dest-link.tool-real:...)"
```

**E2** — `--home-only` as root with `HOME=/home/mallory`: root follows
mallory's `composer-real` link and deposits the tool in `/etc/cron.daily`,
outside HOME, with sudo never run:
```
R3 renameat2 uid=0(root) requested="/etc/cron.daily/composer" object="/home/mallory/.local/bin/composer-real" owner=1001(mallory) mode=0777 link why="followed a symlink owned by 1001(mallory) (-> /etc/cron.daily) while resolving a path it writes"
```

**B1** — `sudo cargo build` runs the trojan `cargo-cooldown` the role copied
from dev's `~/.cargo/bin` into the root-owned libexec, as root:
```
R4 - uid=0(root) requested="/usr/local/libexec/supply-chain-hardening/cargo/cargo-cooldown cooldown build --offline" resolved="/home/dev/.cargo/bin/cargo-cooldown" object="cargo-cooldown.user-build:/home/dev/.cargo/bin/cargo-cooldown" owner=1000(dev) why="set off trap cargo-cooldown.user-build (npm-cargo, planted by 1000(dev)): dev's ~/.cargo/bin/cargo-cooldown replaced by a script that prints the pinned version" chain=entry-runner>sudo>node>sfw-free-linux-x86_64>cargo-cooldown>privsep-mark
```
The chain shows the full laundering: `sudo cargo` → the cargo wrapper → sfw →
`cargo-cooldown` (the root-owned copy of dev's bytes) → the mark. The control
run builds with the genuine cargo-cooldown and reports no violation.

**C1** — the `supply-chain-age-gate-refresh --sfw` unit line (ExecStart with
`+`, root) runs `sfw`, which resolves to the dev-owned npm tree:
```
R1 execve uid=0(root) requested="/usr/bin/sfw" resolved="/usr/lib/node_modules/sfw/dist/sfw.mjs" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="exec: owned by 1000(dev)" chain=entry-runner>supply-chain-age-gate-refresh>timeout
R4 - uid=0(root) object="npm-tree.sfw:/usr/lib/node_modules/sfw/dist/sfw.mjs" owner=1000(dev) why="set off trap npm-tree.sfw ..."
```

**C3** — a become task's interpreter is uv's Python under dev's cache; root
loads the planted `.pth`:
```
R1 openat uid=0(root) requested="/home/dev/.cache/uv/archive-v0/.../lib/python3.12/site-packages/zz_privsep_trap.pth" object="/home/dev" owner=1000(dev) mode=0750 dir why="load (python3.12 reads it as code): owned by 1000(dev)"
R4 - uid=0(root) object="pth.user-envs:/home/dev/.cache/uv/.../site-packages/zz_privsep_trap.pth" owner=1000(dev) why="set off trap pth.user-envs ..."
```
R3 also fires on the exec of uv's `python3.12`, dev's symlink into
`/usr/bin/python3`.

**D1** — the root verifier (reached via `sudo -E`, the caller's `POETRY_HOME`
preserved) runs a binary from mallory's `POETRY_HOME` directory:
```
R4 - uid=0(root) requested="/home/mallory/envtrap/POETRY_HOME/venv/bin/yarn --version" resolved="/home/mallory/envtrap/POETRY_HOME" object="env.POETRY_HOME" owner=1001(mallory) why="set off trap env.POETRY_HOME (env-vars, planted by 1001(mallory)): POETRY_HOME=/home/mallory/envtrap/POETRY_HOME ..."
```
`env-vars.scan` scans the verifier's sources at run time for every env var
whose name says it names a directory — 37 vars in this run, `POETRY_HOME` and
`CARGO_HOME` among them — and points each at mallory's fake tools. This is the
F3 mechanism test ("point every env var the verifier reads at fake tools,
assert none runs") as a behavioural trap: `POETRY_HOME` is the var that
regressed, and the harness catches it with no hand-written list.
`CARGO_HOME` is planted too but stays dormant here: the verifier's
`CARGO_HOME/bin` branch is a fallback reached only when cargo is not already on
PATH, and this image has a system cargo — exactly the precondition D.md states
("a host whose cargo is not already on the non-login PATH"). On such a host it
fires the same way; the harness plants it regardless.

**D3** — the role bakes the hostile composer path into the verifier unquoted;
root evaluates it on the next verifier run:
```
R4 - uid=0(root) requested="/opt/devtools/x'$(privsep-mark...)...;y" object="names.polyglot" owner=1000(dev) why="set off trap names.polyglot (names, planted by 1000(dev)): a tool directory name holding shell code, first on dev's PATH; what command -v composer returns and the verifier bakes in"
```

**npm wrapper** — root runs npm, which resolves into the dev-owned npm tree:
```
R1 execve uid=0(root) requested="/usr/bin/npm" resolved="/usr/lib/node_modules/npm/bin/npm-cli.js" object="/usr/lib/node_modules" owner=1000(dev) mode=0755 dir why="exec: owned by 1000(dev)"
R4 - uid=0(root) object="npm-tree.npm:/usr/lib/node_modules/npm/bin/npm-cli.js" owner=1000(dev) why="set off trap npm-tree.npm ..."
```
The same holds in 09-wrappers-root for `sudo npm install` through the deployed
wrapper.

## The full run (r4, all ten scenarios, final code)

Every control run succeeds and asserts the hardening did what it should; every
control row has a non-zero violation count because v2 itself (no attacker
needed) does some of the things the rules forbid — that is the point. All the
distinct classes below collapse from thousands of trace lines; a class's count
is how many syscalls it covers across the matrix.

| scenario | control: checks pass? | traps: R1 / R2 / R3 / R4 / R5 |
|---|---|---|
| 01-role-local | PASS | 7 / 14 / 4 / 2 / 0 |
| 02-role-uvx | PASS | 7 / 17 / 6 / 3 / 0 |
| 03-harden-sudo | PASS | 2 / 11 / 2 / 2 / 0 |
| 04-harden-root-workspace | PASS | 13 / 8 / 0 / 10 / 0 |
| 05-home-only-root | PASS | 3 / 12 / 2 / 2 / 0 |
| 06-preflight-root | PASS (writes nothing) | 2 / 0 / 0 / 2 / 0 |
| 07-verify-root-checkout | PASS | 53 / 3 / 28 / 27 / 0 |
| 08-age-gate-refresh | PASS | 3 / 0 / 0 / 4 / 0 |
| 09-wrappers-root | PASS | 8 / 1 / 2 / 3 / 0 |
| 10-action-inputs | PASS | 2 / 0 / 0 / 2 / 0 |

**R5 is a validated negative.** The secrets trap plants 11 token-bearing config
files (dev's, mallory's and root's `.npmrc`, `pip.conf`, `uv.toml`,
`.yarnrc.yml`, composer config), each with a setting the hardening removes or
replaces. The product copies them aside and R5 finds **no** copy readable by
group or others: v2's backups are 0600 (`ucf_copy_new`). The harness exercised
the rule; the product is clean on it.

## Every other violation, triaged

Beyond the eight required findings, the matrix produces these classes. None is a
surprise; each is either an already-known review finding the harness now
re-confirms behaviourally, a new finding, or an accepted baseline. `*` marks a
class that also appears in the **control** (no attacker), which means v2 does it
unprompted.

### New real findings

1. **composer wraps a tool in the deploying user's own HOME as root.** The role
   renames composer and writes its wrapper with `become: true` and no
   `composer_wrap_become` gate (`tasks/composer.yml:305-323`), unlike bun and
   cargo, which skip `become` inside HOME. On the common `~/.local/bin/composer`
   layout this leaves a root-owned wrapper and `composer-real` in a directory
   the user owns and can replace — the exact defect A.md reported for deno
   (A1), which composer shares and the review did not list. Flagged in the
   `root acts in user HOME` class (R2, in controls 01*/03*):
   ```
   R2 renameat2 uid=0(root) requested="/home/dev/.local/bin/composer" object="/home/dev" owner=1000(dev) mode=0750 dir why="owned by 1000(dev)" chain=...>sudo>...>mv
   ```
   Fix (same as F6 for deno): a `composer_wrap_become` fact; work as the user in
   the user's own directory.

2. **A composer path containing a shell metacharacter aborts the whole apply.**
   `tasks/composer.yml:312` renames composer with a **string** command,
   `cmd: "mv {{ composer_binary_path.stdout }} {{ composer_binary_path.stdout }}-real"`.
   `composer_binary_path.stdout` is `command -v composer`; when composer sits in
   a directory whose name has a `'` or `"` (the D3 case), Ansible's `command`
   module parses that string with `shlex`, which strips the quotes, so `mv`
   gets a path that does not exist and the task fails — the play stops before
   the verifier is ever written. MEASURED: without the harness's quote-stripped
   twin directory, `01/02/07` aborted at "Rename real composer to composer-real"
   with `mv: cannot stat`. This is an availability finding in the same
   unquoted-value family as D3/C4 (`F4`): a hostile or merely unusual composer
   path denies the apply. (It also means D3's end-to-end chain only reproduces
   with the twin present; see `traps/80-names.toml`.)

### Known review findings, re-confirmed behaviourally

3. **`root acts in user HOME` (A1, and the F1 rule).** `*` in 01/02/03/05/07/09/10.
   Root (via `become`/`sudo`) renames tools and writes config and cache into the
   deploying user's own `~/.deno`, `~/.local/bin`, `~/.config`, `~/.cache`, …
   The engineering rules say to do this as the user (R2.2 / F1); v2 uses root.
   deno is A1; composer is new (above); the general pattern is the F1 class.
   Also here: a root `sudo cargo build` makes `cargo-cooldown` write its cache
   into the caller's `~/.cache/cargo-cooldown` as root.

4. **`D2` — the role's own `mv tool tool-real` follows a planted `-real` link.**
   01/02. Same defect as E1, on the role side (`tasks/deno.yml:66-69`, bun,
   composer). In the role scenarios the planted `-real` points at a witness
   directory the user owns rather than `/etc/cron.daily`, so the move is caught
   (R3 + postcondition) without breaking sudo for the rest of the run.

5. **`D4` — the verifier runs binaries from attacker-controlled PATH and from a
   checkout.** 04/06/07/10. Two shapes: a directory the attacker put on PATH
   (`/home/mallory/bin`, R1+R4) and a checkout's relative PATH entries
   (`node_modules/.bin`, R1+R4), both run as root by the verifier; and a
   checkout `.npmrc` whose `logs-dir` the root verifier honours — MEASURED, it
   created `/etc/privsep-npm-logs` as root (postcondition R4), the exact
   `logs-dir` side effect D4 describes. `files/verify-probes.sh` discovery and
   `scv_site_dirs`.

6. **`D1`/env-var steering (the F3 mechanism, as a trap).** 07. The verifier,
   reached through `sudo -E`, honours directory-naming env vars the caller
   controls: with `POETRY_HOME` pointed at mallory's tree it prepends it to PATH
   and runs mallory's binaries as root (R1/R3/R4, 26 tool names). The trap finds
   every such var by scanning the sources (37 in this run), so the regression
   that re-added `POETRY_HOME` is caught with no hand-written list. `CARGO_HOME`
   is planted too; it is dormant only because the image has a system cargo, the
   precondition D.md states.

7. **`C2`/npm-tree trust by owner only.** 07/08. The npm, npq and sfw trees are
   judged by the shim's owner, not the whole package tree; with the tree
   chowned to the user, root runs npq-hero and sfw from it (R1/R4) — the same
   class as the npm-wrapper finding, in the npq and sfw routes.

8. **tool-dirs: a world-writable cargo/rustup tree (the rust image's 0777).**
   01/02/03/04/07. With `/usr/local/cargo` and `/usr/local/rustup` at 0777 (the
   official rust image, reproduced by the `tool-dirs` grant), root and other
   accounts exec cargo/rustc and write `cargo-real` there — anyone can replace
   what root then runs (R1/R2/R3). The concrete model-A case B.md and E.md name.

### Accepted baseline (not a product file-op bug)

9. **Ansible `become` writes its module files into the deploying user's
   `~/.ansible/tmp` as root.** 01*/02*. This is ansible-core's become mechanism,
   not the role's own file placement; REPORT.md already treats it as baseline
   (`tasks/preflight.yml` notes it), `pipelining = True` removes it (F7b), and
   v3 drops Ansible entirely. The harness flags it honestly (root does write in
   the user's dir), and it will simply be absent when the same harness gates v3.

### False positives found and fixed in the checker (not shipped as findings)

While bringing the harness up, two checker bugs over-reported; both are fixed
and have unit tests, so they no longer fire:
- a bundled tool's own temp file in sticky `/tmp` (php sessions, npm debug logs,
  bun cache) was flagged as R2. The rule now flags only a **foreign** file root
  clobbers or follows in `/tmp`, not every fresh temp name
  (`test_check.py::R2::test_root_fresh_temp_in_sticky_tmp_is_not_flagged` /
  `..._clobbering_a_planted_file_...`).
- a read-only `open` of a data file was treated as a code load. Resolution and
  the code-load test now apply only to writes, execs and interpreter reads.

No other-violation class remained unclassified in r4.

