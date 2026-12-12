# Environment scenarios

`sch` has to harden each environment it is used in, as far as that environment
allows, and say what it could not reach. These scenarios build the shape of one
target environment in a container and judge `sch` by the **outcome**: what npm
and pip report, and whether a project's install script runs. Which files were
written is not the test.

The shapes come from probes of the real environments
(`reports/v3/environments.md`); each script's header says which facts the
probe printed and which are inferred. The privilege-separation harness
(`tests/privsep`) asks a different question: what root touched on the way.

| Scenario | The shape | What must hold |
|---|---|---|
| `hatch` | Root inside a user namespace, with gid 0 and no other group. `HOME=/home/hatch`; root's passwd home is `/root`. The home is root's, mode `2770`, and its group is outside the namespace's id map. Each command is a fresh `bash --norc --noprofile -c` with umask `0007`. `sch` is kept under the home, because nothing else survives a rebuild. | Before: an install script runs (control). `sch apply --home-only` exits 0 and says `HOME` is not the account's home. After: npm reports `ignore-scripts=true` from `/home/hatch/.npmrc`, an install script is blocked, pip reports `only-binary`, the line that was in `~/.npmrc` is kept, nothing new is at `/root` or under `/etc`. A second run changes nothing. Controls, each refused with nothing written: `sch apply` without `--home-only` (the copy under the home is not a program root trusts); a home whose group is inside the map; a process that is in the namespace's own group 65534; a process that kept a group from outside the map. Seen from outside the namespace, no home's group has changed. Decisions 38, 40, 41 and 44, in the reported map (ids 0 to 65534 inside, so 65534 has a number there): `/usr` and the images in `/opt` read as nobody's, which decision 44 cannot tell from the namespace's own nobody, so npm and bun are not run by `apply`, `preflight` or `verify`, on a writable or a read-only `/usr`, and the notes and rows say what sch could not establish and what would settle it, and never tell root to run sch as someone else (review AVM2-3); plain `sch verify` stays zero-exec (control). Review 2's e10: the namespace's own nobody rewrites an npm it owns in a directory of root's, and root without `CAP_CHOWN` and `CAP_FOWNER` runs `sch apply --home-only`: not run (round 2 ran it). A second namespace whose map leaves 65534 out, `HOME` a directory of root's own and the container's own npm hidden, as on Hatch: npm and bun from images owned outside the map (group inside, group outside as Hatch's npm link, a directory writable by a group outside the map) run as root on `apply`, `preflight` and `verify`, also without `CAP_CHOWN` and `CAP_FOWNER` and on a read-only bind; controls, each not run: an image of an ordinary user's (also read-only) and a directory writable by a group inside the map. Decision 46 there: a bind mount and a tmpfs below `HOME` (one with a space in its name) run no tool on any command, and the note and rows name the mount; `HOME` itself a mount runs them (control). Recorded, not judged: in that map decision 17's `fchownat` gets `EINVAL`, so `apply` refuses `/home/hatch`, while `verify` (read-only) accepts it. Seen from outside, no image file's owner, group, mode or change time has changed. |
| `grokbot` | An ordinary user with passwordless sudo. `HOME` is its passwd home, mode `710`. Each command is `bash -O extglob -c`, not a login shell. Then a new container that keeps only the home, with every file time changed. | Before: an install script runs (control). `sch apply` exits 0 and writes both halves; an install script is blocked. After the rebuild: nothing root wrote is left, and the user's files still block an install script; `sch preflight` reports every user file unchanged and lists the missing system files; `sch apply` from a copy under the home exits 1 and prints the `sudo install` line; after that install, `sch apply` writes the system level again, also when it is the copy under the home that runs. Seeded before the apply: a `go/env` with only `GOPROXY` (kept, the other keys added) and a v2 `cooldown.toml` (replaced, no copy). Corepack `pnpm` with its cache in `COREPACK_HOME` or `$XDG_CACHE_HOME` is checked (OK rows); with an empty cache its rows are GAPs that say why and what to run (decision 41), and nothing is downloaded (control). |

## Running

```
tests/env/run.sh [-o DIR] [hatch] [grokbot]
```

It needs podman or docker, and an image with npm, pip, sudo and a `dev` user
with passwordless sudo. The default is the image `tests/privsep/run.sh` builds.
`ENV_SCH_BIN` names a prebuilt static `sch`; without it the driver builds one
with `go`. No network is used. The header of `run.sh` lists every setting.

The `hatch` scenario makes a user namespace inside the container
(`in/nsroot.py`). Rootless podman allows that. Docker's default seccomp/AppArmor
profile may not; pass what your engine needs in `ENV_RUN_ARGS` (CI runs both
scenarios in `.github/workflows/privsep.yml` reusing `privsep-harness:ci`).

Each scenario prints one `PASS` or `FAIL` line per check and ends with
`RESULT: PASS` or `RESULT: FAIL (n)`. The driver exits 0 when every scenario
passed, 1 when one failed, and 2 when one could not run.

## Adding an environment

1. Run the probe in the new environment, the way its agent runs any command.
2. Add its column to `reports/v3/environments.md`.
3. Add a script under `in/` that builds the shape and checks the outcome, with
   a control that shows the checks can fail, and a case for it in `run.sh`.

There is no code path in `sch` named after an environment: a scenario passes
because the general rules cover its shape.
