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
| `hatch` | Root inside a user namespace, with gid 0 and no other group. `HOME=/home/hatch`; root's passwd home is `/root`. The home is root's, mode `2770`, and its group is outside the namespace's id map. Each command is a fresh `bash --norc --noprofile -c` with umask `0007`. `sch` is kept under the home, because nothing else survives a rebuild. | Before: an install script runs (control). `sch apply --home-only` exits 0 and says `HOME` is not the account's home. After: npm reports `ignore-scripts=true` from `/home/hatch/.npmrc`, an install script is blocked, pip reports `only-binary`, the line that was in `~/.npmrc` is kept, nothing new is at `/root` or under `/etc`. A second run changes nothing. Controls, each refused with nothing written: `sch apply` without `--home-only` (the copy under the home is not a program root trusts); a home whose group is inside the map; a process that is in the namespace's own group 65534; a process that kept a group from outside the map. Seen from outside the namespace, no home's group has changed. Decisions 38, 40 and 41, `/usr` nobody's as in the namespace (owner and group both outside the map, as Hatch's image reads): npm is not run, on a writable or a read-only `/usr`, and its rows are GAPs that name who can change it and what to do; plain `sch verify` stays zero-exec (control). Decision 40's kernel test, with images in `/opt` whose owner is outside the map and group inside: `sch apply --home-only` runs that npm and reads its version, `preflight` and `verify` (read-only) do not ask the kernel and do not run it; controls, each not run: an npm whose group is outside too, one owned by the namespace's own nobody, and one on a read-only bind (`EROFS`). Seen from outside, no image file's owner or group has changed. |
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
