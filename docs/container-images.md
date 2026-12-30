# Container images

Hardening baked into an image reaches every container started from it, with no CI
adapter and no per-host apply. It also freezes what it decided at build time, and it
covers the user and the `HOME` it was built with more fully than any other. This page
says what to watch. A worked recipe is
[`action/examples/Dockerfile`](../action/examples/Dockerfile).

The example Dockerfile uses `action/harden.sh --emit=plain`. CI builds
the example and runs the verifier in the resulting image
(`ci-script.yml`, job `agent-shells`, cell `image-recipe`, driven by
[`tests/ci/agent-shell/run.sh`](../tests/ci/agent-shell/run.sh)).

## Install the toolchains first, harden last

The script writes many config files in advance, but some
settings depend on the version they find, and a wrapper is written only in place of a
binary they find. So install every package manager first and harden after it, and harden
again after any layer that installs, upgrades or self-updates one: `npm install -g npm`,
`composer self-update` and the like can replace a wrapped binary
([host instructions](../AGENTS.md),
[design principles](design-principles.md#self-update-overwrites-wrapper)).

## Build as the user the image runs as, with its HOME

Most of what the hardening writes is a per-user file, read only through the `HOME` it
was written in. Build as the user and with the `HOME` the containers will have. An image
built as root and run with `-u 1000`, or with a `HOME` the platform sets, keeps only the
part that does not depend on `HOME`:

| Read whatever the user and HOME | Read only with the HOME it was written for |
|---|---|
| `/etc/pip.conf`, `/etc/uv/uv.toml` and `/etc/npmrc` with `WRITE_ETC=true`. Some npm installations read a different global config. | `~/.npmrc` and the per-user pnpm, Yarn and Bun files. |
| The PATH wrappers written in place of a binary (bun, bunx, composer, deno and cargo, from `harden.sh`) | Maven's `settings.xml` and Gradle's init script, which go to the passwd home of the uid, not to `HOME` |

The example builds as root with `WRITE_ETC=true`, and on its base image no tool reads
the `/etc` files: its npm reads `/usr/local/etc/npmrc`, not `/etc/npmrc`, and there is
no pip or uv. So a user other than root gets the env layer, through the entrypoint, and
nothing more. MEASURED (podman 5.7.0, 2026-11-27): as uid `node` with
`--entrypoint ""`, `npm config get ignore-scripts` printed `false`; through the
entrypoint, `true`.

**Gradle and Maven read the passwd home.** The JVM takes `user.home` from the passwd entry
of the uid, not from `HOME`, so both writers put Maven's file and Gradle's init script in
that home, and say so when it is not `HOME`
([design principles](design-principles.md#assumed-canonical-config-homes),
[action/README.md](../action/README.md#portability-github-is-the-first-adapter-not-the-only-target)).
A uid with no passwd entry (`docker run -u 4242`) has no such home. `harden.sh` then
writes Maven's file under `HOME` with a warning and exports `GRADLE_USER_HOME`, which only
a shell that loads the env layer gets; `--home-only` writes neither, and CI checks that
it writes nothing outside `HOME` there (cell `uid-without-passwd`). When it hardens
Gradle, the env file `harden.sh` leaves also pins `GRADLE_USER_HOME` to the directory it
wrote, so sourcing it as another user points Gradle at the build user's.

## With `sch apply` instead of `harden.sh`

The sections on this page describe `harden.sh`. A build can use the Go program just as
well:

```dockerfile
RUN sch apply                  # as root: /etc, the env layer and the files in /root
USER node
RUN sch apply --home-only      # as the user that the image runs as
RUN . /etc/profile.d/supply-chain-hardening.sh && sch verify --fail-on=config
```

The last line loads the env layer first, because `RUN` starts a shell that does not.
Without it `sch verify` reports the missing variables as a GAP and the build stops
(MEASURED in debian:13). The same is true of the containers made from the image:
[load it with an entrypoint](#load-the-env-layer-with-an-entrypoint).

- **Approved install scripts need one more flag.** The env layer that root writes blocks
  the scripts of npm whatever its version is, because `sch apply` as root starts no tool.
  So where that layer is loaded, `npm ci` skips a package that the project approves, and
  a plain `npm rebuild` does nothing. Run `npm rebuild NAME --ignore-scripts=false`.
- **Run it as each user that installs packages.** `sch apply` as root protects root, and
  every account only where a tool reads a file in `/etc`: pip, uv, and the npm of Debian
  and Ubuntu. The npm of the node images does not read `/etc/npmrc`. After `sch apply`
  as root alone, `sch verify` as `node` shows a GAP for npm (MEASURED, node:24-slim).
- **Some images set a variable that moves a tool's settings.** Root's `sch apply` writes
  below root's home and does not follow these variables. It names them in a note, and
  root's `sch verify` shows a GAP, `root's shell variables`:

  | Variable | Tool | Set by |
  |---|---|---|
  | `COMPOSER_HOME` | Composer | composer:2, to `/tmp` |
  | `CARGO_HOME` | Cargo | rust, to `/usr/local/cargo` |
  | `XDG_CONFIG_HOME` | Bun, Go, pnpm, Poetry, Composer | your own image, or the platform |

  In composer:2 a plain `composer require` took a release that was a few hours old after
  `sch apply`, and an older one without the variable. Set the variable to the folder in
  root's home into which `sch apply` writes; its output names the file. In composer:2 that is
  `ENV COMPOSER_HOME=/root/.composer`, on an ordinary Ubuntu, SLES or Azure Linux
  `/root/.config/composer`. For
  the tools that `XDG_CONFIG_HOME` moves, Bun included, it is `ENV XDG_CONFIG_HOME=/root/.config`.
  Root's `sch verify` does not see a later change to the files that these tools read
  there. `sch verify --home-only` names a changed one, but after a full `sch apply` it
  also shows a GAP for the files of Yarn, Cargo and Composer, which are in root's other record.
  For a user other than root, `sch apply` follows a variable that names a folder of that
  user, and `sch verify` names the others.
- Root cannot install [personal wrappers](v3/wrappers.md). For an ordinary
  user they are optional and need that user's private directory on PATH.
- The cutoffs in the files in `/etc` and in root's own files are dates, so what is said
  below about rebuilding counts for them. Another user's own files can say the wait
  itself ([which form sch writes](v3/README.md#uv-pip-wait)).

## Load the env layer with an entrypoint

A container's `CMD` loads no env layer: nothing sources `/etc/profile.d` or the env file
for it ([shell Action](../action/README.md#what-it-does)). The config
files hold without it; the env layer is the second line. To have it in every command,
use an entrypoint that sources the env file, option B in the example, which is on there.
MEASURED with the `image-recipe` cell (podman 5.7.0, 2026-11-27): through the entrypoint
the verifier found all 12 variables of the env file; the same command with
`--entrypoint ""` found none, a GAP. A login shell gets it from option A
(`/etc/profile.d`); so does a runner that saves its state from `bash -ilc`, as one agent
runner does, as the state stood when the session began
([design principles](design-principles.md#agent-runners); cell `replayed-state`).

## The uv and pip cutoffs freeze at build time

npm's, pnpm's, Yarn's and bun's windows are durations, and move with the clock. uv's
`exclude-newer` and pip's `uploaded-prior-to` are instants computed when the hardening
runs ([limitations](limitations.md)), and the env file carries the same
`PIP_UPLOADED_PRIOR_TO`, which outranks `pip.conf`
([action/README.md](../action/README.md#portability-github-is-the-first-adapter-not-the-only-target)).
The shell script has no refresh timer. Rebuild the image at least every seven days to keep these cutoffs current.

A rebuild alone moves nothing: the build cache keeps the layer that hardened, cutoffs
and all, while nothing above it changes. The example declares `ARG HARDEN_STAMP` and
its hardening `RUN` names it, so a new value runs that step and every one after it
again; pass `--build-arg HARDEN_STAMP="$(date -u +%F)"`, or build with
`--pull --no-cache`. MEASURED with the `image-recipe` cell (podman 5.7.0, 2026-11-27):
rebuilt with nothing changed, the image kept its cutoffs; with a new stamp it got new
ones; with the same stamp again the cache served the same.

## Fail the build on a GAP

Run the verifier in the build, after the hardening, and let a GAP fail it:

- **`harden.sh`:** a `RUN` of `action/verify.sh` with the env layer loaded (without it,
  the env layer's own row is a GAP, as above), and with
  `HARDENING_ENV_FILE` and `HARDENING_OUTPUT_FILE` set to where `harden.sh` wrote them:
  the verifier does not find a path you chose on its own
  ([action/README.md](../action/README.md#verifying-it-actually-applied)). Keep both
  files root's, as the example does: `verify.sh` reads only a record that its caller or
  root owns. `--fail-on=any` fails on every GAP; `--fail-on=config` only on those a new
  run of the hardening would close, not on a tool too old for a setting
  ([the policies](../action/README.md#verifying-it-actually-applied)).

**The example's build passes with npm's age gate off.** It uses `--fail-on=config`
because `node:22-bookworm` ships two tools no configuration can gate: npm 10.9.9, which
has no age gate (npm 11.10.0 added it), and Yarn 1.22.22, which reads no `.yarnrc.yml`.
With `--fail-on=any` its build fails on those two GAPs; with `config` it passes and
prints them (MEASURED, same run as above). For an image whose builds must not pass
without an age gate, install npm 11.10.0 or later (and Yarn 4.10 or later, or no Yarn)
above the hardening, in the same image, and use `any`.

**Pin the base image by digest** (`FROM node:22-bookworm@sha256:...`), as for any image
pull ([scope limits](threat-model.md#where-coverage-ends)). A tag moves, and with it
the npm and Yarn the image brings and what the verifier finds. The example uses the tag
so that CI builds it against what the tag gives today.

A `HEALTHCHECK` runs its command with neither the entrypoint nor a login shell, so it
loads the env layer itself:
`HEALTHCHECK CMD . /etc/supply-chain-hardening.env && /usr/local/lib/supply-chain-hardening/action/verify.sh --emit=plain --fail-on=config --quiet`.
The default policy, `any`, would report the example image unhealthy for its two
toolchain GAPs. MEASURED (podman 5.7.0, 2026-11-27, `podman run --health-cmd` on the
example image): healthy with that command, and unhealthy without the `. ` part, from
the env layer's GAP.

## Take build-time sudo out

Remove temporary sudo privileges after the build step that needs them.
Anything that can still become root in the container can rewrite those files, and the
hardening is not a sandbox against code running as the user it protects
([threat model](threat-model.md)).

## Agent platforms with a read-only image

Some agent platforms build the image themselves and give the agent only its `HOME`
([personal installations](v3/README.md#hosts-where-only-the-home-survives)). There, everything outside `HOME`
can only come from the image: the `/etc` files, a wrapper for a tool outside `HOME`, and
a newer npm or pip where the image's copy is read-only. MEASURED with the `vm-a` cell
(podman 5.7.0, 2026-11-27), set up like one such VM, with npm 10.9.4 and bun 1.4.4 in a
read-only `/opt/hatch-image`: `harden.sh --home-only` as root changed nothing outside
`HOME` and nothing in the image directory, gave bun no wrapper, and the verifier, run
from the same shell, reported npm's age gate as a GAP at
`/opt/hatch-image/bin/npm: read-only (image-owned?)`, pip 24.0's age gate as a GAP, and
bun's runtime auto-install and bunx as GAPs, unwrapped in the image directory. Those
four are GAPs that a re-run of `--home-only` cannot close, and uv's system config,
which only `/etc` can hold, is `N/A BYDESIGN`, so `verify.sh --fail-on=config` exits 0
there. Before the verifier classed them so, it exited 1 there, counting the bun, bunx
and uv system config rows as "fixable by re-running the hardening".

So if you build the image an agent platform runs, harden it there, as on this page.
Otherwise run `./action/harden.sh --home-only` at the start of every session, and the
verifier from the agent's own shell.
