# Supply Chain Hardening — GitHub Action

Block malicious package installs in your CI workflow at the package-manager layer. Two-line adoption; every step after the action inherits the hardening.

## What it does

Before your workflow runs any package install (`npm install`, `pnpm install`, `pip install`, `uv pip install`, `yarn install`, `bun install`, `cargo build`, `go get`, `composer install`, `bundle install`, `mvn`, `gradle`, `dotnet restore`), this action configures the runner so that:

- **Install scripts of dependencies run only for packages your project approves** (`allowScripts` for npm 12, `onlyBuiltDependencies` or `allowBuilds` for pnpm, `trustedDependencies` for Bun, `dependenciesMeta` for Yarn 2 and later). npm 11 and older and pnpm before 10.26 have no such list, or not a safe one, so there all are blocked (`ignore-scripts=true`). Composer gets a `--no-scripts` wrapper (a script you run by name, such as `composer test`, still runs), and pip and uv refuse to build from source what they resolve from an index (`only-binary=:all:`, `no-build`), except packages you name in `python_source_packages`; an sdist named by path or URL still builds, see [Known limitations](#known-limitations)). Defeats the `preinstall`/`postinstall`/`setup.py`/`post-install-cmd` attack class, the vector of the May 2026 AntV / Shai-Hulud npm compromise. It does not cover code inside a ready-made Python wheel, which runs at import or whenever Python starts: the LiteLLM compromises of March and October 2026 worked that way, and there the publish-age gate is what helps.
- **Fresh packages are refused** (`min-release-age` / `minimumReleaseAge` / `exclude-newer` / `npmMinimalAgeGate` / `--minimum-dependency-age` / `policy.cooldown` / `BUNDLE_COOLDOWN`). Default: 48 hours. The 2026 AntV attack was live for ~1 hour before yank; a 48h gate would have blocked every malicious version.

  > **npm needs 11.10.0+ for its half of this.** GitHub's `ubuntu-24.04` runners ship **npm 10.9.9**, which accepts `min-release-age`, echoes it back from `npm config get`, and enforces nothing. npm 11.2.0 to 11.9.0 warns about the key on every command, so the action leaves it out for them ([measurement and rule](../docs/npm-cooldown-by-distro.md#npm-1120-to-1190)). If you rely on the npm age gate, add `actions/setup-node` with Node 24 (or `npm i -g npm@latest`) *before* this action, and re-run the action after changing npm. `action/verify.sh` reports the missing gate as a GAP either way. Every other ecosystem's age gate is unaffected.

  > **Composer needs 2.11.0+ and Bundler needs 4.0.13+ for theirs.** Below that the key is written, ignored, and echoed back. `action/verify.sh` reports it as a GAP in the toolchain class, so `fail-on: config` does not fail the job, but the default `fail-on: any` does. See [docs/composer-bundler-cooldown-by-distro.md](../docs/composer-bundler-cooldown-by-distro.md).
- **npm git dependencies are refused** (npm 11.9.0+: `allow-git=none` in the npmrc files, and `NPM_CONFIG_ALLOW_GIT=none` in the env layer). The variable is what makes it hold under `actions/setup-node` with `registry-url`: setup-node points `NPM_CONFIG_USERCONFIG` at its own `.npmrc`, so npm skips the `~/.npmrc` this action writes, and its npm never reads `/etc/npmrc`. Before the variable, a git dependency installed there with the action in place (MEASURED on npm 11.19.1). It also outranks a project's own `.npmrc` `allow-git=all`: it is an on/off switch at its strictest value, so it can only refuse more. A build that needs a git dependency passes `--allow-git=root` on that one `npm install` ([day-one.md](../docs/day-one.md#npm-eallowgit-on-a-git-dependency)). npm 11.2.0 to 11.8.x warn `Unknown env config "allow-git"` on every command, so the key and the variable are left out for them; older npm ignores both.
- **`bun run` runtime auto-install is blocked.** bun's `auto = "disable"` config doesn't work for `bun run` (bun's global bunfig isn't read by that code path). The action deploys a PATH wrapper in place of the `bun` that PATH finds, which injects `--no-install` — closes the typosquat-via-runtime-auto-install vector. It adds `-c=` as well: without that, a project whose own `bunfig.toml` sets `auto` under `[install]` gets the downloads back (MEASURED on bun 1.0.36 to 1.5.0). bun then stops at a `bunfig.toml` that is not valid. `bun = true` under `[run]` in that file, or `bun run --bun`, makes the scripts of a project start bun itself, past the wrapper; `verify.sh` names the first of these.
- **`bunx` fetch-and-execute is blocked.** `bunx <pkg>` downloads a package from npm and runs it in one step. It is a *separate entry point* from `bun`, so wrapping the bun binary does not cover it and the global `~/.bunfig.toml` never applies to it. A wrapper injects `--no-install`, which fails closed: `bunx` will only run a tool that is already installed.
- **Cargo resolution is publish-age gated.** Cargo runs `build.rs` and proc-macro code at *compile* time with your privileges, before any of your code is called, and has no `--ignore-scripts` equivalent — so refusing to *resolve* a too-new version is the only control that prevents execution. A `cooldown.toml` sets the window and a `cargo` wrapper injects `--locked`. Enforcement of the age gate needs the `cargo-cooldown` backend (`install_cargo_cooldown: true`); without it you still get `--locked`.
- **composer scripts and plugins are blocked at the wrapper layer**, not via the (made-up) `COMPOSER_NO_SCRIPTS` env var that doesn't exist. A wrapper at the discovered composer path (`/usr/local/bin/composer`, or `/usr/bin/composer` for the distro package) injects `--no-scripts` on every invocation except a script named on the command line (`composer test`, `composer run-script lint`), which runs as asked. A script whose name is also a prefix of a built-in command (`check`, `req`) is refused with a message naming the wrapper; run it as `composer run-script <name>`. `--no-plugins` is conditional on the `composer_allow_plugins` input.
- **HTTPS-only repositories** enforced for Maven (`mirrorOf: external:http:*` blocks HTTP repos), Gradle (init script refuses HTTP repos + dynamic version selectors), NuGet (single trusted source: nuget.org with signature validation).
- **Go module integrity** kept on by clearing all the bypass env vars (`GOPRIVATE`/`GONOPROXY`/`GOINSECURE` set empty so nothing skips sumdb).
- **Strict mode fails loud** rather than silently falling back to older versions when the gate rejects everything available.
- **Optional malware intelligence** (`intel: sfw`) installs Socket Firewall and routes `npm`, `npx` and `cargo` through a local filtering proxy that blocks versions Socket has flagged as malware. This is the one axis the rest of the action cannot cover: a known-bad package that is 30 days old and runs no install script passes the age gate and `ignore-scripts` both. Off by default — see [Intel](#intel-optional-malware-blocking).

The action sets env vars via `$GITHUB_ENV` (every subsequent step inherits) and writes config files to user-home paths (and optionally `/etc/*` for `sudo` callers). Both layers apply independently — env vars catch CLI invocations, config files catch direct binary calls.

## Scope

Use this Action for ephemeral CI runners. For the host program, see the [v3 guide](../docs/v3/README.md).
The two differ in some settings on purpose: [where, and why](../docs/v3/action-and-host.md).

**Included in the action (relevant in CI):**
- All 14 ecosystems' config-file + env-var hardening
- bun PATH wrapper (closes the runtime auto-install gap) and bunx wrapper (closes fetch-and-execute)
- composer PATH wrapper (script blocking)
- deno PATH wrapper (minimum-dependency-age injection)
- cargo PATH wrapper (`--locked` injection) + publish-age gate config
- Optional malware intelligence (Socket Firewall) + npm/npx wrappers
- Optional cargo-cooldown backend to enforce the cargo age gate
- `/etc/*` writes (and root's `~/.yarnrc.yml`) for `sudo` callers in the same job

**Intentionally NOT in the action (long-lived-host concerns):**
- `npq` interactive aliases (don't fire in CI's non-interactive shells)
- Podman/cosign install + Docker daemon disable (would break CI workflows that use Docker)
- Self-update wrapper-recovery (CI is ephemeral; no "stale wrapper" can develop)
- `/etc/uv/uv.toml` sudo fallback for second user accounts (CI has one user)
- Cross-distro detection (CI runs on known Ubuntu versions)
- Preflight `/etc/*` clobber detection (fresh runner; nothing to clobber)
- PAM/profile.d env-var layer (CI is non-interactive; PAM never loads — the CI platform's own env mechanism is the CI-shaped equivalent)
- Multi-user / sudo-as-other-user concerns

## Portability: GitHub is the first adapter, not the only target

`harden.sh` is CI-generic. The hardening lands in three layers and only one of
them cares which CI you are on:

1. **Config files on disk** — `~/.npmrc`, `~/.config/pnpm/config.yaml`,
   `~/.yarnrc.yml`, `pip.conf`, `uv.toml`, `.bunfig.toml`, `.bundle/config`,
   `cooldown.toml`, maven `settings.xml`, gradle init script, `nuget.config`.
   These persist for the life of the job everywhere. No coupling.
   `~/.npmrc` is merged: a token, registry or scope an earlier step put there
   stays, and the file ends 0600. The others are replaced; one that is not what
   this project last wrote is copied next to itself first (0600), and the log has a
   warning with the path (`cooldown.toml`, which holds no credentials, is replaced
   without that). No value from any of them is printed. If a later
   step needs a registry that was in one, put it back after this one, or pass it
   in the environment. Maven's `settings.xml`, and gradle's init script unless
   `GRADLE_USER_HOME` is set, go to the passwd home of the uid, where the JVM
   looks, when that is not `$HOME`, and the log says so; `$HOME` when there is none it can write (not `/`). A root that sudo
   or doas reached with another account's `HOME` writes neither to root's home:
   gradle gets nothing, and Maven's file is refused in that `HOME` like the other
   per-user files (`run this as <user>, not as root`).
2. **PATH wrappers** — bun, bunx, composer, deno, cargo, wrapped in place at
   their discovered path. No coupling.
3. **Env vars** — the only layer that needs the platform's own mechanism to
   reach later steps, and everywhere a redundant second layer behind (1).

Everything platform-specific goes through one adapter (`write_env`,
`emit_output`, `emit_summary`, `section`, and the `notice`/`warn`/`err`
annotations). Select a target with `--emit=` or `EMIT=`; the default,
`auto`, detects from each platform's own marker variable:

| Target | Env mechanism | Detected by |
|---|---|---|
| `github` | `$GITHUB_ENV` | `$GITHUB_ACTIONS` |
| `gitlab` | env file, sourced by the job script | `$GITLAB_CI` |
| `circleci` | `$BASH_ENV` | `$CIRCLECI` |
| `azure` | `##vso[task.setvariable]` | `$TF_BUILD` |
| `buildkite` | env file, sourced from a pre-command hook | `$BUILDKITE` |
| `plain` | env file only | fallback |

On `github`, `circleci` and `azure` the env layer propagates by itself. On
`gitlab`, `buildkite` and `plain` there is no native mechanism, so the caller
sources the env file — `harden.sh` runs as a subprocess and its own exports
do not reach the calling shell. The config-file and wrapper layers need no
such step on any target; they are already on disk.

Every target writes that canonical sourceable env file. Its path is
`$HARDENING_ENV_FILE` if you set it, otherwise
`$RUNNER_TEMP/supply-chain-hardening.env` on a runner that sets `RUNNER_TEMP`
(GitHub's per-job directory), otherwise
`~/.cache/supply-chain-hardening/supply-chain-hardening.env`:

```bash
./action/harden.sh --emit=plain &&
  source "${HARDENING_ENV_FILE:-${RUNNER_TEMP:-$HOME/.cache/supply-chain-hardening}/supply-chain-hardening.env}"
```

Keep the `&&`: a failed `harden.sh` must not be followed by a `source`. The run
record (`supply-chain-hardening.outputs`) sits beside the env file. Neither ever
defaults to a shared directory such as `/tmp`, where another local user could
plant a file for you to source. `harden.sh` creates the per-user directory, and
any parent it has to create, with mode 0700 whatever the umask. It writes each
file through `mktemp` and a rename. It refuses, before writing anything:

- an existing file that is not a regular file (`/dev/null` included), that is
  not yours, or that group or others can write;
- a path through a world-writable directory without the sticky bit, at any
  level, where anyone could rename the file or a directory above it away;
- a path through a sticky directory that another user owns. The sticky bit
  restricts everyone except the directory's owner.

It accepts group-writable directories, and directories another user owns that
are not world-writable: both are trust somebody granted. `verify.sh` ignores a
record or env file owned by anyone but you or root, and says so. Run it as the
user who ran `harden.sh`: as root under `sudo -E`, it finds that user's record,
does not read it, and fails with a GAP.

Upgrading from an earlier release: outside a runner both files used to default
to `${TMPDIR:-/tmp}`. A pipeline that sources that path itself gets "No such file"
now; use the expansion above. On GitLab, don't point `HARDENING_ENV_FILE` into
the checkout, which the Docker executor makes world-writable (see
[`examples/gitlab-ci.yml`](examples/gitlab-ci.yml)).

Worked examples for each platform live in [`examples/`](examples/).

That file is what makes the env layer survive a step boundary on runners
that give each step its own container (Drone, Woodpecker), where no native
mechanism exists. The config files survive there if `HOME` is in the shared
workspace, the wrappers do not (see [`examples/drone.yml`](examples/drone.yml)).
It is also what makes `--emit=plain` useful outside CI entirely, e.g. inside
a Dockerfile.

> **Only the GitHub adapter is exercised by CI today.** The others are
> implemented and their mechanisms are the documented ones, but no pipeline
> on those platforms runs against this yet — treat them as working code with
> untested integration, not as supported targets, until `action-smoke.yml`
> has siblings. Layers 1 and 2 are platform-independent by construction, so
> what is unverified is env propagation, not the hardening itself. That
> includes where the env file lands: GitLab and Buildkite set no
> `RUNNER_TEMP`, so it goes to the job user's `~/.cache/supply-chain-hardening/`
> unless `HARDENING_ENV_FILE` says otherwise. Not tested on either.

**The uv and pip cutoffs do not refresh.** Both gates are an absolute date that
`harden.sh` computes when it runs (`release_age_hours` before now). A CI job
re-hardens every run, so it never notices. A long-lived host hardened with
`--emit=plain` keeps that date until `harden.sh` runs again, and the verifier
starts calling it a freeze after 7 days. Re-run the two lines above (cron is
fine), and re-source the env file in any shell that sourced the old one: it
carries `PIP_UPLOADED_PRIOR_TO`, which outranks `pip.conf`. A plain run ends
with a one-line reminder. There is no refresh timer.

For CI that runs in containers, another option is to bake the
hardening into an image and skip the adapter question altogether
([docs/container-images.md](../docs/container-images.md),
[`examples/Dockerfile`](examples/Dockerfile)).

### An agent's VM: `--home-only`

```bash
./action/harden.sh --home-only        # or HOME_ONLY=true
```

For a VM where only HOME is the agent's and its runner loads no startup files
([agent guidance](../AGENTS.md#pick-a-path)). It writes the per-user config
files under `$HOME` and nothing outside it: each path is resolved, symbolic links
included, and checked against HOME before anything is written there. In this mode:

- No `/etc` file, no env file, nothing in `$GITHUB_ENV`, `$GITHUB_OUTPUT` or
  `$BASH_ENV` (every `--emit` target is `plain`), and no sudo, as root too, not even
  the `sudo -n true` probe. `WRITE_ETC=true`, `intel: sfw`, `INSTALL_CARGO_COOLDOWN`,
  `CARGO_SOCKET_FIREWALL` and `HARDENING_ENV_FILE` are ignored, and the summary says so.
- A PATH wrapper only for a tool whose path is under HOME (`~/.bun/bin`,
  `~/.cargo/bin`, `~/.deno/bin`, `~/.local/bin`), written in place. The path PATH finds
  counts, not where it links to: `/usr/local/bin/deno` linked to `~/.deno/bin/deno` is
  outside HOME. A tool anywhere else is left as it is, and the summary says what it goes
  without: deno its only age gate, bun and bunx `--no-install`, composer `--no-scripts`,
  cargo `--locked`. A wrapper an earlier full apply put there is kept, not updated, and
  counted in the run record.
- A tool whose config path is outside HOME (`XDG_CONFIG_HOME`, `CARGO_HOME`,
  `COMPOSER_HOME`, `DOTNET_CLI_HOME`, `POETRY_CONFIG_DIR`, `GOENV`) is not applied. Go
  is not even started when its user config directory, where it writes telemetry
  counters, is outside HOME.
  Neither are Gradle and Maven when HOME is not the passwd home, unless
  `GRADLE_USER_HOME` is set and under HOME: the JVM takes `user.home` from the passwd
  entry (measured for both). No JVM or `dotnet` is started.
- The pip cutoff is rounded down to midnight UTC. So is uv's, unless there is a uv and
  every one on `PATH`, in `~/.local/bin` and in `~/.cargo/bin` is 0.9.17 or later: then
  uv gets `exclude-newer = "<N> hours"`, which moves with the clock.
- The run record has to be under HOME, or the run stops with exit 2 before writing
  anything. It carries `home_only=true` and `env_layer=none`. From it, the verifier
  reports the env layer, and a uv system config that is not there, `N/A BYDESIGN`,
  and does not count a bun, bunx, cargo, deno or composer outside HOME left unwrapped,
  or NuGet signatures that need `DOTNET_NUGET_SIGNATURE_VERIFICATION`, as a gap a re-run closes
  ([verify.md](../docs/verify.md#run-it-from-the-shell-you-want-checked)).
- For a host preview use `sch preflight`. The shell script refuses `--preflight` without applying changes.

A second run on the same day changes nothing but its own run record, makes no copy,
and prints only the summary and lines it has not printed before. Run it at the start
of every session: nothing else moves the pip cutoff, and it puts back a config file
another program rewrote.

## Usage

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # 1. Install your toolchains FIRST.
      - uses: actions/setup-node@v4
        with: { node-version: '24' }   # npm's age gate needs npm >= 11.10.0

      # 2. Then harden. It configures the toolchains that exist right now.
      - uses: echennells/supply-chain-hardening/action@v3

      # 3. Then install. Every step from here on is protected.
      - run: npm ci
      - run: pip install -r requirements.txt
      - run: bun run build.ts        # wrapper blocks runtime auto-install
      - run: composer install        # wrapper blocks scripts

      # 4. Then check that it is still in force.
      - uses: echennells/supply-chain-hardening/action/verify@v3
```

The defaults are sensible for most workflows — every ecosystem, a 48h age gate,
scripts off. The only thing you have to get right is the order.

### The order is the one thing that matters

**Toolchain setup → harden → install → verify.**

Hardening wraps package-manager binaries *in place, at the path they resolve to
when the action runs*. A `setup-*` step afterwards installs a **different**
binary at a **different** path and puts it first on `PATH`, so the wrapper is
still on disk, still correct, and never called again:

```yaml
      # ✗ WRONG — the wrapper is silently bypassed
      - uses: echennells/supply-chain-hardening/action@v3
      - uses: actions/setup-node@v4      # ← installs an unhardened npm, ahead of ours
        with: { node-version: '24' }
      - run: npm ci                      # ← unprotected. Build stays green.
```

Nothing fails. The summary still says `applied: npm`. This is why the `verify`
step exists and why it belongs in your workflow rather than in a section you
read later — it is the only thing that catches this, and it catches it by
running *after* the steps that would undo the hardening.

The config-file layer (age gates, `ignore-scripts`, `only-binary`) survives a
late toolchain install, because config files are read by whichever binary runs.
What is lost is every wrapper: bun, bunx, composer, deno, cargo `--locked`, and
the optional npm/sfw route. One block can be missing too: with npm 12 there, the
action writes no `ignore-scripts`, because npm 12 has its list of approved packages.
An npm before 12 that a later step installs then runs every install script.

> **npm specifically:** GitHub's `ubuntu-24.04` runners ship npm 10.9.9, which
> accepts `min-release-age`, echoes it back from `npm config get`, and enforces
> nothing. The action detects this and emits a warning annotation, and `verify`
> reports it as a GAP — but the fix is `setup-node` with Node 24 **before** this
> action, as above, or [`upgrade_tools`](#old-npm-and-pip). Script blocking is
> unaffected either way; every other ecosystem's age gate is unaffected.

### Old npm and pip

The wait for young releases is a feature of each tool. npm has it from 11.10 and pip from
26.0. These are the versions on GitHub's own images (checked 29 December 2026):

| Image | npm | pip |
|---|---|---|
| `ubuntu-22.04` | 10.9.9, no wait | 22.0.2, no wait |
| `ubuntu-24.04` | 10.9.9, no wait | 24.0, no wait |
| `ubuntu-26.04`, `ubuntu-latest` | 11.21.3 | 25.1.1, no wait |

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    upgrade_tools: npm,pip
```

- **npm** 11.21.3 is installed where the old one is. It needs Node 20.17 or later, or
  22.9 or later. For npm 12, install it yourself before this action.
- **pip** 26.3.1 is installed for the `python3` of the job, for `sudo pip` too. It needs
  Python 3.10 or later.
- **Virtual environments** do not get the pip that is installed, but the one that comes
  with Python: 24.0 with Python 3.11 and 25.0.1 with 3.12, also after
  `actions/setup-python`. The action replaces that one as well. An environment that is
  there already, and tools that bring a pip of their own (`virtualenv`, conda), are not
  changed.
- The files come from npm's registry and PyPI. The action compares their SHA-256 with the
  one written in it, and runs nothing if it differs. A tool that knows the wait is left as
  it is.
- If this fails, the job goes on with the old tool, with a warning, and `verify` reports it.
- On a runner of your own the new tools stay after the job.

## Intel: optional malware blocking

Everything else here blocks *classes* of behaviour — code running at install
time, versions too young to have been scanned, unpinned resolution. None of it
answers "is this specific tarball known malware?" A package that is 30 days
old, ships as a wheel, and runs no install script passes every other control in
this action.

`intel: sfw` fills that gap:

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    intel: sfw
```

Socket Firewall starts a local filtering proxy and the action wraps `npm` and
`npx` to route fetches through it; `cargo` goes through the same proxy via
`cargo_socket_firewall` (follows `intel` unless set explicitly). A
flagged package is refused:

```
=== Socket Firewall ===
 - blocked npm package: name: safe-chain-test; version: 0.0.1-security;
   reason: malware (critical)
```

### Why it is off by default

The rest of the action is config on disk. It works offline, applies to every
caller, and cannot fail open. Intel is a different kind of control and the
trade is yours to make, not ours:

- **It is a network dependency** on a third-party service.
- **It can fail your build.** If Socket's API is unreachable, the download
  fails and so does the install (MEASURED with sfw-free 1.16.0: `npm install`
  exit 1 after about 70 s of npm retries, `cargo fetch` exit 101). It raises
  the floor; it is not a boundary.
- **It downloads a ~137 MB firewall binary from GitHub during hardening** (measured 79 s) and needs **Node ≥ 20**. The action downloads one pinned release and checks its SHA-256 (Linux and macOS, x64 and arm64). sfw does not fetch one itself: it would take the newest release, whatever its age. If the pin cannot be downloaded or does not run, sfw is set aside, a warning is printed, `sfw-installed` is `false`, and the job builds unfiltered.
- **A warm cache defeats it.** Measured: a second install served from
  `~/.npm` produced *zero* policy checks. If your job restores a dependency
  cache, intel inspects only what that cache missed. This applies to any
  install-time filter, not just this one.

Right for a release pipeline or anything that installs from a lockfile you
did not review. Wrong as a tax on every push in a busy monorepo.

### Turning it off

Three levels, most specific last:

| | |
|---|---|
| `intel: none` | the default — nothing installed. On a host an earlier `intel: sfw` run hardened, the npm and npx wrappers it left are removed and the real binaries moved back. Any run that includes `cargo` re-renders the cargo wrapper, whose sfw route follows `cargo_socket_firewall` |
| `SUPPLY_CHAIN_HARDEN_SKIP: true` | on one step's `env:`, skips the whole action for that step |
| `ecosystems:` | narrow the list to drop an ecosystem entirely |

### Why one vendor

Aikido Safe Chain was evaluated as an alternative or a per-job companion. It
blocks real malware and its `--ci` mode ships 18 ready-made shims, which is
genuinely more delivery than we had. It was not adopted, for reasons that were
measured rather than assumed:

- **No cargo at all.** Any Rust or mixed Node+Rust job could not use it, and a
  machine gets one intel layer, not one per ecosystem.
- **sfw reaches the same entry points.** npm, npx, pnpm, yarn, bun, bunx, pip,
  uv and `python3 -m pip` are all intercepted, because sfw injects proxy and CA
  settings into the process tree rather than shimming `PATH`. The gap was never
  what sfw could reach — it was that nothing in this action invoked it for those
  entry points. That is what the `npx` wrapper fixes.
- **PATH shims are bypassable.** A call by absolute path
  (`/opt/hostedtoolcache/.../npm`) walks past a shim. It does not walk past a
  wrapper deployed *at* that path, which is what this action does.

Two intel layers on one machine is the configuration to avoid regardless of
vendor: both set `HTTPS_PROXY`, last writer wins, and the loser runs a proxy
that sees nothing while appearing healthy.

## Adopting it in an existing repo: `--suggest`

The defaults are strict. For a repo that installs from lockfiles and has no
native dependencies they are also invisible — you add two lines and nothing
changes. For every other repo, the first encounter is a broken build whose
error message **does not mention this action**: a blocked install script turns a missing
native binding into a `node-gyp` failure, `--no-scripts` turns a composer plugin
into a missing autoload entry.

Rather than reverse-engineer that from a stack trace, ask first:

```bash
git clone https://github.com/echennells/supply-chain-hardening
./supply-chain-hardening/action/harden.sh --suggest=/path/to/your/repo
```

It reads your manifests and prints the block you need. For a pnpm repo:

```
Add this to your workflow:

      - uses: echennells/supply-chain-hardening/action@v3
        with:
          pnpm_built_dependencies: 'esbuild,sharp'

Why, and what else to know:

  - These packages run code at install time: esbuild,sharp. npm 12, pnpm 10 and
    later and Bun run that only for packages the project approves. [...]
  - pnpm: approve the ones you trust in the project, with `pnpm approve-builds`,
    and commit what it writes [...]. The input does the same from the workflow,
    for pnpm 10 only: pnpm 11 has no global build allowlist.
  - Your own package.json defines: prepare — `npm ci` will NOT run these with an
    npm before 12, where this action turns ignore-scripts on. [...]
```

An npm repo (`package-lock.json`) gets no input, because `pnpm_built_dependencies`
only changes pnpm's config. On npm 12, run `npm approve-scripts <pkgs>` once and commit
the `allowScripts` entry it adds to `package.json`. An older npm has no such list, so it
gets a step after the install instead: `npm rebuild <pkgs> --ignore-scripts=false`.
MEASURED under the hardening with a dependency whose install script writes a marker:
npm 12.2.3 ran it in `npm install` when `package.json` approved it and not otherwise;
npm 10.9.8 and 11.21.3 ran it in neither case; the rebuild step ran it on 9.2.0 and
11.19.1, and `ignore-scripts` stayed `true` for the next install. A `yarn.lock` or bun
lockfile is told where its own list goes.

**Repo-local config that outranks the host's** comes last. A `.npmrc`, `uv.toml`
or `[tool.uv]`, `bunfig.toml`, `poetry.toml`, `pnpm-workspace.yaml`,
`.yarnrc.yml`, `.bundle/config`, `composer.json` policy, `.cargo/config.toml`,
`cooldown.toml` or `rust-toolchain.toml` `path` at the top of the repo can lift a protection the
host deploys. The action cannot prevent most of these overrides. Each
line says which one can be outranked and by what. `--suggest` names them before
you apply anything, because the verifier reports them only when it is run from
inside the repo. It reads the files as text (a JSON file with an isolated
`python3 -I -S`), prints only the keys it looked for (for `cooldown.toml` the
first lines), never a token, follows no symlink, and runs no package manager.

A repo that wants a gate off can spell the key in a way a simple reader does not
follow: an inline table, an escape, npm's `${VAR?}` inside a key. Those are
listed as "mentioned in a form this reader does not follow" or "a key written
with an escape or a variable". Treat either as a finding and open the file.

It reports and changes nothing — no config is written, no tool is installed.

**Where the answer is exact, and where it is a floor.** `package-lock.json`
records `hasInstallScript` and `pnpm-lock.yaml` records `requiresBuild` — those
are npm's and pnpm's own answer to "does this package run code on install", so
with either lockfile present the list is complete. `yarn.lock` and bun's binary
lockfile carry no such marker, so those fall back to a scan for well-known
native packages, and the output says so. Whether a Python dependency ships a
wheel cannot be determined without the network, so Python gets a heads-up
rather than an input.

## What it reports, and what that means

The run distinguishes what was **requested** from what is **in force**, because
those differ more often than you'd expect:

```
done (emit=github). applied: pip | degraded: npm,cargo | NOT applied: deno
```

- **applied** — every layer is in place
- **degraded** — partial. A config file landed but the PATH wrapper it needs
  could not be deployed, or the installed tool version doesn't implement the
  setting
- **NOT applied** — nothing effective. `deno` lands here whenever deno is
  absent, because a wrapper is its whole mechanism

Anything not fully applied gets a row in the job summary naming the reason. The
run also **warns at hardening time** about configurations it can already tell
are inert — most importantly an npm older than 11.10.0, where the age gate is
written and enforced by nothing.

This used to report a flat `Ecosystems hardened: npm,cargo,deno` regardless,
which claimed effect where it only had intent.

## Verifying it actually applied

Writing a config file proves nothing about enforcement. Every protection here
has failed at least once in the same shape: the file was exactly what we meant
to write, the tool ignored it, and nothing said so.

```yaml
- uses: echennells/supply-chain-hardening/action@v3
- uses: actions/setup-node@v4          # your normal setup
  with: { node-version: '22' }
- uses: echennells/supply-chain-hardening/action/verify@v3
```

**Run it after your setup steps, not immediately after hardening.** Verifying
straight away only proves hardening worked. Its value is catching what the
rest of your workflow undoes — a toolchain install putting an unhardened
binary ahead of a wrapper, a PATH prepend, an env layer that never propagated.

It reports a table with an evidence strength per row, and fails the step on
any GAP:

| Evidence | Means |
|---|---|
| `FUNCTIONAL` | we ran the protection and observed its behavior |
| `PARSED` | the tool itself reported the setting back — it read the file, recognised the key, accepted the value |
| `PRESENT` | a file exists and nothing more. **Unverified**, and the evidence level that produced every bug above |

`OK` / `GAP` / `WEAK` / `N/A`; exit 0 unless there's a `GAP`. Pass
`strict: true` to fail on `WEAK` too — for pipelines where unverified should
count as unprotected.

`WEAK` means one thing only: *the promise is met and we could not prove it*.
It used to also mean "absent", which is why a job with every wrapper deployed
and a job with none both printed `WEAK PRESENT / not deployed` and
`RESULT: no gaps`. The harden step now records what it actually did — which
ecosystems, which wrappers, and a marker saying it reached the end — and the
verifier reads that record:

| The protection is | this job asked for it | it did not |
|---|---|---|
| observed working | `OK` | `OK` |
| absent or inert | `GAP` | `N/A BYDESIGN` |
| impossible on this tool version | `GAP` | `N/A BYDESIGN` |
| its tool is not installed | `N/A ABSENT` | `N/A ABSENT` |

An ecosystem's own rows (npm's, bun's, pip's, cargo's and the rest) are not measured
for an ecosystem the job did not ask for: they say `N/A BYDESIGN` whatever state the
tool is in. The `OK` in the second column is for the rows measured either way, such as
the PATH-wrapper rows.

The `N/A` rows say which kind in the EVIDENCE column: `ABSENT` (nothing here
to protect) or `BYDESIGN` (never requested). **When the record is missing,
incomplete, or was written by a different job, the verifier ignores it and
checks every installed tool** — "not requested" and "silently skipped" are
indistinguishable from there, and only one of them is safe to assume.

`fail-on` decides which gaps fail the step, and never which gaps are
*reported*:

| `fail-on` | Fails on |
|---|---|
| `any` (default) | every gap — the historical contract |
| `config` | only gaps a re-run of the hardening closes. A runner whose npm predates `min-release-age` still prints that GAP and no longer fails your job for a capability the toolchain does not have. |
| `never` | nothing; report only |

Two checks only a runner can do:

- **Did the env layer propagate to this step?** `harden.sh` records what it
  set; the verifier compares that against the live environment. A wrong
  `--emit` target, or nothing sourcing the env file on `gitlab`/`buildkite`/
  `plain`, is invisible any other way — the hardening ran, the file exists, and
  no variable arrived.
- **Is each wrapper the binary PATH actually resolves to?** A wrapper that
  exists but sits behind something else reads as coverage and is not. It
  scans every PATH entry, so it reports *shadowed* rather than *not deployed* —
  a different diagnosis pointing at a different fix.

Outside GitHub, run the script directly; it takes the same `--emit` targets:

```bash
./action/verify.sh --emit=gitlab            # exit 1 on any gap
./action/verify.sh --strict --quiet         # table suppressed, exit code kept
./action/verify.sh --fail-on=config         # report every gap, fail only on the fixable ones
./action/verify.sh --json                   # one JSON document on stdout instead of the table (docs/verify.md)
```

On GitHub, `quiet: true` is `--quiet`, and the verify step has these outputs:

| Output | Meaning |
|---|---|
| `gaps` | Protections found not in effect. `unknown` if the verifier died before writing its outputs. |
| `gaps_config` | Of those, how many a re-run of the hardening can close. |
| `gaps_toolchain` | Of those, how many no configuration can close: the tool is too old, does not run, or has no such control. After `--home-only`, also an unwrapped bun, bunx, cargo, deno or composer outside HOME, which that mode never wraps, and NuGet signatures on an SDK that needs `DOTNET_NUGET_SIGNATURE_VERIFICATION` (macOS, and Linux below SDK 8.0.424), which that mode cannot set. |
| `weak` | `WEAK` rows, which are not counted as coverage. |
| `rows` | Rows in the table. 0 means the verifier did not run. |
| `expectations` | `known` when it read the harden step's record, `unknown` when it checked every installed tool instead. |
| `strict_failed` | `true` when `strict` turned `WEAK` rows into the failure. |

If you give the harden step a `HARDENING_ENV_FILE` or `HARDENING_OUTPUT_FILE` in its
`env:`, **set `env-file` or `output-file` on the verify step too**. The verifier cannot find a custom path on its
own: without `env-file` it looks in the default place, finds nothing, and
degrades the env-propagation row to `WEAK`; without `output-file` it has no
record of what the job hardened and falls back to checking every installed
tool.

The verify step runs in the job's working directory, normally the checkout,
and reports what the project's own config changes without running the
project's code: each tool is asked from `/`, and the project's files are read
as files. A committed `.yarnrc.yml` `yarnPath` or `plugins:` entry is reported
in the `yarn repo config override` row, not run
([docs/verify.md](../docs/verify.md#it-never-runs-code-a-checkout-supplies)).
The harden step, which also runs in the checkout, asks each tool its version
from `/` for the same reason.

The probes live in `files/verify-probes.sh`. The `action/verify.sh` entry point checks
what this job promised, runs the probes and prints the report. It **exits 2** if the probe
body is missing rather than quietly skipping ten ecosystems and printing a
short green table.

## Inputs

| Input | Default | What it controls |
|---|---|---|
| `ecosystems` | `npm,pnpm,yarn,pip,uv,bun,composer,cargo,go,bundler,deno,maven,gradle,nuget` | Comma-separated subset. Unknown values emit a warning and are skipped. Specify a narrower list to opt out of specific ecosystems. |
| `release_age_hours` | `48` | Minimum package age in hours. npm, Poetry, Bundler and the Deno wrapper round up to whole days, so 71 hours becomes 3 days. Zero is rejected. |
| `strict` | `true` | When `true`, age-gate violations fail the install. When `false`, the package manager falls back to an older satisfying version if available. |
| `intel` | `none` | `none` or `sfw`. With `sfw`, installs Socket Firewall and wraps `npm` and `npx` to route fetches through threat-intel blocking; `cargo` too via `cargo_socket_firewall`. Downloads a ~137 MB firewall binary from GitHub during hardening (measured 79 s): one pinned release, SHA-256 checked. If that does not work, npm is left unwrapped with a warning and the `sfw-installed` output is false. Requires Node ≥ 20. |
| `cargo_socket_firewall` | follows `intel` | Route the commands of `cargo` that fetch through Socket Firewall. `true` uses one that an earlier step installed, `false` leaves `cargo` out even with `intel: sfw`. |
| `install_sfw` | — | **Deprecated**, use `intel`. `true` is treated as `intel: sfw`. Setting both is an error rather than a silent precedence rule. |
| `write_etc` | `true` | Write system-wide `/etc/*` config, the global `npmrc` of the npm that `sudo` starts (`/usr/local/etc/npmrc` for a Node in `/usr/local`; a file there that this project did not write stays as it is), and root's `~/.yarnrc.yml` (Yarn reads no system-wide file, and `sudo yarn` reads root's where sudo sets `HOME=/root`, as on Debian and Ubuntu; macOS was not measured), in addition to user-home config. Unless `HOME` is root's home, a root file this project did not write is copied next to itself first, with a warning. Run as root with `HOME=/root`, that file is the run's own `~/.yarnrc.yml` and is replaced without a copy, like any user's; a root run with any other `HOME` still gets the copy. Useful if any subsequent step uses `sudo npm install` etc. Requires passwordless sudo, which all stock GitHub runners have. |
| `install_cargo_cooldown` | `false` | Install the `cargo-cooldown` backend that **enforces** the cargo publish-age gate. Compiles from source, costing minutes on a cold runner — hence off by default, same trade-off as `intel: sfw`. With it off the gate config is still written and `--locked` still injected, but `cargo update` can resolve a freshly published crate unchecked. Already-cached installs are picked up automatically. |
| `pnpm_built_dependencies` | — | Names of packages whose build scripts pnpm 10 may run, comma-separated. Not needed if the project names them itself. |
| `python_source_packages` | — | Names of Python packages that pip and uv build from source, comma-separated. This runs their own build code (`setup.py`), and it happens even if the package has a wheel. So name only those without one. |
| `upgrade_tools` | — | `npm`, `pip` or `npm,pip`: replace the one on the runner with a pinned release if it is too old to know the wait. See [Old npm and pip](#old-npm-and-pip). |
| `composer_allow_plugins` | `false` | When `false`, composer wrapper injects `--no-plugins` and JSON config sets `"allow-plugins": {}` — the empty allowlist, which denies every plugin. NOT the literal `false`: that is a hard fatal below composer 2.2.15 and again on 2.3.0-2.3.7, because the upstream fix was not backported linearly. Set to `true` for workflows that legitimately need composer Plugin classes (e.g., `composer/installers`, `phpstan/extension-installer`). `--no-scripts` injection still applies regardless. |

### Per-step opt-out

Some workflow steps need to bypass the hardening (a legitimate bootstrap step that runs install scripts, etc.). Set `SUPPLY_CHAIN_HARDEN_SKIP=true` on the step's env to make the action exit early without applying anything for that step:

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  env:
    SUPPLY_CHAIN_HARDEN_SKIP: 'true'   # this invocation skips entirely
```

Use sparingly. The whole point of the action is to harden subsequent steps; opting out per-step erodes that.

## Outputs

| Output | Example | What it carries |
|---|---|---|
| `ecosystems-hardened` | `npm,pnpm,pip,bun,composer` | Requested and recognised. **Kept for compatibility — the name overpromises.** Gate on `ecosystems-effective` instead. |
| `ecosystems-effective` | `npm,pip` | Every layer the protection depends on is in place. **This is the one to branch on.** |
| `ecosystems-degraded` | `cargo` | Got something, not everything — a config written while its PATH wrapper could not be deployed, or a setting the installed tool version does not implement. |
| `ecosystems-ineffective` | `deno` | **Nothing effective was applied.** deno lands here whenever deno is absent at hardening time: a PATH wrapper is its entire mechanism and it has no config file to fall back on. |
| `release-age-hours` | `48` | Active minimum-release-age value. |
| `sfw-installed` | `true` / `false` | Whether Socket Firewall was installed + npm wrapper deployed. |
| `env-file` | `/home/runner/work/_temp/supply-chain-hardening.env` | Path to the canonical sourceable env file, written on every platform. On GitHub the env layer already propagates via `$GITHUB_ENV`; this matters for a step that shells into a container or re-execs a login shell. |
| `tool-versions` | `{"npm":"10.5.0","bun":"1.2.0","composer":"2.9.8",...}` | JSON map of detected tool versions per ecosystem. Empty string means the tool wasn't installed in this runner. Useful for conditional downstream steps. |

Alongside these, the harden step writes a private record next to the env file
(`…/supply-chain-hardening.outputs`, overridable with `HARDENING_OUTPUT_FILE`)
that only the verify step reads:
`wrappers_deployed` (which PATH wrappers actually landed), `job_id` (so a
leftover record on a self-hosted runner is ignored rather than silently
scoping the next job), and `hardening_complete`, written last. That marker is
load-bearing: without it a harden step that died partway used to leave a
truncated record that the verifier read as "nothing was requested", printing
an all-`N/A` table and `RESULT: no gaps` for a run that failed.

Example consumption:

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  id: harden

- name: Branch on bun availability
  if: ${{ fromJSON(steps.harden.outputs.tool-versions).bun != '' }}
  run: bun run build.ts
```

## Examples

**Tightest defaults (recommended starting point):**

```yaml
- uses: echennells/supply-chain-hardening/action@v3
```

**Security-critical pipeline (sfw on, longer age gate):**

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    release_age_hours: 168   # 7 days
    intel: sfw
```

**Python-only workflow:**

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    ecosystems: pip,uv
```

**Allow composer plugins (workflows that need composer/installers etc.):**

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    composer_allow_plugins: 'true'
```

**Strict mode off (for legacy workflows where the gate breaks fragile installs):**

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    strict: false
```

## What this action does NOT do

- **Doesn't replace [step-security/harden-runner](https://github.com/step-security/harden-runner).** That action does *network* egress filtering. This action does *package manager* hardening. They're complementary — use both for layered defense. Neither is a boundary against code that already runs in the job: on a hosted runner it has sudo, and the `strutil-core` worm (November 2026) disables harden-runner, adds a `NOPASSWD` sudoers entry and reads runner memory.
- **Doesn't protect a job's OIDC token.** `id-token: write` is granted per job, so anything that executes there can mint a token, which is how TanStack (May 2026) was published from with no npm token stolen. Install in one job and publish from a separate, gated one. `action/verify.sh` prints a WEAK `ci id-token exposure` row when a job holds the permission.
- **Doesn't audit which secrets a pushed branch can read.** A stolen token with push access can commit a workflow to a throwaway branch, and it runs with every secret the repository can use that isn't scoped to a protected environment. That is how Shai-Hulud exfiltrated them. Keep publish and deploy credentials in an environment with required reviewers or a deployment-branch rule, and prefer OIDC or trusted publishing to stored tokens. An audit here would only limit damage after a token is stolen, and a job's `GITHUB_TOKEN` cannot list secrets anyway.
- **Doesn't remove sudo.** A later step can use the runner's passwordless sudo to undo what this action configured. Taking sudo away is anti-tamper, which this project leaves out of scope, and it breaks any later `sudo apt-get`. If you want it gone, harden-runner's `disable-sudo-and-containers` input does that (its older `disable-sudo` "will be deprecated in the future", per its action.yml at v2.23.0).
- **Host profiles are separate.** The Action leaves `PYTHONSAFEPATH` and `UV_EXCLUDE_NEWER` to the project. [All differences](../docs/v3/action-and-host.md) are listed with their reasons. Use the verify step to choose the job’s failure threshold.
- **Doesn't scan your workflow files** the way [zizmor](https://github.com/woodruffw/zizmor) does. That's a static-analysis tool for the workflow YAML itself; this action is a runtime defense against package-manager attacks.
- **Doesn't install language runtimes.** It assumes Node/Python/Ruby/PHP/etc. are already installed (typically via `actions/setup-node`, `actions/setup-python`, `ruby/setup-ruby`, etc.). The action configures whatever's there.
- **Doesn't fix existing lockfiles.** If `package-lock.json` already pins to a known-malicious version, the install will still attempt it (and the age gate may reject; lifecycle scripts won't run). Combine with a dependency-audit step for full coverage.

## Known limitations

- **CLI flags can bypass.** A subsequent step running `npm install --ignore-scripts=false <pkg>` will run lifecycle scripts. The action sets env vars and config files; npm's CLI flags outrank both. There's no clean defense at this layer — npm is designed to let callers override config. Same goes for `pip install --no-binary :all: --break-system-packages`.
- **`pip install <local-sdist-path>` is not blocked by `only-binary=:all:`.** pip's `only-binary` setting applies to PyPI resolution, not to explicit file path arguments — `python3 -m pip install ./some-malicious.tar.gz` will build the sdist and execute setup.py. Verified in CI; locked in by a smoke test that documents the gap. Use `uv pip install` instead, which honors `no-build` regardless of source.
- **npm 11 and older take the choice from pnpm 10 and Bun as well.** npm's block stays there, and both read npm's settings, so they do not run the install scripts your project approves either, nor those in `pnpm_built_dependencies` (MEASURED on pnpm 10.34.10 and Bun 1.2.23, 1.3.14 and 1.4.5; pnpm 11 and later are not affected). The action says so in its log. Put npm 12 on the runner before this step, or leave `npm` out of `ecosystems`.
- **pnpm 11 and later fail on a script nobody approved** (`ERR_PNPM_IGNORED_BUILDS`), as they do without this action. Say yes or no to each package with `pnpm approve-builds` and commit the result. Earlier versions of this action hid that error, and the approved scripts with it.
- **Bun has a short list of its own** of well-known packages whose scripts run in a project with no `trustedDependencies`. An empty list, `"trustedDependencies": []`, turns it off (MEASURED on Bun 1.2.23).
- **Per-job, not per-workflow.** Each job in a workflow gets a fresh runner; the action only protects the job it runs in. Add `- uses:` to every job that does installs.
- **pnpm 11 vs 10 nuance.** pnpm 11 only reads `config.yaml` in its config directory; pnpm 10 reads `rc` there. The action writes both, so you're covered either way. The directory is `$XDG_CONFIG_HOME/pnpm` when that is set, `~/Library/Preferences/pnpm` on macOS, `~/.config/pnpm` otherwise.
- **pnpm 11+: the action exports no `pnpm_config_*` variable, so a repo's own `pnpm-workspace.yaml` settings stand in CI.** pnpm 11+ reads those variables, and they outrank the workspace file (MEASURED on pnpm 11.0.0 to 12.21.0), but in CI the repository is the project being built: the age variable would set the window exactly, cutting a project's longer `minimumReleaseAge` down to the action's, and the exclude variable would wipe its own `minimumReleaseAgeExclude` list. A project that sets neither gets the action's window from `config.yaml`; a workspace `minimumReleaseAge: 0` is the project's call, and `verify.sh` run from the checkout reports it in its `pnpm repo config override` row (GAP for `0`, WEAK for a shorter window or an exclude list). `pnpm_config_ignore_scripts` is not set: `true` would silently skip the builds a project approves with `allowBuilds`. The project's own lifecycle scripts run too. pnpm 10 reads none of these.
- **A repo's own `exclude-newer` and `no-build` win over the action's `uv.toml`.** `UV_EXCLUDE_NEWER` would outrank a repo's `exclude-newer`, but it outranks a project that pins an earlier one too, and uv records the cutoff in `uv.lock`: MEASURED, such a project's `uv sync --locked` fails with it set on uv 0.8.17, 0.11.16 and 0.12.7, and on 0.13.9 a lockfile written with it set fails `--locked` without it. A CI job is where `--locked` runs, so the action does not export it. `UV_NO_BUILD` is not exported either: no `uv pip` command reads it. See [docs/limitations.md](../docs/limitations.md).
- **`block-exotic-subdeps` needs pnpm 10.26.0.** The action writes it to `rc` (pnpm 10) and `config.yaml` (pnpm 11, where it is also the default). pnpm 10.26.0 to 10.34.9 honour it in `rc` (MEASURED with a tarball-URL dependency of a dependency); below 10.26.0 there is no such control, so a transitive git, http or tarball dependency is not refused there.
- **Doesn't validate node/python versions.** If you're targeting older toolchains, some settings are silently ignored. The sharpest case: **npm's `min-release-age` landed in npm 11.10.0**, so on npm 10.x the action writes the key, `npm config get` echoes it back, and *nothing enforces it*. Age-gate keys in general tend to be accepted-and-ignored by older versions rather than rejected, so an old toolchain looks hardened and is not. `action/verify.sh` detects exactly this and reports it as a GAP — run it if your runners pin a Node version.
- **Cargo `build.rs` and proc-macro execution CANNOT be blocked** by cargo config — structural gap in cargo itself. Cargo runs them at *compile* time with your privileges, before any of your code, and has no `--ignore-scripts` equivalent. Refusing to *resolve* a too-new version is the only control that prevents execution, which is what the publish-age gate does. For vetting the code itself, run `cargo deny check` / `cargo audit` as a separate step.
- **The cargo age gate needs a backend to enforce it.** `cooldown.toml` is always written, but nothing reads it unless `cargo-cooldown` is installed — set `install_cargo_cooldown: true`, or install it in an earlier cached step. Without it you still get `--locked` injection, which covers reuse of an existing lockfile but not `cargo update`.
- **A repo-local `cooldown.toml` overrides the deployed one.** The gate is deployed at `$CARGO_HOME`, the weakest level of cargo-cooldown's precedence chain and the only one that applies to every project without per-repo opt-in. That is cargo-cooldown's design, not something this can close — treat a committed `cooldown.toml` in an untrusted repo as a hardening bypass.
- **The cargo wrapper is a first-invocation control, not a boundary.** Cargo overwrites `$CARGO` with its own resolved toolchain path, so build scripts and third-party subcommands re-enter unwrapped; a repo-local `rust-toolchain.toml` with `path =` supplies its own cargo; `RUSTC_WRAPPER` executes code with no registry involvement at all.
- **Deno's age gate covers only subcommands that accept the flag.** `run`, `cache`, `install`, `test`, `compile`, `eval`, `bench`, and from Deno 2.8.3 `info`, `outdated` and `update`. Deno *errors* when given `--minimum-dependency-age` on a subcommand that doesn't take it, so widening this list would break commands rather than extend the gate — notably `deno task`, which is how most projects invoke everything.

## The default ecosystem set

Earlier iterations of this action hardened 5 ecosystems by default
(`npm,pnpm,yarn,pip,uv`). The default is now all 14, plus the bun, composer and
deno wrappers, version-tiering, per-step skip, and the `tool-versions` output.

To narrow it back, pin the input explicitly:

```yaml
- uses: echennells/supply-chain-hardening/action@v3
  with:
    ecosystems: 'npm,pnpm,yarn,pip,uv'
```

Narrowing costs almost nothing to leave alone, though: config files for an
absent tool are inert, so the wide default is the safer starting point.

## Versioning

```yaml
- uses: echennells/supply-chain-hardening/action@v3        # floating major — gets fixes
- uses: echennells/supply-chain-hardening/action@v3.0.0    # exact release
- uses: echennells/supply-chain-hardening/action@<sha>     # immutable; strongest
```

`@v3` is an annotated tag that moves to the newest `v3.x` release. It exists from
the release of v3.0.0 on. Until then, pin a commit.

`@v2` is the older Action. It does not know `upgrade_tools` and
`python_source_packages`, and GitHub only warns about an input that an action does
not know. It also blocks the install scripts that a project approves.

Pinning a full SHA is the strongest option and the one this repo uses for its own
third-party actions — [pinact](https://github.com/suzuki-shunsuke/pinact) will
rewrite a whole workflow tree for you.

**Do not pin a branch.** `@main` and `@feat/...` are mutable refs owned by
whoever can push here, which is the supply-chain problem this action exists to
address.

### Cutting a release (maintainers)

This is for v2. The tags of v3 belong to `release-sch.yml`: see the
[v3 guide](../docs/v3/README.md#releases).

The tag *is* the publish step — GitHub resolves `uses:` against this repo's
refs at job start, so a release that is not tagged does not exist to consumers,
no matter what is on `main`:

```bash
git tag -a vX.Y.Z -m 'vX.Y.Z' && git push origin vX.Y.Z
```

`.github/workflows/release.yml` takes it from there: it checks that `action/` is
complete at that tag, moves `v2` onto it, and opens the GitHub Release.
Pre-release tags (`v2.1.0-rc.1`) get a Release but deliberately do **not** move
`v2`.

One thing the workflow cannot do for you: the `action-external-reference` job
in `action-smoke.yml` is hardcoded to `@v2` because `uses:` cannot interpolate
`${{ }}`. Its whole purpose is to exercise the ref real consumers write, so
**when the major bumps, retarget it to the new floating tag** — otherwise it
keeps proving the previous major still works while nothing checks the new one.

## License

MIT. See [LICENSE](../LICENSE).
