# Verifying what actually enforces

Writing a config file is not the same as a protection being in effect. Every
protection failure this project has shipped had the same shape — the file was
exactly what we intended, the tool ignored it, and the run reported success:

| | |
|---|---|
| yarn `npmMinimalAgeGate: "2d"` | read as 2 minutes on yarn 4.10; no warning |
| yarn `npmMinimalAgeGate` below yarn 4.10 | key does not exist; ignored in `~/.yarnrc.yml` without a word |
| npm `MINIMUM_RELEASE_AGE` | a key npm does not read |
| pnpm 11 | stopped reading `rc` / `npmrc` entirely |
| pnpm 10 `block-exotic-subdeps` | ignored below 10.26.0; from 10.26.0 honoured only in `rc` (a direct exotic dependency is allowed by design, so `pnpm add <tarball-url>` proves nothing either way) |
| bun `ignoreScripts` | bunfig not loaded for `bun run`; and inert in ANY bunfig below bun 1.2.0 |
| bun `minimumReleaseAge` | key does not exist below bun 1.3.0 — accepted and ignored |
| bun's whole bunfig | on bun 1.3.0 through 1.4.3, one bad value (a quoted `minimumReleaseAge`) makes bun reject the entire file, exit 1. bun 1.4.4 accepts a quoted duration, which the verifier reports as WEAK |
| npq on Node < 20.13 | passes through to npm and exits 0 |

Run the verifier from the session where you use the tools.

```bash
sch verify           # one line per check, with the leading reason and GAP class
sch verify --verbose # the full rationale behind each row
sch verify --strict  # also fail on any WEAK row
sch verify --json    # machine-readable output with the same exit policy
```

```
STATUS EVIDENCE    PROTECTION                       DETAIL
OK     PARSED      go toolchain switching           go reports GOTOOLCHAIN=local...
GAP    PARSED      npm age gate                     [toolchain] npm 10.9.0 lacks min-release-age. Use npm 11.10.0 or newer...
GAP    PARSED      npm lifecycle scripts blocked    [config] npm reports ignore-scripts=false...
N/A    BYDESIGN    pip source-build blocking        packages may be built from source; sch apply --block-source-builds refuses them
```

Every row states **how** it was established, because that is the whole point:

- **FUNCTIONAL** — an observed behavior or a check of the current session.
  A session check establishes which variables are present in the verifier’s
  environment. It cannot establish what a future install will do.
- **PARSED** — the tool reported a setting or version. A listing can include keys
  that the installed version ignores during an install.
- **STATIC** — sch checked the setting directly. For Composer it uses the
  tested build identity, local files and session evidence without running
  Composer or PHP. For pip a rolling session cutoff or a source-build
  override is evaluated separately from the filtered configuration query. The outcome of a future install
  remains unobserved.
- **PRESENT** — a file, tool or settings check. The detail says what the
  verifier found, including missing or unreadable items. This check alone
  cannot confirm enforcement. A file-only check can give `WEAK`. A skipped
  tool, failed query or conflicting session setting can give `GAP` with
  this evidence in `sch verify`.

`WEAK` is not only a PRESENT-only row. A protection the tool did report, or that
was observed working, is also `WEAK` when the row names a caveat: a cutoff weeks
old, a narrow exemption list, a value that is also the tool's default. The
footer gives both numbers: how many rows are `WEAK`, and how many of those were
verified only as PRESENT.

Run `sch verify` separately after `sch apply`. Use the shell where the
tools run, opening a new login session first if you changed the system
profile. Repeat the check after tool upgrades or changes to your environment.

In the host table, read the marker on each GAP alongside the exit policy.
A `[config]` gap points to configuration, including the current session.
A `[toolchain]` gap can mean a tool lacks support or verification
could not establish what it does. The marker gives the class used for the
exit decision. A row may have additional reasons in `--verbose`.

| Host option | When a completed check exits 1 |
|---|---|
| `--fail-on=any` (default) | Any GAP |
| `--fail-on=config` | At least one configuration GAP |
| Either option with `--strict` | The same gaps or any WEAK row |
| `--fail-on=never` | Never, even with `--strict` |

An invalid invocation or refused check can still exit 2. Root checks files
without starting package managers. A matching root home file establishes
only that it matches the record. See [what root can confirm](v3/not-confirmed.md).

## `--json`

`sch verify --json` and `action/verify.sh --json` print one JSON
document on stdout instead of the table. Warnings and annotations go to stderr.
The exit code is the same as without `--json`. A historical example of the
report format from a Node 22 test container: [verify-json-example.json](verify-json-example.json).

| Field | Meaning |
|---|---|
| `surface` | The host value `role` is retained for JSON compatibility. The shell Action reports `ci`. |
| `scope` | `on <hostname>` or `in this job`. |
| `generated` | When this run happened, UTC. |
| `declared_intent_recorded` | The date of the recorded installation, when available. |
| `min_age_hours` | The age window the host or job promised, in hours. `null` when nothing recorded one. |
| `result.gaps` | Count of missing or unconfirmed protections graded `GAP`. The exit depends on the policy above. |
| `result.weaks` | Rows whose status is `WEAK`: not counted as coverage. This includes unconfirmed `STATIC` checks for unknown builds, presence alone and protections with a stated caveat. The host policy above covers `--strict`. |
| `result.ok` | Rows whose status is `OK`: verified at the row's evidence level. |
| `result.na_design` | `N/A` rows with evidence `BYDESIGN`: this host's configuration (or this job) never asked for it. |
| `result.na_absent` | The other `N/A` rows: nothing here to check, because the tool is not installed or, in the shell verifier, the project config the row looks for is not here. Evidence `-` on `role`, `ABSENT` on `ci`. |
| `result.tools_seen` | Tool names in row order for graded checks. Host and session checks are excluded. A listing can include a tool whose query was withheld. Read each row’s evidence and detail to see what was established. |
| `project_files` | `sch verify` only. The files in this folder and above it in which a project can change the defaults: `path` and `tools`. The list is [not complete](#it-never-runs-code-a-checkout-supplies), and no row, count or exit code depends on it. `null` when sch did not look: as root, or where the working directory is not known or too deep. |
| `project_sources` | `sch verify` only. The [package sources of the project](#package-sources-of-a-project) that your own settings do not name: `path`, `line` (0 for the whole file), `tools`, `kind`, and for a source its `host` where that is an ordinary one. `kind` is `source`, `reroute` (a proxy or certificates), `other-settings` (the tool reads other settings than yours) or `unread` (sch could not read all of it; with the folder as `path`, of the project). No row, count or exit code depends on it. `null` when `project_files` is. |
| `rows[]` | One object per table row, in table order: `status` (`OK`, `GAP`, `WEAK`, `N/A`), `evidence` (`FUNCTIONAL`, `PARSED`, `STATIC`, `PRESENT`, or `-`, `ABSENT`, `BYDESIGN` on `N/A` rows), `protection`, and `detail` (the full rationale, as `--verbose` prints it). |

When saving a host report, also save the command options and process exit
code. The four fields in each JSON row omit the gap class. A saved report
alone cannot reliably reproduce a configuration-only exit. The scope and
details can identify hosts, home directories and projects. Review them
before sharing. The short table and JSON detail text can change between
versions.

The counts are tallied from `rows`, so they always add up:
`gaps + weaks + ok + na_design + na_absent` is the number of rows.

**Read `tools_seen` before `gaps`.** Compare the list with the package
managers you expected. An empty tool list can coexist with zero gaps.
An OK host or file check alone cannot confirm tool behavior. Root home
verification deliberately leaves `tools_seen` empty.

## Run it from the shell you want checked

The verifier reports what the shell it runs in gets, and an agent's shell can
get less than a login. MEASURED on two agent VMs (2026-11-26): one runner
started every command as `bash --norc --noprofile -c`, as root with
`HOME=/home/hatch` (root's passwd home is `/root`) and no home directory on
`PATH`; the other replayed a shell state saved once per session
([Agent runners](design-principles.md#agent-runners)). So run it the way the
agent runs its commands, and read these rows:

| Row | What it says |
|---|---|
| `env layer propagation` | On the host: whether the variables `/etc/profile.d/supply-chain-hardening.sh` exports are set here. `OK` all, `WEAK` some (a shell that got `/etc/environment` only, or a shell state saved before the last apply), `GAP` none: this shell loaded no startup file. The config files still apply; the variables do not. On `ci`: the variables in harden.sh's env file, as before, and `N/A BYDESIGN` after `harden.sh --home-only`, which writes no env file. |
| `env JVM user home` | `WEAK` when gradle (with `GRADLE_USER_HOME` unset) or maven is installed, this run checks it, and `HOME` is not the passwd home of this uid. The JVM takes `user.home` from the passwd entry, so they read that home, not files under `HOME` (measured for gradle; inferred for maven). No row otherwise. |
| `<tool> on this shell's PATH` | `WEAK` when the rows for a tool grade a binary a bare call here does not run: the verifier also looks in a few fixed places (`~/.local/bin`, `~/.bun/bin`, `/usr/local/go/bin`, ...), and found it only there, or a copy there now comes first. No row when `PATH` finds the same file, or a symlink to it. |

A tool too old for a setting is a `GAP` as before (npm, pip, yarn, pnpm, poetry);
its detail now also says where the tool is when this account cannot change it:
`read-only (image-owned?)` for root, or the account that owns the directory.

In version 2's verifier and `action/verify.sh`, a uv `exclude-newer` span
(`"48 hours"`) is `OK` when it covers the window and
every uv on this `PATH` is 0.9.17 or newer: older ones reject the whole file. A
uv under the working directory, or in a directory other accounts can write, is
not run to ask; it keeps the row from `OK`. `sch verify` reads such a span from the
file and gives `WEAK`.

In `sch verify`, a whole-day `uploaded-prior-to` duration such as `P2D`
can earn `OK` on pip 26.1 or newer if it covers the requested window.
pip 26.0 accepts a date but rejects relative durations. Earlier versions
lack the option. Both cases give a duration a `GAP`. The tested pip
26.1.2, 26.2.2 and 26.3 releases rejected `PT48H` and `P1W` at install time.
`sch apply --fixed-cutoff` writes a date in your own files. The guide says
[which form sch writes](v3/README.md#uv-pip-wait).

For the settings query alone, sch clears pip's user, site, global and
isolated selectors so `[config]` preferences do not hide another scope.
It directs pip's query log to `/dev/null` because the listing can contain
credentials. It leaves the caller's environment untouched.
The pip check also considers overrides reported under `[:env:]` in a
configuration file. In the session, `PIP_NO_BINARY=:none:` alone clears
the request for source packages. It leaves an existing wheel requirement
in force. `PIP_ONLY_BINARY=:none:` clears the wheel requirement. If a
file lists source exceptions, the verifier still reports the conflict.

After `harden.sh --home-only`, the fixes
the rows give say to re-run it in that mode. Two kinds of row change there,
because that mode writes nothing outside HOME and no env file, and a re-run
cannot close them: `uv system config (sudo/other users)` with no system layer
is `N/A BYDESIGN` instead of a `GAP` (its detail still says sudo uv and other
users get no uv config), and these stay `GAP` but count with the gaps no
configuration can close, so `--fail-on=config` does not fail on them: the bun
and bunx rows, `cargo publish-age gate`, `deno publish-age gate` and `composer
lifecycle scripts blocked` for an unwrapped tool outside HOME, and `nuget
signature enforcement` where the SDK ignores `signatureValidationMode` without
`DOTNET_NUGET_SIGNATURE_VERIFICATION=true`, a variable that mode cannot set (on
macOS: MEASURED on SDK 10.0.106). The same tool under HOME left unwrapped
is still one a re-run closes. In any mode, a pnpm whose `--version` prints
nothing is a `GAP` of that class too: no configuration makes it run.

## Don't run it on a host you suspect is compromised

As a regular user, `sch preflight` and `sch apply` skip Python, pip
and Poetry version and capability queries. Other tools they run can
still start Python. `sch verify` checks Poetry without launching it.
For pip, verification starts the selected Python with `-I -S -B`: first to
find its library and site directories, then to start pip with those. This
switches off the files that Python runs when it starts (`.pth` files,
`sitecustomize` and `usercustomize`) and bytecode writes. Only Homebrew's own
`sitecustomize.py`, which sets the folders of its Python, runs in the first step. Pip's answer does not
have what they change, so the pip rows name those that sch does not know and are
then [at most `WEAK`](v3/query-checks.md#python-startup). If sch cannot
confirm the directories, or if pip lies in a project directory, it does not ask
pip and reports `GAP PRESENT` for both protections. This means sch could
not confirm them. It does not establish that the settings are wrong.

The pip queries still run the installed Python and pip with your permissions.
Use this check only with an interpreter, launchers and installed modules
you trust. The [check has limits](v3/query-checks.md#python-startup).
Root runs no package tools.

When your session sets `PYTHONNOUSERSITE=1`, sch keeps the user site
disabled for its tool queries. Otherwise it could check a user-installed
pip that your Python ignores. On the tested Linux CPython versions
(3.10 through 3.14), an empty value or `0` leaves the user site enabled.

If you suspect a compromise, avoid starting that interpreter. Inspect
the installation from a known-clean environment.

<a id="it-never-runs-code-a-checkout-supplies"></a>
## How the verifier handles a checkout

The following describes ordinary verification. When explicitly requested,
[`sch verify --project`](v3/project-review.md) adds an independent recursive
file scan to the host report and exit decision. Its `project_scan` field
is omitted by default. Add `--extended` for additional rules. Host counts remain unchanged.
`--accept-unread FILE` lets one unread file of the project pass.

Ordinary `sch verify` reports on the account's own defaults. **It does not judge the
project in the current folder.** The files of a project change no row and no exit
code, also where they switch a protection off. So a result without gaps does not
mean that a project is safe to install.

There is one exception. If a `package.json` in this folder or above it asks for a pnpm
before 10.26, a newer pnpm or Corepack starts that older one. So the pnpm rows, which are
about your own pnpm, are at most `WEAK` there and name the file. With Corepack's npm the same
goes for an npm before 12.

Below the table it names the files, in this folder and the folders above it, that
can hold such settings, and the tools that look for them:

```
These are your own defaults. A project can change them. These files here can hold such
settings. sch verify looks in them only for where packages come from, and for an
older version of a tool that the project asks for:
  .npmrc                npm, pnpm, Yarn, Bun, Deno
  /home/u/shop/uv.toml  uv
  package.json          npm, pnpm, Yarn, Bun, Corepack (only for the version)
```

A file is on this list for its name alone, so it may change
nothing. The list is not complete. These are not on it: folders below this one,
most files that pick the version of a tool (`.nvmrc`, `.tool-versions`), build
files that are programs (`Gemfile`, `build.gradle`), Bun's `.env` files for
another `NODE_ENV`, and files that a variable or an option names. Files that a tool
reads from `HOME` for every project are not on it either, because they are your
defaults: `~/.npmrc`, `~/.yarnrc.yml`, `~/.yarnrc`, `~/.bundle/config`,
`~/.cargo/config.toml` and `~/.cargo/config`. `--quiet` prints no list, and root gets none.

<a id="package-sources-of-a-project"></a>
### Package sources that your settings do not name

A project can also bring a package source of its own. `sch verify` reads the files
on the list for that, except `package.json` and those with `(not opened)` behind them, and also `Gemfile`, `gems.rb`, `requirements.txt`,
`build.gradle(.kts)` and `settings.gradle(.kts)`. It compares each source with the
usual public one and with every address in your own settings files and variables (without npm's
variables under `npm run`, because npm puts the project's settings there). What is in
neither gets a line:

```
These lines bring in package sources that your own settings do not name, or change how
your tools reach a source. That changes no result above. If you do not know them, find
out before you install:
  .npmrc line 1             npm.example.net
  Gemfile line 3            rubygems.org, without encryption
  .mvn/maven.config line 1  makes Maven read other settings than yours
```

The usual settings for a proxy or for certificates, and those that make a tool read
other settings, get a line also where you have the same one yourself.

This is a note, not a verdict. Many projects need a second source for good reasons,
and `sch verify` stops none of them. It shows the host and never the rest of an
address, which can hold a login. In a `.env` file it looks at three names only:
`BUN_CONFIG_REGISTRY`, `NPM_CONFIG_REGISTRY` and `COREPACK_NPM_REGISTRY`.

**No such lines does not mean that a project is safe, or that there is no other
source.** The note finds the usual ways to name one. A project that is made to hide
its source can do so:

- `Gemfile` and Gradle's files are programs. `sch verify` runs none of them. It sees
  an address that stands as plain text after `source` or in a `repositories` block,
  and says `an address that a variable fills in` for a name or other code there. It
  does not see what a method or a plugin does.
- It does not look at a single package that has its own address, such as a Git
  repository or an archive, or at lock files. In `composer.json` these are the
  repositories of the types `package`, `vcs`, `git` and the like.
- It does not follow a file to others, such as a parent `pom.xml`, `-r other.txt` or
  a Gradle plugin.
- It leaves out folders on this machine, and places that a project only publishes to.
- It reads no file above 512 KiB, no more than 4 MiB of all files together, 200
  sources in one file and 1000 lines like these, and it stops after three seconds.

A file that it could not read to the end is named with `sch could not read all of
it`. That includes files that use an uncommon way of writing, which can be harmless.
Where the time or the 4 MiB were over before the last file, `this project` gets the
line `sch could not look at all of it`. It looks in the 64 nearest folders only, and
does not say so where there are more.
Version 2's verifier, and `action/verify.sh` in CI, read project files in their own way.

`sch verify` queries tools from `/`. For example, it checks the user NuGet file
directly, and its Poetry check uses the user configuration and available
installation metadata. See the
[v3 query inventory](v3/query-checks.md) for each tool's scope. The
working directory alone cannot isolate a tool from installed code.

**Which copy `sch verify` asks (v3, decisions 66 and 67).** It asks the copy
of each tool the shell would run. It searches the session's `PATH` as it is, entry by entry, as
the shell does. When that copy is in a project directory, it runs no copy of the
tool. Its rows show `GAP` with `PRESENT` evidence because the tool was never
queried. For example, "the shell would run npm from a project
directory; verify does not run project code (decision 66)". The directory is
not printed. A project directory is a `PATH` entry that is empty, relative or
has `..` (the shell reads those from the working directory), a directory inside
the working directory's tree, or one below a version-control marker (`.git`,
`.hg`, `.svn`, `.jj`, ...); a `node_modules` counts in either place, and one in
neither, such as pnpm/action-setup's `~/setup-pnpm`, is a tool's own directory,
not a project. It never asks a different copy instead. Anywhere else it asks the
shell's copy whoever else could write it (decision 67): Homebrew's prefix
(writable by the admin group), a runner's tool cache (mode 0777), a Dev
Container's group-writable tool directories, or files another account owns. A
binary another local account planted there is code already on the machine,
outside the threat model (decision 62), and it is the copy the person runs on
every install anyway. Only this, the user's own run, relaxes the trust checks:
as root, verify runs nothing, and `sch apply` runs no tool from those
directories (it looks there for `mvn`, `gradle`, `dotnet` and `java`, to decide
whether to write Maven's, Gradle's and NuGet's files, and runs none of them:
decision 68). The tools it asks find the programs they start by name on
the session's own `PATH`, project directories taken out. The same goes for the
program a `#!/usr/bin/env` line names, and for the next copy a version
manager's shim hands over to (volta with `VOLTA_BYPASS` set or no default
toolchain; pyenv, nodenv, rbenv and goenv with the `system` release; asdf and
mise with `system` in the home's `.tool-versions` or mise's global config). A
working directory of `/`, HOME or a directory above HOME makes no tree, nor does
a directory only root can change (unless it is under `node_modules`); a marker
at HOME or above (a versioned home), at a version manager installed by cloning
(`~/.pyenv`, `~/.nvm`, ...) or at Homebrew's prefix marks no project. `PATH`
itself is vouched for only when it leads the shell to the copies the verifier
asks, and, for git, ssh, sh, bash, node, python, php, ruby, mktemp, cat and rm,
to copies outside project directories.

In v3, `env unvouched variables` names session settings that can make a
package manager run other code, read other settings or ask another server.
The `OK` rows of the tools concerned become `WEAK`. The `env other variables`
row names the variables that the verifier does not know, or knows to change
no install, as `N/A BYDESIGN`. It lowers no grade and does not affect
`--strict`.
Both rows omit variable values. See the [v3 session rules](v3/README.md)
for the scope and limits.

## Historical checkout tests

The examples below document earlier experiments and the shell verifier’s
responses. Some tools load project code even for a version query. The
experiments used marker files to detect when this happened.

For the current Go verifier, use the [v3 query inventory](v3/query-checks.md).
In particular, v3 asks Cargo and Deno only for their version, and checks Maven,
Gradle and NuGet without executing their package commands. The older project queries and scratch
probes described below do not establish v3 coverage. `sch verify` has none of the
`repo config override` rows.

| Tool | What ran from a checkout during testing | Historical mitigation |
|---|---|---|
| yarn 1.22.22, 4.1.0 to 4.19.0 | a `.yarnrc.yml` `yarnPath` or `plugins:` in any directory above (and classic's `.yarnrc` `yarn-path`), on `yarn --version` and `yarn config get` | asked from `/`; the `yarn repo config override` row reads the files |
| corepack 0.36.0 (Node 24) | a project `.corepack.env` pointing `COREPACK_NPM_REGISTRY` at any server, or allowing a `packageManager` URL: the yarn it served ran on `yarn --version` | `COREPACK_ENV_FILE=0` for everything the verifier starts |
| pnpm 10.34.9, 11.0.0, 11.28.13 | `.pnpmfile.cjs` and `configDependencies`, on `pnpm config get` | asked from `/`; the `pnpm repo config override` row reads the file |
| rustup 1.29.3 | a `rust-toolchain.toml` `path =`, on `cargo --version` and `rustc --version`, even for the proxy called by its full path (the path has to be absolute, which a CI checkout's predictable location allows) | asked from `/` |
| maven 3.10.0 | `.mvn/jvm.config` in any directory above (a `-javaagent`), on `mvn -v` | asked from `/` |
| .NET SDK 10.0.404 | a `global.json` sdk `"paths"` entry: the checkout's own SDK ran on `dotnet --version` and `dotnet nuget config paths` | dotnet runs from `/`; NuGet is told the project with `--working-directory` |
| pip 25.1.1 (Python 3.13) | a `pip.py` or `pip/` beside it, on `python3 -m pip --version` | asked from `/`; pip reads no settings from the working directory |
| go1.24.10 | a `go.mod` `toolchain` line: go fetched and ran go1.25.4 for `go env` | asked from `/` |
| Poetry 2.5.2 | the project's `.poetry/plugins` (what `poetry install` makes from `[tool.poetry.requires-plugins]`), on `poetry --version` and `poetry config` | `--no-plugins`; still reads the project's `poetry.toml` |

The earlier tests saw only settings reads in a project for npm 9.2.0,
10.9.4, 11.19.1 and 12.2.3 (`config get`; `onload-script` is gone, `node-options`
does not apply to npm itself), uv 0.13.9 (`pip list --show-settings` never
starts the project's `.venv` interpreter, which a plain `uv pip list` does),
Bundler 4.1.0 (`config get` and `--version` do not evaluate the `Gemfile`, which
`bundle check` does), and the shell verifier’s Composer query with `--no-plugins` and no project file.
The Go CLI identifies Composer archives without running Composer or PHP.
`gradle --version` (8.14.3, 9.2.1) reads neither `org.gradle.jvmargs` nor
`org.gradle.java.home`, and deno 2.9.8's `--version` and argument checks read no
`deno.json`; both are asked from `/` anyway.

**yarn.** The `yarn repo config override` row reads every `.yarnrc.yml` from the
working directory up to `/` (the nearest winning, as yarn merges them) and judges
`npmMinimalAgeGate`, `enableScripts` and `npmPreapprovedPackages` the way the yarn
that runs there reads them: 4.10.x takes a value's leading integer (`"2d"` is 2
minutes), 4.11+ reads a duration and refuses anything it cannot parse. A
`yarnPath`, `plugins:`, or classic's `yarn-path` is the checkout's own yarn code,
which runs on every yarn command there, `yarn install` included; the row says so,
and grades that yarn by the version string inside the file (below 4.10 it has no
age gate: `GAP`). Through a corepack shim, the yarn graded is the one corepack
runs: `packageManager` read as JSON, from the nearest `package.json` that has one,
or else `devEngines`. A version it cannot pin down is `WEAK`. The values come from
files, so the evidence is `PRESENT`. Where the yarn that runs in the project is
not the host's, the host rows say so, and a classic host yarn, which hands such a
project to its `yarnPath`, is `N/A` there rather than a `GAP`.

**pnpm on this host.** `pnpm lifecycle scripts blocked` and `pnpm age gate` are what
pnpm itself reports, asked from `/` with the variables the hardening exports set
aside, so the value came from a file pnpm read. A file pnpm does not read is a `GAP`,
whatever is in it: MEASURED on GitHub's macos-15, where pnpm reads
`~/Library/Preferences/pnpm` and the hardening wrote `~/.config/pnpm`. The age gate
below pnpm 10.16.0 is a `GAP` too, because those versions print the key back and
enforce nothing (10.15.1 installed, 10.16.0 refused).

**pnpm in a project.** The `pnpm repo config override` row reads the `pnpm-workspace.yaml` pnpm
would use (and, for pnpm 10, a project `.npmrc`) and judges `minimumReleaseAge`,
`minimumReleaseAgeExclude` and `minimumReleaseAgeStrict`.

**A file it does not follow is "not judged", never "sets nothing".** The files
belong to the checkout, and the tools accept spellings a simple reader misses:
MEASURED, an escaped, tagged or aliased key, an indented top level, `--- {key: v}`,
a byte-order mark and a lone CR are all honoured (pnpm 11.29.0, Yarn 4.18.1; not
every form on both). With PyYAML these are parsed. Without it, a plain-key reader
refuses any top-level line it does not follow, and the row is `WEAK`. So is a file
with a U+0085, U+2028 or U+2029 line separator, which YAML 1.1 and 1.2 read
differently, a `.yarnrc.yml` marked `# yarn lockfile v1`, which Yarn parses by
Yarn 1's rules, and an escaped key in a project `.npmrc` or `.yarnrc`. `--strict`
fails on a `WEAK` row.

**Scratch directories.** The probes that build throwaway projects used to run in
`mktemp -d` under `/tmp`, which every account can write. A file planted there sits
above all of them, and was read: MEASURED, `/tmp/.mvn/jvm.config` ran in the maven
probes, `/tmp/rust-toolchain.toml` in a `cargo --version` there,
`/tmp/Directory.Build.props` in the nuget restore probe, and a `/tmp/package.json`
workspace root's install scripts in the bun probe (bun 1.3.0; 1.4.5 did not). Now
the scratch directory comes from a base that only root and you can write, all the
way up to `/` (`TMPDIR`, `RUNNER_TEMP`, `~/.cache/supply-chain-hardening`, macOS's
per-user temp dir from `getconf DARWIN_USER_TEMP_DIR`, then `XDG_RUNTIME_DIR`),
never one inside the working directory. `TMPDIR` points into it for every tool the
verifier starts, and the probes name it in their `mktemp` template, because
Apple's `mktemp` with no template uses the per-user temp dir and ignores `TMPDIR`.
With no such base, as when `HOME` itself is under `/tmp` on Linux, the probes run
under `TMPDIR` as before and stderr says so; point `TMPDIR` at a directory of your
own. A Mac always has one.

`action/harden.sh` follows the same rule: the action runs it in the job's
checkout, and it asks each tool its version from `/`. `harden.sh --suggest`
only reads files.

## Related

- [how-it-works.md](how-it-works.md) — the layers the verifier is checking.
- [limitations.md](limitations.md) — the gaps it will report and why they exist.
- [design-principles.md](design-principles.md) — Axis 4, "File-content tests vs behavioral tests": why PRESENT-only evidence is counted as WEAK.
- [../TESTS.md](../TESTS.md) — the test suite that exercises the verifier itself.
