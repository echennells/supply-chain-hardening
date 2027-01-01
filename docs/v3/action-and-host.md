# Where the Action and `sch` differ, and why

There are two products. **`sch`** protects a machine that somebody works on. The
**[GitHub Action](../../action/README.md)** protects one CI job. They share their
aim and most settings, but not all, because the risks are different:

| | On a machine (`sch`) | In a CI job (the Action) |
|---|---|---|
| Whose project is it? | Often somebody else's, just cloned. It may be hostile. | Your own. You review what goes into it. |
| Who wins, the project or the protection? | The machine's settings, where the tool allows it. | The project's committed settings. |
| What is it for? | Daily work: adding packages, trying things out. | Installing what the lock file says, the same way each time. |
| How long do the settings live? | Until the next `sch apply`, perhaps months. | Until the job ends. |
| What if something is refused? | Somebody sees it and can answer. | The job fails. A change to the workflow or the project mends it. |

Every setting in which the two differ by default is in
[`differences.tsv`](../../tests/ci/host-settings/differences.tsv), with both values
and the section of this page that gives the reason. What the list leaves out is
[at the end](#not-compared-by-the-test). A test
(`tests/ci/17-host-differences.bats`) compares what both really write for current
versions of the tools. It fails if they differ in a setting that is not in that list,
or if a line in the list is no longer true.

## By choice

<a id="project-decides"></a>
### The project's own settings win in CI

`sch` exports `pnpm_config_minimum_release_age`, its exclude list and its strict
setting, which outrank a project's `pnpm-workspace.yaml`. So a cloned project cannot
turn the wait off. The Action does not export them. The first sets the wait exactly, so
a project that chose a longer one would get a shorter one, and the second would wipe
the project's own list. A project that sets neither gets the Action's wait from pnpm's
`config.yaml`.

In the same way `sch` refuses npm 12's extension file, which is code in the project:
`ignore-extension=true` in the npmrc files, and the variable, which outranks the
`.npmrc` of a project. In CI that is your own code.

Two more variables are options of `sch`, and the Action never sets them.
`PYTHONSAFEPATH` (`--python-safe-path`) stops a script from importing the file next to
it. `UV_EXCLUDE_NEWER` (`--agent-host`, for a machine on which agents work) makes `uv sync --locked` fail in a
project that sets its own date.

One exception: npm's variables are set in CI too, although they outrank the project's
`.npmrc`. `actions/setup-node` with `registry-url` has npm read another file than the
`~/.npmrc` that the Action writes, so without the variables nothing would hold there.

<a id="install-scripts"></a>
### Install scripts: approved by name, in both

npm 12, pnpm 10 and later, and Bun run the install script of a dependency only if the
project approves that package in a file that it commits. Bun uses a list of its own in a
project that has none. `ignore-scripts=true` turns the approvals off as well. So both
products leave the decision to those lists, and keep the full block for a tool without
one.

They differ in which tools they look at:

| | `sch` | The Action |
|---|---|---|
| npm | Every npm that the account can start. One before 12 keeps the block for all. | The npm that the job starts. A runner has an older npm behind the one of `setup-node`, which would keep the block for ever. |
| pnpm | From 10.26. Before that pnpm ran the `prepare` script of a package from Git without asking (CVE-2025-69264). | The same. |
| pnpm's `rc` file | Says `ignore-scripts=false` for every pnpm with a list. | Says so only for pnpm 10.26 to 10.x, and not if a `package.json`, `package.json5` or `package.yaml` of the checkout names an older pnpm, which pnpm then starts, or may name one in a form that the script does not read. pnpm 11 and later do not read this file, so the block in it is for such an older one. |
| `~/.npmrc` | Says `ignore-scripts=false` when the block goes. | Leaves the line out. pnpm 10 reads this file as well, and `false` here outranks `true` in pnpm's own `rc`. |

In a job with npm 11 or older, npm's block stays. pnpm 10 and Bun read npm's settings
as well, so there they do not run the scripts that a project approves either. The
Action says so in its log. Use npm 12, or leave `npm` out of `ecosystems` if the job
does not use it. pnpm 11 and later do not read them.

Run the Action after every step that installs a tool, and after the checkout. If npm 12
is there when it runs and a later step installs npm 11 or older, nothing blocks that
one's install scripts. The same is true for a pnpm before 10.26 that a project names in
`packageManager` if the Action ran before the checkout.

<a id="project-switches"></a>
### What a project can switch off in CI

Since the project's settings win, whoever can change the project can also lift these
protections. So look for these lines when you review a change that somebody sent you:

| File | Line | What it does | Does `action/verify.sh` name it? |
|---|---|---|---|
| `.npmrc` | `dangerously-allow-all-scripts=true` | npm 12 runs every install script. | yes |
| `package.json` | `allowScripts` | npm 12 runs the install scripts of the packages in it. | no |
| `pnpm-workspace.yaml` | `dangerouslyAllowAllBuilds: true` | pnpm runs every install script. In pnpm 10 it also counts in `.npmrc`. | yes |
| `pnpm-workspace.yaml`, `package.json` | `neverBuiltDependencies` | pnpm 10 runs the install scripts of all packages that are not in it. | yes |
| `pnpm-workspace.yaml`, `package.json` | `allowBuilds`, `onlyBuiltDependencies` | pnpm runs the install scripts of the packages in it. | no |
| `package.json` | `packageManager`, `devEngines` | pnpm starts the version that is named there, also an old one. | an old one that nothing blocks |
| `package.json` | `trustedDependencies` | Bun runs the install scripts of the packages in it. | no |
| `bunfig.toml` | `bun = true` under `[run]` | The scripts of the project start Bun itself, past the wrapper. It fetches missing packages where there is no `node_modules`, and with `auto = "force"`, `"fallback"` or `true` under `[install]` everywhere (Bun 1.1.20 to 1.5.0). `--bun` in a script does the same. | yes, but not `--bun` |
| `pnpm-workspace.yaml` | `minimumReleaseAge` | pnpm waits for a shorter time, or not at all. | yes |
| `requirements.txt` | `--no-binary :all:`, `--no-binary NAME` | pip and uv build packages from source, which runs their `setup.py`. | no |

Run `action/verify.sh` in the checkout. From another folder it cannot see the project.

<a id="source-builds"></a>
### Python packages that are built from source

The Action refuses them (`only-binary`, `no-build`). `sch` allows them, and has the
option `--block-source-builds`.

Building a package runs its `setup.py`. On a machine, refusing that stopped too many
projects that do nothing wrong, and there is nobody to keep a list of exceptions for every project
that is cloned. A CI job has one project with a known list of dependencies, so the list
is short and stays in the workflow: `python_source_packages: 'name1,name2'`.

**What this block does not do.** It does not stop code inside a ready-made package (a
wheel). The LiteLLM releases of March and October 2026 were of that kind. They ran at
import, or at each start of Python through a `.pth` file. Against those the waiting
period helps, in both products. The block helps against packages that attack from
`setup.py`, which many of the fake packages on PyPI do.

<a id="frozen"></a>
### Lock files

The Action sets `BUNDLE_FROZEN`, Bun's `frozenLockfile` and Composer's
`block-abandoned`. A job should install what the lock file says, and fail if it would
have to change it. On a machine the same settings stopped `bundle add`, `bun add` and
`composer require`, so `sch` leaves them out
([details](README.md#adding-a-dependency)).

<a id="dates"></a>
### A wait, or a date

Both wait 48 hours. For pip and uv `sch` writes the wait itself (`P2D`, `48 hours`),
where the installed version takes it, because its files stay for months. The Action
writes the date. It is right for as long as a job runs, and every version of the two
takes it, also one that a later step installs. On uv 0.12.9 and older a date can make
`uv sync --locked` fail ([details](../limitations.md)).

<a id="exotic"></a>
### pnpm 10 and dependencies from Git or a web address

The Action has pnpm 10 refuse a dependency of a dependency that does not come from a
registry. In `sch` this is the option `--pnpm-block-exotic-subdeps`. pnpm 11 and later
refuse it in both.

<a id="delivery"></a>
### The same protection by another way

- **Go**: `sch` writes Go's own settings file as well as the variables. In a job each
  step gets the variables, so they are enough.
- **Composer**: the Action writes both places that Composer may read. `sch` asks which
  one it is.
- **Bun**: `sch` writes the file for sessions with `XDG_CONFIG_HOME` and for those
  without. The Action writes the one that this job reads.
- **Gradle**: the Action sets `GRADLE_USER_HOME`, so that a later step looks in the
  folder that it wrote to. `sch` writes to the folder that Gradle finds by itself.
- **An old npm or pip**: with `upgrade_tools` the Action installs a pinned newer one,
  because a job's machine is thrown away and the image chose the version. `sch` never
  installs or replaces a tool: `sch verify` names the old one, and its owner decides.

## Not done yet

<a id="not-yet"></a>
These are no choices. `sch` has them and the Action does not.

- **Cargo's own wait** (Cargo 1.100 and later, `global-min-publish-age`). The Action
  has a wait for Cargo only with `install_cargo_cooldown: true`. Before this can be on
  by default, one question is open: a job that publishes two crates of which one needs
  the other fails with it, until the first one is old enough.
- **The wait of `gem install`** (`:cooldown:` in `~/.gemrc`, RubyGems 4.1). The Action
  sets only the one of Bundler.

## Not compared by the test

- **Windows and macOS, and the files in `/etc`.** The test compares what an ordinary
  account gets on Linux: its files and its variables. On Windows `sch` sets
  [variables of the account](windows.md), which the Action does not do. The Action does
  not support Windows.
- **The files for Maven, Gradle and NuGet.** They are no lists of settings. Both refuse
  addresses without HTTPS, a wrong checksum from Maven Central, and unsigned NuGet
  packages. The Action writes these files always, `sch` where it finds the tool.
- **Wrappers.** The Action puts its own `bun`, `bunx`, `composer`, `cargo` and `deno`
  in the place of the real ones, because no setting covers `bun run`, `bunx`,
  `cargo --locked`, Composer's scripts before 2.8.6 or Deno's wait before 2.8. With `intel: sfw` it does the same
  for `npm` and `npx`. In `sch` they are an option for Linux and macOS (`--wrappers`),
  and `--agent-host` turns it on. Without them `sch verify` names what is open. They
  are [other code](wrappers.md) and differ in these points:

  | | Action | `sch` | Why |
  |---|---|---|---|
  | Where | in the place of the tool, for every caller | in `~/.sch/bin`, where PATH or `sch exec` puts that first | a job is thrown away, a machine is not |
  | Composer's plugins | blocked, `composer_allow_plugins` allows them | blocked, no switch, and only with `--agent-host` | a person's own projects need theirs |
  | Composer's wait | also in the wrapper | from the settings | a step of the job may set a variable of its own |
  | Cargo's wait | with cargo-cooldown, where that is installed | Cargo's own setting | the Action also serves older versions of Cargo |
  | Deno | not for `check`, `serve`, `watch`, `repl`; no wait for `deno x` | for these too, with the wait | not tried in the Action |
  | Socket Firewall | `npm`, `npx`, `cargo`; without `sfw` Cargo runs unfiltered | `npm`, `cargo`; without `sfw` they stop | a machine keeps the choice that its owner made |

- **The check afterwards.** `sch verify` checks a machine, `action/verify.sh` a job.
  They have separate code and may word the same finding in different ways.
- **Older versions of the tools.** The test uses a current version of each. What
  changes with an older one is in the guides of the two products.
