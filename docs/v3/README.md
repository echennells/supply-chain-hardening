# supply-chain-hardening v3 (`sch`)

v3 is a single static Go binary, `sch`, built in gated steps on `v3/main`. It
implements `scan`, `preflight`, `apply`, `exec`, `verify`, `remove`,
`root-apply`, and `root-remove` with strict privilege separation between your
user configs and root-owned system configs.

See [personal wrappers](wrappers.md) for optional runtime flags,
PATH activation and Socket Firewall. The [pip comparison](pip-compatibility.md)
explains why pip and pip3 keep their own installers.

## Inspect a project before running it

Use [`sch scan`](project-review.md) as an ordinary account to inspect
working files offline. `--extended` adds agent, editor, package manager and
build settings. On Linux, WSL and macOS, `--remote` requests read-only
HTTPS Git access. `sch verify --project` reports the local scan
separately. sch never starts a project's program after a scan. No scan is
enabled by default in ordinary host commands.

## Choose the scope before applying

On a shared Linux workstation, use plain `sch preflight` and `sch apply`.
Preflight previews the system work without checking permission to use sudo.
For an account without administrator access, use `sch preflight --home-only`
and `sch apply --home-only`. This leaves system files alone.

**Reserve `--agent-host` for a dedicated machine.** It is off by default.
It affects all users who load the system profile, including other accounts.
Running an agent does not enable it automatically.

When run as an ordinary user, the same flag selects [personal wrappers](wrappers.md#dedicated-agent-hosts)
for eligible installed tools. `--wrappers=false` skips that part. Root never
installs them. Only the invoking account gets the copies. Use `sch exec -- COMMAND`
to activate them for an agent or set the PATH entry in its session.

- `--python-safe-path` adds `PYTHONSAFEPATH`, which is off by default. Python 3.11
  and newer then loads no module from the folder you are in, or from the folder of the script. In a
  project that you do not trust, `python -m pip` cannot start a `pip.py` of that project. It also
  stops a script from importing the file next to it, `python -m` on a package of the
  project, and every `python manage.py` of Django. The error is `No module named ...`
  and does not name sch.
- `UV_EXCLUDE_NEWER` can override a project's cutoff and affect locked
  installs. Use `--uv-exclude-newer-env=false` to omit it.

For one agent on a shared host, keep its additional settings local to its
process or service. The CLI refuses these exports with `--home-only`.
The v3 flag does not run verification. Run `sch verify` separately in the
target session. Existing shells can retain earlier values.

Run **`sch verify` as the account that uses the tools**, including after a
home-only install without sudo. Plain root verification checks the system.
Only on a root account, use [`sch verify --home-only`](not-confirmed.md)
to compare home files with their record. Root runs no package tools.

## Design principle for safe removal

**Make ordinary installations easy to undo. If `sch` cannot establish that
a change is safe, refuse it.** Effective protection, accurate
verification, privilege separation and the safety of personal settings
and credentials take priority over automatic recovery.

- **On apply**, preserve what was there before the first managed change.
  If a change would leave no reliable way to recover that state, flag it
  in preflight when detectable and refuse the change before writing.
  Repeating the same apply should create no extra copies of sensitive files.
- **On removal**, undo only changes attributable to `sch`. Reapplying with
  different settings is a normal use case. With stable paths and consistent
  records, removing either scope first must preserve the other scope's
  settings. The last removal must restore the user's original settings.
- **When a file has been edited**, preserve the edits or leave the file
  alone. Stop the affected step if records conflict or `sch` cannot verify
  the file's identity or a required backup. Explain why, report what changed
  and what remains, identify available copies without printing their contents,
  and give a recovery step. Keep the recovery record unless the user
  explicitly chooses to forget the unresolved entry.

A clear refusal is sufficient for an ambiguous history. Add recovery
logic when it prevents a concrete safety problem or supports an ordinary
workflow.

Before reapplying, run `sch preflight` with the same scope and settings
you intend to use. When a tracked whole file such as Composer's
`config.json` still looks generated but differs from its recorded version,
`sch` checks whether the other installation accounts for it. If the change
is unexplained, review the edit before retrying. Keep a private copy of any
settings you need.

For root's Composer configuration, an empty configuration object can
come from Composer itself. Before replacing an unrecorded file that
matches a managed format, sch saves a private copy for removal. It leaves
unrecognized personal settings alone. It refuses unsafe ownership,
unrepresentable permissions and missing recovery files. Review the
reported path before retrying. If the active directory changes while sch
still tracks a pre-existing root Composer file, resolve the earlier
installation before applying in the new directory. This keeps a
single recovery history for that original.

When root's personal installation and a system installation would both
manage the same Yarn, Cargo or Composer file in root's home, sch refuses
the second installation. Accepting a personal overwrite cannot transfer
ownership between the two records.
For a personal install, preview removal with `sch remove --home-only --dry-run`
as root. For a system install, review `sch remove --dry-run` first.
Each apply marks its own installation as in progress and checks both
records again before writing settings. If two applies start together,
one or both can stop. Wait for the other apply to finish before retrying.
If an unfinished apply left a marker, review the records and backups first.
If two paths to root's home expose different configuration directories,
use the canonical home after reviewing both locations.

System removal can affect all accounts. Keep the current installation
if other accounts still need it. Ordinary users can continue to apply
their own home-only settings.

A missing user record is normal on first installation. If an existing
record cannot be read or parsed, or its directory is blocked, `sch` stops
before applying user settings, even with `--skip-refused`. Check the named
path and its permissions. Preserve the record and any backups. The refusal
of a damaged record says how to go on without it. If saving a
record fails after files have changed, the command reports a failure.
Personal removal uses the same home marker as apply so two removals
cannot both leave restoration to the other installation. A preview
does not write a marker. Finish one operation before starting another.

An interrupted apply or personal removal can leave `.sch-apply-pending` in the home or system
record directory. So can a personal removal that puts files back and then cannot save the record. Stop if you find this marker. Check that no apply is
running, keep the records and private backups, and compare the changed
files with those records. Only clear the marker after reconciling the files
with a known good record or manually restoring the earlier state. A retry
cannot reconstruct a missing original.

Use the same `XDG_CONFIG_HOME` for apply and remove. For nondefault
record locations, `~/.sch-config-location` stores a digest of the location.
If the location changes, restore the earlier environment and preview
again. Older installations without this marker may need a manual check
of the original location.

`npm login`, `npm config set` and `npm config delete` write `~/.npmrc` again
without its comments, so the marks around `sch`'s settings go. The next
apply knows the settings by their lines and puts the marks back; tokens and
other lines stay. When one of the settings is gone or has another value,
apply refuses the file and names the line to put back. When no record names
the file (after `--forget`, or a file copied from another computer), remove
takes the settings out and tells you which of them to set again if they were
your own before `sch`.

`--accept-user-overwrite` replaces a settings file whole. The file as it was
goes into a 0600 copy beside it, and the new file keeps the narrower mode
and the group. When you edited a file that `sch` wrote, the copy of your edit
does not take the place of the file from before `sch`: remove then refuses
the file and names the copies, and you choose. A `yarnPath` line in
`~/.yarnrc.yml` chooses your Yarn version and has to be put back by hand;
later applies then ask for the option again, or for `--skip-refused`.

Keep the original backups while either installation is active. They may
contain credentials. If a required copy is missing or has changed, restore
the verified original copy before retrying or review the affected file by
hand. If you moved a directory that contains an original file or a
required copy, put the directory back in its recorded location before
retrying removal. The affected entry stays in the record for that retry.
The record directory itself must be a real directory. A trusted
symlink to the configuration base can still work within the selected scope.

System configuration files with special permission bits cannot be
recorded for safe removal. Review those files manually.

A byte copy cannot preserve an access control list (ACL). If replacing
a file would lose those restrictions or inherit a default ACL that prevents
safe restoration, `sch` refuses the replacement. Keep the access controls
in place and manage the affected settings manually.

`--accept-overwrite` replaces a system file whole. The new file keeps the group of
the old one, so that `sch remove` can give the original back to the same readers.
If the owner is not root and other accounts may not read the file, `sch` refuses:
removal gives a file back as root's, so the owner could no longer read it.

An explicit overwrite of the system pip file requires an original that
can be restored safely. The generated system policy uses mode 0644.
Directory permissions can still limit access. The private original is kept
in a separate 0600 copy. Keep it in place until removal, including when
changing the waiting period. When Linux reports a separate file mount,
sch refuses before making a new copy. If a replacement fails after copying,
check the reported private copy before retrying.

## Python settings

Preflight and apply can plan the Python settings without asking Python,
pip or Poetry for a version or help text. An executable name only determines
which requirements appear in the notes. A pip cutoff needs pip 26.0+ as a
date and pip 26.1+ as a wait in days, and the Poetry age gate needs Poetry 2.4.0+. When enabled,
`PYTHONSAFEPATH` needs Python 3.11+. These notes leave support unconfirmed.

<a id="uv-pip-wait"></a>
The wait of uv and pip moves by itself:

- Your own `uv.toml` says `exclude-newer = "48 hours"`, and your own `pip.conf`
  says `uploaded-prior-to = P2D`. uv and pip count that back from each run.
  pip takes whole days, so sch rounds the wait up to them. Where sch finds no
  uv, `uv.toml` has a date, and a note says so.
- uv before 0.9.17 refuses a file with such a wait, and pip 26.0 stops with an
  error. sch asks each `uv` that it finds for its version. For pip it runs
  nothing. It looks in the usual places for the files of pip 26.0 and of Python
  3.9, for which pip 26.0.1 is the last one. If it finds any of these, that file
  gets a date. A note names what it found. Only the next `sch apply` moves the
  date.
- sch cannot find every copy, for example in a project's own environment. If uv
  or pip reports an error about this setting, run `sch apply --fixed-cutoff`.
  It writes the date in your own files. A later apply without the option
  chooses again, and a note says so. `sch verify` names the command with the
  option until then.
- The files in `/etc` hold a date, because every uv and pip on the machine reads
  them. Root's own files hold one too, because sch runs no tool as root.
- For pip, the login script also sets `PIP_UPLOADED_PRIOR_TO`. It takes precedence
  over the files. It is a date, which every pip from 26.0 takes, and the script
  counts it back at each login. A session that stays open keeps its date, so after
  some weeks it refuses more of the newer releases than your files do.
- uv writes this setting into `uv.lock`. If the setting changes from a date to a
  wait or back, `uv sync --locked` fails until you run `uv lock`. With
  `--agent-host`, logins get `UV_EXCLUDE_NEWER` as a date. Your next `sch apply`
  then writes a date in your `uv.toml` too. Both stay as they are until somebody
  runs `sch apply` again.

Other commands that sch queries can still use Python internally. As an
ordinary user, [verification can start Python](../verify.md#dont-run-it-on-a-host-you-suspect-is-compromised)
to check pip. It first asks Python for its search paths, and then starts pip
with them. Neither runs a `.pth` file, a `usercustomize` or a `sitecustomize`
other than [Homebrew's own](query-checks.md#homebrew-startup),
and the pip checks are at most `WEAK` and name the file if there is one that sch
[does not know](query-checks.md#python-startup). Unconfirmed search paths, or a
pip in a project directory, leave both pip checks at `GAP PRESENT` without an
answer from pip.
[See the scope and limits](query-checks.md#python-startup). Only use it
with an interpreter and installed modules you trust.

For Poetry, verification reads the selected launcher and user config
without starting Poetry or its interpreter. It recognizes common
virtual environment launchers and Linux distribution packages. A
matching package and a unique metadata record can identify a version
too old for the age gate. The file check includes system and user
sites when the installation uses them. Opaque launchers, unresolved
startup hooks or conflicting records leave the version unconfirmed.
A matching setting earns at most `WEAK PRESENT`. A short or missing setting still
gets a `GAP`. Check the version separately in a trusted environment.

The Poetry and Cargo file checks recognize simple tables, dotted keys
and simple inline tables. A duplicate setting or a multiline string
prevents confirmation. Review the file before changing it. For Poetry,
the nearest project's `poetry.toml` can set a shorter wait. `sch verify`
does not read that file.

Someone may already wait longer for new releases than sch's two days, with a
setting in another pip file (`~/.pip/pip.conf`, `/etc/pip.conf`,
`/etc/xdg/pip/pip.conf`) or in `/etc/uv/uv.toml`. The file that sch writes
comes before those, and after a full apply so does its variable
`PIP_UPLOADED_PRIOR_TO`. The shorter wait then counts. Preflight and apply
print a note that names the file and the option that keeps the longer wait:
`--release-age-hours=168` for seven days. The option is for every tool. There
is no note for a wait that is a date, that uv has in weeks, or that pip has
for one command, as under `[install]`. There is none for pip or uv either when
`PIP_CONFIG_FILE` or `UV_CONFIG_FILE` names the file to read, and none for
root about a file in `/etc/xdg`, where root does not look. A longer
`min-release-age` in `~/.npmrc` stays there and counts after a home-only
apply. After a full apply the variable `NPM_CONFIG_MIN_RELEASE_AGE` comes
before it, and there is no note for that either: use the option. The same goes
for a longer wait in your own Cargo `config.toml`.

`XDG_CONFIG_HOME` can move the file that a tool reads. A shell start file often
sets it for a terminal and not for a cron job or a service, so the two read
different files. When the variable is not set, or names a folder in the home,
one apply writes both:

- Bun: `$XDG_CONFIG_HOME/.bunfig.toml`, and `~/.bunfig.toml` for a session
  without the variable. When it is not set, apply takes `~/.config` for it.
- pnpm and Poetry on a Mac, where a session without the variable reads files
  below `~/Library`.
- pnpm, pip, Poetry, uv and Go when the variable names another folder than
  `~/.config`. On a Mac pip and Go do not follow it.
- Composer on a computer without `/etc/xdg` (`~/.config/composer` and
  `~/.composer`), where Composer could read either one. Otherwise apply writes
  `~/.composer`, which Composer then reads in both kinds of session.

A file that only the other kind of session reads does not stop an apply. When
it is yours, is a link, or cannot be written, apply leaves it, writes the rest
and prints a note that says why. That kind of session can then be without the
settings from `sch`. Go's `env` and RubyGems' `gemrc` are the exceptions in both
places: an existing one keeps what it sets and gets the missing settings, after a
private copy.
Remove takes both files away, or gives back what was there before.
`sch verify` checks the session it runs in, so run it in the other one as
well. A session in which the variable names yet another folder has no settings
from `sch` there: use one value everywhere.

On Linux, user pip and Poetry settings follow `XDG_CONFIG_HOME` or
`~/.config`. Home-only apply skips a configuration directory outside HOME
and reports which settings were skipped. On macOS the system pip file is
`/Library/Application Support/pip/pip.conf`. User pip prefers an existing
`~/Library/Application Support/pip` directory and otherwise uses
`~/.config/pip`. pip 26.2 and newer look in `$XDG_DATA_HOME/pip` instead of the
first one if that variable is set. `sch apply` then writes the file in both
places. Separate tool-specific redirects can still change what a
session reads. An unchanged Poetry file created by sch follows a new
release window on reapply. Personal files stay under your control: `sch`
writes a missing or an empty Poetry `config.toml` and never changes one with
content, also not one that you changed after `sch` made it. Preflight and
apply then say that Poetry has no wait from `sch`, unless the file sets a
long enough one itself, and name the command that sets it, for example
`poetry config solver.min-release-age 2`.

<a id="install-scripts"></a>
## Install scripts and source builds

DECISION FOR ERIC: v2 blocks every install script and every build from source.
Ordinary projects need some of them, so sch leaves the choice to the tool where
the tool has a list of approved packages.

| Tool | Install scripts of dependencies | To let one package run its script |
|---|---|---|
| npm 12 or newer | npm runs only what the project approves | `npm install-scripts approve NAME`, then `npm rebuild NAME` |
| npm 11 or older | sch blocks all of them | `npm rebuild NAME --ignore-scripts=false` |
| pnpm 10.26 or newer | pnpm runs only what the project approves | `pnpm approve-builds` |
| pnpm 10.0 to 10.25 | sch blocks all of them | the name in `pnpm.onlyBuiltDependencies` in `package.json`, then `pnpm rebuild NAME` |
| pnpm 9 or older | sch blocks all of them | `pnpm rebuild NAME` |
| Bun 1.2 or newer | Bun runs only what the project trusts, and a list of its own | `bun pm trust NAME` |
| Yarn 2 or newer | sch blocks all that the project does not enable | `"dependenciesMeta": {"NAME": {"built": true}}` in `package.json` |
| Yarn 1 | They run. sch has no block for it | |
| Composer | No package has any. The project's own ones that start by themselves are skipped after a full `sch apply` (Composer 2.8.6 or newer) | `COMPOSER_SKIP_SCRIPTS= composer install`, for that command |

What to expect from this:

- The approval is part of the project, in `package.json` or
  `pnpm-workspace.yaml`. A project that you clone can approve its own packages,
  and its own install scripts run too. For a project that you do not trust, use
  `npm install --ignore-scripts`. pnpm and Bun have the same option.
- pnpm has a list of approved packages since 10.0, but until 10.26 it ran the
  `prepare` script of a package from Git without asking that list
  (CVE-2025-69264). So sch keeps the block for these versions.
- npm 12 refuses packages from Git, and so do sch's settings. If you allow them for
  one command with `--allow-git`, npm runs their `prepare` script without an
  approval, though it says that it blocked it. Add `--ignore-scripts` if you do
  not want that.
- A full `sch apply` sets `COMPOSER_SKIP_SCRIPTS` in the environment layer, for every
  login. A new Laravel project then has no `.env` and no key, and Composer does not say
  why (MEASURED). Create it with `COMPOSER_SKIP_SCRIPTS= composer create-project
  laravel/laravel NAME`. `sch apply --home-only` does not set the variable.
- npm 12 can run a project's `.npm-extension.cjs` on each install. sch turns that
  off. A project's own `.npmrc` can turn it on again, except where the environment
  layer is loaded. For one command, use `--ignore-extension=false`.
- sch goes by the versions that it finds when it runs. All npm versions of an
  account read the same `~/.npmrc`, and so do pnpm 10 and older. If one of them
  has no list of approved packages, or if sch cannot tell its version, the block
  stays for all of them, and a note names the program. With npm 12 the project
  must then approve the package, and `npm rebuild` needs `--ignore-scripts=false`
  too. Corepack's `pnpm` often gives sch no version, because each project
  chooses its own. sch does not run a program from a folder that a group can
  write to, such as Homebrew's. It then reads the version from npm's or pnpm's
  own files.
- The same goes for an `ignore-scripts=true` that somebody else than sch wrote
  into npm's global settings, such as `/etc/npmrc`, or into the `rc` file of
  pnpm 10. It stays in force, and a note names the file. `npm config set` can
  take the marks around sch's own lines out of such a file. sch then takes the
  line for its own, and a note says so.
- sch looks for npm and pnpm in each folder of your `PATH` (not in a relative one
  such as `./bin`), in the usual folders
  of Linux, Homebrew, MacPorts and Snap, in `~/.local/bin` and `~/bin`, among the
  older versions that Homebrew does not link, such as `node@22`, and in the
  folders of nvm, fnm, Volta, asdf, mise, nodenv, n, proto, nvs, nodebrew and
  pnpm's own installer. It follows `XDG_DATA_HOME` and the variables of these
  tools. It does not see a version anywhere else. If you have one
  that is older, put `ignore-scripts=true` into your `~/.npmrc`.
- If you set `ignore-scripts=true` in your `~/.npmrc` yourself, below sch's lines,
  it stays, and a note says so. npm then runs no install script, not even an
  approved one. When sch stops blocking all scripts in npm, a note says that too.
  If you see that note and had such a line, add it again. An older sch did not
  remember that the line was yours, and `npm login` and `npm config set` can
  make one line out of yours and the one of sch.
- A project can ask for an older pnpm in its `package.json`. A newer pnpm, or
  Corepack, then starts that one. One before 10.16 knows no waiting period, one
  before 10.26 runs the `prepare` script of a package from Git, and pnpm 9 or older
  runs every install script. sch does not prevent this. In the folder of such a
  project, `sch verify` shows a WEAK that says so. There, use
  `pnpm install --ignore-scripts`, and then `pnpm rebuild` (for pnpm 9 or older,
  `pnpm rebuild NAME`) for the packages that need their script.
- `pnpm dlx NAME` starts the package NAME, so pnpm runs its install script without
  an approval.
- The GitHub Action in [action/](../../action/README.md) follows the same rule for
  install scripts, but refuses Python source builds. Where the two differ, and why,
  is in [its own page](action-and-host.md).
- pnpm 10 and Bun can read npm's settings. Where npm's block stays, these two
  may not run the scripts that a project approves either. The commands in the
  table can then fail for them: `pnpm approve-builds` finds nothing to approve,
  and `bun pm trust` stops. Write the names into the project instead, for pnpm 10 as
  `pnpm.onlyBuiltDependencies` and for Bun as `trustedDependencies`, both in
  `package.json`. After the install, `pnpm rebuild` runs those scripts. With
  Bun 1.4.5 it is `NPM_CONFIG_IGNORE_SCRIPTS=false bun install --force`. Bun
  1.2.23 has no such way. The block stays too where sch finds no npm.
- After a full `sch apply` the login script holds npm's block as a variable for
  every account, unless each npm and pnpm that `sch apply` found has a list of
  approved packages. sch does not look into other accounts. So without the
  variable, an account with its own older npm or pnpm must run `sch apply` too.
  `/etc/npmrc` keeps the block, but an npm from nvm, for example, does not read
  that file.
- If you install an older npm or pnpm later, run `sch apply` again. Until then
  that one runs every install script. `sch verify` shows a GAP if it is the one
  that your shell starts, and a WEAK if sch finds it elsewhere.
- Root's own `~/.npmrc` keeps the block, because sch runs no tool as root.

pip and uv may build a package from source, which runs its code. Many packages
have no other form. Both still wait: pip 26.0 and newer and uv refuse a source
package that is too young, and the build tools that it asks for. An older pip
knows no wait, so sch does not protect it at all. `sch apply` and `sch verify`
say so.

`sch apply --block-source-builds` refuses such packages, also in an old pip. To
let one through, name it: `pip install --no-binary=NAME NAME`, or for uv
`no-build = false` or `no-binary-package = ["NAME"]` in the project. A later
apply without the option takes the block out again.

<a id="young-releases"></a>
## Where a young release still gets in

The wait counts when a tool chooses a version. DECISION FOR ERIC: sch also sets
Cargo's own wait and the one of RubyGems, which v2 does not write. There are ways
past the wait:

- **A lock file.** A version that is already in the project's lock file is
  installed, whatever its age. Exceptions: pip (from a file with hashes) and pnpm
  11.1.3 and later refuse it, and uv installs it only with `uv sync --frozen`.
- **A registry that gives no dates**, for example one of your company. npm, pnpm 11
  and later, Bun, Deno, Poetry, Bundler and Cargo then install the release. pip,
  uv, pnpm 10 and Yarn 4 refuse it.
- **A web address or a Git source** has no release date. sch refuses Git sources
  in npm 11.9 and later. npm before 12 still installs a package from a web address
  (`"dep": "https://example.com/dep.tgz"`). sch leaves that so, because
  `allow-remote=none` would also stop a project whose lock file was made with
  another registry.
- **A folder of packages.** pip and uv install a file from a `find-links` folder,
  whatever its age. `sch verify` marks the wait as WEAK if your own settings name
  such a folder (pip) or any `find-links` place or flat index (uv).
- **An old version of the tool** has no wait. The table says which version is the
  first one with it. A project can ask for an old version, and pnpm, Yarn, Bundler
  and rustup then start that one. If the project in the folder where you run
  `sch verify` does so, the row of that tool says it.
- **The project's own settings** can shorten the wait, or name packages that do
  not wait. `sch verify` names such files. After a full `sch apply` the login
  variables take precedence over some of these settings: npm's and Poetry's
  `min-release-age`, both settings of pnpm 11 and later, and Cargo's
  `global-min-publish-age`. A longer wait of a project does not count then either:
  `sch apply --release-age-hours=168` waits 7 days in every project. On Windows
  `sch apply` sets such variables for the account:
  [what a project can still change there](windows.md#what-a-project-can-change).

| Tool | First version with the wait | Settings with which a project can shorten it | To let one release in |
|---|---|---|---|
| npm | 11.10 | `min-release-age` and `min-release-age-exclude` in `.npmrc` | `npm install NAME --min-release-age=0` |
| pnpm | 10.16 | `minimumReleaseAge` and `minimumReleaseAgeExclude` in `pnpm-workspace.yaml`; an older pnpm in `package.json` | `pnpm add NAME --config.minimum-release-age=0` |
| Yarn | 4.10 | `npmMinimalAgeGate` and `npmPreapprovedPackages` in `.yarnrc.yml`; an older Yarn in `yarnPath` or `package.json` | `YARN_NPM_MINIMAL_AGE_GATE=0 yarn add NAME` |
| Bun | 1.3 | `minimumReleaseAge` and `minimumReleaseAgeExcludes` in `bunfig.toml` | `bun add NAME --minimum-release-age=0` |
| Deno | 2.8 | `minimumDependencyAge` in `deno.json`; `min-release-age` in `.npmrc` | `deno add npm:NAME --minimum-dependency-age=0` |
| pip | 26.0 | None | `pip install NAME --uploaded-prior-to 2100-01-01` |
| uv | 0.9.16, the oldest that we tested | `exclude-newer` and `exclude-newer-package` in `uv.toml` or `pyproject.toml` | `uv pip install NAME --exclude-newer 2100-01-01` |
| Poetry | 2.4 | `min-release-age` and `min-release-age-exclude` in `poetry.toml` | `POETRY_SOLVER_MIN_RELEASE_AGE=0 poetry add NAME` |
| Composer | 2.11 | `policy` in `composer.json` | `composer require NAME --no-cooldown` |
| Bundler | 4.0.13 | An older Bundler in `Gemfile.lock`; before 4.1 also `BUNDLE_COOLDOWN` in `.bundle/config` | `bundle add NAME --cooldown 0` |
| `gem install` | RubyGems 4.1 | None | `gem install NAME --cooldown 0` |
| Cargo | 1.100 | In `.cargo/config.toml`: `global-min-publish-age`, `min-publish-age` for one registry, `incompatible-publish-age = "allow"`; an older Rust in `rust-toolchain.toml` | `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update NAME` |

Such a command writes the young release into the lock file. Until it is old enough,
pnpm 11.1.3 and later refuse that lock file, `uv lock` fails, and the next
`cargo update` goes back to the older release. If you need the release for longer,
name the package in the project's settings, if the tool has a setting for that.
For pnpm 11 and later such a list does not count where the variables of `sch` are
set. There, set the variable `pnpm_config_minimum_release_age_exclude` to a list of
your own, for example `["NAME"]`. `verify` then says WEAK, and GAP if the list lets
in every package.

More about single tools:

- `cargo install NAME` does not wait. Look at the date of the release first.
- Do you publish crates that need each other? `cargo package`, which `cargo publish`
  runs first, fails for the second one until the first one is old enough. Cargo's
  message names the way out: `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow`.
- Cargo 1.99 knows the setting but does not use it. It prints a warning with each
  command: ``ignoring `registry.global-min-publish-age` ``. The build works.
- Bundler 4.1 and later takes the longer of its own wait and the one of RubyGems.
  So sch also writes `:cooldown:` into `~/.gemrc`, and a project's
  `BUNDLE_COOLDOWN` of 0 then changes nothing. The other lines of that file stay
  as they are. If you have no `~/.gemrc` but a `~/.config/gem/gemrc`, the line goes
  there. sch leaves the file alone if you set `:cooldown:` yourself, if it is a
  link, or if sch cannot tell where to add the line. A note says so. On Linux
  `sudo gem install` does not wait, because root has no such line.
- A program can make Bun load a missing package while it runs, if there is no
  `node_modules` folder. That package does not wait, and `auto = "disable"` in
  `~/.bunfig.toml` does not stop it (Bun 1.2.23 and 1.4.5). Put `auto = "disable"`
  under `[install]` into the `bunfig.toml` of the project, or use
  `bun --no-install -c= run FILE`. Without `-c=` a project whose `bunfig.toml` sets
  `auto` to something else gets the downloads back (MEASURED, Bun 1.0.36 to 1.5.0).

Two tools have more protections, which sch does not switch on:

- pnpm: `trustPolicy: no-downgrade` refuses a release that was published in a less
  trusted way than the ones before it. For that, pnpm loads the full record of
  every package. For a project with 657 packages this was 104 MB more in an
  install with an empty cache.
- uv: `UV_MALWARE_CHECK=1` asks the OSV database about each package. This is still a
  preview function of uv.

## Settings files that are links

A dotfiles manager such as GNU Stow puts links into the home that lead to
files in a folder of its own. sch does not write through a link: apply names
such a settings file as refused and changes nothing. (For `~/.gemrc` it writes
all other files, and a note names this one.) There are two ways on:

- Replace the link by a copy of the file it points to. Apply again: it keeps
  your lines in `.npmrc`, `.gemrc` and Go's `env`. For another file it says what
  to do with settings of yours. The dotfiles manager no longer sees changes
  to that file.
- Keep the link. Put the settings into the file it points to, and use
  `sch apply --skip-refused` for the rest. It writes all other files and exits
  1, because one was refused. sch does not keep the linked file up to date and
  does not remove its settings.

## Adding a dependency

DECISION FOR ERIC: v2 writes three settings that sch leaves out, because
each stopped an ordinary command that adds a dependency:

| Setting | Where | What it stopped |
|---|---|---|
| `BUNDLE_FROZEN` | `~/.bundle/config` | `bundle add`, in every project |
| `audit.block-abandoned` | Composer's `config.json` | `composer require` of any package, where the project already has an abandoned one |
| `frozenLockfile` | the user bunfig | `bun add` beside a `bun.lock`. In a new project it exited 0 and wrote no lock file |

The waits and the script settings for the three tools are unchanged.
Bundler before 4.0.13 and Bun before 1.3.0 have no wait. With them nothing
in sch holds back a young release now. Bundler's and Bun's frozen settings
refused some of them, together with every other change to the lock file.
`sch verify` reports the missing wait as a GAP.
Composer 2.9 and later still refuses a release with a known security
advisory. It names an abandoned package and installs it, and
`composer audit` still exits nonzero for one.

sch does not stop a changed `Gemfile`, `package.json` or `composer.json`
from changing the lock file, and `sch verify` does not report on it. Where
that must fail, as in a CI job, ask the tool for it there:
`BUNDLE_FROZEN=true bundle install`, `bun install --frozen-lockfile`.

## Maven, Gradle and NuGet

These three have no wait for young releases. Their files from `sch` refuse
other things. A build that needs one of them fails with a message that does
not name `sch`:

| File | What it refuses |
|---|---|
| Maven's `settings.xml` | every repository over http, except on this computer itself (Maven 3.8.1 and later only), and a file from Central with a wrong checksum |
| Gradle's `init.d/supply-chain-security.gradle` | every repository over http, dynamic versions (`1.+`, `[1.0,2)`, `latest.release`) and changing versions (`1.0-SNAPSHOT`), also when a plugin or a library asks for them |
| `NuGet.Config` | every package without a signature that it trusts. Packages of a company feed often have none. nuget.org is the only source unless the project names another |

[Day one](../day-one.md) has the messages of Gradle and NuGet and the ways
out: [Gradle](../day-one.md#gradle-resolution-strategy-disallows-usage-of-dynamic-versions),
[NuGet](../day-one.md#nuget-error-nu3004-this-package-is-unsigned).

DECISION FOR ERIC: v2's Maven file sends every repository to Central. A
project with a company repository or JitPack stopped building there. The file
from `sch` leaves the https repositories of a project in use, as the GitHub
Action does. Maven still asks Central first, also for the names of your
company's own packages, and only then the repository of the project. A wrong
checksum from that repository gives a warning, unless the project sets
`<checksumPolicy>fail</checksumPolicy>` for it.

Maven before 3.8.1 does not know this way to refuse http. It uses a project's
http repository, after Central, and warns in every build about
`Unrecognised tag: 'blocked'` (MEASURED on 2026-12-27 with Maven 3.6.3). v2's
file sent that repository to Central there too. `mvn --version` says which one
you have; a project's `mvnw` can start another.

## What a verification result covers

Run verification in the account and the shell session you intend to use.
The project in the current folder changes no result, also where its files
switch a protection off. Below the table, `sch verify` names the files that can
do so ([what it looks for](../verify.md#it-never-runs-code-a-checkout-supplies)), and
the [package sources](../verify.md#package-sources-of-a-project) in them that your own
settings do not name.
A tool
found inside the working tree, including through a directory alias, can
prevent a safe query. Verification also withholds a query when the
launcher or an interpreter it locates cannot be inspected, even if
the account has execute permission. Verification does not inspect every workspace or
predict what a future shell, wrapper or command line will run.

Use `sch verify --verbose` or `sch verify --json` to see the full reasons
for a result. The short table shows the leading concern, marks
each GAP as `[config]` or `[toolchain]` and gives the exit code with the
selected policy. See [how to interpret a saved report](../verify.md#--json).
For npm, Yarn, pnpm and Bun, an unsupported version can give a PARSED
gap. If the tool is present but reports no usable version, that check
gives a PRESENT gap. A session warning can add context to an
existing GAP without changing its grade or the evidence used for the
original assessment.

- Go reports its defaults in a clean session. A nonempty session
  `GOFLAGS` or `GOWORK` takes precedence over the corresponding saved
  choice. An alternate module file or an explicit workspace leaves a
  checksum GAP because those inputs can change what the checksum covers.
  The final assignment to each of `-modfile`, `-overlay` and `-toolexec`
  wins. An empty assignment clears that flag. A build-tool or source
  override leaves at least a warning. Review the
  saved settings in `go/env` as well, since apply keeps existing keys.
  A workspace that Go discovers from the working directory on a later
  build is outside this check.
- Go releases before 1.21 lack automatic toolchain switching. When Go
  identifies such a release and returns an empty toolchain setting,
  that row is N/A. The checksum row is checked independently.
- Root checks the system pip file for a wait. With `--block-source-builds` it
  checks for an explicit `only-binary = :all:` restriction covering `pip install`. An install override, source
  exception or ambiguous restriction can leave a GAP. Root never runs pip.
- The Maven and NuGet file checks look for policy settings outside XML
  comments. Gradle requires an exact match to the generated init script.
  Review custom scripts manually. Empty files and management markers
  alone leave a GAP. A matching file earns at most WEAK because the
  check cannot establish what the build actually used.
- Bun reads install settings under `[install]` in the user bunfig. A key
  with the same name under `[test]` does not protect installations. The
  verifier recognizes simple quoted keys, dotted assignments and flat
  inline tables. Complex TOML can leave a setting unconfirmed.
- `sch apply` writes the settings for the version of Bun that it finds. Bun
  before 1.3 has no wait, so `sch apply` leaves `minimumReleaseAge` out there
  and says so. If Bun becomes 1.3 or newer afterwards, it has no wait until
  `sch apply` runs again. `sch verify` shows a GAP until then.
- In `uv.toml`, set `exclude-newer` (and `no-build`, if you want it) at the top level.
  Check `[pip]` separately. For example, a shorter `exclude-newer` there
  can let `uv pip install` choose a younger wheel while `uv lock` observes
  the top-level wait. With uv 0.13.15, setting `UV_EXCLUDE_NEWER=false`
  disables the wait for both commands. Complex inline tables may require
  a manual check of the command setting. A date without a time includes the named day
  through the following local midnight. Use a timestamp with an explicit
  offset when the exact boundary matters.
- For uv, check both the default `index-strategy` and the one under
  `[pip]`. Either can let a later index supply a package that is already
  on the first index. Verification reports a single configuration GAP
  for a recognized unsafe strategy and names the affected scope.
  The verifier uses the same file order for index selection, age and
  build restrictions. With the default Linux search path, uv 0.13.15
  uses `/etc/xdg/uv/uv.toml` if present and otherwise `/etc/uv/uv.toml`.
  User settings override individual keys in the chosen file. A system
  `[pip]` cutoff can still shorten the wait after a home-only apply.
  Check the file named in the age row. On uv 0.11.16 and later,
  `UV_NO_SYSTEM_CONFIG=1` skips system settings, including protections
  supplied only there. If uv cannot report a version, verification
  cannot rely on those system settings while this switch is set.
  Files over 256 KiB and escaped TOML key names can also leave settings
  unresolved. The reader does not validate all TOML syntax. A malformed
  user file can leave a system setting visible in the report even when
  uv rejects the file before resolution. Check the effective settings
  for both commands in a trusted directory. In uv 0.13.15,
  `UV_NO_BUILD=false` leaves a file's build restriction in place.
  A file that cannot be read safely or parsed may still affect uv.
  Verification reports a GAP when the user file or a standard
  system file leaves index selection unresolved. This includes a
  command table whose index setting cannot be read safely.
  Other configuration directories can trigger a separate warning
  about the session redirect.
  In uv 0.13.15, `UV_INDEX_STRATEGY` overrides both settings for the
  current session. An unsafe session setting counts even without an
  explicit file setting. A protective setting is at most WEAK because
  verification does not observe a package download.
- Poetry and Bundler use whole days. A 71-hour policy therefore writes a
  three-day wait. Check the registry's timestamps and any existing lockfile.
  In offline tests, Poetry 2.5.3 and Bundler 4.1.2 both chose an older
  release for a fresh lock with timestamps. Both allowed a newer release
  when timestamps were missing and both kept a previously locked newer
  version. A matching configuration alone cannot confirm the age of the
  packages already in a lockfile.
- A Yarn project can have its own scripts and build exceptions, and with
  Corepack its own version of Yarn. Verification looks at none of these: its
  rows are about the Yarn that it asked. A project that pins a Yarn below
  4.10 has no waiting period, whatever the age row says. Look at
  `packageManager`, `devEngines`, `scripts` and `dependenciesMeta` in its
  `package.json`. Corepack uses the closest `packageManager` field,
  falling back to `devEngines.packageManager` in the last manifest it
  reads. A disabled Corepack project selector
  can still trigger a session warning. Before asking for a version,
  `sch` checks Yarn startup files for redirection, external
  plugins and injected environment files. Unreadable files or unfamiliar
  syntax can prevent a safe query. A message that Yarn did not run means
  that its protections could not be confirmed.
- Yarn's global waiting period can have exceptions. Verification asks
  about package preapprovals and, from Yarn 4.17, the effective waiting
  period for each scope. A shorter scope is a GAP, even if the scope
  only contains authentication settings and Yarn supplied a default.
  Package preapprovals or an inconclusive answer give WEAK. Equal or
  longer waits satisfy the age check. The queries run outside the project,
  so they do not show what a project changes. It can also re-enable a Yarn
  path ignored at home. An age or script setting that
  depends on environment expansion can differ in the actual shell.
  Check the affected WEAK rows in that session.
- npm 11.10 through 11.14 can display a calculated `before` date for a
  rolling wait. Verification checks that both reported cutoffs advance
  consistently with the wait in the user's `.npmrc`. It also checks the
  day count that 11.14 retains. A fixed date alone cannot establish a
  rolling wait.
- With npm 11.15 through 12.x, a user `min-release-age` can override a
  global `before`. Verification requires both npm listings and the
  user file to agree on the wait and where it comes from. A user
  `before`, including `before=null`, still takes priority over a wait in
  the same or a lower layer. If the source or cutoff cannot be confirmed,
  inspect both settings in the active files and `npm_config_before` in
  the session. Repeating apply may leave the same result.
- npm can exempt individual packages from the waiting period. An
  exception gives WEAK even if the global wait looks long enough.
- The pnpm queries disable installation hooks, including for the version
  check. A configured hook can change installation settings, so a clean
  query alone cannot confirm them. A package exception gives WEAK for
  the waiting period. A wildcard exempting every package in the effective
  user configuration gives GAP. So does an exception with a `*` that an
  `.npmrc` of pnpm 10 has without `[]`: from 10.20 on, pnpm then exempts
  every package. Write `minimum-release-age-exclude[]=@mine/*`.
  Session-dependent values can limit a positive result.
- pnpm 10 leaves out a whole settings file if a variable in it, such as
  `${NPM_TOKEN}`, is not set. pnpm 11 and 12 and Yarn 4 then stop. So
  verification gives them a made-up value for each variable that the file
  names and your session has. It never passes on yours. A variable that
  node, pnpm or the shell itself reacts to, such as `TMPDIR`, gets none:
  the pnpm rows are then WEAK and name it.
- A registry of your own that gives no release dates has no waiting
  period in npm 11 and 12 and in pnpm 11 and 12. So another registry in
  your settings gives WEAK for the wait, also when it is only for one
  scope or comes from a variable (`${REGISTRY}`). The same goes for a Bundler
  mirror, and for packages or sources that your uv or Poetry settings exempt.
  pnpm with `minimumReleaseAgeIgnoreMissingTime: false` is the exception: it
  installs no release without a date.
- Older pnpm and Yarn do the opposite with such a registry: adding a package
  from it fails. An install from an existing lock file still works. Exempt
  the packages of that registry, which then have no wait:

  | Version | Message | Way out (`@corp` is the scope of the registry) |
  |---|---|---|
  | pnpm 10.16 to 10.34 | `ERR_PNPM_MISSING_TIME` | in `~/.npmrc`: `minimum-release-age-exclude[]=@corp/*`. Keep the `[]`: without it, the `*` switches the wait off for every package. The pattern works from pnpm 10.25. pnpm 10.16 needs a line with the full name for each package |
  | Yarn 4.10 and later | `YN0016`, with "quarantined", or `YN0082` for an exact version | in the project's `.yarnrc.yml`: `npmPreapprovedPackages: ["@corp/*"]` |

  Yarn 4.16 and later fail there without `sch` too, because they have a wait
  of their own. Measured with pnpm 10.16.0, 10.26.0 and 10.34.10 and with
  Yarn 4.10.3, 4.11.0, 4.16.0 and 4.19.0.
- The pnpm age grade describes local installs. For global installs,
  `pnpm global age override` warns separately if a global setting
  can weaken the wait or the global workspace could not be checked.
  On pnpm 11, check `v11/pnpm-workspace.yaml` under the global directory.
  On pnpm 12, check `pnpm-workspace.yaml` under the pnpm home and
  `globalPackagesConfig` in `config.yaml`. This check covers known
  age settings. Silence gives no guarantee for a global command.
- A project registry can supply different release metadata to npm or
  pnpm. A configured waiting period alone cannot establish package age.
- Verification asks `python3 -m pip` about its settings. When the
  result is usable, both pip rows warn when `pip` or `pip3` on PATH is in
  a different directory, or when its first line names another Python or another
  environment. Such a `pip` may select another installation. This check does not
  run either launcher.
  Where the active Python has no pip, as in an environment that uv made,
  both rows are about the `pip` on PATH and name it. sch asks the Python in
  the first line of that program. If it cannot, for example because `pip` is
  the shim of a version manager, both rows are GAP.
  Use `--verbose` to see all reasons, including any existing GAP.
  A fixed date remains WEAK because it needs refreshing.
  A relative cutoff taken from the session is STATIC, and so is a date that
  the [login script counts](#uv-pip-wait). If that date is more than a week
  older than the one a new login gets, the row is WEAK. A failed or
  truncated query leaves that session check unconfirmed.
  PARSED means pip reported the date. PRESENT can mean only a file
  could be checked. The [offline pip tests](../../tests/pip/README.md)
  compare these settings with actual index resolution.
  Verification checks the age cutoffs reported
  for install, download, wheel, index and lock. They do not include what a
  [start file of Python](query-checks.md#python-startup) sets, so one that sch
  does not know makes the row WEAK. A shorter wait in
  `[lock]` can put a newer package in a lockfile even when `pip install`
  still observes the global wait. The age grade excludes update listings
  from `pip list --outdated`.
  The global default can differ from the wait for a particular
  command. For example, with a 14-day default and a seven-day lock
  cutoff, `pip lock` can select a ten-day-old release. Both waits meet
  a seven-day policy. A 14-day policy flags the lock cutoff.
  pip parses global and command values before applying a session
  override. A valid session wait can replace a shorter wait, but an
  invalid earlier cutoff can still stop the command. Use two digits for
  the hour in a timestamp, for example `T01:00:00+00:00`. A one-digit
  hour leaves the check unconfirmed even with a later file or session
  override. Session values stay private.
  A literal `[:env:]` cutoff in a file takes precedence over command
  cutoffs. An empty `PIP_UPLOADED_PRIOR_TO` in the session clears that
  file override and can expose a shorter command wait. When spellings of
  the variable disagree about whether it is empty, the effective cutoff
  is unconfirmed. A command date without an offset uses local time.
  Verification reports a definite short wait only if even the earliest
  possible interpretation is too recent.
  A partial listing can hide a command override. If a startup file
  selects an interpreter with the `python` setting, an empty value in
  another file may leave it active on some versions. Check whether
  that choice is intentional before changing shared settings.
  Verify the intended interpreter separately if you keep the selector.
  Shims can conceal the active prefix.
  The source-build grade covers index packages selected by `pip install`.
  The generated `[install]` restriction leaves `pip lock` free to request
  source archives. Direct source paths and URLs also fall outside it.

## Repeating apply at different scopes

A home-only pass updates the user's files. It leaves the machine's existing
profile and container settings under the system record. Verify
still checks those layers. An explicitly disabled system layer stays off.
With only a home-only record, verify does not expect a system installation.

When `XDG_CONFIG_HOME` is outside the home directory, a full apply
keeps the user record there. A home-only apply keeps its record in
`$HOME/.config`. Ordinary verification checks both locations in this
case and accepts only a home-only record from the second location.
Tools continue to use the session's configuration directory. An older
full install in the active directory still counts when checking for
a missing system layer.

With two records, keep the same `XDG_CONFIG_HOME` for both removals.
If both installations use the same file, the records keep its original
state and the writer saves the settings it displaces in a private copy
beside the file. Removing either installation first leaves the remaining
installation's version in place or restores it from the checked copy.
The final removal restores the original. An edit or conflicting history
can cause a refusal. Review the named copies before choosing what to keep.
The home-only command can read the other user record but writes only
inside the home directory.

For a shared release window the newest recorded request wins. A user
record breaks a same-second tie with the system. Between user records,
the active XDG directory wins an exact tie. User records keep fractions
of a second so rapid changes can be ordered. Rewriting managed files
refreshes the request time even when restoring an earlier policy. An
unchanged repeat leaves the record alone. If valid windows differ, verify
shows one WEAK row with the recorded windows and the comparison in use.
A verify override changes only that comparison.

The pnpm preference belongs to the directory containing its `pnpm/rc`.
When both user records exist, the active `XDG_CONFIG_HOME` record sets
that preference even if a later home-only apply wrote a different rc file.
With just a home-only record, verify checks the requested preference
against the tool in the current session.

## How it splits the work

- **`sch apply` runs as you.** It resolves `$HOME` (or your passwd home if
  `$HOME` is unset, noting when they differ and refusing invalid or untrusted
  paths), probes installed tools as you, and dry-runs your user plan first.
  Without `--skip-refused`, any user-half refusal stops immediately with zero
  `sudo` prompts and zero writes. Otherwise, for a real non-root apply it
  invokes a **single** `sudo -- <sch> root-apply` call (Decision 25), passing
  only typed JSON options on stdin with a fixed minimal environment and cwd
  `/`. `root-apply` runs its own internal dry-run check first; if root refuses
  without `--skip-refused`, neither half is written. `--skip-refused` applies
  every clean step, leaves refused files untouched, records only applied files
  plus declared policy intent (when at least one file step succeeded), and
  exits `1` if any step was refused. Your record is
  `<XDG config home>/supply-chain-hardening/record.json`, yours and 0600 in a
  0700 directory (XR1-1): it holds the SHA-256 of files that may hold a token,
  such as `~/.npmrc` and its 0600 copies. A config home `sch` makes is 0700,
  and the next apply narrows a record or record directory left wider.
  `--home-only` skips the root half and
  confines writes under `$HOME`. Started under `sudo`, `doas`, or `pkexec`,
  `sch apply` refuses ("run as yourself"). Bare-root runs (containers, CI)
  handle overlapping allowlisted root-home configs once inside the root half.
- **`sch root-apply` takes no content from anyone.** It changes directory to `/`
  and refuses unless its own executable is root-trusted. It reads nothing from
  the environment, `$HOME` included. Its only input is
  `{"release_age_hours": N, "env_layer": bool, "wrappers": bool,
  "accept_overwrite": [...], "skip_refused": bool}` on stdin (never a path), with `release_age_hours`
  in `1..8760`. It computes every step itself, from templates compiled into
  `sch`, those values, and facts it gathers. The reserved `wrappers`
  field must be false. Personal wrappers use the user plan exclusively.
  Each system step must be on the
  root allowlist and resolve there. Root's record and lock live in
  `/var/lib/supply-chain-hardening` on Linux and
  `/var/db/supply-chain-hardening` on macOS; root makes that directory
  (0755) when it is missing, never its parent. A root run that changes
  something holds an exclusive lock on `.lock` there (root-owned 0600, owner
  and mode set when root creates it), so concurrent runs cannot interfere and
  unprivileged accounts cannot block it: root only locks that file, never
  writes, chmods or chowns it, so its link count is not judged. Once locked,
  the file at `.lock` must still be the one locked (same device and inode,
  still linked); a remove that just unlinked it makes the run try again, and
  after three tries it refuses (XR1-6). A run with nothing to do takes no lock
  and creates neither. An existing file is replaced only if root's record
  (`record.json` there, root-owned 0644) says root wrote it, or it already
  holds the new content, or you passed `--accept-overwrite=<path>` (then a
  0600 copy is made first). Decision 2 amended by Eric 2026-12-09 (XR1-2,
  decision 28): the SHA-256 of every recorded file other accounts may not be
  able to read, and of every 0600 copy, is not in `record.json` but only in
  `record-private.json` beside it, root-owned 0600, so no other account gets
  a hash to test guesses against. A file's hash goes in `record.json` only
  when every account can read the file: its mode gives read to others and to
  its group, and to its owner when that is not root, and every directory
  above it gives search to the same classes. Anything else is private: a
  0640 `/etc/npmrc` with a token, a 0604 one (its group cannot read it:
  P2D2-5), a 0644 file under a 0700 or 0705 directory (XF1-2, P2D2-5), or a
  file that has, or has a directory above it that has, a POSIX ACL (P2D1-4:
  an ACL can shut out one account the mode bits let in); when root cannot
  tell, it counts as private. This is judged again on every
  apply, so a hash moves out of `record.json` when a directory above the file
  is closed later (P2D1-6). (The per-user record is the caller's own 0600
  file in a 0700 directory, so all of its hashes are private already.)
  `record-private.json` is the whole record, and root writes it first;
  `record.json` is its copy without the private hashes, written second, for
  the accounts that cannot read the first (P2D1-1). Root goes by
  `record-private.json` whenever it is there and readable, so a write of
  `record.json` that failed or never happened changes nothing. If
  `record-private.json` is missing or damaged, root goes by `record.json`:
  remove refuses each entry that needs a hash only the private record held
  (each refusal says how to end it, below) and removes the rest. A non-root
  `sch preflight` does not read it, and says that the private hashes were not
  checked (XF1-3). A root record in an earlier v3 format is refused as
  unreadable.
- **A root `sch` raises its caller's resource limits, or refuses** (P2D1-1,
  P2D2-1, CLN1-3; one residual below). `sudo` passes the caller's limits on,
  and a low file size or open file limit made root replace files and then
  fail before it wrote its record. Before it writes anything, `root-apply`, `root-remove`, and `apply`
  or `remove` run as root set the core dump limit to 0 (a process that reads
  root-only files never leaves a core); raise the file size, CPU time,
  real-time CPU time (Linux), address space and data limits to unlimited,
  and the open file and stack limits to at least 1024 and 8 MiB. Any of
  those that root cannot raise that far (a hard limit the caller lowered,
  where `sch` is not root of the initial user namespace, as in a rootless
  container) is refused before anything is written, and the refusal names
  it. The process limit is raised to unlimited where it can be (root of
  the initial user namespace, which the kernel does not hold to it anyway).
  Root of another user namespace (a rootless container, an unprivileged LXC)
  is held to it, and a thread past it ends `sch` with a fatal error, so
  there its soft limit is raised to its hard limit, and a hard limit under
  64 is refused before anything is written (CLN1-3; a root run has at most
  14 threads, MEASURED). A hard limit so low that Go cannot start its own
  first threads (about 6, MEASURED) ends `sch` with a fatal error as it
  starts, before it reads or writes anything (POL1-9). The residual: the
  kernel counts against that limit
  every process and thread of root's uid in the namespace, and holds the
  namespace to the limit of the one that made it, so with enough other
  processes of that uid running a thread can still fail to start part
  way. A write past a limit fails rather than kills (SIGXFSZ is
  ignored). No other limit can stop it: the resident set and file lock
  limits are not enforced; the pending signal limit holds back only queued
  signals (real-time ones, or `sigqueue`), which `sch` never sends (the Go
  runtime catches the real-time ones and does nothing with them), and a
  standard signal past it is still delivered, without its extra
  information (CLN1-7, POL1-10); and `sch` uses no locked memory, message
  queue, nice value or real-time priority. The rest of what a root `sch`
  inherits from `sudo` or its parent (the environment, signal dispositions
  and masks, the umask, the working directory, open descriptors, the
  terminal and its process group, scheduling, capabilities, the control
  group, namespaces, core dump settings and more) is listed item by item in
  [inherited-state.md](inherited-state.md), with what root does with each
  and the test that shows it where one can.
- **Signals** (CLN1-1, POL1-1 to POL1-3, PL2-1, PL2-2). Every run that may
  write (`sch apply` and `sch remove`, as root or not, and `root-apply` and
  `root-remove`) catches SIGINT, SIGQUIT, SIGTERM and SIGHUP from its start
  until it exits. The first one ends the run after the step in progress:
  each step not started, in either half, is reported as interrupted and
  changes nothing, each record is written for the steps done, a half not
  started yet does not start, and `sch` says which signal stopped it. The
  exit status is 1 when a step was interrupted; a signal that comes after
  the last step stops nothing, and the run keeps its own exit status (0
  included) with the same note (MEASURED by the 2d-polish2 review, PL2-4).
  A remove stopped so keeps its record for what is left, and the next
  remove finishes. Of these four, a SIGHUP or SIGINT the run was started
  with ignored (`nohup`, a background job of a non-interactive shell)
  stays ignored, and the run goes on to the end; Go cannot keep an inherited
  ignore of SIGQUIT or SIGTERM, so those always stop it. A command that
  reads all of its input from standard input before it starts
  (`root-apply`'s options, `sch apply --plan -`) refuses a terminal, or any
  other character device, there (exit 2) before reading (it asks `fstat`:
  root makes no `ioctl`): no one types that input, and while such a read
  waits the signals above cannot end it, because they end a run only
  between steps (PL2-1: ^C, ^\ and ^Z did nothing until ^D). A root `sch`
  ignores SIGTSTP, SIGTTIN, SIGTTOU and SIGPIPE while its command runs, so
  it is never stopped part way. They are ignored rather than caught: with
  `stty tostop`, a root `sch` in the background of its terminal that caught
  SIGTTOU spun at 100% CPU on its first write to the terminal, and no signal
  the caller could send stopped it (POL1-1). A root `sch` writes nothing to
  standard output or error until its command has returned, its records are
  written and its lock is released (with root as the caller, after both
  halves' records); it then puts SIGTTOU back to its default, with the
  sigaction system call itself (Go's `signal.Reset` does not undo an
  ignore: PL2-8), and only then writes what it held (PL2-2, DECISION FOR
  ERIC, the review's recommendation). In the background of a terminal with
  `stty tostop` it then stops ("Stopped (tty output)") holding nothing,
  with its work done and recorded, and brought to the foreground it prints
  its report and exits with its own status (MEASURED with sudo 1.9.15p5,
  `use_pty` and `!use_pty`: `sch` at 0.03 s of CPU, no "Broken pipe", exit
  0; options from the terminal: stopped at the refusal, exit 2). Before, it printed with
  SIGTTOU ignored: a `sudo` running it in a pseudo-terminal (`use_pty`,
  Ubuntu's default) spun at 100% CPU until the job was brought to the
  foreground, and with `!use_pty` spun and then said "sudo: unable to
  execute ...: Broken pipe" and exited 1 after root had written everything
  (MEASURED by the review, sudo 1.9.15p5). Not as root, those four keep
  their defaults: ^Z stops your own `sch` between two system calls until
  you resume it, and `sch` writes its own output only after its records.
  The caller reaches a root `sch` only through `sudo`, which relays SIGINT,
  SIGQUIT, SIGTSTP, SIGTERM, SIGHUP, SIGPIPE, SIGUSR1, SIGUSR2 and SIGCONT,
  and through the terminal it runs in (SIGINT, SIGQUIT and SIGTSTP from the
  keyboard, SIGHUP, SIGTTIN, SIGTTOU, SIGWINCH); the rest do nothing to a Go
  program. Residuals: SIGKILL, which no program can catch, and `sudo`'s
  answer to a SIGALRM from the caller: SIGHUP and SIGTERM to the command
  and, two seconds later, SIGKILL; a step still running then is ended
  there. The caller can make that likely: the scheduling class, nice value
  and CPU affinity of their own process are inherited by root (none needs
  privilege), and so is a host they load themselves (MEASURED by the
  review: SCHED_IDLE, nice 19, one CPU and two busy loops, then SIGALRM to
  their own `sudo`: 1 of 6 runs with `!use_pty` was killed between
  replacing `/etc/pip.conf` and writing root's record, 0 of 6 with
  `use_pty`). What is not a resource limit or a signal can still stop a run
  part way, as a crash or a power loss can: a control group the caller set
  up (`memory.max`, `pids.max`, `cgroup.kill`, `cgroup.freeze`). A run
  stopped between writing a file and writing its record can leave that
  file out of the record. An unfinished apply marker blocks automatic
  retry. Review the settings, record and any private copies before
  resolving the interruption. A step whose
  write is refused after it copied the file names that copy in its
  refusal, in the person's half and in root's (PL2-5, ZSH1-3: the copy,
  which may hold a token, is in no record).
- **`sch verify`** checks what package-manager protections are active (table
  output or `--json`, plus `--strict`, `--fail-on`, `--quiet`, `--verbose`,
  `--apply-run`, `--release-age-hours`). As root without `--home-only` it is strictly
  read-only and zero-exec, and compares each config file root's record lists
  with its recorded SHA-256, the private ones included. It also says if
  `COMPOSER_HOME`, `CARGO_HOME` or `XDG_CONFIG_HOME` in root's shell makes a tool
  read its settings from another folder than root's home, where `sch apply` writes
  them: a `GAP`. As a normal user it
  runs offline tool probes from `/`, reads optional policy intent from root
  and per-user `record.json`, and names the recorded files whose hashes only
  root may read as checkable only with `sudo sch verify`. For tools it queries, it asks the copy
  the shell would run, searching the session's `PATH` as the
  shell does; where that copy is in a project directory it runs no copy and
  that tool's rows are `GAP`, and elsewhere it asks that copy whoever else
  could write it (decisions 66 and 67, review EVV1-1 and EVV1-2;
  [docs/verify.md](../verify.md#it-never-runs-code-a-checkout-supplies)).
  It reports on the account's own defaults only. The files of a project
  change no row and no exit code, also where they switch a protection off.
  The one exception is a `package.json` that asks for a pnpm before 10.26 or,
  where Corepack starts npm, for an npm before 12.
  So an `OK` says what an install does by default, not that a project is safe.
  Below the table it names the settings files that it finds, and the package
  sources in them that the account's own settings do not name.
  [limitations.md](../limitations.md) says what the files of a project can
  change; the rows for projects that it names are version 2's. Install a
  project that you do not trust in a container.
  The [query checks](query-checks.md) describe the evidence for each
  tool and what must be checked before adding another command.

  **Composer.** The Go CLI checks Composer without starting it or PHP.
  Preflight and apply check the selected executable against
  [tested release archives](../../internal/composer/composer.sha256).
  For a [tested Linux package](../../internal/composer/linux.sha256)
  the launcher at `/usr/bin/composer` and its installed Composer code
  must both match. Two versions can share the same launcher. The
  matched Fedora packages use `~/.composer` even with XDG set. On Linux, root
  inspects the fixed system path independently. With no matched system
  build, a user's archive cannot select root's version-specific settings. On Linux it can create
  `/root/.composer` for a matched build that uses that directory.
  Root verification continues to report file checks only.

  A different wrapper or changed package normally has no match. An
  unknown build gets the base settings and a notice. If an earlier apply wrote
  the audit settings, that file stays as it is, a note says so, and a new
  waiting time does not reach it. The rest of the apply goes on. Check the named executable
  and the preflight notes before applying.

  User verification checks for the PHP interpreter named by the
  packaged launcher or on the session PATH for standalone archives.
  It reads the selected
  global `config.json`, and checks the adjacent `auth.json` for policy
  overrides. Credentials are never printed. An unreadable or ambiguous
  authentication file prevents confirmation. For a recognized build, an
  OK with STATIC evidence describes configuration under the tested
  behavior. It cannot confirm PHP compatibility or predict a future
  install. An unmatched executable leaves protections unconfirmed.
  A missing PHP interpreter is reported for matched releases.
  Observable failures such as a zero cooldown or an incomplete script
  skip list still get a GAP on unknown builds. Base settings omit audit
  flags on those builds. The audit row is then at most WEAK, or a GAP if
  no tested reader would block advisories with the settings found.
  Keep project and environment warnings separate. See [how the offline checks work](../../tests/composer/README.md).
  The shell Action has its own implementation.

  Composer 2.10 and later can use `policy.advisories` and
  `policy.abandoned` independently. Each section replaces the corresponding
  legacy `audit` setting. Use JSON booleans for legacy blocking flags.
  Quoting `true` turns it into a string. Composer 2.10.3 and 2.11.4
  reject that string when constructing a policy from the legacy flag.
  With no explicit `block` flag in that section,
  advisory blocking defaults to on and abandoned-package blocking defaults
  to off. Composer 2.9 uses the legacy flags with the same defaults.
  The audit row judges advisory blocking only. sch does not block
  abandoned packages, so turning that on or off changes no row.
  Advisory identifiers use exact matching, so any exemption in that
  list, a wildcard included, gives a WEAK warning. A JSON object with
  integer keys can encode a list of package patterns, just like an array.
  A package pattern can have multiple rules. An advisory ID or severity
  uses a single rule, so a nested list cannot establish that an exemption
  applies only to reporting. Putting a rule object where Composer expects
  a list of names can also prevent the entire policy from loading.
  Use text for the optional reason and booleans for `on-block` and
  `on-audit`. Composer reads these before selecting which rules apply.

  Use nested JSON objects for audit and cooldown settings. For example,
  set `"period"` inside `"cooldown"` inside `"policy"` under `"config"`.
  A literal key named `"policy.cooldown.period"` can look identical in
  Composer's listing while leaving the waiting period unset. Verification
  checks the nested JSON directly, including `allow-plugins`, and evaluates
  active session overrides separately.

  Check the environment of the process that runs Composer. Starting with
  2.9.2, `COMPOSER_NO_SECURITY_BLOCKING=false` enables the command switch
  that turns off blocking. From 2.10 this also applies to
  `COMPOSER_NO_BLOCKING`. Only an unset switch, an empty string or the
  literal `0` leaves it off. Skipping the report via `COMPOSER_NO_AUDIT`
  raises a session warning. It does not by itself disable blocking.
  Policy flags use a separate boolean parser. On 2.10 and later a
  nonempty `COMPOSER_POLICY_ABANDONED_BLOCK` takes priority over
  `COMPOSER_SECURITY_BLOCKING_ABANDONED`.
  Composer still parses the older flag. Its policy reader accepts
  `1`, `0`, `true`, `false`, `on` and `off` in lowercase. The 2.9.2–2.9.5
  releases accept only `1` or `0` for the older flag. A malformed
  policy setting can prevent Composer from constructing the policy.
  In that case verify cannot confirm audit or age blocking. Use whole
  seconds or full units such as `2 days` for the cooldown period on
  2.11. In the file and in the environment, `2w`, `2 DAYS` and padded
  numbers can fail even when the listing looks right. Earlier releases
  ignore the cooldown environment settings. Use a nonnegative integer
  for a numeric JSON period. Composer rejects negative counts, decimal
  numbers and exponent notation even with a valid session override.
  Use a JSON boolean for `policy.cooldown.block`. Both the
  number `0` and the string `"0"` can turn blocking off.
  An explicit `COMPOSER_AUDIT_ABANDONED` of `ignore` or `report` still
  conflicts with the audit mode sch writes, `fail`: `composer audit` then
  no longer exits nonzero for an abandoned package. The resulting GAP does
  not mean that advisories are not blocked.

  Its "env layer
  propagation" row compares each variable's value in this shell with the
  env layer's, not only its presence: one set to another value (the
  session's own, a startup file read after the env layer, a session from
  before the last apply) makes the row `WEAK` and is named, never printed
  (ZSH1-4). DECISION FOR ERIC: v2's row compares presence only
  (`action/verify.sh` `scv_env_presence`). Where this host's configuration
  does not ask for the env layer but root's record names its file and
  sch's variables are still in it (an earlier apply wrote them, and
  `--env-layer=false`, or an apply whose write of the file failed, left
  them), the row is `WEAK`, not N/A: those values stay in force and no apply
  without the env layer updates or takes them out (ZFU1-3); the row names the
  way out, `sch remove` and then `sch apply --env-layer=false` (ZFU2-5).
  Every session variable verify judges, on this row and the others, is
  reduced to the setting it names the way its tool's own code does it, at
  the versions given (decisions 52 and 54; MEASURED per tool in rounds
  2E-zshenv-followup2-2 and -3, and through each tool's own name code;
  `internal/verify/envcase.go` and its table tests). npm 10.9.9 and 11.21.3
  (and pnpm 10 and Yarn Classic, which take npm's names) read an
  `npm_config_` name in any case, lower-cased, with each `_` after its first
  character as `-`. Yarn 4.19.0 reads a `YARN_` name in any case through its
  camelcase module: lower-cased and trimmed, leading `_`, `.`, `-` and
  spaces dropped, and each run of them taken out with the character after
  it upper-cased, so `YARN_ENABLE__SCRIPTS`, `YARN_ENABLE.SCRIPTS` and
  `YARN_ENABLE SCRIPTS` are all `enableScripts`. pip 26.3.1 reads a name
  that starts with `PIP_` exactly, lower-cased, with `_` as `-` and one
  leading `--` dropped, so `PIP___UPLOADED_PRIOR_TO` and `PIP_--no-binary`
  count; it loads `PIP_CONFIG_FILE` under that name only. For pnpm, verify
  takes `pnpm_config_` names in lower or upper case, never mixed, and
  `npm_config_` names as npm reads them, at every pnpm version. That is
  more than pnpm reads: 10.34.10 has no `pnpm_config_` reader, 11.0.2 to
  11.0.4 ignore upper case, and 11 and later ignore `npm_config_` (MEASURED
  by review 2E-zshenv-followup2-2), so verify can name a variable a given
  pnpm ignores, never miss one it reads. Go, uv, Poetry, Composer, Bundler,
  cargo, bun, node and Python match exactly. Case is folded for ASCII
  letters only: `npm_config_ıgnore_scripts`, with a dotless `ı`, is not
  `ignore-scripts` (to npm either). npm also expands `${VAR}` in a name
  (11 also `${VAR?}`), and JavaScript's lower-casing and trimming take a few
  non-ASCII characters (the Kelvin sign as `k`, a no-break space); verify
  reproduces neither. Instead, a name in one of those families
  (`npm_config_`, `pnpm_config_`, `yarn_`, `pip_`, ASCII case-folded) that
  is not in canonical form, with a doubled, leading or trailing separator, a
  `.`, a space, `--`, `${` or any non-ASCII character, makes the "env
  non-canonical names" row `WEAK` and is reported there, with the tool whose
  settings it may change (decision 54); npm's registry credentials
  (`npm_config_//host/:_authToken`) are not judged, nor are `npm_config_`
  and `pnpm_config_` names whose rest starts with `_` (`_auth`, the
  `npm_config__jsr_registry` pnpm 10 puts in every script's environment):
  npm keeps that `_`, so no gate setting can be one, and pnpm 11 and 12
  ignore them (MEASURED by review 2E-zshenv-followup2-3). So
  `yarn_npm_preapproved_packages`, `yarn_enable_scripts=true`,
  `YARN_ENABLE__SCRIPTS=true` and `npm_config_save_exact=false` count, each
  named. The non-canonical row counts `npm_config_ignore-${x}scripts=false`
  among omitted names. Lowercase `gosumdb=off` does not count. In lists of
  session variables, sch prints names up to 128 ASCII characters starting
  with a letter or underscore and containing only letters, digits,
  underscores and hyphens, and an exported shell function
  (`BASH_FUNC_which%%`) as `function which`. It counts other names because
  they can include private data. This display limit leaves grading unchanged. A cutoff
  from a session variable is shown as "(value omitted)". Where several spellings are set, which
  one the tool uses depends on their order, which sch does not see: each is
  judged. Its "pnpm age
  gate" row also judges `minimumReleaseAgeStrict` on pnpm 11 and later
  (decision 48): with it off, pnpm installs a release younger than the gate
  where no older one fits the range (an exact pin, or a package all of whose
  releases are young). A session's `pnpm_config_minimum_release_age_strict`
  (either case) other than `true` is `WEAK`, named, never printed, and is
  listed among the redirect variables; otherwise pnpm's own setting, asked
  from `/`, must be `true`, or unset on a version strict by default: 11.0.4
  and later, 12.3.0 and later (MEASURED in round 2E-zshenv-followup2: 11.0.0
  to 11.0.3 and 12.0.0 to 12.2.1 install the young release when it is unset;
  pnpm 10 never does, whatever the setting says). The env layer exports
  `pnpm_config_minimum_release_age_strict=true` (decision 50; not in v2),
  which outranks a repository's own `pnpm-workspace.yaml` in every shell that
  has the layer (MEASURED: a workspace `minimumReleaseAgeStrict: false` no
  longer lets the young release in under the layer on pnpm 11.0.2, 11.29.1,
  12.2.1 and 12.29.0 on Linux, and 11.0.2 and 12.29.0 on macos-15). `sch
  apply` also writes `minimumReleaseAgeStrict: true` in pnpm's `config.yaml`,
  as v2 does, for a process without the layer; the workspace file outranks
  that file. `sch verify` does not read it.
  The row is `WEAK` too on two groups of versions that have the setting and do
  not always keep to it (MEASURED): 10.16.0 and 10.16.1 refuse a young release
  that is asked for by its exact version one to three times and then install it,
  and 11.0.0 to 11.1.1 do not wait for a package that is in their cache without
  dates, where an install before `sch apply` puts it. In 11 that ends with
  `minimumReleaseAgeIgnoreMissingTime: false`. `sch apply`
  does not set it: with it, pnpm 11 and 12 install nothing from a registry that gives no
  dates. pnpm 12.0.0 to 12.21.0 answer `undefined` for `blockExoticSubdeps`,
  because they do not read it in `config.yaml`. They block by themselves, so the
  row is `OK` there.
  Four
  session variables of other tools let a release younger than the gate
  install the same way, while the tool's own config query still reports the
  gate (MEASURED: uv 0.13.15, Poetry 2.5.3, yarn 4.19.0): `UV_NO_CONFIG`,
  `POETRY_SOLVER_MIN_RELEASE_AGE_EXCLUDE`, `..._EXCLUDE_SOURCE` and
  `YARN_NPM_PREAPPROVED_PACKAGES`. Any of them set is named among the
  redirect variables. Some session variables make a tool run other code,
  or load hooks that can change its config, and verify, which asks each
  tool in a clean environment, cannot confirm what that code enforces
  (decision 55; MEASURED in round 2E-zshenv-followup2-4): with any of these
  set, by any spelling its tool reads, the gate rows it can turn off are
  `GAP`, the variable is named among the redirect variables, and no value
  is printed.
  - `YARN_YARN_PATH` (yarn 4.19.0 runs that file instead: yarn 4.9.4
    there installed a 43-hour-old release; not while every spelling of
    `YARN_IGNORE_PATH` set is `1` or `true`) and `YARN_PLUGINS` (loaded on
    every command): both yarn gate rows.
  - `YARN_CONFIG`, exactly (Yarn Classic reads that rc file, whose
    `yarn-path` names another yarn): the "yarn hardening" row.
  - `npm_config_pnpmfile`, `npm_config_global_pnpmfile` (pnpm 10),
    `pnpm_config_pnpmfile` and `pnpm_config_global_pnpmfile` (11 and 12):
    pnpm loads that pnpmfile, whose `updateConfig` hook set
    `minimumReleaseAge` to 0 and the young release installed. All three
    pnpm gate rows; `ignore-pnpmfile` is not modelled.
  - `npm_config_lockfile_dir` (pnpm 10, by npm's rule) and
    `pnpm_config_lockfile_dir` (11 and 12, by pnpm's rule; 11 ignores the
    npm spelling): pnpm loads the `.pnpmfile.cjs` in that directory (review
    2E-zshenv-followup2-5, ZFU2e-1). All pnpm gate rows; a pnpm that gives
    no version counts for both.
  - `COREPACK_HOME`, exactly: a Corepack yarn or pnpm shim runs the
    release that home names (yarn 4.9.4 and pnpm 10.0.0 there). The yarn
    rows when the yarn found is a Corepack shim (its PATH entry resolves to
    corepack's `dist/` or `shims/`), the pnpm rows when the pnpm found is;
    a yarn or pnpm installed on its own reads no `COREPACK_HOME`.
    A home where only root can write that tool's releases, such as one that
    a system image sets for every account, is not a redirect on Linux and
    macOS: `sch verify` asks the release there.
  - `PIP_PYTHON` (pip runs itself under that program): both pip rows.
  - `BUNDLER_VERSION`, exactly (RubyGems runs that Bundler; 2.4.20 has no
    cooldown): the Bundler row.

  These are named among the redirect variables only, as `NODE_OPTIONS` and
  `PYTHONPATH` already were: the runtimes' own hooks `PYTHONUSERBASE`,
  `PYTHONHOME`, `RUBYOPT`, `RUBYLIB`, `PHP_INI_SCAN_DIR` and `PHPRC` (each
  ran code in pip, bundle or Composer); `RUSTUP_TOOLCHAIN` and
  `RUSTUP_HOME`, which ran another cargo. The cargo row asks the cargo that they
  choose for its version, but not one that `RUSTUP_TOOLCHAIN` names by a path.
  npm's `node-options` is not among them: npm passes it
  to the scripts it runs, not to itself (decision 57). A switch set in a
  project's file (a `.yarnrc.yml`'s `yarnPath`, a `.pnpmfile.cjs`) is not
  reported here.

  Decision 58 does the same for a session variable that makes a tool read a
  settings file verify does not read, and decision 59 makes it a bounded
  rule (review 2E-zshenv-followup2-5): a session variable that points a tool
  at a settings file, a directory, a prefix or an env file that verify does
  not itself read and judge makes that tool's gate rows `GAP`, and is named
  among the redirect variables, value omitted. There are no exceptions for
  what the session sets beside it: round 5 kept a row where the session set
  the setting itself, but the file can carry other keys that beat it (a
  `min-release-age-exclude[]` or a `pnpmfile=` in an npmrc, a
  `.pnpmfile.cjs` beside a workspace yaml, a `python=` in a pip config). A
  switch does not count where its value is the tool's own (asked in a clean
  environment, or the tool's documented default), or where the file it names
  is missing (a file missing from a root-owned sticky directory, such as the
  official ruby images' `/usr/local/bundle`, counts as missing; ZFU2e-10).
  A missing file is harmless only if the tool then still reads what it reads
  without the variable. npm and pnpm 10 read no other global npmrc, so verify
  asks them with the same variable and a path that leads nowhere, and grades
  that answer. A setting that is only in the usual global npmrc is then
  missing, and the row names the variable. It is not missing if the session has
  the variable of the login script for the same setting. In the same way pip gets the
  session's `XDG_CONFIG_DIRS` (on macOS `XDG_DATA_DIRS`) where no folder in it
  has a `pip.conf`: it can leave out `/etc/xdg/pip/pip.conf` (on macOS the
  file in `/Library/Application Support/pip`).
  - `NPM_CONFIG_WORKSPACE_DIR` and `npm_config_workspace_dir` (pnpm 10, 11
    and 12) and `PNPM_CONFIG_WORKSPACE_DIR` and `pnpm_config_workspace_dir`
    (11 and 12), exactly: pnpm reads the `pnpm-workspace.yaml` there and
    runs the `.pnpmfile.cjs` there. All pnpm rows.
  - `npm_config_userconfig`, `npm_config_globalconfig` and
    `npm_config_prefix`, by npm's rule, and `PREFIX` and `DESTDIR`, exactly
    (npm and pnpm 10 take the global prefix from `PREFIX`, else node's own
    under `DESTDIR`, and read `<prefix>/etc/npmrc`; ZFU2e-2): both npm rows,
    and pnpm 10's rows; not where the value is the tool's own, as `npm run`
    and `pnpm run` pass theirs to every script. The global config and the
    prefixes count while that npmrc may exist. pnpm 11 and 12 read none of
    them (MEASURED, x6-more.sh).
  - `YARN_RC_FILENAME`, in any case: both yarn gate rows (yarn reads project
    files of that name instead of `.yarnrc.yml`).
  - `UV_CONFIG_FILE`, and `UV_NO_CONFIG` set true: the three uv rows.
  - `PIP_CONFIG_FILE` (`/dev/null` reads no file; the file can also name
    another interpreter with `python=`, ZFU2e-6): both pip rows.
  - `POETRY_CONFIG_DIR`, unless it is Poetry's own directory: the Poetry row.
  - `COMPOSER_HOME`: every Composer gate row; `COMPOSER` (another
    `composer.json`): all but the config row.
  - `BUNDLE_USER_CONFIG` and `BUNDLE_USER_HOME`, unless they name
    `~/.bundle`; `BUNDLE_APP_CONFIG`, and `BUNDLE_GEMFILE` beside a
    `.bundle/config`, whose app config outranked the environment: the
    Bundler row.
  - `GOENV`, `off` too, unless it names go's own env file: every go row.
  - `BUN_OPTIONS` carrying `--config`/`-c`: both bun rows;
    `--minimum-release-age` or `--minimum-release-age-excludes`: the age row.
  - `COREPACK_ENV_FILE`, exactly, unless `0`: a Corepack shim takes
    `COREPACK_HOME` and its other `COREPACK_` settings from that file
    (Corepack 0.36.0; ZFU2e-3), so it counts where `COREPACK_HOME` does.
  - `XDG_CONFIG_HOME` and `CARGO_HOME` set to something that is not a clean
    absolute path (`~/.config`, a path with `..`): verify falls back to the
    default, while pnpm and the others take the value as it is, so every row
    of a tool whose file is under it (ZFU2e-5). A clean value is followed.

  Decision 59 also checks each covered tool's own variable family, read by
  its own name rule: `npm_config_` (npm, pnpm 10, Yarn Classic, bun),
  `pnpm_config_`, `YARN_`, `PIP_`, `UV_`, `POETRY_`, `COMPOSER`, `BUNDLE_`,
  `CARGO_`, `COREPACK_` (only with a Corepack shim) and `BUN_`. A name in a
  family whose tool was found, that verify neither judges (the redirect row,
  the switches above, the env layer's own names, the non-canonical row) nor
  has on its reviewed list, is reported on its own `WEAK` row, "env unreviewed
  tool variables", value omitted. A name goes on the list
  (`internal/verify/envfamily.go`, each with the tool version read) only
  where the tool's source shows it cannot change release age, install
  scripts, the registry, where settings or code are read from, or what code
  runs; some only at the tool's own value. For `npm_config_registry`,
  verify compares npm and pnpm 10 separately. A match for either leaves
  warnings in place for Bun, Yarn Classic and the pnpm 12 installer,
  whose registry values verify cannot confirm. pnpm 11 and modern Yarn
  use their own prefixes. The list holds every such name
  that the official node, python, ruby, php, rust and composer images, the
  devcontainer images, the GitHub runners, Corepack and `npm run`, `npx`,
  `pnpm run`, `yarn run` and `bun run` were measured to set (round
  2E-zshenv-followup2-6). What still shows there, and why:
  - inside `npx`: `npm_config_call` (the command npm exec runs) and
    `npm_config_yes` (it installs without asking);
  - inside Yarn Classic's `yarn run`: `npm_config_registry`
    (`registry.yarnpkg.com`, another registry address) and the empty
    `npm_config_ignore_scripts` (on the redirect row, and the npm and pnpm 10
    scripts rows, as before);
  - inside `pnpm run` of pnpm 10 (also through Corepack): npm's two rows are
    a `GAP`, as pnpm 10 passes its own rc as `npm_config_globalconfig` and an
    npm started there reads that file instead of npm's global npmrc;
  - on the official ruby images, run as a user other than root:
    `BUNDLE_APP_CONFIG` on the redirect row, which names it whatever its
    value. Its directory, `/usr/local/bundle`, is writable by every user, so
    anyone can put a `config` there that Bundler then reads. The Bundler
    rows themselves stay as they are while no such file exists;
  - any name a user exports in a family that is not on the list
    (`PIP_INDEX_URL`, `UV_INDEX_URL`, `PIP_NO_CACHE_DIR`, `POETRY_HOME`, ...):
    by design, until reviewed.

  Changes only where the tool works, as a `cd` does: `pnpm_config_dir` (pnpm
  11 installs into that directory and runs its pnpmfile), named on that row,
  and `BUN_OPTIONS=--cwd`, which the redirect row names whatever
  `BUN_OPTIONS` carries. Measured and still not read by the
  tool: `pnpm_config_userconfig`, `pnpm_config_globalconfig` (pnpm 10, 11,
  12) and `npm_config_npm_globalconfig` (pnpm 10 passes it to scripts and
  does not read it back).

  What verify's user-side checks are for (decision 62). They report on
  what a person or an agent brings in without meaning to run it: a cloned
  repository, a PR branch, a downloaded project or package, and the
  environment such content sets through other programs
  (`devcontainer.json`, `.vscode/settings.json`, a direnv `.envrc`,
  `mise.toml`'s `[env]`, an agent's project settings), and an agent steered
  by it; and they aim to be accurate on honest setups (version managers,
  Corepack, CI, old tools, dotfiles). They cannot defend against code that
  is already running on the machine, as the user or as root: such code can
  turn the protections off, or forge what verify reads, directly, so no row
  means anything against it. The root side is unchanged: root acts on
  nothing a user could have rigged.

  Session variables: the rule of 25 December 2026, on top of decisions
  63.1 and 69 (`internal/verify/envscope.go` and `envvouch.go`). When sch
  does not know a variable, it says so and lowers no grade. Only what can
  really change an install lowers one. The verifier judges known names and
  values first, and a known switch that turns a protection off is a `GAP`,
  as before. After that, a variable makes `OK` rows `WEAK` only if
  - a tool that was found here, or the runtime or version manager that it
    runs on, reads settings under that name or prefix: the `OK` rows of
    those tools. The inventory lists the readers of the known names. For
    the others the prefix decides: `PNPM_`, `RUSTUP_`, or `NODE_` for npm,
    pnpm, Yarn and bun, and `PYTHON` for pip, uv and Poetry. Python alone
    does not count as pip here. A name of one tool does not count for the
    others: `PNPM_WORKERS` leaves Go's rows as they are; or
  - it can make any program load other code, read other settings files or
    ask another server: every `OK` row. `wideEnv` in `envscope.go` lists
    these names, each with the way it works: `PATH`, `HOME` and
    `XDG_CONFIG_HOME`; the libraries that the dynamic loader is told to
    take (`LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `DYLD_*`,
    `GCONV_PATH`); the start files of shells (`BASH_ENV`, `ZDOTDIR`,
    `ENV` where it names a file, also one in the current folder), what an
    interactive shell runs or loads (`PROMPT_COMMAND`; `PS0`, `PS2` and
    `MAILPATH` with a command in them; `INPUTRC` and `FPATH` where not only
    root can write what they name), and `SHELLOPTS` where it makes `PS4`
    run; git's settings, repositories and programs
    (`GIT_CONFIG*`, `GIT_DIR`, `GIT_SSH_COMMAND`, `GIT_TEMPLATE_DIR`, ...),
    `GIT_SSL_NO_VERIFY`, and its test switches (`GIT_TEST_*`: one
    starts a program in every release of git); the programs and libraries
    that ssh starts and loads, among them `SHELL`, with which ssh runs a
    `ProxyCommand`, and Kerberos' settings (`KRB5_CONFIG`,
    `GSS_MECH_CONFIG`); a session bus address that starts a program
    (`unixexec:`); OpenSSL's settings;
    and `RES_OPTIONS` with `ndots`. A `SHELL` that is root's file or stands
    in `/etc/shells` lowers nothing. The proxies belong to the tools that
    read them; or
  - it does so in a program that only some tools start: the `OK` rows of
    those. `go build` and `go install` always run the C compiler for cgo, so
    `CC`, `CXX`, `COMPILER_PATH` and the like count for Go where they name a
    program that others than root can write, and `CGO_CFLAGS` and its
    kin where an option starts a program or loads a library (`-B`,
    `-fplugin`). `CC=clang` and `-I` do not count. Composer asks Mercurial
    about each folder where it is installed, and pip and Go can start it:
    `HGRCPATH`, and Python's names for Composer.

  Which certificate authorities a tool trusts lowers nothing, whatever name
  says it: `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`,
  `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, git's `GIT_SSL_CAINFO` and
  `GIT_SSL_CAPATH`, and the tools' own, such as `npm_config_cafile` and
  `PIP_CERT`. Companies set these for everybody, and they help only somebody
  who also stands between this machine and the registry (decision 61).
  Another env row names them. What switches the check of certificates off
  (`GIT_SSL_NO_VERIFY`, `NODE_TLS_REJECT_UNAUTHORIZED`) does lower rows.

  The details of those rows keep the tool's answer. The `env unvouched
  variables` row lists the names that no other warning has reported.
  Every other name stands in `env other variables`, `N/A BYDESIGN`, which
  changes neither coverage nor the exit status. Use `--verbose` or
  `--json` to see the full lists. Values are omitted.
  - Only named, because no way is known in which they change an install
    (MEASURED with the real tools: none started a program that these name,
    and the wait and the script block held): pagers, editors and `less`
    (`GIT_PAGER`, `LESSOPEN`), `perl`'s and Java's settings, memory
    allocators (`MALLOC_ARENA_MAX`), locales, terminals and time zones, the
    usual session bus, what `git` and the loader only log, and `CDPATH`, `IFS` and
    `HOSTALIASES`. For the tools other than Go, a compiler matters only
    where the settings let a package build itself; Cargo and Bundler always
    build, and their rows are never `OK`. `LOCALDOMAIN` alone is asked only
    for names that do not exist, unless `/etc/resolv.conf` has `ndots`, as in
    a Kubernetes pod: then a registry's name is looked for there first, and
    the registry's certificate is what still protects.
  - A name that nobody has looked at (`GIT_FUTURE`, `XDG_FUTURE`) stands
    there too: a new variable that does change an install goes unrecognised
    until it is on the list. `PS1` lowers nothing at any value, though bash
    runs a command in it: very many people export a prompt that shows git's
    branch.
  - An exported shell function is a variable that bash scripts take up.
    One lowers every tool's rows if a script calls its name: the shims of
    pyenv, rbenv, nodenv, goenv and asdf 0.15 are bash programs, the starters of
    pnpm 12 and of Yarn 1 and git-submodule are shell programs, and Composer and Bundler start
    small commands with `sh`, which is bash on some systems (MEASURED: they
    ran functions called `cd`, `exec`, `[`, `sed`, `grep`, `uname`). One
    called `npm` or `python3` lowers that tool's rows, since it is what the
    person's shell runs. One with the name of a version manager's own
    command, such as `nodenv-which`, says to its shims which program to run:
    it lowers the tools that come from those shims. goenv and asdf also call
    themselves by name. The function that a manager gives the person's shell
    (`nvm`, `pyenv`, `rbenv`, `nodenv`) is called by none of them and is only
    named; so are `which`, `module` and `pathappend`, which some systems give
    each login.
  - Shared names such as `HOME` and `PATH` require the exact spelling. npm
    and Yarn accept case variants of `http_proxy`, `https_proxy` and
    `proxy`. Volta pass-through settings preserve an empty value when set,
    since even an empty `VOLTA_BYPASS` selects by presence.
  - Go retains compact `GO` names, `GO_` names and extensions of known
    Go settings. Other namespaces such as `GOOGLE_CLOUD_PROJECT` and
    `GOLDEN_BUILD_ID` are informational unless another rule applies.
    Reviewed metadata includes `GOMAXPROCS`, `GOARCH`, `GOOS`, Git author
    and committer names and email, `GIT_PAGER`, `BASH_VERSION`,
    `PYTHONUNBUFFERED` and `XDG_SEAT_PATH`.
  - `NODE_DISABLE_COMPILE_CACHE` can only disable caching. For Git, a
    canonical decimal `GIT_CONFIG_COUNT` must match the complete set of
    zero-based `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n` pairs. Each
    key must be `advice.detachedHead`, `advice.statusHints` or
    [`core.quotePath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corequotePath),
    which controls how Git displays non-ASCII pathnames. Only literal
    `true` and `false` qualify. An unknown key, extra field or incomplete
    group leaves the whole group unvouched. The report omits Git keys
    and values.
  - `XDG_BIN_HOME` can select [where uv installs executables](https://docs.astral.sh/uv/reference/storage/#executable-directory).
    The verifier checks `PATH` and the tools it finds there. It does not
    lower grades solely because the session sets `XDG_BIN_HOME` or one
    of the eight [desktop folder names](https://manpages.debian.org/trixie/xdg-user-dirs/user-dirs.dirs.5.en.html)
    such as `XDG_DESKTOP_DIR`. It still follows Composer's choice of
    configuration directory and checks configuration, cache and data
    locations.
  - On Linux the usual `XDG_RUNTIME_DIR` is a private directory under
    `/run/user`. The verifier checks the path without following symlinks.
    The user must own the directory, group and other permission bits must
    be clear, and the immediate parent must be owned by root with no group
    or other write access. Otherwise the name is listed; no grade is lower,
    since npm and Go read no configuration from that directory.
  - The vouched list has 320 entries covering 299 names, 12 prefixes and
    9 name rules. Of these, 30 are conditional. Nothing names a variable on
    it at a value that it takes. The list covers
    the login's and the shell's own names, the terminal's, the desktop session's, systemd's,
    macOS's and ssh's; tmux's, screen's, and those of the kitty, Alacritty,
    Ghostty, Konsole, WezTerm, JetBrains and Windows terminals, of the
    starship prompt and of WSL; the GitHub
    runner's job metadata and its other SDKs' names (Android, Java, .NET,
    Haskell, Swift, ...), and GitLab's, Jenkins', CircleCI's and Buildkite's
    predefined variables; the official images' records (`NODE_VERSION`,
    `PYTHON_SHA256`, `GPG_KEY`, `PHP_*`, ...); VS Code's terminal names;
    Claude Code's command environment (`CLAUDECODE`, `CLAUDE_CODE_*`,
    `CLAUDE_CONFIG_DIR`, `CLAUDE_PID`, `CLAUDE_EFFORT`, `AI_AGENT`, and
    `NoDefaultCurrentDirectoryInExePath`, which only Windows reads); `GIT_EDITOR`
    (git runs it only to edit a message no covered tool leaves out);
    `AWS_PROFILE`, `AWS_REGION`, `KUBECONFIG`, `DOCKER_HOST`, `SDKMAN_*`,
    `HISTFILE` and `LESSHISTFILE`; GNOME's `IM_CONFIG_CHECK_ENV` and
    `SSH_AGENT_LAUNCHER`; the version managers' shell state
    (`PYENV_SHELL`, `MISE_SHELL`, `NVM_DIR`, `DIRENV_DIR`, ...); and
    `NO_PROXY`, which can only exempt hosts from a proxy (the proxy names
    themselves stay named). Some only at values that
    cannot load code or pick a file: `TZ` a zone name, not a path, `LANG`
    and `LC_*` without `/`, `LESS` short options only and none that names a
    file (no `k`, `o`, `O`, `t`, `T` or `--`), `LESSOPEN` and `LESSCLOSE` a
    root-owned `lesspipe` given `%s` and nothing else, `SHELL` a root-owned
    login shell that `/etc/shells` lists, `GIT_ASKPASS` VS Code's own helper
    or a root-owned ssh-askpass (below), `ZDOTDIR` the home,
    `XDG_CONFIG_HOME` its default, `TMPDIR`, `TMP` and `TEMP` `/tmp`,
    macOS's per-login directory, or one only the user and root can write
    (pam_tmpdir's `/tmp/user/<uid>`), `XDG_RUNTIME_DIR` the same,
    `DBUS_SESSION_BUS_ADDRESS` unix sockets only (`unix:path=`,
    `unix:abstract=`; another transport can start a program),
    `PKG_CONFIG_PATH` absolute entries outside a project directory
    (pkg-config alone reads it, inside a native build a gate already let
    run), `PATH` where decisions 66 and 67 find the shell runs the copies verify
    asks, and `GITHUB_API_URL` and `GITHUB_SERVER_URL` GitHub's own.
    A custom API URL affects Bun. A custom server URL affects Bun and
    pnpm. The inventory uses the same spelling rules as each setting
    parser, so lowercase `gosumdb` remains informational. Python's
    interactive-only `PYTHONSTARTUP` is vouched for these noninteractive
    checks. `PYTHONPATH` still gets a warning.
  - The askpass helper (review EVV1-3). git runs `GIT_ASKPASS` for a
    password, so it is vouched only where it is VS Code's own
    `extensions/git/dist/askpass.sh` or `askpass-empty.sh`, its text VS
    Code's byte for byte (MEASURED: VS Code 1.150.0's .deb and
    server-linux-x64 ship the same `askpass.sh`, sha256 93817f42...), in an
    install only root can have written (Linux: the .deb, .rpm, snap), or
    in a macOS app bundle or a VS Code Server (`~/.vscode-server/bin/<commit>`,
    `~/.vscode-server/cli/servers/Stable-<commit>/server`, or Dev Containers'
    shared copy under `/vscode`) that only the user and root can write, and
    not in a project directory; or where it is a root-owned
    `ssh-askpass`, `x11-ssh-askpass`, `gnome-ssh-askpass`, `ksshaskpass`,
    `lxqt-openssh-askpass` or `ssh-askpass-fullscreen`, so named after its
    links. Never a shell or an interpreter. That helper runs
    `"$VSCODE_GIT_ASKPASS_NODE" "$VSCODE_GIT_ASKPASS_MAIN"
    $VSCODE_GIT_ASKPASS_EXTRA_ARGS $*`, so those are vouched only at that
    same install's own `node` (the server's) or editor executable, and its
    `askpass-main.js`, and `_EXTRA_ARGS` either empty or the legacy
    `--ms-enable-electron-run-as-node` flag. A repository's
    settings cannot name another program there: the text is pinned, and
    the files beside it are the install's own. A version manager's selector that verify followed, and its
    root variable where it names the shim's own root, are vouched too:
    verify passed them into its run of the shim. Not on it, whatever the value:
    `LD_LIBRARY_PATH` (setup-python sets it on Linux), `PROMPT_COMMAND`,
    `BASH_ENV` (CircleCI sets it; every non-interactive bash sources the
    file it names, the version managers' shims included), and every
    name a tool's inventory classes as a switch, redirect, hook or selector.
  - Adding a name. Show, in the source of each covered tool that reads it
    (its inventory entry) and of node, python, ruby, git and sh, that it
    cannot change a gate, where settings, packages or code come from, or
    what runs. Then add one entry to `vouchedEnv` with a one-line reason
    and that source. Use a prefix only where every name under it that a
    tool's inventory lists is harmless (CI job metadata, say). `TestD631_VouchedAgreesWithInventory` fails if a tool's inventory
    says a vouched name can change a gate, or if a vouched name is a
    selector, a switch or on the redirect list. A name that one of verify's
    own rules judges (an `npm_config_` key on the reviewed list, a location
    at the tool's own value) needs no entry.
  - What "unvouched" means for the person reading it: verify cannot say
    the gate holds in this session, because the session sets something that
    can change what the tool does. The tool's own answer is still shown. If the variable
    is yours and you know what it does, the row is as good as `OK`; if it
    came with a repository (a direnv `.envrc`, a `devcontainer.json`, a
    `mise.toml`), find out what sets it before you install anything there.
    `sch verify` fails on `WEAK` only with `--strict`; `sch apply`, with
    `--agent-host` or without, does not run verify, so nothing here can
    fail an apply.
  - Measurements before Decision 69 (rounds 2 and 3 of this list,
    review EVV1-5: 84 container sessions, as a new user and, for the Dev
    Containers and node images, as the image's own user too, and 10 on
    GitHub's ubuntu-24.04 and macos-15 runners). No `OK` gate row changes
    in a plain login, a command run over ssh or by `bash -c` with no
    `SHLVL` set (bash gives it `SHLVL=0`), a command Claude Code runs,
    tmux, screen, the kitty, Alacritty, Ghostty, Konsole and WezTerm
    terminals with starship, an Ubuntu GNOME desktop session, a JetBrains
    terminal, WSL, a GitLab, Jenkins or
    Buildkite job, VS Code installed from the .deb, over Remote-SSH or in a
    Dev Container (its askpass helper, above), pam_tmpdir, a moved
    `XDG_CACHE_HOME`, nix home-manager, a venv, conda, pyenv, nodenv, asdf,
    mise and volta shims (a selector naming an installed release is
    followed, and the selectors row is `OK`), the official python, ruby,
    php and composer images, or the golang image with `GOPATH` empty.
    These were `WEAK` in those measurements, naming the variable: CircleCI's `BASH_ENV`;
    setup-python's `LD_LIBRARY_PATH` on Linux runners, because it loads
    libraries into every program from the runner's tool cache, which any
    local account can write (mode 0777); setup-node's `NODE_AUTH_TOKEN`;
    pnpm/action-setup's `PNPM_HOME`, which the redirect row names; the
    golang image's `GOPATH=/go`, a world-writable module cache; Codespaces'
    own names; Flatpak VS Code, nix-shell and mise's own settings, each of
    which changes where settings or tools come from. No session has a
    decision 66 row: decision 67 has verify ask the copy the shell runs
    wherever other accounts could write it, so the node images' yarn (its
    files keep the archive's owner, uid 503), the Dev Containers images'
    npm-global, Go and Cargo directories (group-writable, or mode 0777),
    the rust image's `/usr/local/cargo/bin` (0777), the runners' tool
    cache (0777), Homebrew's prefix on macOS (writable by the admin group)
    and pnpm/action-setup's `~/setup-pnpm/node_modules/.bin` are checked
    like any other copy. What they show is the tool's own state, `GAP`
    where it is: Yarn 1.22 Classic (no age gate) in the node and Dev
    Containers JavaScript images; pnpm 12.21.0 there, which does not report
    `blockExoticSubdeps`; Cargo's cooldown in the rust images, whose
    `CARGO_HOME` is outside HOME, so `--home-only` does not write it. On the
    runners `sch apply` now writes Maven's, Gradle's and NuGet's files for
    the copies there (decision 68: Ubuntu's `mvn`, `gradle`, `dotnet` and
    `java` lead into mode 0777 directories, macOS has Maven and Gradle in
    Homebrew's prefix and `dotnet` under `~/.dotnet`), so their rows are
    `WEAK` file-presence rows, as for any host, not `GAP`.
  - The threat model is decision 62's, unchanged. The list bounds what an
    honest session, or the environment a repository's settings bring in,
    can do unseen; it is no defence against code already running.

  Planned, not done (decision 63, each its own branch, in this order):
  2. the keys of the settings files in HOME and the files verify follows,
     each classified (gate, risky, harmless, unknown), pnpm 11's
     `global/v11/pnpm-workspace.yaml` included;
  3. a repo check: the same key lists for a project's own files and
     version files, and the env-setting files judged against the vouched
     list (detection only).

  Decision 60 (review 2E-zshenv-followup2-6) lists the variables each
  covered tool reads, as read in its source at these versions (npm 10.9.9
  and 11.21.3, pnpm 10.34.10, 11.29.1 and 12.29.0, Yarn 1.22.22 and 4.19.0,
  Corepack 0.36.0, bun 1.4.5, pip 24.3.1 to 26.3.1, uv 0.13.15, Poetry
  2.5.3, go 1.25.14, cargo 1.100.1, rustup 1.29.3, cargo-cooldown 0.4.2,
  Bundler 4.1.2, RubyGems 3.4.20 and 3.6.9, Composer 2.11.4; and, for
  their selectors, pyenv 2.9.0, nodenv 1.6.2, rbenv 1.3.2, asdf 0.20.2,
  mise 2026.12.7 and volta 2.0.2), the path and cache libraries they bundle
  included, in `internal/verify/envinventory_list.go`: one entry per name
  or name rule (`npm_config_<key>`), or per kind of `${NAME}` reference a
  file makes, with the source it was read in and the reason for its class
  (reviewed, switch, redirect, hook, selector, family, irrelevant,
  followed, file reference; `envinventory.go`). It is a reading, not a
  proof that no name is missing: review 7 found three it lacked
  (`NODE_COMPILE_CACHE` and the temporary directory for npm,
  `PYTHONWARNINGS`, a cargo test hook), added in round 8, and round 63.1
  added yarn's `NODE_COMPILE_CACHE`. Decision 69 checks unknown names
  against the setting prefixes above. `TestD60_InventoryAgrees` sets each entry, none skipped (a name rule
  as an example name), against a stub of its tool at each version it
  names, and checks that verify does what its class says (a harmless
  entry not on the vouched list may be named as unvouched, nothing else).
  `TestD631_InventoryListsWhatTheCodeActsOn` checks that each name the code
  acts on, by its lists or by its rules, is in the inventory of each tool
  and version it acts for, under that name (ZFU2h-3). What it changed:
  - A location variable is a redirect for the tools that read it, and only
    for them. verify works out the directory as the tool does, with no code
    run: where it is the one verify reads, nothing is flagged; otherwise
    that tool's gate rows are `GAP`, and the variable is named, value
    omitted. An XDG variable set to its own default under the home
    (`~/.cache`, `~/.local/share`, `~/.local/state`, `~/.config`) is not
    flagged. That is not because it is the directory verify reads: on
    macOS `XDG_CACHE_HOME=~/.cache` moves pnpm and pip off
    `~/Library/Caches`, and `XDG_DATA_HOME=~/.local/share` moves yarn 4 off
    `~/.yarn/berry` everywhere. It is because either directory is the
    user's own, and what the user's own files hold is decision 63.2's
    (ZFU2g-10).
    - Corepack uses `COREPACK_HOME` directly. Otherwise it appends
      `node/corepack` to the first of `XDG_CACHE_HOME`, `LOCALAPPDATA`
      (also on Linux and macOS) or `~/.cache`. An empty value counts.
      For user checks, verify passes the resolved cache to the shim if
      the directory exists, passes the directory checks and is outside
      projects. An unusable selection disables the cache for the check.
      Network access through Corepack, automatic pinning, download prompts
      and loading its environment file are disabled for these queries.
      A non-default cache still leaves the affected npm, yarn or pnpm
      shim rows at `GAP` (decision 58), unless only root can write that
      tool's releases there. There is no separate lookup for
      a standalone npx executable. Finding a release in the cache does
      not establish that its settings hold. A node-gyp under a redirected
      cache is outside the tool's own files (ZFU2f-1, -2, -6).
    - Metadata caches: a forged entry answered the age gate in npm's cache
      (`npm_config_cache`), pnpm's (`npm_config_cache_dir` in 10,
      `pnpm_config_cache_dir` in 11 and 12, and `XDG_CACHE_HOME`) and yarn
      4's global folder (`YARN_GLOBAL_FOLDER`, `XDG_DATA_HOME`) (MEASURED,
      x7-cache.sh; ZFU2f-4). Yarn 4 keeps only archives in its
      `YARN_CACHE_FOLDER`. pnpm 11 and 12 keep metadata as JSON lines under
      `<cache>/v12/metadata`. Not measured: `XDG_CACHE_HOME` for pip
      (Linux; an absolute one on macOS with pip 26.3.1), uv (absolute
      only), Poetry, bun (`.bun/install/cache`, after `BUN_INSTALL`) and
      Composer (Linux, where neither `COMPOSER_CACHE_DIR` nor
      `COMPOSER_HOME` is set). Decision 64 makes these `WEAK`, named on
      the redirect row, not `GAP`, until a gate-off is measured (ZFU2g-11).
    - pnpm 12 takes the settings of `-g` commands from its home
      (`PNPM_HOME`, else `XDG_DATA_HOME/pnpm`), and reads its state
      directory (an absolute `XDG_STATE_HOME`) and `PNPM_CONFIG_HOME`:
      `GAP`. pnpm 10 and 11 keep their global packages and bins in the
      home too, and pnpm 11 reads `global/v11/pnpm-workspace.yaml` there
      for `-g` commands, all its keys (review 7 MEASURED one turning both
      gates off and running a pnpmfile: ZFU2g-3). A home other than the
      one HOME gives is `WEAK`, named on the redirect row (decision 64);
      reading that file's keys is decision 63.2. `pnpm setup` and
      pnpm/action-setup set `PNPM_HOME`.
    - `XDG_CONFIG_DIRS` counts for pip and uv only, and only where a listed
      directory other than verify's own holds `pip/pip.conf` or
      `uv/uv.toml`: an Ubuntu desktop's `/etc/xdg/xdg-ubuntu:/etc/xdg` does
      not count by itself (ZFU2f-3). No JavaScript tool reads it. pip
      26.3.1 on macOS also reads `XDG_DATA_HOME` and `XDG_DATA_DIRS`: its
      user config is `<XDG_DATA_HOME>/pip` where that directory exists,
      else `~/.config/pip`. verify gives `XDG_DATA_HOME` to pip's query, so
      the row is about the file that this pip reads (ZFU2g-5). Each entry is taken as pip's platformdirs takes it
      (ZFU2g-4): pip 26.3.1's (4.12.4) strips it as Python's `str.strip()`
      does and drops a relative or empty one; pip 25.3's and 24.3.1's use
      each as it is once the whole value is not blank. uv drops empty
      entries only.
  - Switches the reading found, each `GAP` on its rows. Where the value
    itself turns the gate off, the row says so ("that setting turns the
    gate off (decision 60)"); where it picks other code, a file or a
    directory, it says verify cannot confirm what is there:
    - go: `GOROOT` other than go's own (its `go.env` set `GONOSUMDB=*`),
      `GOFLAGS` with `-modfile` (a forged `go.sum` let a forged module run;
      both MEASURED), `GOWORK` naming a file, and `GO111MODULE=off` (GOPATH
      mode, no checksum database), from the session or go's env file.
      Other `GOFLAGS` words (`-toolexec`, `-overlay`) are named.
      `GONOSUMCHECK` does not exist.
    - cargo: a minimum publish age shorter than the window
      (`CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE`, a registry's own),
      `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow`, and the two test
      hooks cargo reads in release builds (the time it takes as now,
      another crates.io index).
    - For uv, `UV_NO_SYSTEM_CONFIG` can remove a protection supplied
      only by the system file. Either `unsafe-first-match` or
      `unsafe-best-match` in `UV_INDEX_STRATEGY` gives a GAP. Only
      `first-index` is recognized as protective. Other spellings remain
      unconfirmed and cannot clear a file warning. Also check
      `UV_FIND_LINKS` (no exclude-newer filter there, MEASURED) and
      `UV_INTERNAL__TEST_CURRENT_TIMESTAMP`. For pip, check
      `PIP_FIND_LINKS` for the same reason (ZFU2g-7).
    - cargo: a `CARGO_SOURCE_<NAME>_` key (source replacement, crates.io
      included) and the local-registry overlay
      `__CARGO_TEST_DEPENDENCY_CONFUSION_VULNERABILITY_DO_NOT_USE_THIS`
      (ZFU2g-8).
    - go: `GOENV` other than go's own default for the platform (on macOS
      `~/Library/Application Support/go/env`, ZFU2g-5); `GOFLAGS` is split
      as go splits it, quotes included.
    - pnpm 11 and 12: `PNPM_AUTO_APPROVE_BUILDS_FOR_TESTS` (approves and
      runs every pending build, in CI too).
    - Bundler: `BUNDLE_IGNORE_CONFIG`, `BUNDLE_VERSION` other than `system`
      and `GEM_REQUIREMENT_BUNDLER` (another Bundler; 2.x has no cooldown),
      and `BUNDLE_CONFIG` other than `~/.bundle/config`. `BUNDLE_COOLDOWN`
      counts only as a whole number of days, as Bundler 4.1.2 reads it.
  - Named on the redirect row, as hooks (decision 57): the trust-store
    variables (`NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`,
    `NODE_USE_SYSTEM_CA`, `SSL_CERT_FILE`, `SSL_CERT_DIR`,
    `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`,
    `GIT_SSL_CAPATH`, `GIT_PROXY_SSL_CAINFO`, `OPENSSL_CONF`,
    `_PIP_STANDALONE_CERT`); `GOCACHEPROG`, `GOAUTH`; `BUNDLER_SETUP`,
    `BUNDLER_ORIG_*`, `RUBYGEMS_GEMDEPS`, `GEMRC`, `DEBIAN_RUBY_STANDALONE`;
    `PHP_BINARY`, `COMPOSER_ORIGINAL_INIS`; `PYTHONPYCACHEPREFIX`,
    `PYTHONPLATLIBDIR`, `PYTHON_KEYRING_BACKEND`,
    `VIRTUALENV_OVERRIDE_APP_DATA`, `VIRTUALENV_CONFIG_FILE`; `RUSTC`,
    `RUSTC_WORKSPACE_WRAPPER`, `RUSTUP_OVERRIDE_UNIX_FALLBACK_SETTINGS`;
    and, where cargo is found, cargo's own hooks (`__CARGO_FIX_PLZ`,
    `__CARGO_TEST_ROOT`, ...), `RUSTC_BOOTSTRAP` and cargo-cooldown's
    `COOLDOWN_` settings. `RUSTUP_HOME` and `GEMRC` stay here (`WEAK`), as
    the code had them; decision 60's text said `GAP` (decision 64).
  - Named on the redirect row since decision 64 (round 8), `WEAK`, so that
    no name that can change what runs or what is installed goes unreported:
    - node's compile cache, `NODE_COMPILE_CACHE`, and the temporary
      directory under which node keeps it by default (the first non-empty
      of `TMPDIR`, `TMP` and `TEMP`, other than `/tmp` or macOS's per-user
      one), where npm, yarn, a pnpm before 12 or a Corepack shim is found;
    - go's module and build caches other than go's default (`GOMODCACHE`,
      `GOPATH`, `GOCACHE`, and on Linux `XDG_CACHE_HOME`): go checks a
      module against `go.sum` when it downloads it, not when it reads the
      cache. The golang images' `GOPATH=/go` is named;
    - pnpm 10's and 11's home (above); uv's and Poetry's data directories
      (their tools and the Pythons they installed); the Python that
      `VIRTUAL_ENV` or `CONDA_PREFIX` picks for uv and Poetry, unless the
      `python3` found is in its `bin` (an activated environment), and
      `PYENV_ROOT`, `ASDF_DATA_DIR` and `RYE_PY_ROOT` other than their
      default for Poetry; `GEM_HOME` and `GEM_PATH` (the ruby images set
      `GEM_HOME`) and `DEBIAN_DISABLE_RUBYGEMS_INTEGRATION`. RubyGems starts
      the newest Bundler that it finds in these folders, so verify asks
      `bundle` with both, without a project's folders; where such a folder
      holds a Bundler, the rows are `GAP` (decision 66);
    - `PYTHONWARNINGS` (a filter imports the module its category names),
      macOS's `PYTHONEXECUTABLE` and `__PYVENV_LAUNCHER__`, every
      `VIRTUALENV_` option where Poetry is found, a `GEM_REQUIREMENT_`
      where `bundle` is, a `<PACKAGE>_PREBUILD` where pnpm is (pnpm 11
      bundles node-gyp-build), pnpm 11's and 12's remote side-effects cache
      settings, and nonempty proxy variables except `no_proxy` (decision 61).
    Most names count only when verify finds a tool that reads them.
    Proxy settings also trigger a separate WEAK redirect warning, even
    when no tool found reads that spelling. With Go alone, `Http_Proxy`
    can leave both Go checks OK and still make `--strict` exit 1.
  - The "env version-manager selectors" row: a version manager's
    selectors, set while a tool verify found is that manager's shim (on
    PATH, the file it resolves to, or the interpreter named by an
    `/usr/bin/env` shebang). If a shim selects `system`, verify also
    checks the next tool on PATH. For example, goenv can hand off to an
    asdf shim that uses `ASDF_GOLANG_VERSION` to pick Go. In the other
    direction, a `python system` line in the home `.tool-versions` file
    does not change an installed Go selection under asdf or mise.
    The check for possible copies on PATH still covers every `system` entry.
    The report lists which selectors the verifier included in each
    tool's query environment and which it omitted. An attempted query
    alone cannot confirm that the tool started. A file-only check can
    find a shim without querying it. With a selector set, the row then
    shows `WEAK` and names the unqueried shim separately.
    The common query environment for mise includes a clean absolute
    `XDG_CONFIG_HOME`. Its effect on release selection is unconfirmed,
    so a nondefault path still gives a `WEAK` selector row.
    Explicitly naming asdf's default `~/.asdfrc` file leaves the same
    check in place. Review 7 MEASURED `NODENV_VERSION`
    running npm 11.9.0 and `PYENV_VERSION` pip 24.3.1, both without the age
    gate, while verify said OK (ZFU2g-1). Decision 63.1 follows the
    selectors that only pick an installed release: verify passes them into
    its own clean run of the shim, so it asks the release that runs, and
    the row is `OK`, naming what it followed. These are `PYENV_VERSION`,
    `NODENV_VERSION`, `RBENV_VERSION` and `GOENV_VERSION` (pyenv and goenv:
    several, `:`-separated; `system`, the tool next on PATH, too), and
    `ASDF_<TOOL>_VERSION`, `MISE_<TOOL>_VERSION` and `PROTO_<TOOL>_VERSION`,
    each only where every release it names is a plain name (no `/`, `..` or
    `path:`) installed under the shim's own root; the root variable where
    it names that root; and volta's `VOLTA_BYPASS`, `VOLTA_FEATURE_PNPM`
    and `VOLTA_UNSAFE_GLOBAL`, as they are. Following one runs only a
    release the user installed, as the user; it never downloads one. A
    selector that loads code or names a file (`<M>_HOOK_PATH`, `<M>_DIR`,
    asdf's version-file names and `ASDF_CONFIG_FILE`, `GOENV_RC_FILE`, every
    other `MISE_`, `PROTO_` and `GOENV_` setting, mise's `__MISE_` activate
    state, volta's `_VOLTA_TOOL_RECURSION`), a release not installed, and a
    root or data directory other than the shim's own, are not followed:
    named on that row, `WEAK`, value omitted, and that tool's gate rows are
    `WEAK`. A shim is told by where it is (the root variable's or the
    default home's shim directory, or one under a directory named as the
    home) or by what it is, wherever it is (ZFU2h-1): a pyenv, nodenv,
    rbenv or goenv shim exports its own root, an asdf shim runs `asdf
    exec`, a mise or volta shim is a link to the manager's program. A
    project's own version file (`.python-version`, `.tool-versions`) is
    decision 63.3.
  - Named only, by design: a tool's own cache variable (`PIP_CACHE_DIR`,
    `UV_CACHE_DIR`, `POETRY_CACHE_DIR`, `COMPOSER_CACHE_DIR`,
    `BUN_INSTALL_CACHE_DIR`, `BUNDLE_USER_CACHE`): not measured, and
    setup-uv sets `UV_CACHE_DIR` on every GitHub job that uses it. The same
    for Corepack's own switches (`COREPACK_ENABLE_STRICT`,
    `COREPACK_INTEGRITY_KEYS`, ...) and the npm and pnpm build-approval
    names (`npm_config_dangerously_allow_all_scripts`,
    `pnpm_config_allow_builds`, ...), with which no script ran while the
    gate was on (MEASURED, x7-sw.sh). Without sch's block (decision 83), the
    two names that allow all scripts are a `GAP`. `COREPACK_ROOT` stays on the reviewed
    list: set by hand, pnpm stops switching releases, and yarn 4 runs it
    inside scripts only.
  - Decision 69 also covers build and Git settings. Shared names such
    as `CC` and `CXX` can affect every tool. Git settings follow the
    exceptions for reviewed names and complete display groups above.
    The exact name `no_proxy` is reviewed in any ASCII case, including
    `NO_PROXY` and `No_Proxy`.
  - The layer's own names count as reviewed only where the propagation row
    compared their values (ZFU2f-10).
  - Still deferred, to decision 63.2: keys that choose code
    inside the user files verify reads, or the files it follows a clean
    `XDG_CONFIG_HOME` to: pip's `python=`, pnpm's `pnpmfile` and
    `global-pnpmfile`. verify reads those files but does not judge those
    keys, and asking the tool there runs that code (ZFU2f-8). A file row
    names the path it read, a followed `XDG_CONFIG_HOME` inside it; only
    the variable rows omit values (ZFU2f-9).
- **`sch remove`** (`[--dry-run] [--home-only] [--forget=<path>]...`) reverts
  recorded hardening changes strictly from root's and your own record, in
  reverse order. Its rule, the same in both halves, is simple: it restores or
  deletes a file only when the file is exactly what `sch` last wrote and any
  0600 copy it would put back matches its recorded SHA-256. Then it restores
  the copy (and deletes it), strips `sch`'s intact block from an `npmrc` or
  `/etc/environment` (any lines you added stay), or unlinks a file `sch`
  made. A file that already held exactly `sch`'s content before `sch` wrote
  it stays, with the narrower mode or group apply replaced put back where
  that is safe, never another owner. A copy of an `npmrc` that `sch` had made
  or merged into before your edit holds `sch`'s block from that apply; it
  goes back without that block (P2C3-1).

  Anything else is refused, and remove changes nothing for that file: it was
  changed after `sch` wrote it, it is missing, its copy does not match or
  does not hold `sch`'s block intact (P2D1-2, P2D1-3), a later apply copied
  an edit of it aside (XR1-4), its entry does not say what was there before
  `sch` (XR1-3), the record cannot vouch for its hash, or it has an ACL a
  restore would not keep. The refusal says why, and names every copy `sch`
  made of the file, with its full path and whether it is still there.
  **There is one way out of every refusal of a file:** make the file what you
  want by hand (one of the copies, say, or delete it), then run
  `sch remove --forget=<path>`. Remove handles that path as usual, and when
  it is refused again, that drops the path from `sch`'s record and touches
  no file, neither the file nor any copy; the copies stay until you delete
  them, and they may hold a token. The rest of the remove runs as usual.
  A refusal that only the real step meets counts the same (CLN1-2): a file
  bind-mounted over (EBUSY), an immutable file, a read-only file system.
  `--forget` is that way out only: a file remove can handle is handled as a
  remove without `--forget` would, and the report says `--forget` was not
  needed (P2D2-2), so it never drops a file remove can handle. It drops a
  file that still holds exactly what `sch` last wrote only when the real
  step is refused (such a file bind-mounted, say), and then the line says
  so and names each copy `sch` made, by path (POL1-4): `sch`'s content stays
  in place with no record naming it, a later apply records it as there
  before `sch`, and remove then leaves it. So make the file what you want
  first, as the way out says. In your own half, `sch` writes a file it
  cannot rename onto in place (decision 5), after a 0600 copy of it as it
  was; when that write fails part way, the step is refused ("may be
  incomplete", with the copy's path, which is kept: 2dpol2-1), and
  `--forget` does not drop that entry in the same run, because the step
  changed the file: the next remove sees the change, and `--forget` then
  drops it. A dry run cannot foresee a refusal only the real step meets, so with
  `--forget` it says what remove would do and that the path is dropped
  instead only if that step is refused when it runs. A `--forget` path in
  neither record is refused, and where a record was not read
  (`--home-only`, or a root half that failed) the refusal says which
  (P2D2-3). The path in the way out, and the path of each copy a refusal
  names, is one shell word: bare, single-quoted, or in `$'...'` when it
  holds a byte outside printable ASCII (bash, zsh and ksh read that form;
  dash and fish do not), so the way out can be pasted as printed (P2D2-6).
  A path inside the reason (what remove found) is not: it is in Go's
  quoting, and a reason that is not printable ASCII is quoted whole
  (CLN1-5).

  A refusal of apply that has to do with the record ends in the same way
  out: a recorded file that is gone or holds other settings of `sch`, or
  whose copy from before `sch` is gone. Apply takes a file as it finds it
  once the record no longer names it. `--forget` cannot help with a record
  that cannot be parsed, because then nothing says what `sch` wrote: put a
  good copy of the record back, or put your own settings files back from
  the copies beside them, delete the files that only `sch` wrote, move the
  record away, and apply again.

  Remove removes empty directories created by `sch`, and removes
  `record.json` (plus `record-private.json`, `.lock` and the empty record
  directory for root) when nothing is left in it. It skips `sudo` when root
  has no record, and refuses under `sudo`/`doas`/`pkexec`.
- **`sch root-remove`** (`[--dry-run] [--forget=<path>]...`) is the zero-exec
  root removal half invoked by `sch remove` via `sudo -- <sch> root-remove`.
  It changes to `/`, checks `selfExe()` trust, reads zero caller env/cwd, and
  touches only paths on the root allowlist listed in root's trusted record.
  A `--forget` path not in root's record is passed over (`sch remove` refuses
  it if your record does not have it either), and one remove would not
  refuse is refused. `--forget` and `--dry-run` come on the command line,
  not on stdin as `root-apply`'s options do (decision 7): `sudo` logs them, a
  sudoers rule can allow or forbid them, and root opens no file by them; a
  forget only drops the entry of a file remove refuses (P2D2-4).
- **`sch preflight`** runs both halves as a dry run, and `sch` writes nothing.
  Its summary counts a step only root can check (`unchecked`, a
  `/etc/zshenv` you may not read); with the env layer asked for
  (`--env-layer`, or a variable only the env layer exports) it then exits 1,
  since `sch apply` refuses the whole run if root does not take that file,
  and says `sch apply --dry-run` asks root (ZFU1-1).
  Preflight queries installed tools as the ordinary user from `/` with a
  filtered environment that includes `PYTHONDONTWRITEBYTECODE=1`.
  Composer gets a [file identity check](query-checks.md) without
  executing it. Other queried programs still run with the user's
  permissions. During preflight and apply,
  discovery skips executables inside a project directory, including
  links into a checkout. It can use an installed copy elsewhere.
  Verification checks the copy selected by the session and reports a
  gap if that copy is in a project directory.
- Under a supported tool's name, a private copy of `sch` dispatches to
  [that tool's wrapper](wrappers.md). An invalid invocation, an unsupported
  reserved name such as `pip` or a failed trust check exits 126, and a tool that is
  not installed 127. Only
  `sch`, `sch-*`, `sch_*` and `sch.*` can reach the main CLI.

## Packages

| Package | What it does |
|---|---|
| `internal/trust` | The one trust rule, walked on descriptors from `/`: every component root's (or, for a user, the user's) and not writable by group or others; links judged by owner and read through their own descriptor (macOS 13+ via `freadlink`); `..` never above the root. A user's private group may be group-writable. On Linux this exception requires a readable access ACL check and no extended access ACL. For its own per-user files as the caller (`RootCaller`), root in a Linux user namespace accepts a group-writable directory whose group is outside the namespace's id map (see below); `root-apply` and every executable keep the plain rule. `OpenExec` and `ResolveExec` (for execute-only binaries such as `/usr/bin/sudo`) also refuse a file that is not executable or sits on a nosuid (user) mount. On macOS, an ACL that permits anyone to write is refused whoever runs `sch`: the ACL is read with `fgetattrlist(2)`, which answers any account that may stat the file, and the user half opens an execute-only binary such as `sudo` with `O_EXEC` to judge it (macOS 13 and later; before 13 it refuses such a binary, see Known limits). |
| `internal/sys` | The system calls of the other packages. On Linux and macOS each one is the call of the same name. On Windows it is made of handles, owners and access lists, and paths are written `/C/Users/ann` (see [sch on Windows](windows.md)). |
| `internal/winvars` | The variables of an account in the registry of Windows, as bytes with their type. Linux and macOS have none |
| `internal/safefs` | Changes inside trusted directory handles only: create or replace by a 0600 temporary file and `renameat2(RENAME_NOREPLACE)` (macOS `renameatx_np`), move-aside, a 0600 copy beside the original, a directory maker that never follows a link, the hard-link rule, a sweep of leftover temporary files, and (for the user's own files only) an in-place fallback where a rename is impossible. |
| `internal/proc` | The only way root starts a child: a just-judged native binary (executed through its descriptor on Linux), fixed environment, `/`, stdin `/dev/null`, a new session, a parent-death signal, a timeout. `main` first marks every inherited descriptor close-on-exec, except where it becomes the one program the person asked for (a wrapper, `sch exec`; never root). |
| `internal/root` | The root half: `Options`, the allowlist, the template, facts, the record, and the executor. |
| `internal/plan` | The user half: the plan of a user's own files and its executor. |
| `internal/report` | One line of printable ASCII per step; content is never printed. |
| `internal/wrapper` | Personal wrapper dispatch, flags, tool lookup and optional Socket filtering. |
| `internal/verify` | Read-only offline verifier (root zero-exec mode + non-root tool probes, table and JSON formatting). |
| `cmd/sch` | `version`, `preflight`, `apply`, `verify`, `remove`, `root-apply`, `root-remove`. |

## Build

Go 1.25.14, the standard library and `golang.org/x/sys` only. The build is
reproducible:

```bash
GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 go build -mod=readonly -trimpath -o sch ./cmd/sch
./sch version
./sch preflight
```

Set `GOOS`/`GOARCH` for `linux/amd64`, `linux/arm64`, `darwin/amd64`,
`darwin/arm64`, `windows/amd64` or `windows/arm64`. Other systems are not
supported: the packages do not build there.
The personal wrapper option copies the running `sch` from a trusted
location and records each copy for removal. It leaves system tools in place.

### Releases

A tag such as `v3.0.0-rc.1` starts `.github/workflows/release-sch.yml`. It builds
all six programs on Linux and again on Windows, stops if one byte differs, writes
`SHA256SUMS`, signs the files with a GitHub attestation and puts them into a
prerelease.

The tag of a stable version, such as `v3.0.0`, is only built and compared.
`gh workflow run release-sch.yml --ref v3.0.0 -f stable=true` publishes it and then
moves the tag `v3`, which projects with `uses: .../action@v3` follow, unless a newer
stable version has a tag. After the first one, change `@v2` to `@v3` in the job
`action-external-reference` of `action-smoke.yml`, and take "It exists from the release
of v3.0.0 on" out of `action/README.md`.

For a pull request that changes the workflow it only builds and compares. After its
first run, or once the file is in the default branch, `gh workflow run release-sch.yml
--ref BRANCH` does the same for a branch.

To build the same file yourself, take the tag, any system and

```bash
GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath \
  -buildvcs=false -ldflags "-X main.version=v3.0.0-rc.1" -o sch-linux-amd64 ./cmd/sch
```

Without `-buildvcs=false` the file depends on how much of the history the checkout
has. The [quick start](../../README.md#quick-start) shows how to check a download.
This also checks the workflow and the tag, with `gh` 2.68 or later:

```bash
gh attestation verify sch-linux-amd64 -R echennells/supply-chain-hardening --bundle attestation.json \
  --signer-workflow echennells/supply-chain-hardening/.github/workflows/release-sch.yml \
  --source-ref refs/tags/v3.0.0-rc.1
```

## Test

Most tests build fake root trees with files owned by uid 1000 and 65534, and
some re-execute the test binary as uid 1000, so they need root. Run as a normal
user they skip; with `SCH_REQUIRE_ROOT_TESTS=1` a skip is a failure. Run them as
root only in a container or a throwaway VM; they touch nothing outside their own
directories under `/tmp` (and `/dev/shm` for the nosuid test).

```bash
go vet ./...
go test -race ./...                                    # as a user: root tests skip
SCH_REQUIRE_ROOT_TESTS=1 go test -race -count=1 ./...  # as root, in a container
go test -run '^$' -fuzz FuzzRootInput -fuzztime 60s ./internal/root   # as root
```

`TestRootSideReadsNoEnvironmentOrCwd` (`internal/root`) needs the `go`
command: it lists the import graph of `cmd/sch` for all four release targets
(`linux`/`darwin` × `amd64`/`arm64`, `-mod=readonly`, refusing any `vendor/`
tree, unexpected module, or unbuilt `.go` file such as cgo), type-checks every
package in it, and fails on any identifier used from `os`, `syscall`,
`golang.org/x/sys/unix`, `os/exec`, `os/user`, `flag`, `path/filepath`, `time`
and the other watched packages that is not on the reviewed list in that test,
each entry with its reason, enforced argument/assignment invariants, and the
functions it may appear in. Watched functions may not be leaked as values or
through closures, deny-listed method names (`Chdir`, `Run`, …) may not be
reached through interfaces, a path resolved against the working directory must
be an allowed constant absolute path, and directory descriptors must come from
a trusted handle or `openat` (never a constant or unreviewed `int`). `cmd/sch`'s
`TestRootApplyIgnoresAmbientInput` is the behavioural half: root-apply under a
hostile working directory and an environment that sets every upper-case string
in the sources writes exactly what a clean run writes, from `/`.

Fuzz targets: `FuzzOpenPath`, `FuzzLinkTarget` (`internal/trust`);
`FuzzRootInput`, `FuzzRootOptions`, `FuzzAllowlistMatch` (`internal/root`);
`FuzzParse` (`internal/plan`). `FuzzRootInput` feeds arbitrary bytes to
root-apply's input and checks that every byte root then writes comes from the
compiled template, the parsed options, the running `sch`, or the files it
moved or copied. CI (`.github/workflows/go.yml`) runs vet for every target,
gofmt, the dependency check, the tests as the runner user and again as root on
Linux and macOS, reproducible double builds of every target, and a job that
fuzzes each target for 10 minutes on each push to `v3/main` that changes Go
code, `go.mod`, `go.sum` or the workflow (and on demand).

## Root in a user namespace

Some agent VMs run every command as root inside a user namespace, with a home
that root owns, that is writable by its group (mode `2770`), and whose group is
outside the namespace's id map. That group has no number inside the namespace,
so no process can take it there (who can still hold it is below). For
**root's own per-user files, when root is
the caller of `sch apply`**, the trust rule accepts such a directory. Every
part of this must hold, and anything else is refused as "writable by group":

- `sch` runs as root, and root owns the directory;
- `sch` is in a user namespace (`/proc/self/gid_map` is not the identity map);
- the directory's group reads as the kernel's overflow id
  (`/proc/sys/kernel/overflowgid`, normally 65534);
- the local group map includes that number, so the kernel can check it;
- none of `sch`'s own groups (real gid, effective gid, supplementary groups)
  reads as the overflow id;
- the directory has no POSIX ACL, access or default;
- the kernel refuses (`EPERM`) to set on the directory the group number it
  reads as, and does set the owner the directory already has.

What it is not used for:

- **`sch root-apply`** (root's system files) never accepts such a directory.
- **No executable is trusted through it.** Root as the caller, with `sch`
  under such a home and without `--home-only`, is refused up front: the running
  `sch` is not one root trusts. Use `--home-only` there.

What `sch` cannot see: who else holds that group. A process keeps the groups
it held when it entered the namespace, and the kernel grants it their access.
Outside the namespace the group is an ordinary one: an account there that is
in it, and can reach the directory, can write it too. `sch` can read only its
own groups. It refuses when it holds such a group itself. Beyond that it
relies on nobody but root holding the group: no other process in the
namespace, and no account outside it that can reach the directory. Whoever
holds it can write root's home there, with or without `sch`.

The last part asks the kernel with `fchownat` on the directory. Known network
filesystems (`NFS`, `CIFS`, `SMB`, `SMB2`, `AFS`, `kAFS`, `CODA`, `CEPH`, `9p`,
`NCP`) and FUSE, whatever its mount options, are refused before `fchownat` via
`fstatfs` (decision 21). The Hatch VM's home is btrfs (FROM REPORTS, 2026-12-05
probe), so it is not refused. Read-only `sch preflight`, `sch verify --home-only` and
`sch apply --dry-run` check every non-mutating precondition and skip `fchownat`
so directory change times are untouched (note: a directory whose `65534` group
is actually mapped inside the namespace previews with an unverified note on
preflight/dry-run and is refused by real `sch apply` before writing). Real
`sch apply` caches each verified `fchownat` result on the resolver keyed by
`(dev, ino, uid, gid, mode, ctime)` — one `fchownat` pair on a steady-state
re-apply, or re-probed when creating top-level entries advances the home's
`ctime`.
Where the kernel's own permission check decides the call (measured: a local
filesystem shared in from outside the namespace), it cannot change the group:
for a group inside the map the call names the group the directory already has,
and for one outside it the kernel grants the call only to a member of the group
named, which the part above rules out. The owner question succeeds and changes
nothing but the directory's change time. The filesystems listed above, where
a server decides the call, are refused before it is made. Not measured: such a
filesystem missing from that list, or a filesystem mounted inside the
namespace; if the call is granted there, `sch` refuses the directory (not
`EPERM`), and its group may have changed.

A file `sch` creates in such a directory, when the directory is setgid, gets
that same group from the kernel. `sch` leaves it: the kernel will not set a
group it has no number for.

A file `sch` rewrites and keeps lines of (a merged npmrc, `/etc/environment`)
keeps its old group where `sch` may give it one, and nobody can read it who
could not before. Run by an ordinary account, `sch apply` cannot give a file
a group that account is not in. One more group is not kept, in `sch apply`
and in `sch root-apply` alike:
inside a user namespace, a group that reads as the overflow id. That number
may stand for a group outside the id map, and setting it would give the file
the namespace's own group of that number, which is another group. A file
whose group is not kept gets the group a new file gets (root's, for a system
file), and its group and other bits keep only what both had. A file that
really belongs to the namespace's own group of that number is treated the
same way and loses its group access: `sch` does not ask the kernel which of
the two it is, because the one question `sch` could ask as itself is a write to
the old file. Where the kernel's overflow id cannot be read and the id map does not
show the initial namespace, the number an outside group reads as is not
known, and no group is kept.

## Hosts where only the home survives

Some agent VMs are rebuilt between sessions and keep only the home directory.
What `sch` wrote under the home is still there afterwards; what root wrote is
not, and neither is `/usr/local/bin/sch`. Nothing runs on a schedule there, so
the agent runs `sch` itself at the start of a session. Keep a copy of `sch`
under the home, for example `~/.local/bin/sch`. `tests/env` runs both shapes
below.

- **Root is the only account, and nothing outside the home lasts** (root in a
  user namespace, as above):

  ```bash
  ~/.local/bin/sch apply --home-only
  ~/.local/bin/sch verify --home-only
  ```

  An apply exit of 0 means the home operation succeeded. System files and
  the environment layer are omitted. Expect verify to exit 1 even with
  matching files. Each tool in the home plan has an unconfirmed runtime
  row. See [what root can confirm](not-confirmed.md) before interpreting
  these gaps. A file mismatch needs separate investigation.

- **An ordinary user with sudo:**

  ```bash
  sudo install -o root -g 0 -m 0755 ~/.local/bin/sch /usr/local/bin/sch
  sch apply
  ```

  The first line gives root a copy it can trust; `sch apply` from the copy
  under the home then hands that one to sudo. Without it, `sch apply` exits 1
  and prints that line. Both lines can be run at every start: a run with
  nothing to do changes nothing.

  - **Other phase-1 hardening defaults:** system npmrc merges preserve existing
    non-conflicting settings and narrower modes (`0600`/`0640`) without widening,
    warning with key labels only when a world-readable file carries credentials
    (decision 22, `B+`); `npmrc` merges strip `before` spellings (with a `0600`
    copy), emit `ignore-extension=true` on npm 12+ / `< 11.2` / unknown versions,
    and warn on wildcard `min-release-age-exclude` globs; user applies write
    file-backed `go/env` (under the selected XDG config directory on Linux,
    normally `~/.config/go/env`, or `~/Library/Application Support/go/env`
    on macOS). The defaults include `GOTOOLCHAIN=local` and checksum settings
    and omit `GOFLAGS` (decision 24). Existing keys win, including a different
    proxy or a weaker setting. Apply adds only missing keys and saves a private
    copy before changing a personal file (decision 39). If you unset a key
    in a file sch created, a later apply saves the edit and adds the missing
    key. Removal then refuses that file and lists the saved copies.
    A merge that would exceed 16 MiB fails before making a backup,
    including in a dry run.
    Verify checks toolchain switching and checksum exemptions separately.
    When it can identify a conflicting key, it names the key and omits the
    value. It does not grade the file's `GOPROXY`, `GONOPROXY` or
    `GOINSECURE` settings. When an empty
    or absent `GONOSUMDB` inherits `GOPRIVATE`, only `GOPRIVATE` needs
    editing. If both keys explicitly set the same exemption, verify names
    both. Rerunning apply preserves those settings. If verify cannot read
    the file, including files over 256 KiB, it reports the gap without
    guessing which file entry to edit. If a person changes an existing key in a
    file sch created, a repeat apply that leaves it untouched retains the
    earlier file digest. Remove then refuses to delete the edited file.
    If a repeat apply fills in a missing key, it records the new digest
    and preserves the original and any distinct edited copies. Removal
    stops for review when there are edited copies. Root's home-only
    check compares the recorded bytes up to the full 16 MiB merge limit.
    This file check does not run Go.
    Go preserves a carriage return in a CRLF file, so only the exact
    value `local` passes. The toolchain query runs separately so that the
    remaining Go checks can use the installed toolchain. If the checksum
    query fails, verify still reports the toolchain result and any known
    session overrides. A failed query or an override observed only in the
    session uses `PRESENT` evidence. A setting reported by Go uses `PARSED`.
  - The user plan recognises both v2 headers on Cargo's `cooldown.toml`.
    Root's separate file policy still applies to system writes. The file
    belongs to cargo-cooldown, and verify does not look at it. Cargo reads its own
    wait from `config.toml` (decision 42).
  - The Bun install checks and the runtime checks have separate rows.
    Without the corresponding personal wrappers, runtime auto-install
    and bunx remain toolchain gaps even when install settings are present.
    Active wrappers provide static evidence based on the recorded files and
    PATH order in this session.
    A missing standalone bunx still leaves `bun x` available when Bun is
    installed. A skipped
    project copy is reported as a gap with the reason it was skipped.
    The JSON list `tools_seen` includes a detected bunx executable.
    When only `bun x` is available, that list includes just Bun for
    these checks. The summary separates configuration and toolchain
    gaps. Some configuration changes require editing personal settings.

## Several people on one machine

DECISION FOR ERIC: The system files count for every account, but the npm and Yarn
versions of the person who applies decide what a new system file gets. npm 11.2 to
11.9 warns about `min-release-age` on each command, and before 11.9 about
`allow-git` too. Yarn before 4 does not know `enableHardenedMode`, and Yarn 2 stops
at every setting that it does not know. So `sch` leaves these settings out if your
version is one of those.

If an earlier apply wrote them, they stay, and the output says so. Otherwise one
person with an old npm would take the wait from everybody else. Update npm to end
the warnings. To take the settings out for everyone, run `sch remove`, then
`sch apply`.

This does not hold for `ignore-extension`, a setting of npm 12. npm 11.2 to 11.19
warns about it on each command. So an apply by somebody who has such an npm and no
npm 12 takes it out.

## Known limits

- On Linux a private group can have write access. With an extended
  POSIX access ACL, the group bits can also grant write access to other
  accounts. When those bits permit writing, sch only accepts the
  private-group exception if it can confirm the absence of an extended
  access ACL. This can also exclude a benign ACL, a search-only directory
  or an execute-only file with group write enabled.
- macOS: no `O_PATH`, so a directory on the way must be readable; `freadlink`
  requires macOS 13 (Darwin 22) or later (older macOS refuses cleanly instead of
  trapping); macOS 15 is measured in CI while 13 and 14 are not (no GitHub
  runner label exists); no parent-death signal for a child; a binary is
  executed by its path after the trust walk.
- macOS: the env layer is `sch`'s block in `/etc/zshenv` (decision 33;
  DECISION FOR ERIC, below). No macOS shell reads `/etc/profile.d` or
  `/etc/environment`, and a stock Mac has neither. Every zsh reads
  `/etc/zshenv` first, before any other startup file: login or not,
  interactive or not, `zsh -c`, scripts, `zsh -f`, `env -i zsh`, and zsh
  started by python, node, `sudo zsh -c` or `ssh`; bash, sh (bash on macOS),
  zsh as `sh` and `sudo -i` never read it (MEASURED on macos-15.8.2, zsh 5.9,
  probe runs 48672760582 and 48625859967). A stock Mac has no `/etc/zshenv`,
  no package claims it (`pkgutil`), and the system's data templates hold
  none, so an update is not expected to touch it (inferred). So on macOS
  `sch apply` writes, by default, a block between `# BEGIN SUPPLY CHAIN
  HARDENING (managed by sch)` and its END marker, holding the profile.d
  script's variables with the same values. Each line fills in its variable
  only where the environment does not have it (decision 35):
  `[ -n "${NAME+x}" ] || export NAME='value'`, single-quoted, so zsh expands
  nothing in the value. Only pip's date is counted by the line itself, in one
  fixed form with `/usr/bin/env` and `/bin/date`. A value the session already has, even an empty one,
  is kept: a child `zsh -c` or zsh script keeps the `GOPRIVATE` or `GOPROXY`
  a `~/.zshrc` set, as the children of a Linux login shell do, and a
  variable something unset is filled in again by the next zsh. A zsh started
  with none of them (`env -i zsh`, a launchd job running zsh) gets every
  value (MEASURED on macos-15 by go.yml's job "default apply on a stock Mac",
  `tests/zshenv/macos.sh`; on Linux zsh 5.9 by the root tests). Root checks
  every line of the block against exactly that grammar before it writes, and
  runs no shell; `sch verify` and the tests read the same grammar and no
  other. The line runs under every zsh option, on and off, and each
  single-letter flag, as a stock zsh does but for tracing (`xtrace`,
  `verbose`), which shows it (`tests/zshenv/optmatrix.py`, MEASURED on
  macos-15 and on Linux zsh 5.9: 1195 invocations). Where there is no
  `/etc/zshenv`, root makes it, 0644 root:wheel, holding the block only, and
  `sch remove` deletes it (lines the host added later stay). Where there is
  one, the block goes first in the file (decision 37) and every byte of the
  host's follows unchanged. The file is then root's, and its mode and group
  are kept but narrowed, never widened: group and other write and every
  execute bit go (0664, 0666 and 0755 become 0644), and its line says so where
  other accounts may not read it, since their zsh then skips it, as does
  the note that closes the run, in place of the one saying every zsh reads
  the file (ZFU1-6). Its
  extended attributes and file flags are not kept, and a hard link to it
  keeps the old file under its other name. `sch remove` takes the block out
  and gives back the host's bytes exactly, with the narrowed mode, owned by
  root (MEASURED by review 2E-zshenv-1). A later apply replaces the block
  where it is; if the host has since put lines above it, the apply says how
  many, since a `return` among them keeps zsh from the block (ZSH1-7). First,
  not last (decision 37): a `return`, `exit`, an `alias export=:`, an
  unterminated heredoc or a trailing backslash above the block keeps zsh
  from it (MEASURED), and host files do return early for non-interactive
  shells; below it, only lines that could change anything anyway can change
  its values. Root does not take, before anything is written, a
  `/etc/zshenv` that is a link (nix-darwin's) or not a regular file, one
  holding a CR, a NUL or invalid UTF-8, a half-marked or doubled block,
  another tool's look-alike marker (v2's ansible one included), one larger
  than it reads (16 MiB), one with an ACL or a mode it does not keep, and one with a
  `/etc/zshenv.zwc` beside it, which zsh reads in place of the file when it
  is not older (MEASURED). With the default env layer, `sch apply` then
  goes on with the rest of the run and leaves the env layer out: the file's
  line says why, a note says what to change and names `--env-layer=false`,
  and `sch verify` shows the layer as a gap, saying why (decision 36); a
  preview says the layer would not be written (ZSH2-5). An error of reading
  or writing the file is not the host's file: it refuses the run, default or
  not (ZSH2-6); where root's record names the file, the refusal says that the
  block an earlier apply wrote stays in force with that apply's values, and
  that `--env-layer=false` does not take it out (ZFU1-3). Root writes no
  `/etc/zshenv` (or `/etc/environment`) larger than it reads: one that would
  be, with the block, is a file it does not take (ZFU1-4). With
  `--env-layer` asked for, or a variable only the env layer exports, it is
  refused, as any refused step is. Every refusal of the
  env layer names the way out in one step: `--env-layer=false`, which writes
  no env layer, with `--python-safe-path=false` and
  `--uv-exclude-newer-env=false` where one of those is on (ZSH2-5). Where
  root's record names the file (an earlier apply wrote the block) and the
  host has since changed it so, the block that apply wrote stays in force
  with its values (MEASURED by review 2E-zshenv-2): `sch apply` neither
  updates it nor, with `--env-layer=false`, takes it out, and its line, the
  note and `sch verify` say so (ZSH2-4); where lines of the host's stand
  above that block, they say it is in force only for a zsh those lines let
  through to it, since a `return` among them keeps every zsh from it
  (ZFU1-2). `sch preflight` as the person reads `/etc/zshenv` as the
  person: where that account may not read it, what root's apply judges
  without reading it (its size, a `.zwc` beside it, a mode root does not
  keep, such as an owner denied by 0044) the preview judges from a stat,
  as the apply does (ZFU1-1); anything else (mode 0600, an ACL denying
  it) makes its line `unchecked`, not a refusal, saying what root's apply
  does then (ZSH2-1). `sch verify`
  reads the file as far as root takes it, so a block root wrote in a large
  file is not a gap; past that, it says the file is larger than sch takes
  (ZSH2-3). `sch remove` says when a
  `/etc/zshenv.zwc` is beside the file: zsh reads it in place of the file,
  so one compiled after an apply keeps the block in force until it is taken
  away (ZSH1-6). Where the block is written, would be, or is there,
  `apply` and `preflight` print one note that a bash or sh
  not started from a zsh, and a GUI app or launchd job started without a
  shell, get only the config files: such a program reads no startup file,
  and a launchd job running `env` saw none of the block's variables
  (MEASURED). `sch verify` checks the block, compares each variable's value
  in this shell with it, and says, under bash or sh, that this shell read
  none of it, and that `$SHELL` is not zsh, without printing its value
  (review EVV1-8). Only protective variables count (decision
  43, on both platforms): a session value of one that is weaker than the
  block's, or that sch cannot compare with it, or one unset, is WEAK,
  naming it. A value at least as strict (decision 45: a longer age gate, an
  earlier upload cutoff, install scripts off, a non-empty
  `PYTHONSAFEPATH`, more Composer events skipped) is a note on the row,
  naming it; `NPM_CONFIG_SAVE_EXACT` is protective (decision 47: it decides
  whether `npm install <pkg>` saves an exact version or a range a later
  install can resolve to a newer release), and `true` is stricter than
  `false`; so is `pnpm_config_minimum_release_age_strict` (decision 50),
  where only the word `true` is strict; the other protective variables have
  no order, and any other
  value of one counts. The env layer's six preferences
  (`NPM_CONFIG_AUDIT`, `NPM_CONFIG_FUND`,
  `NPM_CONFIG_UPDATE_NOTIFIER`, `PYTHONDONTWRITEBYTECODE`,
  `PIP_DISABLE_PIP_VERSION_CHECK`, `UV_LINK_MODE`) protect nothing: a
  session's own value of one, or one unset, is a note on the row, naming
  it, that does not count against the host (`internal/verify/envclass.go`
  gives each its reason). No value is printed. `--python-safe-path`, `--uv-exclude-newer-env` and
  `--agent-host` (uv only) can request Python and uv exports. On both platforms
  active exports are refused (exit 2, nothing changed) without the env layer
  (`--env-layer=false`, `--home-only`), and `root-apply` refuses
  `env_layer:false` with either variable on (POL1-7). go.yml's job
  "default apply on a stock Mac" runs this on macos-15, and the end-state
  checks run zsh as a login shell, interactive and with `-c` (and bash and
  sh) on it and compare every variable of the block with the values they
  write down. DECISION FOR ERIC: v2's `harden.sh`, its macOS path, keeps
  the env layer in an env file the caller sources (and in `$GITHUB_ENV` on
  GitHub) and writes no shell file; v2's role refuses macOS; and where v2's
  role merges a block (`/etc/environment`, blockinfile) it goes at the end
  of the file, where here it goes first.
- verify reads a session variable's name the way npm 10.9.9 and 11.21.3,
  Yarn 4.19.0 and pip 26.3.1 do (decisions 52 and 54): another version
  whose name code differs is not followed. It does not expand `${VAR}` in a
  name or fold non-ASCII letters as JavaScript does; such a name, and any
  other in those tools' families that is not in canonical form, is named on
  the `WEAK` "env non-canonical names" row without saying which setting it
  changes, if any. It does not ask the tool, as v2 does: that would hand
  the caller's variables to a child that runs code (decision 54). For the
  same reason it cannot see what a session switch that runs other code
  (`YARN_YARN_PATH`, a pnpmfile, `PIP_PYTHON`, ...) enforces, or what a
  settings file one names says (`NPM_CONFIG_WORKSPACE_DIR`,
  `npm_config_userconfig`, `GOENV`, ...): those rows are `GAP` while one is
  set (decisions 55, 58 and 59). A name in a covered tool's own family that
  is on no list is named on the `WEAK` "env unreviewed tool variables" row
  (decision 59); a variable outside those families that a tool reads (a
  runtime's own, such as `NODE_OPTIONS`, or one not yet known) is seen only
  where the redirect row lists it. `XDG_CONFIG_HOME` and `CARGO_HOME` are
  followed only when they are clean absolute paths; otherwise their rows are
  `GAP`. Decision 60's inventory lists the variables the covered tools read
  at the versions read, as read; another version can read more, and the
  reading can miss one (review 7 found three). A tool may read a name
  outside the known setting patterns or use a reviewed name differently.
  In either case a gate can still say `OK` (decision 69).
- Caches and environments that hold code or metadata, which verify does not
  read (decision 60): a metadata cache at the tool's default path, which
  code already on the box can forge (out of scope, decision 62); and the
  contents of a cache, home or Python environment the session picks
  (`GOMODCACHE`, `PNPM_HOME`, `VIRTUAL_ENV`, a tool's own cache variable,
  ...). Each such variable is named, `WEAK` (decision 64); what the
  directory holds is not judged.
- A version manager's selectors: followed where they only pick an installed
  release (decision 63.1). The selector row names other settings as
  `WEAK` and distinguishes settings omitted from the query, settings
  included with unconfirmed effect and shims left unqueried (decision 64). A
  project's own version file is not read (decision 63.3), and a manager not
  among the eight (fnm, nvm's own shell function, `n`, ...) is not
  recognised: the tool it put on PATH is judged as it is.
- macOS ACLs (MEASURED on macos-15, arm64 and Intel, as the runner account
  and as root; 13 and 14 are inferred): every caller reads them with
  `fgetattrlist(2)`, trapped directly as syscall 228 as `freadlink` is (Apple
  does not promise syscall numbers). Three answers read as "no ACL":
  `ENOTSUP`; a well-formed reply whose returned attribute set leaves
  `ATTR_CMN_EXTENDED_SECURITY` clear, which is xnu's answer for every file
  that has no ACL, on APFS as on FAT and ExFAT (xnu sets that bit only when
  the filesystem gave it an ACL); and an ACL whose entry count is
  `KAUTH_FILESEC_NOACL`, which `kauth.h` defines as "no ACL", as distinct
  from an empty one, and which xnu sends on purpose (MAC2-3, read in the
  xnu-11417 source). Every other error refuses, and so does every malformed
  reply: a size under the fixed part or past the buffer, an ACL outside the
  reply, or the attribute bit set with an ACL of length 0 (decision 32). A
  filesystem that enforces ACLs but gives `fgetattrlist` none would read as
  no ACL; none is known.
- macOS inherited ACL entries (decision 31; MEASURED on macos-15 in CI, as the
  runner account and as root, including the dry run's model of what a file
  inherits through directories it would make): the mode bits do not mask an
  entry a new file inherits (`file_inherit`), so a new 0600 file under "allow
  read" is readable by the entry's account. Each file `sch` makes or rewrites
  (a new file, a merge's rewrite, a 0600 copy, a record) is judged, with its
  final mode, by the entries it inherits, and refused before anything is
  written when one of them is an allow entry that grants a right beyond
  reading (write, append, delete, attributes, security, owner), or that grants
  reading while the mode does not let owner, group and others all read (0600,
  0640; also 0604, where the mode keeps the file's group out). So a 0644
  config under an inherited read entry is written and carries the entry; a
  0600 `~/.npmrc`, record or copy there is refused. Deny entries are kept: a
  file that carries exactly the entries its directory passes on is rewritten
  and gets them again, so a home whose inheritable entries are deny-only
  converges (a second run changes nothing). A file is not rewritten when one
  of its entries already reaches past its mode, or when it has entries the
  rewrite would drop (its own, or inherited ones its directory no longer
  passes on) other than read grants on a file everyone may read: dropping a
  deny entry could let someone read it. A dry run judges the same entries,
  also through directories it would make, so a refusal without
  `--skip-refused` still means zero writes. Each refusal names the entry as
  `ls -le` numbers it and the command that removes it: `chmod -a# N <path>`
  for one entry (a directory's entry that a new file would inherit, or a
  file's own entry that reaches past its mode), and `chmod -N <file>` for
  entries of a file's own that a rewrite would not keep, such as a deny entry
  (MAC2-4); with `sudo` first when root runs `sch`. The trust walk's refusal
  of a directory or file whose ACL lets another account write names that
  entry and its command too; it also refuses an `only_inherit` entry, which
  does not apply to the directory itself. Every path in a command is one
  shell word that bash and zsh read back as printed (`$'...'` for a path with
  a byte outside printable ASCII), and the line stays printable ASCII, so it
  can be pasted. Removing one entry can bring up the next refusal (another
  entry of the file's own, the one its directory would pass to the rewrite,
  or a deny entry a file kept from a directory entry since removed), again
  with its command. Directories `sch` makes inherit entries too
  (`directory_inherit`). One that would take an allow entry with a right
  beyond reading is not made (the trust walk would refuse it); read-only
  entries are kept, so the entry's account may list such a directory, and
  pass through it with `search`, whatever its mode. Such a directory also
  passes the entry on to every file made in it later, by `sch` or by another
  tool: a 0600 secret that `cargo login` or Composer writes there would be
  readable by the entry's account. So in a real run, the first refusal for an
  inherited entry also lists each directory the run made and kept that would
  pass an allow entry on to a 0600 file made in it or in a directory made in
  it, each with its own `chmod -N <dir>` (every entry of a directory `sch`
  has just made came from its parent). After those commands and the
  refusal's own, a 0600 file another tool makes there carries no entry
  (MAC2-1, MEASURED on macos-15). Without `--skip-refused` a run that refuses
  makes no directory, so there is none to list; directories an earlier run
  made are not listed. The user half removes again a directory it made that
  is left empty after a file in it was refused for these entries. The 0600
  per-user record is judged with the rest of the user half, in the dry run,
  through the directories the run would make for it: a record that would be
  refused is a refused step (`refused record ...`), so without
  `--skip-refused` nothing is written (MAC2-2). With `--skip-refused` the
  other files are written and the record is not, and the run exits 1; `sch
  remove` cannot take back what that run wrote, and a later record lists
  those files as there before `sch`. No record directory is left behind.
  Root does not remove its directories, nor list them: they are in root's
  record and `sch remove` takes them away, and the stock root directories it
  writes in carry no inheritable entry (MEASURED on 15 and 26 by review 1).
  The residual: where an administrator has added an inheritable read entry to
  one of them (`/private/etc`, `/private/var/root`), a directory root makes
  under it, such as `/private/var/root/.cargo`, keeps its copy of the entry
  until `sch remove`, and a 0600 file another root tool writes there before
  then (`sudo cargo login`) carries it; no refusal lists it with its `chmod
  -N` (inferred from the user half's MAC2-1 measurement; root's case not
  measured). Nor are directories listed that `sch` did not make: one that
  macOS or another tool made under the entry after it was added, such as a
  folder in `~/Library/Application Support`, `~/Library/Caches` or
  `~/Library/Preferences`, or `~/Library/Application Support/go` when the `go`
  command made it, holds its own copy and passes it on in the same way. `sch`
  names such a directory only when it is refused a file in it, with the `chmod
  -a# N` for that directory's copy; it does not look for the others (`chmod
  -N` on each, or `ls -le` to find them, is the person's to run).
- macOS execute-only binaries: the user half judges `sudo` (04511) through an
  `O_EXEC` descriptor (macOS 13 and later, from xnu-8792's headers; measured on
  15 only). macOS 12 has no `O_EXEC` (the bit opens `O_RDONLY` there, read in
  the xnu-8020 source, not measured), so there the user half refuses an
  execute-only binary it cannot open, `sudo` included: `sch apply` cannot start
  the root half on macOS 12, and `--home-only` is not affected. A binary it can
  open neither way (0700, which only root may run) is refused, because its ACL
  cannot be seen: install `sch` with mode 0755. Root judges the
  `sch` binary it is handed, ACL included, but not the `sudo` that started it.
- Account lookups read `/etc/passwd` and `/etc/group` only (a static binary has
  no NSS): an LDAP or sssd account has no passwd home here. `sch apply` then
  uses `$HOME` and says so in a note; with no `$HOME` either, it refuses. The
  same holds where `/etc/passwd` cannot be read, and the note says that
  instead. In both cases Maven's and Gradle's files go below `$HOME` too; a
  JVM that takes another home for the account (its NSS home) does not read
  them there.
- The program writes Maven's `settings.xml` when it finds `mvn` or `java`,
  or when `$JAVA_HOME/bin/java` is executable. The corresponding Gradle check
  looks for `gradle` or Java. For `NuGet.Config` it looks for `dotnet`.
  It searches absolute entries in `PATH`, resolving links and `..` as
  the kernel does. It also searches `/usr/local/bin`, `/usr/bin`, `/bin`
  and `~/.local/bin`. It ignores empty or relative entries and a relative
  `JAVA_HOME`. The
  user half looks for these four names wherever those directories are,
  whoever else could write them (a runner's tool cache, Homebrew's prefix),
  and runs nothing it finds: the answer only decides whether a file under
  the home is written. Every tool `sch apply` does run, to ask its version,
  it still runs only from a directory the trust rule accepts.
- Gradle and Maven take their home from the passwd entry, not from `$HOME`,
  so their two files go below the passwd home. They are not written, and a
  note says so, where `$HOME` is another directory and the run writes below
  `$HOME` only (`--home-only`), and where the passwd entry's home cannot be a
  home directory (`/`, or a path that is not clean). If the passwd home fails
  the trust rule, that step is refused, and with it the whole run.
- Root as the caller runs no tool and reads no `PATH`, so it does not look
  for Maven, Gradle or NuGet and writes none of their per-user files,
  wherever its home is (decision 68 leaves this as it was). A note says so.
- `root-apply` neither installs nor executes personal wrappers. Check them
  as the user who runs the tools.
- A repository can choose an older package manager (ZFU2-3, decision 53). A
  checkout whose `package.json` has `"packageManager": "pnpm@10.15.0"` makes
  pnpm 10.34.10, 11 and 12 hand over to 10.15.0, which has no age gate, and a
  release younger than the gate installs (MEASURED by review
  2E-zshenv-followup2-1). `sch verify` asks the host's pnpm, so it reads
  `packageManager` and `devEngines` in that checkout and shows a WEAK for a
  pnpm before 10.26 (decision 83), and for an npm before 12 where Corepack
  starts npm. For pnpm it also reads `package.json5` and `package.yaml`, and shows a
  WEAK for one of these that has `packageManager` in a form sch does not read. Whether sch should turn off pnpm's
  version switching on the host (`manage-package-manager-versions`), which
  trades a repository's chosen pnpm for the host's gate, is a DECISION FOR
  ERIC.
- Some settings of `sch apply` have an effect that is easy to take for a fault
  (MEASURED). With `audit=true`, every `npm install -g` warns that "config includes both
  --global and --audit"; it installs all the same. Yarn 2 refuses every command
  with a setting that it does not know, so sch leaves `npmMinimalAgeGate` out if
  the Yarn it finds is version 2. If the Yarn in `PATH` is another one and a project
  brings Yarn 2 along (`yarnPath`), sch cannot know that, and Yarn 2 then fails there
  with "Unrecognized or legacy configuration settings found".
- A `.corepack.env` in the working directory or any directory above it,
  `~/.corepack.env` included, is read by a Corepack shim (0.36.0) for its
  `COREPACK_` settings, `COREPACK_HOME` among them, without any session
  variable: yarn 4.9.4 ran from such a home while verify said OK
  (MEASURED). verify names that file below the table and does not judge it yet.
  `pnpm_config_dir` on pnpm 11 works like a `cd` (MEASURED): pnpm installs into
  that directory and runs the pnpmfile there. verify names it on the
  unreviewed-variables row only (decision 59), as it reads no project's
  pnpm files.
- The off-switches set in files that round 2E-zshenv-followup2's survey
  found verify does not judge wait for the same follow-up (decision 51), and
  a switch given on a tool's command line (`pnpm add
  --config.minimum-release-age-strict=false`) is out of verify's sight.
