# sch on Windows

On Windows `sch` protects the account that runs it. Nothing is written for all
accounts yet, so no administrator is needed. A window that was opened as
administrator changes nothing about that: `sch` still writes only the files and
variables of the account.

Run these commands in the terminal where you use the tools, in PowerShell,
the Command Prompt or Git Bash.

```powershell
.\sch.exe preflight
.\sch.exe apply
```

Now open a new terminal, and start your editor again. Programs that were open
before do not have the variables that `apply` has set. In the new terminal:

```powershell
.\sch.exe verify
```

`preflight` shows what `apply` would do. `.\sch.exe remove` puts back what was
there.

## Where the settings go

| Tool | File |
|---|---|
| npm, Deno | `%USERPROFILE%\.npmrc`, and npm's own global file where the account owns it |
| pnpm | `%LOCALAPPDATA%\pnpm\config\config.yaml` and `rc` |
| Yarn 4 | `%USERPROFILE%\.yarnrc.yml` |
| Bun | `%USERPROFILE%\.bunfig.toml` |
| pip | `%APPDATA%\pip\pip.ini` |
| uv | `%APPDATA%\uv\uv.toml` |
| Poetry | `%APPDATA%\pypoetry\config.toml` |
| Bundler, RubyGems | `%USERPROFILE%\.bundle\config` and `.gemrc` |
| Cargo | `%USERPROFILE%\.cargo\config.toml` and `cooldown.toml` |
| Composer | `%APPDATA%\Composer\config.json` |
| Go | `%APPDATA%\go\env` |
| Maven, Gradle | `%USERPROFILE%\.m2\settings.xml` and `.gradle\init.d` |
| NuGet | `%APPDATA%\NuGet\NuGet.Config` |

Git Bash and some company networks set a `HOME` that differs from
`%USERPROFILE%`. npm, Bundler and RubyGems follow it, so `apply` in such a
session writes their files there as well. If `sch` cannot write there, it leaves
them out and says so.

<a id="variables"></a>
`apply` also sets variables of your account. They go before the settings of a
project (see [below](#what-a-project-can-change)). You see them in the window
"Edit environment variables for your account", and Windows keeps them in
`HKEY_CURRENT_USER\Environment`.

| Variable | Value for 48 hours |
|---|---|
| `NPM_CONFIG_MIN_RELEASE_AGE` | `2` |
| `NPM_CONFIG_ALLOW_GIT` | `none` |
| `pnpm_config_minimum_release_age` | `2880` |
| `pnpm_config_minimum_release_age_exclude` | `[]` |
| `pnpm_config_minimum_release_age_strict` | `true` |
| `POETRY_SOLVER_MIN_RELEASE_AGE` | `2` |
| `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE` | `48 hours` |
| `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE` | `deny` |
| `COMPOSER_POLICY_COOLDOWN_PERIOD` | `172800` |
| `COMPOSER_POLICY_COOLDOWN_BLOCK` | `1` |

- If your npm is a version 11 that warns about one of npm's two names with each
  command, `sch` leaves that one out.
- A value of your own that is at least as strict stays, and so does one that is set
  for all accounts. A weaker one is replaced, and `apply` says so. If `~/.npmrc` or
  Poetry's file has a longer wait of your own, the variable gets that one. `verify`
  looks at all of them, whoever set them.
- If a variable for all accounts has one of these names in other letters, Windows
  keeps those letters. Cargo reads capitals only, pnpm before 11.0.6 small letters
  only, and pnpm before 12 no mixed ones. `apply` and `verify` say so. An
  administrator has to rename or delete that variable.
- `remove` puts back the old value with its type, or deletes the variable if there
  was none. If you changed it after `apply`, it stays as it is, and `remove` says so.
  One exception: if your old variable had its name in other letters and you deleted
  the one of `sch`, `remove` brings your old one back.
- `sch apply --env-layer=false` works without the variables. It takes them out if an
  earlier `apply` set them. `--home-only` leaves them as they are, and names the ones
  that then have a shorter wait than your files.

`sch` keeps its record in `%USERPROFILE%\.config\supply-chain-hardening`.
Inside the record a path is written `/C/Users/ann`, which is `C:\Users\ann`.
It also holds the values that your variables had before.

NuGet's file starts with `<clear />`, as on the other systems. On a machine with
Visual Studio this also leaves out its source "Microsoft Visual Studio Offline
Packages". That is on purpose: many packages there are not signed, `sch` asks for
signed ones, and with this source such a package stops the restore (NU3004). All
279 packages that came with Visual Studio on the test machine are also on
nuget.org in the same versions, signed. Only a restore without a network needs
the folder.

## What a project can change

The files that `sch` writes are your defaults. A project that you clone can have
settings of its own, and in most tools those win. It can shorten the wait or
turn it off, for example with `min-release-age=0` in its `.npmrc`.
[This table](README.md#young-releases) names the setting for each tool.

The [variables](#variables) go before such a setting. This is what a project can
still do in a new terminal after `sch apply`:

| Tool | Project settings that no longer count | What still lets a young release in |
|---|---|---|
| npm 11.10 and later | `min-release-age`, `before`, `allow-git` | `min-release-age-exclude`, in the npm versions that know it |
| pnpm 11 and later | `minimumReleaseAge`, `minimumReleaseAgeExclude`, `minimumReleaseAgeStrict` | `configDependencies` in `pnpm-workspace.yaml`; an older pnpm in `package.json` |
| pnpm 10 | None: it reads no variable for this | All of its settings |
| Poetry 2.4 and later | `min-release-age` | `min-release-age-exclude`, `min-release-age-exclude-source` |
| Cargo 1.100 and later | `global-min-publish-age`, `incompatible-publish-age` | `min-publish-age` for one registry, for example `[registries.crates-io]`; an older Rust in `rust-toolchain.toml` |
| Composer 2.11 and later | `period`, `block` and `false` for `cooldown` | `ignore`, `"policy": false` |
| Yarn 4, Bun, Deno, uv, Bundler | None: `sch` sets no variable for them | See [the table](README.md#young-releases) |
| pip, `gem install` | They never take such a setting from a project | Nothing in a project's settings |

The variables also go before settings with which a project is stricter, or that it
needs:

- **A longer wait**, for example 7 days, does not count for npm, pnpm 11 and later,
  Poetry, Cargo and Composer. `sch apply --release-age-hours=168` waits 7 days in
  every project. With `sch apply --env-layer=false` each project decides, also one
  that shortens the wait. For one command, `npm install --min-release-age=7` and
  `pnpm install --config.minimum-release-age=10080` do it, or for the others the
  [variable](#variables) with a longer time, set as shown below.
- **pnpm's list of packages that do not wait** does not count. If the lock file has
  a younger release of such a package, pnpm 11.1.3 and later stop with
  `ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION`. Set the variable
  `pnpm_config_minimum_release_age_exclude` of your account to a list of your own,
  for example `["my-package", "company-*"]`. `sch` keeps it, for all projects.
- **npm's `allow-git=all`** does not count, so npm stops at a dependency from Git
  with `EALLOWGIT`. `npm install --allow-git=all` lets it in for one command. If a
  project always needs one, use `sch apply --env-layer=false`.

`sch verify` names the files of that kind in the folder where you run it. Look at
them before you install anything in a project that you do not know.

`verify` also says which variables the session has in which you run it. A terminal
or an editor from before the last `apply` has none, or old ones, and hands these
down to what it starts. The row "env layer propagation" is then GAP or WEAK. The
rows of the tools show what holds in this session.

To let one release in, use the command in [that table](README.md#young-releases).
Those for npm, pnpm, Poetry, Cargo and Composer also work with the variables. In
PowerShell a variable cannot stand before the command. Set it in a window of its
own, and close that window afterwards:

```powershell
$env:POETRY_SOLVER_MIN_RELEASE_AGE = '0'
poetry add NAME
```

## Who can change a file

The rule is the one of Linux and macOS: `sch` reads settings, starts programs
and writes files only where no other ordinary account can change them. It reads
the owner and the access list for that. The system, the Administrators group,
TrustedInstaller and the domain's administrators count as root does elsewhere.
A file that the Administrators group owns counts as the account's own if the
account is a member.

A new folder directly in `C:\` can be changed by every account. If a tool is
installed in one, for example `C:\Python314` or `C:\tools`, `apply` does not
start it. pip and uv can then get their wait as a fixed date, and `apply` says so.
`verify` does ask such a tool, because your terminal would run it too. A new
folder at the top of a second drive is open to every account as well. If
`CARGO_HOME` names one, `apply` refuses and changes nothing.

New files are private to the account, the system and the administrators where
the folder would let others in. A file that is replaced keeps its access list.
What `sch` writes belongs to your account, also where the file belonged to the
Administrators group before. It stays hidden or read-only if it was.

## What verify looks at besides

Every account can make folders in `C:\` and in `C:\ProgramData`. Some tools read
settings there for all accounts:

- `C:\.cargo\config.toml`, which Cargo reads for each project on that drive
  before your own settings.
- `C:\.mvn`, from which Maven takes options for each project on that drive that
  has no `.mvn` of its own. One of them can name another `settings.xml`.
- `C:\ProgramData\pip\pip.ini` and `C:\ProgramData\uv\uv.toml`.

`verify` shows a GAP that names the file if another account made one.

The Command Prompt looks for a program in the folder you are in before `PATH`,
and it also runs each `.cmd` file for PowerShell. If a project has its own
`npm.cmd` or `npm.vbs` there, `verify` shows a GAP for that tool, and a GAP or
WEAK for the tools that a project's own `node.exe` would run. The variable
`NoDefaultCurrentDirectoryInExePath` with the value 1 switches this search off.

`py` picks a Python in its own way, often the newest. If that is another one than
`python` starts, the pip rows are WEAK.

Python from the Microsoft Store can have a `pip.ini` of its own below
`%LOCALAPPDATA%\Packages`. It then reads only that one. `verify` asks pip for
the value and not only the file, so it shows a GAP there.

## Not there yet

- Settings for all accounts.
- `COMPOSER_SKIP_SCRIPTS`, which the login script of Linux sets. The row
  "composer lifecycle scripts blocked" is therefore a GAP.
- Podman's settings.
- Settings of tools whose folder, `%APPDATA%` or `%LOCALAPPDATA%`, is on a network
  share. `apply` leaves them out and says so, and `verify` shows a GAP.
- Checks on Windows 10, on a home folder on a network share and on a drive
  without access lists (FAT, exFAT).

## Tests

The workflow `.github/workflows/windows.yml` runs on Windows Server 2025 (x64)
and Windows 11 (ARM). See [TESTS.md](../../TESTS.md#windows).
