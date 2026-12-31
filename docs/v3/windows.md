# sch on Windows

On Windows `sch` protects the account that runs it. Nothing is written for all
accounts yet, so no administrator is needed. If your account is an administrator,
a window that was opened as administrator changes nothing about that: `sch` still
writes only the files and variables of the account. If it is not, such a window
belongs to the other account whose password you typed, and `sch` then works for
that one.

It works on Windows 11 and on Windows 10 version 22H2. Older versions were not
tested.

## Quick start

`sch` is one program without a window of its own. Open PowerShell and work
through these steps.

**1. Download.** Look for the newest version that begins with `v3` on the
[releases page](https://github.com/echennells/supply-chain-hardening/releases)
and put it in the place of `vX.Y.Z`. On a computer with an ARM processor the file is
`sch-windows-arm64.exe`.

```powershell
mkdir -Force ~\sch; cd ~\sch
del sch.exe, SHA256SUMS -ErrorAction Ignore
$url = "https://github.com/echennells/supply-chain-hardening/releases/download/vX.Y.Z"
curl.exe -fL -o sch.exe "$url/sch-windows-amd64.exe"
```

**2. Check the file.** This must print the line with the name of the file that you
downloaded. If it does not, delete the file.

```powershell
curl.exe -fL -o SHA256SUMS "$url/SHA256SUMS"
Select-String (Get-FileHash sch.exe).Hash SHA256SUMS
```

The signature says more: that GitHub built the file from this repository. If you
have GitHub's program `gh` (2.56 or later), look at that too. It must say that the
verification succeeded. You need no account. An older `gh` stops with an error, also
for a good file.

```powershell
curl.exe -fL -o attestation.json "$url/attestation.json"
gh attestation verify sch.exe -R echennells/supply-chain-hardening --bundle attestation.json
```

**3. Look, then apply.** `preflight` shows what `apply` would do and changes nothing.

```powershell
.\sch.exe preflight
.\sch.exe apply
```

**4. Open a new terminal and verify.** Start your editor again too: programs that
were open before do not have the variables that `apply` has set. If a new terminal
does not have them either, sign out of Windows and in again. OK means that a
setting counts. GAP says what is missing; often a tool is too old. WEAK means that
there is a limit, or that `sch` could not prove the effect. `--verbose` gives the
reasons in full.

```powershell
cd ~\sch
.\sch.exe verify
```

**5. Undo it**, if you want to. `remove` puts back what was there.

```powershell
.\sch.exe remove
```

Run `verify` in the terminal where you use the tools. In the Command Prompt it is
`.\sch.exe verify` too, in Git Bash `./sch.exe verify`.

### If Windows stops the file

`sch.exe` has GitHub's signature, but none of the kind that Windows looks for.

- A file that the browser saved is marked as coming from the internet. A double
  click on it shows "Windows protected your PC". `sch` is made for the terminal, and
  started there it runs, also with that mark. A download with `curl.exe` has no mark.
- "An Application Control policy has blocked this file" means that Smart App Control
  or a rule of your company allows only programs with a signature that Windows
  knows, or with a good name at Microsoft. `sch` does not run on such a computer yet.

A distribution of WSL is a Linux system that `sch.exe` does not protect. It needs
the `sch` of Linux as well. See [sch and WSL](wsl.md).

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
| `NPM_CONFIG_IGNORE_EXTENSION` | `true` |
| `pnpm_config_minimum_release_age` | `2880` |
| `pnpm_config_minimum_release_age_exclude` | `[]` |
| `pnpm_config_minimum_release_age_strict` | `true` |
| `POETRY_SOLVER_MIN_RELEASE_AGE` | `2` |
| `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE` | `48 hours` |
| `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE` | `deny` |
| `COMPOSER_POLICY_COOLDOWN_PERIOD` | `172800` |
| `COMPOSER_POLICY_COOLDOWN_BLOCK` | `1` |

- If your npm is a version 11 that warns about one of npm's three names with each
  command, `sch` leaves that one out.
- A value of your own that is at least as strict stays, and so does one that is set
  for all accounts. A weaker one is replaced, and `apply` says so. If an `.npmrc` that
  `apply` writes to or Poetry's file has a longer wait of your own, the variable gets
  that one. `sch` does not read files on a network share, so `apply` names a variable
  that goes before your settings there. `verify` looks at all variables, whoever set
  them.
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
| npm 11.10 and later | `min-release-age`, `before`, `allow-git`, in npm 12 also `ignore-extension` | `min-release-age-exclude`, in the npm versions that know it |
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
- **A project's own `.npm-extension.cjs`**, which npm 12 runs at each install, does not
  run, also where its `.npmrc` has `ignore-extension=false`. For one command use
  `npm install --ignore-extension=false`.
- **npm's `allow-git=all`** does not count, so npm stops at a dependency from Git
  with `EALLOWGIT`. `npm install --allow-git=all` lets it in for one command. If a
  project always needs one, use `sch apply --env-layer=false`.

`sch verify` names the files of that kind in the folder where you run it, but not
in a folder on another machine. Look at them before you install anything in a
project that you do not know.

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
and writes files only where no other ordinary account can change them. For a program
that is a `.cmd` file, this includes the files that it names, such as the `node.exe`
and the script beside `npm.cmd`, but not each file that these load. `sch` reads
the owner and the access list for that. The system, the Administrators group,
TrustedInstaller and the domain's administrators count as root does elsewhere.
A file that the Administrators group owns counts as the account's own if the
account is a member.
The top folder of a drive can belong to NETWORK SERVICE too, because Windows
gives it the drives that `Format-Volume` formats.

A new folder directly in `C:\` can be changed by every account. If a tool is
installed in one, for example `C:\Python314` or `C:\tools`, `apply` does not
start it. pip and uv can then get their wait as a fixed date, and `apply` says so.
`verify` does ask such a tool, because your terminal would run it too.

A new folder at the top of a second drive is open to every account as well. If
your home folder, `%APPDATA%` or `CARGO_HOME` lies in one, `apply` refuses and
names the folder. `icacls` shows who can change it. Your settings are only safe
there once the others cannot. For the home folder `V:\Users\ann` of the account
`ann`, these commands do that, in a PowerShell window opened as administrator:

```powershell
icacls V:\Users\ann /inheritance:r /grant 'ann:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls V:\Users /inheritance:d
icacls V:\Users /remove:g '*S-1-5-11' '*S-1-5-32-545'
icacls V:\Users /grant '*S-1-5-32-545:(OI)(CI)RX'
```

The first one gives the folder to its account, the system and the administrators.
Run it for each account that has a folder there, or that account cannot write in it
afterwards. The others are about the folder above: its inherited entries become its
own, those that let all accounts change it go, and all accounts can read there again.

A file in the folder that has entries of its own for others keeps them. `apply`
makes a settings file private when it changes it, but keeps what is in it. So look at
what others could change before you run it: `icacls V:\Users\ann\* /T`.

The same goes for the folder that a program lies in, because Windows looks for
its libraries there first. Other accounts can often add files below
`C:\ProgramData`, so `apply` starts no program from such a folder. The `npm.cmd`
of Node.js prefers an npm that lies in npm's folder for global packages. If an
administrator made that a folder for all accounts, for example with
`prefix=C:\ProgramData\npm`, `apply` does not start `npm.cmd`. It asks the npm that
lies beside it for the settings, and reads the version from a `package.json`.

`apply` and `remove` follow a junction or a symbolic link only if no other account
made it or can change it. `verify` follows one in `PATH`, as your terminal does.

New files are private to the account, the system and the administrators where
the folder would let others in. A file that is replaced keeps its access list,
unless that lets another account change it. Then only your account, the system and
the administrators can open it afterwards. The same goes for an `.npmrc` that
another account could read, because it can hold a password. `remove` does not let
them in again. What `sch` writes
belongs to your account, also where the file belonged to the Administrators group
before. It stays hidden, read-only or encrypted if it was. NTFS compression and
additional data streams are lost.

Windows does not let a file be replaced while another program holds it open in
the usual way. `sch` tries again for two seconds. If its record is held open,
`apply` and `remove` change nothing and say so. For another file they say which
one is left as it was. Close the program and run the command again.

## Other drives

A home folder, or a folder that `CARGO_HOME`, `APPDATA` and the like name, can lie
on another drive:

| Place | What `sch` does |
|---|---|
| NTFS or ReFS, a Dev Drive, a drive letter of `subst`, a volume in a folder such as `C:\mnt` | as on `C:`. For `C:\mnt` other accounts must not be able to change the folder itself, or they could lead it elsewhere |
| A drive letter for a network share (`Z:`) | as on `C:`, while the share is there |
| A drive without permissions (FAT32, exFAT) | A home folder or a tool's folder: `apply` is refused, says why and changes nothing. If only `HOME` is there, `apply` leaves out the settings that would go there and says so |
| `\\server\share` | As the home folder (`USERPROFILE`): `sch` is refused and says why. In any other variable: `apply` leaves out the settings that would go there and says so, and `verify` shows a GAP for the tools that look there |

If a share is away when you run `sch remove`, it says which files it could not
reach. Run it again when the share is back.

If a company puts home folders on a drive (`HOMEDRIVE` and `HOMEPATH`), git
reads its settings there. The package managers use `%USERPROFILE%`. `sch` does
the same.

You can start `sch.exe` from any of these places, and work on projects there.
`verify` names the settings of a project on each of them but one: in a folder on
`\\server\share` it says that it did not look for a project. Give the share a drive
letter to have it looked at. The folder of a cache (`UV_CACHE_DIR`,
`NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`) can be on any drive.

## If sch is ended in the middle

After Ctrl+C or when its window is closed, `sch` finishes the step it is at and
saves its record. If it is ended from the Task Manager, each file is still the
old one or the new one, but the record is not complete. The file
`.sch-apply-pending` in your home folder then stays, and `apply` and `remove`
refuse until you have
[put things in order](README.md#design-principle-for-safe-removal). It also stays if
`remove` has put files back and then cannot save its record. The old files are
in the private copies beside the new ones. Unfinished files have names that start
with `.sch-tmp-`. The next `apply` that works deletes them. One can hold your whole
`.npmrc`, so if you do not run `apply` again, delete them yourself.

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
- Files on `\\server\share` without a drive letter, and a home folder on a drive
  without permissions (FAT32, exFAT). See [Other drives](#other-drives).
- Checks on a share of another machine: the tests make theirs on the machine itself.

## Tests

The workflow `.github/workflows/windows.yml` runs on Windows Server 2025 (x64)
and Windows 11 (ARM). See [TESTS.md](../../TESTS.md#windows). GitHub has no Windows 10.
There the same scripts were run by hand, on one machine with Windows 10 Pro 22H2
(x64) and Windows PowerShell 5.1: in an ordinary account and in one of an
administrator, with a space and an umlaut in the account's name, and with the real
package managers.
