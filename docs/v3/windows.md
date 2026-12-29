# sch on Windows

On Windows `sch` protects the account that runs it. Nothing is written for all
accounts yet, so no administrator is needed. A window that was opened as
administrator changes nothing about that: `sch` still writes only the files of
the account.

Run these commands in the terminal where you use the tools, in PowerShell,
the Command Prompt or Git Bash.

```powershell
.\sch.exe preflight
.\sch.exe apply
.\sch.exe verify
.\sch.exe remove
```

`preflight` shows what `apply` would do. `remove` puts back what was there.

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

`sch` keeps its record in `%USERPROFILE%\.config\supply-chain-hardening`.
Inside the record a path is written `/C/Users/ann`, which is `C:\Users\ann`.

NuGet's file starts with `<clear />`, as on the other systems. On a machine with
Visual Studio this also leaves out its source "Microsoft Visual Studio Offline
Packages". That is on purpose: many packages there are not signed, `sch` asks for
signed ones, and with this source such a package stops the restore (NU3004). All
279 packages that came with Visual Studio on the test machine are also on
nuget.org in the same versions, signed. Only a restore without a network needs
the folder.

## What a project can change

What `sch` writes are your defaults. A project that you clone can have settings
of its own, and in most tools those win. It can shorten the wait or turn it off,
for example with `min-release-age=0` in its `.npmrc`. Only pip and `gem install`
take no such setting from a project.
[This table](README.md#young-releases) names the setting for each tool, and
`sch verify` names the files of that kind in the folder where you run it. Look at
them before you install anything in a project that you do not know.

On Linux and macOS a full `sch apply` also sets variables, which a project cannot
change, for npm, pnpm 11 and later, Poetry and Cargo. On Windows `sch` does not
do that yet.

## Who can change a file

The rule is the one of Linux and macOS: `sch` reads settings, starts programs
and writes files only where no other ordinary account can change them. It reads
the owner and the access list for that. The system, the Administrators group,
TrustedInstaller and the domain's administrators count as root does elsewhere.
A file that the Administrators group owns counts as the account's own if the
account is a member.
The top folder of a drive can belong to NETWORK SERVICE too, because Windows
gives it the drives that `Format-Volume` formats.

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

## Other drives

A home folder, or a folder that `CARGO_HOME`, `APPDATA` and the like name, can lie
on another drive:

| Place | What `sch` does |
|---|---|
| NTFS or ReFS, a Dev Drive, a drive letter of `subst`, a volume in a folder such as `C:\mnt` | as on `C:` |
| A drive letter for a network share (`Z:`) | as on `C:`, while the share is there |
| A drive without permissions (FAT32, exFAT) | A home folder or a tool's folder: `apply` is refused, says why and changes nothing. If only `HOME` or `COMPOSER_HOME` is there, `apply` leaves out the settings that would go there and says so |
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

- Settings for all accounts, and variables such as `COMPOSER_SKIP_SCRIPTS`.
  The row "composer lifecycle scripts blocked" is therefore a GAP.
- Podman's settings.
- Files on `\\server\share` without a drive letter, and a home folder on a drive
  without permissions (FAT32, exFAT). See [Other drives](#other-drives).
- Checks on Windows 10, and on a share of another machine: the tests make theirs
  on the machine itself.

## Tests

The workflow `.github/workflows/windows.yml` runs on Windows Server 2025 (x64)
and Windows 11 (ARM). See [TESTS.md](../../TESTS.md#windows).
