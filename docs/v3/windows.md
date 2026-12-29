# sch on Windows

On Windows `sch` protects the account that runs it. Nothing is written for all
accounts yet, so no administrator is needed. If your account is an administrator,
a window that was opened as administrator changes nothing about that: `sch` still
writes only the files of the account. If it is not, such a window belongs to the
other account whose password you typed, and `sch` then works for that one.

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
`sch verify` names the files of that kind in the folder where you run it, but not
in a folder on another machine. Look at them before you install anything in a
project that you do not know.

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

A new folder directly in `C:\` can be changed by every account. If a tool is
installed in one, for example `C:\Python314` or `C:\tools`, `apply` does not
start it. pip and uv can then get their wait as a fixed date, and `apply` says so.
`verify` does ask such a tool, because your terminal would run it too.

A new folder at the top of a second drive is open to every account as well. If
your home folder, `%APPDATA%` or `CARGO_HOME` lies in one, `apply` refuses and
names the folder. `icacls` shows who can change it. Your settings are only safe
there once the others cannot. For a folder `V:\Users` that Windows left open to
everybody who is signed in, these two commands do that, in a window opened as
administrator. The first makes the inherited entries the folder's own, the second
takes away the one for all accounts:

```powershell
icacls V:\Users /inheritance:d
icacls V:\Users /remove:g '*S-1-5-11'
```

The same goes for the folder that a program lies in, because Windows looks for
its libraries there first. Other accounts can often add files below
`C:\ProgramData`, so `apply` starts no program from such a folder. A link whose
access list lets other accounts change it is not followed either.

New files are private to the account, the system and the administrators where
the folder would let others in. A file that is replaced keeps its access list,
unless that lets another account change it. Then only your account, the system and
the administrators can open it afterwards. The same goes for an `.npmrc` that
another account could read, because it can hold a password. What `sch` writes belongs to your account, also where the file belonged
to the Administrators group before. It stays hidden, read-only or encrypted if it
was. NTFS compression and additional data streams are lost.

Windows does not let a file be replaced while another program holds it open in
the usual way. `sch` tries again for two seconds. If its record is held open,
`apply` and `remove` change nothing and say so. For another file they say which
one is left as it was. Close the program and run the command again.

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
- Settings of tools whose folder, `%APPDATA%`, `%LOCALAPPDATA%` or a `HOME` that
  you set, is on a network share. `apply` leaves them out and says so, and
  `verify` shows a GAP.
- Checks on Windows 10, on a home folder on a network share and on a drive
  without access lists (FAT, exFAT).

## Tests

The workflow `.github/workflows/windows.yml` runs on Windows Server 2025 (x64)
and Windows 11 (ARM). See [TESTS.md](../../TESTS.md#windows).
