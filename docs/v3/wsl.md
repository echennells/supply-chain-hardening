# sch and WSL

A WSL distribution is a Linux system of its own. The `sch` of Windows protects
the tools of Windows, and the `sch` of Linux those of the distribution in which
it runs. If you install packages on both sides, you need both, and the one of
Linux in each distribution.

| Where | Install and check | Take back |
|---|---|---|
| Windows, in PowerShell | `.\sch.exe apply`, then `.\sch.exe verify` | `.\sch.exe remove` |
| Each distribution, in its terminal | [as on any Linux](../../README.md#full-installation): `sch apply`, then `sch verify` in a new terminal | `sch remove` |

`sch` for Linux works in WSL 2. `wsl -l -v` in PowerShell shows the version of each
distribution. In WSL 1 `preflight`, `apply` and `remove` stop and change nothing,
because WSL 1 cannot rename a file without replacing another one. So run `sch remove`
before you change a distribution to WSL 1. If you changed it already, change it back
before `sch remove`, and keep a copy first:

```powershell
wsl --export NAME copy.tar
wsl --set-version NAME 2
```

Keep the copy until you have looked at `/etc/alternatives`. On some machines with
Windows Server 2025 the change back to WSL 2 lost links there. This was seen only while
the files of `sch apply` were in the distribution. The lost links were in the copy.

## Starting a command from PowerShell

Use this form:

```powershell
wsl bash -lic "npm install"
```

The command then has the same variables and tools as in a terminal window of the
distribution. For another distribution than the default one, add `-d NAME` after `wsl`.

Shorter forms leave something out. A full `sch apply` writes settings files and also
sets variables. The variables are what a project cannot change, and only a login
shell loads them. And nvm sets itself up in `~/.bashrc`, which only an interactive
shell reads.

| Started as | Has the variables | Finds the npm of nvm |
|---|---|---|
| A terminal window of the distribution | yes | yes |
| `wsl bash -lic "npm install"` | yes | yes |
| `wsl --shell-type login npm install`, `wsl bash -lc "npm install"` | yes | no |
| `wsl npm install`, `wsl -e npm install` | no | no |
| `bash -c` in a script or an agent that was itself started without them | no | no |
| VS Code with the WSL extension: terminal, tasks and extensions | yes, if its server was started after `apply` | yes |
| A system service of systemd | no | no |
| A container (Docker, Podman) | no, and not the files either | no |

- **Without the variables** your wait and your script block still hold, but a project
  can turn them off, for example with `min-release-age=0` in its `.npmrc`. Composer is
  the exception: its script block is only a variable, so without it Composer runs the
  scripts of any project.
- **Where the npm of nvm is not found**, the npm of Windows can start instead, without
  any setting of the `sch` of Linux. See the next section.

To check a way of starting, run `sch verify` in the same way:
`wsl bash -lic "sch verify"`. It shows whether the variables are there and whether a
tool is the one of Windows.

After `apply`, close VS Code and run `wsl --terminate NAME` once, so that its
server starts again. Containers need [their own installation](../container-images.md).

The table is for bash, the usual shell. **If your shell is zsh**, not even a terminal
window has the variables on Ubuntu and Debian. Put this line into `~/.zprofile`, and
start commands with `wsl zsh -lic "npm install"`:

```sh
emulate sh -c 'source /etc/profile'
```

## When a tool is the one of Windows

WSL adds the folders of Windows to `PATH`. If a session finds no npm of the
distribution, `npm` there starts the one of Windows,
`/mnt/c/Program Files/nodejs/npm`. It reads `C:\Users\...\.npmrc` and nothing that
`sch` wrote in Linux.

`preflight`, `apply` and `verify` name each tool for which this is so, and `verify`
shows a GAP. `command -v npm` shows which npm you have. What to do:

- The distribution has an npm of its own, for example from nvm: start the command as
  shown above.
- It has none: install one there, then run `sch apply` and `sch verify` again.
- You want to use the one of Windows: run `sch.exe apply` in Windows, and check with
  `sch.exe verify` there. See [what a project can change](windows.md#what-a-project-can-change)
  then. The GAP in Linux stays, because `sch` cannot see from Linux whether that copy
  is protected.

What npm in Windows installs with `npm install -g` differs. pnpm 12 and Bun are
programs of Windows, like npm. Yarn 1 and pnpm 11 run with the Node of Linux in a
Linux terminal and read the settings of Linux, so `verify` checks them like any other
copy.

**As root** (`wsl -u root`, or a distribution whose account is root) `sch` reads no
session and starts no tool. So it names no such tool, and `verify` can end with "no
gaps" although npm is the one of Windows. All three commands show a note about this
instead. Look with `command -v npm`, or run `sch verify` as an ordinary account.

## Projects and folders below /mnt/c

- A project may lie there. Your settings hold as in your home folder, and
  `verify` shows the same.
- `sch` writes no settings there, and `preflight` and `apply` start no program from
  there. WSL shows made-up owners and rights for these files. With the mount option
  `metadata`, a folder that every account of Windows can change looks like your
  own.
- `verify` asks the copy of a tool that your shell would start for its version and
  its settings, also one from there. Keep folders that others can change out of
  `PATH`.
- If `HOME` is there, `apply` refuses and changes nothing.
- The same holds for a full `apply` if `CARGO_HOME`, `COMPOSER_HOME` or
  `XDG_CONFIG_HOME` is there. Run it in a session without the variable. In a
  session with it, the tool then finds no settings file from `sch`. `--home-only`
  leaves such a folder out and says so.

## sch.exe in a folder of Linux

`sch.exe` can be started in WSL, and in PowerShell in a folder such as
`\\wsl.localhost\Ubuntu\home\ann`. It is still the one of Windows: it reads and
writes the files of your Windows account, and its rows are about the tools of
Windows. `verify` says so at the end. It cannot tell if the folder has a drive
letter (`net use W: \\wsl.localhost\Ubuntu`).

## Tested

WSL 3.0.5 on Windows 11 and Windows Server 2025, x64: Ubuntu 24.04 and 26.04 and
Debian 13 in WSL 2, Debian also without systemd, and WSL 1. VS Code with version
1.104.7 of its WSL extension, zsh, nvm 0.40.3, Composer 2.11.4, and in Windows npm
11.21.3 with pnpm 11.29.1 and 12.31.0, Yarn 1.22.22 and Bun 1.5.0. The workflow
`.github/workflows/windows.yml` repeats the main part. See [TESTS.md](../../TESTS.md#windows). Not tested: ARM, Podman in WSL,
Docker Desktop, and other distributions.
