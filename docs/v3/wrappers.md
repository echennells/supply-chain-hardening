# Personal command wrappers

Use this option for tools that need flags on each invocation. It applies
to the current user on Linux and macOS. The existing executables stay in
place. Each selected name in `~/.sch/bin` is a private copy of the trusted
`sch` executable. Budget one copy per name and refresh after upgrading sch.

## Dedicated agent hosts

Use `--agent-host` only on machines dedicated to the agent. It sets
`UV_EXCLUDE_NEWER` for accounts loading the system profile. This can affect a
project's locked dependencies. The wrapper installation is specific to the account running
sch. Use the [full installation prerequisites](../../README.md#full-installation)
and run these commands as the agent account. Review the preview before applying.

```sh
sch preflight --agent-host
sch apply --agent-host
```

* The default selects installed copies of Bun, bunx, Cargo, Composer and
  Deno on PATH. A machine with none of these tools gets a note and can
  still apply other settings. Reapply after installing a tool.
* A tool that sch does not take, such as one in a folder that others can
  write to, gets no wrapper and a note. The rest is applied. On a Mac this is so
  for tools from Homebrew where its folders are open to the administrators.
* The wrapper of Composer blocks the plugins of every project, and there is
  no way yet to allow them for one. A project that is built by a plugin,
  such as a new one of Symfony, stays unfinished, and a fresh clone of one does
  not start: `vendor/autoload_runtime.php` is missing. If you trust the project
  and the plugins that it allows, create or install it yourself with the full path
  of Composer. That goes past the wrapper and runs the code of the plugins and, with the
  variable below empty, the scripts of the project. In a shell
  without the wrappers `command -v composer` shows the path. If it is `/usr/bin/composer`, a new
  project takes `COMPOSER_SKIP_SCRIPTS= /usr/bin/composer create-project
  symfony/skeleton app`, and a clone takes `/usr/bin/composer install`. The wrapped Composer
  works in that project afterwards, as long as `vendor` stays. A Symfony bundle that it adds
  comes without its settings files, because a plugin writes those too. Automatic scripts are
  skipped too, so a new Laravel project has no `.env` and no key yet. That
  second part comes from a variable that every full `sch apply` sets, with or
  without wrappers. For one command, leave it out: `COMPOSER_SKIP_SCRIPTS=
  sch exec -- composer run-script post-root-package-install`, and then the same with
  `post-create-project-cmd`.
* Socket stays off unless explicitly enabled. A previous opt-in survives
  refresh. Use `--intel=sfw` for npm and Cargo filtering.
* `--wrappers=false` skips installation and refresh. It leaves previously
  installed files and the current PATH alone. An explicit `--wrappers`
  requires at least one eligible tool. Custom plans and `--skip-refused`
  require opting out of the agent wrapper default.
* Root skips the personal default and refuses explicit wrapper requests.
  On shared hosts and accounts without sudo, use the personal setup below.

## Start a service with wrappers

After installing wrappers, place `sch exec --` before the service's normal
command. Use the same account, HOME, configuration directory and underlying
tool PATH as the installation. For example, if sch and your agent are
installed in these locations, the service can run the following command.

```sh
/usr/local/bin/sch exec -- /opt/agent/bin/agent
```

The launcher checks the personal record, file hashes, modes, tool lookup
and any required Socket helper before starting the command. The underlying
package managers must resolve outside project directories, including when
reached through a symlink. A missing or edited wrapper, a tool installed since
the last apply, or a missing helper stops the launch with exit 126. A tool that was
uninstalled does not. One that sch does not take is named in a line, and the
command starts, unless it had a wrapper before: a tool whose folder was closed at the
last apply and is open to others now stops the launch. Close the folder again, or
remove your files with `sch remove --home-only` and apply again.
Run `sch verify` and review the affected paths before refreshing.

`sch exec` puts the private directory first on PATH for the command and its
children. It passes arguments and open descriptors on, such as the sockets
that systemd gives a service, and preserves the program's exit status. Use a command name or a clean absolute path. Call wrapped tools
by name, for example `sch exec -- cargo build`. To inspect the resulting
session, run `sch exec -- sch verify` with sch on PATH.

The launcher leaves the parent shell and startup files alone. A service
that never loads the system profile still needs its own environment
settings. The launcher checks the wrappers only. Code can change PATH
later or invoke an underlying tool directly.

### Agents that start a login shell for each command

Codex runs each command in a new login shell (seen with 0.180.0). That shell reads
the profiles of the system and of the account again. These can set PATH anew, as
that of Debian always does, or put other folders first, such as those of Rust or of
a Node version manager. The wrappers are then passed by, also after `sch exec`.
Codex has a setting against it. Put this at the top of `~/.codex/config.toml`, before
the first `[section]`:

```toml
allow_login_shell = false
```

Then start Codex with `sch exec -- codex` from a login shell, which has the settings
of the profile. With that, all wrappers were in place under Bash and zsh. Claude Code 2.1.358,
Gemini CLI 0.74.1, OpenCode 1.19.6, Pi 1.12.0 and Qwen Code 0.35.1 kept them without a
setting.

`sch exec -- sch verify` shows the session that the agent is started with, not the
shells that it starts. To check those, let the agent itself run `sch verify`: a
passed-by wrapper is a **GAP** there.

### Agents that you cannot start yourself

A hosted agent often runs each command as `bash -c COMMAND`. That shell reads no
startup file. So a line in `~/.bashrc` does not put the wrappers on its PATH, and it
gets none of the variables of the system profile, such as `UV_EXCLUDE_NEWER`. The
settings files of the package managers still work there. For the wrappers tell the
agent to put `sch exec --` before the command, for example `sch exec -- cargo build`.
For more than one command use `sch exec -- bash -c 'cd app && bun run dev'`. `sch exec`
does not add the variables. If the agent runs as root, there are no wrappers.

## Preview and activate

Start as the account that runs the tools, with the actual package managers
on PATH. Use a trusted build of sch in a trusted directory. For a personal
installation run the following commands, reviewing the preview before apply.

```sh
sch preflight --home-only --wrappers
sch apply --home-only --wrappers
export PATH="$HOME/.sch/bin:$PATH"
sch verify
```

These are regular sch installs. They include the other personal settings.
Omit `--home-only` on both commands if you also want the normal system
settings. The wrappers stay personal in either case. Root refuses to install
or execute them. Custom plans and `--skip-refused` cannot install them.

The option leaves startup files alone. Put the PATH entry in each intended
session or service. Check again after activating a version manager. Use
absolute PATH entries. The first executable after excluding the wrapper
directory must pass sch's trust checks. An unsafe path, or an entry before the
tool that is not absolute, stops the command. The underlying tool runs as you, with your environment
and working directory. Arguments go directly to the executable.

`sch verify` checks the installation record, digests, permissions, the
session's PATH order, the underlying executable and any required helper.
**STATIC** means the files and lookup agree. It cannot prove a command
actually went through the wrapper, the tool honored the flags, or a remote
service was available. A shell alias, function, absolute executable,
different PATH or direct `php composer.phar` call can bypass a wrapper.
This guards against accidental fetches and execution. Code running as the
same account can still change its own files.

## What changes

| Tool | Wrapped behavior | Important limits |
|---|---|---|
| Bun and bunx | Add `--no-install` for runtime imports, `bun x` and `bunx`. For Bun also add `-c=`, so that `auto` in the `bunfig.toml` of a project cannot switch the downloads on again. A line says so when `bunx` or `bun x` is asked for a tool that is not there, or for one with a version (`vite@6`), which Bun takes from nowhere else. Add the tool to the project and call it without a version. | Explicit package management such as `bun add` still works, and `bun create NAME` still fetches and runs the package it names. Local code can run. `bun run --bun SCRIPT` puts Bun itself first on the PATH of that script, so a `bun` or `node` in it goes past the wrapper. `bun = true` under `[run]` in the project's `bunfig.toml` does the same for all its scripts, and `sch verify` then reports a weaker grade for that project. Bun stops at a `bunfig.toml` that is not valid, also for scripts and files that it would run without the wrapper. Before Bun 1.1.44 `bunx` ignores the flag, and `sch verify` reports a gap. See [Bun auto-install](https://bun.com/docs/runtime/auto-install). |
| Composer | On an agent's machine only (`--agent-host`). Add `--no-plugins`. Add `--no-scripts` to everything but a script that you call by its name. Abbreviations such as `composer req` work as usual. For a new project, and for one that allows plugins, a line says what was left out. | A script of the project whose name is also one of Composer's own, or the start of one (`check`, `req`), is refused: use `composer run-script NAME`. Before Composer 2.2 only the commands that install or remove take `--no-scripts`. See [Composer CLI options](https://getcomposer.org/doc/03-cli.md). |
| Deno | Set `--minimum-dependency-age` on run, common script paths, cache, install, test, compile, eval, bench, info, check, serve, watch, repl, outdated, update and x. Add `--ignore-scripts` for `deno x`. | The wait is that of sch, in days, or a longer one in `~/.npmrc`. It takes the place of a wait and of the exceptions in a project's `deno.json`. The [requested command](https://docs.deno.com/runtime/reference/cli/x/) can still run. Commands such as `deno task` and `deno add` are outside this list. Deno before 2.8.3 takes the flag for fewer commands and cannot leave out install scripts for `x`, which the wrapper refuses there. Before 2.5.5 there is no such flag, and the wrapper changes nothing. `sch verify` reports `WEAK` for these and for a version it cannot confirm. |
| Cargo | Add [`--locked`](https://doc.rust-lang.org/cargo/commands/cargo-build.html) to build, check, run, test, bench, doc, rustc, rustdoc, tree, fetch, package, publish, clippy and fix where the project has a `Cargo.lock` beside its `Cargo.toml` or that of its workspace, and always to install. Respect `--frozen` and `--offline`. | A project without a lock file is built as usual. After an edit of `Cargo.toml` Cargo stops until the lock file fits again: `cargo update --workspace` does that. The wrapper says so if the `Cargo.toml` of the package or of the workspace is the newer one, not for that of another member. Writers such as `generate-lockfile`, `add` and `update` remain available. `cargo install` depends on the published lockfile. This flag sets no minimum age for the selected crate. Custom commands and project aliases are outside this list. |
| npm | With `--intel=sfw`, send installs, `ci`, `exec` and other potential registry requests through Socket. | Local commands such as `config`, `--version`, `run` and `test` stay direct. This adds neither an `npx` wrapper nor an interactive npq prompt. |
| pip and pip3 | Keep the native installer and report missing age support. | See the [seven-version pip comparison](pip-compatibility.md). |

## Optional Socket Firewall

[Socket Firewall Free](https://docs.socket.dev/docs/socket-firewall-free)
adds checks for known malicious packages on supported downloads. It is a
separate decision from a minimum age or a lockfile. It involves an external
service. Review what that service can see and your network requirements.
Install and maintain a trusted `sfw` separately, outside any project.
Confirm it works for this account, including access to its cache.

```sh
sch preflight --home-only --intel=sfw
sch apply --home-only --intel=sfw
export PATH="$HOME/.sch/bin:$PATH"
sch verify
```

This implies `--wrappers` and needs npm or Cargo. Cargo builds and installs
as well as update, add, remove, generate-lockfile, vendor, search and info
use the helper. sch records the helper's absolute path, checks it before
use and never retries a failed call without it. A missing helper stops
protected commands with exit 126. The helper controls its own downloads,
network failure behavior and block decisions. Packages already cached
locally may never be screened. sch does not download or update the helper.

## Refresh or remove

* Apply again with `--wrappers` after adding tools, after a new version of
  Deno or Composer, changing the age or upgrading sch. `sch verify` reports
  `WEAK` for a wrapper of another build of sch or made for another version. This retains a previous Socket choice. Review a moved
  helper before explicitly selecting its new path with `--intel=sfw`.
  If the policy file is missing but wrappers remain, choose the provider
  explicitly to restore the policy.
* For ordinary installs without `--agent-host`, omitting both switches
  leaves existing wrapper copies and policy alone.
  To turn off Socket, use `--wrappers --intel=none` with your chosen scope.
  A previously installed npm wrapper then forwards directly to npm.
* A tool that was uninstalled keeps its wrapper, which answers that the tool is
  not installed (exit 127).
* To stop using all wrappers in a session, remove the PATH entry and any
  `sch exec --` prefix in the service command.
  To undo **all personal sch changes**, preview `sch remove --home-only --dry-run`
  and then run `sch remove --home-only`. Remove any PATH entry you added.
  Removal preserves files edited since installation. Review those separately.
