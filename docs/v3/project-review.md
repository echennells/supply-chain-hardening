# Project checks before a build

Use `sch scan` before trusting a workspace, installing dependencies, or
launching a build. It reads selected files as data and reports patterns worth
reviewing. No installation or configuration change is required. A report
without findings cannot establish that a checkout is safe. The scan also says
what `sch` itself can stop in the project, see
[notes](#what-sch-can-stop-in-the-project).

| Task | Command | Platforms |
|---|---|---|
| Scan working files offline | `sch scan --extended --json ./project` | Linux, macOS, Windows |
| Add the file scan to host verification | `sch verify --project --extended` | Linux, macOS, Windows |
| Include locally known Git tips | `sch scan --all-branches` | Linux, WSL, macOS |
| Review a public or private Git remote | `sch scan --remote "$url" --all-branches` | Linux, WSL, macOS |

On native Windows use a local directory. Git modes need a trusted
`/usr/bin/git` and return incomplete when unavailable. A Linux installation
in WSL can use those modes.

## Isolate unfamiliar projects

An ordinary merge can bring old changes back after cleanup.
[Apiiro documents repeated infections](https://apiiro.com/blog/polinrider-north-korea-worm-forged-github-commits).

After cloning, pulling or switching branches, review files **before**
trusting a workspace, installing, building or starting the app. An explicit
npm script can still execute project code with install scripts disabled.
An imported dependency can also run when the application loads. This scan
does not trace imports, establish who pushed a commit or detect a compromised
machine. Run unfamiliar code in a disposable, unprivileged environment
without host home directories, tokens, SSH agents, container sockets or
cloud metadata access. Restrict outbound traffic. Keep editor automation off
until you have reviewed the workspace.

If a suspicious revision already ran, stop using the environment, preserve
logs and identify which secrets were reachable. From a clean device,
[review account access and revoke affected credentials](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/preventing-unauthorized-access).
Review other branches, builds and published artifacts before reuse.

## Start with files on disk

Use an ordinary account, a trusted build of sch and a quiet copy of the project.
Choose the directory that contains the whole project, including its workspace
settings. The scanner descends from there. It does not read parent directories,
but it looks for the names of a few project files in them, up to your home folder:

* Without a `package.json` in the scanned folder, npm, Yarn and Bun run the scripts
  of the next one above. The scan then reports `unread` and is incomplete.
* With its own `package.json`, the scan reports `parent-project` for review when a
  folder above holds a manifest or settings of a package manager, Cargo, rustup, mise
  or asdf, since these can apply here too.

```sh
sch scan /path/to/project
sch scan --json --strict /path/to/project
```

The local file scan reads selected files without starting any package tool. It includes
untracked and ignored files. It skips `.git` and `node_modules`, does not
descend through symbolic links and reports unreadable candidates. It returns
0 for a completed check without high findings, 1 for high findings and 2
for an incomplete check or usage error. With `--strict`, review items also
return 1. Incomplete takes priority. When you have looked at an unread file
yourself, name it with `--accept-unread FILE`, with the path as in the report. It
stays in the report as `accepted` and no longer makes the scan incomplete. You can
repeat the option. It accepts that file on every branch of the scan, also after a
later change, but no folder, no limit and no other kind of finding. Look for `complete`, `files_examined`,
`branch_tips_examined` and `findings` in JSON. A zero file count means
nothing matched the selected filenames.

Candidate filename matching ignores case on every platform, including in
Git trees. It also accepts other spellings that a Mac volume opens as the same
name, such as one character for `fi`. Paths in the report and package directories keep their original
spelling. Structured settings use exact JSON key names. An uppercase alias
cannot replace a recognized field. Duplicate keys or a `__proto__` key in
a parsed object can make the check incomplete. For package addresses, each of the
values counts.

One file that cannot be read makes the whole scan incomplete, also broken test
data of a large project. Look at it, and then leave it out with `--exclude`, which
takes a file or a folder of the project and can be given more than once. The report names what
was left out.

```sh
sch scan --exclude tests/fixtures /path/to/project
```

A link, junction or submodule at a selected path or recognized automation
directory makes the scan incomplete. Other skipped links and submodules
are counted in `skipped_links`, with up to eight `link_examples` in JSON.
Inspect these separately. A complete scan only covers the selected scope.

## Inspect old branches before merging

From the root of a known local clone with **trusted Git metadata** and a
trusted, patched system Git (2.32 or newer), run the following.

```sh
sch scan --all-branches --json
```

This adds local branch tips and locally stored remote-tracking tips to
the working tree scan. The project can contain untrusted source code.
The local Git database, configuration and worktree pointers must be trusted.
For an unfamiliar directory received with its own `.git`, use the file scan
only. The optional branch mode uses the system `/usr/bin/git` with a restricted
environment and reads trees and raw blobs. It never checks out a branch,
refreshes refs, fetches missing objects or asks for credentials. Findings name
the ref and commit. Multiple refs pointing at one commit retain their own
tips and findings. Their files count once in the overall total and once in
each tip summary. Unlike installed dependencies on disk, files committed
under `node_modules` are eligible for the same checks as other tracked files.

Coverage depends on which refs are present locally. Compare them with the remote
inventory separately. Deleted refs, earlier commits, tags, submodule contents
in Git trees, unfetched branches and server-side push records are outside this
check. For an investigation, consult the hosting service's audit records
and compare affected commits with known good copies.

## Inspect remote Git tips

Choose the canonical HTTPS URL of a trusted Git server yourself. Never take
the destination or a credential from files in the repository being reviewed.

```sh
sch scan --remote "$url" --json
sch scan --remote "$url" --all-branches --extended --json
sch scan --remote "$url" --auth-stdin --json < "$protected_credential_file"
```

For a private repository on a public host, `--auth-stdin` accepts one
`username:token` record (printable ASCII without spaces, up to 8 KiB, with
optional line ending) on a pipe or file. Use a read-only token scoped to
the chosen repository. Keep the credential outside the checkout. The scanner
does not prompt, read an interactive terminal, use Git credential helpers,
or accept credentials in the URL. Use a local clone when authentication
requires SSH, SSO, a private network, a proxy or a custom port.

Only `--remote` enables the network. It requires Git 2.32 or newer with
[smart HTTP](https://git-scm.com/docs/gitprotocol-http) and shallow clone
support. It does not call a hosting API, follow redirects, use a proxy or
send project files to the server. Use a public DNS hostname with a simple
repository path and no query, fragments or port. The client rejects local
and private destination addresses, special-use ranges and IPv6 translation
networks. This can exclude legitimate translation-only networks. Local
routing can still redirect a public address. Use independently trusted DNS and TLS
settings. Do not expose the CLI as a service for arbitrary submitted URLs.

The system Git makes a shallow [bare clone](https://git-scm.com/docs/git-clone)
in private temporary storage under `/tmp`. A short-lived loopback listener
accepts Git discovery and read requests with a per-run session header.
The parent process supplies optional authentication only to the selected
upstream HTTPS endpoint. It limits the total upstream response bodies to
64 MiB, each request body to 2 MiB and the number of requests to 16.
The relay passes bounded gzip negotiations to the selected server without
expanding them. Disk limits and HTTP request limits are separate.
The 60-second remote budget includes transfer and inspection. These limits
do not bound the expanded size of Git objects or all temporary disk usage.
Use a disposable environment and filesystem quota for unfamiliar projects.
The scanner attempts cleanup after errors and normal interrupts. A forced
kill or host crash can leave a temporary directory behind.

The default scan covers the remote's default tip. With `--all-branches` it
covers the advertised branch tips. It neither checks out a worktree nor
initializes submodules. Inspect the JSON `tips` list for each ref, commit,
file count and completion flag. A remote scan cannot be combined with a
local directory or `--baseline`. Check the local checkout separately to
include uncommitted files, locally generated settings or untracked work.

## Compare with a reviewed commit

In a clone with the same Git trust requirements, set `reviewed_commit` to a
full lowercase commit ID already present locally. Obtain it from a trusted
record of a reviewed version. A branch name or the current tip alone cannot
establish that history is intact.

```sh
sch scan --baseline "$reviewed_commit" --json
sch scan --baseline "$reviewed_commit" --all-branches --json
```

Only local `scan` takes this option. It compares matching paths in the working
tree and each requested branch tip with the same reference. Other rules
still report pre-existing indicators. The reference is recorded in
`baseline`. An unavailable commit makes the scan incomplete.
An unrelated unreadable file in the current tree does not erase confirmed
hook and source changes. Inferring a deletion requires complete coverage.

The comparison recognizes simple `.env`, `.env.local`, `.env.production`,
`.env.*` and `.env*` patterns and their simple negations in each `.gitignore`. It does not read secret
files or implement all [Git ignore semantics](https://git-scm.com/docs/gitignore).
Check other patterns, negations and files already tracked. A removed rule
alone cannot show that a secret was committed.

## Opt into broader checks

```sh
sch scan --extended --json /path/to/project
sch scan --extended --baseline "$reviewed_commit" --all-branches
```

`--extended` is optional on `scan` and `verify --project`.
Each rule below produces a review item. The two comparison rules also need
a local `scan --baseline`. Review items only affect the exit status
when you request `--strict`.

| Signals | What to review |
|---|---|
| `policy-override` | A setting in `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml` or `bunfig.toml` may enable install scripts, shorten a release-age delay to less than one day, or leave all or nearly all packages out of it. Check the actual tool version and setting precedence. These findings do not change host scores. |
| `project-plugin`, `agent-command` | Yarn plugins, pnpm config dependencies, a pnpmfile, `.npm-extension.cjs` or project-selected agent commands. Review the sources before using the tool. |
| `agent-hooks`, `workspace-server` | Project Claude settings and local MCP commands in selected VS Code, Cursor or project files. Inspect the triggers and arguments before enabling them. |
| `container-host-init` | A [development container initialization command](https://containers.dev/implementors/json_reference/) can run on the host. |
| `download-pipeline`, `network-and-process` | Selected build or startup files contain a download piped to an interpreter or network and process markers within four lines. A command that goes on in the next line is read as one. A file that is saved first and started by a later command is not found. These matches can include legitimate tooling and strings. They do not establish data flow. |
| `tool-override` | A project file selects a program, a module or a variable such as `NODE_OPTIONS` for npm, pnpm, Yarn, Bun, Cargo, rustup, mise, asdf, Corepack, a VS Code task or terminal, or an agent. Inspect what it selects. |
| `tls-disabled`, `source-transport` | Inspect certificate settings, proxies or dependency origins in selected npm, Yarn, pnpm, Bun, Cargo and submodule files. |
| `native-helper`, `python-startup`, `external-generator` | Check a binary signature in a tool directory, a Python startup module or an external Go generation directive. A directive requires a separate generation step. |
| `hook-change`, `source-change` | With a reviewed baseline, check newly introduced or edited npm hooks and selected dependency origin lines. Matches include additions and edits to lists, with limited syntax handling. |

See the [selected filenames](../../internal/projectscan/extended.go) and
[baseline comparisons](../../internal/projectscan/changes.go). A match can be
legitimate. The scanner does not parse arbitrary programs, resolve transitive
imports, evaluate instructions in natural language or classify executable
contents.

Settings are read as YAML, TOML, or the format of npm or Yarn 1, so quotes and
different formatting do not change the result. A file that sch cannot read exactly,
for example one with YAML anchors or an `.npmrc` name with a variable, is `unread`.
Some settings are outside the scan: a `.env` file, which can hold secrets, a file that
another setting names, and the settings of your own account.

### What the source check looks for

With `--extended`, the scan also reads the source files of the checked out project
and looks for a few forms from published attacks on source repositories. It does
not judge what the code does. To judge the code itself, use a tool made for that,
such as [GuardDog](https://github.com/DataDog/guarddog).

| Rule | Evidence | Severity |
|---|---|---|
| `hidden-text` | 32 or more characters in a row that no editor shows | High |
| `padded-source` | Code after a gap of 200 columns or more, also at the start of a line. Looked for in source files, hooks, a `Makefile` or `Dockerfile`, GitHub workflows, files without an ending that start with `#!`, and the commands in `package.json` and VS Code tasks. Review if the text behind the gap is only words and simple signs without brackets, as in a table or a picture, if it is only the end of an import (`from "NAME"`) in a column of its own, if the line starts with `*` as in a long comment, or if the lines before it go in step by step, as in deeply nested code | High |
| `hidden-loader` | `require` stored under a short global name, or names as a code mangler writes them | High in a build configuration, an `init` file or a helper in `.vscode`, otherwise review |
| `download-pipeline` | A VS Code task that starts when the folder is opened, or that such a task names in `dependsOn`, and gets something with `curl`, `wget`, `Invoke-WebRequest`, `Invoke-RestMethod`, `Start-BitsTransfer`, `DownloadFile`, `bitsadmin`, `certutil`, `msiexec`, `mshta` or `regsvr32`. What it does with it is not looked at. Your own machine and your own network do not count. An address in a variable does, because the scan cannot tell where it leads. An encoded text that such a task decodes and runs in one command counts too, with a shell or with `node -e`, `python -c` and the like | High |
| `long-line` | A line of more than 3,000 characters in a build configuration | Review |
| `decoded-code` | Code that decodes a text and runs it at once, also as `node -e`, `python -c` and the like in a shell script, a hook, a `Makefile`, a `Dockerfile` or a workflow. Code that runs a text with `require` at hand. In a build configuration, any text that is run as code | Review |
| `environment-upload` | Code takes all environment variables at once near a network call, and the scan does not see that they stay on the machine. They stay there if the code only uses single ones, prints them, gives them to a program that it starts, or hands them to a function of its own. The scan does not look into that function. A text made of all of them counts as sent unless it is printed, also if it goes to a file first. So do `env \| curl` and the like in shell scripts | Review |
| `encoded-address` | A web address in base64 in a `.env` file | Review |
| `unsafe-yaml` | A YAML file that asks Python to build an object | Review |
| `python-startup` | A `.pth` file with an `import` line, outside of a Python environment | Review |
| `workflow-secrets` | A GitHub workflow that hands over all secrets with `toJSON(secrets)`, sends one as data with `curl` or `wget`, or contacts a bare network address. It runs at GitHub, not on your machine | Review |
| `history-rewrite` | A script that sets a date, changes the last commit and forces a push | Review |
| `lock-source` | A `package-lock.json` entry without encryption, without a checksum, with the files of another package, under a name that nothing in the file explains, or from an address that does not name the package. Files of npm 6 are not checked for checksums and names | Review |
| `skill-modules` | A skill for an AI agent that brings its own packages | Review |
| `editor-trust` | Project settings that ask the editor to start tasks or trust every folder | Review |

On 284 public projects, one had high findings: it carries known malware. Seven
of these rules also marked ordinary code, in thirteen projects, all as review.

Limits:

- The source check reads files on disk only, not other branches or a remote
  project. Files that the scan reads anyway are checked there too.
- It reads the usual endings of JavaScript, TypeScript, Python, Ruby, PHP, Go, Rust,
  Lua, Perl, shell, PowerShell, batch and YAML files, `.env` files, files without an
  ending, and the texts that AI agents take as instructions, such as `AGENTS.md`. In a
  `README.md` it looks for hidden text only.
- Some rules know only some languages. `hidden-loader` looks at JavaScript and
  TypeScript. `decoded-code` also knows Python, PHP, Ruby, Perl and PowerShell.
  `environment-upload` knows JavaScript, TypeScript, Python, Go and Rust.
  It knows all variables by their usual names, `process.env`, `os.environ`,
  `os.Environ()` and `env::vars()`, and the usual network calls, such as `fetch`,
  `requests` and every `.post(`. Code that uses other names is missed, and so is code
  with the call far away from the variables or in another file.
- It does not read `node_modules`. It does read a Python environment that lies in the
  project.
- The report counts the programs and the `node_modules` folders that it did not read.
- The notes do not look at `package.yaml`, which pnpm also reads.
- A file without an ending counts as a program, and is not read, if it has a zero byte
  near its start and does not begin with `#!`. So does a large `.pth` file that begins
  like a model. Any other large `.pth` file with a zero byte makes the scan incomplete.
- A file of more than 16 MB, or more than 1 GB of source code, makes the scan
  incomplete.
- Code without one of these forms gets no finding. No finding does not mean that a
  project is safe.

### What a setting can stop, and what only the scan can show

A package manager setting works only when a package manager starts the code.
MEASURED with harmless projects, each in a container without network:

| A cloned project starts its own code | Without `sch` | After a full `sch apply` |
|---|---|---|
| Install script, npm 11 | It runs | It does not run |
| Install script, npm 12 | It runs | It runs. Use `npm install --ignore-scripts` |
| Install script, pnpm 10 | It runs | It runs if `sch` found npm 12 on the machine, otherwise not. Use `pnpm install --ignore-scripts` |
| Install script, pnpm 11 and 12 | It runs | It runs. Use `pnpm install --ignore-scripts` |
| Install script, Bun | It runs | It runs if `sch` found npm 12 on the machine, otherwise not. Use `bun install --ignore-scripts` |
| Install script, Yarn 1 | It runs | It runs. Use `yarn install --ignore-scripts` |
| Install script, Yarn 4 | It runs | It runs. Use `yarn install --mode=skip-build` |
| Its own `git` program in `.npmrc` | npm 11 runs it | It does not run |
| Its own `.npm-extension.cjs`, npm 12 | It runs | It does not run |
| `.pnpmfile.cjs` | It runs | It runs. Use `pnpm install --ignore-pnpmfile` |
| Its own copy of Yarn (`yarnPath`) | It runs | It runs. Use `YARN_IGNORE_PATH=1` for one command |
| Yarn 4 plugin | It runs | It runs |
| Composer script that starts by itself | It runs | It does not run |
| `setup.py`, a Python build backend, `build.rs`, `Gemfile` | It runs | It runs |
| A build configuration, a test, an npm script that you start | It runs | It runs |

"Install script" stands for these names. MEASURED with an install without arguments
that also installs a package, in the project itself:

| Tool | Scripts that it starts |
|---|---|
| npm 11 and 12 | `preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, `prepare`, `postprepare`, `dependencies` |
| pnpm 10 to 12 | `pnpm:devPreinstall`, `preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, `postprepare` |
| Bun | `preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, `postprepare` |
| Yarn 1 | `preinstall`, `install`, `postinstall`, `prepublish`, `prepare` |
| Yarn 4 | `preinstall`, `install`, `postinstall` |

An install at the top of a workspace also starts `preinstall`, `install` and
`postinstall` of its packages, such as those in `packages/*`, and all but Yarn start
their `prepare`, pnpm also `preprepare` and `postprepare`. MEASURED with one package manager on the machine at a time: what
`sch apply` stops at the top, it stops there too.

Opening a folder is no package manager at all. VS Code starts no task by itself
since version 1.109, unless you allowed it in your own settings. Set
`task.allowAutomaticTasks` to `off` there, also in editors built from VS Code.

## Use the same checks in the host workflow

Run these from the project root. With `verify`, the host still needs trusted
installed tools. The scan stays separate from host counts.

```sh
sch verify --project --json
```

* Ordinary `sch verify` keeps its existing behavior.
  `verify --project` adds `project_scan` to JSON. A high finding contributes
  exit 1 even with `--fail-on=config`. Review items affect `--strict`.
  `--fail-on=never` suppresses status 1. An incomplete check still returns 2.
* For a new project, run `sch scan` once and read the result before you start
  anything. In a script you can join two commands, for example
  `sch scan --extended && npm run dev`. The shell then starts the second one only after
  status 0, which needs a complete scan without high findings. Scan the folder that
  holds the project's `package.json`.
* A clean result is no permission to run a project. The scan knows a set of
  patterns, reads files at one point in time and starts nothing. A program can
  read other files, later changes and the rest of your environment, including
  secrets. Use process isolation when you need a sandbox.
* Use an ordinary account. On Unix these commands refuse project scans
  as root. No files are repaired or quarantined. Use `scan` alone for
  file-only review, since ordinary host verification can start tools.

## What sch can stop in the project

`sch` blocks some things that ordinary projects use, and the tool that stops then does
not always name `sch`. After the findings, a scan of files on disk lists what to expect.
These notes are in the `notes` field of the JSON report. They change neither the exit
status nor `complete`, also not with `--strict`.

| Note | Meaning | What to do |
|---|---|---|
| `install-scripts` | The `package-lock.json` marks packages that have an install script. npm 11 and older run none of them with the settings of `sch`. Optional packages are left out. | Nothing, unless one of the named packages does not work. Then [let that one run](README.md#install-scripts). |
| `own-scripts` | The project has install scripts of its own. npm 11 and older leave them out with the settings of `sch`. npm 12, pnpm 11 and newer and Yarn run them all the same. | Read the script before the first install, or install without scripts as in the table above. If something is missing later, start the script by its name with `npm run`. A line `ignore-scripts=true` in the project's `.npmrc` stops npm, Bun and pnpm 10, MEASURED. pnpm 11 and 12 and Yarn do not read it there. |
| `workspace-scripts` | Other folders of the project hold packages with install scripts. An install at the top starts those of its workspace. The scan does not tell which ones belong to it, since each tool reads the patterns in its own way. | The same. |
| `composer-plugins` | The project allows plugins of Composer. With `--agent-host` the [wrapper](wrappers.md) leaves plugins out. | See the wrapper's guide for what is missing then. |
| `composer-scripts` | Scripts that Composer starts by itself are left out after a full `sch apply`. | `COMPOSER_SKIP_SCRIPTS= composer install` for that command. |

The scan reads files only. It does not look at what is installed or set on this machine,
so a note can also be about something that `sch` does not block here.

## What triggers a finding

| Rule | Meaning | Next step |
|---|---|---|
| `npm-init` | A script in a package manifest invokes `node init`. Review by itself, high with a sibling named `init` or a recognized entry under `init/`. | Inspect the script and its entry point, including the commit that introduced them. |
| `padded-config` | A wide horizontal gap precedes nonblank text in a selected build config. High. | View the entire line with whitespace visible and compare to a known good revision. |
| `padded-helper` | A wide gap precedes text in an extensionless `init` or selected helper under `.vscode`. Review. | Check the full line and callers. |
| `editor-delegate` | A helper directly under `.vscode` invokes an extensionless file there via a recognized runtime. Review. | Follow the chain from the task to the final file. |
| `script-font` | A TTF, OTF, WOFF or WOFF2 file starts with script-like text instead of a binary font header. Review. | Check the source of the asset and how it is loaded. |
| `ignore-markers` | At least two reported repository automation filenames appear as ignore entries. Review. | Inspect the change and push activity. |
| `env-ignore-removed` | A selected ignore pattern is missing or negated compared with the baseline. Review. | Check whether secrets are still excluded. |
| `new-script-prefix` | A new `node FILE &&` command precedes the baseline command in `dev`, `build`, `start` or `test`. Review. | Read the helper and confirm why it now runs first. |
| `python-shadow` | A file has the name of a module that Python loads from the folder where it is started. `pip.py`, `venv.py` and `ensurepip.py` run instead of the real tool when somebody types `python -m pip` or `python -m venv` there. High for these three. Review for a module of the library that these two load from there, such as `logging.py` or `types.py`. Looked for in the scanned folder and in folders with a Python project file. | Read the file and rename it. Until then start Python in another folder, or with `python -P` (3.11 or newer). |
| `runtime-asset` | A package script, a task or a terminal setting starts a runtime or a shell with a font, an image or another media file. High. | Verify the target's type and purpose without launching it. |
| `folder-open`, `hidden-startup` | A VS Code task requests automatic startup, with any trigger other than `default`, possibly with hidden output. Read from `.vscode/tasks.json`, `.vscode/settings.json` and `*.code-workspace`. Review. | Inspect the command, platform overrides and any delegated tasks before granting workspace trust. |
| `parent-project` | A folder above the scanned one holds project files too. Review. | Scan that folder, or check its settings. |
| `unread`, `limit` | A selected file, tree or branch was unreadable or a resource limit was reached. | Resolve the cause or review smaller directories separately. |

[OpenSourceMalware's campaign research](https://opensourcemalware.com/blog/polinrider-redundancy-eslint-gitlab)
describes the overlapping indicators behind these checks. They can also occur
in legitimate projects. The scanner neither attributes a campaign nor interprets
arbitrary shell or JavaScript. [VS Code workspace trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)
and [npm's explicit script behavior](https://docs.npmjs.com/cli/v11/commands/npm-run/#ignore-scripts)
are independent of these checks.

The scan reads commands as `sh` and `cmd` split them, with quotes, redirections,
substitutions and common wrappers such as `env`, `npx` and `sh -c`. It
knows the options of Node, Deno, Bun and TypeScript runners that take a value or load
a module. It expands no variable other than the project folder and the running
Node. This is no complete list of ways to start a file. The scan misses a
command that takes a file name or a program text from another variable, a
substitution or `xargs`, one that changes the folder first, a folder with its own
manifest, a wrapper that it does not know, and a program that loads the file itself.
A task whose whole command is the path of a PDF file is reported only if a task in the
same file starts by itself. Windows shows such a file, but Linux and macOS run it if it
is an executable script.

The [rule list](../../internal/projectscan/rules.go) includes PostCSS, Tailwind,
Vite, Next, Nuxt, Svelte, ESLint, webpack, Rollup, Astro, Babel, Prisma, Prettier,
Vitest and Jest configs with JS or TS extensions including CJS, ESM and TS
variants, along with several tool-specific rc files. The padding threshold
is 160 columns, estimating tabs at four. It includes Unicode spaces and
characters that have no width. Gaps of eight columns or more add up along a
line, and so do gaps that only empty block comments interrupt. After such a gap,
a build config can end in a comment of plain words. Any other text there is a
finding.

VS Code tasks are read from `.vscode/tasks.json`, from `tasks` in
`.vscode/settings.json` and from `*.code-workspace` files, including comments
and trailing commas. A shared command, a task name or a section for one platform
can change what a task runs. The scan checks each command line that they can
form, so it can report one that VS Code would not use. VS Code merges task
settings with `tasks.json`, and the scan reads each file by itself. It therefore
reports `unread` for tasks in `.vscode/settings.json` or below `settings` in a
workspace file. VS Code also uses what it can read of a damaged file. The scan
reports `unread` for such a settings or workspace file if it can name a task,
also when it only has a key twice. It does the same for `taskSelector`, dotted task keys, a `__proto__`
key, a line comment with a Unicode line separator and more than 1 MiB of
combined command text.

pnpm also reads `package.yaml` and `package.json5`, and the scan checks them like
`package.json`. A script text over several lines in YAML is `unread`.
pnpm 10, pnpm 11 and Yarn 1 also run a script that `package.json` gives as a
list, joined with commas. The scan reads such a list in the same way.
Like these tools, the scan replaces invalid UTF-8 in `package.json`.
Bun accepts comments and trailing commas in `package.json`, and Bun and
`node --run` run scripts from some damaged files. The scan reads the first kind.
It ignores a damaged file that cannot name any scripts, such as an empty one,
and reports `unread` for the others.
Only folders named exactly `.git` and `node_modules` are skipped.
Reports show paths, rule descriptions and optional line numbers. File contents
and script bodies are omitted. Review paths and ref names before sharing output.

In a commit, `.gitattributes` can make Git write a file with other bytes than the
stored ones. The scan reports `unread` for a selected file that this can concern, and for
a selected file that Git LFS stores elsewhere, unless it is a font.

Fonts and selected native binaries use a 4 KiB prefix. Git mode streams
these objects and retains only their prefix. The aggregate limit for
selected Git object bodies, including discarded bytes, is 128 MiB.
One invocation allows 512 KiB per other file, 32 MiB combined, 200,000 entries,
48 directory levels on disk, 128 branch tips and 200 findings plus a
truncation notice. Git listings and output are bounded separately. The
45-second local budget is checked between files and inside the slower rules. A scan
that still does not end, such as on a file system that hangs, is given up after ten
more seconds with an incomplete result. A second Ctrl-C ends the program at once.
A scan is a point-in-time observation. Use isolation for unknown code.
