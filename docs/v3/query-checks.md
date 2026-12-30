# What a verification command can establish

The Go verifier checks the installed tool in a controlled environment.
Root uses file checks only, including with `--home-only`. As an ordinary
user, run verification in the account and session that perform the
installation. Check the result for the operation you plan to use.

| Tool | Command family used by user verification | What the result can establish |
|---|---|---|
| npm | Version and plain or JSON configuration listings | Script and age settings, subject to version support, complete output, exemptions and overrides. |
| Yarn | Version and selected configuration keys | Modern script and age settings, including scope and exception checks where supported. Classic cannot establish the same guarantees. |
| pnpm | Version and selected configuration keys | Script, age and dependency settings on supported versions. A different policy for global installs can require a separate warning. |
| pip | [Python layout](#python-startup), then Python module version and pip configuration listing | Support for the cutoff and the applicable command settings. A source restriction in a file alone cannot establish enforcement. |
| Go | Separate toolchain query, then environment JSON with the local toolchain pinned | The selected toolchain setting and checksum policy, including alternate module files and explicit workspaces. The local pin on the second command cannot establish the first. |
| Composer | Tested archive or Linux launcher and implementation, plus trusted files | Compare nested policy, permissions, exceptions and session overrides against rules tested offline. Execution and PHP compatibility remain unobserved. |
| Poetry | No package command | User settings, plus metadata for recognized virtual environments and Linux distribution launchers. Competing records or unconfirmed search paths prevent version attribution. Enforcement stays unconfirmed. |
| Bun, uv, Bundler, Cargo, Deno | Version only | Tool capability. Separate file checks cannot prove which settings an install will use. |
| Maven, Gradle, NuGet | No package command | File and path evidence, with additional session checks for NuGet. |

## Choosing evidence for a tool

Keep guarded queries when they provide useful information without
changing the account. Test what the settings actually do with synthetic
releases in an isolated development environment. On the installed
machine, pip can report its configuration. A relative cutoff in the
calling session is assessed separately. Composer initialization can
change files, so sch uses the tested build and reads its settings
directly. A new package build needs its own checks before recognition.

## Preserving the session

These commands run from the filesystem root with a filtered environment.
The verifier checks project locations and known startup selectors before
using the corresponding tools. It still relies on the user's installed
programs, interpreters and version managers. Those programs run with the
user's permissions. This is not a sandbox or a prediction of a later
shell, a project command or arbitrary command-line overrides.

Preflight and apply also exclude checkout programs during discovery.
They check the ownership of candidate programs and directories, exclude
known helpers linked into a checkout, check direct interpreter paths
and their resolved locations, and follow recognized `env`
interpreter names through the child's search path. Unrecognized
interpreter selection syntax can leave a query unconfirmed. The checks
cannot predict arbitrary commands inside a wrapper. A resolved directory
containing `:` cannot be passed as a single `PATH` entry and is omitted.
Discovery can try an installed copy elsewhere. A later untrusted copy
is excluded from that command’s search path. Discovery reports a skip
if this leaves no usable interpreter. Only verification judges
the command selected by the user's session.

* Yarn Classic 1.22.22 wrote a separate V8 compile cache in temporary
  storage during the Linux version check. Yarn queries disable that
  cache with `DISABLE_V8_COMPILE_CACHE=1` in addition to Node's own
  cache setting.
* Both Go queries send telemetry to an unusable directory through
  `TEST_TELEMETRY_DIR`. With Go 1.25.14 on Linux, setting
  `GOTELEMETRY=off` alone still created local counters. The directory
  override is internal to Go. Test it again when changing Go versions.

## Python startup

Python runs files when it starts: `.pth` files with an `import` line,
`sitecustomize`, `usercustomize`, and `.start` files since Python 3.15.
setuptools, coverage, virtualenv, many Linux distributions and every editable
install (`pip install -e`, `uv sync`) bring such files. sch verify runs none of
them, except [Homebrew's own](#homebrew-startup). It starts Python with `-I -S -B`, which switches them off:

1. The first question is where Python looks for modules. Python's own `site`
   module gives the answer, so the changes of Debian, Fedora and SUSE count
   too. For this question every folder looks empty to `site`, so it finds no
   start file. The answer has the user's own packages unless
   `PYTHONNOUSERSITE` is set, and the folder of the environment, with its
   `pip.conf`.
2. Then sch gives Python those folders in the same order, and starts pip
   twice, for its version and for its settings. That
   is the pip that `python3 -m pip` starts, with the same settings. If that
   Python has no pip, sch puts the same questions to the Python in the first
   line of the `pip` on PATH. Measured
   with Python 3.9 to 3.15 and pip 21 to 26, in environments of venv, uv,
   virtualenv and conda and with the pip of Debian, Ubuntu, AlmaLinux, Fedora
   and openSUSE.

Between the two, sch looks at the folders. It leaves out a folder in a
[project directory](../verify.md#it-never-runs-code-a-checkout-supplies). If
pip itself lies in one, both pip rows are `GAP` and sch does not start it.

What a start file changes in pip is not in pip's answer. It can switch the wait
off, for example with `PIP_UPLOADED_PRIOR_TO=P0D`, or bring another pip. So sch
reads these files, and both rows are at most `WEAK` if there is one that it does
not know. They name up to three: `Python's start files can change this: a.pth,
b.pth`. Read such a file. `python3 -m site` shows the folders, and `python3 -m
pip config list` shows the settings with the start files, which it runs.

These change nothing in pip, and sch knows them by their content. It does not read
the modules that they load, only where Python takes them from:

- the `sitecustomize.py` of Debian and Ubuntu, and Fedora's `abrt3.pth`
- `_virtualenv.pth`, and coverage's `a1_coverage.pth`
- the lines that setuptools writes for `distutils`, for namespace packages, and for
  an editable install that has no `pip`, `sitecustomize`, `usercustomize` or module
  that another of these files loads
- a `.pth` file that only adds folders without a `sitecustomize` or `usercustomize`,
  and without a pip that Python would find first

<a id="homebrew-startup"></a>
Homebrew's `sitecustomize.py` is the exception that sch runs. It is a part of
Homebrew's Python and changes where that Python looks, for example to
`/opt/homebrew/lib/python3.14/site-packages`. So if the library of Python has that
file, sch asks for the folders a second time and lets Python run it first. sch
does so only if the file is, apart from folders and version numbers, one that
Homebrew has published by December 2026. Otherwise it is a file that sch does not
know.

A pip that Python finds only through a start file is not found, and the rows say
so.

Before it starts Python, sch checks both the selected executable and its
resolved location for an adjacent `._pth` file. Such a file can change
the search path and enable automatic site processing even with `-S`.
It also checks the environment record `pyvenv.cfg`, which Python reads even
with `-S`. A link at either of them, or a record that is not clear, leaves both
pip rows at `GAP`, and sch does not start Python. The same holds if the record
names a Python in a project directory.

sch does not start Poetry. It reads the files of the installation, with a limit
on their number and size. A start file leaves the version of Poetry
unconfirmed. The exceptions are Debian and Ubuntu's `sitecustomize.py` and
`distutils-precedence.pth`, with specific contents on root-trusted paths.

This check covers ordinary CPython layouts. It assumes a trusted
interpreter, standard library and installed packages. It cannot
authenticate wrappers or imported code, prevent files changing during
verification or cover Python started by another tool.

## Composer without execution

Discovery and verification identify supported Composer PHARs by reading
a trusted executable through a file descriptor, bounded to 8 MiB. The
[offline tests](../../tests/composer/README.md) use the same list of
[release hashes](../../internal/composer/composer.sha256). For packaged
Linux builds, the trusted launcher must also match the exact installed
archive or the directory digest of the Composer implementation. The
implementation scan reads at most 12 MiB, 1,024 entries and 12 directory
levels. A match identifies tested Composer code. It does not attest to PHP, its other libraries, the
project or invocation. Checking the configuration directly avoids
initializing Composer's home, starting plugins or changing cached sudo
authorization just to check a version. Never fall back to running an
unrecognized launcher.

## When adding or changing a query

1. Identify the precise setting and operation. Compare the actual reader
   or an inert offline operation with both an effective control and a
   weaker override. Check release differences, precedence, partial output
   and errors. Limit the grade to what the evidence establishes.
2. Run as an ordinary user in a disposable environment. Check the first
   and second runs, with and without existing settings. Compare files,
   directories and metadata, and trace writes, subprocesses and network
   attempts. Include caches outside the default configuration directory.
   A clean final snapshot can hide a transient write or another program.
3. Use inert project selectors and private synthetic markers. Verify
   that the selected project program never runs, the normal control
   still runs, and no settings values leak into diagnostics. Retain
   the separate zero-execution checks for root.
4. Withhold an unsafe query and report the limitation. Do not repair
   or delete a user's files after a query to simulate a read-only check.
