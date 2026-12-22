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
| Poetry | No package command | User and project settings, plus metadata for recognized virtual environments and Linux distribution launchers. Competing records or unconfirmed search paths prevent version attribution. Enforcement stays unconfirmed. |
| Bun, uv, Bundler | Version only | Tool capability. Separate file checks cannot prove which settings an install will use. |
| Cargo, Deno, Maven, Gradle, NuGet | No package command | File and path evidence, with additional session checks for Cargo and NuGet. |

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

Before launching Python, sch checks both the selected executable and its
resolved location for an adjacent `._pth` file. Such a file can change
the search path and enable automatic site processing even with `-S`.
It also checks the environment record `pyvenv.cfg` before the first
query because Python can consult it during path initialization. If
these checks pass, sch uses `-I -S -B` to ask the interpreter for the
system and virtual environment layouts. It includes the user and
system sites when enabled. A link at either startup configuration file leaves the
layout unconfirmed, even if its target appears to be missing. Checks on
these paths and the site directories reject lookups through `/proc` or
process file descriptors. The site policy is independent of version
metadata.
A normal pip query on the selected interpreter can therefore see a
user-installed pip and a virtual environment's own `pip.conf`.

The check bounds directory listings and reads of `.pth` files. It
checks added paths for customization modules. A redirected record or
a missing or redirected directory in a path entry leaves the result
unconfirmed. Two distribution hooks
have exceptions for specific file contents on root-trusted paths,
Debian and Ubuntu's `sitecustomize.py` and `distutils-precedence.pth`.
A local change, another package build or a tool such as an editable
installer can leave the result unconfirmed. Check the installation
independently before trusting its reported settings.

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
