# Should v3 wrap older pip and pip3?

**Keep native pip, and report a gap on releases without an age limit.**
A transparent redirect to `uv pip` would protect some old command-line
installs. It can also change which registry supplies a package and which
Python environment receives it. The benefit is too narrow to justify that
change for all users. No pip or pip3 executable is installed by `--wrappers`.

## What the versions actually selected

On 2026-12-29 I compared seven SHA-256 pinned pip wheels on Ubuntu 24.04.5
amd64 using CPython 3.12.3. A loopback package index advertised version 1.0
uploaded five days ago and version 2.0 uploaded one day ago. Each cell is a
fresh `pip install --dry-run --report` with an empty home, configuration
files disabled, and a single wheel-only requirement with no dependencies.
The two policy columns set `PIP_UPLOADED_PRIOR_TO`. No package was installed.

| pip | No cutoff | Fixed UTC cutoff 48 hours ago | Rolling `P2D` |
|---|---|---|---|
| 24.0, 25.2, 25.3 | 2.0 | **2.0** | **2.0** |
| 26.0, 26.0.1 | 2.0 | 1.0 | Command rejected |
| 26.1.2, 26.3.1 | 2.0 | 1.0 | 1.0 |

The tested older versions exited successfully while selecting the one-day-old
release. Checking only a configuration key or exit status would miss this.
The [pip changelog](https://pip.pypa.io/en/stable/news/) dates the arrival of
`--uploaded-prior-to` to 26.0. Release 26.1 added durations in whole days and
dropped Python 3.9. These measurements concern a normal index that supplies
accurate timestamps. They do not establish what happens with direct URLs,
local archives, missing or inaccurate timestamps, or every vendor build.
See the [existing pip tests](../../tests/pip/README.md) for additional cases.

## Compatibility costs

* **Coverage.** An executable named `pip` or `pip3` misses `python -m pip`,
  versioned launchers and absolute paths. Activating a virtual environment
  can put its own executables first. A host can contain several pip versions.
* **Index choice.** [uv's compatibility guide](https://docs.astral.sh/uv/pip/compatibility/)
  documents that uv ignores `pip.conf` and `PIP_INDEX_URL`. A private index
  or mirror can therefore be lost. Correctly translating credentials, index
  priorities and overrides on every call would be a separate feature.
* **Destination and CLI.** In an offline check with uv 0.11.8, `uv pip install`
  selected an inactive project `.venv` and rejected `--user`. These behaviors
  can change the destination or break a working workflow. See also
  [uv's environment discovery rules](https://docs.astral.sh/uv/pip/environments/).
* **Ongoing cost.** A transparent redirect would have to reproduce pip's
  flags, interpreter selection, configuration precedence and exit behavior
  across releases. Checking just the system pip version at apply time
  would leave the interpreter-specific cases unresolved.

## What to use

For pip 26.1 or newer, prefer the native rolling wait where supported.
For 26.0.x, including deployments constrained to Python 3.9, use a fixed
cutoff and refresh it. The existing sch detection and `--fixed-cutoff`
option cover this case. For older pip, keep the verification gap visible.
Use a compatible current pip in a managed environment when possible, or
adopt `uv pip` explicitly after reviewing its index and interpreter settings.
`--block-source-builds` can independently reduce source build exposure.
It does not filter new wheels by age. sch never upgrades the interpreter
or installer to fix this gap.

Revisit a legacy-only option if users with pinned interpreters can identify
specific install commands and targets to support. A narrower policy could
refuse unsupported installs with a clear reason. A general redirect would
still leave the module invocation uncovered.

## Reproduce the comparison

Run from the repository root with Python 3.12. The initial download uses
the project's [pinned wheel URLs](../../tests/offline/matrix/pins.txt).
Only the local test index is used during resolution. Skip the download if
the directory already contains the pinned files named `pip-VERSION.whl`.

```sh
wheels=$(mktemp -d)
while read -r name version digest url; do
  [ "$name" = pip ] || continue
  curl --fail --location --silent --show-error "$url" -o "$wheels/pip-$version.whl" || exit 1
done < tests/offline/matrix/pins.txt
python3 -I -B tests/pip/wrapper_compare.py "$wheels"
```

The [test](../../tests/pip/wrapper_compare.py) checks the wheel hashes before
starting pip and asserts all three results for each release.
