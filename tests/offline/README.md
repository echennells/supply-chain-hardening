# Package selection checks

The [selection workflow](../../.github/workflows/selection.yml) builds
the Go CLI at the tested commit. Preparation fetches pinned wheels and
the Composer archives listed in the release table. The image pins its
Debian base by digest and reports the Python, PHP and strace versions
installed from the distribution. Distribution package updates can change
these support tools.

From the project root on Linux amd64, choose a new directory on a
filesystem where the test binaries can run. Use rootless Podman.

```sh
(
set -eu
scratch=$(mktemp -d)
export TOOLS="$scratch/tools" SCH_BIN="$scratch/sch" IMAGE=localhost/sch-selection:check
CGO_ENABLED=0 go build -trimpath -o "$SCH_BIN" ./cmd/sch
python3 -I -B tests/offline/prepare.py "$TOOLS"
podman build -t "$IMAGE" tests/offline
sh tests/offline/run.sh
)
```

Each Linux check runs unprivileged with a private home, a read-only
container filesystem and no external network. The synthetic Python index
listens on loopback. The tests compare the real CLI with three tools.

- [uv](../uv/README.md) compares inherited command cutoffs in both system locations.
- [pip](../pip/README.md) tests the pinned wheel in a new virtual environment with standard and alternate user config paths.
- [Composer](../composer/README.md) checks each pinned archive, including resolution using local metapackages.

The Apple silicon job runs the same uv fixture with a fresh user home
and no system changes. It compares the generated policy and a zero-hour
session override with system uv configuration disabled. The runner may
also have older tools installed. The test requires stable unrelated gap
names, evidence and counts by class. It checks both exits against the
counts and requires exactly one new configuration gap for the uv override.
The resolver is given only the loopback index, an
explicit interpreter and no dependencies. The native runner has network
access. Neither the Linux system-file scenario nor the macOS case changes
the behavior of the deployed verifier.

A missing tool, an unexpected grade, a skipped fixture or a failed
control must fail the job. For a new tool build, review its digest,
command semantics and test expectations together. A passing job covers
only these versions and operations.

## Linux behaviour matrix

The [additional jobs](matrix/README.md) test multiple releases of the JavaScript,
Python and Ruby tools and run separate Go, Cargo, cargo-cooldown, Maven, Gradle and NuGet controls.
The existing Composer, pip and uv checks above remain separate. The Linux jobs
share versions of pip and uv with the matrix, so count those versions once.
