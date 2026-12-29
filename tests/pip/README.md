# Offline pip behavior check

Run the native distribution package in a fresh Linux image with Python
3.10 or later, pip, strace, and an empty writable /home/lab owned by uid
1001. Build sch separately. The test uses only loopback inside the
container. No external index, credentials or real projects are needed.

```sh
for mode in native xdg; do
  podman run --rm --pull=never --network none --http-proxy=false --user 1001 \
    --cap-drop=all --security-opt=no-new-privileges --pids-limit 120 \
    --cpus 2 --memory 1g --workdir /home/lab --env HOME=/home/lab \
    -v "$PWD/sch:/opt/sch:ro" \
    -v "$PWD/tests/composer/offline.py:/tracing.py:ro" \
    -v "$PWD/tests/pip/offline.py:/check.py:ro" \
    --entrypoint /usr/bin/python3 "$IMAGE" -I -B /check.py distro "$mode" native
done
```

For a standalone release, supply a verified pip wheel read-only at
/pip.whl, provide the standard venv module, and replace the last
argument with the exact release. The test extracts it into a temporary
environment and requires the version to match. The shared tracing
helper checks read-only operations for writes and snapshots the home.

The test places a harmless start file in the disposable Python user
site and, when present, the test virtual environment. A positive control
must run each of them, which leaves a marker. After preflight, both
applications and every verification there is no marker, and verification
leaves the home as it was. The trace must show that sch started each Python
with `-I -S -B`. Both pip rows must name the start files and otherwise show the
same evidence and answer as without them. A grade of `OK` becomes `WEAK`. With `PYTHONNOUSERSITE=1`,
the trace must show that sch asked the pip of the system Python.
The test also puts a start file in each additional site directory reported
for the virtual environment, one at a time. On Debian 13 a disposable
copy of the interpreter also checks a system site that becomes active
only in a shared virtual environment, a `sitecustomize.py` there and one in
a project that a `.pth` file adds, and a `._pth` file that can override
isolated startup. For the last one verification must start no Python. The test
removes the start files before checking package selection.

The synthetic index offers two empty wheels. With a seven-day wait,
a supporting pip should choose the ten-day-old wheel. A relaxed
configuration should choose the one-day-old wheel. A separate link
advertises a source archive but serves no package. The control must
request it. The restricted run must ignore it. The test checks both
an install section and session overrides, repeats application, and
checks removal in the same home. It also distinguishes resetting
no-binary alone from resetting both options or forcing a source package.
The test applies with `--block-source-builds`, because sch allows source
builds by default.
The first case must leave the configured wheel restriction in force.

For pip 26 and later the test also reads the version in a generated
lockfile and checks the corresponding wheel request. A shorter wait
under `[lock]` must change the locked version and the age grade while
leaving the installed version alone. The test then checks a literal
`[:env:]` cutoff with the session variable unset and explicitly empty.
A space inside the section name must leave the command cutoff in force.
The source-only control checks that `pip lock` can request a source archive
despite the `[install]` restriction. The server returns no source code.

On pip 26.1 and later, the test pairs an invalid one-digit hour with
a valid two-digit hour under file and session overrides. It checks that
the invalid command stops before any index request and the valid command
selects the older wheel for both install and lock. It also reverses the
order and case of two session variables. pip can select the newer wheel
or reject the malformed date. Verification must retain the zero-wait
gap either way.

The test also checks a literal `[:env:]` file section against the
selected wheel and the request for a source archive. In a virtual
environment the test limits the normal config listing to user settings,
then checks that sch still detects the environment's different policy. The reverse case checks that the query
includes user settings even when the config command requests isolation.
A synthetic marker must reach the reference command's log. The verification
query must leave that log absent and keep the marker out of its output.

Measured on Linux amd64 on 2026-12-19. Tested pip 26.0.1, 26.1.2 and
26.3.1 refused the test index when upload times were absent. Older
tested pip releases ignored the age setting. A dishonest timestamp, direct URL or local
file is outside this test. So is what a start file changes in pip. A fixed
date has to be refreshed even when pip reports it correctly.
