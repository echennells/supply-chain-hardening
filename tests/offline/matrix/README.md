# Offline package manager behaviour on Linux amd64

These are development tests. They exercise actual package managers and the
Linux CLI with a disposable home. They add no commands, packages or network
requests to the installed verifier.

## Run a group

Use rootless Podman, Python 3, Bash and Go on a disposable Linux amd64 runner.
The [selection workflow](../../../.github/workflows/selection.yml) runs
`js`, `python`, `ruby`, `go`, `cargo`, `cooldown`, `maven`, `gradle` and `nuget`
independently. From the repository root, for example, run

```sh
(
    set -eu
    group=js
    scratch=$(mktemp -d)
    export SCH_BIN="$scratch/sch"
    bash tests/offline/matrix/prepare.sh "$group"
    CGO_ENABLED=0 go build -trimpath -o "$SCH_BIN" ./cmd/sch
    bash tests/offline/matrix/run.sh "$group"
)
```

Preparation needs network access. It uses image digests, checks the downloaded
archives in [pins.txt](pins.txt), and installs Poetry from version-specific,
hash-locked wheels. Each execution uses a separate unprivileged container
with no external network, a read-only root, no host home or credentials, and
a clean environment. Only the test code and the built CLI are mounted
read-only. The data comes from loopback servers and local repositories.
Never run the individual fixtures in a personal home.

## Read the results

[Expected outcomes](outcomes.txt) records the installed or locked versions
for each supported test case. The fixture offers synthetic releases
`1.0.0` (120 hours old), `1.1.0` (60 hours) and `2.0.0` (24 hours).
A clean control must select `2.0.0`. The policy asks for a 71-hour minimum.
The only eligible release is `1.0.0`, including for a rounded three-day
wait. Separate boundary cases test the precision of the wait.

| Column | Observation |
|---|---|
| dated | Fresh resolution with timestamps after applying the home policy |
| undated | Fresh resolution with the publication dates omitted |
| partial | Publication date absent only for the newest release |
| locked | Reuse of a young lock, or a hashed requirements pin for pip |
| ordinary-pre/post/allowed-pre/post | Four dependency postinstall outcomes in order |
| project | Project postinstall before and after policy, independent of dependency approvals |
| age-row | The CLI's age assessment in the clean home after apply |

A dash means that operation is outside the case. A passing test means
the observed outcome matched the explicit expectation. A pass can include
a demonstrated limitation. For instance, an older tool may install the young
package and the verifier must report a gap. Never treat a passing matrix as a
claim that every version enforces every protection.

## Wait boundaries

The `WAIT` rows give actual selections for 48, 71, 72 and 73 hours in that
order. Two extra releases at 80 and 71.5 hours distinguish rounding to the
next day from a wait measured in minutes or seconds.

| Minimum | Whole-day tools | Finer-grained tools |
|---|---|---|
| 48 hours | 60 h old | 60 h old |
| 71 hours | 80 h old | 71.5 h old |
| 72 hours | 80 h old | 80 h old |
| 73 hours | 120 h old | 80 h old |

On releases without an effective age setting, the newest version stays
eligible. For pip and uv, `CUTOFF` checks the timestamp in the file against
the expected midnight UTC at apply time. It then offers wheels one hour
before, two minutes before and two minutes after that instant. This keeps
the expected selection independent of the hour the job starts.

## Packages, scripts and locks

- **JavaScript** uses the actual installed package and registry requests.
  A single loopback endpoint serves the clean install and the frozen run.
  The test copies the original manifest and lock byte for byte, checks that
  the lock stays unchanged and uses separate work directories and caches.
  npm runs `ci`, modern Yarn uses `--immutable`, Deno uses `--frozen` and
  pnpm, Bun and Yarn Classic use `--frozen-lockfile`. If pnpm refuses the
  lock, a second run measures the effect of project `trustLockfile: true`.
  An archive request can precede refusal. Check the policy error and the
  absence of installation separately.
- **Named exceptions** run on the npm, pnpm and Yarn releases that chose
  the older package in a fresh install. `EXCEPTION` gives the selected
  versions with an unrelated exception and with a matching exception,
  then the age grade from inside the matching project. The package name
  is the only difference in the project setting. The fixture uses a
  project `.npmrc`, `pnpm-workspace.yaml` or `.yarnrc.yml` as appropriate.
  The grade is about the account's own settings. So it is the same as in the
  clean home, also where the project's exception lets the young release in.
- **Publication dates in pnpm** get an additional run in a project with
  `minimumReleaseAgeIgnoreMissingTime: false`. The `REQUIRE_TIME` values
  show selection with all dates present, all dates absent and the newest
  date absent, in that order. Compare with the default `dated`, `undated`
  and `partial` columns. This setting applies only inside the fixture.
- **Dependency scripts** use a package old enough to install and a
  disposable marker. The first pair of tests uses the default permissions.
  The second uses matched approvals or overrides where needed. npm 12 uses
  `allowScripts`, pnpm uses version-specific approvals, Bun uses
  `trustedDependencies` and modern Yarn sets `YARN_ENABLE_SCRIPTS`.
  The approved control must create the marker. The result `blocked` means
  installation succeeded without the marker. The result `denied` requires
  pnpm's ignored-build error. A separate **project script** runs from the
  top-level manifest in the ordinary install. Its marker must appear in
  the clean control, even when dependency scripts are blocked by default.
  There is no npm in this image. sch then keeps npm's block, which pnpm 10 and
  Bun before 1.4 read too, so an approved script does not run there after apply.
- **Bun** also runs a standalone import and `bun x` against a local package
  with a known output. Verify the fetch, output and corresponding CLI gaps.
  **Deno** tests an explicit `--minimum-dependency-age` argument only.
  A `flag` result makes no claim about activation by sch.
- **pip and uv** install local wheels and exercise a dependency-free
  source build with a harmless marker, after an ordinary apply and after one
  with `--block-source-builds`. The backend must run for each
  command before apply. Each `SOURCE` result then identifies the command
  and whether it still runs the backend. Both guarded installs must decline
  the archive before download. For the tested releases the same restriction
  applies to uv lock, while pip download, wheel and lock can still run
  the backend. The separate `WHEEL` lines record the chosen wheel for each
  operation with binary packages available. pip 24.0 lacks a lock command.
  The locked column covers a hashed requirements file for pip and frozen
  sync into a fresh environment for uv. The uv fixture also compares two
  indexes with the default and a session override. Those indexes both
  supply packages old enough to clear the wait.
- **Poetry and Bundler** each test a local override and install from
  a pre-policy lock. The fixture checks for the downloaded artifact and
  installed metadata in a fresh virtual environment or bundle path. It
  also compares `poetry lock --regenerate` or `bundle lock --update`
  against reuse. A Bundler update must request index metadata. A refused
  update requires an explicit cooldown error and unchanged lock.
- The age grade describes the clean home. A local override, reused lock,
  missing registry date or other command can give different results.
  A failed command by itself cannot prove a protection worked.

## Other policy controls

[Image versions](images.txt) identify the tools or SDKs for these tests.

| Tool | Controls |
|---|---|
| Go | Observe checksum service requests with verification off, after apply, and with matching and unrelated module exceptions. On Go 1.21+ compare automatic toolchain requests with local selection. |
| Cargo | Observe Git CLI delegation and plain Cargo selection. Separately add a native age setting to a fixture and check fresh resolution, a young pin and reuse of a young lock. Successful fetches must request the expected crate with an empty cache. The native setting is only in the test project. |
| cargo-cooldown | The `cooldown` group builds the [pinned helper releases](cooldown.txt) from checksum-verified source using locked dependencies. With Cargo 1.100.0 compare plain Cargo, an old exact pin, fresh selection, a young exact pin and a pre-existing young lock. Every successful check must produce fresh compiler metadata. The helper is never installed on the host. |
| Maven | Redirect the mirror to a local repository. Test a parent POM and an extension JAR independently. Each wrong checksum must warn or resolve under relaxed settings and fail under the generated settings. Correct checksums must succeed. |
| Gradle | Compare HTTP with HTTPS repository configuration, dynamic with pinned resolution and acceptance of a changing module with rejection after loading the generated script. |
| NuGet | Restore a local unsigned package with relaxed and required settings. Check normal home discovery with the signature variable unset, then add a project override. The refusal requires NU3004. This fixture does not test signed feeds. |

## Add a version

Review the artifact, its digest, the expected result and the matching
control together. Update the appropriate input and outcome files. Use a
new Poetry lock for a new Poetry environment. A missing pin, mismatched
version, unexpected refusal or missing control must stop the job. Keep the
[existing selection fixtures](../README.md) for Composer, pip and uv.
