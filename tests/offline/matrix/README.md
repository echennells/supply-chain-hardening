# Offline package manager behaviour on Linux amd64

These are development tests. They exercise actual package managers and the
Linux CLI with a disposable home. They add no commands, packages or network
requests to the installed verifier.

## Run a group

Use rootless Podman, Python 3, Bash and Go on a disposable Linux amd64 runner.
The [selection workflow](../../../.github/workflows/selection.yml) runs
`js`, `python`, `ruby`, `go`, `cargo`, `maven`, `gradle` and `nuget`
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
wait. This tests the choice between eligible and recent releases. It cannot
distinguish the precision of a 71-hour cutoff from a 72-hour cutoff.

| Column | Observation |
|---|---|
| dated | Fresh resolution with timestamps after applying the home policy |
| undated | Fresh resolution with the publication dates omitted |
| locked | Reuse of the control's known young version |
| ordinary-pre/post/allowed-pre/post | Four dependency postinstall outcomes in order |
| age-row | The CLI's age assessment in the clean home after apply |

A dash means that operation is outside the case. A passing test means
the observed outcome matched the explicit expectation. A pass can include
a demonstrated limitation. For instance, an older tool may install the young
package and the verifier must report a gap. Never treat a passing matrix as a
claim that every version enforces every protection.

- **npm, pnpm and Yarn** use the installed package and registry requests.
  Lock tests run npm ci, pnpm install --frozen-lockfile or modern Yarn install
  --immutable. They redirect the registry endpoint in the lock to the new
  loopback port and check that the command leaves the lock unchanged.
  A refused locked install can still fetch the archive. The fixture checks
  the policy error and absence of an installed package separately.
- **Bun** uses the same fresh install and marker controls. **Deno** tests
  its explicit `--minimum-dependency-age=P3D` option only, marked `flag`.
  This makes no claim about a wrapper or automatic activation by sch.
- **Dependency scripts** use one old package that touches a disposable
  marker. The first pair has no approval. The second pair uses the same
  explicit approval or override before and after policy, where needed.
  npm 12 uses allowScripts, pnpm uses version-specific build approvals,
  Bun uses trustedDependencies and modern Yarn sets YARN_ENABLE_SCRIPTS.
  The approved pre-policy run must create the marker. `blocked` means the
  install succeeded without the marker. `denied` records pnpm's explicit
  ignored-build error. A tool that already blocked scripts may show no
  change in its default state. These observations cover dependency scripts,
  not arbitrary scripts in a checked-out project.
- **pip and uv** install local wheels and check the fetched artifact and
  installed metadata. **Poetry and Bundler** use lock commands. Both test
  a local override and reuse of a prior lock. Poetry also regenerates the
  lock. The age row describes the clean home, independently of the local
  override, reused lock or registry missing dates. A refusal needs an
  expected policy diagnostic. An unrelated failure cannot establish a gate.

## Other policy controls

[Image versions](images.txt) identify the tools or SDKs for these tests.

| Tool | Positive and negative controls |
|---|---|
| Go | A test module downloads with checksum verification disabled. Fresh policy must write an active GOSUMDB setting and require the missing checksum record. Go 1.21+ also requests another toolchain with auto enabled and stays local after apply. |
| Cargo | A local Git dependency resolves before and after apply. Only the second fetch must use the Git CLI. From a sparse registry plain Cargo fetches a pinned old crate and a recent unpinned crate despite the cooldown file. The verifier must keep the age GAP visible. No cargo-cooldown helper runs. |
| Maven | Redirect the generated mirror to a local repository. A mismatched parent POM checksum warns under relaxed settings and fails with the generated policy. A correct checksum succeeds. |
| Gradle | A local build configures an HTTP repository before apply's init script is loaded. With the script loaded it rejects HTTP and accepts HTTPS. Local artifacts also test dynamic versus pinned resolution. |
| NuGet | Build an unsigned package locally. A relaxed copy of the config accepts it. The generated file must cause NU3004 with signature verification enabled. Report the NuGet version as well as the SDK version. This does not test signed feeds. |

## Add a version

Review the artifact, its digest, the expected result and the matching
control together. Update the appropriate input and outcome files. Use a
new Poetry lock for a new Poetry environment. A missing pin, mismatched
version, unexpected refusal or missing control must stop the job. Keep the
[existing selection fixtures](../README.md) for Composer, pip and uv.
