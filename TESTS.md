# Checks for v3

Use a disposable environment for checks that write system settings or need
root. Record the exact commit, OS, architecture and account used. Keep skipped
tests separate from passes.

## Go program

`make build` builds `./sch`. `make test` runs the Go packages with the
caller's privileges. The [v3 testing notes](docs/v3/README.md#test) cover
the additional checks that need root, platform-specific behavior and race
detection. Historical configuration samples under `testdata/v2` are static
inputs for the Go code. Their presence does not require a second installer.

Run `go test -count=1 -v ./internal/verify` as a regular user to check
personal and project settings, rendered policies and inventory definitions.
The single-owner fixtures use the current account. Tests that need
root-owned system directories, mixed ownership or custom trust policies
still require the root suite. Check subtest results when counting skips.

Run `bash tests/fuzz/smoke.sh` as a regular user for three short
checks of configuration readers, report text and Yarn startup handling.
The Go workflow runs them on topic pushes and pull requests. Each target
runs with a budget of 100,000 executions to avoid a timed deadline. The longer fuzz matrix on v3/main and manual runs
also includes these targets and keeps its separate stall checks.

## Composer compatibility

Run the [offline Composer checks](tests/composer/README.md) in an
unprivileged disposable Linux container when changing the supported
release table or interpretation of Composer settings. This development
test is independent of the normal Go suite.

## pip compatibility

Run the [offline pip checks](tests/pip/README.md) to measure package
selection, source filtering, missing timestamps and overrides alongside
the installed Python module's configuration readback.

## uv compatibility

Run the [offline uv comparison](tests/uv/README.md) to check the
generated home policy against inherited system settings, session
overrides, actual wheel selection and both verifier exit modes.

## Package manager behaviour

The [Linux behaviour matrix](tests/offline/matrix/README.md) compares
actual resolutions at four minimum waits, lock reuse, missing timestamps,
project and dependency scripts, source builds and tool-specific controls in disposable environments. Its expectations
include documented limitations and unsupported versions.

## Windows

The [Windows workflow](.github/workflows/windows.yml) runs in real accounts of
machines that are thrown away. Do not run these scripts anywhere else.

- `go test` on the packages whose tests run on Windows. Those of `internal/trust`,
  `internal/plan` and `cmd/sch` need Linux or macOS; what they do on Windows is
  tested by the scripts below. `cmd/sch/variables_test.go` runs what sch does with
  the variables of a Windows account on Linux, also stopped at every single change.
- `tests/windows/roundtrip.py`: preflight, apply, a second apply, verify and
  remove, as an administrator and as an ordinary account. Afterwards every file,
  access list and variable of the account must be as it was, a variable with its
  type and the case of its name. Values that sch leaves alone are deleted after
  apply, and verify must say so.
- `tests/windows/project.py`: projects that switch the wait off with their own
  settings, for npm, pnpm, Poetry, Cargo and Composer with a registry on the same
  machine. Without the variables of sch the young release must come in, with them
  it must not. Each time verify must name the project's file. For Cargo and pnpm
  also with a variable for all accounts whose name is in other letters.
- `tests/windows/as-user.ps1`: settings that another account planted must show in
  verify.
- `tests/windows/gaps.py`: verify asks the real tools, in several versions. After
  apply there must be no gap that the version does not explain. Then each
  setting is removed, shortened or turned round, and verify must say so.
- `tests/windows/sessions.py`: sessions that differ from the usual one, such as a
  project with an `npm.cmd` of its own, another Python behind `py`, Git Bash and
  settings on a network share.
- `tests/windows/store.ps1`: Python from the Microsoft Store.

## GitHub Actions

| Workflow | Coverage |
|---|---|
| [Package selection](.github/workflows/selection.yml) | [Offline fixtures](tests/offline/README.md) for uv, pip and Composer, the [Linux version matrix](tests/offline/matrix/README.md) and native uv on macOS |
| [Go](.github/workflows/go.yml) | Dependencies, formatting, vet, race tests, native macOS and reproducible builds |
| [Installation and removal](.github/workflows/endstate.yml) | State after application and removal on Linux and macOS |
| [Windows](.github/workflows/windows.yml) | Personal installation on Windows Server 2025 (x64) and Windows 11 (ARM) |
| [Privilege separation](.github/workflows/privsep.yml) | Privileged operations, harness checks and the [environment scenarios](tests/env/README.md) |

A push to a candidate branch and a manual run can select different jobs.
Use the workflow definition and reported job list for the revision under review.
Ordinary Linux is the reference environment. Keep persistent installs,
multiple accounts, users without sudo and constrained environments distinct
in the results.

## Shell Action

`make test-ci` runs the [shell suite](tests/ci/README.md) with Bats. Its
fixtures exercise `action/harden.sh` and `action/verify.sh`. The Action has
its own [smoke workflow](.github/workflows/action-smoke.yml).
