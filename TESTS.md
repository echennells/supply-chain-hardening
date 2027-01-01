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

## Project scanning

See [the project scan tests](tests/projectscan/README.md) for offline checks
of the file rules, Git comparisons and the HTTPS transport.

## Personal wrappers

The Go workflow runs this on Linux and macOS. To run it yourself, use a regular
account and a trusted checkout. Choose a
trusted scratch parent outside a project. The harness makes a disposable
home and a private tools directory. It checks exact arguments and exit
codes, PATH precedence, agent defaults and opt-out, `sch exec` and child
processes, project paths, reapply, missing helpers, file drift and removal.
It uses a local stand-in for Socket Firewall, so the service's verdicts
remain untested. See the [real tool results](tests/wrappers/README.md)
for the separate manual checks.

```sh
make build
python3 -I -B tests/wrappers/host.py ./sch "$HOME"
```

## Project scanning

See [the project scan tests](tests/projectscan/README.md) for offline checks
of checkout review, Git comparisons and the HTTPS transport.

## Composer compatibility

Run the [offline Composer checks](tests/composer/README.md) in an
unprivileged disposable Linux container when changing the supported
release table or interpretation of Composer settings. This development
test is independent of the normal Go suite.

## pip compatibility

Run the [offline pip checks](tests/pip/README.md) to measure package
selection, source filtering, missing timestamps and overrides alongside
the installed Python module's configuration readback. The separate
[pip version comparison](docs/v3/pip-compatibility.md#reproduce-the-comparison)
exercises native age filtering with fixed and relative cutoffs.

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

- `go test ./...` in one account. A test that needs a second account, root or a
  place that only Linux and macOS have is skipped with the reason. The scripts
  below test what the account of a real session gets.
- `go test -race ./...` and a short run of the fuzz targets for paths, links,
  access lists and the files that start a program.
- `cmd/sch/variables_test.go`: on Linux too, what sch does with the variables of a
  Windows account, also stopped at every single change.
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
- `tests/windows/places.py`: settings behind links and junctions, on a second
  volume, a `subst` drive and in folders that other accounts can change, and what
  a replaced file keeps. It also holds the record open while `sch` runs.
- `tests/windows/sessions.py`: sessions that differ from the usual one, such as a
  project with an `npm.cmd` of its own, another Python behind `py`, Git Bash and
  settings on a network share.
- `tests/windows/drives.py`: a home folder, a tool's folder, a project and
  `sch.exe` on a network share, on ReFS, a Dev Drive and a volume in a folder, and
  on FAT32 and exFAT, which keep no permissions.
- `tests/windows/store.ps1`: Python from the Microsoft Store.
- `tests/windows/attack.py`: sch is ended before each of its changes to the disk,
  gets Ctrl+C, loses its window and meets a second sch. Every file must then be the
  old or the new one, and all must be recoverable. In other parts a second
  ordinary account puts folders, links and files in the place of those that sch
  is at work in, before each of its calls about them and as fast as it can.
  Nothing outside the places of sch may change or become readable to others. A
  sudden loss of power is not tested.
- `tests/windows/wsl.ps1`: the `sch` of Linux in WSL, on Ubuntu and Debian: the
  round trip, the npm of Windows in `PATH` for an ordinary account and for root,
  which sessions have the variables, the mount option `metadata`, WSL 1, and a
  distribution that is changed to WSL 1 after apply.

## GitHub Actions

| Workflow | Coverage |
|---|---|
| [Package selection](.github/workflows/selection.yml) | [Offline fixtures](tests/offline/README.md) for uv, pip and Composer, the [Linux version matrix](tests/offline/matrix/README.md) and native uv on macOS |
| [Go](.github/workflows/go.yml) | Dependencies, formatting, vet, race tests, native macOS and reproducible builds |
| [Release](.github/workflows/release-sch.yml) | On a branch a dry run: all six programs, built on Linux and on Windows and compared. It signs and publishes for the tag of a v3 prerelease, and for a stable v3 only when it is started by hand with `stable` |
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
