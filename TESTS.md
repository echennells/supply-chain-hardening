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

## GitHub Actions

| Workflow | Coverage |
|---|---|
| [Package selection](.github/workflows/selection.yml) | [Offline fixtures](tests/offline/README.md) for uv, pip and Composer on Linux and native uv on macOS |
| [Go](.github/workflows/go.yml) | Dependencies, formatting, vet, race tests, native macOS and reproducible builds |
| [Installation and removal](.github/workflows/endstate.yml) | State after application and removal on Linux and macOS |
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
