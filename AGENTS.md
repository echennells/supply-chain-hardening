# Working with supply-chain-hardening v3

For changes to the project, start with the [v3 guide](docs/v3/README.md)
and [test guide](TESTS.md). For installation and removal changes, follow
the [safe removal principle](docs/v3/README.md#design-principle-for-safe-removal).
The [v2 design notes](docs/design-principles.md) provide historical context.
The Go program in `cmd/sch` and `internal/` is the host implementation.
The [shell Action](action/README.md) is a separate CI implementation.

## Pick a path

| Environment | Entry point |
|---|---|
| Shared or personal Linux workstation | `sch preflight` as the user who runs the tools |
| Account without sudo or with only a persistent home | `sch preflight --home-only` |
| Dedicated agent machine | Review the machine-wide effects of `--agent-host` before choosing it |
| macOS | Review the [startup file behavior](docs/v3/README.md) and preview the chosen scope |
| CI runner | [Action instructions](action/README.md) |
| Container build | [Image instructions](docs/container-images.md) |

## Before you apply

When asked to harden a machine, use a trusted build. Preview the requested
scope and show the user the proposed changes. Wait for authorization before
applying changes unless they have already authorized that scope. Do not
upgrade package managers or change projects to silence verification results.
A full application can affect every account. The optional agent profile
changes uv behavior across sessions that load the system profile, and gives
the account that runs it wrappers for some tools.

## Verify in the target session

Run `sch verify` in the user's actual shell. Report the exit status and
summarize unresolved checks. Redact credentials and private configuration.
A root session performs file checks only. A matching file does not establish
what a package manager would read as another user. See
[unconfirmed checks](docs/v3/not-confirmed.md) for the distinction.

These settings reduce package installation risks. They do not isolate
arbitrary programs that run under the user's account.
