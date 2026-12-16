# Supply Chain Hardening v3

`sch` is a Go command for Linux and macOS. It sets package-manager policies,
reports what the installed tools actually enforce and records changes for
removal. This branch is under development. The [v3 guide](docs/v3/README.md)
describes the implemented features and current limits.

## Start on an ordinary Linux machine

Build from a trusted checkout with Go 1.25.14. Run the preview as the account
that will use the tools.

```sh
make build
./sch preflight
```

Review the proposed changes before proceeding. A full installation includes
shared system settings. Run the following as your normal user. The program
requests the privileges it needs for system changes.

```sh
./sch apply
./sch verify
```

For a personal installation without sudo, use `./sch preflight --home-only`
and `./sch apply --home-only`. Run `./sch verify` in the shell where you use
the tools. Use `./sch remove` to remove recorded changes. See the
[scope guide](docs/v3/README.md#choose-the-scope-before-applying) before
switching between full and personal installations.

**Keep `--agent-host` off on shared machines.** Its environment settings
can affect other accounts and projects. An agent running on a computer
does not by itself require this option.

## Reading results

- **OK** means the check found the expected protection.
- **WEAK** identifies a limitation or incomplete evidence.
- **GAP** identifies missing protection or a check that could not be confirmed.
- **N/A** means the check does not apply in the reported context.

The verifier cannot establish that a package is safe. A process running as
your account can change that account's settings. Root verification has
[different evidence limits](docs/v3/not-confirmed.md).

## More information

- [Configuration and installation scope](docs/configuration.md)
- [Verification](docs/verify.md) and [existing installations](docs/v3/inherited-state.md)
- [Shell Action for CI](action/README.md) and [container images](docs/container-images.md)
- [Checks for contributors](TESTS.md) and [instructions for agents](AGENTS.md)

[MIT license](LICENSE)
