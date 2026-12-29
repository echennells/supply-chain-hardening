# Supply Chain Hardening v3

`sch` is a Go command for Linux, macOS and Windows. It sets package-manager policies,
reports what the installed tools actually enforce and records changes for
removal. This branch is under development. The [v3 guide](docs/v3/README.md)
describes the implemented features and current limits.

## Start on an ordinary Linux machine

Build from a trusted checkout with Go 1.25.14 using `make build`.
Choose the scope that matches your account. Review the preview before
applying changes.

### Personal installation without sudo

Run these commands as the account that uses the tools.

```sh
./sch preflight --home-only
./sch apply --home-only
./sch verify
```

To remove just your personal changes, use `./sch remove --home-only`.
This leaves the system installation in place.

### Full installation

A full install includes shared system settings. The privileged steps
require a root-owned copy of the same build in a trusted directory.
The install command below replaces any existing binary at that location.
Run `apply` as your normal user. It requests sudo for the system steps.

```sh
./sch preflight
sudo install -o root -g 0 -m 0755 ./sch /usr/local/bin/sch
/usr/local/bin/sch apply
```

Open a new login session and run `/usr/local/bin/sch verify` in the
shell where you use the tools. Use `/usr/local/bin/sch remove` only
when you intend to undo both personal and system changes. Removal leaves
the manually installed binary in place. Read the
[scope guide](docs/v3/README.md#repeating-apply-at-different-scopes)
before switching scopes.

**Keep `--agent-host` off on shared machines.** Its environment settings
can affect other accounts and projects. An agent running on a computer
does not by itself require this option.

### Windows

On Windows `sch` protects the account that runs it. There is no installation for
all accounts yet. See [sch on Windows](docs/v3/windows.md).

If you also use WSL, install the `sch` of Linux in each distribution too. See
[sch and WSL](docs/v3/wsl.md).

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
- [Verification](docs/verify.md) and [inherited process state](docs/v3/inherited-state.md)
- [Shell Action for CI](action/README.md) and [container images](docs/container-images.md)
- [Checks for contributors](TESTS.md) and [instructions for agents](AGENTS.md)

[MIT license](LICENSE)
