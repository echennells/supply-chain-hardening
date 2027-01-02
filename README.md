# Supply Chain Hardening v3

`sch` is a Go command for Linux, macOS and Windows. It sets package-manager policies,
reports what the installed tools actually enforce and records changes for
removal. This branch is under development. The [v3 guide](docs/v3/README.md)
describes the implemented features and current limits.

Before opening an unfamiliar workspace, run `sch scan --extended DIR` as an
ordinary account. It reads files only and also says what `sch` itself can stop in
that project. See [project review](docs/v3/project-review.md) for offline
checks, Git branch tips and comparisons.

## Quick start

These steps protect your own account on Linux and macOS and need no `sudo`. For
Windows see [its own quick start](docs/v3/windows.md#quick-start).

**1. Download.** Look for the newest version that begins with `v3` on the
[releases page](https://github.com/echennells/supply-chain-hardening/releases)
and put it in the place of `vX.Y.Z`. The other files are `sch-linux-arm64`,
`sch-darwin-arm64` (a Mac with Apple silicon) and `sch-darwin-amd64` (a Mac with
Intel).

```sh
mkdir -p ~/sch && cd ~/sch
url=https://github.com/echennells/supply-chain-hardening/releases/download/vX.Y.Z
curl -fLO "$url/sch-linux-amd64"
```

**2. Check the file.** This must print the name of the file and `OK`. If it does
not, delete the file. On a Mac write `shasum -a 256` in the place of `sha256sum`.

```sh
curl -fLO "$url/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
```

The signature says more: that GitHub built the file from this repository. If you
have GitHub's program `gh` (2.56 or later), look at that too. It must say that the
verification succeeded. You need no account. An older `gh` stops with an error, also
for a good file.

```sh
curl -fLO "$url/attestation.json"
gh attestation verify sch-linux-amd64 -R echennells/supply-chain-hardening --bundle attestation.json
```

**3. Look, then apply.** `preflight` shows what `apply` would do and changes nothing.

```sh
mv sch-linux-amd64 sch && chmod +x sch
./sch preflight --home-only
./sch apply --home-only
```

On Linux and macOS there are also optional protections for Bun, bunx, Deno
and Cargo: include `--wrappers` in both commands. To also filter npm and Cargo
downloads through an existing Socket Firewall, use `--intel=sfw`. See
[personal wrappers and PATH activation](docs/v3/wrappers.md) before enabling them.

**4. Open a new terminal and verify.** Run this as the account that uses the tools.
[What the results mean](#reading-results) is below.

```sh
~/sch/sch verify
```

**5. Undo it**, if you want to. This puts back what was there and leaves a system
installation alone.

```sh
~/sch/sch remove --home-only
```

You can also build `sch` yourself, from a checkout that you trust, with Go 1.25.14
and `make build`. The result is `./sch`.

## Full installation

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

On a dedicated agent host, `--agent-host` also selects personal wrappers
for Bun, bunx, Composer, Deno and Cargo when present. Run preflight and
apply as the agent account. Use `--wrappers=false` to skip installation or
refresh. Socket filtering requires a separate opt-in. For a service, start
the agent with `sch exec -- /absolute/path/to/agent` so its child processes
inherit the checked wrapper PATH. See the [agent setup](docs/v3/wrappers.md#dedicated-agent-hosts).

## Windows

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
