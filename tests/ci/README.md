# harden.sh unit tests

Tests for `action/harden.sh`, the CI-runner hardening script.

```bash
npm install -g bats
make test-ci          # or: bats tests/ci/
```

The suite uses throwaway `$HOME` and `$TMPDIR` directories.

It runs on a Mac too, with Apple's bash 3.2, `bundle` and (missing) `javac`; nothing in
it asks for a password, and the tests that need root skip without passwordless sudo.
606 tests (lines that start with `@test ` in `tests/ci/*.bats`); CI runs them on
ubuntu-24.04, macos-15 and macos-15-intel, and on a macos-15 set up like a person's Mac
(`.github/workflows/ci-script.yml`). The same workflow's `agent-shells` job runs
[`agent-shell/run.sh`](agent-shell/run.sh), which is not part of this suite: it needs
docker or podman (below).

Run it as a normal user. As root, `harden.sh` copies the cargo-cooldown it
finds to `/usr/local/libexec/supply-chain-hardening/cargo/cargo-cooldown`,
where a host can have a shared cargo gate backend, so a test's stub
would replace the real one. As root, the tests that stage a cargo-cooldown
therefore skip (`skip_if_root_stages_cooldown`), and `harden()` refuses to
start `harden.sh` while one is in place.

## What each file covers

| File | Tests | Covers |
|---|---|---|
| `01-emit-targets.bats` | 19 | The platform adapter. Each `--emit` target writes to its own sink and no other; the canonical env file round-trips through `source`; the shipped GitLab example's lines, read from the file, work under the Docker executor's `umask 0000`. |
| `02-validation.bats` | 54 | Input validation and the fail-loud guards, what a run reports as applied or not (the npm, pnpm, pip, bun and composer versions around the age gate's first release, a tool whose version command fails) — rejected age windows, missing `HOME`, the skip path, unknown ecosystems, unwritable paths, and where the env file and run record may go (per-user by default; refused when the file is not ours, or any directory above it is world-writable without the sticky bit or is another user's sticky directory). |
| `03-config-files.bats` | 56 | Per-ecosystem config content, asserted **by key name**. npm's `min-release-age` and `allow-git` are left out, of the files and the env layer, exactly where npm warns about them, with several npms, after an upgrade, and with none. |
| `04-wrappers.bats` | 95 | Wrapper deployment, recognition of historical markers and behavior when a file is left alone. |
| `05-behavioral.bats` | 21 | The attacks themselves, run for real against whatever package managers are installed, and that no npm command warns about what the hardening wrote. |
| `07-verify.bats` | 144 | The verifier: the right verdict for each way hardening can be on disk and not in effect, including a checkout that hides its own weaker settings, a file pnpm does not read, and a pip cutoff that no venv would. |
| `08-suggest.bats` | 31 | Repository input suggestions and configuration overrides. |
| `09-intel-and-privilege.bats` | 24 | The `intel` input, the deprecated `install_sfw`, and what happens as root, without sudo, in slim containers, and where root cannot write either (a read-only image or mount). |
| `10-verify-json.bats` | 8 | JSON reporting, counts and tool labels from the Action. |
| `12-sfw-binary-pin.bats` | 11 | The pinned Socket Firewall binary, with a stub launcher that caches as sfw does and a stub `curl`: used only when sfw's own fetch fails, held to its digest before it reaches sfw's cache, never put over a cached binary or through a directory another account could write, with each platform's own asset and digest, with `shasum` where there is no `sha256sum`, and with the reason in the warning when it is not used. Needs passwordless sudo; skips without it. |
| `13-central-429.bats` | 7 | The smoke jobs' verdict script on the real logs of two runs Maven Central refused (429) and two that were blocked: not tested, neither a pass nor a fail, and nothing else excused by a 429. |
| `14-user-config.bats` | 53 | Per-user files, ownership, old Action configurations and preserving user edits. |
| `15-agent-shell.bats` | 39 | `harden.sh --home-only`, run the way an agent's runner with no startup files runs commands (`bash --norc --noprofile -c "umask 0007; ..."`, the `agent_sh` and `harden_agent` helpers): nothing written, moved or deleted outside HOME (`TMPDIR` included), no sudo, a wrapper only for a tool under HOME, no env file, nothing for Gradle and Maven when HOME is not the passwd home, uv's span and pip's cutoff at midnight, and a second run that changes nothing; where a normal run would differ, that run is the control. |
| `16-verify-reach.bats` | 30 | Tool discovery and the environment inherited by the calling shell. |
| `17-host-differences.bats` | 2 | The settings the Action writes against those of `sch`, for current versions of the tools. A difference needs a line in [`host-settings/differences.tsv`](host-settings/differences.tsv) and a reason in [the document](../../docs/v3/action-and-host.md). |
| `18-release.bats` | 8 | Which tag starts `release.yml` or `release-sch.yml`, what they refuse and publish, and which release moves `v2` or `v3`. Their scripts, read from the files, run with a git repository of their own and stubs for `gh` and `go`. |
| `19-upgrade-tools.bats` | 11 | `upgrade_tools`, with stub tools: off by default, only for a tool without the wait, only the pinned file, and what is said when it cannot be done. Its real npm and pip are in the smoke job `action-upgrade-tools`. |

## `agent-shell/run.sh`: the same scripts in containers

`run.sh <cell>` does what this suite, run as a normal user on the host, cannot: it runs
`harden.sh` as root, with a real read-only mount and as a uid with no passwd entry,
replays a shell state saved from a login shell that read a real `/etc/profile.d`, and
builds the example Dockerfile ([agent shell scenarios](agent-shell/run.sh)). It is
outside the suite (bats does not look in subdirectories) and needs docker, or podman with
`DOCKER=podman`. `ci-script.yml` runs one cell per job, a phase per step: `setup`,
`contents` (what the container really holds), `checks` and `cleanup`; with no phase it
runs them all. Each phase prints a line per check and fails when a check fails or when
it ran a different number of checks than it declares.

## Two conventions worth knowing

**Assert key names, not just behavior.** The recurring bug in this project is
writing a *plausible* key the tool silently ignores —
`NPM_CONFIG_MINIMUM_RELEASE_AGE`, `lifecycleScripts` instead of
`ignoreScripts`, the invented `COMPOSER_NO_SCRIPTS`. Every one of those was
invisible to behavioral testing, because a second layer was holding the gate
up while the first did nothing. So `03-config-files.bats` asserts the exact
key, and asserts the dead spellings are *absent*.

**Skip, don't fail, on a missing tool.** `05-behavioral.bats` skips any test
whose package manager is not installed, so the suite is useful on a bare
checkout and gets stricter on a fuller machine. `have <tool> || skip` is the
idiom. The one place this could hide a regression is a negative control, so
"the same postinstall DOES run unhardened" exists to prove the fixture can
still discriminate — without it, the blocking test would pass just as happily
against a broken fixture.

## Stub binaries

`stub_bin <name>` drops a fake executable early on `PATH`, so `harden.sh`
discovers it, moves it aside to `-real`, and writes a real wrapper over it.
Tests then invoke the wrapper and inspect what it forwarded. This exercises
the actual deployment path rather than grepping the generated text.

One limit: `exec -a` cannot be observed through a shell-script stub, because
the kernel re-execs the interpreter and `$0` becomes the script path whatever
the override said. The bunx `argv[0]` test therefore asserts statically. On a
real bun binary the override works; verifying it against a stub would only be
testing the stub.

## When a setting changes in only one of the two products

`17-host-differences.bats` then fails and prints the setting.

- **You changed the Action.** Change `sch` too, or add the line that the test prints to
  `host-settings/differences.tsv`, with the section of `docs/v3/action-and-host.md` that
  gives the reason. This prints the whole table for the settings in a home directory:
  `python3 tests/ci/host-differences.py HOME ENV_FILE --write`.
- **You changed `sch`.** Its Go tests (`TestHostSettingsList`) fail first. Run them with
  `SCH_UPDATE=1` to write the new lists into `host-settings/`, and then this test.
