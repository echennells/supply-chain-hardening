# Configuring v3

Run `sch preflight` before `sch apply`. Select the same scope and options for
both. The [v3 guide](v3/README.md) describes file locations, requirements
and limits for individual package managers.

| Goal | Choice |
|---|---|
| Configure a workstation and the current account | Use the default full scope |
| Configure only the current account | Add `--home-only` |
| Change the minimum package age | Set `--release-age-hours` where supported |
| Refuse packages that pip and uv would build from source | Add `--block-source-builds` ([what it stops](v3/README.md#install-scripts)) |
| Put flags in front of Bun, Cargo and Deno for this account | Add `--wrappers` ([what changes](v3/wrappers.md)) |
| Check npm and Cargo downloads with Socket Firewall | Add `--intel=sfw` ([what it needs](v3/wrappers.md#optional-socket-firewall)) |
| Inspect settings in effect | Run `sch verify` from the target shell |
| Inspect the recorded home configuration as root | Run `sch verify --home-only` and review [unconfirmed checks](v3/not-confirmed.md) |

## Minimum package age

The default is 48 hours. For settings expressed in whole days, `sch`
rounds the minimum up. For example, `--release-age-hours=71` requires
three days for npm, Poetry and Bundler. An existing two-day setting
falls short. A longer wait still meets the minimum. A tool that takes
minutes, such as pnpm, gets 4,260 minutes for the same request.

## Dedicated agent machines

`--agent-host` is opt-in. Its system profile can change the behavior of
unrelated users and applications. `UV_EXCLUDE_NEWER` can change dependency
selection and affect lock files. Use `--uv-exclude-newer-env=false` to omit it.
`--python-safe-path` adds `PYTHONSAFEPATH`, which changes the modules that a Python
script can import. It is off by default because it breaks ordinary scripts.

It also installs [wrappers](v3/wrappers.md#dedicated-agent-hosts) for the account that
runs it. The one of Composer blocks the plugins of every project. `--wrappers=false`
leaves them out.

On a shared host, limit agent-specific settings to the agent's process or
service. Review the [installation record behavior](v3/README.md#repeating-apply-at-different-scopes)
before changing scope.

For the CI implementation, see the [Action inputs](../action/README.md#inputs).
