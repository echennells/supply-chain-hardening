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
unrelated users and applications. `PYTHONSAFEPATH` can change which modules
a Python script can import. `UV_EXCLUDE_NEWER` can change dependency
selection and affect lock files. Use `--python-safe-path=false` or
`--uv-exclude-newer-env=false` to omit the corresponding setting.

On a shared host, limit agent-specific settings to the agent's process or
service. Review the [installation record behavior](v3/README.md#repeating-apply-at-different-scopes)
before changing scope.

For the CI implementation, see the [Action inputs](../action/README.md#inputs).
