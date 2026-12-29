# What v3 protects against

`sch` configures package managers for the account that runs them. A full
installation also changes system settings. Each tool decides which settings
it reads and which operations they cover. Check the [v3 guide](v3/README.md)
for current support and [verification](verify.md) for how to read a result.

## What the controls can do

- A release age gate gives maintainers time to find and withdraw a bad
  release. An older release can still be harmful. Check the window and
  whether the tool enforces it for your operation.
- Limits on install scripts reduce the code that can run during
  installation. A project can [approve its own packages](v3/README.md#install-scripts),
  and pip and uv may build a package from source unless you ask `sch` to
  refuse that. Code can still run when you use a dependency,
  build the project or start a development tool.
- Checksum and source settings help determine where dependencies come
  from and whether their contents match expectations. They cannot
  establish that a package or its author is trustworthy.

## Where coverage ends

Settings vary by tool version, project, account and session. A project
configuration, a different executable on the search path or an environment
variable can change the outcome. A process running as you can edit your
files. Direct downloads, operating system packages, container images and
code run outside the configured tools have their own trust requirements.

Run `sch verify` as the user and in the session where installs happen.
Review the individual rows, including gaps and caveats. A result with no
gaps can also mean that no relevant tool was found. Root checks files
without starting package tools. Read the [limits on what root can
confirm](v3/not-confirmed.md) before relying on a root report.

## Shared machines and agents

A personal installation covers one account. Check other users separately.
Keep `--agent-host` off on shared machines because the profile can affect
other users and projects. For a dedicated host, review the
[system-wide effects](v3/README.md#choose-the-scope-before-applying)
before enabling it.

Isolate untrusted workloads from private files and credentials. Review
dependency and lockfile changes, limit network access, and grant each job
only the permissions it needs. A container or CI runner needs its own
configuration. See the [shell Action](../action/README.md) and
[container image guide](container-images.md).
