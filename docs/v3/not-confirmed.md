# When root cannot confirm a tool's settings

On an ordinary Linux installation, run `sch verify` as the account that
uses the package tools. This also works when you installed with
`sch apply --home-only` and have no sudo access. Verification can then
ask the tools about the settings they use in that session.

## When root is the only account

If only this account's home persists, use `sch preflight --home-only` to
preview the files, then `sch apply --home-only` to install them. Check
them with `sch verify --home-only`. Only root uses this verification flag.
Plain verification as root checks the system installation.

Root never runs package tools. The home check answers two questions separately.

- **Does the file match?** An OK home file row means the contents match
  the home installation record. An existing setting that apply preserved
  may still differ from your intended policy. A GAP means the file is missing,
  unreadable, changed, or lacks a usable record. Review your edits and the
  preview before applying again. Keep credentials and file contents private.
- **Can sch confirm what the tool enforces?** Each tool covered by the
  built-in home plan gets a GAP. The file may already be effective. A tool
  may also be absent, use a different file, lack support for a setting or
  honor a project override. A matching file cannot settle those questions.

If `COMPOSER_HOME`, `CARGO_HOME` or `XDG_CONFIG_HOME` in root's shell names another
folder, one more GAP names the tools that do not read these files.

Where a regular account actually uses the tools, run plain `sch verify`
as that account in its usual session. This checks that account's settings.
It cannot establish what a different account uses. On a root-only machine
the runtime gaps remain. Repeating apply cannot confirm runtime behavior.

## Reading the result

The check uses the same home selection and directory rules as root's
home-only preview. It checks the built-in destinations regardless of which
tools are installed. It skips system files and the shell environment.
The default exit is 1 for unconfirmed settings. With `--fail-on=config`,
an exit of 0 means the files matched their record, even while the runtime
rows still show GAP. A refused home or invalid invocation exits 2.
The options `--apply-run` and `--release-age-hours` do not apply here.

In JSON, `tools_seen` is empty because this check does no discovery.
The top-level `explained_in` points to this document. Each row keeps its
usual four fields. When reporting results, distinguish matching files
from unconfirmed settings and mention any file differences separately.
