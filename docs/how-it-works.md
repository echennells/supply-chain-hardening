# How v3 works

The Go program plans changes as the invoking user. A full installation
separates personal files from the system changes that require root. The
[implementation guide](v3/README.md#how-it-splits-the-work) describes
where the two paths meet and which checks run in each context.

- `sch preflight` previews an installation.
- `sch apply` writes the selected configuration and records the result.
- `sch verify` checks the effective settings available in the current session.
- `sch remove` uses the records to identify changes to undo.

Use the [configuration guide](configuration.md) to choose scope and
[verification guide](verify.md) to interpret the results. The
[CI Action](../action/README.md) has a separate implementation.
