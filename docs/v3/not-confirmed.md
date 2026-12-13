# Why `sch verify` did not confirm a protection

`sch verify` calls a protection confirmed only when it has seen it in force:
the tool read the setting back to it, or it watched the tool behave. When it
cannot, the row is a `GAP` (for a home directory, `WEAK`) that says why. This
page explains each of those reasons in plain words: what it means, what is
still in force, what `sch` cannot know, and what would settle it.

Each such row names its section of this page in two places:

- at the end of its detail, as `(explained in
  docs/v3/not-confirmed.md#<section>)` (the table shows the full detail with
  `--verbose`);
- in `--json` output, in the row's `explained_in` field. Only these rows
  have that field.

The table's footer names this page whenever a row does.

**If you are an AI agent** and someone asks why a row is not confirmed: read
the section the row names, and answer from it together with the row's own
detail, which names the path, owner, mount or value involved. Say what is
still in force as well as what is not known.

**Not confirmed is not the same as not in force.** In every case below, the
settings `sch apply` wrote are still in the files where it wrote them, and a
tool that reads those files still reads them, whoever runs it. What is
missing is `sch`'s own evidence that this tool, at this version, honours
them. Some settings exist only from a given version, and an older tool
ignores the key: for example npm reads `min-release-age` from 11.10.0, pnpm
reads `minimumReleaseAge` from 10.16.0, and Bun reads `minimumReleaseAge`
from 1.3.0 and `ignoreScripts` from 1.2.0 (see `docs/verify.md` and
`docs/how-it-works.md`).

## The rule behind most of these

As root, `sch verify --home-only` (and `sch apply` and `sch preflight` with
`--home-only`) runs each tool it finds, to ask its version and read its
settings back. Root runs a program only when no other account could have
changed it. If another account could change a program root runs, that
account could put its own code in it and have root run that code, with
root's rights. So root runs a tool only when each of these belongs to root
and is not writable by its group or by others:

- the tool's file, and every link on the way to it;
- every directory from `/` down to each of them;
- the tool's interpreter, when its file starts with `#!`, judged the same
  way: for `#!/usr/bin/env node`, both `env` and the `node` that `env` would
  find on the `PATH` the tool is given;
- `HOME` and every directory above it, because a tool reads its settings
  below `HOME` and some settings name code to run.

Some places make the owner a file shows unreliable, so a file there does not
count as root's, whatever owner it shows:

- a read-only mount: an ordinary user may be able to make one (a disk image,
  a FUSE filesystem, a bind mount in a namespace of their own) with any
  owner on its files. Read-only says only that nobody writes through that
  mount;
- a mount with `nosuid`, as an ordinary user's mounts are;
- an idmapped mount, which shows that mount's own view of who owns a file:
  through another mount the same file may belong to another account.

Without `--home-only`, root runs no tool at all ([Root without
home-only](#root-without-home-only)).

## Why sch does not assume root is the only account

On many agent VMs and containers, root is the only account anyone uses, and
a tool owned by `nobody` (uid 65534) on a read-only image looks harmless.
`sch` still does not run it as root, because from inside it cannot tell that
case from others where it is not harmless:

- Inside a user namespace, every owner the namespace has no number for is
  shown as one number, the overflow id (normally 65534, `nobody`). That
  owner may be an account on the host, or a user of another container, able
  to change the file through another path. The namespace may also have a
  `nobody` of its own with the same number, and any process running as it
  can change what it owns.
- The account list (`/etc/passwd`) does not settle it: a process can run as
  an id no line names, and files shared in from outside carry outside
  owners.
- A read-only mount or image says nothing about who made it or who can
  change what it came from.

The numbers the system gives `sch` are the same in all these cases. Being
wrong one way costs a row that says "not confirmed"; being wrong the other
way would let another account run code as root. `sch` takes the first.

## Tool changeable by another account

**What it means.** The tool, its interpreter, a link on the way, or a
directory above one of them is not root's alone. The row names the path and
what `sch` saw: it is owned by another uid; the members of its group, or
every account, may write it; its ACL lets other users or groups write it; or
it is on a `nosuid` mount or an idmapped mount. `sch` did not run the tool as
root.

**Still in force.** The settings `sch apply` wrote, for example
`ignore-scripts=true` and `min-release-age` in `~/.npmrc`. The tool reads
them when it runs.

**What sch can't know.** The tool's version, and so whether it honours each
setting.

**What would settle it.** The path the row names, and every directory above
it, owned by root and not writable by group or others, on a mount that is
none of the kinds above; or the tool installed in such a place, earlier on
`PATH`. Checking the version by hand does not change the row: `sch` reports
what it saw.

## Tool sch could not judge

**What it means.** `sch` could not finish the check for a reason other than
who owns or may write a path, and so did not run the tool as root. The row
quotes the reason. Among them: the interpreter named after `#!` is on none
of the directories root gives the tool; the `#!` line takes a form `sch`
does not follow (`env` with an option such as `-S`, an interpreter that is
not a clean absolute path, a name that holds `=`); interpreters nest more
than four deep; the file is not a regular executable file, cannot be read,
or changed while it was being checked; an ACL cannot be read; or the system
cannot answer a question the check needs (for example, whether a file is on
an idmapped mount).

**Still in force.** The settings `sch apply` wrote, which the tool reads.

**What sch can't know.** The tool's version, and so whether it honours each
setting.

**What would settle it.** What the row names: for example the interpreter
installed in a directory that passes the rule above and is on `PATH`, or a
`#!` line of the form `#!/usr/bin/env node` or `#!/absolute/path`.

## HOME that fails the root rule

**What it means.** As root with `--home-only`, `sch` runs tools only when
`HOME` and every directory above it are root's and not writable by group or
others. This `HOME` is not: another account owns it, or its group may write
it (many agent VMs give the home mode `2770`). `sch verify`, `sch apply` and
`sch preflight` all apply the same rule, so none of them ran a tool, and
every row that needs a tool says this.

**Still in force.** The files `sch apply --home-only` wrote in `HOME`. It
writes root's own files there under its own rule, which on some agent VMs
accepts a home writable by a group that no process there can hold ([HOME
writable by a group sch cannot
place](#home-writable-by-a-group-sch-cannot-place)). The tools read those
files.

**What sch can't know.** Each tool's version, and so whether it honours each
setting.

**What would settle it.** A `HOME` that is root's and not writable by group
or others, if nothing else needs that access; or `sch verify` run by the
account that uses the tools, where there is one.

## Mount below HOME

**What it means.** As root with `--home-only`, `sch` runs no tool while the
mount table shows a mount below `HOME`. A tool run as root reads its settings
below `HOME`, and a mount there holds whatever its maker put in it. `HOME`
itself being a mount is fine, and so is a mount above it. The row names the
mounts (up to eight). A mount table `sch` cannot read counts the same.

**Still in force.** The settings `sch apply` wrote, which the tools read.

**What sch can't know.** Each tool's version, and so whether it honours each
setting.

**What would settle it.** No mount below `HOME` when `sch verify` runs; or
`sch verify` run by the account that uses the tools, where there is one.

## Tool gave no version

**What it means.** `sch` ran the tool (`<tool> --version`, from `/`, offline)
and it printed no version. Without one, `sch` cannot tell whether that tool
has the setting.

**Still in force.** The settings `sch apply` wrote, which the tool reads.

**What sch can't know.** Whether this tool honours each setting.

**What would settle it.** Run the command the row gives and see what it
says. A tool that fails to start, or that needs the network to answer, needs
that fixed; one that prints its version in a form `sch` does not read is
worth reporting.

## Corepack shim without a cache

**What it means.** This `pnpm` or `yarn` is a Corepack shim: a small program
that runs the real one from Corepack's cache, and downloads it the first
time. `sch` keeps Corepack offline (`COREPACK_ENABLE_NETWORK=0`), so it
downloads nothing. The cache it gave the shim held no release to run, or
there was no cache to give (the directory does not exist, or the account has
no home). So the shim printed no version. The cache is `COREPACK_HOME`, else
`$XDG_CACHE_HOME/node/corepack`, else `~/.cache/node/corepack`; as root with
`--home-only`, only `~/.cache/node/corepack` under `HOME`.

**Still in force.** The settings `sch apply` wrote, which the tool reads.

**What sch can't know.** The version Corepack would run, and so whether it
honours each setting.

**What would settle it.** Run the tool once with the network on, as the
account that uses it (for example `pnpm --version`), so Corepack caches it;
then run `sch verify` again.

## Corepack cache sch does not trust

**What it means.** There is a Corepack cache, but it failed the rule `sch`
applies to what a tool loads: a directory from `/` down to it, or a file in
it, belongs to neither this account nor root, or is writable by group or
others. As root, the cache must be root's throughout, with no link or
special file, not on a `nosuid` mount, and at most 20000 entries. `sch` gave
the shim no cache, so it printed no version. Running the tool to fill the
cache would not change this.

**Still in force.** The settings `sch apply` wrote, which the tool reads.

**What sch can't know.** The version Corepack would run, and so whether it
honours each setting.

**What would settle it.** A cache that passes that rule; or the tool
installed outside Corepack, in a place that passes the rule for running it.

## HOME writable by a group sch cannot place

**What it means.** As root in a user namespace, a directory on `HOME`'s path
is root's and writable by its group, and that group shows as the overflow id
(65534). A group outside the namespace's id map looks like that, and so
does the namespace's own group 65534. The first is a group no process in the
namespace can hold; members of the second can change the files there. `sch
apply` asks the kernel which it is before it writes root's own files there,
by asking it to set the group the directory already has (the kernel refuses
that for a group with no number in the namespace), and it writes there only
for the first. `sch verify`, `sch preflight` and `sch apply --dry-run` only
read, and never make that call, so they cannot tell which it is. Where the
namespace gives 65534 no number at all, the kernel cannot be asked, and every
command refuses the directory.

**Still in force.** The files `sch apply` wrote there, after the kernel's
answer.

**What sch can't know.** Whether an account can change the files there: the
members of the namespace's own group 65534, if that is the group; for a
group outside the namespace, an account outside it that holds the group and
can reach the directory.

**What would settle it.** `sch apply --home-only`, which asks the kernel and
writes nothing there when the group is the namespace's own; or a directory
not writable by its group. Root's tools are a separate matter: none runs
with such a `HOME` ([HOME that fails the root
rule](#home-that-fails-the-root-rule)).

## Root without home-only

**What it means.** `sch verify` ran as root without `--home-only`. Root then
runs no program at all: it checks the system files `sch` wrote and who owns
the tool directories, and asks no tool anything.

**Still in force.** Everything `sch apply` wrote.

**What sch can't know.** What each tool reads back, whether each shell gets
the environment settings, and what a project's own configuration overrides.

**What would settle it.** `sch verify` run by each account that uses the
tools; where root is that account, `sch verify --home-only` as root, under
the rules above.

## Rows this page does not cover

A `GAP` that names a file and a setting, such as `~/.npmrc missing
ignore-scripts=true`, is a setting that is missing or wrong, not one `sch`
could not confirm: `sch apply` writes it. A row can say both: the file's gap
first, then the tool's reason. The evidence levels (`FUNCTIONAL`, `PARSED`,
`PRESENT`) are explained in `docs/verify.md`.
