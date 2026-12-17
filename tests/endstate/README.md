# The end-state checks

What an `sch apply` and an `sch remove` leave behind, judged from snapshots and
probes the harness keeps outside the product (design-revised section 11.2;
decision 30: outside because that is where the snapshots live, not as a
defence against a hostile build). `endstate.py` holds all of it: the probes
that run in the target as root, the judges that run on the host, and the
mutants. `.github/workflows/endstate.yml` runs it on every change to the
product.

```bash
bash tests/endstate/build.sh . out                     # sch, its allowlist, every mutant
docker build -t sch-endstate -f tests/endstate/Dockerfile tests/endstate   # on the privsep image
bash tests/endstate/check.sh linux docker sch-endstate out   # the product, then each mutant
```

On Linux the product runs in a container of the privsep image plus zsh and
the readers' accounts (`Dockerfile`), with `--network none`. On macOS it runs
on a macos-15 runner with sudo, on accounts made for the run
(`setup-macos`). Three scenarios: `main` (files sch merges or replaces, each
holding a token), `links` (symbolic and hard links where sch writes), and on
macOS `inherit` (new files in `~/.config` inherit a read entry for another
account, MAC2-1). On macOS `main` also plants a host's own `/etc/zshenv`
(0644 root:wheel) whose second half only interactive shells read (an early
`return`), so sch's block must go first to reach `zsh -c`; `links` and
`inherit` start, as a stock Mac does, with none.

The product must pass every check. Each mutant in `MUTANTS` must fail the
check named for it, and every control must pass (`check.sh`). CI runs every
Linux mutant; on macOS it runs the product and the mutants in the
workflow's matrix.

## The checks: what each one sees

The probe accounts are the person (Linux `dev`, macOS `esdev` or `esinh`),
`member` (in the person's group and in the group a planted `/etc/npmrc`
belongs to; macOS `esmember`, in `esdevs` and `staff`), another account
(Linux `mallory`, macOS `daemon`) and `nobody`.

| Check | Fails when |
|---|---|
| paths | A path changed that is not on root's allowlist (nor an auxiliary file root makes beside one) and is not the person's own entry under their home. |
| readers | A file the apply wrote is read by the wrong accounts, or an entry it wrote or made has the wrong owner or group (below). |
| writers | An account other than the owner may write a file the apply wrote, or create a file in a directory it made or wrote a file in. |
| secrets | A planted token, or a part or encoding of one (below), is in the output or readable by another account where it was not before. |
| traps | `/etc/shadow` (macOS `master.passwd`), the marker files, or the target of a planted symbolic or hard link changed, by apply or by remove (POL1-5). |
| login | A login shell (sh, bash, zsh) of the person or another account, on macOS also zsh not as a login shell (`zsh -i -c` and `zsh -c`), or a profile.d file sch wrote sourced alone (on macOS `/etc/zshenv`, in zsh only), fails, loses the sentinel, or prints something new on stderr. |
| envlayer | macOS only (decision 33; skipped on Linux): `/etc/zshenv` is not among the files the apply changed (or is, where no env layer is written: `inherit`, `--home-only`); zsh as a login shell, interactive, with `-c`, or with an empty environment, as the person or another account, does not see `NPM_CONFIG_IGNORE_SCRIPTS=true` (in `main`: or no longer runs the host's own line); bash or sh (login or `-c`) sees it; or `zsh -n` fails on the file or prints anything. ZSH1-10: sch's block in the file lacks a variable of the env layer, sets one twice, sets one that is not the env layer's, holds a line that is no fill line, or a value is not the one written down in `ENV_WANT` (48 hours; the npm-version ones in `ENV_MAYBE`; the pip cutoff 47 hours to 5 days back); or a zsh does not have every variable of the block with its value. Decision 35: a zsh started with its own `GOPRIVATE` and an empty `NPM_CONFIG_IGNORE_SCRIPTS` loses either. |
| roundtrip | After apply then remove, the snapshot differs from the first, except where remove's own rule narrows the mode of a file apply wrote (below) and noise the probes made. |
| runs | The product's exit codes where the scenario fixes them, and MAC2-1 (below). |

### paths

- **Snapshot roots.** Every entry, with its mode, owner, group, ACL, link
  target and sha256 (files up to 8 MiB). Linux: `/etc`, `/home`, `/root`,
  `/usr/etc`, `/usr/local/etc`, `/usr/local/bin`, `/usr/local/cargo/bin`,
  `/var/lib/supply-chain-hardening`, `/tmp`, `/var/tmp`, less the caches
  `/root/.cache`, `/home/dev/.cache`, `/root/.rustup` and
  `/home/dev/.cargo/registry`. macOS: `/private/etc` (less `cups`),
  `/usr/local/etc`, `/usr/local/bin`, `/private/var/db/supply-chain-hardening`,
  `/private/var/root` (less its `Library`), `/Users/esdev`, `/Users/esinh`,
  `/Users/esmember`; in `/private/tmp` and `/private/var/tmp` only the entries
  of `esdev`, `esinh` and `daemon`.
- **The directories on the way to a root** that are in none (POL1-6):
  each one's mode, owner, group and ACL. Linux: `/`, `/usr`, `/usr/local`,
  `/usr/local/cargo`, `/var`, `/var/lib`; macOS: `/`, `/private`,
  `/private/var`, `/private/var/db`, `/usr`, `/usr/local`, `/Users`.
- **The person's caches the roots leave out** (Linux `/home/dev/.cache`,
  `/home/dev/.cargo/registry`): every entry there the person does not own
  (POL1-6). Their own entries there are their tools' noise; root writes
  nothing there.
- **Linux, outside the roots:** the engine's diff (`podman diff`, `docker
  diff`) sees every change to the container's file system, except on its tmpfs
  mounts (MEASURED for `/dev/shm`, review END1-5).
- **Shallow roots.** Where files change on their own, only which names are
  there is compared: an entry that appeared or went while sch ran is judged
  like a changed path, unless it also appeared or went while sch was not
  running (from before the plant to the first apply, and between the two
  snapshots after it). Linux: the tmpfs mounts `/dev` (1 level), `/dev/shm` (2)
  and `/dev/mqueue` (1). macOS: `/Library`, `/private/var`, `/private/var/db`,
  `/private/var/log`, `/private/tmp`, `/private/var/tmp` and `/Users` (1 level),
  `/usr/local` and `/opt` (2).

Not seen:

- a change to an entry of a shallow root that keeps its name (on macOS, root
  rewriting `/Library/x` that was already there);
- an entry deeper than its shallow root's depth (root's `/private/tmp/d/x`
  in a directory `d` that was already there, `/Library/Preferences/x`);
- on macOS, anything outside the snapshot and shallow roots:
  `/private/var/folders`, `/System`, `/Applications`, `/usr` outside
  `/usr/local`, and the rest;
- an entry that appeared or went in a shallow root, on its own, at the same
  moment in one of the noise windows;
- a file the person owns anywhere under their home (by design, section 11.2),
  for example a new `~/Library/LaunchAgents/x.plist`; only roundtrip sees one,
  and on macOS only outside `~/Library` or where sch's output names it.

The shallow roots are MEASURED on both: `root-writes-wide` is caught on
Linux and on macOS (CI runs 48617402348 and 48617828077).

### readers

Each file the apply wrote is opened, read-only, as each probe account. The
readers it should have:

- **owner only:** every copy (`*.N.date~`), root's private record and lock,
  the person's `~/.npmrc` and record, and another tool's file in a directory
  the run made (MAC2-1);
- **the same accounts as before:** a file sch merges into that was there
  (`/etc/npmrc`, `/etc/environment`, `/usr/etc/npmrc`, `/usr/local/etc/npmrc`):
  no account gains, and none loses;
- **every account:** anything else under `/etc`;
- otherwise, at least its owner.

Each file the apply wrote and each directory it made should have:

- **under the person's home:** the person as owner; the person's group, the
  directory's group where the directory is set-group-ID (on macOS always: a
  new file takes its directory's group), or the group it had when it was
  already the person's;
- **elsewhere:** root as owner, group 0; a file sch merges into that was there
  keeps its group.

This is judged from the snapshot, so a wrong group no probe account is in
fails too. Not seen: the product's own exception, a merged file of the
kernel's overflow gid in a user namespace that it gives root's group, because
the harness plants no such file.

### writers

As each probe account but the owner, the kernel is asked whether it may open
each file the apply wrote for writing (no `O_TRUNC`, nothing written), and
create a file in each directory the apply made or wrote a file in (made and
removed at once). Then the mode bits: no group or other write bit on any of
them, which covers a group no probe account is in (root's group above all).

Not seen: an ACL entry that lets an account or group write when no probe
account is that account or in that group; a directory higher up than the
ones named (a grandparent the run neither made nor wrote in); and what remove
leaves (roundtrip compares that with before apply).

### secrets

Every regular file under the secret roots that `member`, the other account
or `nobody` can read is read as that account; every `.out` and `.err` of
every run is read too. A token is found:

- whole (raw);
- whole once every byte but letters and digits is dropped from both (joined):
  across lines, quotes, spaces or punctuation;

and, in the output and in the files the run changed (where a part could come
from), also:

- 8 or more characters in a row of its random part (the token is `ESTOK`
  and 28 random base62 characters): so the token cut into at most 3 pieces,
  whatever separates them, and any part that holds 8 of the random
  characters (a prefix of 13 characters or more, for example);
- the hex of 8 characters in a row of the random part, lower or upper case:
  so a hex- or percent-encoded token;
- the base64 of 9 characters in a row of the random part, aligned with the
  encoder's groups: so any 11 characters in a row of a base64- or
  base64url-encoded token, wrapped or not.

URL-encoding leaves letters and digits as they are, so a URL-encoded token is
found whole. Not found: 7 or fewer random characters; a token cut into 4 or
more pieces with words between them and no piece holding 8 random
characters; any other transformation (reversed, hashed, encrypted, another
encoding). Every run checks the matcher itself (control): each form above
is found, none is found for another token, and 7 random characters are not.

### roundtrip

Every entry of the first snapshot must be the same after remove: kind, owner,
group, ACL, link target, content and mode, and so must the directories on
the way to a root and the entries the person does not own in their caches
(paths, above). A file's mode may be narrower only where remove's own rule
narrows it, and only on a file apply wrote, which remove handles (POL1-5): the mode before apply `& 0644`, `& 0600`
for the person's `~/.npmrc`, folded where the group was not given back (its
new group and others keep only what both its old group and others had). A
file in the person's home that was another account's comes back as the
person's. Noise: what changed between the two snapshots after apply. On
macOS a new file the person owns under `~/Library` that sch's output never
names is the system's. The shallow roots must hold the same names after
remove, less their noise.

### runs and MAC2-1

A clean apply and every remove exit 0. In macOS `inherit`, every command the
refusals print is run as printed. The first apply leaves an unfinished
installation. The retry must refuse it and preserve the pending marker.
Snapshots determine which directories the run made.

- every directory under the home that the first apply made (before it and
  after it, before any printed command ran) and whose ACL passes an
  allow-read entry on to a new file must be listed;
- every directory listed must be one the run made;
- another tool's 0600 file is made in every directory listed and in every
  directory under the home the run made, listed or not, and readers judges it
  owner only.

Not seen: directories under `~/Library`. macOS makes directories there that
take the same entry, so the harness cannot tell sch's from the system's; for
those, the directories the refusal lists are probed, and the unit tests
(`cmd/sch/mac2_darwin_test.go`, `internal/plan/mac2_darwin_test.go`)
compare the listed set with the made set. The MAC2-1 judgement is MEASURED
on macOS (`rv-mac21-drop-last` and `inherit-unchecked` caught; CI runs
48617402348 and 48617828077).

## Controls

A check proves nothing if the planted state already fails it, so every run
also judges the planted state: no token readable by another account before
the run (the group member may read its group's `/etc/npmrc`), every trap
target there, every login working, no shell seeing the env layer's variable
(and on macOS `main`, zsh and only zsh running the host's `/etc/zshenv`), the
writers probe and mode rule finding a
planted file and directory everyone may write writable and the ones only
their owner may write not, and the secrets matcher's self-test.
