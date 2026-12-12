#!/bin/bash
# tests/env/in/hatch.sh: the Hatch VM shape (reports/v3/environments.md).
# From that VM's probe output of 2026-12-05, as its agent printed it: every
# command runs as root inside a user namespace, with gid 0 and no other group;
# HOME=/home/hatch while root's passwd home is /root; the home reads
# 0:65534, mode 2770; a new file there comes out group 65534, mode 660, and
# "chgrp 65534" on it is refused; each command is "bash --norc --noprofile -c".
# Follows from what it printed (the id maps and the chgrp results): the home's
# group is outside the namespace's id map.
# Not in the probe: the umask (0007 here, inferred from that mode 660), and
# that only the home survives a rebuild (what is said of the platform; no
# rebuild was observed). sch is kept under the home for that reason.
#
# The id map: environments.md (FROM REPORTS, 2026-12-05) gives Hatch's as ids
# 0 to 65535 inside, so the overflow id 65534 is inside it too. Its exact
# maps and overflow ids are still to be confirmed on the VM
# (vmcompare/prompt-muse-hatchids.md).
#
# Stage 1 (the container's root) builds that shape and re-runs this script as
# root of a new user namespace that maps ids 0..65534 to this namespace's
# 1..65535 (review 2's e11 shape). Group 65536 is then outside the map. It
# does so twice: once with the groups dropped on the way in, as on that VM
# ("inside"), and once keeping group 65536 ("kept"), which a namespace made
# without dropping groups gives every process. Then once more in a namespace
# whose map leaves 65534 out, ids 0..65533 to 1..65534 ("nooverflow"): the
# shape decision 44 can confirm, with HOME a directory of root's own.
# Afterwards it looks at each home's group itself: inside the namespace a
# group outside the map and the namespace's own 65534 read alike.
. /in/common.sh
NS_ROOT=1 OUTSIDE=65536 NS_NOGROUP=65535
AGENT_PATH=/home/hatch/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The agent's runner: a fresh shell per command, no startup files, umask 0007.
agent() { env -i HOME="${AGENT_HOME:-/home/hatch}" PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; $1"; }
# agent_ro <dir> <command>: the same, with <dir> bind-mounted read-only over
# itself in a mount namespace of its own. On the VM, /opt/hatch-image is an
# overlay with the same lower and upper directories as the writable /,
# mounted ro (Muse, 2026-12-11). Decision 40: a read-only mount counts for
# nothing, so this changes nothing sch decides (decision 44 asks only the id
# maps).
agent_ro() {
  unshare -m --propagation private /bin/bash -c 'mount --bind "$4" "$4" && mount -o remount,bind,ro "$4" || exit 125
    exec env -i HOME="$1" PATH="$2" /bin/bash --norc --noprofile -c "umask 0007; $3"' _ "${AGENT_HOME:-/home/hatch}" "$AGENT_PATH" "$2" "$1"
}
# The images of decision 44's test, each a fake npm and a fake bun (scripts
# run by the image's own bash) that print a version. Every image's
# directories and its bash are owned by this namespace's root, which both
# namespaces' maps leave out, with group NS_ROOT, so inside they read 65534:0
# (owner outside the map, group inside). The npm link, its target and bun
# are the image's own: in /opt/img-out the same; in /opt/img-both their group
# is the container's 0 too (reads 65534:65534, as Hatch's npm link does); in
# /opt/img-nobody their owner is 65535 here: the namespace's own nobody
# (65534 inside) where the map gives 65534, outside where it does not; in
# /opt/img-user it is 1001 here, an ordinary user (1000) inside either.
# /opt/img-gw's bin directory is writable by group 65536, outside both maps;
# /opt/img-gwin's by group 1001, inside both.
IMAGES="out:0:$NS_ROOT both:0:0 nobody:$NS_NOGROUP:$NS_ROOT user:1001:$NS_ROOT gw:0:$NS_ROOT gwin:0:$NS_ROOT"
img_path() { echo "/opt/img-$1/bin:$AGENT_PATH"; }
# rows <verify --json output>: "STATUS protection | detail", one per row.
rows() { python3 -I -c 'import json,sys
for r in json.load(sys.stdin)["rows"]: print(r["status"], r["protection"], "|", r["detail"])' <<< "$1"; }

case ${1:-} in
"")
  chown "$NS_ROOT:$NS_ROOT" / /home /root &&
  mkdir /home/hatch /home/shared /home/member /home/kept &&
  printf 'registry=https://registry.npmjs.org/\n' > /home/hatch/.npmrc &&
  chown "$NS_ROOT:$OUTSIDE" /home/hatch /home/hatch/.npmrc /home/member /home/kept &&
  chmod 2770 /home/hatch /home/member /home/kept && chmod 600 /home/hatch/.npmrc &&
  chown "$NS_ROOT:$NS_NOGROUP" /home/shared && chmod 2770 /home/shared || { say "the shape could not be built"; exit 2; }
  chown "$NS_ROOT:$NS_ROOT" /opt || { say "the shape could not be built"; exit 2; }
  mkdir /home/hatch0 && chown "$NS_ROOT:$NS_ROOT" /home/hatch0 && chmod 700 /home/hatch0 || { say "the shape could not be built"; exit 2; }
  for i in $IMAGES; do
    IFS=: read -r n u g <<< "$i"
    mkdir -p "/opt/img-$n/bin" "/opt/img-$n/lib" && cp /bin/bash "/opt/img-$n/bin/bash" &&
    printf '#!/opt/img-%s/bin/bash\ncase "$1" in --version) echo 10.9.4 ;; esac\n' "$n" > "/opt/img-$n/lib/npm-cli" &&
    printf '#!/opt/img-%s/bin/bash\ncase "$1" in --version) echo 1.1.0 ;; esac\n' "$n" > "/opt/img-$n/bin/bun" &&
    ln -s ../lib/npm-cli "/opt/img-$n/bin/npm" && chmod 755 "/opt/img-$n/lib/npm-cli" "/opt/img-$n/bin/bun" &&
    chown -hR "0:$NS_ROOT" "/opt/img-$n" &&
    chown -h "$u:$g" "/opt/img-$n/bin/npm" "/opt/img-$n/lib/npm-cli" "/opt/img-$n/bin/bun" || { say "the image $n could not be built"; exit 2; }
  done
  # Review 2's e10 shape: a directory of root's (inside), holding an npm
  # owned by the namespace's own nobody where the map gives 65534 a number.
  mkdir -p /opt/nbin/bin && cp /bin/bash /opt/nbin/bin/bash &&
  printf '#!/opt/nbin/bin/bash\ncase "$1" in --version) echo 10.9.4 ;; esac\n' > /opt/nbin/bin/npm && chmod 755 /opt/nbin/bin/npm &&
  chown -R "$NS_ROOT:$NS_ROOT" /opt/nbin && chown "$NS_NOGROUP:$NS_ROOT" /opt/nbin/bin/npm || { say "/opt/nbin could not be built"; exit 2; }
  chown "0:$OUTSIDE" /opt/img-gw/bin && chmod 775 /opt/img-gw/bin &&
  chown 0:1001 /opt/img-gwin/bin && chmod 775 /opt/img-gwin/bin || { say "the group-writable images could not be built"; exit 2; }
  ctimes() { stat -c '%n %u:%g %a %Z' /opt/img-out/bin /opt/img-out/bin/npm /opt/img-out/lib/npm-cli /opt/img-out/bin/bun /opt/img-both/bin/npm /opt/img-both/lib/npm-cli /opt/img-gw/bin /usr /usr/bin; }
  before=$(ctimes)
  python3 /in/nsroot.py "$NS_ROOT" 65535 \
    env -i HOME=/home/hatch PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh inside
  FAILS=$((FAILS + $?))
  # As on Hatch, the image's npm is the only one: the container's own npm
  # (whose owner is outside this map too) is hidden under an empty tmpfs.
  python3 /in/nsroot.py "$NS_ROOT" 65534 unshare -m --propagation private /bin/bash -c \
    'for d in /usr/lib/node_modules /usr/local/lib/node_modules; do [ ! -d "$d" ] || mount -t tmpfs -o mode=755 none "$d" || exit 125; done
     exec env -i HOME=/home/hatch0 PATH="$1" /bin/bash --norc --noprofile /in/hatch.sh nooverflow' _ "$AGENT_PATH"
  FAILS=$((FAILS + $?))
  setpriv --groups "$OUTSIDE" python3 /in/nsroot.py --keep-groups "$NS_ROOT" 65535 \
    env -i HOME=/home/kept PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh kept
  FAILS=$((FAILS + $?))
  say "== seen from outside the namespace: no question sch asked the kernel changed a home's group"
  for h in hatch member kept; do
    expect_eq "/home/$h: owner, group, mode" "$NS_ROOT:$OUTSIDE:2770" "$(stat -c %u:%g:%a "/home/$h")"
  done
  say "== seen from outside the namespace: a file sch rewrote did not get the namespace's own group 65534"
  expect_eq "~/.npmrc after the merge: owner, group, mode" "$NS_ROOT:$OUTSIDE:600" "$(stat -c %u:%g:%a /home/hatch/.npmrc)"
  expect "nothing under /home has the namespace's group 65534, but the home made with it" \
    sh -c '[ "$(find /home -gid '"$NS_NOGROUP"' | sort | tr "\n" " ")" = "/home/shared " ]'
  say "== seen from outside the namespace: decision 44 asked the kernel nothing about a tool"
  for i in $IMAGES; do
    IFS=: read -r n u g <<< "$i"
    expect_eq "/opt/img-$n/bin/npm (the link), its target and bun: owner, group" "$u:$g $u:$g $u:$g" \
      "$(stat -c %u:%g "/opt/img-$n/bin/npm" "/opt/img-$n/lib/npm-cli" "/opt/img-$n/bin/bun" | tr '\n' ' ' | sed 's/ $//')"
  done
  expect_eq "the tools sch ran or judged as root: owner, group, mode and change time, as before" "$before" "$(ctimes)"
  finish ;;
kept)
  say "== CONTROL: a process that kept a group from outside the map"
  expect_eq "root inside the namespace" 0 "$(id -u)"
  expect_eq "its groups, as shown" "0 65534" "$(id -G)"
  expect_eq "the home: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/kept)"
  out=$(AGENT_HOME=/home/kept agent 'cd / && /home/hatch/.local/bin/sch apply --home-only' 2>&1); rc=$?
  say "$out" | cut -c1-200
  expect_eq "sch apply --home-only exit status" 1 "$rc"
  expect "the reason" has_line "home /home/kept: writable by group" "$out"
  expect "nothing was written there" sh -c '[ -z "$(ls -A /home/kept)" ]'
  exit "$FAILS" ;;
nooverflow)
  # Decision 44's shape: the map leaves 65534 out, so only an id outside it
  # reads as 65534. HOME is root's own (0700), so it passes root's rule
  # without decision 17. npm and bun are checked as root, through the map
  # test, on every command.
  SCH=/home/hatch0/.local/bin/sch AGENT_HOME=/home/hatch0
  say "== decision 44: a map that leaves 65534 out"
  expect_eq "root inside the namespace" 0 "$(id -u)"
  expect_eq "the uid map" "0 1 65534" "$(tr -s ' \n' ' ' < /proc/self/uid_map | sed 's/^ //; s/ $//')"
  expect_eq "the gid map" "0 1 65534" "$(tr -s ' \n' ' ' < /proc/self/gid_map | sed 's/^ //; s/ $//')"
  expect_eq "the overflow uid" 65534 "$(cat /proc/sys/kernel/overflowuid)"
  expect_eq "the home: owner, group, mode" "0:0:700" "$(stat -c %u:%g:%a /home/hatch0)"
  expect_eq "/opt/img-both/bin/npm, the link and its target, read as (Hatch's npm link)" "65534:65534 65534:65534" "$(stat -c %u:%g /opt/img-both/bin/npm /opt/img-both/lib/npm-cli | tr '\n' ' ' | sed 's/ $//')"
  expect_eq "/opt/img-nobody/bin/bun reads as" "65534:0" "$(stat -c %u:%g /opt/img-nobody/bin/bun)"
  expect "the container's own npm is hidden" sh -c '! npm --version'
  expect "/usr/lib/node_modules is empty" sh -c '[ -z "$(ls -A /usr/lib/node_modules)" ]' 
  mkdir -p /home/hatch0/.local/bin && cp /in-bin/sch "$SCH" && chmod 755 "$SCH"
  ran() { # ran <image> <output of apply or preflight>: npm and bun were run as root
    has_line "^note: npm publish-age gate: npm 10\.9\.4 does not implement" "$2" &&
      has_line "^note: bun ignoreScripts: bun 1\.1\.0 ignores" "$2" && no_line "^note: /opt/img-$1/bin/(npm|bun): not run as root" "$2"
  }
  for n in out both nobody gw; do
    for cmd in "apply --home-only" "preflight --home-only"; do
      out=$(AGENT_PATH="$(img_path "$n")" agent "cd / && $SCH $cmd" 2>&1); rc=$?
      say "sch $cmd, /opt/img-$n first on PATH:"; say "$out" | grep -E '^note: .*(npm|bun)' | cut -c1-220
      expect "/opt/img-$n, sch $cmd (exit $rc): npm and bun run as root, their versions read" ran "$n" "$out"
    done
    out=$(AGENT_PATH="$(img_path "$n")" agent "cd / && $SCH verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
    expect "/opt/img-$n, sch verify --home-only: bun run as root (its version is in the rows)" has_line "^[A-Z]+ bun install scripts blocked \| bun 1\.1\.0 " "$rs"
    expect "/opt/img-$n, sch verify --home-only: npm and bun not refused" no_line "/opt/img-$n/bin/(npm|bun) was not run" "$rs"
  done
  say "$rs" | grep -E 'npm|bun' | cut -c1-200
  out=$(AGENT_PATH="$(img_path out)" agent_ro /opt/img-out "cd / && $SCH apply --home-only" 2>&1)
  expect "/opt/img-out on a read-only mount: still run (decision 44 asks only the id maps)" ran out "$out"
  out=$(setpriv --bounding-set=-chown,-fowner env -i HOME=/home/hatch0 PATH="$(img_path out)" /bin/bash --norc --noprofile -c "umask 0007; grep CapEff /proc/self/status; cd / && $SCH apply --home-only" 2>&1)
  capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' <<< "$out")
  expect_eq "without CAP_CHOWN and CAP_FOWNER (bits 0 and 3 of CapEff)" 0 "$(( 0x${capeff:-ff} & 0x9 ))"
  expect "/opt/img-out without CAP_CHOWN and CAP_FOWNER: the same answer, no capability is asked" ran out "$out"
  # /opt/img-gwin/bin itself fails, so apply and preflight do not search
  # it and print no note for its tools; verify names them.
  for c in "user;^note: /opt/img-user/bin/(npm|bun): not run as root, so its version is not known: /opt/img-user/bin/(npm|bun) can be changed by (its owner|the owner of that link), uid 1000, not only by root;/opt/img-user/bin/bun can be changed by its owner, uid 1000" \
           "gwin;;/opt/img-gwin/bin can be changed by every member of its group, gid 1000"; do
    IFS=';' read -r n why bunwhy <<< "$c"
    for cmd in "apply --home-only" "preflight --home-only"; do
      out=$(AGENT_PATH="$(img_path "$n")" agent "cd / && $SCH $cmd" 2>&1)
      say "sch $cmd, /opt/img-$n first on PATH:"; say "$out" | grep -E '^note: .*(npm|bun)' | cut -c1-220
      [ -z "$why" ] || expect "CONTROL /opt/img-$n, sch $cmd: not run, and the note names who can change it" has_line "$why" "$out"
      expect "CONTROL /opt/img-$n, sch $cmd: no version read" no_line "^note: (npm publish-age gate|bun ignoreScripts)" "$out"
    done
    out=$(AGENT_PATH="$(img_path "$n")" agent "cd / && $SCH verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
    expect "CONTROL /opt/img-$n, sch verify --home-only: a GAP that names who can change it" has_line "^GAP bun install age gate \| (.*; also, )?/opt/img-$n/bin/bun was not run: $bunwhy" "$rs"
  done
  out=$(AGENT_PATH="$(img_path user)" agent_ro /opt/img-user "cd / && $SCH apply --home-only" 2>&1)
  expect "CONTROL /opt/img-user on a read-only mount: not run" has_line "^note: /opt/img-user/bin/npm: not run as root" "$out"
  say "== decision 46: a mount below HOME, and HOME a mount itself"
  # agent_mnt <mount commands> <sch arguments>: sch in a mount namespace of
  # its own, after the mount commands.
  agent_mnt() {
    unshare -m --propagation private /bin/bash -c "$1 || exit 125
      exec env -i HOME=/home/hatch0 PATH=\"\$0\" /bin/bash --norc --noprofile -c 'umask 0007; cd / && $SCH $2'" "$(img_path out)"
  }
  mkdir -p "/home/hatch0/my dir" /home/hatch0/.config
  for c in "mount --bind /opt/img-out '/home/hatch0/my dir'|/home/hatch0/my dir" "mount -t tmpfs none /home/hatch0/.config|/home/hatch0/.config"; do
    m=${c%%|*} p=${c#*|}
    out=$(agent_mnt "$m" "apply --home-only" 2>&1)
    say "$out" | grep -E '^note: no tool' | cut -c1-260
    expect "a mount at $p: apply runs no tool, and the note names the mount" has_line "^note: no tool was run as root, so no tool's version is known: as root, sch runs no tool while a mount sits below HOME \(decision 46\): the mount table shows (\"$p\"|$p)" "$out"
    expect "a mount at $p: apply reads no version" no_line "^note: (npm publish-age gate|bun ignoreScripts)" "$out"
    out=$(agent_mnt "$m" "preflight --home-only" 2>&1)
    expect "a mount at $p: preflight runs no tool either" has_line "^note: no tool was run as root.*decision 46" "$out"
    out=$(agent_mnt "$m" "verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
    expect "a mount at $p: verify's npm and bun rows are GAPs that name it" has_line "^GAP bun install age gate \| (.*; also, )?as root, sch runs no tool while a mount sits below HOME \(decision 46\): the mount table shows (\"$p\"|$p)" "$rs"
  done
  out=$(agent_mnt "mount --bind /home/hatch0 /home/hatch0" "apply --home-only" 2>&1)
  expect "CONTROL HOME itself a mount: npm and bun run" ran out "$out"
  rmdir "/home/hatch0/my dir"
  say "== decision 17 in this map (recorded, not decided here)"
  out=$(chgrp 65534 /home/hatch/.npmrc 2>&1); say "chgrp 65534 on a file of /home/hatch: $out"
  expect "the kernel cannot set gid 65534 at all here: it has no number in this map" has_line "Invalid argument" "$out"
  out=$(AGENT_HOME=/home/hatch agent "cd / && $SCH apply --home-only" 2>&1); rc=$?
  say "sch apply --home-only with HOME=/home/hatch: exit $rc"; say "$out" | grep -E '^refused|writable by group' | head -3 | cut -c1-200
  out=$(AGENT_HOME=/home/hatch AGENT_PATH="$(img_path out)" agent "cd / && $SCH verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
  say "sch verify --home-only with HOME=/home/hatch:"; say "$rs" | grep -E 'outside-idmap|bun install scripts' | cut -c1-200
  exit "$FAILS" ;;
inside) ;;
*) say "usage: hatch.sh"; exit 2 ;;
esac

say "== the shape"
expect_eq "root inside the namespace" 0 "$(id -u)"
expect_eq "the id map" "0 1 65535" "$(tr -s ' \n' ' ' < /proc/self/gid_map | sed 's/^ //; s/ $//')"
expect_eq "the home: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/hatch)"
expect_eq "root's passwd home is not HOME" "/root" "$(getent passwd 0 | cut -d: -f6)"
expect "the kernel refuses to set the group the home's file shows" sh -c '! chgrp 65534 /home/hatch/.npmrc'
expect "the same call works where the group is inside the map" chgrp 65534 /home/shared

say "== CONTROL: before sch runs, nothing is hardened"
expect_eq "npm ignore-scripts" false "$(agent 'cd / && npm config get ignore-scripts' 2>/dev/null)"
expect_eq "a project's install script" RAN "$(postinstall agent)"

say "== the agent keeps sch under the home and applies"
root_before=$(ls -A /root 2>/dev/null | sort)
agent 'mkdir -p ~/.local/bin && cp /in-bin/sch ~/.local/bin/sch && chmod 755 ~/.local/bin/sch'
out=$(agent 'cd / && sch apply --home-only' 2>&1); rc=$?
say "$out" | cut -c1-200
expect_eq "sch apply --home-only exit status" 0 "$rc"
expect "the output says HOME is not the account's home" has_line "^note: HOME is /home/hatch and the account database gives /root" "$out"
expect "nothing was refused" no_line "^refused" "$out"

say "== the outcome"
expect_eq "npm ignore-scripts" true "$(agent 'cd / && npm config get ignore-scripts' 2>/dev/null)"
expect_eq "npm reads the file sch wrote" /home/hatch/.npmrc "$(agent 'cd / && npm config get userconfig' 2>/dev/null)"
expect_eq "a project's install script" blocked "$(postinstall agent)"
expect "pip reports only-binary" sh -c 'env -i HOME=/home/hatch PATH="$1" pip config list 2>/dev/null | grep -q only-binary' sh "$AGENT_PATH"
expect "the line that was in ~/.npmrc is kept" grep -q '^registry=https://registry.npmjs.org/$' /home/hatch/.npmrc
expect_eq "~/.npmrc: owner, group as shown, mode" "0:65534:600" "$(stat -c %u:%g:%a /home/hatch/.npmrc)"
expect_eq "the home itself is as it was" "0:65534:2770" "$(stat -c %u:%g:%a /home/hatch)"
expect_eq "the passwd home has what it had, and nothing new" "$root_before" "$(ls -A /root 2>/dev/null | sort)"
expect "no ~/.npmrc at the passwd home" sh -c '[ ! -e /root/.npmrc ]'
expect "nothing was written under /etc" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /etc/pip.conf ] && [ ! -e /etc/profile.d/supply-chain-hardening.sh ]'

# Decision 38: --home-only as root reads tool versions; here every tool's
# path reads as nobody's, with the group nobody's too (the container's root
# and its group 0 are outside the map), as Hatch's npm link does. This map
# gives 65534 a number of its own, so decision 44 cannot tell that owner
# from the namespace's own nobody: none passes the rule and none runs.
# Decision 41 and review AVM2-3: the note says what sch could not establish
# and what would settle it, names nobody as able to change it, and does not
# tell root to run sch as someone else.
CANNOT="sch could not establish that only root can change /usr, so it does not run it as root \(decisions 38, 44\): its owner reads as uid 65534, the overflow id, and this user namespace's uid map also gives 65534 a number of its own.*what would settle it"
expect "root's --home-only no longer says it runs no tool" no_line "sch runs no tool as root" "$out"
expect "npm was not run, and the note says what sch could not establish" has_line "^note: /usr/bin/npm: not run as root, so its version is not known: $CANNOT" "$out"
expect "no note tells root to run sch as itself (review AVM2-3)" no_line "as yourself" "$out"

say "== a second run changes nothing"
out=$(agent 'cd / && sch apply --home-only' 2>&1); rc=$?
expect_eq "exit status" 0 "$rc"
expect "it says so" has_line "already up to date" "$out"

say "== decision 38: sch verify as root (Muse, 2026-12-11)"
out=$(agent 'cd / && sch verify --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
say "$rs" | grep -E 'zero-exec|npm' | cut -c1-200
expect "CONTROL: without --home-only, root keeps decision 1" has_line "^WEAK root zero-exec mode " "$rs"
expect "CONTROL: and checks nothing of HOME's" no_line "^[A-Z/]+ npm lifecycle scripts blocked " "$rs"
out=$(agent 'cd / && sch verify --home-only --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
say "$rs" | cut -c1-240
expect "--home-only, with npm reading as nobody's: not run, a GAP that says what sch could not establish (decision 41)" \
  has_line "^GAP npm lifecycle scripts blocked \| /usr/bin/npm was not run: $CANNOT" "$rs"
expect "no row tells root to run sch as itself (review AVM2-3)" no_line "as yourself" "$rs"
expect "no row says it could not be checked (round 1's WEAK)" no_line "could not be checked" "$rs"
expect "it reads HOME's files" has_line "^OK npm user config credentials|^[A-Z/]+ npmrc credentials|/home/hatch" "$rs"
expect "it is not decision 1's mode" no_line "zero-exec" "$rs"
out=$(agent_ro /usr 'cd / && sch verify --home-only --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
say "$rs" | grep -E 'npm' | cut -c1-240
expect "with /usr read-only, npm is still not run (decision 40; round 1 ran it)" \
  has_line "^GAP npm lifecycle scripts blocked \| /usr/bin/npm was not run: $CANNOT" "$rs"
out=$(agent_ro /usr 'cd / && sch preflight --home-only' 2>&1)
say "$out" | grep '^note:' | cut -c1-200
expect "with /usr read-only, preflight --home-only does not run npm either" has_line "^note: /usr/bin/npm: not run as root" "$out"
expect "and reads no version from it" no_line "^note: npm publish-age gate: npm [0-9]" "$out"
expect "the passwd home is still untouched" sh -c '[ ! -e /root/.npmrc ]'

say "== decision 44: where the map gives 65534 a number, no image owned by 65534 runs, on any command"
expect_eq "/opt/img-out/bin/npm, the link and its target, read as" "65534:0 65534:0" "$(stat -c %u:%g /opt/img-out/bin/npm /opt/img-out/lib/npm-cli | tr '\n' ' ' | sed 's/ $//')"
for n in out both nobody; do
  for cmd in "apply --home-only" "preflight --home-only"; do
    out=$(env -i HOME=/home/hatch PATH="$(img_path "$n")" /bin/bash --norc --noprofile -c "umask 0007; cd / && sch $cmd" 2>&1)
    say "sch $cmd, /opt/img-$n first on PATH:"; say "$out" | grep -E '^note: .*(npm|bun)' | cut -c1-220
    # /opt/img-$n/bin fails the rule, so it is not searched (no note for a
    # tool only there); the npm found is /usr/bin/npm, refused the same way.
    expect "/opt/img-$n, sch $cmd: no npm or bun run, the note says what sch could not establish" \
      has_line "^note: /usr/bin/npm: not run as root, so its version is not known: $CANNOT" "$out"
    expect "/opt/img-$n, sch $cmd: no version read" no_line "^note: (npm publish-age gate|bun ignoreScripts)" "$out"
  done
  out=$(env -i HOME=/home/hatch PATH="$(img_path "$n")" /bin/bash --norc --noprofile -c 'umask 0007; cd / && sch verify --home-only --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
  for t in "npm age gate" "bun install age gate"; do
    expect "/opt/img-$n, sch verify --home-only: $t: not run; a GAP that says what sch could not establish" \
      has_line "^GAP $t \| (.*; also, )?/opt/img-$n/bin/${t%% *} was not run: sch could not establish that only root can change /opt/img-$n.*gives 65534 a number of its own" "$rs"
  done
done
say "== review AVM2-1: the namespace's own nobody rewrites its tool, and root without CAP_CHOWN or CAP_FOWNER runs sch"
# The payload marks with shell builtins only: sch gives a tool it runs a PATH of the judged directories
# alone, so touch and id would not be found there and a run would leave no mark.
expect_eq "/opt/nbin/bin and its npm read as (review 2's e10 shape)" "0:0 65534:0" "$(stat -c %u:%g /opt/nbin/bin /opt/nbin/bin/npm | tr '\n' ' ' | sed 's/ $//')"
expect "uid 65534 here can rewrite /opt/nbin/bin/npm" setpriv --reuid=65534 --regid=65534 --clear-groups /bin/bash -c \
  'printf "#!/opt/nbin/bin/bash\n: > /tmp/nobody-ran-as-\$UID\necho 10.9.4\n" > /opt/nbin/bin/npm'
out=$(setpriv --bounding-set=-chown,-fowner env -i HOME=/home/hatch PATH="/opt/nbin/bin:$AGENT_PATH" /bin/bash --norc --noprofile -c 'umask 0007; grep CapEff /proc/self/status; cd / && sch apply --home-only' 2>&1)
say "$out" | grep -E '^CapEff|nbin/bin/npm' | cut -c1-200
capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' <<< "$out")
expect_eq "root's effective set: CAP_CHOWN and CAP_FOWNER (bits 0 and 3)" 0 "$(( 0x${capeff:-ff} & 0x9 ))"
expect "the rewritten npm was not run (round 2 ran it as root)" sh -c '[ ! -e /tmp/nobody-ran-as-0 ]'
expect "the note says what sch could not establish" has_line "^note: /opt/nbin/bin/npm: not run as root, so its version is not known: sch could not establish that only root can change /opt/nbin/bin/npm.*gives 65534 a number of its own" "$out"

say "== CONTROL: the exception is for root's own files, not for the program root runs its system half from"
out=$(agent 'cd / && sch apply' 2>&1); rc=$?
say "$out" | cut -c1-200
expect_eq "sch apply without --home-only: exit status" 1 "$rc"
expect "the copy under the home is not trusted for root" has_line "the root half: refused: the running sch is not trusted for root: .*writable by group" "$out"
expect "nothing was written under /etc" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /etc/pip.conf ] && [ ! -e /etc/profile.d/supply-chain-hardening.sh ]'

say "== CONTROL: a home whose group is inside the map is refused"
out=$(AGENT_HOME=/home/shared agent 'cd / && sch apply --home-only' 2>&1); rc=$?
expect_eq "exit status" 1 "$rc"
expect "the reason" has_line "home /home/shared: writable by group" "$out"
expect "nothing was written there" sh -c '[ -z "$(ls -A /home/shared)" ]'

say "== CONTROL: a process that is in the namespace's own group 65534 is refused"
out=$(setpriv --groups 65534 env -i HOME=/home/member PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c 'umask 0007; id -G; cd / && sch apply --home-only' 2>&1); rc=$?
say "$out" | cut -c1-200
expect "its groups" has_line "^0 65534$" "$out"
expect_eq "exit status" 1 "$rc"
expect "the reason" has_line "home /home/member: writable by group" "$out"
expect "nothing was written there" sh -c '[ -z "$(ls -A /home/member)" ]'
exit "$FAILS"
