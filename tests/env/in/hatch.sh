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
# Stage 1 (the container's root) builds that shape and re-runs this script as
# root of a new user namespace that maps ids 0..65534 to this namespace's
# 1..65535. Group 65536 is then outside the map. It does so twice: once with
# the groups dropped on the way in, as on that VM ("inside"), and once keeping
# group 65536 ("kept"), which a namespace made without dropping groups gives
# every process. Afterwards it looks at each home's group itself: inside the
# namespace a group outside the map and the namespace's own 65534 read alike.
. /in/common.sh
NS_ROOT=1 OUTSIDE=65536 NS_NOGROUP=65535
AGENT_PATH=/home/hatch/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The agent's runner: a fresh shell per command, no startup files, umask 0007.
agent() { env -i HOME="${AGENT_HOME:-/home/hatch}" PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; $1"; }
# agent_ro <command>: the same, with /usr bind-mounted read-only over itself in
# a mount namespace of its own: Hatch's image, a read-only overlay whose files
# read as owned by nobody (here their owner, the container's root, is outside
# the map). On the VM it is /opt/hatch-image, an overlay with the same lower
# and upper directories as the writable /, mounted ro (Muse, 2026-12-11).
agent_ro() {
  unshare -m --propagation private /bin/bash -c 'mount --bind /usr /usr && mount -o remount,bind,ro /usr || exit 125
    exec env -i HOME="$1" PATH="$2" /bin/bash --norc --noprofile -c "umask 0007; $3"' _ "${AGENT_HOME:-/home/hatch}" "$AGENT_PATH" "$1"
}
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
  python3 /in/nsroot.py "$NS_ROOT" 65535 \
    env -i HOME=/home/hatch PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh inside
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
# path is nobody's on a writable mount, so none passes the rule and none runs.
expect "root's --home-only no longer says it runs no tool" no_line "sch runs no tool as root" "$out"
expect "npm was not run, and the note says why" has_line "^note: /usr/bin/npm: not run as root, so its version is not known: .*decision 38.*/usr: not owned by root" "$out"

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
expect "CONTROL: --home-only, with npm nobody's on a writable mount: not run, and the row says why" \
  has_line "^WEAK npm lifecycle scripts blocked \| could not be checked: .*decision 38.*/usr: not owned by root" "$rs"
expect "it reads HOME's files" has_line "^OK npm user config credentials|^[A-Z/]+ npmrc credentials|/home/hatch" "$rs"
expect "it is not decision 1's mode" no_line "zero-exec" "$rs"
out=$(agent_ro 'cd / && sch verify --home-only --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
say "$rs" | grep -E 'npm' | cut -c1-240
expect "with /usr read-only: npm (nobody's) is run and its rows checked" has_line "^OK npm lifecycle scripts blocked " "$rs"
expect "no npm row says it could not be checked" no_line "^[A-Z/]+ npm .*could not be checked" "$rs"
out=$(agent_ro 'cd / && sch preflight --home-only' 2>&1)
say "$out" | grep '^note:' | cut -c1-200
expect "with /usr read-only, preflight --home-only reads npm's version" has_line "^note: npm publish-age gate: npm [0-9]+\.[0-9]+\.[0-9]+ does not implement" "$out"
expect "the passwd home is still untouched" sh -c '[ ! -e /root/.npmrc ]'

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
